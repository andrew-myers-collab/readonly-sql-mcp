"""Database backends. Each one opens a read-only connection and enforces
the row limit and the query timeout itself.

A backend implements three methods:
    list_tables() -> list[str]
    describe_table(name) -> list[dict]
    run_select(sql, max_rows, timeout_s) -> dict(columns, rows, truncated)
"""

import sqlite3
from contextlib import closing
import time
from pathlib import Path


class QueryTimeout(RuntimeError):
    """The query ran longer than the time limit."""


class BackendError(RuntimeError):
    """The database refused or failed the query."""


# ---------------------------------------------------------------- SQLite

# Layer 3 for SQLite: the authorizer callback. SQLite asks it about every
# action while it compiles a statement. We allow reads and nothing else.
_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
# SQLITE_RECURSIVE exists from SQLite 3.8.3; allow recursive CTEs that only read.
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    _ALLOWED_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)
_BLOCKED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}


def _authorizer(action, arg1, arg2, db_name, trigger):
    if action not in _ALLOWED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _BLOCKED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_READ and db_name not in (None, "main"):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class SQLiteBackend:
    name = "sqlite"

    def __init__(self, path):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(f"database file not found: {self.path}")

    def _connect(self, guard=True):
        # Layer 2: the file opens in read-only mode. SQLite refuses all writes.
        uri = f"{self.path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        conn.execute("PRAGMA query_only = ON")  # second read-only switch
        if guard:
            conn.set_authorizer(_authorizer)  # set last: it blocks PRAGMA from here on
        return conn

    def list_tables(self):
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_schema WHERE type IN ('table','view') "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        return [r[0] for r in rows]

    def describe_table(self, table):
        if table not in self.list_tables():
            raise BackendError(f"unknown table: {table}")
        # The authorizer blocks pragma_table_info. This fixed query takes the
        # table name as a bound parameter, checked above, so it runs without it.
        with closing(self._connect(guard=False)) as conn:
            rows = conn.execute(
                "SELECT name, type, \"notnull\", pk FROM pragma_table_info(?)", (table,)
            ).fetchall()
        return [{"column": r[0], "type": r[1], "nullable": not (r[2] or r[3]),"primary_key": bool(r[3])}
                for r in rows]

    def run_select(self, sql, max_rows, timeout_s):
        conn = self._connect()
        deadline = time.monotonic() + timeout_s
        timed_out = False

        def check_deadline():
            nonlocal timed_out
            if time.monotonic() > deadline:
                timed_out = True
                return 1  # non-zero aborts the statement
            return 0

        # Layer 5: SQLite calls this every 10,000 VM steps.
        conn.set_progress_handler(check_deadline, 10_000)
        try:
            cur = conn.execute(sql)
            columns = [d[0] for d in cur.description or []]
            # Layer 4: fetch one row more than the limit to detect truncation.
            rows = cur.fetchmany(max_rows + 1)
        except sqlite3.Error as exc:
            if timed_out:
                raise QueryTimeout(f"query exceeded {timeout_s} s") from None
            raise BackendError(str(exc)) from None
        finally:
            conn.close()
        truncated = len(rows) > max_rows
        return {"columns": columns, "rows": [list(r) for r in rows[:max_rows]],
                "truncated": truncated}


# ------------------------------------------------------------ SQL Server

class SqlServerBackend:
    """Optional backend for Microsoft SQL Server through pyodbc.

    Not covered by the automated tests. Use a login that is a member of
    db_datareader only; the database permission is the real guard.
    """

    name = "sqlserver"

    def __init__(self, conn_str):
        import pyodbc  # pip install pyodbc
        self._pyodbc = pyodbc
        if "applicationintent" not in conn_str.lower():
            conn_str = conn_str.rstrip(";") + ";ApplicationIntent=ReadOnly"
        self.conn_str = conn_str

    def _connect(self, timeout_s=30):
        conn = self._pyodbc.connect(self.conn_str, autocommit=False, readonly=True)
        conn.timeout = int(timeout_s)  # per-statement timeout in seconds
        return conn

    def list_tables(self):
        conn = self._connect()
        try:
            rows = conn.cursor().execute(
                "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM INFORMATION_SCHEMA.TABLES "
                "ORDER BY 1").fetchall()
        finally:
            conn.close()
        return [r[0] for r in rows]

    def describe_table(self, table):
        schema, _, name = table.rpartition(".")
        conn = self._connect()
        try:
            rows = conn.cursor().execute(
                "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS "
                "WHERE TABLE_NAME = ? AND (? = '' OR TABLE_SCHEMA = ?) ORDER BY ORDINAL_POSITION",
                name, schema, schema).fetchall()
        finally:
            conn.close()
        if not rows:
            raise BackendError(f"unknown table: {table}")
        return [{"column": r[0], "type": r[1], "nullable": r[2] == "YES", "primary_key": None}
                for r in rows]

    def run_select(self, sql, max_rows, timeout_s):
        conn = self._connect(timeout_s)
        try:
            cur = conn.cursor().execute(sql)
            columns = [d[0] for d in cur.description or []]
            rows = cur.fetchmany(max_rows + 1)
        except self._pyodbc.OperationalError as exc:
            raise QueryTimeout(str(exc)) from None
        except self._pyodbc.Error as exc:
            raise BackendError(str(exc)) from None
        finally:
            conn.rollback()
            conn.close()
        return {"columns": columns, "rows": [list(r) for r in rows[:max_rows]],
                "truncated": len(rows) > max_rows}


def make_backend(url):
    """Build a backend from a URL: sqlite:///path/to.db or mssql+odbc://<ODBC string>."""
    if url.startswith("sqlite:///"):
        return SQLiteBackend(url[len("sqlite:///"):])
    if url.startswith("mssql+odbc://"):
        return SqlServerBackend(url[len("mssql+odbc://"):])
    raise ValueError("SQLMCP_DB_URL must start with sqlite:/// or mssql+odbc://")
