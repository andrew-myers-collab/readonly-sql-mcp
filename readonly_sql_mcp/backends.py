"""Database backends. Each one opens a read-only connection and enforces
the row limit and the query timeout itself.

A backend implements four methods:
    list_tables() -> list[str]
    describe_table(name) -> list[dict]
    run_select(sql, max_rows, timeout_s, offset=0, policy=None) -> dict(columns, rows, truncated)
    explain(sql, timeout_s, policy=None) -> list[dict]

For count_rows and the cost guard it also has quote_column(name),
full_scans(sql, timeout_s, policy=None, params=()) -> set[str] and
count_table(name) -> int. run_select also takes params=() for bound values.

`policy` (see access.py) holds a table allowlist and column masks. A backend
must enforce it inside the database engine or refuse the call.
"""

import hashlib
import re
import secrets
import sqlite3
from contextlib import closing
import time
from pathlib import Path


class QueryTimeout(RuntimeError):
    """The query ran longer than the time limit."""


class BackendError(RuntimeError):
    """The database refused or failed the query."""


class AccessDenied(BackendError):
    """The query reads a table or column outside the caller's role."""


# ---------------------------------------------------------------- SQLite

# Layer 3 for SQLite: the authorizer callback. SQLite asks it about every
# action while it compiles a statement. We allow reads and nothing else.
_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
# SQLITE_RECURSIVE exists from SQLite 3.8.3; allow recursive CTEs that only read.
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    _ALLOWED_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)
_BLOCKED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
_DENIED = re.compile(r"not authorized|is prohibited|no such table")
# Virtual tables that read raw database pages would skip column masks.
_BLOCKED_TABLES = {"sqlite_dbpage", "dbstat"}


def _authorizer(action, arg1, arg2, db_name, trigger):
    if action not in _ALLOWED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _BLOCKED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_READ and db_name not in (None, "main"):
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_READ and (arg1 or "").lower() in _BLOCKED_TABLES:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def mask_last4(value):
    if value is None:
        return None
    text = value.hex() if isinstance(value, bytes) else str(value)
    return "****" + text[-4:] if len(text) > 4 else "****"


def mask_first1(value):
    if value is None:
        return None
    text = value.hex() if isinstance(value, bytes) else str(value)
    return text[:1] + "***"


def mask_hash(value):
    if value is None:
        return None
    data = value if isinstance(value, bytes) else str(value).encode()
    return hashlib.sha256(data).hexdigest()[:12]


MASK_FUNCTIONS = {"last4": mask_last4, "first1": mask_first1, "hash": mask_hash}
_ALIAS_NAME = re.compile(r"\bm[0-9a-f]{32}\.")

# Words after which a column is a filter, a sort key, a group key or a join key.
_FILTER_WORDS = {"where", "on", "using", "order", "group", "having"}
_SQL_TOKEN = re.compile(r"'(?:[^']|'')*'|\"((?:[^\"]|\"\")*)\"|\[([^\]]*)\]|`([^`]*)`"
                        r"|([A-Za-z_][A-Za-z0-9_$]*)")


def _filter_columns(sql):
    """Return the lower-case names that appear after the first WHERE, ON, USING,
    ORDER, GROUP or HAVING. Plain and quoted names count; strings do not."""
    found, seen_filter = set(), False
    for m in _SQL_TOKEN.finditer(sql):
        name = next((g for g in m.groups() if g is not None), None)
        if name is None:
            continue  # a string literal
        name = name.lower()
        if m.group(4) is not None and name in _FILTER_WORDS:
            seen_filter = True
        elif seen_filter:
            found.add(name)
    return found


def make_authorizer(policy=None, alias=None, shadow=(), touched=None):
    """Return an authorizer that also applies a role's allowlist and masks.

    SQLite reports every column read, also reads inside views, subqueries,
    joins, WHERE and ORDER BY, by its real table and column name. So an alias
    or an expression cannot hide a read from this check.

    For partial masks (last4, first1, hash) the connection has a temporary
    view per masked table (names in `shadow`) that reads the real table from
    a second, randomly named handle on the same file (`alias`). An unqualified
    name finds the temporary view first. A read of a partially masked column
    from `main` is denied, so only the masked value can be read. `touched`
    collects the partially masked columns that the query reads.
    """
    if policy is None or policy.is_unrestricted():
        return _authorizer
    partial = policy.partial_masks()

    def shadow_read(table, column):
        """A read through our temporary views (db temp) or inside them (db alias)."""
        if table not in shadow or not policy.allows_table(table):
            return sqlite3.SQLITE_DENY  # also temp.sqlite_master: it holds the alias name
        mask = policy.masks.get((table, column))
        if mask == "deny":
            return sqlite3.SQLITE_DENY
        if mask == "null":
            return sqlite3.SQLITE_IGNORE
        if mask in MASK_FUNCTIONS and touched is not None:
            touched.add(column)
        return sqlite3.SQLITE_OK

    def authorizer(action, arg1, arg2, db_name, view):
        if action == sqlite3.SQLITE_READ and alias and db_name == alias:
            # The alias is random per connection, so only our view bodies read here.
            table = (arg1 or "").lower()
            return sqlite3.SQLITE_OK if table in shadow and policy.allows_table(table) \
                else sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_READ and alias and db_name == "temp":
            return shadow_read((arg1 or "").lower(), (arg2 or "").lower())
        verdict = _authorizer(action, arg1, arg2, db_name, view)
        if verdict != sqlite3.SQLITE_OK or action != sqlite3.SQLITE_READ:
            return verdict
        table, column = (arg1 or "").lower(), (arg2 or "").lower()
        # Check the real table of every read, also inside a view. Do not trust
        # the view-name argument: SQLite also puts a CTE name there, so
        # "WITH allowed_view AS (SELECT * FROM secret) ..." would pass.
        if not policy.allows_table(table):
            return sqlite3.SQLITE_DENY
        mask = policy.masks.get((table, column))
        if mask == "deny":
            return sqlite3.SQLITE_DENY
        if mask == "null":
            return sqlite3.SQLITE_IGNORE  # SQLite reads the column as NULL everywhere
        if (table, column) in partial:
            return sqlite3.SQLITE_DENY  # the raw value; only the temporary view may read it
        return sqlite3.SQLITE_OK

    return authorizer


class SQLiteBackend:
    name = "sqlite"

    def __init__(self, path, authorizer_factory=None):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(f"database file not found: {self.path}")
        # Injectable so that the self-check can prove it detects a broken authorizer.
        self.authorizer_factory = authorizer_factory or make_authorizer

    def _connect(self, guard=True, policy=None):
        return self._open(guard, policy)[0]

    def _open(self, guard=True, policy=None):
        """Return (connection, touched). `touched` fills with the partially
        masked columns that a statement reads."""
        # Layer 2: the file opens in read-only mode. SQLite refuses all writes.
        uri = f"{self.path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        alias, shadow, touched = None, set(), set()
        partial = policy.partial_masks() if guard and policy is not None else {}
        if partial:
            alias, shadow = self._add_mask_views(conn, uri, partial)
        conn.execute("PRAGMA query_only = ON")  # second read-only switch
        if guard:
            # Set last: it blocks PRAGMA and CREATE from here on.
            conn.set_authorizer(self.authorizer_factory(policy, alias, shadow, touched))
        return conn, touched

    @staticmethod
    def _add_mask_views(conn, uri, partial):
        """Make one temporary view per table with partial masks. The view
        shows the masked value under the real column name."""
        alias = "m" + secrets.token_hex(16)  # random, so a query cannot name it
        conn.execute(f"ATTACH DATABASE ? AS {alias}", (uri,))
        for name, fn in MASK_FUNCTIONS.items():
            conn.create_function(f"mask_{name}", 1, fn, deterministic=True)
        shadow = set()
        for table in sorted({t for t, _ in partial}):
            row = conn.execute("SELECT name FROM main.sqlite_schema WHERE type = 'table' "
                               "AND lower(name) = ?", (table,)).fetchone()
            if row is None:
                continue  # no such table: nothing to read, nothing to mask
            real = row[0]
            cols = []
            for (col,) in conn.execute("SELECT name FROM pragma_table_info(?)", (real,)):
                quoted = SQLiteBackend.quote_table(col)
                action = partial.get((table, col.lower()))
                cols.append(f"mask_{action}({quoted}) AS {quoted}" if action else quoted)
            q = SQLiteBackend.quote_table(real)
            conn.execute(f"CREATE TEMP VIEW {q} AS SELECT {', '.join(cols)} FROM {alias}.{q}")
            shadow.add(table)
        return alias, shadow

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

    def _run(self, sql, timeout_s, policy, read, params=()):
        """Run sql under the guards, then pass the cursor to read()."""
        conn, touched = self._open(policy=policy)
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
            cur = conn.execute(sql, params)  # compiles the statement: the authorizer fills `touched`
            if touched & _filter_columns(sql):
                # Fail closed: a partially masked column may only be shown, not filtered,
                # sorted, grouped or joined on.
                raise AccessDenied("a partially masked column cannot be used in WHERE, ON, "
                                   "USING, ORDER BY, GROUP BY or HAVING")
            return read(cur)
        except sqlite3.Error as exc:
            if timed_out:
                raise QueryTimeout(f"query exceeded {timeout_s} s") from None
            if policy is not None and not policy.is_unrestricted() and _DENIED.search(str(exc)):
                # One message for forbidden and missing tables: do not confirm that a table exists.
                raise AccessDenied("the query reads a table or column this role may not read, "
                                   "or a table that does not exist") from None
            raise BackendError(str(exc)) from None
        finally:
            conn.close()

    @staticmethod
    def quote_table(name):
        return '"' + name.replace('"', '""') + '"'

    quote_column = quote_table

    def run_select(self, sql, max_rows, timeout_s, offset=0, policy=None, params=()):
        def read(cur):
            _skip(cur, offset)
            # Layer 4: fetch one row more than the limit to detect truncation.
            return [d[0] for d in cur.description or []], cur.fetchmany(max_rows + 1)
        columns, rows = self._run(sql, timeout_s, policy, read, params)
        return {"columns": columns, "rows": [list(r) for r in rows[:max_rows]],
                "truncated": len(rows) > max_rows}

    def explain(self, sql, timeout_s, policy=None):
        # EXPLAIN QUERY PLAN compiles the statement (so the authorizer still
        # checks every read) but does not run it.
        rows = self._run(f"EXPLAIN QUERY PLAN {sql}", timeout_s, policy,
                         lambda cur: cur.fetchall())
        # Remove the random handle of a mask view from the plan text.
        return [{"id": r[0], "parent": r[1], "detail": _ALIAS_NAME.sub("", r[3])} for r in rows]

    def full_scans(self, sql, timeout_s, policy=None, params=()):
        """Return the real names of the tables that the query reads from start
        to end without an index. The query compiles under the guards but does not run.

        This reads the bytecode of EXPLAIN, not the text of EXPLAIN QUERY PLAN:
        the plan text shows an alias ("SCAN o"), not the table name.
        """
        program = self._run(f"EXPLAIN {sql}", timeout_s, policy, lambda cur: cur.fetchall(),
                            params)
        with closing(self._connect(guard=False)) as conn:
            # A mask view reads the same file through another handle, so the
            # root pages of main are the root pages of every handle except temp.
            roots = {page: (kind, table) for page, kind, table in conn.execute(
                "SELECT rootpage, type, tbl_name FROM main.sqlite_schema "
                "WHERE type IN ('table', 'index')")}
        # Two passes: a co-routine can open a cursor after the code that loops on it.
        cursors = {r[2]: roots.get(r[3]) for r in program if r[1] == "OpenRead" and r[4] != 1}
        found = set()
        for r in program:
            # Rewind and Last start a walk over every row; Count counts every row.
            target = cursors.get(r[2]) if r[1] in ("Rewind", "Last", "Count") else None
            if target and target[0] == "table":
                found.add(target[1])
        return found

    def count_table(self, table):
        """Row count of one table, for the cost guard. The name comes from the schema."""
        with closing(self._connect(guard=False)) as conn:
            return conn.execute(f"SELECT count(*) FROM {self.quote_table(table)}").fetchone()[0]


def _skip(cur, offset):
    """Read and drop the first `offset` rows, in chunks."""
    while offset > 0:
        chunk = cur.fetchmany(min(offset, 1000))
        if not chunk:
            break
        offset -= len(chunk)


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

    def run_select(self, sql, max_rows, timeout_s, offset=0, policy=None, params=()):
        _refuse_policy(policy)
        conn = self._connect(timeout_s)
        try:
            cur = conn.cursor().execute(sql, *params)
            columns = [d[0] for d in cur.description or []]
            _skip(cur, offset)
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

    @staticmethod
    def quote_table(name):
        return ".".join("[" + part.replace("]", "]]") + "]" for part in name.split("."))

    @staticmethod
    def quote_column(name):
        return "[" + name.replace("]", "]]") + "]"

    def explain(self, sql, timeout_s, policy=None):
        raise BackendError("explain_query is not available for SQL Server in this version")

    def full_scans(self, sql, timeout_s, policy=None, params=()):
        # Fail closed: with SQLMCP_MAX_SCAN_ROWS set, no query runs unchecked.
        raise BackendError("the query cost guard (max_scan_rows) is not available for SQL Server")


def _refuse_policy(policy):
    # SQL Server has no authorizer hook. Fail closed: put allowlists and
    # masks in database permissions (GRANT, views, Dynamic Data Masking).
    if policy is not None and not policy.is_unrestricted():
        raise BackendError("table allowlists and column masks are not enforced on SQL Server; "
                           "use database permissions and a role with tables \"*\"")


def make_backend(url):
    """Build a backend from a URL: sqlite:///path/to.db or mssql+odbc://<ODBC string>."""
    if url.startswith("sqlite:///"):
        return SQLiteBackend(url[len("sqlite:///"):])
    if url.startswith("mssql+odbc://"):
        return SqlServerBackend(url[len("mssql+odbc://"):])
    raise ValueError("SQLMCP_DB_URL must start with sqlite:/// or mssql+odbc://")
