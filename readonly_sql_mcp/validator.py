"""Layer 1: accept one plain SELECT statement and reject everything else.

The check is deliberately strict. It does not try to parse SQL. It removes
string literals and quoted identifiers, then applies simple rules to what
remains. A false reject is acceptable; a false accept is not.
"""

import re


class QueryRejected(ValueError):
    """The SQL text failed validation."""


MAX_SQL_LENGTH = 10_000

# Words that never belong in a read-only query, for SQLite or SQL Server.
FORBIDDEN = {
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "DROP", "ALTER", "CREATE",
    "TRUNCATE", "RENAME", "GRANT", "REVOKE", "DENY", "ATTACH", "DETACH", "PRAGMA",
    "VACUUM", "REINDEX", "ANALYZE", "EXEC", "EXECUTE", "CALL", "INTO", "BEGIN",
    "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "TRANSACTION", "DECLARE", "SET",
    "USE", "SHUTDOWN", "KILL", "BACKUP", "RESTORE", "DBCC", "BULK", "WAITFOR",
    "OPENROWSET", "OPENQUERY", "OPENDATASOURCE", "OPENXML", "LOAD_EXTENSION",
    "READFILE", "WRITEFILE", "FOR",  # FOR blocks SELECT ... FOR UPDATE / FOR XML tricks
}

# REPLACE is a statement in SQLite and a normal string function everywhere.
# Allow it only as a function call: REPLACE( ... ).
_REPLACE_STATEMENT = re.compile(r"\bREPLACE\b(?!\s*\()", re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_XP_PROC = re.compile(r"\b(xp|sp)_\w+", re.IGNORECASE)


def _strip_quoted(sql: str) -> str:
    """Replace the content of strings and quoted identifiers with spaces.

    Raise QueryRejected for comments and for unterminated quotes.
    """
    out = []
    i, n = 0, len(sql)
    closers = {"'": "'", '"': '"', "`": "`", "[": "]"}
    while i < n:
        ch = sql[i]
        if ch in closers:
            close = closers[ch]
            j = i + 1
            while True:
                j = sql.find(close, j)
                if j == -1:
                    raise QueryRejected("unterminated quote or identifier")
                # A doubled closer ('' or "" or ]]) is an escape, not the end.
                if j + 1 < n and sql[j + 1] == close:
                    j += 2
                    continue
                break
            # Keep the quote marks so token boundaries stay intact.
            out.append(ch + " " * (j - i - 1) + close)
            i = j + 1
            continue
        if sql.startswith("--", i) or sql.startswith("/*", i) or ch == "#":
            raise QueryRejected("comments are not allowed")
        out.append(ch)
        i += 1
    return "".join(out)


def validate_select(sql: str) -> str:
    """Return the cleaned SQL if it is one read-only SELECT, else raise QueryRejected."""
    if not isinstance(sql, str) or not sql.strip():
        raise QueryRejected("empty query")
    if len(sql) > MAX_SQL_LENGTH:
        raise QueryRejected(f"query is longer than {MAX_SQL_LENGTH} characters")
    if "\x00" in sql:
        raise QueryRejected("null byte in query")

    cleaned = sql.strip()
    # Allow one trailing semicolon only.
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].rstrip()

    bare = _strip_quoted(cleaned)

    if ";" in bare:
        raise QueryRejected("only one statement is allowed")
    if "\\" in bare:
        raise QueryRejected("backslash outside a string is not allowed")

    words = [w.upper() for w in _WORD.findall(bare)]
    if not words or words[0] not in ("SELECT", "WITH"):
        raise QueryRejected("query must start with SELECT or WITH")

    bad = sorted(set(words) & FORBIDDEN)
    if bad:
        raise QueryRejected(f"forbidden keyword: {', '.join(bad)}")
    if _REPLACE_STATEMENT.search(bare):
        raise QueryRejected("forbidden keyword: REPLACE")
    if _XP_PROC.search(bare):
        raise QueryRejected("system procedures are not allowed")
    if "SELECT" not in words:
        raise QueryRejected("a WITH query must end in SELECT")

    return cleaned
