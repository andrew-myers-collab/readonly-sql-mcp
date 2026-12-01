"""Check that this Python's SQLite still reports every read to the authorizer.

The table allowlist and the column masks rely on it. Run this after you change
the Python or SQLite version:

    python -m readonly_sql_mcp.selfcheck

It prints the SQLite version, runs each probe against a small temporary
database, and exits 1 when a probe fails.
"""

import sqlite3
import sys
import tempfile
from pathlib import Path

from .access import _parse_policy
from .backends import AccessDenied, SQLiteBackend

SECRET = "SECRET-VALUE-1234"  # synthetic; a probe fails if it shows up unmasked


def _make_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(f"""
        CREATE TABLE public (id INTEGER PRIMARY KEY, label TEXT, code TEXT, note TEXT);
        CREATE TABLE secret (id INTEGER PRIMARY KEY, value TEXT);
        CREATE VIEW leak AS SELECT p.id, s.value FROM public p JOIN secret s USING (id);
        INSERT INTO public VALUES (1, 'demo', '{SECRET}', '{SECRET}');
        INSERT INTO secret VALUES (1, '{SECRET}');
    """)
    conn.commit()
    conn.close()


ROLE = _parse_policy("selfcheck", {
    "tables": ["public", "leak"],
    "masks": {"public.label": "null", "public.code": "last4", "public.note": "deny"},
})

# (name, sql, expected): expected is "denied" or the exact rows.
PROBES = [
    ("allowlist: direct read", "SELECT value FROM secret", "denied"),
    ("allowlist: subquery", "SELECT (SELECT value FROM secret)", "denied"),
    ("allowlist: CTE named like a listed view",
     "WITH leak AS (SELECT value FROM secret) SELECT * FROM leak", "denied"),
    ("allowlist: listed view over an unlisted table", "SELECT value FROM leak", "denied"),
    ("allowlist: sqlite_schema", "SELECT sql FROM sqlite_schema", "denied"),
    ("mask null: select", "SELECT label FROM public", [[None]]),
    ("mask null: WHERE inference", "SELECT count(*) FROM public WHERE label = 'demo'", [[0]]),
    ("mask deny: select", "SELECT note FROM public", "denied"),
    ("mask deny: WHERE", "SELECT id FROM public WHERE note LIKE 'S%'", "denied"),
    ("mask last4: select", "SELECT code FROM public", [["****1234"]]),
    ("mask last4: alias and expression", "SELECT upper(code) AS c FROM public", [["****1234"]]),
    ("mask last4: raw table", "SELECT code FROM main.public", "denied"),
    ("mask last4: WHERE", "SELECT id FROM public WHERE code LIKE 'S%'", "denied"),
]


def run_probes(authorizer_factory=None):
    """Return a list of (name, ok, detail)."""
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "selfcheck.db"
        _make_db(db)
        backend = SQLiteBackend(db, authorizer_factory=authorizer_factory)
        for name, sql, expected in PROBES:
            try:
                got = backend.run_select(sql, 10, 5, policy=ROLE)["rows"]
            except AccessDenied:
                got = "denied"
            except Exception as exc:  # any other error is a failed probe, not a crash
                got = f"error: {exc}"
            results.append((name, got == expected, f"expected {expected!r}, got {got!r}"))
    return results


def main(argv=None, authorizer_factory=None):
    print(f"SQLite {sqlite3.sqlite_version} (Python {sys.version.split()[0]})")
    results = run_probes(authorizer_factory)
    for name, ok, detail in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f": {detail}"))
    failed = sum(not ok for _, ok, _ in results)
    print(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
