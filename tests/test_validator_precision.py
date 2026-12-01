"""Round 1.4: a forbidden word is a name after a dot or in quotes, and a
keyword in statement position. Standard library only."""

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp.backends import BackendError, SQLiteBackend
from readonly_sql_mcp.validator import QueryRejected, validate_select
from tests.test_validator import ATTACKS

NOW_ALLOWED = [
    'SELECT "set" FROM t',
    "SELECT t.set FROM t",
    "SELECT t.set, t.into, t.delete, t.replace FROM t",
    'SELECT "t".set, [t].update FROM t',
    "SELECT t.set FROM t WHERE t.set > 0 ORDER BY t.set",
]

# Forms that try to use the new rule to slip a keyword through.
STILL_BLOCKED = {
    "statement after a qualified name": "SELECT 1; SET x = 1",
    "bare set": "SELECT set FROM t",
    "SELECT INTO after a number": "SELECT 1.INTO copy FROM t",
    "SELECT INTO after a float": "SELECT 1e5.INTO copy FROM t",
    "space after the dot": "SELECT t. INTO copy FROM t",
    "SELECT INTO with qualified column": "SELECT t.a INTO copy FROM t",
    "string before the dot": "SELECT 'a'.into FROM t",
    "qualified function call": "SELECT x.load_extension('evil.dll')",
    "qualified rowset call": "SELECT * FROM dbo.OPENQUERY(srv, 'DELETE FROM t')",
    "qualified xp proc": "SELECT * FROM master.dbo.xp_cmdshell",
    "qualified replace statement": "WITH x AS (SELECT 1) REPLACE INTO t.replace VALUES (1)",
}


class PrecisionTests(unittest.TestCase):
    def test_quoted_and_qualified_names_pass(self):
        for sql in NOW_ALLOWED:
            with self.subTest(sql=sql):
                self.assertEqual(validate_select(sql), sql)

    def test_statement_position_still_blocked(self):
        for name, sql in STILL_BLOCKED.items():
            with self.subTest(name=name), self.assertRaises(QueryRejected):
                validate_select(sql)

    def test_old_attack_list_still_blocked(self):
        for name, sql in ATTACKS.items():
            with self.subTest(name=name), self.assertRaises(QueryRejected):
                validate_select(sql)

    def test_replace_function_still_allowed(self):
        validate_select("SELECT replace(name, 'a', 'b') FROM customers")
        validate_select("SELECT t.replace, REPLACE ( t.name, 'x', 'y') FROM t")
        with self.assertRaises(QueryRejected):
            validate_select("SELECT 1 REPLACE INTO t VALUES (1)")

    def test_new_forms_run_read_only_on_the_backend(self):
        # The engine guards do not depend on the validator: run the newly
        # accepted forms straight on the backend, then check nothing changed.
        tmp = Path(tempfile.mkdtemp())
        try:
            db = tmp / "kw.db"
            with sqlite3.connect(db) as conn:
                conn.execute('CREATE TABLE t ("set" INT, "into" INT, "delete" INT, "replace" INT, '
                             '"update" INT)')
                conn.execute("INSERT INTO t VALUES (1, 2, 3, 4, 5)")
            conn.close()
            backend = SQLiteBackend(db)
            for sql in NOW_ALLOWED:
                with self.subTest(sql=sql):
                    try:
                        backend.run_select(sql, 10, 5)
                    except BackendError as exc:
                        # SQLite itself does not parse some keywords after a dot (t.set).
                        self.assertIn("syntax error", str(exc))
            self.assertEqual(backend.run_select('SELECT "set", t.replace FROM t', 10, 5)["rows"],
                             [[1, 4]])
            self.assertEqual(backend.run_select("SELECT * FROM t", 10, 5)["rows"], [[1, 2, 3, 4, 5]])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
