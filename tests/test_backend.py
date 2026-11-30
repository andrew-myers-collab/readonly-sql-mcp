"""Layers 2-5 on their own: the SQLite backend gets attack SQL directly,
with the validator bypassed, and must still refuse every write."""

import shutil
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp.backends import BackendError, QueryTimeout, SQLiteBackend
from scripts.make_demo_db import build


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.db = build(cls.tmp / "demo.db")
        cls.backend = SQLiteBackend(cls.db)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def order_count(self):
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute("SELECT count(*) FROM orders").fetchone()[0]

    def test_list_and_describe(self):
        self.assertEqual(self.backend.list_tables(),
                         ["customers", "order_lines", "order_totals", "orders", "products"])
        cols = [c["column"] for c in self.backend.describe_table("orders")]
        self.assertEqual(cols, ["order_id", "customer_id", "order_date", "status"])
        with self.assertRaises(BackendError):
            self.backend.describe_table("no_such_table")

    def test_writes_refused_without_validator(self):
        before = self.order_count()
        attacks = [
            "DELETE FROM orders",
            "UPDATE orders SET status = 'HACKED'",
            "INSERT INTO orders VALUES (9999, 1, '2026-01-01', 'OPEN')",
            "WITH x AS (SELECT 1) DELETE FROM orders",
            "DROP TABLE orders",
            "CREATE TABLE evil (x)",
            "CREATE TEMP TABLE evil (x)",
            "PRAGMA query_only = OFF",
            "PRAGMA writable_schema = ON",
            f"ATTACH DATABASE '{self.tmp / 'evil.db'}' AS evil",
            "SELECT load_extension('evil')",
            "VACUUM",
            "SELECT 1; DELETE FROM orders",  # sqlite3 refuses stacked statements too
        ]
        for sql in attacks:
            with self.subTest(sql=sql):
                with self.assertRaises((BackendError, sqlite3.Warning, sqlite3.ProgrammingError)):
                    self.backend.run_select(sql, 10, 5)
        self.assertEqual(self.order_count(), before)
        self.assertFalse((self.tmp / "evil.db").exists())

    def test_read_only_connection_alone(self):
        # Layer 2 without the authorizer: the connection itself refuses writes.
        conn = self.backend._connect(guard=False)
        try:
            for sql in ["DELETE FROM orders", "CREATE TABLE evil (x)",
                        "WITH x AS (SELECT 1) UPDATE orders SET status = 'X'"]:
                with self.subTest(sql=sql):
                    with self.assertRaises(sqlite3.OperationalError):
                        conn.execute(sql)
        finally:
            conn.close()
        self.assertEqual(self.order_count(), 500)

    def test_row_limit(self):
        result = self.backend.run_select("SELECT * FROM orders", 25, 5)
        self.assertEqual(len(result["rows"]), 25)
        self.assertTrue(result["truncated"])
        small = self.backend.run_select("SELECT * FROM customers", 25, 5)
        self.assertEqual(len(small["rows"]), 8)
        self.assertFalse(small["truncated"])

    def test_timeout(self):
        slow = ("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                "SELECT count(*) FROM c")
        with self.assertRaises(QueryTimeout):
            self.backend.run_select(slow, 10, 0.5)


if __name__ == "__main__":
    unittest.main()
