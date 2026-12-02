"""Round 2.2: the query cost guard. Standard library only.

The guard runs straight on the SQLite backend: no validator, no server.
The demo database has 500 orders, about 1,250 order lines, 8 customers and 8 products.
"""

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp.access import AccessConfigError, TokenStore, _parse_policy, hash_token
from readonly_sql_mcp.backends import AccessDenied, SQLiteBackend
from readonly_sql_mcp.costguard import CostGuard, scan_limit
from readonly_sql_mcp.validator import QueryRejected
from scripts.make_demo_db import build


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def policy(tables, masks=None):
    return _parse_policy("test", {"tables": tables, "masks": masks or {}})


class CostGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.db = build(cls.tmp / "demo.db")
        cls.backend = SQLiteBackend(cls.db)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def refused(self, sql, limit, guard=None, **kw):
        with self.assertRaises(QueryRejected) as ctx:
            (guard or CostGuard(self.backend)).check(sql, limit, 2, **kw)
        return str(ctx.exception)

    def test_big_scan_refused_also_through_alias_view_cte_subquery(self):
        attacks = {  # the plan text shows "SCAN o" or "SCAN l"; the guard must still find the table
            "SELECT * FROM orders": "orders",
            "SELECT * FROM orders AS o": "orders",
            "SELECT o.* FROM orders o, customers c WHERE c.customer_id = o.customer_id": "orders",
            "SELECT * FROM orders LIMIT 1": "orders",
            "SELECT count(*) FROM orders": "orders",
            "SELECT * FROM orders ORDER BY order_id": "orders",
            "WITH x AS (SELECT * FROM orders) SELECT * FROM x": "orders",
            "SELECT * FROM (SELECT status FROM orders) t": "orders",
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM orders WHERE status = 'OPEN')": "orders",
            "SELECT sku FROM products UNION SELECT status FROM orders": "orders",
            "SELECT * FROM order_totals": "order_lines",  # the view scans its base table
        }
        for sql, table in attacks.items():
            with self.subTest(sql=sql):
                self.assertEqual(self.refused(sql, 100), f"full scan of {table}")

    def test_indexed_query_passes(self):
        guard = CostGuard(self.backend)
        for sql in ["SELECT * FROM orders WHERE order_id = 7",
                    "SELECT * FROM orders WHERE order_id BETWEEN 1 AND 5",
                    "SELECT order_id FROM order_lines",  # covering index
                    "SELECT * FROM order_lines WHERE order_id = 3",
                    "SELECT * FROM orders WHERE order_id IN (SELECT order_id FROM order_lines "
                    "WHERE order_id < 3)"]:
            with self.subTest(sql=sql):
                guard.check(sql, 100, 2)  # no exception

    def test_small_table_passes_and_zero_is_off(self):
        guard = CostGuard(self.backend)
        guard.check("SELECT * FROM customers", 100, 2)
        guard.check("SELECT * FROM products p JOIN customers c ON 1 = 1", 8, 2)  # 8 is not over 8
        self.assertEqual(self.refused("SELECT * FROM customers", 7), "full scan of customers")
        guard.check("SELECT * FROM orders", 0, 2)  # 0 = off
        guard.check("SELECT * FROM orders", None, 2)

    def test_per_role_limit(self):
        data = {"roles": {"big": {"tables": "*", "max_scan_rows": 1000},
                          "off": {"tables": "*", "max_scan_rows": 0},
                          "plain": {"tables": "*"}},
                "tokens": [{"name": n, "role": n, "sha256": hash_token(n * 8)}
                           for n in ("big", "off", "plain")]}
        store = TokenStore.from_dict(data)
        big, off, plain = (store.lookup(n * 8) for n in ("big", "off", "plain"))
        self.assertEqual([scan_limit(p, 100) for p in (big, off, plain)], [1000, 0, 100])
        guard = CostGuard(self.backend)
        guard.check("SELECT * FROM orders", scan_limit(big, 100), 2)
        guard.check("SELECT * FROM orders", scan_limit(off, 100), 2)
        self.refused("SELECT * FROM orders", scan_limit(plain, 100), guard)
        for bad in (-1, "10", 1.5):
            data["roles"]["big"]["max_scan_rows"] = bad
            with self.subTest(bad=bad), self.assertRaises(AccessConfigError):
                TokenStore.from_dict(data)

    def test_row_count_cache_refreshes_after_60_s(self):
        db = build(self.tmp / "cache.db")
        clock = Clock()
        guard = CostGuard(SQLiteBackend(db), clock=clock)
        guard.check("SELECT * FROM orders", 500, 2)  # 500 rows: not over 500
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO orders VALUES (501, 1, '2026-01-01', 'OPEN')")
        conn.close()
        clock.now += 59
        guard.check("SELECT * FROM orders", 500, 2)  # the cached count is still 500
        clock.now += 2
        self.assertEqual(self.refused("SELECT * FROM orders", 500, guard), "full scan of orders")

    def test_error_does_not_name_a_forbidden_table(self):
        narrow = policy(["products", "order_totals"])
        for sql in ["SELECT * FROM orders AS o", "SELECT * FROM order_totals",
                    "WITH products AS (SELECT * FROM orders) SELECT * FROM products"]:
            with self.subTest(sql=sql), self.assertRaises(AccessDenied) as ctx:
                CostGuard(self.backend).check(sql, 10, 2, policy=narrow)
            self.assertNotIn("orders", str(ctx.exception))
            self.assertNotIn("order_lines", str(ctx.exception))

    def test_partial_mask_view_is_still_checked(self):
        # A role with a partial mask reads customers through a temporary view
        # and a second handle; the guard must still see the scan of the real table.
        masked = policy(["customers", "orders"], {"customers.name": "last4"})
        msg = self.refused("SELECT name FROM customers", 5, policy=masked)
        self.assertEqual(msg, "full scan of customers")
        CostGuard(self.backend).check("SELECT name FROM customers WHERE customer_id = 2", 5, 2,
                                      policy=masked)


if __name__ == "__main__":
    unittest.main()
