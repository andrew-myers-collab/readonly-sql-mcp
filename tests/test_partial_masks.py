"""Round 1.2: partial masks last4, first1 and hash. Straight to the SQLite
backend, so the validator is skipped. Standard library only."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp.access import AccessConfigError, TokenStore, _parse_policy
from readonly_sql_mcp.backends import AccessDenied, BackendError, SQLiteBackend
from scripts.make_demo_db import CUSTOMERS, REGIONS, build

ALL_TABLES = ["customers", "orders", "order_lines", "products", "order_totals"]


def policy(masks, tables=ALL_TABLES):
    return _parse_policy("test", {"tables": tables, "masks": masks})


LAST4 = policy({"customers.name": "last4"})
FIRST1 = policy({"customers.name": "first1"})
HASH = policy({"customers.name": "hash", "products.description": "hash"})
# Partial, null and deny masks on one table.
MIXED = policy({"customers.name": "last4", "customers.region": "deny",
                "products.description": "null"})

# Each must return no full customer name: it is refused or shows a masked value only.
BYPASS_ATTEMPTS = [
    "SELECT name FROM customers",
    "SELECT name AS n, upper(name), name || '' , substr(name, 1) FROM customers",
    "SELECT hex(name), CAST(name AS BLOB), quote(name), json_object('n', name) FROM customers",
    "SELECT c.* FROM customers c",
    "SELECT * FROM customers",
    "SELECT n FROM (SELECT name AS n FROM customers)",
    "WITH x(n) AS (SELECT name FROM customers) SELECT n FROM x",
    "SELECT group_concat(name) FROM customers",
    "SELECT name FROM main.customers",                    # the raw table, by schema name
    'SELECT "name" FROM "main"."customers"',
    "WITH customers AS (SELECT name FROM main.customers) SELECT * FROM customers",
    "SELECT customer FROM order_totals",                  # a view in the file reads the raw column
    "SELECT * FROM order_totals",
    "SELECT sql FROM temp.sqlite_master",                 # would show the random handle name
    "SELECT sql FROM sqlite_temp_master",
    "SELECT * FROM pragma_database_list",
    "SELECT rowid, name FROM customers",
    "SELECT o.order_id, c.name FROM orders o JOIN customers c USING (customer_id)",
]

FILTER_ATTACKS = [
    "SELECT customer_id FROM customers WHERE name LIKE 'A%'",
    "SELECT customer_id FROM customers WHERE \"name\" = 'Acme Distribution'",
    "SELECT customer_id FROM customers ORDER BY name",
    "SELECT count(*) FROM customers GROUP BY name",
    "SELECT count(*) FROM customers GROUP BY customer_id HAVING max(name) > 'M'",
    "SELECT o.order_id FROM orders o JOIN customers c ON c.name = o.status",
    "SELECT 1 WHERE EXISTS (SELECT 1 FROM customers WHERE name > 'M')",
]


class PartialMaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.backend = SQLiteBackend(build(cls.tmp / "demo.db"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def rows(self, sql, pol):
        return self.backend.run_select(sql, 1000, 5, policy=pol)["rows"]

    def names(self, pol):
        return [r[0] for r in self.rows("SELECT name FROM customers ORDER BY customer_id", pol)]

    def test_last4_and_first1_on_text(self):
        self.assertEqual(self.names(LAST4), ["****" + n[-4:] for n in CUSTOMERS])
        self.assertEqual(self.names(FIRST1), [n[0] + "***" for n in CUSTOMERS])
        res = self.rows("SELECT customer_id, name, region FROM customers ORDER BY customer_id",
                        LAST4)
        self.assertEqual([r[0] for r in res], list(range(1, 9)))  # other columns unchanged
        self.assertTrue(all(r[2] in REGIONS for r in res))

    def test_hash_is_stable(self):
        expected = [hashlib.sha256(n.encode()).hexdigest()[:12] for n in CUSTOMERS]
        self.assertEqual(self.names(HASH), expected)
        self.assertEqual(self.names(HASH), expected)  # a new connection gives the same value
        self.assertTrue(all(len(h) == 12 for h in expected))

    def test_filter_on_masked_column_refused(self):
        for sql in FILTER_ATTACKS:
            for pol in (LAST4, HASH):
                with self.subTest(sql=sql, pol=pol.masks), self.assertRaises(AccessDenied):
                    self.rows(sql, pol)
        # A filter on another column still works.
        self.assertEqual(self.rows("SELECT name FROM customers WHERE customer_id = 1", LAST4),
                         [["****tion"]])

    def test_alias_and_view_bypass_fail(self):
        for pol in (LAST4, FIRST1, HASH, MIXED):
            for sql in BYPASS_ATTEMPTS:
                with self.subTest(sql=sql, pol=pol.masks):
                    try:
                        rows = self.rows(sql, pol)
                    except (AccessDenied, BackendError):
                        continue  # refused: no value shown
                    text = json.dumps(rows, default=lambda b: bytes(b).decode("latin-1")).lower()
                    self.assertFalse(any(n.lower() in text for n in CUSTOMERS), text[:200])
                    self.assertFalse(any(n.encode().hex() in text for n in CUSTOMERS))  # hex(name)

    def test_explain_hides_the_handle_and_is_guarded(self):
        plan = self.backend.explain("SELECT name FROM customers", 5, policy=LAST4)
        self.assertEqual([step["detail"] for step in plan], ["SCAN customers"])
        with self.assertRaises(AccessDenied):
            self.backend.explain("SELECT name FROM main.customers", 5, policy=LAST4)

    def test_bad_mask_name_stops_startup(self):
        for bad in ["last5", "LAST4", "sha256", "", None]:
            data = {"roles": {"r": {"tables": "*", "masks": {"customers.name": bad}}},
                    "tokens": [{"name": "t", "role": "r", "sha256": "a" * 64}]}
            with self.subTest(bad=bad), self.assertRaises(AccessConfigError):
                TokenStore.from_dict(data)
        for good in ["null", "deny", "last4", "first1", "hash"]:
            self.assertEqual(policy({"customers.name": good}).masks, {("customers", "name"): good})

    def test_null_and_deny_unchanged(self):
        # On the same table as a partial mask, deny still refuses and null still reads NULL.
        for sql in ["SELECT region FROM customers", "SELECT * FROM customers",
                    "SELECT customer_id FROM customers WHERE region = 'North'"]:
            with self.subTest(sql=sql), self.assertRaises(AccessDenied):
                self.rows(sql, MIXED)
        self.assertEqual(self.rows("SELECT customer_id, name FROM customers WHERE customer_id = 1",
                                   MIXED), [[1, "****tion"]])
        self.assertEqual({r[0] for r in self.rows("SELECT description FROM products", MIXED)},
                         {None})
        self.assertEqual(self.rows("SELECT count(*) FROM products WHERE description LIKE 'D%'",
                                   MIXED), [[0]])
        # Without partial masks the old null and deny rules are as before.
        old = policy({"customers.name": "null", "customers.region": "deny"})
        self.assertEqual(set(self.names(old)), {None})
        self.assertEqual(self.rows("SELECT count(*) FROM customers WHERE name LIKE 'A%'", old), [[0]])
        with self.assertRaises(AccessDenied):
            self.rows("SELECT region FROM customers", old)
        # And the views of the file still work for a role without partial masks.
        self.assertEqual(len(self.rows("SELECT customer FROM order_totals", old)), 500)

    def test_mask_on_a_table_outside_the_role(self):
        narrow = policy({"customers.name": "last4"}, tables=["products"])
        for sql in ["SELECT name FROM customers", "SELECT name FROM main.customers"]:
            with self.subTest(sql=sql), self.assertRaises(AccessDenied):
                self.rows(sql, narrow)
        self.assertEqual(len(self.rows("SELECT * FROM products", narrow)), 8)


if __name__ == "__main__":
    unittest.main()
