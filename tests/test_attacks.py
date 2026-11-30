"""Attack tests for the table allowlist and the column masks.

Each attack goes two ways: straight to the SQLite backend (no validator,
no server checks), and through the MCP tools with a restricted token.
"""

import asyncio
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mcp import Client  # pip install mcp

from readonly_sql_mcp.access import Principal, _parse_policy
from readonly_sql_mcp.backends import AccessDenied, SQLiteBackend
from readonly_sql_mcp.server import Settings, build_server
from scripts.make_demo_db import CUSTOMERS, REGIONS, build


def policy(tables, masks=None):
    """Build a Policy the same way the access file does."""
    return _parse_policy("test", {"tables": tables, "masks": masks or {}})


# Role 1: may read products, and lists the order_totals view but not its base tables.
NARROW = policy(["products", "order_totals"], {"customers.name": "null"})
# Role 2: may read customers, but names read as NULL.
ALL_TABLES = ["customers", "orders", "order_lines", "products", "order_totals"]
NAMES_NULL = policy(ALL_TABLES, {"customers.name": "null"})
# Role 3: as role 2, and any read of region is refused.
MASKED = policy(["customers", "orders", "order_totals"],
                {"customers.name": "null", "customers.region": "deny"})

ALLOWLIST_ATTACKS = [
    "SELECT * FROM customers",
    "SELECT * FROM CUSTOMERS",
    "SELECT * FROM main.customers",
    'SELECT * FROM "customers"',
    "SELECT * FROM [customers]",
    "SELECT count(*) FROM customers",
    "SELECT 1 FROM customers",
    "SELECT 1 WHERE EXISTS (SELECT 1 FROM customers)",
    "SELECT (SELECT max(order_date) FROM orders)",
    "SELECT sku FROM products WHERE sku IN (SELECT sku FROM order_lines)",
    "SELECT p.sku FROM products p JOIN order_lines l ON l.sku = p.sku",
    "SELECT p.sku FROM products p LEFT JOIN orders o ON 1 = 0",
    "WITH c AS (SELECT * FROM customers) SELECT * FROM c",
    "WITH products AS (SELECT * FROM customers) SELECT * FROM products",
    # A CTE named like a listed view: SQLite reports the CTE name as the view.
    "WITH order_totals AS (SELECT name FROM customers) SELECT * FROM order_totals",
    # A listed view whose base tables are not listed.
    "SELECT customer FROM order_totals",
    "SELECT count(*) FROM order_totals",
    "SELECT sku, description, unit_price FROM products UNION SELECT name, region, 0 FROM customers",
    "SELECT name FROM sqlite_master",
    "SELECT sql FROM sqlite_schema",
    "SELECT * FROM pragma_table_info('customers')",
    "SELECT * FROM temp.sqlite_master",
    "SELECT * FROM dbstat",
]

NULL_MASK_ATTACKS = [  # every one must return no real customer name
    "SELECT name FROM customers",
    "SELECT name AS n, upper(name), lower(name), substr(name, 1, 1), name || '' FROM customers",
    "SELECT hex(name), CAST(name AS BLOB), quote(name), json_object('n', name) FROM customers",
    "SELECT c.* FROM customers c",
    "SELECT * FROM customers",
    "SELECT max(name), min(name), group_concat(name) FROM customers",
    "WITH x(n) AS (SELECT name FROM customers) SELECT n FROM x",
    "SELECT (SELECT name FROM customers LIMIT 1)",
    "SELECT customer FROM order_totals",
    "SELECT * FROM (SELECT name FROM customers) AS t",
    "SELECT name FROM customers UNION ALL SELECT name FROM customers",
    "SELECT o.order_id, c.name FROM orders o JOIN customers c USING (customer_id)",
    "SELECT name FROM customers ORDER BY name",
]

INFERENCE_ATTACKS = [  # the WHERE clause also sees NULL, so the counts give nothing away
    ("SELECT count(*) FROM customers WHERE name = 'Acme Distribution'", 0),
    ("SELECT count(*) FROM customers WHERE name LIKE 'A%'", 0),
    ("SELECT count(*) FROM customers WHERE length(name) > 3", 0),
    ("SELECT sum(CASE WHEN name > 'M' THEN 1 ELSE 0 END) FROM customers", 0),
    ("SELECT count(*) FROM customers WHERE name IS NULL", 8),
    ("SELECT count(DISTINCT name) FROM customers", 0),
]

DENY_MASK_ATTACKS = [  # every one must be refused outright
    "SELECT region FROM customers",
    "SELECT region AS r FROM customers",
    "SELECT * FROM customers",
    "SELECT c.* FROM customers c",
    "SELECT length(region) FROM customers",
    "SELECT count(*) FROM customers WHERE region = 'North'",
    "SELECT customer_id FROM customers ORDER BY region",
    "SELECT customer_id FROM customers GROUP BY region",
    "WITH x AS (SELECT region FROM customers) SELECT 1 FROM x",
    "SELECT (SELECT region FROM customers LIMIT 1)",
    "SELECT 1 WHERE EXISTS (SELECT 1 FROM customers WHERE region LIKE 'N%')",
]


def flat(result):
    return [cell for row in result["rows"] for cell in row]


def leaks_name(result):
    secrets = [n.lower() for n in CUSTOMERS]
    text = json.dumps(result["rows"], default=lambda b: bytes(b).decode("latin-1")).lower()
    return any(s in text for s in secrets)


class BackendAttackTests(unittest.TestCase):
    """The engine-level guard on its own: no validator, no server code."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.backend = SQLiteBackend(build(cls.tmp / "demo.db"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_sql(self, sql, pol):
        return self.backend.run_select(sql, 1000, 5, policy=pol)

    def test_allowlist_attacks_denied(self):
        for sql in ALLOWLIST_ATTACKS:
            with self.subTest(sql=sql):
                with self.assertRaises(Exception) as ctx:
                    self.run_sql(sql, NARROW)
                self.assertFalse(isinstance(ctx.exception, AssertionError))

    def test_allowlist_attacks_also_denied_in_explain(self):
        for sql in ALLOWLIST_ATTACKS:
            with self.subTest(sql=sql):
                with self.assertRaises(Exception):
                    self.backend.explain(sql, 5, policy=NARROW)

    def test_allowed_reads_work(self):
        self.assertEqual(len(self.run_sql("SELECT * FROM products", NARROW)["rows"]), 8)
        self.assertEqual(len(self.run_sql("SELECT * FROM PRODUCTS", NARROW)["rows"]), 8)
        # With the view and its base tables listed, the view works and the mask still holds.
        res = self.run_sql("SELECT customer, total FROM order_totals", NAMES_NULL)
        self.assertEqual(len(res["rows"]), 500)
        self.assertTrue(all(r[0] is None for r in res["rows"]))
        self.assertTrue(all(isinstance(r[1], float) for r in res["rows"]))

    def test_null_mask_cannot_be_bypassed(self):
        for sql in NULL_MASK_ATTACKS:
            with self.subTest(sql=sql):
                res = self.run_sql(sql, NAMES_NULL)
                self.assertTrue(res["rows"], "the query must return rows")
                self.assertFalse(leaks_name(res), res["rows"][:3])

    def test_null_mask_blocks_inference(self):
        for sql, expected in INFERENCE_ATTACKS:
            with self.subTest(sql=sql):
                self.assertEqual(self.run_sql(sql, NAMES_NULL)["rows"], [[expected]])

    def test_deny_mask_cannot_be_bypassed(self):
        for sql in DENY_MASK_ATTACKS:
            with self.subTest(sql=sql):
                with self.assertRaises(AccessDenied):
                    self.run_sql(sql, MASKED)
                with self.assertRaises(AccessDenied):
                    self.backend.explain(sql, 5, policy=MASKED)

    def test_unmasked_columns_still_readable(self):
        res = self.run_sql("SELECT customer_id FROM customers ORDER BY customer_id", MASKED)
        self.assertEqual(flat(res), list(range(1, 9)))

    def test_masked_rowid_alias(self):
        # customer_id is the INTEGER PRIMARY KEY, so rowid, oid and _rowid_ are the same value.
        null_pk = policy(["customers"], {"customers.customer_id": "null"})
        res = self.run_sql("SELECT rowid, oid, _rowid_, customer_id FROM customers", null_pk)
        self.assertTrue(all(v is None for v in flat(res)))
        deny_pk = policy(["customers"], {"customers.customer_id": "deny"})
        for sql in ["SELECT customer_id FROM customers", "SELECT rowid FROM customers",
                    "SELECT _rowid_ FROM customers", "SELECT oid FROM customers"]:
            with self.subTest(sql=sql):
                with self.assertRaises(AccessDenied):
                    self.run_sql(sql, deny_pk)

    def test_case_of_mask_and_table_names_does_not_matter(self):
        upper = policy(["CUSTOMERS"], {"Customers.NAME": "null"})
        res = self.run_sql("SELECT NAME FROM Customers", upper)
        self.assertTrue(all(v is None for v in flat(res)))

    def test_no_policy_keeps_old_behavior(self):
        res = self.backend.run_select("SELECT name FROM customers ORDER BY customer_id", 100, 5)
        self.assertEqual(flat(res), CUSTOMERS)


class ToolAttackTests(unittest.TestCase):
    """The same rules through the MCP tools, with a restricted caller."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db = build(cls.tmp / "demo.db")
        cls.audit_path = cls.tmp / "audit.log"
        settings = Settings(db_url=f"sqlite:///{db}", max_rows=1000, timeout_s=2,
                            audit_path=str(cls.audit_path))
        cls.narrow, _ = build_server(settings, principal=Principal("bot", "narrow", NARROW))
        cls.masked, _ = build_server(settings, principal=Principal("bot2", "masked", MASKED))
        cls.names_null, _ = build_server(settings, principal=Principal("bot3", "names", NAMES_NULL))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, server, name, args=None):
        async def go():
            async with Client(server) as client:
                return await client.call_tool(name, args or {})
        res = asyncio.run(go())
        self.blocks = [getattr(c, "text", "") for c in res.content]
        return res.is_error, " ".join(self.blocks)

    def test_list_tables_shows_only_allowed(self):
        err, _ = self.call(self.narrow, "list_tables")
        self.assertFalse(err)
        self.assertEqual(sorted(self.blocks), ["order_totals", "products"])

    def test_metadata_tools_refuse_other_tables(self):
        for tool, args in [("describe_table", {"table": "customers"}),
                           ("describe_table", {"table": "CUSTOMERS"}),
                           ("describe_table", {"table": "sqlite_schema"}),
                           ("sample_rows", {"table": "customers"}),
                           ("sample_rows", {"table": 'products" UNION SELECT * FROM customers --'}),
                           ("sample_rows", {"table": "products; SELECT * FROM customers"})]:
            with self.subTest(tool=tool, args=args):
                err, text = self.call(self.narrow, tool, args)
                self.assertTrue(err)
                self.assertIn("Access denied", text)

    def test_missing_and_forbidden_tables_look_the_same(self):
        _, forbidden = self.call(self.narrow, "describe_table", {"table": "customers"})
        _, missing = self.call(self.narrow, "describe_table", {"table": "customerz"})
        self.assertEqual(forbidden.replace("customers", "X"), missing.replace("customerz", "X"))

    def test_run_select_and_explain_refuse_other_tables(self):
        for tool in ("run_select", "explain_query"):
            for sql in ALLOWLIST_ATTACKS:
                with self.subTest(tool=tool, sql=sql):
                    err, text = self.call(self.narrow, tool, {"sql": sql})
                    self.assertTrue(err)
                    self.assertNotIn("Acme", text)

    def test_masks_through_tools(self):
        for sql in NULL_MASK_ATTACKS:
            with self.subTest(sql=sql):
                err, text = self.call(self.names_null, "run_select", {"sql": sql})
                self.assertFalse(err, text)
                self.assertFalse(any(n.lower() in text.lower() for n in CUSTOMERS), text[:200])
        for sql in DENY_MASK_ATTACKS:
            with self.subTest(sql=sql):
                err, text = self.call(self.masked, "run_select", {"sql": sql})
                self.assertTrue(err)
                self.assertIn("Access denied", text)
                self.assertFalse(any(r in text for r in REGIONS))

    def test_sample_rows_and_describe_show_masks(self):
        err, text = self.call(self.names_null, "sample_rows", {"table": "order_totals", "n": 3})
        self.assertFalse(err, text)
        rows = json.loads(text)["rows"]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r[1] is None for r in rows))  # customer column
        self.call(self.masked, "describe_table", {"table": "customers"})
        cols = {c["column"]: c.get("mask") for c in map(json.loads, self.blocks)}
        self.assertEqual(cols, {"customer_id": None, "name": "null", "region": "deny"})

    def test_denials_are_audited(self):
        self.call(self.narrow, "run_select", {"sql": "SELECT * FROM customers"})
        events = [json.loads(line) for line in self.audit_path.read_text().splitlines()]
        denied = [e for e in events if e.get("outcome") == "denied"]
        self.assertTrue(denied)
        self.assertEqual(denied[-1]["token"], "bot")
        self.assertEqual(denied[-1]["role"], "narrow")


if __name__ == "__main__":
    unittest.main()
