"""Round 2 through the MCP tools: count_rows (2.4), and the wiring of the
cost guard (2.2) and the shared rate limits (2.1). Needs the mcp package."""

import asyncio
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mcp import Client  # pip install mcp

from readonly_sql_mcp.access import FULL_ACCESS, Principal, _parse_policy
from readonly_sql_mcp.server import Settings, build_server
from scripts.make_demo_db import build


def policy(tables, masks=None):
    return _parse_policy("test", {"tables": tables, "masks": masks or {}})


class Round2ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.db = build(cls.tmp / "demo.db")
        cls.settings = Settings(db_url=f"sqlite:///{cls.db}", max_rows=50, timeout_s=2,
                                audit_path=str(cls.tmp / "audit.log"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, server, tool, args):
        async def go():
            async with Client(server) as client:
                return await client.call_tool(tool, args)
        res = asyncio.run(go())
        text = " ".join(getattr(c, "text", "") for c in res.content)
        return res.is_error, (text if res.is_error else json.loads(text))

    def server(self, who=None, **settings):
        s = Settings(**{**self.settings.__dict__, **settings})
        return build_server(s, principal=who or Principal("local", "full", FULL_ACCESS))[0]

    def direct(self, sql, *params):
        with sqlite3.connect(self.db) as conn:
            value = conn.execute(sql, params).fetchone()[0]
        conn.close()
        return value

    # ------------------------------------------------------------- 2.4 count_rows

    def test_count(self):
        err, res = self.call(self.server(), "count_rows", {"table": "ORDERS"})
        self.assertFalse(err, res)
        self.assertEqual(res, {"count": 500})

    def test_filter(self):
        srv = self.server()
        err, res = self.call(srv, "count_rows", {"table": "orders",
                                                 "where_equals": {"Status": "SHIPPED"}})
        self.assertFalse(err, res)
        self.assertEqual(res["count"],
                         self.direct("SELECT count(*) FROM orders WHERE status = 'SHIPPED'"))
        _, res = self.call(srv, "count_rows", {"table": "orders", "where_equals": {
            "status": "OPEN", "customer_id": 3}})
        self.assertEqual(res["count"], self.direct(
            "SELECT count(*) FROM orders WHERE status = 'OPEN' AND customer_id = 3"))
        # A value is a bound parameter, never SQL.
        _, res = self.call(srv, "count_rows", {"table": "orders",
                                               "where_equals": {"status": "x' OR '1'='1"}})
        self.assertEqual(res["count"], 0)
        _, res = self.call(srv, "count_rows", {"table": "orders",
                                               "where_equals": {"status": None}})
        self.assertEqual(res["count"], 0)

    def test_masked_column_filter_refused(self):
        for mask in ("null", "deny", "last4", "hash"):
            who = Principal("bot", "masked", policy(["customers"], {"customers.name": mask}))
            with self.subTest(mask=mask):
                err, text = self.call(self.server(who), "count_rows", {
                    "table": "customers", "where_equals": {"name": "Acme Distribution"}})
                self.assertTrue(err)
                self.assertIn("Access denied: a masked column cannot be used", text)
        # An unmasked column of the same table still works.
        who = Principal("bot", "masked", policy(["customers"], {"customers.name": "last4"}))
        err, res = self.call(self.server(who), "count_rows", {
            "table": "customers", "where_equals": {"customer_id": 2}})
        self.assertEqual((err, res), (False, {"count": 1}))

    def test_unknown_table_error_equals_forbidden_table_error(self):
        srv = self.server(Principal("bot", "narrow", policy(["products"])))
        _, forbidden = self.call(srv, "count_rows", {"table": "customers"})
        _, unknown = self.call(srv, "count_rows", {"table": "nosuchtbl"})
        self.assertIn("Access denied", forbidden)
        self.assertEqual(forbidden.replace("customers", "T"), unknown.replace("nosuchtbl", "T"))

    def test_count_rows_attacks(self):
        srv = self.server(Principal("bot", "narrow", policy(["orders"])))
        for args in [{"table": "orders; DROP TABLE orders"},
                     {"table": 'orders" UNION SELECT name FROM customers --'},
                     {"table": "orders", "where_equals": {'status" = "x" OR 1=1 --': 1}},
                     {"table": "orders", "where_equals": {"status": ["OPEN", "SHIPPED"]}},
                     {"table": "orders", "where_equals": {"status": {"op": ">"}}}]:
            with self.subTest(args=args):
                err, text = self.call(srv, "count_rows", args)
                self.assertTrue(err, text)
                self.assertRegex(text, "Access denied|Query rejected")

    # ---------------------------------------------- 2.2 cost guard through the tools

    def test_cost_guard_through_tools(self):
        srv = self.server(max_scan_rows=100)
        err, text = self.call(srv, "run_select", {"sql": "SELECT * FROM orders o"})
        self.assertTrue(err)
        self.assertIn("Query rejected: full scan of orders", text)
        err, res = self.call(srv, "run_select", {"sql": "SELECT * FROM orders WHERE order_id = 5"})
        self.assertFalse(err, res)
        err, text = self.call(srv, "count_rows", {"table": "orders"})
        self.assertIn("Query rejected: full scan of orders", text)
        err, res = self.call(srv, "count_rows", {"table": "customers"})
        self.assertEqual((err, res), (False, {"count": 8}))
        # A role limit wins over SQLMCP_MAX_SCAN_ROWS; 0 turns the guard off for the role.
        who = Principal("wide", "full", FULL_ACCESS, max_scan_rows=0)
        err, res = self.call(self.server(who, max_scan_rows=100), "run_select",
                             {"sql": "SELECT * FROM orders o"})
        self.assertFalse(err, res)

    # ------------------------------------------ 2.1 shared rate limits through the tools

    def test_shared_rate_state_across_servers(self):
        who = Principal("bot", "full", FULL_ACCESS, rate_per_minute=1)
        sql = {"sql": "SELECT 1"}
        # Off (the default): each server counts on its own.
        a, b = self.server(who), self.server(who)
        self.assertEqual([self.call(a, "run_select", sql)[0], self.call(b, "run_select", sql)[0]],
                         [False, False])
        # On: the two servers share one budget.
        state = str(self.tmp / "rate.db")
        a, b = self.server(who, rate_state=state), self.server(who, rate_state=state)
        self.assertFalse(self.call(a, "run_select", sql)[0])
        err, text = self.call(b, "run_select", sql)
        self.assertTrue(err)
        self.assertIn("Rate limit: more than 1 calls per minute", text)

    def test_corrupt_rate_state_refuses_calls(self):
        state = self.tmp / "bad-rate.db"
        who = Principal("bot", "full", FULL_ACCESS, rate_per_minute=5)
        srv = self.server(who, rate_state=str(state))
        for extra in ("-wal", "-shm"):
            Path(str(state) + extra).unlink(missing_ok=True)
        state.write_bytes(b"garbage" * 1000)
        err, text = self.call(srv, "run_select", {"sql": "SELECT 1"})
        self.assertTrue(err)
        self.assertIn("Rate limit: the shared rate state cannot be read", text)


if __name__ == "__main__":
    unittest.main()
