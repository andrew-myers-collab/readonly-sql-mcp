"""End to end: the MCP tools, the audit log, and bearer auth over real HTTP."""

import asyncio
import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn  # installed with mcp
from mcp import Client  # pip install mcp

from readonly_sql_mcp.server import Settings, build_http_app, build_server
from scripts.make_demo_db import build

TOKEN = "test-token-0123456789abcdef"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "test", "version": "0"}}}


def text_of(result):
    return " ".join(getattr(c, "text", "") for c in result.content)


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db = build(cls.tmp / "demo.db")
        cls.audit_path = cls.tmp / "audit.log"
        cls.settings = Settings(db_url=f"sqlite:///{db}", token=TOKEN, max_rows=50,
                                timeout_s=1.0, audit_path=str(cls.audit_path))
        cls.mcp, _ = build_server(cls.settings)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, name, args=None):
        async def go():
            async with Client(self.mcp) as client:
                return await client.call_tool(name, args or {})
        return asyncio.run(go())

    def test_tools_listed(self):
        async def go():
            async with Client(self.mcp) as client:
                return await client.list_tools()
        names = sorted(t.name for t in asyncio.run(go()).tools)
        self.assertEqual(names, ["count_rows", "describe_table", "explain_query", "list_tables",
                                 "run_select", "sample_rows"])

    def test_happy_path(self):
        res = self.call("list_tables")
        self.assertFalse(res.is_error)
        self.assertIn("orders", text_of(res))
        res = self.call("describe_table", {"table": "products"})
        self.assertIn("unit_price", text_of(res))
        res = self.call("run_select", {"sql": "SELECT count(*) AS n FROM orders"})
        self.assertFalse(res.is_error)
        self.assertEqual(json.loads(text_of(res))["rows"], [[500]])

    def test_row_limit_through_tool(self):
        res = self.call("run_select", {"sql": "SELECT * FROM order_lines"})
        self.assertEqual(len(json.loads(text_of(res))["rows"]), 50)
        self.assertTrue(json.loads(text_of(res))["truncated"])

    def test_timeout_through_tool(self):
        res = self.call("run_select", {"sql": "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL "
                                              "SELECT x + 1 FROM c) SELECT count(*) FROM c"})
        self.assertTrue(res.is_error)
        self.assertIn("timed out", text_of(res))

    def test_attacks_rejected_and_audited(self):
        attacks = ["SELECT 1; DROP TABLE orders", "SELECT 1 /* x */",
                   "WITH x AS (SELECT 1) DELETE FROM orders", "PRAGMA query_only = OFF",
                   "ATTACH 'evil.db' AS evil"]
        for sql in attacks:
            with self.subTest(sql=sql):
                res = self.call("run_select", {"sql": sql})
                self.assertTrue(res.is_error)
                self.assertIn("rejected", text_of(res))
        res = self.call("run_select", {"sql": "SELECT count(*) FROM orders"})
        self.assertEqual(json.loads(text_of(res))["rows"], [[500]])  # nothing deleted

        events = [json.loads(line) for line in self.audit_path.read_text().splitlines()]
        rejected = [e for e in events if e.get("outcome") == "rejected"]
        self.assertGreaterEqual(len(rejected), len(attacks))
        self.assertIn("sql", rejected[0])
        self.assertNotIn(TOKEN, self.audit_path.read_text())


class HttpAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db = build(cls.tmp / "demo.db")
        cls.audit_path = cls.tmp / "audit.log"
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        settings = Settings(db_url=f"sqlite:///{db}", token=TOKEN, port=port,
                            audit_path=str(cls.audit_path))
        cls.url = f"http://127.0.0.1:{port}/mcp"
        cls.server = uvicorn.Server(uvicorn.Config(build_http_app(settings), host="127.0.0.1",
                                                   port=port, log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(100):
            if cls.server.started:
                break
            time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(5)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, headers):
        base = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
        req = urllib.request.Request(self.url, data=json.dumps(INIT).encode(),
                                     headers={**base, **headers}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode()

    def test_missing_token(self):
        self.assertEqual(self.post({})[0], 401)

    def test_wrong_token(self):
        self.assertEqual(self.post({"authorization": "Bearer wrong-token"})[0], 401)

    def test_wrong_scheme(self):
        self.assertEqual(self.post({"authorization": f"Basic {TOKEN}"})[0], 401)

    def test_right_token(self):
        status, body = self.post({"authorization": f"Bearer {TOKEN}"})
        self.assertEqual(status, 200, body)
        self.assertIn("readonly-sql", body)

    def test_auth_failures_audited(self):
        self.post({"authorization": "Bearer nope"})
        self.assertIn("auth_failed", self.audit_path.read_text())

    def test_short_token_refused_at_start(self):
        with self.assertRaises(SystemExit):
            build_http_app(Settings(token="short"))


if __name__ == "__main__":
    unittest.main()
