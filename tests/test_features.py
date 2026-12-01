"""Access file, rate limits, pagination, explain_query, sample_rows, the
schema resource, audit rotation, the audit summary CLI, and roles over HTTP."""

import asyncio
import contextlib
import io
import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import httpx2  # installed with mcp
import uvicorn  # installed with mcp
from mcp import Client  # pip install mcp
from mcp.client.streamable_http import streamable_http_client

from readonly_sql_mcp import audit_summary
from readonly_sql_mcp.access import (FULL_ACCESS, AccessConfigError, Principal, RateLimiter, TokenStore,
                                     hash_token)
from readonly_sql_mcp.server import AuditLog, CursorCodec, Settings, build_http_app, build_server
from readonly_sql_mcp.validator import QueryRejected
from scripts.make_demo_db import CUSTOMERS, build

HERE = Path(__file__).resolve().parent.parent
TOKENS = {"admin": "admin-token-0123456789abcdef", "analyst": "analyst-token-0123456789abcd",
          "catalog": "catalog-token-0123456789abcd", "limited": "limited-token-0123456789abcd"}
ROLE_OF = {"admin": "admin", "analyst": "analyst", "catalog": "catalog", "limited": "catalog"}


def access_dict(rates=None):
    rates = rates or {}
    return {
        "roles": {
            "admin": {"tables": "*"},
            "analyst": {"tables": ["customers", "orders", "order_lines", "products", "order_totals"],
                        "masks": {"customers.name": "null"}},
            "catalog": {"tables": ["products"], "masks": {"products.unit_price": "deny"},
                        "rate_per_minute": 100},
        },
        "tokens": [{"name": f"{n}-tok", "role": ROLE_OF[n], "sha256": hash_token(t),
                    **({"rate_per_minute": rates[n]} if n in rates else {})}
                   for n, t in TOKENS.items()],
    }


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class AccessFileTests(unittest.TestCase):
    def test_example_file_loads(self):
        store = TokenStore.from_file(HERE / "config" / "access.example.json")
        roles = sorted(p.role for p in store.principals())  # one token per role
        self.assertEqual(roles, ["admin", "analyst", "catalog"])
        widget = next(p for p in store.principals() if p.name == "price-widget")
        self.assertEqual(widget.rate_per_minute, 5)  # token value beats role value

    def test_lookup_by_hash(self):
        store = TokenStore.from_dict(access_dict())
        self.assertEqual(store.lookup(TOKENS["analyst"]).role, "analyst")
        self.assertIsNone(store.lookup("analyst-token-0123456789abcX"))
        self.assertIsNone(store.lookup(hash_token(TOKENS["analyst"])))  # the hash is not a token
        self.assertEqual(store.lookup(TOKENS["catalog"]).rate_per_minute, 100)

    def test_file_never_holds_plain_tokens(self):
        text = json.dumps(access_dict())
        for token in TOKENS.values():
            self.assertNotIn(token, text)

    def test_bad_files_refused(self):
        good = access_dict()
        cases = {
            "unknown role": lambda d: d["tokens"][0].update(role="root"),
            "short hash": lambda d: d["tokens"][0].update(sha256="abc"),
            "plain token in hash field": lambda d: d["tokens"][0].update(sha256=TOKENS["admin"]),
            "repeated name": lambda d: d["tokens"][1].update(name=d["tokens"][0]["name"]),
            "repeated hash": lambda d: d["tokens"][1].update(sha256=d["tokens"][0]["sha256"]),
            "bad mask action": lambda d: d["roles"]["analyst"]["masks"].update({"a.b": "last5"}),
            "bad mask key": lambda d: d["roles"]["analyst"]["masks"].update({"name": "null"}),
            "tables not a list": lambda d: d["roles"]["admin"].update(tables="orders"),
            "negative rate": lambda d: d["tokens"][0].update(rate_per_minute=-1),
            "no tokens": lambda d: d.update(tokens=[]),
        }
        for label, change in cases.items():
            with self.subTest(label):
                data = json.loads(json.dumps(good))
                change(data)
                with self.assertRaises(AccessConfigError):
                    TokenStore.from_dict(data)

    def test_token_cli_prints_matching_hash(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            from readonly_sql_mcp.access import main
            main(["new", "--name", "x", "--role", "analyst"])
        lines = out.getvalue().splitlines()
        token = lines[0].rsplit(" ", 1)[1]
        entry = json.loads(lines[-1])
        self.assertEqual(entry["sha256"], hash_token(token))
        self.assertGreaterEqual(len(token), 32)


class RateLimitTests(unittest.TestCase):
    def test_window(self):
        clock = FakeClock()
        limiter = RateLimiter(clock)
        a = Principal("a", "r", None, rate_per_minute=3)
        b = Principal("b", "r", None, rate_per_minute=3)
        self.assertEqual([limiter.allow(a) for _ in range(4)], [True, True, True, False])
        self.assertTrue(limiter.allow(b))  # each token has its own budget
        clock.now += 59.9
        self.assertFalse(limiter.allow(a))
        clock.now += 0.2
        self.assertTrue(limiter.allow(a))

    def test_zero_means_unlimited(self):
        limiter = RateLimiter(FakeClock())
        p = Principal("p", "r", None, rate_per_minute=0)
        self.assertTrue(all(limiter.allow(p) for _ in range(1000)))


class ToolFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.db = build(cls.tmp / "demo.db")
        cls.audit_path = cls.tmp / "audit.log"
        cls.settings = Settings(db_url=f"sqlite:///{cls.db}", max_rows=100, timeout_s=1.0,
                                audit_path=str(cls.audit_path))
        cls.mcp, _ = build_server(cls.settings)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, name, args=None, server=None):
        async def go():
            async with Client(server or self.mcp) as client:
                return await client.call_tool(name, args or {})
        res = asyncio.run(go())
        text = " ".join(getattr(c, "text", "") for c in res.content)
        return res.is_error, (text if res.is_error else json.loads(text))

    def test_pagination_walks_every_row_once(self):
        sql = "SELECT order_id, line_no FROM order_lines ORDER BY order_id, line_no"
        rows, cursor, pages = [], None, 0
        while True:
            err, res = self.call("run_select", {"sql": sql, **({"cursor": cursor} if cursor else {})})
            self.assertFalse(err, res)
            rows += res["rows"]
            pages += 1
            cursor = res["next_cursor"]
            self.assertEqual(res["truncated"], cursor is not None)
            if not cursor:
                break
        full = self.mcp_backend_all(sql)
        self.assertEqual(rows, full)
        self.assertEqual(pages, -(-len(full) // 100))

    def mcp_backend_all(self, sql):
        from readonly_sql_mcp.backends import SQLiteBackend
        return SQLiteBackend(self.db).run_select(sql, 10_000, 5)["rows"]

    def test_small_result_has_no_cursor(self):
        err, res = self.call("run_select", {"sql": "SELECT * FROM customers"})
        self.assertIsNone(res["next_cursor"])
        self.assertFalse(res["truncated"])

    def test_bad_cursors_rejected(self):
        sql = "SELECT * FROM order_lines"
        _, first = self.call("run_select", {"sql": sql})
        good = first["next_cursor"]
        body, mac = good.split(".")
        for label, cursor, query in [
                ("other sql", good, "SELECT * FROM orders"),
                ("tampered mac", body + "." + "0" * 32, sql),
                ("garbage", "not-a-cursor", sql),
                ("forged offset", CursorCodec().encode(sql, Principal("local", "full", None), 5), sql)]:
            with self.subTest(label):
                err, text = self.call("run_select", {"sql": query, "cursor": cursor})
                self.assertTrue(err)
                self.assertIn("invalid cursor", text)

    def test_cursor_bound_to_token(self):
        codec = CursorCodec()
        sql = "SELECT 1"
        cursor = codec.encode(sql, Principal("alice", "r", None), 200)
        self.assertEqual(codec.decode(cursor, sql, Principal("alice", "r", None)), 200)
        with self.assertRaises(QueryRejected):
            codec.decode(cursor, sql, Principal("bob", "r", None))

    def test_explain_returns_plan_without_running(self):
        err, res = self.call("explain_query", {"sql": "SELECT * FROM orders WHERE order_id = 7"})
        self.assertFalse(err, res)
        self.assertTrue(any("orders" in step["detail"] for step in res["plan"]))
        # This query never ends when run (timeout is 1 s); explain returns at once.
        start = time.monotonic()
        err, res = self.call("explain_query", {"sql": (
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c")})
        self.assertFalse(err, res)
        self.assertLess(time.monotonic() - start, 0.9)

    def test_explain_uses_validator(self):
        for sql in ["DELETE FROM orders", "SELECT 1; DROP TABLE orders",
                    "EXPLAIN SELECT 1", "SELECT 1 /* x */"]:
            with self.subTest(sql=sql):
                err, text = self.call("explain_query", {"sql": sql})
                self.assertTrue(err)
                self.assertIn("rejected", text)

    def test_sample_rows(self):
        err, res = self.call("sample_rows", {"table": "products", "n": 3})
        self.assertFalse(err, res)
        self.assertEqual(len(res["rows"]), 3)
        self.assertEqual(res["columns"], ["sku", "description", "unit_price"])
        _, res = self.call("sample_rows", {"table": "ORDER_LINES", "n": 1000})
        self.assertEqual(len(res["rows"]), 20)  # capped
        _, res = self.call("sample_rows", {"table": "orders", "n": 0})
        self.assertEqual(len(res["rows"]), 1)

    def test_schema_summary_resource(self):
        analyst = TokenStore.from_dict(access_dict()).lookup(TOKENS["analyst"])
        catalog = TokenStore.from_dict(access_dict()).lookup(TOKENS["catalog"])

        def read(principal):
            server, _ = build_server(self.settings, principal=principal)

            async def go():
                async with Client(server) as client:
                    listed = await client.list_resources()
                    res = await client.read_resource("schema://summary")
                    return listed, json.loads(res.contents[0].text)
            return asyncio.run(go())

        listed, summary = read(analyst)
        self.assertIn("schema://summary", [str(r.uri) for r in listed.resources])
        self.assertEqual(summary["role"], "analyst")
        self.assertEqual(len(summary["tables"]), 5)
        customers = next(t for t in summary["tables"] if t["table"] == "customers")
        self.assertIn({"column": "name", "type": "TEXT", "mask": "null"}, customers["columns"])
        _, summary = read(catalog)
        self.assertEqual([t["table"] for t in summary["tables"]], ["products"])

    def test_rate_limit_through_tool(self):
        clock = FakeClock()
        server, _ = build_server(self.settings, principal=Principal("slow", "full", FULL_ACCESS, 2),
                                 limiter=RateLimiter(clock))
        results = [self.call("run_select", {"sql": "SELECT 1"}, server=server)[0] for _ in range(3)]
        self.assertEqual(results, [False, False, True])
        err, text = self.call("run_select", {"sql": "SELECT 1"}, server=server)
        self.assertIn("Rate limit", text)
        clock.now += 61
        self.assertFalse(self.call("run_select", {"sql": "SELECT 1"}, server=server)[0])
        events = [json.loads(x) for x in self.audit_path.read_text().splitlines()]
        self.assertTrue(any(e.get("outcome") == "rate_limited" and e["token"] == "slow"
                            for e in events))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rotation_keeps_n_backups(self):
        path = self.tmp / "audit.log"
        log = AuditLog(path, max_bytes=400, backups=2)
        for i in range(60):
            log.write(event="tool", tool="run_select", outcome="ok", ms=i, token="t", n=i)
        log.close()
        names = sorted(p.name for p in self.tmp.iterdir())
        self.assertEqual(names, ["audit.log", "audit.log.1", "audit.log.2"])
        self.assertTrue(all(p.stat().st_size <= 400 for p in self.tmp.iterdir()))
        # The summary reads the old files first, so the events stay in order.
        summary = audit_summary.summarize(path)
        self.assertEqual(len(summary["files"]), 3)
        seen = [json.loads(line)["n"] for f in summary["files"]
                for line in Path(f).read_text().splitlines()]
        self.assertEqual(seen, sorted(seen))
        self.assertEqual(seen[-1], 59)

    def test_summary_counts(self):
        path = self.tmp / "audit.log"
        lines = [
            {"ts": "t1", "event": "tool", "tool": "run_select", "outcome": "ok", "ms": 10, "token": "a"},
            {"ts": "t2", "event": "tool", "tool": "run_select", "outcome": "ok", "ms": 30, "token": "a"},
            {"ts": "t3", "event": "tool", "tool": "run_select", "outcome": "denied", "ms": 2,
             "token": "b", "error": "Access denied: x"},
            {"ts": "t4", "event": "tool", "tool": "list_tables", "outcome": "rate_limited", "ms": 0,
             "token": "b", "error": "Rate limit: y"},
            {"ts": "t5", "event": "auth_failed", "client": "10.0.0.9", "path": "/mcp"},
        ]
        path.write_text("\n".join(map(json.dumps, lines)) + "\nnot json\n", encoding="utf-8")
        s = audit_summary.summarize(path)
        self.assertEqual(s["events"], 5)
        self.assertEqual(s["unreadable_lines"], 1)
        self.assertEqual(s["outcomes"], {"ok": 2, "denied": 1, "rate_limited": 1})
        self.assertEqual(s["tools"]["run_select"], {"calls": 3, "p50_ms": 10, "p95_ms": 30})
        self.assertEqual(s["tokens"]["b"], {"denied": 1, "rate_limited": 1})
        self.assertEqual(s["auth_failures_by_client"], {"10.0.0.9": 1})
        self.assertEqual((s["first"], s["last"]), ("t1", "t5"))

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            audit_summary.main([str(path)])
        self.assertIn("tool calls: 4", out.getvalue())
        self.assertIn("Access denied: x", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            audit_summary.main([str(path), "--json"])
        self.assertEqual(json.loads(out.getvalue())["auth_failures"], 1)

    def test_summary_missing_file(self):
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(io.StringIO()):
            audit_summary.main([str(self.tmp / "nope.log")])
        self.assertEqual(ctx.exception.code, 1)


class HttpRoleTests(unittest.TestCase):
    """Several tokens, each with its own role, over real HTTP."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db = build(cls.tmp / "demo.db")
        access = cls.tmp / "access.json"
        access.write_text(json.dumps(access_dict(rates={"limited": 3})), encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        settings = Settings(db_url=f"sqlite:///{db}", access_file=str(access), port=port,
                            audit_path=str(cls.tmp / "audit.log"))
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

    def calls(self, token, *calls):
        async def go():
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
                async with Client(streamable_http_client(self.url, http_client=http)) as c:
                    out = []
                    for name, args in calls:
                        res = await c.call_tool(name, args)
                        out.append((res.is_error, [getattr(b, "text", "") for b in res.content]))
                    return out
        return asyncio.run(go())

    def test_each_token_gets_its_role(self):
        sql = {"sql": "SELECT name FROM customers ORDER BY customer_id"}
        (_, admin_tables), (_, admin_rows) = self.calls(
            TOKENS["admin"], ("list_tables", {}), ("run_select", sql))
        self.assertEqual(len(admin_tables), 5)
        self.assertEqual([r[0] for r in json.loads(admin_rows[0])["rows"]], CUSTOMERS)

        (_, rows), = self.calls(TOKENS["analyst"], ("run_select", sql))
        self.assertEqual([r[0] for r in json.loads(rows[0])["rows"]], [None] * 8)

        (_, tables), (err, text) = self.calls(TOKENS["catalog"], ("list_tables", {}),
                                              ("run_select", sql))
        self.assertEqual(tables, ["products"])
        self.assertTrue(err)
        self.assertIn("Access denied", text[0])

    def test_rate_limit_per_token_over_http(self):
        results = self.calls(TOKENS["limited"], *[("list_tables", {})] * 5)
        self.assertEqual([err for err, _ in results], [False, False, False, True, True])
        self.assertIn("Rate limit", results[-1][1][0])
        # Another token is not slowed down by the first one.
        results = self.calls(TOKENS["admin"], *[("list_tables", {})] * 5)
        self.assertEqual([err for err, _ in results], [False] * 5)

    def test_unknown_token_refused(self):
        with self.assertRaises(Exception):
            self.calls("unknown-token-0123456789abcdef", ("list_tables", {}))


if __name__ == "__main__":
    unittest.main()
