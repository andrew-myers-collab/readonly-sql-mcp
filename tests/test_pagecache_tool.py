"""Round 1.3 through the run_select tool: stable pages from a snapshot."""

import asyncio
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mcp import Client  # pip install mcp

from readonly_sql_mcp import server as server_mod
from readonly_sql_mcp.access import FULL_ACCESS, Principal
from readonly_sql_mcp.pagecache import PageCache
from readonly_sql_mcp.server import Settings, build_server
from scripts.make_demo_db import build

SQL = "SELECT order_id, order_date FROM orders ORDER BY order_id"


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class StablePaginationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = build(self.tmp / "demo.db")
        self.settings = Settings(db_url=f"sqlite:///{self.db}", max_rows=50, timeout_s=2,
                                 audit_path=str(self.tmp / "audit.log"), page_cache_rows=1000)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, server, args):
        async def go():
            async with Client(server) as client:
                return await client.call_tool("run_select", args)
        res = asyncio.run(go())
        text = " ".join(getattr(c, "text", "") for c in res.content)
        return res.is_error, (text if res.is_error else json.loads(text))

    def insert_first_row(self):
        """Another writer adds a row that sorts before every page."""
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT INTO orders VALUES (0, 1, '2026-01-01', 'OPEN')")
        conn.close()

    def test_page_two_stable_after_insert(self):
        mcp, _ = build_server(self.settings)
        _, first = self.call(mcp, {"sql": SQL})
        self.assertTrue(first["snapshot"])
        self.assertEqual(first["rows"][0][0], 1)
        self.insert_first_row()
        _, second = self.call(mcp, {"sql": SQL, "cursor": first["next_cursor"]})
        self.assertTrue(second["snapshot"])
        self.assertEqual([r[0] for r in second["rows"]], list(range(51, 101)))

    def test_off_gives_old_behavior(self):
        self.settings.page_cache_rows = 0
        mcp, _ = build_server(self.settings)
        _, first = self.call(mcp, {"sql": SQL})
        self.assertFalse(first["snapshot"])
        self.insert_first_row()
        _, second = self.call(mcp, {"sql": SQL, "cursor": first["next_cursor"]})
        self.assertFalse(second["snapshot"])
        self.assertEqual(second["rows"][0][0], 50)  # the query ran again, so the rows shifted
        # A small result never makes a snapshot, with the cache on or off.
        self.settings.page_cache_rows = 1000
        _, small = self.call(build_server(self.settings)[0], {"sql": "SELECT 1"})
        self.assertEqual((small["snapshot"], small["next_cursor"]), (False, None))

    def test_ttl_expiry_gives_clear_error(self):
        clock = Clock()
        mcp, _ = build_server(self.settings, page_cache=PageCache(1000, clock=clock))
        _, first = self.call(mcp, {"sql": SQL})
        clock.now += 121
        err, text = self.call(mcp, {"sql": SQL, "cursor": first["next_cursor"]})
        self.assertTrue(err)
        self.assertIn("page snapshot expired", text)
        self.assertIn("without a cursor", text)

    def test_wrong_token_fails(self):
        mcp, _ = build_server(self.settings, principal=Principal("alice", "full", FULL_ACCESS))
        _, first = self.call(mcp, {"sql": SQL})
        reset = server_mod._current.set(Principal("bob", "full", FULL_ACCESS))
        try:
            err, text = self.call(mcp, {"sql": SQL, "cursor": first["next_cursor"]})
        finally:
            server_mod._current.reset(reset)
        self.assertTrue(err)
        self.assertIn("invalid cursor", text)

    def test_cap_respected_and_walk_is_complete(self):
        self.settings.page_cache_rows = 120  # 2.4 pages of 50 rows
        cache = PageCache(120)
        mcp, _ = build_server(self.settings, page_cache=cache)
        rows, flags, cursor = [], [], None
        while True:
            err, res = self.call(mcp, {"sql": SQL, **({"cursor": cursor} if cursor else {})})
            self.assertFalse(err, res)
            rows += res["rows"]
            flags.append(res["snapshot"])
            cursor = res["next_cursor"]
            if not cursor:
                break
        self.assertEqual([r[0] for r in rows], list(range(1, 501)))  # every row once
        self.assertEqual(flags[:2], [True, True])  # rows 1-100 come from the snapshot
        self.assertFalse(any(flags[2:]))  # past the cap the query runs again
        _, kept, complete = cache.get(next(iter(cache._entries)), "local",
                                      server_mod._sha(SQL))
        self.assertEqual((len(kept), complete), (120, False))


if __name__ == "__main__":
    unittest.main()
