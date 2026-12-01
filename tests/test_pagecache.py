"""Round 1.3: the page cache on its own. Standard library only."""

import unittest

from readonly_sql_mcp.pagecache import PageCache, SnapshotExpired


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


ROWS = [[i, f"row {i}"] for i in range(10)]


class PageCacheTests(unittest.TestCase):
    def test_get_returns_a_copy_bound_to_owner_and_sql(self):
        cache = PageCache(100, clock=Clock())
        snap = cache.put("alice", "sql1", ["id", "label"], ROWS, complete=True)
        ROWS_COPY = [list(r) for r in ROWS]
        self.assertEqual(cache.get(snap, "alice", "sql1"), (["id", "label"], ROWS_COPY, True))
        for owner, sql in [("bob", "sql1"), ("alice", "sql2")]:
            with self.subTest(owner=owner, sql=sql), self.assertRaises(SnapshotExpired):
                cache.get(snap, owner, sql)
        with self.assertRaises(SnapshotExpired):
            cache.get("no-such-id", "alice", "sql1")

    def test_ttl_expiry(self):
        clock = Clock()
        cache = PageCache(100, ttl_s=120, clock=clock)
        snap = cache.put("alice", "q", ["id"], ROWS, complete=True)
        clock.now += 119.9
        cache.get(snap, "alice", "q")
        clock.now += 0.1
        with self.assertRaises(SnapshotExpired):
            cache.get(snap, "alice", "q")
        self.assertEqual(len(cache), 0)  # expired entries are removed

    def test_row_cap_respected(self):
        cache = PageCache(4, clock=Clock())
        snap = cache.put("alice", "q", ["id"], ROWS, complete=True)
        _, rows, complete = cache.get(snap, "alice", "q")
        self.assertEqual(len(rows), 4)
        self.assertFalse(complete)  # the cap cut the rows, so the snapshot is not whole

    def test_entry_cap_drops_the_oldest(self):
        cache = PageCache(10, clock=Clock(), max_entries=3)
        snaps = [cache.put("alice", "q", ["id"], ROWS, complete=True) for _ in range(4)]
        self.assertEqual(len(cache), 3)
        with self.assertRaises(SnapshotExpired):
            cache.get(snaps[0], "alice", "q")
        cache.get(snaps[3], "alice", "q")


if __name__ == "__main__":
    unittest.main()
