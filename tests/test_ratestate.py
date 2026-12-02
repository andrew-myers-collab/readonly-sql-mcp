"""Round 2.1: rate limits shared through a SQLite file. Standard library only."""

import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp.access import Principal
from readonly_sql_mcp.ratestate import RateStateError, SharedRateLimiter

ROOT = Path(__file__).resolve().parent.parent


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def who(name, rate):
    return Principal(name, "r", None, rate_per_minute=rate)


class SharedRateLimiterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.path = self.tmp / "rate.db"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rows(self):
        with sqlite3.connect(self.path) as conn:
            found = conn.execute("SELECT name FROM calls ORDER BY ts").fetchall()
        conn.close()
        return [r[0] for r in found]

    def test_two_limiters_share_a_count(self):
        clock = Clock()
        one, two = SharedRateLimiter(self.path, clock), SharedRateLimiter(self.path, clock)
        a = who("bot", 3)
        self.assertEqual([one.allow(a), two.allow(a), one.allow(a)], [True, True, True])
        self.assertFalse(two.allow(a))  # the budget is spent, also for the other limiter
        self.assertFalse(one.allow(a))
        self.assertTrue(two.allow(who("other", 3)))  # each token name has its own budget

    def test_two_processes_share_one_budget(self):
        code = ("import sys; from readonly_sql_mcp.ratestate import SharedRateLimiter; "
                "from readonly_sql_mcp.access import Principal; "
                "lim = SharedRateLimiter(sys.argv[1]); p = Principal('bot', 'r', None, 10); "
                "print(sum(lim.allow(p) for _ in range(10)))")
        SharedRateLimiter(self.path)  # make the file before the race
        procs = [subprocess.Popen([sys.executable, "-c", code, str(self.path)], cwd=ROOT,
                                  stdout=subprocess.PIPE, text=True) for _ in range(2)]
        allowed = [int(p.communicate(timeout=60)[0]) for p in procs]
        self.assertEqual(sum(allowed), 10, allowed)

    def test_window_slides(self):
        clock = Clock()
        lim = SharedRateLimiter(self.path, clock)
        a = who("bot", 2)
        self.assertEqual([lim.allow(a) for _ in range(3)], [True, True, False])
        clock.now += 59.9
        self.assertFalse(lim.allow(a))
        clock.now += 0.2  # the first two calls are now older than 60 s
        self.assertEqual([lim.allow(a), lim.allow(a), lim.allow(a)], [True, True, False])

    def test_corrupt_file_fails_closed(self):
        self.path.write_bytes(b"this is not a SQLite database" * 100)
        with self.assertRaises(RateStateError):
            SharedRateLimiter(self.path)
        # A file that goes bad after start-up: allow() raises, it never says yes.
        good = self.tmp / "good.db"
        lim = SharedRateLimiter(good)
        self.assertTrue(lim.allow(who("bot", 5)))
        for extra in ("-wal", "-shm"):
            Path(str(good) + extra).unlink(missing_ok=True)
        good.write_bytes(b"garbage" * 1000)
        with self.assertRaises(RateStateError):
            lim.allow(who("bot", 5))

    def test_off_and_unlimited_tokens_do_not_touch_the_file(self):
        lim = SharedRateLimiter(self.path)
        self.assertTrue(all(lim.allow(who("free", 0)) for _ in range(100)))
        self.assertEqual(self.rows(), [])

    def test_old_rows_cleaned(self):
        clock = Clock()
        lim = SharedRateLimiter(self.path, clock)
        lim.allow(who("a", 5))
        lim.allow(who("b", 5))
        self.assertEqual(self.rows(), ["a", "b"])
        clock.now += 61
        lim.allow(who("c", 5))  # any call deletes rows older than the window
        self.assertEqual(self.rows(), ["c"])


if __name__ == "__main__":
    unittest.main()
