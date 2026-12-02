"""Rate limits shared by several server processes on one host.

Set SQLMCP_RATE_STATE to the path of a SQLite file. Each allowed call adds
one row (token name, time). A call is allowed when the token has fewer rows
than its limit in the last 60 seconds. Rows older than 60 seconds are deleted.
The file uses WAL mode, and each check runs in one write transaction, so
two processes cannot both take the last free slot.
"""

import sqlite3
import time
from contextlib import closing

WINDOW_S = 60


class RateStateError(RuntimeError):
    """The shared rate file cannot be read or written. Callers must refuse the call."""


class SharedRateLimiter:
    """Same interface as access.RateLimiter, with the counts in a SQLite file.

    `clock` must be wall time (time.time) so that all processes agree.
    """

    def __init__(self, path, clock=time.time, busy_timeout_s=5.0):
        self.path = str(path)
        self.clock = clock
        self.busy_timeout_s = busy_timeout_s
        try:
            with closing(self._connect()) as conn:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("CREATE TABLE IF NOT EXISTS calls (name TEXT NOT NULL, ts REAL NOT NULL)")
                conn.execute("CREATE INDEX IF NOT EXISTS calls_name_ts ON calls (name, ts)")
        except sqlite3.Error as exc:
            raise RateStateError(f"cannot use the rate state file {self.path}: {exc}") from None

    def _connect(self):
        # isolation_level=None: this class starts and ends each transaction itself.
        return sqlite3.connect(self.path, timeout=self.busy_timeout_s, isolation_level=None)

    def allow(self, principal):
        if principal.rate_per_minute <= 0:
            return True  # no limit: do not touch the file
        now = self.clock()
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")  # take the write lock before the count
                try:
                    conn.execute("DELETE FROM calls WHERE ts <= ?", (now - WINDOW_S,))
                    (used,) = conn.execute("SELECT count(*) FROM calls WHERE name = ?",
                                           (principal.name,)).fetchone()
                    ok = used < principal.rate_per_minute
                    if ok:
                        conn.execute("INSERT INTO calls VALUES (?, ?)", (principal.name, now))
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            return ok
        except sqlite3.Error as exc:
            raise RateStateError(f"rate state file error: {exc}") from None
