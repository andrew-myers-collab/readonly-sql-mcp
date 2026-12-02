"""Query cost guard: refuse a full table scan of a large table before the query runs.

The backend compiles the query with EXPLAIN (the query does not run) and
reports each table that the query reads from start to end without an index.
The guard refuses the query when such a table has more rows than the limit.
Row counts are kept for `ttl` seconds.
"""

import threading
import time

from .validator import QueryRejected


def scan_limit(principal, default):
    """The role's max_scan_rows when it sets one, else the server default. 0 = off."""
    own = getattr(principal, "max_scan_rows", None)
    return default if own is None else own


class CostGuard:
    def __init__(self, backend, ttl=60.0, clock=time.monotonic):
        self.backend = backend
        self.ttl = ttl
        self.clock = clock
        self._counts = {}  # table -> (row count, time read)
        self._lock = threading.Lock()

    def row_count(self, table):
        now = self.clock()
        with self._lock:
            hit = self._counts.get(table)
            if hit is not None and now - hit[1] < self.ttl:
                return hit[0]
        count = self.backend.count_table(table)
        with self._lock:
            self._counts[table] = (count, now)
        return count

    def check(self, sql, limit, timeout_s, policy=None, params=()):
        """Raise QueryRejected when the query fully scans a table with more than `limit` rows."""
        if not limit or limit <= 0:
            return
        # The backend applies the role's policy while it compiles, so a forbidden
        # table fails there with the usual message, before this guard names a table.
        for table in sorted(self.backend.full_scans(sql, timeout_s, policy=policy, params=params)):
            if self.row_count(table) > limit:
                raise QueryRejected(f"full scan of {table}")
