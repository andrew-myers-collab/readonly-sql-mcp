"""Stable pagination: keep the rows of a first page call in memory.

The first run_select call stores up to `max_rows` rows under a random id.
The next pages read those rows, so an INSERT or UPDATE between pages does
not shift them. An entry is bound to the token name and the SQL hash, and
expires `ttl_s` seconds after it was made.
"""

import secrets
import threading
import time


class SnapshotExpired(LookupError):
    """The snapshot is gone, or it belongs to another token or query."""


class PageCache:
    def __init__(self, max_rows, ttl_s=120.0, clock=time.monotonic, max_entries=64):
        self.max_rows = max_rows  # rows kept per query
        self.ttl_s = ttl_s
        self.clock = clock
        self.max_entries = max_entries  # bounds memory: max_entries * max_rows rows
        self._entries = {}
        self._lock = threading.Lock()

    def put(self, owner, sql_key, columns, rows, complete):
        """Store a copy of at most max_rows rows; return the snapshot id.
        `complete` is True when `rows` holds the whole result."""
        snap = secrets.token_hex(8)
        now = self.clock()
        kept = [list(r) for r in rows[:self.max_rows]]
        complete = complete and len(rows) <= self.max_rows
        with self._lock:
            self._purge(now)
            while len(self._entries) >= self.max_entries:
                self._entries.pop(next(iter(self._entries)))  # drop the oldest
            self._entries[snap] = (now + self.ttl_s, owner, sql_key, list(columns), kept, complete)
        return snap

    def get(self, snap, owner, sql_key):
        """Return (columns, rows, complete), or raise SnapshotExpired."""
        with self._lock:
            self._purge(self.clock())
            entry = self._entries.get(snap)
        if entry is None or entry[1] != owner or entry[2] != sql_key:
            raise SnapshotExpired(snap)
        return entry[3], entry[4], entry[5]

    def _purge(self, now):
        for key in [k for k, e in self._entries.items() if e[0] <= now]:
            del self._entries[key]

    def __len__(self):
        return len(self._entries)
