"""Tokens, roles, table allowlists, column masks, expiry, revocation, rate and scan limits.

The access file is JSON:

    {
      "roles": {
        "analyst": {"tables": ["orders", "customers"],
                    "masks": {"customers.name": "null"},
                    "rate_per_minute": 60, "max_scan_rows": 100000},
        "admin":   {"tables": "*"}
      },
      "tokens": [
        {"name": "ci-bot", "role": "analyst", "sha256": "<64 hex chars>",
         "expires": "2026-12-31T00:00:00Z"}
      ]
    }

Only the SHA-256 of each token is stored. Make a new token with:

    python -m readonly_sql_mcp.access new --name ci-bot --role analyst --days 90
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

PARTIAL_MASKS = ("last4", "first1", "hash")
MASK_ACTIONS = ("null", "deny") + PARTIAL_MASKS
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AccessConfigError(ValueError):
    """The access file is not valid."""


@dataclass(frozen=True)
class Policy:
    """What one role may read. tables=None means every table."""
    tables: frozenset | None = None
    masks: dict = field(default_factory=dict)  # {(table, column): one of MASK_ACTIONS}

    def allows_table(self, name):
        return self.tables is None or name.lower() in self.tables

    def is_unrestricted(self):
        return self.tables is None and not self.masks

    def partial_masks(self):
        """{(table, column): action} for the masks that change a value, not hide it."""
        return {key: act for key, act in self.masks.items() if act in PARTIAL_MASKS}


@dataclass(frozen=True)
class Principal:
    """The caller behind one token."""
    name: str
    role: str
    policy: Policy
    rate_per_minute: int = 0  # 0 means no limit
    expires: float | None = None  # Unix time; None means the token never expires
    max_scan_rows: int | None = None  # None: use SQLMCP_MAX_SCAN_ROWS; 0: no cost guard


FULL_ACCESS = Policy()


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


class TokenStore:
    """Map a presented token to a Principal by its SHA-256.

    `clock` gives the time for the expiry check (injectable for tests).
    `revoked` is an optional RevocationList.
    """

    def __init__(self, principals_by_hash, clock=time.time, revoked=None):
        self._by_hash = dict(principals_by_hash)
        self.clock = clock
        self.revoked = revoked

    def _find(self, token):
        digest = hash_token(token)
        found = None
        for known, principal in self._by_hash.items():
            # Compare every entry in constant time; do not stop at the first match.
            if hmac.compare_digest(known, digest):
                found = principal
        return found

    def authenticate(self, token):
        """Return (principal, None) or (None, reason); reason is unknown, expired or revoked."""
        principal = self._find(token)
        if principal is None:
            return None, "unknown"
        if principal.expires is not None and self.clock() >= principal.expires:
            return None, "expired"
        if self.revoked is not None and principal.name in self.revoked.names():
            return None, "revoked"
        return principal, None

    def lookup(self, token):
        return self.authenticate(token)[0]

    def principals(self):
        return list(self._by_hash.values())

    @classmethod
    def single(cls, token, rate_per_minute=0):
        """The legacy mode: one SQLMCP_TOKEN with full access."""
        return cls({hash_token(token): Principal("default", "full", FULL_ACCESS, rate_per_minute)})

    @classmethod
    def from_file(cls, path, default_rate=0, **kwargs):
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh), default_rate, **kwargs)

    @classmethod
    def from_dict(cls, data, default_rate=0, **kwargs):
        roles = {}
        for role_name, spec in (data.get("roles") or {}).items():
            scan = spec.get("max_scan_rows")
            if scan is not None and (not isinstance(scan, int) or scan < 0):
                raise AccessConfigError(f"role {role_name!r}: max_scan_rows must be 0 or more")
            roles[role_name] = (_parse_policy(role_name, spec),
                                int(spec.get("rate_per_minute", default_rate)), scan)
        by_hash, names = {}, set()
        for entry in data.get("tokens") or []:
            name, role, digest = entry.get("name"), entry.get("role"), str(entry.get("sha256", ""))
            if not name or name in names:
                raise AccessConfigError(f"token name missing or repeated: {name!r}")
            if role not in roles:
                raise AccessConfigError(f"token {name!r} has unknown role {role!r}")
            digest = digest.lower()
            if not _HEX64.match(digest):
                raise AccessConfigError(f"token {name!r}: sha256 must be 64 hex characters")
            if digest in by_hash:
                raise AccessConfigError(f"token {name!r}: same hash as another token")
            policy, role_rate, scan = roles[role]
            rate = int(entry.get("rate_per_minute", role_rate))
            if rate < 0:
                raise AccessConfigError(f"token {name!r}: rate_per_minute must be 0 or more")
            expires = _parse_expiry(name, entry["expires"]) if "expires" in entry else None
            names.add(name)
            by_hash[digest] = Principal(name, role, policy, rate, expires, scan)
        if not by_hash:
            raise AccessConfigError("the access file has no tokens")
        return cls(by_hash, **kwargs)


def _parse_expiry(name, value):
    """Parse an ISO 8601 time with a time zone, for example 2026-12-31T00:00:00Z."""
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        when = None
    if when is None or when.tzinfo is None:
        raise AccessConfigError(f"token {name!r}: expires must be an ISO 8601 time with a zone, "
                                "for example 2026-12-31T00:00:00Z")
    return when.timestamp()


def _parse_policy(role_name, spec):
    tables = spec.get("tables")
    if tables == "*":
        table_set = None
    elif isinstance(tables, list) and all(isinstance(t, str) for t in tables):
        table_set = frozenset(t.lower() for t in tables)
    else:
        raise AccessConfigError(f"role {role_name!r}: tables must be \"*\" or a list of names")
    masks = {}
    for key, action in (spec.get("masks") or {}).items():
        table, dot, column = key.lower().partition(".")
        if not dot or not table or not column:
            raise AccessConfigError(f"role {role_name!r}: mask key must be table.column, got {key!r}")
        if action not in MASK_ACTIONS:
            raise AccessConfigError(f"role {role_name!r}: mask action must be one of {MASK_ACTIONS}")
        masks[(table, column)] = action
    return Policy(table_set, masks)


class RevocationList:
    """Token names from a text file, one per line. Blank lines and # lines are skipped.

    The file is read again when its mtime changes, at most once per `interval`
    seconds. If the file cannot be read later, the last list stays in force.
    """

    def __init__(self, path, clock=time.monotonic, interval=5.0):
        self.path = Path(path)
        self.clock = clock
        self.interval = interval
        self._lock = threading.Lock()
        self._mtime = None
        self._names = frozenset()
        try:
            self._load()
        except OSError as exc:
            raise AccessConfigError(f"cannot read the revocation file {self.path}: {exc}") from None
        self._checked = clock()

    def _load(self):
        mtime = os.stat(self.path).st_mtime_ns
        if mtime != self._mtime:
            lines = (line.strip() for line in self.path.read_text(encoding="utf-8").splitlines())
            self._names = frozenset(x for x in lines if x and not x.startswith("#"))
            self._mtime = mtime

    def names(self):
        with self._lock:
            now = self.clock()
            if now - self._checked >= self.interval:
                self._checked = now
                try:
                    self._load()
                except OSError:
                    pass  # keep the last list; a deleted file does not restore a token
            return self._names


class RateLimiter:
    """Sliding one-minute window per token name. Thread safe."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._calls = {}
        self._lock = threading.Lock()

    def allow(self, principal):
        if principal.rate_per_minute <= 0:
            return True
        now = self.clock()
        with self._lock:
            calls = self._calls.setdefault(principal.name, deque())
            while calls and now - calls[0] >= 60:
                calls.popleft()
            if len(calls) >= principal.rate_per_minute:
                return False
            calls.append(now)
            return True


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m readonly_sql_mcp.access",
                                     description="Make a token and its access-file entry.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    new = sub.add_parser("new", help="print a new random token and its JSON entry")
    new.add_argument("--name", required=True)
    new.add_argument("--role", required=True)
    new.add_argument("--days", type=int, help="the token expires after this many days")
    args = parser.parse_args(argv)
    if args.days is not None and args.days < 1:
        parser.error("--days must be 1 or more")
    token = secrets.token_urlsafe(32)
    entry = {"name": args.name, "role": args.role, "sha256": hash_token(token)}
    print(f"token (give it to the client, then forget it): {token}")
    if args.days is not None:
        until = datetime.now(timezone.utc) + timedelta(days=args.days)
        entry["expires"] = until.strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"expires: {entry['expires']}")
    print("add this entry to the tokens list:")
    print(json.dumps(entry))


if __name__ == "__main__":
    main()
