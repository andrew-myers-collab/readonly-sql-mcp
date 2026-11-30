"""Tokens, roles, table allowlists, column masks and rate limits.

The access file is JSON:

    {
      "roles": {
        "analyst": {"tables": ["orders", "customers"],
                    "masks": {"customers.name": "null"},
                    "rate_per_minute": 60},
        "admin":   {"tables": "*"}
      },
      "tokens": [
        {"name": "ci-bot", "role": "analyst", "sha256": "<64 hex chars>"}
      ]
    }

Only the SHA-256 of each token is stored. Make a new token with:

    python -m readonly_sql_mcp.access new --name ci-bot --role analyst
"""

import argparse
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field

MASK_ACTIONS = ("null", "deny")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AccessConfigError(ValueError):
    """The access file is not valid."""


@dataclass(frozen=True)
class Policy:
    """What one role may read. tables=None means every table."""
    tables: frozenset | None = None
    masks: dict = field(default_factory=dict)  # {(table, column): "null" | "deny"}

    def allows_table(self, name):
        return self.tables is None or name.lower() in self.tables

    def is_unrestricted(self):
        return self.tables is None and not self.masks


@dataclass(frozen=True)
class Principal:
    """The caller behind one token."""
    name: str
    role: str
    policy: Policy
    rate_per_minute: int = 0  # 0 means no limit


FULL_ACCESS = Policy()


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


class TokenStore:
    """Map a presented token to a Principal by its SHA-256."""

    def __init__(self, principals_by_hash):
        self._by_hash = dict(principals_by_hash)

    def lookup(self, token):
        digest = hash_token(token)
        for known, principal in self._by_hash.items():
            # Compare every entry in constant time; do not stop at the first match.
            if hmac.compare_digest(known, digest):
                return principal
        return None

    def principals(self):
        return list(self._by_hash.values())

    @classmethod
    def single(cls, token, rate_per_minute=0):
        """The legacy mode: one SQLMCP_TOKEN with full access."""
        return cls({hash_token(token): Principal("default", "full", FULL_ACCESS, rate_per_minute)})

    @classmethod
    def from_file(cls, path, default_rate=0):
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh), default_rate)

    @classmethod
    def from_dict(cls, data, default_rate=0):
        roles = {}
        for role_name, spec in (data.get("roles") or {}).items():
            roles[role_name] = (_parse_policy(role_name, spec),
                                int(spec.get("rate_per_minute", default_rate)))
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
            policy, role_rate = roles[role]
            rate = int(entry.get("rate_per_minute", role_rate))
            if rate < 0:
                raise AccessConfigError(f"token {name!r}: rate_per_minute must be 0 or more")
            names.add(name)
            by_hash[digest] = Principal(name, role, policy, rate)
        if not by_hash:
            raise AccessConfigError("the access file has no tokens")
        return cls(by_hash)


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
    args = parser.parse_args(argv)
    token = secrets.token_urlsafe(32)
    print(f"token (give it to the client, then forget it): {token}")
    print("add this entry to the tokens list:")
    print(json.dumps({"name": args.name, "role": args.role, "sha256": hash_token(token)}))


if __name__ == "__main__":
    main()
