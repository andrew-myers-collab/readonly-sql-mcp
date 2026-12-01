"""Round 1.1: token expiry and the revocation list. Standard library only."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from readonly_sql_mcp.access import (AccessConfigError, RevocationList, TokenStore, hash_token,
                                     main)

TOKEN = "expiry-token-0123456789abcdef"
OTHER = "forever-token-0123456789abcdef"
EXPIRES = "2026-12-31T00:00:00Z"
EXPIRES_TS = datetime(2026, 12, 31, tzinfo=timezone.utc).timestamp()


def access(expires=EXPIRES):
    entry = {"name": "temp-bot", "role": "r", "sha256": hash_token(TOKEN)}
    if expires is not None:
        entry["expires"] = expires
    return {"roles": {"r": {"tables": "*"}},
            "tokens": [entry, {"name": "forever-bot", "role": "r", "sha256": hash_token(OTHER)}]}


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class ExpiryTests(unittest.TestCase):
    def test_expired_token_fails(self):
        store = TokenStore.from_dict(access(), clock=Clock(EXPIRES_TS))
        self.assertEqual(store.authenticate(TOKEN), (None, "expired"))
        self.assertIsNone(store.lookup(TOKEN))
        self.assertEqual(store.authenticate(OTHER)[0].name, "forever-bot")

    def test_day_before_expiry_passes(self):
        store = TokenStore.from_dict(access(), clock=Clock(EXPIRES_TS - 86400))
        principal, reason = store.authenticate(TOKEN)
        self.assertEqual((principal.name, reason), ("temp-bot", None))

    def test_no_expires_means_never(self):
        store = TokenStore.from_dict(access(expires=None), clock=Clock(1e12))  # year 33658
        self.assertEqual(store.lookup(TOKEN).name, "temp-bot")
        self.assertIsNone(store.lookup(TOKEN).expires)

    def test_bad_date_refuses_start(self):
        for bad in ["next tuesday", "2026-13-01T00:00:00Z", "2026-12-31T00:00:00", 20261231, ""]:
            with self.subTest(bad=bad), self.assertRaises(AccessConfigError):
                TokenStore.from_dict(access(expires=bad))

    def test_access_new_days_prints_expiry(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["new", "--name", "x", "--role", "r", "--days", "1"])
        lines = out.getvalue().splitlines()
        entry = json.loads(lines[-1])
        self.assertIn(f"expires: {entry['expires']}", lines)
        left = datetime.fromisoformat(entry["expires"]).timestamp() - time.time()
        self.assertTrue(86_000 < left <= 86_400, left)
        # The printed entry loads and its token works until then.
        token = lines[0].rsplit(" ", 1)[1]
        store = TokenStore.from_dict({"roles": {"r": {"tables": "*"}}, "tokens": [entry]})
        self.assertEqual(store.lookup(token).name, "x")


class RevocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.file = self.tmp / "revoked.txt"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, text, mtime):
        self.file.write_text(text, encoding="utf-8")
        os.utime(self.file, (mtime, mtime))  # a sure mtime change, also on coarse file systems

    def test_revoked_token_fails(self):
        self.write("# revoked tokens\n\ntemp-bot\n", 1000)
        store = TokenStore.from_dict(access(expires=None), revoked=RevocationList(self.file))
        self.assertEqual(store.authenticate(TOKEN), (None, "revoked"))
        self.assertEqual(store.lookup(OTHER).name, "forever-bot")

    def test_revocation_edit_works_without_restart(self):
        self.write("", 1000)
        clock = Clock(0.0)
        store = TokenStore.from_dict(access(expires=None),
                                     revoked=RevocationList(self.file, clock=clock))
        self.assertIsNotNone(store.lookup(TOKEN))
        self.write("temp-bot\n", 2000)
        clock.now = 4.9
        self.assertIsNotNone(store.lookup(TOKEN))  # read at most every 5 s
        clock.now = 5.0
        self.assertEqual(store.authenticate(TOKEN), (None, "revoked"))
        self.write("", 3000)
        clock.now = 10.0
        self.assertIsNotNone(store.lookup(TOKEN))  # un-revoked by an edit, too
        self.write("temp-bot\n", 4000)
        clock.now = 15.0
        self.assertIsNone(store.lookup(TOKEN))
        self.file.unlink()
        clock.now = 20.0
        self.assertIsNone(store.lookup(TOKEN))  # a deleted file keeps the last list

    def test_missing_revocation_file_refuses_start(self):
        with self.assertRaises(AccessConfigError):
            RevocationList(self.tmp / "nope.txt")


if __name__ == "__main__":
    unittest.main()
