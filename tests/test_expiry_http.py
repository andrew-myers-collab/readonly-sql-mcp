"""Round 1.1 over real HTTP: an expired or revoked token gets 401 and an audited reason."""

import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn  # installed with mcp

from readonly_sql_mcp.access import AccessConfigError, hash_token
from readonly_sql_mcp.server import Settings, build_http_app
from scripts.make_demo_db import build

TOKENS = {"live": "live-token-0123456789abcdef", "old": "old-token-0123456789abcdefg",
          "gone": "gone-token-0123456789abcdef"}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "test", "version": "0"}}}


class ExpiryHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db = build(cls.tmp / "demo.db")
        access = cls.tmp / "access.json"
        access.write_text(json.dumps({"roles": {"r": {"tables": "*"}}, "tokens": [
            {"name": "live", "role": "r", "sha256": hash_token(TOKENS["live"]),
             "expires": "2999-01-01T00:00:00Z"},
            {"name": "old", "role": "r", "sha256": hash_token(TOKENS["old"]),
             "expires": "2020-01-01T00:00:00+00:00"},
            {"name": "gone", "role": "r", "sha256": hash_token(TOKENS["gone"])}]}),
            encoding="utf-8")
        cls.revoked = cls.tmp / "revoked.txt"
        cls.revoked.write_text("gone\n", encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        cls.audit = cls.tmp / "audit.log"
        cls.settings = Settings(db_url=f"sqlite:///{db}", access_file=str(access),
                                revoked_file=str(cls.revoked), port=port, audit_path=str(cls.audit))
        cls.url = f"http://127.0.0.1:{port}/mcp"
        cls.server = uvicorn.Server(uvicorn.Config(build_http_app(cls.settings), host="127.0.0.1",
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

    def post(self, token):
        req = urllib.request.Request(self.url, data=json.dumps(INIT).encode(), method="POST", headers={
            "accept": "application/json, text/event-stream", "content-type": "application/json",
            "authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as err:
            err.close()
            return err.code

    def test_expired_and_revoked_get_401_with_reason(self):
        self.assertEqual(self.post(TOKENS["live"]), 200)
        self.assertEqual(self.post(TOKENS["old"]), 401)
        self.assertEqual(self.post(TOKENS["gone"]), 401)
        self.assertEqual(self.post("unknown-token-0123456789abcdef"), 401)
        events = [json.loads(x) for x in self.audit.read_text().splitlines()]
        reasons = [e.get("reason") for e in events if e["event"] == "auth_failed"]
        self.assertEqual(reasons, ["expired", "revoked", None])
        self.assertNotIn(TOKENS["old"], self.audit.read_text())

    def test_bad_revocation_path_refuses_start(self):
        bad = Settings(db_url=self.settings.db_url, access_file=self.settings.access_file,
                       revoked_file=str(self.tmp / "missing.txt"), audit_path=str(self.audit))
        with self.assertRaises(AccessConfigError):
            build_http_app(bad)


if __name__ == "__main__":
    unittest.main()
