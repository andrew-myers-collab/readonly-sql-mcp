"""Round 2.3: the audit hash chain and audit_summary --verify. Standard library only."""

import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from readonly_sql_mcp import audit_summary
from readonly_sql_mcp.audit import AuditLog


def cli_verify(path):
    """Run the --verify command. Return (exit code, printed text)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            audit_summary.main(["--verify", str(path)])
        except SystemExit as exc:
            return exc.code, out.getvalue()
    return 0, out.getvalue()


class AuditChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.path = self.tmp / "audit.log"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, n, **kw):
        log = AuditLog(self.path, **kw)
        for i in range(n):
            log.write(event="tool", tool="run_select", outcome="ok", token="t", n=i)
        log.close()

    def lines(self, path=None):
        return (path or self.path).read_bytes().splitlines()

    def test_untouched_log_verifies(self):
        self.write(5)
        events = [json.loads(x) for x in self.lines()]
        self.assertEqual(events[0]["prev"], audit_summary.GENESIS)
        self.assertEqual(events[1]["prev"], hashlib.sha256(self.lines()[0]).hexdigest())
        code, text = cli_verify(self.path)
        self.assertEqual(code, 0, text)
        self.assertIn("OK 5 chained lines", text)
        # A restart continues the chain from the last line in the file.
        self.write(3)
        self.assertEqual(cli_verify(self.path)[0], 0)

    def test_edited_line_fails(self):
        self.write(5)
        lines = self.lines()
        lines[2] = lines[2].replace(b'"outcome": "ok"', b'"outcome": "denied"')
        self.path.write_bytes(b"\n".join(lines) + b"\n")
        code, text = cli_verify(self.path)
        self.assertEqual(code, 1)
        self.assertIn("audit.log line 4", text)  # the line after the edit no longer matches

    def test_deleted_line_fails(self):
        self.write(5)
        lines = self.lines()
        del lines[2]
        self.path.write_bytes(b"\n".join(lines) + b"\n")
        code, text = cli_verify(self.path)
        self.assertEqual(code, 1)
        self.assertIn("FAIL", text)
        # A line put in the middle also breaks the chain.
        self.path.unlink()
        self.write(5)
        lines = self.lines()
        lines.insert(1, lines[0])
        self.path.write_bytes(b"\n".join(lines) + b"\n")
        self.assertEqual(cli_verify(self.path)[0], 1)

    def test_rotation_links_the_files(self):
        self.write(40, max_bytes=600, backups=3)
        files = audit_summary.log_files(self.path)
        self.assertEqual([f.name for f in files], ["audit.log.3", "audit.log.2", "audit.log.1",
                                                   "audit.log"])
        # The first line of each newer file holds the hash of the last line of the older file.
        for old, new in zip(files, files[1:]):
            first = json.loads(self.lines(new)[0])
            self.assertEqual(first["prev"], hashlib.sha256(self.lines(old)[-1]).hexdigest())
        code, text = cli_verify(self.path)
        self.assertEqual(code, 0, text)
        self.assertIn("4 file(s)", text)
        self.assertIn("older file that is gone", text)  # audit.log.4 was deleted by rotation
        # Delete a whole old file in the middle: the link fails.
        files[1].unlink()
        self.assertEqual(cli_verify(self.path)[0], 1)

    def test_unchained_old_log_gives_a_note(self):
        old = [{"ts": "t1", "event": "tool", "outcome": "ok"},
               {"ts": "t2", "event": "auth_failed", "client": "127.0.0.1"}]
        self.path.write_text("".join(json.dumps(e) + "\n" for e in old), encoding="utf-8")
        code, text = cli_verify(self.path)
        self.assertEqual(code, 0)
        self.assertIn("unchained: 2 lines have no prev", text)
        # New lines after an upgrade link to the last old line.
        self.write(2)
        code, text = cli_verify(self.path)
        self.assertEqual(code, 0, text)
        self.assertIn("2 older lines are unchained", text)
        # The summary still reads the chained lines.
        self.assertEqual(audit_summary.summarize(self.path)["events"], 4)


if __name__ == "__main__":
    unittest.main()
