"""Round 1.5: python -m readonly_sql_mcp.selfcheck. Standard library only."""

import contextlib
import io
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path

from readonly_sql_mcp import selfcheck

HERE = Path(__file__).resolve().parent.parent


def skip_reads_factory(policy=None, alias=None, shadow=(), touched=None):
    """A broken authorizer: it allows every read, so allowlists and masks fail."""
    def authorizer(action, *args):
        return sqlite3.SQLITE_OK
    return authorizer


class SelfCheckTests(unittest.TestCase):
    def test_passes_on_local_sqlite(self):
        proc = subprocess.run([sys.executable, "-m", "readonly_sql_mcp.selfcheck"], cwd=HERE,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("FAIL", proc.stdout)
        self.assertIn(f"{len(selfcheck.PROBES)} passed, 0 failed", proc.stdout)

    def test_fake_authorizer_that_skips_reads_fails(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = selfcheck.main(authorizer_factory=skip_reads_factory)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  allowlist: direct read", out.getvalue())
        self.assertIn("FAIL  mask last4: raw table", out.getvalue())

    def test_output_has_the_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            selfcheck.main()
        self.assertTrue(out.getvalue().startswith(f"SQLite {sqlite3.sqlite_version} "))


if __name__ == "__main__":
    unittest.main()
