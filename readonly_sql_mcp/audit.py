"""The audit log: one JSON line per event, linked in a SHA-256 hash chain.

Each line holds `prev`, the SHA-256 of the bytes of the line before it (no
line end). The first line after a rotation links to the last line of the old
file. Check a log with:

    python -m readonly_sql_mcp.audit_summary --verify audit.log
"""

import json
import logging
import logging.handlers
import threading
import time
from pathlib import Path

from .audit_summary import GENESIS, last_line_hash, line_hash


class AuditLog:
    """Append one JSON line per event. Never log the token itself.

    The file rotates at max_bytes and keeps `backups` old files
    (audit.log.1 is the newest old file). max_bytes=0 turns rotation off.
    """

    def __init__(self, path, max_bytes=5_000_000, backups=5):
        self.logger = logging.getLogger(f"sqlmcp.audit.{Path(path).resolve()}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        if not self.logger.handlers:
            # The chain state lives on the logger, so two AuditLog objects on one
            # file in one process share it. A restart continues the chain in the file.
            self.logger.sqlmcp_chain = {"prev": last_line_hash(path) or GENESIS,
                                        "lock": threading.Lock()}
            handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(handler)
        self.chain = self.logger.sqlmcp_chain

    def write(self, **event):
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        with self.chain["lock"]:  # the hash and the write must stay in order
            line = json.dumps({**event, "prev": self.chain["prev"]}, default=str)
            self.logger.info(line)
            for h in self.logger.handlers:
                h.flush()
            self.chain["prev"] = line_hash(line.encode("utf-8"))

    def close(self):
        for h in list(self.logger.handlers):
            h.close()
            self.logger.removeHandler(h)
