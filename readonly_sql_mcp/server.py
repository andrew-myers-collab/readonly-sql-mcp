"""MCP server with three read-only SQL tools, bearer-token auth and an audit log."""

import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from mcp.server.mcpserver import MCPServer  # pip install mcp
from mcp.server.mcpserver.exceptions import ToolError

from .backends import BackendError, QueryTimeout, make_backend
from .validator import QueryRejected, validate_select

MIN_TOKEN_LENGTH = 16


@dataclass
class Settings:
    db_url: str = "sqlite:///data/demo.db"
    token: str = ""
    max_rows: int = 200
    timeout_s: float = 5.0
    audit_path: str = "audit.log"
    host: str = "127.0.0.1"
    port: int = 8765

    @classmethod
    def from_env(cls):
        env = os.environ
        return cls(
            db_url=env.get("SQLMCP_DB_URL", cls.db_url),
            token=env.get("SQLMCP_TOKEN", ""),
            max_rows=int(env.get("SQLMCP_MAX_ROWS", cls.max_rows)),
            timeout_s=float(env.get("SQLMCP_TIMEOUT_S", cls.timeout_s)),
            audit_path=env.get("SQLMCP_AUDIT_LOG", cls.audit_path),
            host=env.get("SQLMCP_HOST", cls.host),
            port=int(env.get("SQLMCP_PORT", cls.port)),
        )


# ----------------------------------------------------------- audit log

class AuditLog:
    """Append one JSON line per event. Never log the token itself."""

    def __init__(self, path):
        self.logger = logging.getLogger(f"sqlmcp.audit.{Path(path).resolve()}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        if not self.logger.handlers:
            handler = logging.FileHandler(path, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(handler)

    def write(self, **event):
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        self.logger.info(json.dumps(event, default=str))
        for h in self.logger.handlers:
            h.flush()


# --------------------------------------------------------- bearer auth

class BearerAuth:
    """Pure ASGI middleware. Reject any HTTP request without the right token."""

    def __init__(self, app, token, audit):
        self.app = app
        self.token = token.encode()
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        header = dict(scope.get("headers") or []).get(b"authorization", b"")
        scheme, _, given = header.partition(b" ")
        if scheme.lower() == b"bearer" and hmac.compare_digest(given.strip(), self.token):
            return await self.app(scope, receive, send)
        client = (scope.get("client") or ("?",))[0]
        self.audit.write(event="auth_failed", client=client, path=scope.get("path"))
        body = b'{"error":"unauthorized"}'
        await send({"type": "http.response.start", "status": 401, "headers": [
            (b"content-type", b"application/json"),
            (b"www-authenticate", b"Bearer"),
            (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


# --------------------------------------------------------------- tools

def build_server(settings, backend=None):
    """Create the MCPServer and register the tools."""
    backend = backend or make_backend(settings.db_url)
    audit = AuditLog(settings.audit_path)
    mcp = MCPServer(
        name="readonly-sql",
        instructions=(
            "Read-only SQL access. Call list_tables, then describe_table, then run_select "
            f"with one SELECT statement. Results stop at {settings.max_rows} rows."),
    )

    def audited(tool, detail, fn):
        start = time.monotonic()
        try:
            result = fn()
        except QueryRejected as exc:
            outcome, msg = "rejected", f"Query rejected: {exc}"
        except QueryTimeout as exc:
            outcome, msg = "timeout", f"Query timed out: {exc}"
        except BackendError as exc:
            outcome, msg = "db_error", f"Database error: {exc}"
        else:
            audit.write(event="tool", tool=tool, outcome="ok", ms=_ms(start), **detail,
                        rows=len(result["rows"]) if isinstance(result, dict) and "rows" in result
                        else None)
            return result
        audit.write(event="tool", tool=tool, outcome=outcome, ms=_ms(start), error=msg, **detail)
        raise ToolError(msg)

    @mcp.tool()
    def list_tables() -> list[str]:
        """List the tables and views you can query."""
        return audited("list_tables", {}, backend.list_tables)

    @mcp.tool()
    def describe_table(table: str) -> list[dict]:
        """Show the columns of one table: name, type, nullable, primary key."""
        return audited("describe_table", {"table": table}, lambda: backend.describe_table(table))

    @mcp.tool()
    def run_select(sql: str) -> dict:
        """Run one read-only SELECT (or WITH ... SELECT) statement.

        No comments, no multiple statements, no writes. Returns columns, rows and
        a 'truncated' flag when the row limit cut the result.
        """
        def run():
            clean = validate_select(sql)
            return backend.run_select(clean, settings.max_rows, settings.timeout_s)
        return audited("run_select", {"sql": sql, "sql_sha256": _sha(sql)}, run)

    return mcp, audit


def build_http_app(settings, backend=None):
    """Return the ASGI app: streamable HTTP MCP endpoint at /mcp, behind bearer auth."""
    if len(settings.token) < MIN_TOKEN_LENGTH:
        raise SystemExit(f"Set SQLMCP_TOKEN to a secret of at least {MIN_TOKEN_LENGTH} characters.")
    mcp, audit = build_server(settings, backend)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, host=settings.host)
    app.add_middleware(BearerAuth, token=settings.token, audit=audit)
    return app


def _ms(start):
    return round((time.monotonic() - start) * 1000, 1)


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]
