"""MCP server with read-only SQL tools, token roles, masks, rate limits and an audit log."""

import base64
import contextvars
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from mcp.server.mcpserver import MCPServer  # pip install mcp
from mcp.server.mcpserver.exceptions import ToolError

from .access import FULL_ACCESS, Principal, RateLimiter, TokenStore
from .backends import AccessDenied, BackendError, QueryTimeout, make_backend
from .validator import QueryRejected, validate_select

MIN_TOKEN_LENGTH = 16
SAMPLE_MAX = 20

# The bearer middleware puts the caller here for the length of one HTTP request.
_current = contextvars.ContextVar("sqlmcp_principal", default=None)


@dataclass
class Settings:
    db_url: str = "sqlite:///data/demo.db"
    token: str = ""
    access_file: str = ""
    rate_per_minute: int = 0
    max_rows: int = 200
    timeout_s: float = 5.0
    audit_path: str = "audit.log"
    audit_max_bytes: int = 5_000_000
    audit_backups: int = 5
    host: str = "127.0.0.1"
    port: int = 8765

    @classmethod
    def from_env(cls):
        env = os.environ
        return cls(
            db_url=env.get("SQLMCP_DB_URL", cls.db_url),
            token=env.get("SQLMCP_TOKEN", ""),
            access_file=env.get("SQLMCP_ACCESS_FILE", ""),
            rate_per_minute=int(env.get("SQLMCP_RATE_PER_MINUTE", cls.rate_per_minute)),
            max_rows=int(env.get("SQLMCP_MAX_ROWS", cls.max_rows)),
            timeout_s=float(env.get("SQLMCP_TIMEOUT_S", cls.timeout_s)),
            audit_path=env.get("SQLMCP_AUDIT_LOG", cls.audit_path),
            audit_max_bytes=int(env.get("SQLMCP_AUDIT_MAX_BYTES", cls.audit_max_bytes)),
            audit_backups=int(env.get("SQLMCP_AUDIT_BACKUPS", cls.audit_backups)),
            host=env.get("SQLMCP_HOST", cls.host),
            port=int(env.get("SQLMCP_PORT", cls.port)),
        )


# ----------------------------------------------------------- audit log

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
            handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(handler)

    def write(self, **event):
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        self.logger.info(json.dumps(event, default=str))
        for h in self.logger.handlers:
            h.flush()

    def close(self):
        for h in list(self.logger.handlers):
            h.close()
            self.logger.removeHandler(h)


# --------------------------------------------------------- bearer auth

def make_token_store(settings):
    """Read the access file, or fall back to the single SQLMCP_TOKEN."""
    if settings.access_file:
        return TokenStore.from_file(settings.access_file, settings.rate_per_minute)
    if len(settings.token) < MIN_TOKEN_LENGTH:
        raise SystemExit(f"Set SQLMCP_TOKEN to a secret of at least {MIN_TOKEN_LENGTH} characters, "
                         "or set SQLMCP_ACCESS_FILE.")
    return TokenStore.single(settings.token, settings.rate_per_minute)


class BearerAuth:
    """Pure ASGI middleware. Reject any HTTP request without a known token."""

    def __init__(self, app, store, audit):
        self.app = app
        self.store = store
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        header = dict(scope.get("headers") or []).get(b"authorization", b"")
        scheme, _, given = header.partition(b" ")
        principal = None
        if scheme.lower() == b"bearer" and given.strip():
            principal = self.store.lookup(given.strip().decode("utf-8", "replace"))
        if principal is not None:
            reset = _current.set(principal)
            try:
                return await self.app(scope, receive, send)
            finally:
                _current.reset(reset)
        client = (scope.get("client") or ("?",))[0]
        self.audit.write(event="auth_failed", client=client, path=scope.get("path"))
        body = b'{"error":"unauthorized"}'
        await send({"type": "http.response.start", "status": 401, "headers": [
            (b"content-type", b"application/json"),
            (b"www-authenticate", b"Bearer"),
            (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


# ------------------------------------------------------------- cursors

class CursorCodec:
    """Signed, opaque page cursors. A cursor only works for the same SQL and
    the same token name, and only until the server restarts."""

    def __init__(self, secret=None):
        self.secret = secret or secrets.token_bytes(32)

    def _mac(self, body):
        return hmac.new(self.secret, body, hashlib.sha256).hexdigest()[:32]

    def encode(self, sql, principal, offset):
        body = json.dumps({"q": _sha(sql), "p": principal.name, "o": offset},
                          separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(body).decode().rstrip("=") + "." + self._mac(body)

    def decode(self, cursor, sql, principal):
        try:
            b64, mac = cursor.split(".")
            body = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
            if not hmac.compare_digest(mac, self._mac(body)):
                raise ValueError
            data = json.loads(body)
            if data["q"] != _sha(sql) or data["p"] != principal.name:
                raise ValueError
            offset = int(data["o"])
            if offset < 0:
                raise ValueError
            return offset
        except (ValueError, KeyError, TypeError):
            raise QueryRejected("invalid cursor (wrong query, wrong token, tampered or expired)")


# --------------------------------------------------------------- tools

_LOCAL = Principal("local", "full", FULL_ACCESS)


class RateLimited(RuntimeError):
    pass


def build_server(settings, backend=None, principal=_LOCAL, limiter=None):
    """Create the MCPServer and register the tools.

    `principal` is the caller used when no HTTP request carries one, as with
    an in-process client in tests. build_http_app sets it to None, so every
    HTTP call must bring a valid token.
    """
    backend = backend or make_backend(settings.db_url)
    audit = AuditLog(settings.audit_path, settings.audit_max_bytes, settings.audit_backups)
    limiter = limiter or RateLimiter()
    cursors = CursorCodec()
    mcp = MCPServer(
        name="readonly-sql",
        instructions=(
            "Read-only SQL access. Read schema://summary or call list_tables and describe_table, "
            "then sample_rows or run_select with one SELECT statement. Use explain_query to see "
            f"a plan without running the query. Results stop at {settings.max_rows} rows; pass "
            "next_cursor back as cursor to get the next page."),
    )

    def caller():
        found = _current.get() or principal
        if found is None:
            raise ToolError("not authenticated")
        return found

    def audited(tool, detail, fn):
        who = caller()
        ident = {"token": who.name, "role": who.role}
        start = time.monotonic()
        try:
            if not limiter.allow(who):
                raise RateLimited(f"more than {who.rate_per_minute} calls per minute for this token")
            result = fn(who)
        except RateLimited as exc:
            outcome, msg = "rate_limited", f"Rate limit: {exc}"
        except QueryRejected as exc:
            outcome, msg = "rejected", f"Query rejected: {exc}"
        except AccessDenied as exc:
            outcome, msg = "denied", f"Access denied: {exc}"
        except QueryTimeout as exc:
            outcome, msg = "timeout", f"Query timed out: {exc}"
        except BackendError as exc:
            outcome, msg = "db_error", f"Database error: {exc}"
        else:
            audit.write(event="tool", tool=tool, outcome="ok", ms=_ms(start), **ident, **detail,
                        rows=len(result["rows"]) if isinstance(result, dict) and "rows" in result
                        else None)
            return result
        audit.write(event="tool", tool=tool, outcome=outcome, ms=_ms(start), error=msg,
                    **ident, **detail)
        raise ToolError(msg)

    def allowed_table(who, table):
        """Return the real table name, or raise AccessDenied. The message is
        the same for a missing table and a forbidden one."""
        for name in backend.list_tables():
            if name.lower() == str(table).lower() and who.policy.allows_table(name):
                return name
        raise AccessDenied(f"unknown table or not allowed for role {who.role!r}: {table}")

    def describe(who, table):
        name = allowed_table(who, table)
        cols = backend.describe_table(name)
        for col in cols:
            mask = who.policy.masks.get((name.lower(), col["column"].lower()))
            if mask:
                col["mask"] = mask
        return cols

    @mcp.tool()
    def list_tables() -> list[str]:
        """List the tables and views you can query."""
        return audited("list_tables", {}, lambda who: [
            t for t in backend.list_tables() if who.policy.allows_table(t)])

    @mcp.tool()
    def describe_table(table: str) -> list[dict]:
        """Show the columns of one table: name, type, nullable, primary key, and mask if any."""
        return audited("describe_table", {"table": table}, lambda who: describe(who, table))

    @mcp.tool()
    def run_select(sql: str, cursor: str | None = None) -> dict:
        """Run one read-only SELECT (or WITH ... SELECT) statement.

        No comments, no multiple statements, no writes. Returns columns, rows,
        a 'truncated' flag when the row limit cut the result, and 'next_cursor'.
        To get the next page, call again with the same sql and cursor=next_cursor.
        Add ORDER BY for a stable page order.
        """
        def run(who):
            clean = validate_select(sql)
            offset = cursors.decode(cursor, sql, who) if cursor else 0
            result = backend.run_select(clean, settings.max_rows, settings.timeout_s,
                                        offset=offset, policy=who.policy)
            result["next_cursor"] = (cursors.encode(sql, who, offset + settings.max_rows)
                                     if result["truncated"] else None)
            return result
        detail = {"sql": sql, "sql_sha256": _sha(sql)}
        if cursor:
            detail["cursor"] = True
        return audited("run_select", detail, run)

    @mcp.tool()
    def explain_query(sql: str) -> dict:
        """Return the query plan for one SELECT without running it."""
        def run(who):
            clean = validate_select(sql)
            return {"plan": backend.explain(clean, settings.timeout_s, policy=who.policy)}
        return audited("explain_query", {"sql": sql, "sql_sha256": _sha(sql)}, run)

    @mcp.tool()
    def sample_rows(table: str, n: int = 5) -> dict:
        """Return the first n rows (1 to 20) of one table, with masks applied."""
        def run(who):
            name = allowed_table(who, table)
            limit = max(1, min(int(n), SAMPLE_MAX, settings.max_rows))
            return backend.run_select(f"SELECT * FROM {backend.quote_table(name)}", limit,
                                      settings.timeout_s, policy=who.policy)
        return audited("sample_rows", {"table": table, "n": n}, run)

    @mcp.resource("schema://summary", name="schema-summary", mime_type="application/json",
                  description="Every table this token may read, with columns, types and masks.")
    def schema_summary() -> str:
        def run(who):
            tables = [{"table": t, "columns": [
                {k: c[k] for k in ("column", "type", "mask") if k in c} for c in describe(who, t)]}
                for t in backend.list_tables() if who.policy.allows_table(t)]
            return {"role": who.role, "tables": tables}
        return json.dumps(audited("schema_summary", {}, run), indent=1)

    return mcp, audit


def build_http_app(settings, backend=None, limiter=None):
    """Return the ASGI app: streamable HTTP MCP endpoint at /mcp, behind bearer auth."""
    store = make_token_store(settings)
    mcp, audit = build_server(settings, backend, principal=None, limiter=limiter)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, host=settings.host)
    app.add_middleware(BearerAuth, store=store, audit=audit)
    return app


def _ms(start):
    return round((time.monotonic() - start) * 1000, 1)


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]
