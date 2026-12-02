"""One-command demo: build the synthetic database, start the server on a free
port, then act as AI clients over real HTTP, each with its own bearer token.

    python demo.py
"""

import asyncio
import json
import logging
import secrets
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2  # installed with mcp
import uvicorn  # installed with mcp
from mcp import Client  # pip install mcp
from mcp.client.streamable_http import streamable_http_client

from readonly_sql_mcp import audit_summary, selfcheck
from readonly_sql_mcp.access import hash_token
from readonly_sql_mcp.server import Settings, build_http_app
from scripts.make_demo_db import build

HERE = Path(__file__).resolve().parent


def start_server(settings):
    server = uvicorn.Server(uvicorn.Config(build_http_app(settings), host=settings.host,
                                           port=settings.port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    return server


def make_access_file(folder):
    """Copy the roles from config/access.example.json and give each role a new random token."""
    example = json.loads((HERE / "config" / "access.example.json").read_text(encoding="utf-8"))
    tokens = {role: secrets.token_urlsafe(24) for role in example["roles"]}
    example["tokens"] = [{"name": f"demo-{role}", "role": role, "sha256": hash_token(tok)}
                         for role, tok in tokens.items()]
    example["tokens"][-1]["rate_per_minute"] = 5  # demo-catalog
    # Two more admin tokens: one expired, one on the revocation list.
    for label in ("expired", "revoked"):
        tokens[label] = secrets.token_urlsafe(24)
        example["tokens"].append({"name": f"demo-{label}", "role": "admin",
                                  "sha256": hash_token(tokens[label])})
    example["tokens"][-2]["expires"] = "2026-01-01T00:00:00Z"
    path = Path(folder) / "access.json"
    path.write_text(json.dumps(example, indent=1), encoding="utf-8")
    revoked = Path(folder) / "revoked.txt"
    revoked.write_text("demo-revoked\n", encoding="utf-8")
    return path, revoked, tokens


def show(title, result):
    status = "ERROR" if result.is_error else "ok"
    print(f"\n> {title}  [{status}]")
    for block in result.content:
        text = getattr(block, "text", "")
        try:
            data = json.loads(text)
        except ValueError:
            print("  ", text)
            continue
        if isinstance(data, dict) and "rows" in data:
            print("   columns:", data["columns"])
            for row in data["rows"]:
                print("  ", row)
            print("   truncated:", data["truncated"])
        elif isinstance(data, dict) and "plan" in data:
            for step in data["plan"]:
                print("  ", step["detail"])
        else:
            print("  ", json.dumps(data))


@asynccontextmanager
async def session(url, token):
    """Open an MCP client session that sends this bearer token."""
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            yield client


async def run_client(url, token):
    async with session(url, token) as c:
        show("list_tables", await c.call_tool("list_tables"))
        show("describe_table orders", await c.call_tool("describe_table", {"table": "orders"}))
        show("top 5 customers by shipped value", await c.call_tool("run_select", {"sql": (
            "SELECT customer, COUNT(*) AS orders, ROUND(SUM(total), 2) AS value "
            "FROM order_totals WHERE status = 'SHIPPED' "
            "GROUP BY customer ORDER BY value DESC LIMIT 5")}))
        show("row limit (SELECT * FROM order_lines)", await c.call_tool(
            "run_select", {"sql": "SELECT * FROM order_lines"}))
        attacks = [
            "SELECT 1; DROP TABLE orders",
            "SELECT * FROM orders /* hidden */",
            "WITH x AS (SELECT 1) DELETE FROM orders",
            "PRAGMA query_only = OFF",
            "ATTACH DATABASE 'evil.db' AS evil",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
            "SELECT count(*) FROM c",
        ]
        for sql in attacks:
            show(f"attack: {sql}", await c.call_tool("run_select", {"sql": sql}))


async def run_features(url, tokens):
    print("\n=== new in this round: roles, masks, pagination, explain, samples, rate limits ===")
    async with session(url, tokens["admin"]) as c:
        sql = "SELECT order_id, line_no, sku FROM order_lines ORDER BY order_id, line_no"
        first = await c.call_tool("run_select", {"sql": sql})
        show("[admin] page 1 of order_lines", first)
        cursor = json.loads(first.content[0].text)["next_cursor"]
        show("[admin] page 2 (same sql + next_cursor)",
             await c.call_tool("run_select", {"sql": sql, "cursor": cursor}))
        show("[admin] explain_query (plan only, the query does not run)", await c.call_tool(
            "explain_query", {"sql": "SELECT * FROM orders WHERE order_id = 42"}))
        show("[admin] sample_rows products n=3",
             await c.call_tool("sample_rows", {"table": "products", "n": 3}))

    async with session(url, tokens["analyst"]) as c:
        show("[analyst] customers.name is masked to NULL", await c.call_tool("run_select", {
            "sql": "SELECT customer_id, name, region FROM customers LIMIT 3"}))
        show("[analyst] mask attack: alias, expression, WHERE", await c.call_tool("run_select", {
            "sql": "SELECT upper(substr(name, 1, 4)) AS n, count(*) FROM customers "
                   "WHERE name LIKE 'A%' OR name IS NULL GROUP BY n"}))
        show("[analyst] mask attack: through the order_totals view", await c.call_tool(
            "run_select", {"sql": "SELECT DISTINCT customer FROM order_totals"}))
        summary = await c.read_resource("schema://summary")
        data = json.loads(summary.contents[0].text)
        masked = [f"{t['table']}.{col['column']}={col['mask']}" for t in data["tables"]
                  for col in t["columns"] if "mask" in col]
        print(f"\n> [analyst] resource schema://summary\n   role={data['role']} "
              f"tables={[t['table'] for t in data['tables']]} masks={masked}")

    async with session(url, tokens["catalog"]) as c:
        show("[catalog] list_tables (allowlist: products)", await c.call_tool("list_tables"))
        show("[catalog] allowlist attack: CTE named like an allowed table", await c.call_tool(
            "run_select", {"sql": "WITH products AS (SELECT * FROM customers) SELECT * FROM products"}))
        show("[catalog] deny mask: products.unit_price", await c.call_tool(
            "run_select", {"sql": "SELECT sku, unit_price * 1 AS p FROM products"}))
        print("\n> [catalog] rate limit 5 calls/minute")
        for i in range(4, 9):  # this token has made 3 calls already
            res = await c.call_tool("run_select", {"sql": "SELECT sku FROM products LIMIT 1"})
            print(f"   call {i}: {'refused: ' + res.content[0].text if res.is_error else 'ok'}")


async def run_round2(url, tokens, db):
    print("\n=== new in this round: partial masks, stable pages, expiry and revocation ===")
    async with session(url, tokens["support"]) as c:
        show("[support] partial mask last4 on customers.name", await c.call_tool("run_select", {
            "sql": "SELECT customer_id, name FROM customers ORDER BY customer_id LIMIT 3"}))
        show("[support] WHERE on a partially masked column", await c.call_tool("run_select", {
            "sql": "SELECT customer_id FROM customers WHERE name LIKE 'A%'"}))
    async with session(url, tokens["admin"]) as c:
        sql = "SELECT order_id, status FROM orders ORDER BY order_id"
        first = json.loads((await c.call_tool("run_select", {"sql": sql})).content[0].text)
        with sqlite3.connect(db) as conn:  # another writer adds a row before page 2
            conn.execute("INSERT INTO orders VALUES (0, 1, '2026-01-01', 'OPEN')")
        conn.close()
        second = json.loads((await c.call_tool("run_select", {
            "sql": sql, "cursor": first["next_cursor"]})).content[0].text)
        print(f"\n> [admin] stable pages (SQLMCP_PAGE_CACHE_ROWS=50) with an INSERT between pages")
        print(f"   page 1 ids {[r[0] for r in first['rows']]}  snapshot={first['snapshot']}")
        print(f"   page 2 ids {[r[0] for r in second['rows']]}  snapshot={second['snapshot']}")
    for label in ("expired", "revoked"):
        try:
            async with session(url, tokens[label]) as c:
                await c.call_tool("list_tables")
            print(f"\n> {label} token: accepted (unexpected)")
        except Exception:
            print(f"\n> {label} token: refused by the server (HTTP 401)")


async def run_round3(url, url_b, tokens, audit, state_dir):
    print("\n=== new in this round: count_rows, cost guard, shared rate limits, audit hash chain ===")
    async with session(url, tokens["admin"]) as c:
        show("[admin] count_rows orders where status = SHIPPED", await c.call_tool(
            "count_rows", {"table": "orders", "where_equals": {"status": "SHIPPED"}}))
    async with session(url, tokens["support"]) as c:
        show("[support] count_rows filter on the masked customers.name", await c.call_tool(
            "count_rows", {"table": "customers", "where_equals": {"name": "Acme Distribution"}}))
        show("[support] cost guard (max_scan_rows 100): SELECT ... FROM orders o WHERE status = "
             "'OPEN'", await c.call_tool("run_select", {
                 "sql": "SELECT o.order_id FROM orders o WHERE o.status = 'OPEN'"}))
        show("[support] cost guard: the same table by its key", await c.call_tool(
            "run_select", {"sql": "SELECT order_id, status FROM orders WHERE order_id = 42"}))
    print("\n> shared rate limits (SQLMCP_RATE_STATE): a second server on another port, same file")
    async with session(url_b, tokens["catalog"]) as c:
        res = await c.call_tool("list_tables")
        print(f"   [catalog] on server B: {res.content[0].text if res.is_error else 'ok'}")
    async with session(url_b, tokens["admin"]) as c:
        res = await c.call_tool("list_tables")
        print(f"   [admin] on server B: {'refused' if res.is_error else 'ok'}")
    print(f"\n> python -m readonly_sql_mcp.audit_summary --verify {audit.name}")
    print("  ", audit_summary.verify(audit)[1])
    copy = Path(state_dir) / "audit-edited.log"
    lines = audit.read_bytes().splitlines()
    i = next(n for n, line in enumerate(lines) if b'"outcome": "ok"' in line)
    lines[i] = lines[i].replace(b'"outcome": "ok"', b'"outcome": "denied"')
    copy.write_bytes(b"\n".join(lines) + b"\n")
    print(f"> the same check on a copy with line {i + 1} edited (ok -> denied)")
    print("  ", audit_summary.verify(copy)[1])


def main():
    for name in ("httpx2", "mcp", "uvicorn"):  # hide library logs; the audit log stays on
        logging.getLogger(name).setLevel(logging.ERROR)
    db = build(HERE / "data" / "demo.db")
    ports = []
    for _ in range(2):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
    port = ports[0]
    audit = HERE / "audit.log"
    for old in HERE.glob("audit.log*"):
        old.unlink()
    state_dir = tempfile.mkdtemp()  # the shared rate state file lives here until the end
    with tempfile.TemporaryDirectory() as tmp:
        access_file, revoked_file, tokens = make_access_file(tmp)
        settings = Settings(db_url=f"sqlite:///{db}", access_file=str(access_file), max_rows=5,
                            timeout_s=1.0, audit_path=str(audit), port=port,
                            revoked_file=str(revoked_file), page_cache_rows=50,
                            rate_state=str(Path(state_dir) / "rate.db"))
        server = start_server(settings)  # the server keeps the last revocation list it read
        server_b = start_server(Settings(**{**settings.__dict__, "port": ports[1]}))
    url = f"http://127.0.0.1:{port}/mcp"
    print(f"server: {url}  (max_rows={settings.max_rows}, timeout={settings.timeout_s}s)")

    asyncio.run(run_client(url, tokens["admin"]))

    print("\n> request with a wrong token")
    try:
        asyncio.run(run_client(url, "wrong-token"))
    except Exception as exc:  # the SDK wraps the 401 in an exception group
        print("   refused by the server (HTTP 401):", type(exc).__name__)

    asyncio.run(run_features(url, tokens))
    asyncio.run(run_round2(url, tokens, db))
    asyncio.run(run_round3(url, f"http://127.0.0.1:{ports[1]}/mcp", tokens, audit, state_dir))
    print("\n> python -m readonly_sql_mcp.selfcheck")
    selfcheck.main()

    print(f"\n> last 3 audit lines ({audit.name})")
    for line in audit.read_text(encoding="utf-8").splitlines()[-3:]:
        print("  ", line)
    print(f"\n> python -m readonly_sql_mcp.audit_summary {audit.name}")
    print(audit_summary.render(audit_summary.summarize(audit)))
    server.should_exit = server_b.should_exit = True
    build(db)  # undo the demo INSERT: the same seed gives the same file
    shutil.rmtree(state_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
