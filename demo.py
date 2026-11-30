"""One-command demo: build the synthetic database, start the server on a free
port, then act as an AI client over real HTTP with a bearer token.

    python demo.py
"""

import asyncio
import json
import logging
import secrets
import socket
import threading
import time
from pathlib import Path

import httpx2  # installed with mcp
import uvicorn  # installed with mcp
from mcp import Client  # pip install mcp
from mcp.client.streamable_http import streamable_http_client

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
        else:
            print("  ", json.dumps(data))


async def run_client(url, token):
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx2.AsyncClient(headers=headers) as http:
        async with Client(streamable_http_client(url, http_client=http)) as c:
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


def main():
    for name in ("httpx2", "mcp", "uvicorn"):  # hide library logs; the audit log stays on
        logging.getLogger(name).setLevel(logging.ERROR)
    db = build(HERE / "data" / "demo.db")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    token = secrets.token_urlsafe(24)
    audit = HERE / "audit.log"
    audit.unlink(missing_ok=True)
    settings = Settings(db_url=f"sqlite:///{db}", token=token, max_rows=5, timeout_s=1.0,
                        audit_path=str(audit), port=port)
    server = start_server(settings)
    url = f"http://127.0.0.1:{port}/mcp"
    print(f"server: {url}  (max_rows={settings.max_rows}, timeout={settings.timeout_s}s)")

    asyncio.run(run_client(url, token))

    print("\n> request with a wrong token")
    try:
        asyncio.run(run_client(url, "wrong-token"))
    except Exception as exc:  # the SDK wraps the 401 in an exception group
        print("   refused by the server (HTTP 401):", type(exc).__name__)

    print(f"\n> last 3 audit lines ({audit.name})")
    for line in audit.read_text(encoding="utf-8").splitlines()[-3:]:
        print("  ", line)
    server.should_exit = True


if __name__ == "__main__":
    main()
