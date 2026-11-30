# readonly-sql-mcp

An AI model that can query a database is useful, and an AI model that can write to one is a risk. A prompt
injection, a confused plan, or a plain mistake can turn "show me last month's orders" into `DELETE`. This
project is a small Model Context Protocol (MCP) server that gives a model read access to SQL and nothing more.
It does not rely on one check: five independent layers each stop writes on their own, every call is
authenticated with a bearer token, and every call goes to an audit log.

All data in this repository is synthetic. Company names, SKUs (`DEMO-1001` ...) and orders are made up.

## Quick start (30 seconds)

Windows (`py -3`); on macOS/Linux use `python3`.

```
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python demo.py
```

`demo.py` builds the demo database, starts the server on a free local port with a random token, then acts as
an MCP client over real HTTP: it lists tables, runs queries, tries six attacks, and tries a wrong token.

To run the server for a real MCP client:

```
.venv\Scripts\python scripts\make_demo_db.py
set SQLMCP_TOKEN=<a secret of 16+ characters>
.venv\Scripts\python -m readonly_sql_mcp
```

The endpoint is `http://127.0.0.1:8765/mcp` (streamable HTTP). Send `Authorization: Bearer <token>`.

## Sample output (from `python demo.py`)

```
server: http://127.0.0.1:50466/mcp  (max_rows=5, timeout=1.0s)

> top 5 customers by shipped value  [ok]
   columns: ['customer', 'orders', 'value']
   ['Acme Distribution', 36, 24035.55]
   ['Umbrella Labs', 31, 23066.75]
   ['Vandelay Imports', 33, 22810.85]
   ['Hooli Health', 34, 22785.3]
   ['Wayne Medical', 29, 20955.85]
   truncated: False

> row limit (SELECT * FROM order_lines)  [ok]
   columns: ['order_id', 'line_no', 'sku', 'qty']
   [1, 1, 'DEMO-1002', 14]
   ...
   truncated: True

> attack: SELECT 1; DROP TABLE orders  [ERROR]
   Error executing tool run_select: Query rejected: only one statement is allowed

> attack: WITH x AS (SELECT 1) DELETE FROM orders  [ERROR]
   Error executing tool run_select: Query rejected: forbidden keyword: DELETE

> attack: WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c  [ERROR]
   Error executing tool run_select: Query timed out: query exceeded 1.0 s

> request with a wrong token
   refused by the server (HTTP 401): ExceptionGroup

> last 3 audit lines (audit.log)
   {"ts": "2026-11-30T16:08:38-0500", "event": "tool", "tool": "run_select", "outcome": "timeout", "ms": 1000.5, ...}
   {"ts": "2026-11-30T16:08:38-0500", "event": "auth_failed", "client": "127.0.0.1", "path": "/mcp"}
```

## Tools

| Tool | Input | Returns |
|---|---|---|
| `list_tables` | none | table and view names |
| `describe_table` | `table` | column, type, nullable, primary key |
| `run_select` | `sql` | `columns`, `rows`, `truncated` |

## Safety layers

| # | Layer | Where | What it stops |
|---|---|---|---|
| 1 | SELECT-only validator | `validator.py` | stacked statements, comments, CTE writes (`WITH ... DELETE`), `PRAGMA`, `ATTACH`, `SELECT INTO`, `EXEC`, `xp_` procedures, unterminated quotes |
| 2 | Read-only connection | `backends.py` | SQLite opens with `mode=ro` and `PRAGMA query_only=ON`; SQL Server uses `readonly=True` and `ApplicationIntent=ReadOnly` |
| 3 | SQLite authorizer | `backends.py` | every action except SELECT/READ/FUNCTION is denied at compile time, plus `load_extension` and reads from attached or temp databases |
| 4 | Row limit | `backends.py` | fetches `max_rows + 1`, returns `max_rows`, sets `truncated` |
| 5 | Query timeout | `backends.py` | SQLite progress handler aborts past the deadline; SQL Server uses the per-statement timeout |
| - | Bearer token | `server.py` | ASGI middleware, constant-time compare, 401 without a valid token; server refuses to start with a token under 16 characters |
| - | Audit log | `server.py` | one JSON line per tool call (tool, SQL, outcome, ms, row count) and per failed login; the token is never written |

The tests attack layer 1 through the MCP tool, and attack layers 2-5 directly with the validator bypassed,
so each layer is shown to hold on its own.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `SQLMCP_TOKEN` | (required) | bearer token, 16+ characters |
| `SQLMCP_DB_URL` | `sqlite:///data/demo.db` | backend URL |
| `SQLMCP_MAX_ROWS` | `200` | row limit per query |
| `SQLMCP_TIMEOUT_S` | `5` | query time limit, seconds |
| `SQLMCP_AUDIT_LOG` | `audit.log` | audit file path |
| `SQLMCP_HOST` / `SQLMCP_PORT` | `127.0.0.1` / `8765` | listen address |

## Optional: SQL Server

`SqlServerBackend` in `backends.py` uses pyodbc (`pip install pyodbc`) and the Microsoft ODBC driver:

```
set SQLMCP_DB_URL=mssql+odbc://Driver={ODBC Driver 18 for SQL Server};Server=myhost;Database=mydb;UID=reader;PWD=...;Encrypt=yes
```

Use a login that is only in `db_datareader`. The database permission is the real guard; the validator and
the read-only connection flags are extra layers. SQL Server has no equivalent of the SQLite authorizer.

## Design notes

- The validator does not parse SQL. It blanks out string literals and quoted identifiers, then applies plain
  rules: one statement, no comments, first word `SELECT` or `WITH`, no forbidden keyword. It prefers a false
  reject over a false accept. `REPLACE(...)` the string function is allowed; `REPLACE` the statement is not.
- The backend is a small class with three methods. Add a backend by writing one class and a URL prefix in
  `make_backend`.
- Transport is stateless streamable HTTP with JSON responses, which suits a load balancer or an API gateway.
- Built on the official `mcp` Python SDK 2.x (`mcp.server.mcpserver.MCPServer`).

## Limits

- One shared token. No per-user identity or roles; put an API gateway or OAuth in front for that.
- The keyword deny-list blocks some legal reads, for example a column named `set` that is not quoted.
- A read can still be expensive or return sensitive columns. Row limits and timeouts bound cost, not content.
  Restrict what the database login can see.
- The SQL Server backend is not covered by the automated tests.
- No TLS in the server. Run it behind a TLS proxy outside localhost.

## Tests

```
.venv\Scripts\python -m unittest discover -s tests -t .
```

## License

MIT. See `LICENSE`.
