# readonly-sql-mcp

[![ci](https://github.com/andrew-myers-collab/readonly-sql-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/readonly-sql-mcp/actions/workflows/ci.yml)

An AI model that can query a database is useful, and an AI model that can write to one is a risk. A prompt
injection, a confused plan, or a plain mistake can turn "show me last month's orders" into `DELETE`. This
project is a small Model Context Protocol (MCP) server that gives a model read access to SQL and nothing more.
It does not rely on one check: five independent layers each stop writes on their own, every call is
authenticated with a bearer token, and every call goes to an audit log. Each token has a role that limits
which tables it can read and which columns it sees, and how many calls it can make per minute.

All data in this repository is synthetic. Company names, SKUs (`DEMO-1001` ...) and orders are made up.

## Quick start (30 seconds)

Windows (`py -3`); on macOS/Linux use `python3`.

```
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python demo.py
```

`demo.py` builds the demo database, starts the server on a free local port with one random token per role
(`admin`, `analyst`, `support`, `catalog` from `config/access.example.json`) plus an expired and a revoked
token, then acts as MCP clients over real HTTP: it lists tables, runs queries, tries six attacks and a wrong
token, then pages through a result, explains a query, samples rows, attacks the masks and the allowlist, hits a
rate limit, shows a `last4` mask, keeps page 2 stable across an INSERT, is refused with the expired and the
revoked token, counts rows with `count_rows`, is stopped by the cost guard, shares one rate budget between two
servers, verifies the audit hash chain (and fails it on an edited copy), runs the SQLite self-check, and prints
the audit summary.

To run the server for a real MCP client with one full-access token (the original mode):

```
.venv\Scripts\python scripts\make_demo_db.py
set SQLMCP_TOKEN=<a secret of 16+ characters>
.venv\Scripts\python -m readonly_sql_mcp
```

Or with several tokens and roles (see [Tokens and roles](#tokens-and-roles)):

```
.venv\Scripts\python -m readonly_sql_mcp.access new --name report-bot --role analyst
rem paste the printed entry into your copy of config\access.example.json
set SQLMCP_ACCESS_FILE=config\my-access.json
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

=== new in this round: roles, masks, pagination, explain, samples, rate limits ===

> [admin] page 2 (same sql + next_cursor)  [ok]
   columns: ['order_id', 'line_no', 'sku']
   [3, 3, 'DEMO-3002']
   ...
   truncated: True

> [admin] explain_query (plan only, the query does not run)  [ok]
   SEARCH orders USING INTEGER PRIMARY KEY (rowid=?)

> [analyst] mask attack: alias, expression, WHERE  [ok]
   columns: ['n', 'count(*)']
   [None, 8]
   truncated: False

> [analyst] mask attack: through the order_totals view  [ok]
   columns: ['customer']
   [None]
   truncated: False

> [catalog] allowlist attack: CTE named like an allowed table  [ERROR]
   Error executing tool run_select: Access denied: the query reads a table or column this role may not read, or a table that does not exist

> [catalog] rate limit 5 calls/minute
   call 5: ok
   call 6: refused: Error executing tool run_select: Rate limit: more than 5 calls per minute for this token

=== new in this round: partial masks, stable pages, expiry and revocation ===

> [support] partial mask last4 on customers.name  [ok]
   columns: ['customer_id', 'name']
   [1, '****tion']
   [2, '****pply']
   [3, '****nics']
   truncated: False

> [support] WHERE on a partially masked column  [ERROR]
   Error executing tool run_select: Access denied: a partially masked column cannot be used in WHERE, ON, USING, ORDER BY, GROUP BY or HAVING

> [admin] stable pages (SQLMCP_PAGE_CACHE_ROWS=50) with an INSERT between pages
   page 1 ids [1, 2, 3, 4, 5]  snapshot=True
   page 2 ids [6, 7, 8, 9, 10]  snapshot=True

> expired token: refused by the server (HTTP 401)

> revoked token: refused by the server (HTTP 401)

=== new in this round: count_rows, cost guard, shared rate limits, audit hash chain ===

> [admin] count_rows orders where status = SHIPPED  [ok]
   {"count": 248}

> [support] count_rows filter on the masked customers.name  [ERROR]
   Error executing tool count_rows: Access denied: a masked column cannot be used in where_equals: name

> [support] cost guard (max_scan_rows 100): SELECT ... FROM orders o WHERE status = 'OPEN'  [ERROR]
   Error executing tool run_select: Query rejected: full scan of orders

> [support] cost guard: the same table by its key  [ok]
   columns: ['order_id', 'status']
   [42, 'CANCELLED']
   truncated: False

> shared rate limits (SQLMCP_RATE_STATE): a second server on another port, same file
   [catalog] on server B: Error executing tool list_tables: Rate limit: more than 5 calls per minute for this token
   [admin] on server B: ok

> python -m readonly_sql_mcp.audit_summary --verify audit.log
   OK 42 chained lines in 1 file(s)
> the same check on a copy with line 1 edited (ok -> denied)
   FAIL audit-edited.log line 2: prev does not match the line before (a line was edited, deleted or added)

> python -m readonly_sql_mcp.selfcheck
SQLite 3.50.4 (Python 3.14.0)
  PASS  allowlist: direct read
  ...
  PASS  mask last4: WHERE
13 passed, 0 failed

> python -m readonly_sql_mcp.audit_summary audit.log
files: 1  events: 42  unreadable lines: 0
tool calls: 36  ok 21, rejected 6, denied 4, rate_limited 4, timeout 1
by token:
  demo-admin      ok 12, rejected 5, timeout 1
  demo-analyst    ok 4
  demo-catalog    rate_limited 4, ok 3, denied 2
  demo-support    ok 2, denied 2, rejected 1
auth failures: 6  127.0.0.1 6
```

## Tools

| Tool | Input | Returns |
|---|---|---|
| `list_tables` | none | the table and view names this token may read |
| `describe_table` | `table` | column, type, nullable, primary key, and `mask` for a masked column |
| `run_select` | `sql`, optional `cursor` | `columns`, `rows`, `truncated`, `next_cursor`, `snapshot` |
| `explain_query` | `sql` | `plan`: the query plan steps; the query does not run |
| `sample_rows` | `table`, `n` (1-20, default 5) | the first `n` rows, masks applied |
| `count_rows` | `table`, optional `where_equals` (column to value) | `count`; equality filters only |

| Resource | Returns |
|---|---|
| `schema://summary` | JSON: the role, and each table this token may read with its columns, types and masks |

## Safety layers

| # | Layer | Where | What it stops |
|---|---|---|---|
| 1 | SELECT-only validator | `validator.py` | stacked statements, comments, CTE writes (`WITH ... DELETE`), `PRAGMA`, `ATTACH`, `SELECT INTO`, `EXEC`, `xp_` procedures, unterminated quotes |
| 2 | Read-only connection | `backends.py` | SQLite opens with `mode=ro` and `PRAGMA query_only=ON`; SQL Server uses `readonly=True` and `ApplicationIntent=ReadOnly` |
| 3 | SQLite authorizer | `backends.py` | every action except SELECT/READ/FUNCTION is denied at compile time, plus `load_extension` and reads from attached or temp databases |
| 4 | Row limit | `backends.py` | fetches `max_rows + 1`, returns `max_rows`, sets `truncated` |
| 5 | Query timeout | `backends.py` | SQLite progress handler aborts past the deadline; SQL Server uses the per-statement timeout |
| - | Bearer token | `server.py` | ASGI middleware; the token's SHA-256 is compared in constant time with every known hash; 401 without a valid token |
| - | Table allowlist | `backends.py` | the SQLite authorizer denies a read of any table outside the role, also inside views, CTEs and subqueries |
| - | Column masks | `backends.py` | the SQLite authorizer turns a masked column into NULL, or refuses the query; partial masks read through a temporary view |
| - | Expiry and revocation | `access.py` | 401 for an expired token or a token on the revocation list |
| - | Rate limit | `access.py`, `ratestate.py` | sliding one-minute window per token, in memory or shared through a SQLite file |
| - | Cost guard | `costguard.py` | refuses a full scan of a table with more rows than the limit, before the query runs |
| - | Audit log | `audit.py` | one JSON line per tool call (token name, role, tool, SQL, outcome, ms, row count) and per failed login; the token is never written; the file rotates; each line holds the hash of the line before it |

The tests attack layer 1 through the MCP tool, and attack layers 2-5 directly with the validator bypassed,
so each layer is shown to hold on its own.

## Tokens and roles

Set `SQLMCP_ACCESS_FILE` to a JSON file with roles and tokens. The file holds only the SHA-256 of each token,
so a leaked copy of the file does not leak a token. `config/access.example.json`:

```json
{
  "roles": {
    "admin":   {"tables": "*"},
    "analyst": {"tables": ["customers", "orders", "order_lines", "products", "order_totals"],
                "masks": {"customers.name": "null"}, "rate_per_minute": 60},
    "support": {"tables": ["customers", "orders"], "masks": {"customers.name": "last4"},
                "max_scan_rows": 100},
    "catalog": {"tables": ["products"], "masks": {"products.unit_price": "deny"}, "rate_per_minute": 10}
  },
  "tokens": [
    {"name": "report-bot", "role": "analyst", "sha256": "4fa081c7..."},
    {"name": "price-widget", "role": "catalog", "sha256": "a96a2dfd...", "rate_per_minute": 5}
  ]
}
```

- `tables` is `"*"` or a list. Names are not case sensitive.
- A view is a table for the allowlist. To use a view, list the view and every table it reads.
- `python -m readonly_sql_mcp.access new --name NAME --role ROLE [--days N]` prints a random token once and
  the entry to paste. The server never stores or logs the token. See
  [Token expiry and revocation](#token-expiry-and-revocation).
- The server refuses to start if the file has an unknown role, a bad hash, a repeated name or hash, a bad mask,
  or a bad `expires` date.
- Without `SQLMCP_ACCESS_FILE`, `SQLMCP_TOKEN` works as before: one token, role `full`, all tables.

## Column masks

A mask is `"table.column": "<action>"`. The action is `null`, `deny`, or a partial mask: `last4`, `first1` or
`hash`. A mask names a table column, not a view column.

- `null`: the database reads the column as NULL. This holds everywhere in the query: the select list, aliases,
  expressions, `WHERE`, `ORDER BY`, `GROUP BY`, joins, CTEs, subqueries and views. So `WHERE name LIKE 'A%'`
  matches nothing and cannot be used to guess values.
- `deny`: any query that touches the column fails with "Access denied", also `SELECT *`.

Why it cannot be bypassed: the check is not on the SQL text. SQLite calls the authorizer for every column it
reads while it compiles the statement, with the real table and column name. An alias, an expression or a view
does not change that name. `tests/test_attacks.py` runs 58 bypass attempts (aliases, `upper()`, `hex()`,
`CAST AS BLOB`, `json_object`, `group_concat`, `UNION`, CTEs, views, `rowid` of a masked key, `LIKE` and
`CASE` inference, CTEs named like an allowed table, `sqlite_schema`, `pragma_table_info`, `temp.`, `dbstat`)
against the backend with no validator and again through the MCP tools.

### Partial masks: last4, first1, hash

| Action | `Acme Distribution` reads as |
|---|---|
| `last4` | `****tion` (4 characters or fewer: `****`) |
| `first1` | `A***` |
| `hash` | `9fae987b4889`: the first 12 hex characters of SHA-256; the same value gives the same hash |

The authorizer cannot change a value, so the backend does this for each query of a role with partial masks:

1. It opens a second, read-only handle on the same file under a random name (128 bits, new per query).
2. It registers `mask_last4`, `mask_first1` and `mask_hash` as deterministic SQL functions.
3. It makes a temporary view with the table's own name, which shows `mask_last4(name) AS name`. An unqualified
   `customers` finds the temporary view first.
4. The authorizer denies a read of the raw column from `main` (`main.customers`, a CTE over it, or a view in
   the file such as `order_totals`), and any read of `temp.sqlite_master`, which holds the random name.

So an alias, an expression, `hex()`, a CTE or a subquery can only see the masked value. `null` and `deny` masks
on the same table still apply. As a second guard, the backend refuses a query that reads a partially masked
column and names it after `WHERE`, `ON`, `USING`, `ORDER BY`, `GROUP BY` or `HAVING`, with "Access denied: a
partially masked column cannot be used in ...". `explain_query` shows the plan without the random name.
`hash` is not salted: a caller who guesses a value can check the guess. Use `null` or `deny` for values with few
possible values.

One attack found during this work: SQLite passes the name of a CTE in the same argument as the name of a view.
An early version trusted that argument to let a listed view read its base tables, so
`WITH order_totals AS (SELECT name FROM customers) SELECT * FROM order_totals` got through. The authorizer now
checks the real table of every read and ignores the view argument. The test for it stays in the suite.

## Pagination

When `truncated` is true, `run_select` returns `next_cursor`. Call `run_select` again with the same `sql` and
`cursor=next_cursor` for the next page. The cursor is opaque and signed with HMAC-SHA-256. It is bound to the
SQL text and the token name, so it does not work with other SQL, with another token, or after an edit.
The server skips the rows of earlier pages, so a page costs the read of all rows before it. Use `ORDER BY`
for a stable order. Cursors stop working when the server restarts (the key is random per process).

## explain_query, sample_rows and schema://summary

- `explain_query` validates the SQL like `run_select`, then runs `EXPLAIN QUERY PLAN`. SQLite compiles the
  statement but does not run it, so a query that would never end returns its plan at once. The allowlist and
  the masks apply at compile time, so a forbidden query cannot be explained either.
- `sample_rows` reads the first `n` rows (1-20) of one table. The name must match a listed table exactly
  (any case); the server then quotes it, so a name cannot carry SQL.
- `schema://summary` gives a model the whole allowed schema in one read.

## Token expiry and revocation

- A token entry can hold `"expires": "2026-12-31T00:00:00Z"` (ISO 8601 with a time zone). From that moment
  the token gets HTTP 401. A date that does not parse, or has no zone, stops the server at start-up.
- `access new --name NAME --role ROLE --days 90` prints the token, the expiry, and the entry with `expires`.
- `SQLMCP_REVOKED_FILE` names a text file with one token name per line (`#` lines and blank lines are
  skipped). A token on the list gets HTTP 401. The server reads the file again when its mtime changes, at most
  every 5 seconds, so an edit works without a restart. If the file is gone later, the last list stays in force;
  if it is missing at start-up, the server does not start.
- The audit log writes `"event": "auth_failed"` with `"reason": "expired"` or `"reason": "revoked"`. A
  failure for an unknown token has no `reason`, as before.

## Stable pagination

Set `SQLMCP_PAGE_CACHE_ROWS=N` (default `0`, off). The first `run_select` call then reads up to N rows, returns
the first page, and keeps the rows in memory for 120 seconds. The next pages read those rows, so an INSERT or
UPDATE between pages does not shift them. The result has `"snapshot": true` when the page comes from the
kept rows.

- The snapshot is bound to the token name and the SQL text, like the cursor. Another token or other SQL gets
  "invalid cursor".
- After 120 seconds a cursor gives "the page snapshot expired ...; run the query again without a cursor".
- Past N rows, pages run the query again as before (`"snapshot": false`). N must be larger than
  `SQLMCP_MAX_ROWS` to have an effect. At most 64 snapshots are kept; the oldest goes first.
- With the cache off, `snapshot` is always `false` and pages run the query again.

## Keyword precision

The deny-list does not apply to a name after a dot (`t.set`, `"t".update`) or in quotes (`"set"`). A forbidden
word in statement position is still blocked. The rule is narrow on purpose:

- No space after the dot, and the part before it must be a name or a quoted name. `SELECT 1.INTO t` and
  `SELECT t. INTO x` stay blocked.
- A qualified name followed by `(` is a call, so `x.load_extension(...)` and `dbo.OPENQUERY(...)` stay blocked.
- The check for `xp_` and `sp_` procedures still reads the full text, so `master.dbo.xp_cmdshell` is blocked.

SQLite itself does not parse some keywords after a dot (`t.set` is a syntax error there; quote it as `t."set"`).

## Shared rate limits

Set `SQLMCP_RATE_STATE` to the path of a SQLite file (default: not set, so each process counts in memory as
before). All server processes on one host that use the same file share one budget per token.

- Each allowed call adds one row (token name, time). A call is allowed when the token has fewer rows than its
  limit in the last 60 seconds: the same sliding window as the in-memory limiter.
- Each check runs in one write transaction (`BEGIN IMMEDIATE`) in WAL mode, so two processes cannot both take
  the last free slot. A test starts two processes that each try 10 calls with a limit of 10; exactly 10 pass.
- Each check deletes rows older than 60 seconds, so the file stays small.
- Fail closed: if the file is not a SQLite database, the server does not start. If it goes bad later, every
  call of a rate-limited token is refused with "Rate limit: the shared rate state cannot be read; the call is
  refused". A token with no limit does not touch the file.
- The times are wall-clock times (`time.time`), so all processes must run on one host. A network file system
  is not supported: SQLite locks are not reliable there.

## Query cost guard

Set `SQLMCP_MAX_SCAN_ROWS=N` (default `0`, off), or give a role `"max_scan_rows": N`. The role value wins;
`0` in a role turns the guard off for that role. Before `run_select` or `count_rows` runs a query, the server
compiles it with `EXPLAIN` (the query does not run) and finds each table that the query reads from start to
end without an index. If one of those tables has more than N rows, the call fails with
`Query rejected: full scan of <table>`.

- A search by key or index passes, and so does a scan of a covering index.
- `LIMIT` does not help: `SELECT * FROM big LIMIT 1` is still a full scan in the plan and is refused.
- Aliases, views, CTEs, subqueries and `UNION` cannot hide a scan. The guard reads the bytecode of `EXPLAIN`
  and maps each table cursor to its real table through its root page. It does not read the text of
  `EXPLAIN QUERY PLAN`, because that text shows the alias (`SCAN o`), not the table name.
- Row counts are kept for 60 seconds per table.
- The query compiles with the role's allowlist and masks first, so a forbidden table fails with the usual
  "Access denied" message. The guard only names a table that the role may read.
- The guard is SQLite only. With a limit set, the SQL Server backend refuses every query (it fails closed).

## count_rows

`count_rows(table, where_equals)` returns `{"count": n}`. `where_equals` is optional and maps column names
to values; a row counts when every listed column equals its value (`null` matches NULL).

- The table must be allowed for the role. An unknown table and a forbidden table give the same error.
- Each column name must match a column of the table (any case). The server writes the real name from the
  schema, quoted; the values are bound parameters, so neither can carry SQL.
- A masked column (`null`, `deny` or a partial mask) cannot be a filter: "Access denied: a masked column
  cannot be used in where_equals: <column>". A filter on it would let a caller test guesses.
- Values must be text, a number or `null`. The cost guard applies.
- The audit line holds the table and the filter column names, not the filter values.

## Audit hash chain

Each audit line has `prev`: the SHA-256 (hex) of the bytes of the line before it, without the line end. The
first line of a new log has 64 zeros. After a rotation, the first line of the new file holds the hash of the
last line of the old file, and a restart continues the chain from the last line on disk. Check a log and its
rotated files:

```
.venv\Scripts\python -m readonly_sql_mcp.audit_summary --verify audit.log
```

It exits 0 and prints `OK <n> chained lines in <m> file(s)`, or exits 1 and prints the first line that does
not match. An edited, deleted or added line breaks the chain at the line after it. A log written before this
version has no `prev`: it verifies as `unchained` (exit 0 with a note). New lines after an upgrade link to the
last old line.

The chain shows changes inside the log. It does not show the removal of lines at the end of the newest file,
and a person who can write the file can also write a new, valid chain. Copy the log to another system (or
store the newest `prev` value elsewhere) when that matters. One audit file must have one writer process.

## Self-check after an upgrade

The allowlist and masks rely on SQLite reporting every read to the authorizer. After you change the Python or
SQLite version, run:

```
.venv\Scripts\python -m readonly_sql_mcp.selfcheck
```

It prints the SQLite version, makes a small temporary database, and runs 13 probes: allowlist reads through
subqueries, CTEs and views, `sqlite_schema`, and each mask kind in the select list and in `WHERE`. It exits 1
when a probe fails. The tests prove that an authorizer that allows every read makes it fail. CI runs it on each
operating system and Python version.

## Audit log rotation and summary

The audit file rotates at `SQLMCP_AUDIT_MAX_BYTES` and keeps `SQLMCP_AUDIT_BACKUPS` old files
(`audit.log.1` is the newest). Summarize the log and its old files:

```
.venv\Scripts\python -m readonly_sql_mcp.audit_summary audit.log
.venv\Scripts\python -m readonly_sql_mcp.audit_summary audit.log --json
```

It prints the outcome counts, calls and p50/p95 time per tool, outcomes per token, failed logins per client,
and the five most common errors.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `SQLMCP_ACCESS_FILE` | (none) | access file with roles and token hashes; when set, `SQLMCP_TOKEN` is not used |
| `SQLMCP_REVOKED_FILE` | (none) | text file of revoked token names, one per line |
| `SQLMCP_PAGE_CACHE_ROWS` | `0` (off) | rows kept per query for stable pages |
| `SQLMCP_RATE_STATE` | (none: in memory) | SQLite file for rate limits shared by processes on one host |
| `SQLMCP_MAX_SCAN_ROWS` | `0` (off) | cost guard: refuse a full scan of a table with more rows; a role's `max_scan_rows` wins |
| `SQLMCP_TOKEN` | (required without an access file) | one full-access bearer token, 16+ characters |
| `SQLMCP_RATE_PER_MINUTE` | `0` (no limit) | default calls per minute per token, when the role or token sets none |
| `SQLMCP_DB_URL` | `sqlite:///data/demo.db` | backend URL |
| `SQLMCP_MAX_ROWS` | `200` | row limit per query |
| `SQLMCP_TIMEOUT_S` | `5` | query time limit, seconds |
| `SQLMCP_AUDIT_LOG` | `audit.log` | audit file path |
| `SQLMCP_AUDIT_MAX_BYTES` | `5000000` | rotate at this size; `0` turns rotation off |
| `SQLMCP_AUDIT_BACKUPS` | `5` | number of old audit files to keep |
| `SQLMCP_HOST` / `SQLMCP_PORT` | `127.0.0.1` / `8765` | listen address |

## Optional: SQL Server

`SqlServerBackend` in `backends.py` uses pyodbc (`pip install pyodbc`) and the Microsoft ODBC driver:

```
set SQLMCP_DB_URL=mssql+odbc://Driver={ODBC Driver 18 for SQL Server};Server=myhost;Database=mydb;UID=reader;PWD=...;Encrypt=yes
```

Use a login that is only in `db_datareader`. The database permission is the real guard; the validator and
the read-only connection flags are extra layers. SQL Server has no equivalent of the SQLite authorizer, so the
SQL Server backend refuses a role with a table list or masks (it fails closed). Use database permissions,
views or Dynamic Data Masking there, and give the token a role with `"tables": "*"`. `explain_query` is not
available for SQL Server.

## Design notes

- The validator does not parse SQL. It blanks out string literals and quoted identifiers, then applies plain
  rules: one statement, no comments, first word `SELECT` or `WITH`, no forbidden keyword. It prefers a false
  reject over a false accept. `REPLACE(...)` the string function is allowed; `REPLACE` the statement is not.
  See [Keyword precision](#keyword-precision) for names after a dot.
- The backend is a small class with a few methods. Add a backend by writing one class and a URL prefix in
  `make_backend`.
- Transport is stateless streamable HTTP with JSON responses, which suits a load balancer or an API gateway.
- Built on the official `mcp` Python SDK 2.x (`mcp.server.mcpserver.MCPServer`).
- The bearer middleware finds the caller and puts it in a `contextvars.ContextVar` for the request. Every tool
  and the resource read the caller from there. An HTTP request with no valid caller never reaches a tool.
- Token hashes are plain SHA-256, not a slow password hash. That is enough for random tokens of 32 bytes made
  by the `access new` command; it is not enough for short tokens that people choose.
- Errors for a forbidden table and a missing table are the same, so a restricted token cannot probe which
  tables exist.

## Limits

- Tokens are static bearer secrets with an optional expiry. There is no OAuth.
- Shared rate limits work for processes on one host only. Without `SQLMCP_RATE_STATE`, each process counts
  on its own.
- Allowlists and masks are enforced only on SQLite.
- A partially masked column cannot be filtered, sorted, grouped or joined on, and a view in the database file
  that reads it is refused for that role. The check on those clauses reads column names in the SQL text, so it
  also refuses some harmless queries.
- Page snapshots live in the memory of one process and are lost on a restart. Past `SQLMCP_PAGE_CACHE_ROWS`
  rows, pages run the query again.
- A read can still be expensive: the cost guard sees full table scans only, not a costly join, sort or
  recursive CTE. Row limits and timeouts bound the rest. The row count for the guard is a `count(*)`, which
  is itself a scan on a very large table (once per 60 seconds per table). Masks protect the columns you list,
  and no others; also restrict what the database login can see.
- The audit hash chain does not show lines cut from the end of the newest file, and it needs one writer
  process per audit file.
- The SQL Server backend is not covered by the automated tests.
- No TLS in the server. Run it behind a TLS proxy outside localhost.

## Tests

```
.venv\Scripts\python -m unittest discover -s tests -t .
.venv\Scripts\python -m readonly_sql_mcp.selfcheck
```

## License

MIT. See `LICENSE`.
