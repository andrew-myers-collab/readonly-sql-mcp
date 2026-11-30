"""Summarize the audit log, rotated files included.

    python -m readonly_sql_mcp.audit_summary audit.log
    python -m readonly_sql_mcp.audit_summary audit.log --json
"""

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


def log_files(path):
    """Return the rotated files oldest first (audit.log.5 ... audit.log.1), then audit.log."""
    path = Path(path)
    rotated = []
    for p in path.parent.glob(path.name + ".*"):
        m = re.fullmatch(re.escape(path.name) + r"\.(\d+)", p.name)
        if m:
            rotated.append((int(m.group(1)), p))
    files = [p for _, p in sorted(rotated, reverse=True)]
    if path.exists():
        files.append(path)
    return files


def summarize(path):
    files = log_files(path)
    events, bad = [], 0
    for f in files:
        for line in f.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                bad += 1
    tools = [e for e in events if e.get("event") == "tool"]
    auth = [e for e in events if e.get("event") == "auth_failed"]
    ms_by_tool = defaultdict(list)
    by_token = defaultdict(Counter)
    for e in tools:
        ms_by_tool[e.get("tool")].append(e.get("ms") or 0)
        by_token[e.get("token", "?")][e.get("outcome")] += 1
    return {
        "files": [str(f) for f in files],
        "events": len(events),
        "unreadable_lines": bad,
        "first": events[0]["ts"] if events else None,
        "last": events[-1]["ts"] if events else None,
        "tool_calls": len(tools),
        "outcomes": dict(Counter(e.get("outcome") for e in tools).most_common()),
        "tools": {t: {"calls": len(ms), "p50_ms": _pct(ms, 50), "p95_ms": _pct(ms, 95)}
                  for t, ms in sorted(ms_by_tool.items(), key=lambda kv: -len(kv[1]))},
        "tokens": {t: dict(c.most_common()) for t, c in sorted(by_token.items())},
        "auth_failures": len(auth),
        "auth_failures_by_client": dict(Counter(e.get("client") for e in auth).most_common()),
        "top_errors": Counter(e["error"] for e in tools if e.get("error")).most_common(5),
    }


def _pct(values, pct):
    """Nearest-rank percentile."""
    ordered = sorted(values)
    rank = max(1, -(-pct * len(ordered) // 100))  # ceiling
    return ordered[rank - 1]


def render(s):
    out = [f"files: {len(s['files'])}  events: {s['events']}  unreadable lines: "
           f"{s['unreadable_lines']}",
           f"period: {s['first']} .. {s['last']}",
           f"tool calls: {s['tool_calls']}  "
           + ", ".join(f"{k} {v}" for k, v in s["outcomes"].items()),
           "by tool:"]
    out += [f"  {t:<15} {v['calls']:>5} calls  p50 {v['p50_ms']} ms  p95 {v['p95_ms']} ms"
            for t, v in s["tools"].items()]
    out.append("by token:")
    out += [f"  {t:<15} " + ", ".join(f"{k} {n}" for k, n in c.items())
            for t, c in s["tokens"].items()]
    out.append(f"auth failures: {s['auth_failures']}  "
               + ", ".join(f"{k} {v}" for k, v in s["auth_failures_by_client"].items()))
    if s["top_errors"]:
        out.append("top errors:")
        out += [f"  {n:>4}  {msg}" for msg, n in s["top_errors"]]
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m readonly_sql_mcp.audit_summary",
                                     description="Summarize the audit log and its rotated files.")
    parser.add_argument("path", nargs="?", default="audit.log")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    summary = summarize(args.path)
    if not summary["files"]:
        parser.exit(1, f"no audit file at {args.path}\n")
    print(json.dumps(summary, indent=1) if args.json else render(summary))


if __name__ == "__main__":
    main()
