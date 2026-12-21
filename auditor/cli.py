"""Command-line interface.

Exit codes are designed for CI gates:
  0  audit ran, no finding at/above the --fail-on severity
  1  audit ran, findings at/above --fail-on (default: high)
  2  usage / input error (missing file, unreadable input)
Bad *content* inside a log is never an exit-2 error: it is reported as
parse errors in the audit itself.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from . import __version__
from .report import (render_html, render_json, render_markdown,
                     render_sarif, render_text)
from .rules import AuditConfig, audit_text, rule_catalog
from .server import serve

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _add_audit_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--budget", type=float, default=5.0,
                   help="whole-run cost ceiling in USD (default 5)")
    p.add_argument("--format", choices=("text", "md", "json", "html", "sarif"),
                   default="text", help="report format (default text)")
    p.add_argument("--out", metavar="FILE",
                   help="write the report to FILE instead of stdout")
    p.add_argument("--token-budget", type=int, default=200_000,
                   help="whole-run token ceiling, 0 = off (default 200000)")
    p.add_argument("--disable", default="",
                   help="comma-separated rule ids/prefixes to skip, "
                        "e.g. TOOL-package-install,PRIV")
    p.add_argument("--config", metavar="FILE",
                   help="JSON config file (budget_usd, token_budget, "
                        "disabled_rules, thresholds); flags override it")
    p.add_argument("--fail-on", choices=tuple(_SEVERITY_ORDER) + ("never",),
                   default="high",
                   help="exit 1 if a finding is at/above this severity "
                        "(default high; 'never' always exits 0)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-run-auditor",
        description="Audit AI agent run logs for prompt injection, "
                    "dangerous tool use, unapproved irreversible "
                    "actions, secret leakage and cost anomalies.")
    parser.add_argument("--version", action="version",
                        version=f"agent-run-auditor {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="audit a log file (or - for stdin)")
    p_audit.add_argument("file", help="log file path, or - to read stdin")
    _add_audit_args(p_audit)

    p_demo = sub.add_parser("demo", help="audit the bundled example logs")
    p_demo.add_argument("--example", default="mixed-incident.jsonl",
                        help="example file name (default mixed-incident.jsonl)")
    _add_audit_args(p_demo)

    p_serve = sub.add_parser("serve", help="start the local Web UI")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)

    sub.add_parser("examples", help="list bundled example logs")
    sub.add_parser("rules", help="list every rule id this build can emit")
    return parser


_CONFIG_KEYS = {"budget_usd", "spike_multiplier", "spike_floor_usd",
                "repeat_tool_limit", "error_storm_limit", "chain_window",
                "token_budget", "context_bloat_chars", "disabled_rules"}


def _load_config(args: argparse.Namespace) -> AuditConfig | None:
    """Config file (if any) under explicit flags. None = usage error."""
    values: dict = {}
    config_path = getattr(args, "config", None)
    if config_path:
        try:
            raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: cannot read config: {exc}", file=sys.stderr)
            return None
        if not isinstance(raw, dict):
            print("error: config must be a JSON object", file=sys.stderr)
            return None
        unknown = set(raw) - _CONFIG_KEYS
        if unknown:
            print(f"error: unknown config keys: {sorted(unknown)}",
                  file=sys.stderr)
            return None
        values.update(raw)
    budget = getattr(args, "budget", 5.0)
    if not math.isfinite(budget):
        print("error: --budget must be a finite number", file=sys.stderr)
        return None
    values["budget_usd"] = max(budget, 0.0)
    values["token_budget"] = max(getattr(args, "token_budget", 200_000), 0)
    disable = getattr(args, "disable", "") or ""
    if disable:
        values["disabled_rules"] = tuple(
            d.strip() for d in disable.split(",") if d.strip())
    elif isinstance(values.get("disabled_rules"), list):
        values["disabled_rules"] = tuple(values["disabled_rules"])
    try:
        return AuditConfig(**values)
    except TypeError as exc:
        print(f"error: bad config: {exc}", file=sys.stderr)
        return None


def _run_audit(text: str, source: str, args: argparse.Namespace) -> int:
    config = _load_config(args)
    if config is None:
        return 2
    result = audit_text(text, source_name=source, config=config)
    render = {"text": render_text, "md": render_markdown,
              "json": render_json, "html": render_html,
              "sarif": render_sarif}[args.format]
    report = render(result)
    if args.out:
        try:
            Path(args.out).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote {args.out} — risk {result.risk_score}/100 "
              f"({result.grade}), {len(result.findings)} finding(s).")
    else:
        print(report)
    if args.fail_on == "never":
        return 0
    threshold = _SEVERITY_ORDER[args.fail_on]
    return 1 if any(_SEVERITY_ORDER[f.severity] >= threshold
                    for f in result.findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "demo"  # bare run = show the demo

    if command == "serve":
        serve(host=args.host, port=args.port)
        return 0
    if command == "rules":
        for row in rule_catalog():
            extra = (f"  signals: {', '.join(row['signals'])}"
                     if row["signals"] else "")
            print(f"{row['rule_id']:<28} {row['category']}{extra}")
        return 0
    if command == "examples":
        for path in sorted(_EXAMPLES.glob("*.jsonl")):
            print(path.name)
        return 0
    if command == "demo":
        if not hasattr(args, "budget"):  # bare invocation defaults
            args.budget, args.format, args.out, args.fail_on = 5.0, "text", None, "never"
            args.token_budget, args.disable, args.config = 200_000, "", None
            args.example = "mixed-incident.jsonl"
        path = _EXAMPLES / Path(args.example).name
        if not path.is_file():
            print(f"error: no such example: {args.example}", file=sys.stderr)
            return 2
        return _run_audit(path.read_text(encoding="utf-8", errors="replace"),
                          path.name, args)
    # audit
    if args.file == "-":
        return _run_audit(sys.stdin.read(), "<stdin>", args)
    path = Path(args.file)
    if not path.is_file():
        print(f"error: file not found: {args.file}", file=sys.stderr)
        return 2
    return _run_audit(path.read_text(encoding="utf-8", errors="replace"),
                      path.name, args)


if __name__ == "__main__":
    raise SystemExit(main())
