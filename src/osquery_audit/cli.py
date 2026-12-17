"""Command line interface for osquery-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from osquery_audit import __version__
from osquery_audit.analyzer import analyze
from osquery_audit.parser import ParsedOsquery, merge, parse_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osquery-audit",
        description="Audit osquery configuration for weak event, TLS and schedule settings.",
    )
    parser.add_argument("files", nargs="+", help="osquery JSON configuration files to audit.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when at least one finding is reported.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['options']} option(s), "
        f"{summary['queries']} scheduled query(ies), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky osquery settings found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    parsed = ParsedOsquery()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.options, parsed.schedule, min_severity=args.min_severity)
    result["summary"]["files_scanned"] = scanned
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    result["errors"] = errors
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    if scanned == 0 and errors:
        return 2
    if args.fail_on_findings and result["findings"]:
        return 1
    return 0
