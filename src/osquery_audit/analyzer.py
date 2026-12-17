"""Heuristic checks for osquery configuration."""

from __future__ import annotations

from typing import Any

from osquery_audit.parser import ScheduleEntry

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
MAX_INTERVAL = 86400


def analyze(
    options: dict[str, Any],
    schedule: list[ScheduleEntry],
    min_severity: str = "low",
) -> dict[str, Any]:
    """Analyze osquery options and scheduled queries."""

    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}

    def hit(rule: str, example: str) -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            bucket.append(example)

    if options.get("disable_events") is True:
        hit("events_disabled", "options.disable_events = true")
    if options.get("disable_audit") is True:
        hit("audit_disabled", "options.disable_audit = true")
    if options.get("tls_allow_unsigned") is True:
        hit("tls_verify_disabled", "options.tls_allow_unsigned = true")
    if options.get("enable_tls") is False:
        hit("tls_disabled", "options.enable_tls = false")
    if options.get("extensions_autoload") is True:
        hit("extension_autoload", "options.extensions_autoload = true")
    if str(options.get("host_identifier", "")).lower() == "none":
        hit("host_identifier_none", "options.host_identifier = none")

    for entry in schedule:
        example = f"schedule[{entry.name}]"
        if entry.disabled:
            hit("disabled_query", f"{example}: disabled = true")
        if entry.interval is None or entry.interval <= 0:
            hit("missing_interval", f"{example}: interval = {entry.interval}")
        elif entry.interval >= MAX_INTERVAL:
            hit("long_interval", f"{example}: interval = {entry.interval}")

    meta = {
        "events_disabled": ("high", "event collection is disabled"),
        "audit_disabled": ("high", "audit collection is disabled"),
        "tls_verify_disabled": ("medium", "TLS remote server certificate verification is disabled"),
        "extension_autoload": ("medium", "extensions can autoload from disk without a manager"),
        "disabled_query": ("medium", "a scheduled query is disabled"),
        "host_identifier_none": ("medium", "host identifier is set to none"),
        "long_interval": ("low", "scheduled query interval is 24 hours or longer"),
        "missing_interval": ("low", "scheduled query has no positive interval"),
        "tls_disabled": ("low", "TLS is disabled in options"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "options": len(options),
            "queries": len(schedule),
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
