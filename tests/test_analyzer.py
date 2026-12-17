from typing import Any

from osquery_audit.analyzer import analyze
from osquery_audit.parser import ScheduleEntry


def test_detects_all_risky_options_and_schedules() -> None:
    options: dict[str, Any] = {
        "disable_events": True,
        "disable_audit": True,
        "tls_allow_unsigned": True,
        "enable_tls": False,
        "extensions_autoload": True,
        "host_identifier": "NONE",
    }
    schedule = [
        ScheduleEntry("disabled", "SELECT 1;", 60, True),
        ScheduleEntry("slow", "SELECT 2;", 86400, False),
        ScheduleEntry("missing", "SELECT 3;", None, False),
        ScheduleEntry("zero", "SELECT 4;", 0, False),
        ScheduleEntry("fast", "SELECT 5;", 300, False),
    ]
    result = analyze(options, schedule)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["events_disabled"]["severity"] == "high"
    assert rules["audit_disabled"]["severity"] == "high"
    assert rules["tls_verify_disabled"]["severity"] == "medium"
    assert rules["extension_autoload"]["severity"] == "medium"
    assert rules["disabled_query"]["count"] == 1
    assert rules["host_identifier_none"]["severity"] == "medium"
    assert rules["long_interval"]["count"] == 1
    assert rules["missing_interval"]["count"] == 2
    assert rules["tls_disabled"]["severity"] == "low"
    assert result["summary"]["options"] == 6
    assert result["summary"]["queries"] == 5
    assert result["findings"][0]["severity"] == "high"
    assert "schedule[disabled]" in rules["disabled_query"]["examples"][0]


def test_clean_config_and_severity_filter() -> None:
    options: dict[str, Any] = {
        "disable_events": False,
        "disable_audit": False,
        "tls_allow_unsigned": False,
        "enable_tls": True,
        "extensions_autoload": False,
        "host_identifier": "hostname",
    }
    schedule = [ScheduleEntry("ok", "SELECT 1;", 300, False)]
    assert analyze(options, schedule)["findings"] == []

    low = analyze({"enable_tls": False}, [])
    assert [item["rule"] for item in low["findings"]] == ["tls_disabled"]
    medium = analyze({"enable_tls": False}, [], min_severity="medium")
    assert medium["findings"] == []
    high = analyze({}, [], min_severity="high")
    assert high["findings"] == []
    assert analyze({}, [])["findings"] == []


def test_missing_interval_edges_and_unknown_severity() -> None:
    schedule = [
        ScheduleEntry("neg", "SELECT 1;", -5, False),
        ScheduleEntry("limit", "SELECT 2;", 86399, False),
    ]
    result = analyze({}, schedule)
    assert [item["rule"] for item in result["findings"]] == ["missing_interval"]
    fallback = analyze({}, schedule, min_severity="unknown")
    assert len(fallback["findings"]) == 1
