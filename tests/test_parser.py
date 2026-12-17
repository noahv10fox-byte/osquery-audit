import json

from osquery_audit.parser import ParsedOsquery, merge, parse_text


def test_parse_options_and_schedule() -> None:
    document = {
        "options": {"Disable_Events": True, "enable_tls": True},
        "schedule": {
            "processes": {"query": " SELECT * FROM processes; ", "interval": 300},
            "disabled_one": {"query": "SELECT 1;", "interval": 60, "disabled": True},
            "no_interval": {"query": "SELECT 2;", "disabled": "yes"},
        },
    }
    parsed = parse_text(json.dumps(document), source="osquery.conf")
    assert parsed.options == {"disable_events": True, "enable_tls": True}
    assert [(e.name, e.interval, e.disabled) for e in parsed.schedule] == [
        ("processes", 300, False),
        ("disabled_one", 60, True),
        ("no_interval", None, False),
    ]
    assert parsed.schedule[0].query == "SELECT * FROM processes;"
    assert parsed.malformed_lines == []


def test_parse_malformed_documents() -> None:
    assert parse_text("", "a").malformed_lines == [("a", 1, "empty document")]
    invalid = parse_text("{\n  bad\n}", "a")
    assert invalid.malformed_lines[0][0] == "a"
    assert invalid.malformed_lines[0][1] == 2
    assert parse_text("[]", "a").malformed_lines == [("a", 1, "root value must be an object")]
    bad_types = parse_text(json.dumps({"options": [], "schedule": []}), "a")
    assert [item[2] for item in bad_types.malformed_lines] == [
        "options must be an object",
        "schedule must be an object",
    ]


def test_parse_invalid_schedule_entries_and_merge() -> None:
    document = {
        "schedule": {
            "not_object": "SELECT 1;",
            "no_query": {"interval": 60},
            "bad_interval": {"query": "SELECT 1;", "interval": "sixty"},
            "bool_interval": {"query": "SELECT 1;", "interval": True},
            "good": {"query": "SELECT 3;", "interval": 10},
        }
    }
    parsed = parse_text(json.dumps(document), source="b")
    assert [e.name for e in parsed.schedule] == ["good"]
    assert len(parsed.malformed_lines) == 4
    assert [item[1] for item in parsed.malformed_lines] == [1, 2, 3, 4]
    target = ParsedOsquery()
    merge(target, parse_text(json.dumps({"options": {"a": 1}}), source="x"))
    merge(target, parsed)
    assert target.options == {"a": 1}
    assert [e.name for e in target.schedule] == ["good"]
    assert len(target.malformed_lines) == 4
    assert parse_text(json.dumps({}), "empty").schedule == []
