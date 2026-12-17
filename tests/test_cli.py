import json
from pathlib import Path
from typing import Any

from osquery_audit import __version__
from osquery_audit.cli import main, render_text


def write_config(path: Path) -> None:
    document = {
        "options": {"disable_events": True, "enable_tls": False},
        "schedule": {
            "slow": {"query": "SELECT 1;", "interval": 86400},
            "ok": {"query": "SELECT 2;", "interval": 300},
        },
    }
    path.write_text(json.dumps(document) + "\n", encoding="utf-8")


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "osquery.conf"
    write_config(conf)
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["options"] == 2
    assert payload["summary"]["queries"] == 2
    assert payload["summary"]["malformed_lines"] == 0
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 1

    assert main([str(conf), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in high["findings"]] == ["events_disabled"]


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "osquery.conf"
    write_config(conf)
    assert main([str(conf)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 2 option(s), 2 scheduled query(ies), 0 malformed line(s)." in text
    assert "Findings (3):" in text
    assert "[HIGH] events_disabled" in text
    assert "examples=options.disable_events = true" in text

    assert main([str(conf), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.conf"
    clean.write_text(
        json.dumps({"options": {"enable_tls": True}, "schedule": {}}), encoding="utf-8"
    )
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky osquery settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.conf"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.conf")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "options": 0,
            "queries": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky osquery settings found." in render_text(result)
