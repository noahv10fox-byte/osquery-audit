"""Parse osquery JSON configuration files."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ScheduleEntry:
    """One scheduled osquery query."""

    name: str
    query: str
    interval: int | None
    disabled: bool


@dataclass
class ParsedOsquery:
    """Options, schedule entries and malformed entries."""

    options: dict[str, Any] = field(default_factory=dict)
    schedule: list[ScheduleEntry] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def parse_text(text: str, source: str = "<stdin>") -> ParsedOsquery:
    """Parse an osquery JSON document."""

    parsed = ParsedOsquery()
    stripped = text.strip()
    if not stripped:
        parsed.malformed_lines.append((source, 1, "empty document"))
        return parsed
    try:
        document = json.loads(stripped)
    except json.JSONDecodeError as exc:
        parsed.malformed_lines.append((source, exc.lineno, str(exc)[:200]))
        return parsed
    if not isinstance(document, dict):
        parsed.malformed_lines.append((source, 1, "root value must be an object"))
        return parsed

    raw_options = document.get("options", {})
    if isinstance(raw_options, dict):
        parsed.options = {str(key).lower(): value for key, value in raw_options.items()}
    else:
        parsed.malformed_lines.append((source, 1, "options must be an object"))

    raw_schedule = document.get("schedule", {})
    if not isinstance(raw_schedule, dict):
        parsed.malformed_lines.append((source, 1, "schedule must be an object"))
        return parsed
    for position, (name, raw_entry) in enumerate(raw_schedule.items(), start=1):
        if not isinstance(raw_entry, dict):
            parsed.malformed_lines.append((source, position, f"schedule {name}: not an object"))
            continue
        query = raw_entry.get("query")
        if not isinstance(query, str) or not query.strip():
            parsed.malformed_lines.append((source, position, f"schedule {name}: missing query"))
            continue
        raw_interval = raw_entry.get("interval")
        interval: int | None
        if raw_interval is None:
            interval = None
        elif isinstance(raw_interval, bool) or not isinstance(raw_interval, int):
            parsed.malformed_lines.append((source, position, f"schedule {name}: invalid interval"))
            continue
        else:
            interval = raw_interval
        raw_disabled = raw_entry.get("disabled", False)
        disabled = isinstance(raw_disabled, bool) and raw_disabled
        parsed.schedule.append(
            ScheduleEntry(name=str(name), query=query.strip(), interval=interval, disabled=disabled)
        )
    return parsed


def merge(parsed: ParsedOsquery, other: ParsedOsquery) -> None:
    """Append options, schedule entries and malformed entries from another file."""

    parsed.options.update(other.options)
    parsed.schedule.extend(other.schedule)
    parsed.malformed_lines.extend(other.malformed_lines)
