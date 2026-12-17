# osquery-audit

`osquery-audit` is an offline Python CLI that audits osquery JSON
configuration files. It highlights disabled event or audit collection, disabled
TLS verification, autoloaded extensions, a `none` host identifier, disabled or
slow scheduled queries, and schedules without a positive interval. Version
**0.1.0**.

It reads local files only. It does not run `osqueryd`, load extensions, or
contact a TLS server.

## Input format

The input is a JSON object. Two top-level keys are inspected:

- `options`: object of option names to values. Keys are lower-cased. Boolean
  values must be JSON `true` or `false`.
- `schedule`: object of query names to objects with a non-empty string `query`,
  an optional integer `interval`, and an optional boolean `disabled`.

Other top-level keys are ignored. An empty document, invalid JSON, a non-object
root, a non-object `options` or `schedule`, a schedule entry without a valid
`query`, and a schedule entry with a non-integer `interval` are counted as
malformed.

## Checks

- **high – `events_disabled`:** `options.disable_events` is `true`.
- **high – `audit_disabled`:** `options.disable_audit` is `true`.
- **medium – `tls_verify_disabled`:** `options.tls_allow_unsigned` is `true`.
- **medium – `extension_autoload`:** `options.extensions_autoload` is `true`.
- **medium – `disabled_query`:** a scheduled query has `disabled: true`.
- **medium – `host_identifier_none`:** `options.host_identifier` is `none`
  (case-insensitive).
- **low – `long_interval`:** a scheduled query interval is 86400 seconds or more.
- **low – `missing_interval`:** a scheduled query has no interval, or its
  interval is zero or negative.
- **low – `tls_disabled`:** `options.enable_tls` is `false`.

Findings are grouped per rule. Each finding has a count and up to three
examples.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
osquery-audit osquery.conf
osquery-audit osquery.conf --json
osquery-audit osquery.conf --min-severity high
osquery-audit osquery.conf --fail-on-findings
python -m osquery_audit osquery.conf
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `osquery.conf` had four options: `disable_events: true`, `enable_tls:
true`, `tls_allow_unsigned: true`, and `host_identifier: "hostname"`. It had
two scheduled queries: `process_events` with interval 86400 and
`listening_ports` with interval 300.

Command:

```bash
osquery-audit osquery.conf
```

Real output:

```text
Scanned 1 file(s): 4 option(s), 2 scheduled query(ies), 0 malformed line(s).
Findings (3):
  [HIGH] events_disabled (1): event collection is disabled examples=options.disable_events = true
  [MEDIUM] tls_verify_disabled (1): TLS remote server certificate verification is disabled examples=options.tls_allow_unsigned = true
  [LOW] long_interval (1): scheduled query interval is 24 hours or longer examples=schedule[process_events]: interval = 86400
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=osquery_audit --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- Only `options` and `schedule` are checked. `packs`, `file_paths`, `decorators`,
  `views`, `queries`, and `events` settings are not evaluated, so missing packs
  or dangerous query content are not reported.
- Options are checked one by one against a short list. The tool does not know
  osquery defaults, flag files, command-line flags, or the effective merged
  configuration from multiple files beyond simple last-file-wins key merging.
- Option values are not type-validated beyond the specific checks described
  above. For example, a string `"true"` is not treated as `true`.
- Schedule intervals are only compared with fixed thresholds. Query cost,
  query accuracy, event publishers, and log destinations are not assessed.
- Malformed entries are counted but not printed by the CLI. Use the JSON output
  only for the summary counts.
- The tool does not connect to a TLS endpoint or validate certificates. It only
  reads configuration values.
- There is no baseline, diff mode, allowlist, or exception mechanism.
