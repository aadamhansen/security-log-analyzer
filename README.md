# Security Log Analyzer

A Python command-line project that analyzes authentication logs, flags bursts of failed logins by source IP, exports investigation reports, and optionally stores events in MySQL.

**Status:** Initial implementation. CSV analysis and automated unit tests are available. MySQL persistence includes an opt-in integration test suite. See the repository's Actions results for live database verification.

## Quick start — no database or packages required

Use Python 3.12 or newer. From this directory:

```bash
python main.py analyze data/samplelogs.csv
python main.py analyze data/samplelogs.csv --threshold 5 --window-seconds 300 --format json
```

Alternatively, use `python -m security_log_analyzer` with the same arguments. On systems where Python is called `python3`, substitute that command.

The default sample contains **25 fictional login events** and produces **3 alerts**:

| IP address | First failure in window (UTC) | Alert time (UTC) | Failures |
| --- | --- | --- | --- |
| 192.0.2.10 | 10:00 | 10:04 | 5 |
| 192.0.2.10 | 10:00 | 10:05 | 6 |
| 198.51.100.15 | 10:10 | 10:15 | 5 |

All sample timestamps are on December 26, 2026. The IPs use documentation address ranges. Nothing connects to those addresses or attempts a login.

Reports are saved as `output/alerts.csv` or `output/alerts.json`. Pass `--output path/to/report.json` to choose a different destination. Committed examples are in [`examples/`](examples/).

## How detection works

1. Validate the complete CSV, normalize timestamps to UTC, canonicalize IPv4/IPv6 addresses, and collapse exact duplicate events.
2. Sort events chronologically and group failures by source IP.
3. For each failure at time `t`, retain failures in the inclusive interval `[t - window, t]`.
4. Emit an alert if the retained count meets the threshold. Include the IP, first retained failure, alert time, count, and affected usernames.

The defaults are **5 failures within 300 seconds**. Alerts can overlap: the fifth failure can produce an alert, and a sixth failure inside the same window can produce another. These are alert observations, not separate incident counts. Successful logins do not clear the failure history. Different accounts behind one IP contribute to that IP's count.

`window_start` is the first retained failure, rather than the theoretical lower bound of the configured interval. Sorting takes O(n log n); each failure enters and leaves its queue once, with additional work to collect usernames for each emitted alert. The application loads the file and resulting alerts into memory.

## Input format

```csv
timestamp,ip_address,username,status
2026-12-26T10:00:00Z,192.0.2.10,alice,failure
2026-12-26T10:01:00+00:00,192.0.2.20,bob,success
```

- Exactly these four headers are required; their order may vary. UTF-8 and UTF-8 BOM files are supported.
- Timestamps must be ISO 8601 with an explicit timezone. Date-only and timezone-free timestamps are rejected. UTC values must fit MySQL's year 1000–9999 range.
- Status must be `success` or `failure`, ignoring case and surrounding spaces.
- Usernames must contain 1–255 characters after trimming, without control characters.
- Malformed records stop processing with a line number; no analysis report or database import is started from a partially validated file.
- Canonically identical timestamp/IP/username/status records count once, including on repeated database imports. If two real events have identical fields, this model cannot distinguish them. A future input format could add a source event ID.

The program reads this normalized CSV format. Native Windows Event Log, Linux `auth.log`, and live log collection need separate adapters.

## Optional MySQL setup

CSV analysis works without MySQL. To enable database commands, create a virtual environment and install the connector:

```bash
python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell instead:
# .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Using an administrator connection to a **local MySQL 8 server**, run the following in MySQL Workbench. Replace the password placeholder locally:

```sql
CREATE DATABASE security_logs CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'log_analyzer'@'localhost' IDENTIFIED BY 'REPLACE_WITH_YOUR_LOCAL_PASSWORD';
GRANT SELECT, INSERT, UPDATE, CREATE ON security_logs.* TO 'log_analyzer'@'localhost';
```

Set credentials in the same terminal where you run Python. `.env.example` documents the names; the program does **not** automatically load `.env` files.

macOS / Linux:

```bash
export DB_HOST=127.0.0.1
export DB_PORT=3306
export DB_NAME=security_logs
export DB_USER=log_analyzer
read -s -p "MySQL password: " DB_PASSWORD
export DB_PASSWORD
```

Windows PowerShell:

```powershell
$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "3306"
$env:DB_NAME = "security_logs"
$env:DB_USER = "log_analyzer"
$env:DB_PASSWORD = [System.Net.NetworkCredential]::new("", (Read-Host "MySQL password" -AsSecureString)).Password
```

Initialize the table, import events, and investigate failures:

```bash
python main.py init-db
python main.py import-db data/samplelogs.csv
python main.py query-db --hours 24 --minimum 5
```

`query-db` filters relative to the **current UTC time**, excluding future records. To inspect the fixed sample regardless of today's date, use [`sql/investigation_queries.sql`](sql/investigation_queries.sql) in Workbench. Database summaries count failures across the entire lookback period; rolling-window alerts are generated by `analyze`.

The table can also be created by selecting your database in Workbench and running [`sql/schema.sql`](sql/schema.sql). Event identities are SHA-256 hashes used for duplicate detection. All imports use parameterized statements and one transaction. All stored timestamps are UTC. The database commands store events; they do not store generated alerts.

The instructions target a local learning setup. Remote deployment needs account scoping, verified TLS configuration, retention policy, and access controls appropriate to that environment. Never upload real credentials or private authentication logs.

## Tests

Run the standard-library tests without installing packages:

```bash
python -m unittest discover -s tests -v
```

Coverage includes inclusive time boundaries, expired failures, unsorted input, multiple IPs/accounts, successful logins, duplicate handling, timezone normalization, invalid input, report output, CLI execution, parameterized database calls, and rollback behavior.

Two integration tests are skipped unless MySQL is configured and `RUN_MYSQL_TESTS=1`. They use session-local temporary tables so they do not modify existing authentication rows. The test account needs `CREATE TEMPORARY TABLES` in addition to the application permissions.

```bash
# After setting DB_* for a test database:
RUN_MYSQL_TESTS=1 python -m unittest discover -s tests -v
```

PowerShell: set `$env:RUN_MYSQL_TESTS = "1"`, then run the test command. A GitHub Actions workflow at the repository root runs unit and integration tests with a disposable MySQL service, when Actions is enabled.

## Project layout

```text
security-log-analyzer/
  main.py                       CLI convenience wrapper
  security_log_analyzer/
    core.py                     Validation, rolling windows, reports
    database.py                 MySQL schema, imports, investigation query
    cli.py                      Command parsing and error handling
  data/samplelogs.csv           Fictional sample records
  examples/                     Expected sample reports
  sql/                          Schema and investigation queries
  tests/                        Unit and optional live database tests
  requirements.txt             Optional MySQL connector
  .env.example                  Credential variable reference
```

## Interpretation and next steps

Repeated failures warrant investigation; they do not prove an attack. Shared IP addresses, mistyped passwords, and misconfigured services can generate alerts. Distributed attempts below the per-IP threshold are not detected. This is a batch learning project, without real-time collection, automated blocking, or production monitoring guarantees.

Potential extensions include native log adapters, success-after-failure correlation, account-level rules, incident grouping, and a dashboard. These are planned ideas, not implemented features.
