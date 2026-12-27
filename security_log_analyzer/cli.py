"""Command-line entry point."""

import argparse
import json
import sys
from pathlib import Path

from .core import detect_failures, load_events, write_alerts


def positive(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1 or number > 1_000_000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000000")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze authentication CSV logs and query MySQL.")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze = commands.add_parser("analyze", help="Detect failed-login bursts in a CSV")
    analyze.add_argument("input", type=Path)
    analyze.add_argument("--threshold", type=positive, default=5)
    analyze.add_argument("--window-seconds", type=positive, default=300)
    analyze.add_argument("--format", choices=["csv", "json"], default="csv")
    analyze.add_argument("--output", type=Path, help="Defaults to output/alerts.csv or output/alerts.json")
    commands.add_parser("init-db", help="Create the authentication_events table in an existing database")
    importer = commands.add_parser("import-db", help="Import a validated CSV into MySQL")
    importer.add_argument("input", type=Path)
    query = commands.add_parser("query-db", help="Summarize failed logins by IP over a lookback")
    query.add_argument("--hours", type=positive, default=24)
    query.add_argument("--minimum", type=positive, default=1)
    args = parser.parse_args(argv)

    try:
        if args.command == "analyze":
            output = args.output or Path(f"output/alerts.{args.format}")
            if args.input.resolve() == output.resolve():
                raise ValueError("output must differ from the input file")
            events = load_events(args.input)
            alerts = detect_failures(events, args.threshold, args.window_seconds)
            write_alerts(alerts, output, args.format)
            print(f"Validated {len(events)} unique events; wrote {len(alerts)} alerts to {output}")
        else:
            # Validate all input before opening a database connection.
            events = load_events(args.input) if args.command == "import-db" else None
            from . import database
            connection = database.connect()
            try:
                if args.command == "init-db":
                    database.initialize(connection)
                    print("Authentication events table is ready.")
                elif args.command == "import-db":
                    count = database.import_events(connection, events)
                    print(f"Processed {count} unique events; existing duplicates were left unchanged.")
                else:
                    print(json.dumps(database.failed_attempts(connection, args.hours, args.minimum),
                                     indent=2, default=str))
            except Exception as exc:
                raise RuntimeError("Database operation failed. Check the schema and account permissions.") from exc
            finally:
                connection.close()
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0
