"""Convenience wrapper: python main.py analyze data/samplelogs.csv."""

from security_log_analyzer.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
