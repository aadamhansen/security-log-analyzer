import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from security_log_analyzer.cli import main
from security_log_analyzer.core import Event, detect_failures, load_events, write_alerts


BASE = datetime(2026, 12, 26, 10, tzinfo=timezone.utc)


def event(seconds, ip="192.0.2.1", username="alice", status="failure"):
    return Event(BASE + timedelta(seconds=seconds), ip, username, status)


class DetectionTests(unittest.TestCase):
    def test_inclusive_boundary(self):
        alerts = detect_failures([event(0), event(150), event(300)], 3, 300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failure_count, 3)

    def test_outside_boundary(self):
        self.assertEqual(detect_failures([event(0), event(150), event(301)], 3, 300), [])

    def test_unsorted_and_overlapping_windows(self):
        alerts = detect_failures([event(180), event(0), event(120), event(60)], 3, 300)
        self.assertEqual([a.failure_count for a in alerts], [3, 4])
        self.assertEqual(alerts[-1].window_end, BASE + timedelta(seconds=180))

    def test_success_does_not_reset_failures(self):
        records = [event(0), event(60, status="success"), event(120)]
        self.assertEqual(detect_failures(records, 2)[0].failure_count, 2)

    def test_sources_are_separate(self):
        self.assertEqual(detect_failures([event(0), event(1, ip="192.0.2.2")], 2), [])

    def test_multiple_accounts_and_same_timestamp(self):
        alerts = detect_failures([event(0), event(0, username="admin")], 2)
        self.assertEqual(alerts[0].usernames, ("admin", "alice"))

    def test_duplicates_are_not_counted_twice(self):
        self.assertEqual(detect_failures([event(0), event(0)], 2), [])

    def test_empty_and_success_only(self):
        self.assertEqual(detect_failures([]), [])
        self.assertEqual(detect_failures([event(0, status="success")], 1), [])

    def test_invalid_configuration(self):
        for threshold, window in [(0, 300), (5, 0), (-1, 10)]:
            with self.subTest(threshold=threshold, window=window), self.assertRaises(ValueError):
                detect_failures([], threshold, window)


class FileTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.input = self.root / "logs.csv"

    def write(self, rows, header="timestamp,ip_address,username,status\n"):
        self.input.write_text(header + rows, encoding="utf-8")
        return self.input

    def test_timezone_normalization_and_duplicate_identity(self):
        self.write("2026-12-26T05:00:00-05:00,2001:db8:0::1,alice,failure\n"
                   "2026-12-26T10:00:00Z,2001:db8::1,alice,failure\n")
        events = load_events(self.input)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].timestamp, BASE)
        self.assertEqual(events[0].ip_address, "2001:db8::1")

    def test_rejects_bad_rows_with_line_number(self):
        for row in ["bad,192.0.2.1,alice,failure", "2026-12-26T10:00:00,192.0.2.1,alice,failure",
                    "2026-12-26T10:00:00Z,bad,alice,failure", "2026-12-26T10:00:00Z,192.0.2.1,,failure",
                    "2026-12-26T10:00:00Z,192.0.2.1,alice,unknown",
                    "2026-12-26T10:00:00Z,192.0.2.1,alice", "a,b,c,d,e"]:
            with self.subTest(row=row):
                self.write(row + "\n")
                with self.assertRaisesRegex(ValueError, "Line 2:"):
                    load_events(self.input)

    def test_bad_and_empty_headers(self):
        for header in ["", "timestamp,ip_address,username,other\n",
                       "timestamp,ip_address,username,status,status\n"]:
            self.write("", header)
            with self.assertRaisesRegex(ValueError, "header"):
                load_events(self.input)

    def test_header_only_and_bom(self):
        self.write("", "\ufefftimestamp,ip_address,username,status\n")
        self.assertEqual(load_events(self.input), [])

    def test_json_and_csv_round_trip(self):
        alerts = detect_failures([event(0, username='name,with "quotes"')], 1)
        json_path, csv_path = self.root / "nested/alerts.json", self.root / "alerts.csv"
        write_alerts(alerts, json_path, "json")
        write_alerts(alerts, csv_path, "csv")
        self.assertEqual(json.loads(json_path.read_text())[0]["failure_count"], 1)
        with csv_path.open(newline="") as handle:
            record = next(csv.DictReader(handle))
        self.assertEqual(json.loads(record["usernames"]), ['name,with "quotes"'])

    def test_invalid_input_does_not_create_output(self):
        self.write("invalid,192.0.2.1,alice,failure\n")
        output = self.root / "alerts.json"
        with redirect_stderr(io.StringIO()):
            result = main(["analyze", str(self.input), "--output", str(output)])
        self.assertEqual(result, 1)
        self.assertFalse(output.exists())

    def test_cannot_overwrite_input(self):
        self.write("")
        original = self.input.read_bytes()
        with redirect_stderr(io.StringIO()):
            result = main(["analyze", str(self.input), "--output", str(self.input)])
        self.assertEqual(result, 1)
        self.assertEqual(self.input.read_bytes(), original)

    def test_sample_cli(self):
        sample = Path(__file__).resolve().parents[1] / "data/samplelogs.csv"
        output = self.root / "alerts.json"
        with redirect_stdout(io.StringIO()):
            result = main(["analyze", str(sample), "--format", "json", "--output", str(output)])
        records = json.loads(output.read_text())
        self.assertEqual(result, 0)
        self.assertEqual(len(load_events(sample)), 25)
        self.assertEqual([r["failure_count"] for r in records], [5, 6, 5])


if __name__ == "__main__":
    unittest.main()
