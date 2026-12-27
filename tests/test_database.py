import os
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from security_log_analyzer import database
from security_log_analyzer.core import load_events


SAMPLE = Path(__file__).resolve().parents[1] / "data/samplelogs.csv"


class DatabaseUnitTests(unittest.TestCase):
    def test_import_uses_parameters_and_utc(self):
        connection = MagicMock()
        events = load_events(SAMPLE)
        count = database.import_events(connection, events + events)
        query, rows = connection.cursor.return_value.executemany.call_args.args
        self.assertEqual(count, 25)
        self.assertIn("VALUES (%s,%s,%s,%s,%s)", query)
        self.assertEqual(len(rows), 25)
        self.assertIsNone(rows[0][1].tzinfo)
        connection.commit.assert_called_once()
        connection.cursor.return_value.close.assert_called_once()

    def test_failure_rolls_back(self):
        connection = MagicMock()
        connection.cursor.return_value.executemany.side_effect = RuntimeError("failure")
        with self.assertRaises(RuntimeError):
            database.import_events(connection, load_events(SAMPLE))
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()
        connection.cursor.return_value.close.assert_called_once()

    def test_query_uses_bounded_utc_lookback(self):
        connection = MagicMock()
        now = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
        database.failed_attempts(connection, hours=2, minimum=3, now=now)
        query, params = connection.cursor.return_value.execute.call_args.args
        self.assertIn("HAVING COUNT(*) >= %s", query)
        self.assertEqual(params, ("failure", datetime(2026, 12, 26, 10),
                                  datetime(2026, 12, 26, 12), 3))


@unittest.skipUnless(os.environ.get("RUN_MYSQL_TESTS") == "1", "Set RUN_MYSQL_TESTS=1 for live MySQL tests")
class MySQLIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.connection = database.connect()
        self.addCleanup(self.connection.close)
        # Session-local table shadows the persistent table; no user rows are changed.
        cursor = self.connection.cursor()
        cursor.execute(database.SCHEMA.replace("CREATE TABLE IF NOT EXISTS", "CREATE TEMPORARY TABLE"))
        cursor.close()

    def test_schema_import_deduplication_and_queries(self):
        events = load_events(SAMPLE)
        database.import_events(self.connection, events)
        database.import_events(self.connection, events)
        cursor = self.connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM authentication_events")
        self.assertEqual(cursor.fetchone()[0], 25)
        cursor.close()
        rows = database.failed_attempts(self.connection, hours=2, minimum=5,
                                       now=datetime(2026, 12, 26, 12, tzinfo=timezone.utc))
        self.assertEqual([(r["ip_address"], r["failed_attempts"]) for r in rows],
                         [("192.0.2.10", 6), ("192.0.2.30", 5), ("198.51.100.15", 5)])

    def test_sql_values_cannot_change_query(self):
        from security_log_analyzer.core import Event
        malicious_name = "alice'); DROP TABLE authentication_events; --"
        record = Event(datetime(2026, 12, 26, 10, tzinfo=timezone.utc), "192.0.2.1", malicious_name, "failure")
        database.import_events(self.connection, [record])
        cursor = self.connection.cursor()
        cursor.execute("SELECT username FROM authentication_events")
        self.assertEqual(cursor.fetchone()[0], malicious_name)
        cursor.close()


if __name__ == "__main__":
    unittest.main()
