"""Optional MySQL persistence. Credentials are read only from environment variables."""

import os
from datetime import datetime, timedelta, timezone


SCHEMA = """
CREATE TABLE IF NOT EXISTS authentication_events (
    event_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    occurred_at DATETIME(6) NOT NULL COMMENT 'UTC',
    ip_address VARCHAR(45) NOT NULL,
    username VARCHAR(255) NOT NULL,
    status ENUM('success', 'failure') NOT NULL,
    INDEX idx_ip_time (ip_address, occurred_at),
    INDEX idx_status_time (status, occurred_at)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin
"""


def connect():
    try:
        import mysql.connector
    except ImportError as exc:
        raise RuntimeError("Install MySQL support: python -m pip install -r requirements.txt") from exc
    required = ["DB_USER", "DB_PASSWORD", "DB_NAME"]
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise RuntimeError("Set these environment variables: " + ", ".join(missing))
    try:
        return mysql.connector.connect(
            host=os.environ.get("DB_HOST", "127.0.0.1"),
            port=int(os.environ.get("DB_PORT", "3306")),
            user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
            database=os.environ["DB_NAME"], connection_timeout=10,
            charset="utf8mb4", time_zone="+00:00",
        )
    except (mysql.connector.Error, ValueError) as exc:
        raise RuntimeError("Could not connect to MySQL. Check the server, database and DB_* settings.") from exc


def initialize(connection):
    cursor = connection.cursor()
    try:
        cursor.execute(SCHEMA)
        connection.commit()
    finally:
        cursor.close()


def import_events(connection, events):
    """Insert validated events in one transaction; duplicate identities are no-ops."""
    cursor = connection.cursor()
    unique = {event.event_id: event for event in events}
    rows = [(event.event_id, event.timestamp.astimezone(timezone.utc).replace(tzinfo=None),
             event.ip_address, event.username, event.status) for event in unique.values()]
    try:
        if rows:
            cursor.executemany(
                "INSERT INTO authentication_events "
                "(event_id, occurred_at, ip_address, username, status) VALUES (%s,%s,%s,%s,%s) "
                "ON DUPLICATE KEY UPDATE event_id=authentication_events.event_id", rows)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()
    return len(rows)


def failed_attempts(connection, hours=24, minimum=1, now=None):
    """Return aggregate failures over a lookback, not rolling-window alerts."""
    if hours < 1 or minimum < 1:
        raise ValueError("hours and minimum must be positive")
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)
    start = end - timedelta(hours=hours)
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT ip_address, COUNT(*) AS failed_attempts, "
            "MIN(occurred_at) AS first_failure, MAX(occurred_at) AS last_failure "
            "FROM authentication_events WHERE status=%s AND occurred_at >= %s AND occurred_at <= %s "
            "GROUP BY ip_address HAVING COUNT(*) >= %s "
            "ORDER BY failed_attempts DESC, ip_address", ("failure", start, end, minimum))
        return cursor.fetchall()
    finally:
        cursor.close()
