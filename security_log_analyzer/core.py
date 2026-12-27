"""Validate CSV login records and detect bursts of failed authentication."""

import csv
import hashlib
import ipaddress
import json
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    ip_address: str
    username: str
    status: str

    @property
    def event_id(self):
        """Content identity makes repeated database imports idempotent."""
        payload = [self.timestamp.isoformat(), self.ip_address, self.username, self.status]
        return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest()


@dataclass(frozen=True)
class Alert:
    ip_address: str
    window_start: datetime
    window_end: datetime
    failure_count: int
    usernames: tuple[str, ...]

    def as_dict(self):
        return {
            "ip_address": self.ip_address,
            "window_start": self.window_start.isoformat(),
            "window_end": self.window_end.isoformat(),
            "failure_count": self.failure_count,
            "usernames": list(self.usernames),
        }


def load_events(path):
    """Read the entire file before analysis; reject invalid rows with line numbers.

    Exact duplicate canonical events are collapsed. Events sharing a timestamp
    but differing in any field remain distinct. Timestamps must include a UTC
    offset and are normalized to UTC.
    """
    events = {}
    required = {"timestamp", "ip_address", "username", "status"}
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or set(reader.fieldnames) != required or len(reader.fieldnames) != 4:
            raise ValueError("CSV header must contain exactly timestamp,ip_address,username,status")
        for row in reader:
            line = reader.line_num
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"Line {line}: expected exactly four columns")
            try:
                stamp = datetime.fromisoformat(row["timestamp"].strip().replace("Z", "+00:00"))
                if stamp.tzinfo is None or stamp.utcoffset() is None:
                    raise ValueError("timestamp must include a timezone, e.g. 2026-01-01T12:00:00Z")
                stamp = stamp.astimezone(timezone.utc)
                if not 1000 <= stamp.year <= 9999:
                    raise ValueError("timestamp must fit MySQL DATETIME (year 1000 through 9999)")
                address = str(ipaddress.ip_address(row["ip_address"].strip()))
                username = row["username"].strip()
                if not username or len(username) > 255 or any(ord(c) < 32 for c in username):
                    raise ValueError("username must be 1–255 characters without control characters")
                status = row["status"].strip().lower()
                if status not in {"success", "failure"}:
                    raise ValueError("status must be success or failure")
                event = Event(stamp, address, username, status)
                events[event.event_id] = event
            except (ValueError, OverflowError) as exc:
                raise ValueError(f"Line {line}: {exc}") from exc
    return sorted(events.values(), key=lambda event: (event.timestamp, event.event_id))


def detect_failures(events, threshold=5, window_seconds=300):
    """Emit an alert at each failure with >= threshold failures in [t-window, t].

    Windows are inclusive; overlapping alerts are intentional. A successful
    login does not clear earlier failures. Grouping is by source IP, across
    accounts. Canonical duplicates are ignored even for direct callers.
    """
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive integers")
    windows = defaultdict(deque)
    unique = {event.event_id: event for event in events}
    alerts = []
    for event in sorted(unique.values(), key=lambda item: (item.timestamp, item.event_id)):
        if event.status != "failure":
            continue
        current = windows[event.ip_address]
        # Compare differences to avoid underflow for timestamps near year 1000.
        while current and event.timestamp - current[0].timestamp > timedelta(seconds=window_seconds):
            current.popleft()
        current.append(event)
        if len(current) >= threshold:
            alerts.append(Alert(event.ip_address, current[0].timestamp, event.timestamp,
                                len(current), tuple(sorted({item.username for item in current}))))
    return alerts


def write_alerts(alerts, path, output_format="csv"):
    """Write JSON or CSV. CSV usernames use JSON arrays to preserve delimiters."""
    if output_format not in {"csv", "json"}:
        raise ValueError("output format must be csv or json")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    records = [alert.as_dict() for alert in alerts]
    with destination.open("w", newline="", encoding="utf-8") as handle:
        if output_format == "json":
            json.dump(records, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        else:
            writer = csv.DictWriter(handle, fieldnames=["ip_address", "window_start", "window_end",
                                                       "failure_count", "usernames"])
            writer.writeheader()
            for record in records:
                record["usernames"] = json.dumps(record["usernames"], ensure_ascii=False)
                writer.writerow(record)
