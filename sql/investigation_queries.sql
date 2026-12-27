-- Select the security_logs database in MySQL Workbench before running.
-- These queries inspect stored events; they do not implement rolling detection.

-- Failure totals per source, across the full imported dataset.
SELECT ip_address, COUNT(*) AS failed_attempts,
       COUNT(DISTINCT username) AS accounts_targeted,
       MIN(occurred_at) AS first_failure_utc, MAX(occurred_at) AS last_failure_utc
FROM authentication_events
WHERE status = 'failure'
GROUP BY ip_address
HAVING COUNT(*) >= 5
ORDER BY failed_attempts DESC, ip_address;

-- Timeline for a source flagged by the sample analysis.
SELECT occurred_at AS timestamp_utc, ip_address, username, status
FROM authentication_events
WHERE ip_address = '192.0.2.10'
ORDER BY occurred_at, event_id;

-- Failures by account in a fixed sample interval, inclusive at both ends.
SELECT username, COUNT(*) AS failed_attempts
FROM authentication_events
WHERE status = 'failure'
  AND occurred_at >= '2026-12-26 10:00:00'
  AND occurred_at <= '2026-12-26 11:00:00'
GROUP BY username
ORDER BY failed_attempts DESC, username;
