-- Select your database before running this schema. All timestamps are UTC.
CREATE TABLE IF NOT EXISTS authentication_events (
    event_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    occurred_at DATETIME(6) NOT NULL COMMENT 'UTC',
    ip_address VARCHAR(45) NOT NULL,
    username VARCHAR(255) NOT NULL,
    status ENUM('success', 'failure') NOT NULL,
    INDEX idx_ip_time (ip_address, occurred_at),
    INDEX idx_status_time (status, occurred_at)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
