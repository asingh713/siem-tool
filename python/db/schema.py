"""Database schema initialisation for the SIEM tool."""

from .connection import DBConnection

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS log_events (
    id            INTEGER  PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT     NOT NULL,
    ingested_at   TEXT     NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    source        TEXT     NOT NULL,
    source_file   TEXT     NOT NULL,
    log_level     TEXT,
    host          TEXT,
    ip_address    TEXT,
    username      TEXT,
    event_type    TEXT     NOT NULL,
    http_method   TEXT,
    http_path     TEXT,
    http_status   INTEGER,
    http_bytes    INTEGER,
    raw_line      TEXT     NOT NULL,
    UNIQUE(source_file, raw_line)
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp   ON log_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_ip_address  ON log_events(ip_address);
CREATE INDEX IF NOT EXISTS idx_events_event_type  ON log_events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_source      ON log_events(source);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER  PRIMARY KEY AUTOINCREMENT,
    created_at      TEXT     NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    rule_id         TEXT     NOT NULL,
    severity        TEXT     NOT NULL,
    title           TEXT     NOT NULL,
    description     TEXT     NOT NULL,
    source_ip       TEXT,
    source_user     TEXT,
    event_count     INTEGER  NOT NULL DEFAULT 0,
    first_seen      TEXT     NOT NULL,
    last_seen       TEXT     NOT NULL,
    status          TEXT     NOT NULL DEFAULT 'open',
    acknowledged_at TEXT,
    notes           TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at  ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id     ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity    ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status      ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip   ON alerts(source_ip);

CREATE TABLE IF NOT EXISTS rule_state (
    rule_id         TEXT    PRIMARY KEY,
    last_checked_at TEXT    NOT NULL,
    alert_count     INTEGER NOT NULL DEFAULT 0
);
"""


def initialise_db(db: DBConnection):
    """Create all tables and indexes if they do not already exist."""
    conn = db.get_connection()
    conn.executescript(_SCHEMA_SQL)
    conn.commit()
