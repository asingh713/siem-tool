"""Writes or updates alert rows with deduplication logic."""

import logging

logger = logging.getLogger(__name__)

_INSERT_SQL = """
INSERT INTO alerts
    (rule_id, severity, title, description, source_ip, source_user,
     event_count, first_seen, last_seen)
VALUES
    (:rule_id, :severity, :title, :description, :source_ip, :source_user,
     :event_count, :first_seen, :last_seen)
"""

_UPDATE_SQL = """
UPDATE alerts
SET event_count = event_count + :event_count,
    last_seen   = :last_seen
WHERE id = :id
"""

_DEDUP_SQL = """
SELECT id FROM alerts
WHERE rule_id   = ?
  AND status    = 'open'
  AND last_seen >= datetime('now', '-5 minutes')
  AND (
        (source_ip IS NULL AND ? IS NULL)
        OR source_ip = ?
      )
ORDER BY id DESC
LIMIT 1
"""


class AlertWriter:
    """
    Persists alerts to the database.

    If an open alert for the same (rule_id, source_ip) pair was last seen
    within the last 5 minutes it is updated in place rather than creating a
    duplicate row.
    """

    def write_or_update(self, conn, alert_dict: dict):
        source_ip = alert_dict.get("source_ip")

        existing = conn.execute(_DEDUP_SQL, (alert_dict["rule_id"], source_ip, source_ip)).fetchone()

        if existing:
            conn.execute(
                _UPDATE_SQL,
                {
                    "event_count": alert_dict["event_count"],
                    "last_seen": alert_dict["last_seen"],
                    "id": existing["id"],
                },
            )
            logger.debug(
                "Updated alert id=%d for rule %s / ip %s",
                existing["id"],
                alert_dict["rule_id"],
                source_ip,
            )
        else:
            conn.execute(
                _INSERT_SQL,
                {
                    "rule_id": alert_dict["rule_id"],
                    "severity": alert_dict["severity"],
                    "title": alert_dict["title"],
                    "description": alert_dict["description"],
                    "source_ip": source_ip,
                    "source_user": alert_dict.get("source_user"),
                    "event_count": alert_dict["event_count"],
                    "first_seen": alert_dict["first_seen"],
                    "last_seen": alert_dict["last_seen"],
                },
            )
            logger.info(
                "New alert: [%s] %s from %s",
                alert_dict["severity"],
                alert_dict["title"],
                source_ip,
            )
        conn.commit()
