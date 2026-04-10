"""
High Request Rate detection rule.

Fires when a single IP makes N or more HTTP requests (any status) within
the window — indicative of scraping, DDoS probing, or automated tooling.
"""

from ..base_rule import BaseRule

_SQL = """
SELECT
    ip_address,
    COUNT(*)       AS req_count,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen
FROM log_events
WHERE event_type  = 'http_request'
  AND timestamp  >= datetime('now', '-{window} seconds')
  AND ip_address IS NOT NULL
GROUP BY ip_address
HAVING COUNT(*) >= {threshold}
"""


class HighRequestRate(BaseRule):
    rule_id  = "HIGH_REQUEST_RATE"
    severity = "LOW"
    title    = "High HTTP Request Rate Detected"

    def __init__(self, config):
        self._threshold = config.HIGH_REQ_THRESHOLD
        self._window    = config.HIGH_REQ_WINDOW_SECS

    def evaluate(self, conn) -> list:
        sql = _SQL.format(window=self._window, threshold=self._threshold)
        rows = conn.execute(sql).fetchall()
        alerts = []
        for row in rows:
            ip    = row["ip_address"]
            count = row["req_count"]
            alerts.append(
                {
                    "rule_id":     self.rule_id,
                    "severity":    self.severity,
                    "title":       f"High Request Rate from {ip}",
                    "description": (
                        f"{count} HTTP request(s) from {ip} "
                        f"within the last {self._window} seconds."
                    ),
                    "source_ip":   ip,
                    "source_user": None,
                    "event_count": count,
                    "first_seen":  row["first_seen"],
                    "last_seen":   row["last_seen"],
                }
            )
        return alerts
