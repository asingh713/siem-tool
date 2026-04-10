"""
Web Scanner detection rule.

Fires when a single IP generates N or more HTTP 404 responses within the
window — a strong indicator of automated path/directory enumeration.
"""

from ..base_rule import BaseRule

_SQL = """
SELECT
    ip_address,
    COUNT(*)       AS error_count,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen
FROM log_events
WHERE event_type  = 'http_request'
  AND http_status = 404
  AND timestamp  >= datetime('now', '-{window} seconds')
  AND ip_address IS NOT NULL
GROUP BY ip_address
HAVING COUNT(*) >= {threshold}
"""


class WebScanner(BaseRule):
    rule_id  = "WEB_SCANNER"
    severity = "MEDIUM"
    title    = "Web Scanner / Path Enumeration Detected"

    def __init__(self, config):
        self._threshold = config.WEB_SCAN_THRESHOLD
        self._window    = config.WEB_SCAN_WINDOW_SECS

    def evaluate(self, conn) -> list:
        sql = _SQL.format(window=self._window, threshold=self._threshold)
        rows = conn.execute(sql).fetchall()
        alerts = []
        for row in rows:
            ip    = row["ip_address"]
            count = row["error_count"]
            alerts.append(
                {
                    "rule_id":     self.rule_id,
                    "severity":    self.severity,
                    "title":       f"Web Scanner Detected from {ip}",
                    "description": (
                        f"{count} HTTP 404 response(s) for {ip} "
                        f"within the last {self._window} seconds — "
                        "possible path enumeration or vulnerability scan."
                    ),
                    "source_ip":   ip,
                    "source_user": None,
                    "event_count": count,
                    "first_seen":  row["first_seen"],
                    "last_seen":   row["last_seen"],
                }
            )
        return alerts
