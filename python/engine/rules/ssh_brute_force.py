"""
SSH Brute Force detection rule.

Fires when a single IP accumulates N or more failed SSH login attempts within
a sliding time window.
"""

from ..base_rule import BaseRule

_SQL = """
SELECT
    ip_address,
    COUNT(*)       AS fail_count,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen
FROM log_events
WHERE event_type  = 'ssh_failed'
  AND timestamp  >= datetime('now', '-{window} seconds')
  AND ip_address IS NOT NULL
GROUP BY ip_address
HAVING COUNT(*) >= {threshold}
"""


class SSHBruteForce(BaseRule):
    rule_id  = "SSH_BRUTE_FORCE"
    severity = "HIGH"
    title    = "SSH Brute Force Detected"

    def __init__(self, config):
        self._threshold = config.SSH_BF_THRESHOLD
        self._window    = config.SSH_BF_WINDOW_SECS

    def evaluate(self, conn) -> list:
        sql = _SQL.format(window=self._window, threshold=self._threshold)
        rows = conn.execute(sql).fetchall()
        alerts = []
        for row in rows:
            ip = row["ip_address"]
            count = row["fail_count"]
            alerts.append(
                {
                    "rule_id":     self.rule_id,
                    "severity":    self.severity,
                    "title":       f"SSH Brute Force Detected from {ip}",
                    "description": (
                        f"{count} failed SSH login attempt(s) from {ip} "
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
