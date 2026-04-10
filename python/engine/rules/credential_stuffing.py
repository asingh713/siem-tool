"""
Credential Stuffing detection rule.

Two-phase detection:
  1. Find IPs with 3+ failed SSH logins within the window.
  2. For each such IP, check whether a *successful* login also occurred —
     a strong indicator of credential stuffing (attacker tried many passwords
     and eventually one worked).
"""

from ..base_rule import BaseRule

_SQL_FAILURES = """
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

_SQL_SUCCESS = """
SELECT username, MAX(timestamp) AS success_time
FROM log_events
WHERE event_type  = 'ssh_success'
  AND ip_address  = ?
  AND timestamp  >= datetime('now', '-{window} seconds')
LIMIT 1
"""


class CredentialStuffing(BaseRule):
    rule_id  = "CREDENTIAL_STUFFING"
    severity = "CRITICAL"
    title    = "Potential Credential Stuffing"

    def __init__(self, config):
        self._threshold = config.CRED_STUFF_THRESHOLD
        self._window    = config.CRED_STUFF_WINDOW_SECS

    def evaluate(self, conn) -> list:
        fail_sql = _SQL_FAILURES.format(
            window=self._window, threshold=self._threshold
        )
        failure_rows = conn.execute(fail_sql).fetchall()
        alerts = []

        for row in failure_rows:
            ip         = row["ip_address"]
            fail_count = row["fail_count"]
            first_seen = row["first_seen"]
            last_seen  = row["last_seen"]

            success_sql = _SQL_SUCCESS.format(window=self._window)
            success_row = conn.execute(success_sql, (ip,)).fetchone()
            if not success_row:
                continue  # No successful login — skip

            user = success_row["username"]
            alerts.append(
                {
                    "rule_id":     self.rule_id,
                    "severity":    self.severity,
                    "title":       f"Potential Credential Stuffing from {ip}",
                    "description": (
                        f"Successful login by '{user}' after {fail_count} "
                        f"failed attempts from {ip} within {self._window}s."
                    ),
                    "source_ip":   ip,
                    "source_user": user,
                    "event_count": fail_count,
                    "first_seen":  first_seen,
                    "last_seen":   last_seen,
                }
            )
        return alerts
