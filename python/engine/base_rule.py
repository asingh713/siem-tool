"""Abstract base class for all detection rules."""

import sqlite3
from abc import ABC, abstractmethod
from datetime import datetime, timezone


class BaseRule(ABC):
    """
    Every detection rule must subclass BaseRule and implement evaluate().

    Attributes
    ----------
    rule_id : str
        Unique identifier for this rule (used as the primary key in rule_state).
    severity : str
        One of CRITICAL, HIGH, MEDIUM, LOW.
    title : str
        Short human-readable name shown in the dashboard.
    dedup_window_secs : int
        How long (in seconds) an open alert is considered live for deduplication.
    """

    rule_id: str = ""
    severity: str = "MEDIUM"
    title: str = ""
    dedup_window_secs: int = 300  # 5 minutes

    @abstractmethod
    def evaluate(self, conn: sqlite3.Connection) -> list:
        """
        Run the rule against the database.

        Returns a list of alert dicts ready to be passed to AlertWriter.
        Each dict must contain at least:
            rule_id, severity, title, description,
            event_count, first_seen, last_seen
        and optionally:
            source_ip, source_user
        """

    # ------------------------------------------------------------------
    # Helpers shared by all rules
    # ------------------------------------------------------------------

    def get_last_checked(self, conn) -> datetime:
        """Return the UTC datetime this rule last ran, or epoch if never."""
        row = conn.execute(
            "SELECT last_checked_at FROM rule_state WHERE rule_id = ?",
            (self.rule_id,),
        ).fetchone()
        if row:
            return datetime.fromisoformat(row[0].replace("Z", "+00:00"))
        return datetime(1970, 1, 1, tzinfo=timezone.utc)

    def update_last_checked(self, conn, dt: datetime = None):
        """Upsert the last-checked timestamp for this rule."""
        if dt is None:
            dt = datetime.now(timezone.utc)
        conn.execute(
            "INSERT OR REPLACE INTO rule_state (rule_id, last_checked_at, alert_count) "
            "VALUES (?, ?, COALESCE("
            "  (SELECT alert_count FROM rule_state WHERE rule_id = ?), 0"
            "))",
            (self.rule_id, dt.strftime("%Y-%m-%dT%H:%M:%SZ"), self.rule_id),
        )
