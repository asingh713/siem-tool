"""Orchestrates periodic execution of all detection rules."""

import time
import logging

from .alert_writer import AlertWriter
from .rules.ssh_brute_force import SSHBruteForce
from .rules.credential_stuffing import CredentialStuffing
from .rules.web_scanner import WebScanner
from .rules.high_request_rate import HighRequestRate

logger = logging.getLogger(__name__)


class RuleEngine:
    """
    Runs each detection rule in sequence and writes resulting alerts.

    Parameters
    ----------
    db : DBConnection
        Shared database connection manager.
    config : Config
        Runtime configuration (thresholds, windows, etc.).
    """

    def __init__(self, db, config):
        self.db = db
        self.config = config
        self.rules = [
            SSHBruteForce(config),
            CredentialStuffing(config),
            WebScanner(config),
            HighRequestRate(config),
        ]
        self.alert_writer = AlertWriter()

    def run_once(self):
        """Execute every rule and persist any alerts generated."""
        conn = self.db.get_connection()
        for rule in self.rules:
            try:
                alerts = rule.evaluate(conn)
                for alert in alerts:
                    self.alert_writer.write_or_update(conn, alert)
                rule.update_last_checked(conn)
                conn.commit()
                if alerts:
                    logger.info(
                        "Rule %s fired %d alert(s).", rule.rule_id, len(alerts)
                    )
            except Exception as exc:
                logger.error("Rule %s failed: %s", rule.rule_id, exc, exc_info=True)

    def run_forever(self, interval: float):
        """Loop run_once() indefinitely with *interval* seconds between runs."""
        logger.info(
            "Rule engine starting — %d rules, %.1fs interval.",
            len(self.rules),
            interval,
        )
        while True:
            try:
                self.run_once()
            except Exception as exc:
                logger.error("Engine run failed: %s", exc, exc_info=True)
            time.sleep(interval)
