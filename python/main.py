"""
SIEM tool entry point.

Starts the log file watcher in a daemon thread and runs the rule engine in
the main thread so that Ctrl-C cleanly terminates the process.
"""

import threading
import logging
import sys
import os

# Ensure the python/ package root is on the path when running directly
sys.path.insert(0, os.path.dirname(__file__))

from config import Config
from db.connection import DBConnection
from db.schema import initialise_db
from ingestion.auth_log_parser import AuthLogParser
from ingestion.web_log_parser import WebLogParser
from watcher.file_watcher import LogFileWatcher
from engine.rule_engine import RuleEngine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)


def main():
    cfg = Config()

    # Resolve DB path relative to this file so the tool works from any cwd
    if not os.path.isabs(cfg.DB_PATH):
        cfg.DB_PATH = os.path.normpath(
            os.path.join(os.path.dirname(__file__), cfg.DB_PATH)
        )

    db = DBConnection(cfg.DB_PATH)
    initialise_db(db)
    logging.info("Database initialised at %s", cfg.DB_PATH)

    # Resolve watch paths relative to this file
    for entry in cfg.WATCH_PATHS:
        if not os.path.isabs(entry["path"]):
            entry["path"] = os.path.normpath(
                os.path.join(os.path.dirname(__file__), entry["path"])
            )

    parser_registry = {
        "auth_log": AuthLogParser(),
        "web_log":  WebLogParser(),
    }

    watcher = LogFileWatcher(cfg.WATCH_PATHS, parser_registry, db)
    engine  = RuleEngine(db, cfg)

    watcher_thread = threading.Thread(target=watcher.start, daemon=True, name="watcher")
    watcher_thread.start()

    logging.info("SIEM engine started. Watching logs and evaluating rules every %.1fs …", cfg.ENGINE_INTERVAL)
    try:
        engine.run_forever(cfg.ENGINE_INTERVAL)
    except KeyboardInterrupt:
        logging.info("Shutting down.")


if __name__ == "__main__":
    main()
