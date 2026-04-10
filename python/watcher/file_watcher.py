"""
Watches log files for new content using the watchdog library.

On startup the entire existing file content is read (backfill).
Subsequent modifications are read from the last known byte offset so that
only new lines are parsed and inserted.
"""

import os
import time
import logging
import threading

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

logger = logging.getLogger(__name__)

_INSERT_SQL = """
INSERT OR IGNORE INTO log_events
    (timestamp, source, source_file, log_level, host, ip_address, username,
     event_type, http_method, http_path, http_status, http_bytes, raw_line)
VALUES
    (:timestamp, :source, :source_file, :log_level, :host, :ip_address, :username,
     :event_type, :http_method, :http_path, :http_status, :http_bytes, :raw_line)
"""


class LogFileWatcher:
    """
    Manages watchdog observers for one or more log files.

    Parameters
    ----------
    watch_config : list[dict]
        Each entry must have keys ``path`` (str) and ``parser`` (str).
    parser_registry : dict[str, BaseParser]
        Maps parser name strings to parser instances.
    db : DBConnection
        Shared database connection manager.
    """

    def __init__(self, watch_config, parser_registry, db):
        self.watch_config = watch_config
        self.parser_registry = parser_registry
        self.db = db
        self.file_offsets: dict[str, int] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def start(self):
        """Read existing file content then watch for changes indefinitely."""
        # Backfill: process whatever is already in each file
        for cfg in self.watch_config:
            parser = self.parser_registry.get(cfg["parser"])
            if parser is None:
                logger.warning("Unknown parser '%s', skipping %s", cfg["parser"], cfg["path"])
                continue
            self._process_file(cfg["path"], parser)

        # Build a map from directory → list of (filepath, parser) for handler
        dir_map: dict[str, list] = {}
        for cfg in self.watch_config:
            parser = self.parser_registry.get(cfg["parser"])
            if parser is None:
                continue
            abs_path = os.path.abspath(cfg["path"])
            dir_path = os.path.dirname(abs_path)
            dir_map.setdefault(dir_path, []).append((abs_path, parser))

        observer = Observer()
        for dir_path, file_parsers in dir_map.items():
            handler = _LogFileEventHandler(file_parsers, self._process_file)
            observer.schedule(handler, dir_path, recursive=False)

        observer.start()
        logger.info("Watchdog observer started for %d directories.", len(dir_map))
        try:
            while True:
                time.sleep(1)
        except (KeyboardInterrupt, SystemExit):
            logger.info("Stopping watchdog observer.")
        finally:
            observer.stop()
            observer.join()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _process_file(self, filepath: str, parser):
        """Read new lines from *filepath* starting at the stored offset."""
        abs_path = os.path.abspath(filepath)
        if not os.path.exists(abs_path):
            logger.warning("Log file not found: %s", abs_path)
            return

        with self._lock:
            offset = self.file_offsets.get(abs_path, 0)

        events = []
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                for line in fh:
                    parsed = parser.parse_line(line, abs_path)
                    if parsed:
                        events.append(parsed)
                new_offset = fh.tell()
        except OSError as exc:
            logger.error("Error reading %s: %s", abs_path, exc)
            return

        with self._lock:
            self.file_offsets[abs_path] = new_offset

        if events:
            self._bulk_insert_events(events)
            logger.info("Inserted %d events from %s", len(events), os.path.basename(abs_path))

    def _bulk_insert_events(self, events: list):
        """Bulk-insert parsed event dicts with INSERT OR IGNORE deduplication."""
        if not events:
            return
        conn = self.db.get_connection()
        try:
            conn.executemany(_INSERT_SQL, events)
            conn.commit()
        except Exception as exc:
            logger.error("Bulk insert failed: %s", exc)
            conn.rollback()


class _LogFileEventHandler(FileSystemEventHandler):
    """Watchdog event handler that reacts to file modification events."""

    def __init__(self, file_parsers: list, process_fn):
        super().__init__()
        # Build a set of absolute paths we care about
        self._watched = {fp: parser for fp, parser in file_parsers}
        self._process_fn = process_fn

    def on_modified(self, event):
        if event.is_directory:
            return
        abs_path = os.path.abspath(event.src_path)
        if abs_path in self._watched:
            self._process_fn(abs_path, self._watched[abs_path])
