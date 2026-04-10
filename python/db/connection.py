"""Thread-safe SQLite connection manager using threading.local()."""

import sqlite3
import threading
import os


class DBConnection:
    """
    Provides a per-thread SQLite connection.  Each thread that calls
    get_connection() receives its own sqlite3.Connection instance, which is
    cached for the lifetime of that thread.  WAL mode is enabled on first
    connection so that concurrent Python writes and Node.js reads do not block
    each other.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._local = threading.local()
        # Ensure the directory exists before any connection is attempted.
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)

    def get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(
                self.db_path, check_same_thread=False
            )
            self._local.conn.row_factory = sqlite3.Row
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn.commit()
        return self._local.conn

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        return self.get_connection().execute(sql, params)

    def executemany(self, sql: str, params_list) -> sqlite3.Cursor:
        return self.get_connection().executemany(sql, params_list)

    def fetchall(self, sql: str, params=()) -> list:
        return self.get_connection().execute(sql, params).fetchall()

    def fetchone(self, sql: str, params=()):
        return self.get_connection().execute(sql, params).fetchone()

    def commit(self):
        self.get_connection().commit()
