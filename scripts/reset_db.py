#!/usr/bin/env python3
"""
Reset the SIEM database.

Drops all tables and recreates the schema from scratch.
Useful during development when the schema changes.

Usage
-----
  python scripts/reset_db.py
"""

import os
import sys

# Allow running from repo root or from scripts/
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT   = os.path.dirname(SCRIPT_DIR)
PYTHON_DIR  = os.path.join(REPO_ROOT, "python")
sys.path.insert(0, PYTHON_DIR)

from db.connection import DBConnection
from db.schema import initialise_db

DB_PATH = os.environ.get("SIEM_DB_PATH", os.path.join(REPO_ROOT, "data", "siem.db"))


def reset(db_path: str):
    print(f"Resetting database at: {db_path}")
    db = DBConnection(db_path)
    conn = db.get_connection()

    print("Dropping existing tables …")
    conn.executescript("""
        DROP TABLE IF EXISTS log_events;
        DROP TABLE IF EXISTS alerts;
        DROP TABLE IF EXISTS rule_state;
    """)
    conn.commit()

    print("Recreating schema …")
    initialise_db(db)
    print("Done. All tables recreated successfully.")


if __name__ == "__main__":
    reset(DB_PATH)
