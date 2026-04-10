import os
from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class Config:
    DB_PATH: str = os.environ.get("SIEM_DB_PATH", "../data/siem.db")
    LOG_WATCH_INTERVAL: float = float(os.environ.get("LOG_WATCH_INTERVAL", "1.0"))
    ENGINE_INTERVAL: float = float(os.environ.get("ENGINE_INTERVAL", "10.0"))

    SSH_BF_THRESHOLD: int = int(os.environ.get("SSH_BF_THRESHOLD", "5"))
    SSH_BF_WINDOW_SECS: int = int(os.environ.get("SSH_BF_WINDOW_SECS", "60"))
    CRED_STUFF_THRESHOLD: int = int(os.environ.get("CRED_STUFF_THRESHOLD", "3"))
    CRED_STUFF_WINDOW_SECS: int = int(os.environ.get("CRED_STUFF_WINDOW_SECS", "300"))
    WEB_SCAN_THRESHOLD: int = int(os.environ.get("WEB_SCAN_THRESHOLD", "10"))
    WEB_SCAN_WINDOW_SECS: int = int(os.environ.get("WEB_SCAN_WINDOW_SECS", "60"))
    HIGH_REQ_THRESHOLD: int = int(os.environ.get("HIGH_REQ_THRESHOLD", "100"))
    HIGH_REQ_WINDOW_SECS: int = int(os.environ.get("HIGH_REQ_WINDOW_SECS", "60"))

    DEMO_MODE: bool = os.environ.get("DEMO_MODE", "true").lower() == "true"

    WATCH_PATHS: List[Dict] = field(default_factory=lambda: [
        {"path": "../data/sample_logs/auth.log", "parser": "auth_log"},
        {"path": "../data/sample_logs/access.log", "parser": "web_log"},
    ])
