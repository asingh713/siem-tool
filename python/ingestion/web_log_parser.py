"""Parser for NCSA Combined Log Format (Apache/Nginx access logs)."""

import re
from datetime import datetime, timezone
from .base_parser import BaseParser

# Matches NCSA Combined Log Format:
#   IP - - [day/Mon/year:HH:MM:SS +offset] "METHOD /path HTTP/x" STATUS BYTES "referer" "ua"
COMBINED_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

# Month abbreviation map for strptime-style parsing
_MONTH_MAP = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12",
}


def _parse_clf_time(clf_time: str) -> str:
    """
    Convert '15/Jan/2024:03:42:11 +0000' to '2024-01-15T03:42:11Z'.
    Falls back to current UTC time on parse error.
    """
    try:
        # e.g. "15/Jan/2024:03:42:11 +0000"
        date_part, time_part = clf_time.split(":", 1)
        day, mon_str, year = date_part.split("/")
        month = _MONTH_MAP.get(mon_str, "01")
        # Drop timezone offset for simplicity — store as UTC marker
        hms = time_part.split(" ")[0]
        return f"{year}-{month}-{day}T{hms}Z"
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class WebLogParser(BaseParser):
    """Parses NCSA Combined Log Format web access logs."""

    source_name = "web_log"

    def parse_line(self, line: str, source_file: str) -> dict | None:
        line = line.rstrip("\n")
        if not line.strip():
            return None

        m = COMBINED_LOG_PATTERN.match(line)
        if not m:
            return None

        ip = m.group("ip")
        timestamp = _parse_clf_time(m.group("time"))
        method = m.group("method")
        path = m.group("path")
        status = int(m.group("status"))
        raw_bytes = m.group("bytes")
        http_bytes = None if raw_bytes == "-" else int(raw_bytes)

        return {
            "timestamp": timestamp,
            "source": self.source_name,
            "source_file": source_file,
            "log_level": None,
            "host": None,
            "ip_address": ip,
            "username": None,
            "event_type": "http_request",
            "http_method": method,
            "http_path": path,
            "http_status": status,
            "http_bytes": http_bytes,
            "raw_line": line,
        }
