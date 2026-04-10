"""Abstract base class for all log parsers."""

from abc import ABC, abstractmethod
from datetime import datetime
import calendar


class BaseParser(ABC):
    """All parsers must implement parse_line and declare a source_name."""

    source_name: str = ""

    @abstractmethod
    def parse_line(self, line: str, source_file: str) -> dict | None:
        """
        Parse a single log line and return a normalised event dict, or None
        if the line cannot be parsed / should be skipped.
        """

    def normalise_timestamp(self, month: str, day: str, time_str: str) -> str:
        """
        Convert a syslog-style timestamp (e.g. 'Jan 15 03:42:11') to ISO-8601,
        assuming the current calendar year.
        """
        year = datetime.now().year
        try:
            month_num = list(calendar.month_abbr).index(month)
            parts = time_str.split(":")
            dt = datetime(year, month_num, int(day), int(parts[0]), int(parts[1]), int(parts[2]))
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, IndexError):
            return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
