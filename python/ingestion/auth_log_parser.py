"""Parser for Linux/Unix auth.log (syslog) format."""

import re
from .base_parser import BaseParser

# Failed SSH password attempt
PATTERN_SSH_FAIL = re.compile(
    r"(\w+)\s+(\d+)\s+(\S+)\s+(\S+)\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+"
)

# Successful SSH authentication
PATTERN_SSH_SUCCESS = re.compile(
    r"(\w+)\s+(\d+)\s+(\S+)\s+(\S+)\s+sshd\[\d+\]:\s+"
    r"Accepted (?:password|publickey) for (\S+) from (\S+) port \d+"
)

# sudo invocation
PATTERN_SUDO = re.compile(
    r"(\w+)\s+(\d+)\s+(\S+)\s+(\S+)\s+sudo:\s+(\S+)\s+:.*COMMAND=(.+)"
)


class AuthLogParser(BaseParser):
    """Parses standard Linux auth.log entries for SSH and sudo events."""

    source_name = "auth_log"

    def parse_line(self, line: str, source_file: str) -> dict | None:
        line = line.rstrip("\n")
        if not line.strip():
            return None

        # --- SSH failed login ---
        m = PATTERN_SSH_FAIL.search(line)
        if m:
            month, day, time_str, host, username, ip = m.groups()
            return {
                "timestamp": self.normalise_timestamp(month, day, time_str),
                "source": self.source_name,
                "source_file": source_file,
                "log_level": "WARNING",
                "host": host,
                "ip_address": ip,
                "username": username,
                "event_type": "ssh_failed",
                "http_method": None,
                "http_path": None,
                "http_status": None,
                "http_bytes": None,
                "raw_line": line,
            }

        # --- SSH successful login ---
        m = PATTERN_SSH_SUCCESS.search(line)
        if m:
            month, day, time_str, host, username, ip = m.groups()
            return {
                "timestamp": self.normalise_timestamp(month, day, time_str),
                "source": self.source_name,
                "source_file": source_file,
                "log_level": "INFO",
                "host": host,
                "ip_address": ip,
                "username": username,
                "event_type": "ssh_success",
                "http_method": None,
                "http_path": None,
                "http_status": None,
                "http_bytes": None,
                "raw_line": line,
            }

        # --- sudo command ---
        m = PATTERN_SUDO.search(line)
        if m:
            month, day, time_str, host, username, command = m.groups()
            return {
                "timestamp": self.normalise_timestamp(month, day, time_str),
                "source": self.source_name,
                "source_file": source_file,
                "log_level": "INFO",
                "host": host,
                "ip_address": None,
                "username": username,
                "event_type": "sudo",
                "http_method": None,
                "http_path": command.strip(),
                "http_status": None,
                "http_bytes": None,
                "raw_line": line,
            }

        return None
