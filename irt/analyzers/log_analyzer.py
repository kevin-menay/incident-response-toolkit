"""
Log Analyzer
Parses and analyzes system logs to identify suspicious patterns:
- Failed SSH login attempts / brute force
- Privilege escalation (sudo usage)
- Account lockouts
- Unusual cron entries
- Service crashes / OOM kills
"""

import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


# Compiled regex patterns for common log events
PATTERNS = {
    "ssh_failed": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)", re.IGNORECASE
    ),
    "ssh_accepted": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from ([\d.]+)", re.IGNORECASE
    ),
    "ssh_invalid_user": re.compile(
        r"Invalid user (\S+) from ([\d.]+)", re.IGNORECASE
    ),
    "sudo_command": re.compile(
        r"sudo:\s+(\S+)\s*:.*COMMAND=(.*)", re.IGNORECASE
    ),
    "sudo_auth_failure": re.compile(
        r"sudo.*authentication failure.*user=(\S+)", re.IGNORECASE
    ),
    "user_added": re.compile(
        r"new user: name=(\S+)", re.IGNORECASE
    ),
    "user_deleted": re.compile(
        r"delete user '(\S+)'", re.IGNORECASE
    ),
    "su_to_root": re.compile(
        r"su.*Successful su for root by (\S+)", re.IGNORECASE
    ),
    "oom_kill": re.compile(
        r"Out of memory: Kill process (\d+) \((.+?)\)", re.IGNORECASE
    ),
    "service_crash": re.compile(
        r"(systemd|init).*failed.*Unit (\S+\.service)", re.IGNORECASE
    ),
    "cron_job": re.compile(
        r"CRON\[(\d+)\]: \((\S+)\) CMD \((.+?)\)", re.IGNORECASE
    ),
    "port_scan": re.compile(
        r"port scan detected from ([\d.]+)", re.IGNORECASE
    ),
}

# Severity mapping for detected event types
SEVERITY = {
    "ssh_failed": "medium",
    "ssh_invalid_user": "medium",
    "ssh_accepted": "info",
    "sudo_command": "info",
    "sudo_auth_failure": "high",
    "user_added": "high",
    "user_deleted": "high",
    "su_to_root": "high",
    "oom_kill": "medium",
    "service_crash": "medium",
    "cron_job": "info",
    "port_scan": "critical",
}

# Brute-force threshold (failures per IP)
BRUTE_FORCE_THRESHOLD = 10


class LogAnalyzer:
    """Parse log files and extract security-relevant events."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.events: List[Dict[str, Any]] = []
        self.line_count = 0
        self.parse_errors = 0

    def analyze_file(self, filepath: str) -> Dict[str, Any]:
        """Analyze a single log file and return event summary."""
        try:
            with open(filepath, "r", errors="replace") as f:
                for line in f:
                    self.line_count += 1
                    self._parse_line(line.rstrip(), filepath)
        except (OSError, IOError) as e:
            self.parse_errors += 1
            return {"error": str(e)}

        return self.summarize()

    def analyze_text(self, text: str, source: str = "inline") -> Dict[str, Any]:
        """Analyze raw log text."""
        for line in text.splitlines():
            self.line_count += 1
            self._parse_line(line.rstrip(), source)
        return self.summarize()

    def detect_brute_force(self) -> List[Dict[str, Any]]:
        """
        Identify IPs with repeated SSH failure attempts exceeding threshold.

        Returns:
            List of dicts: {ip, attempts, usernames_tried, severity}
        """
        failed_by_ip: Dict[str, List[str]] = defaultdict(list)

        for event in self.events:
            if event.get("event_type") in ("ssh_failed", "ssh_invalid_user"):
                ip = event.get("source_ip", "unknown")
                user = event.get("username", "unknown")
                failed_by_ip[ip].append(user)

        brute_force_ips = []
        for ip, attempts in failed_by_ip.items():
            if len(attempts) >= BRUTE_FORCE_THRESHOLD:
                brute_force_ips.append({
                    "ip": ip,
                    "attempt_count": len(attempts),
                    "unique_usernames": list(set(attempts)),
                    "severity": "critical" if len(attempts) > 50 else "high",
                })

        return sorted(brute_force_ips, key=lambda x: x["attempt_count"], reverse=True)

    def get_top_source_ips(self, n: int = 10, event_type: str = None) -> List[Tuple[str, int]]:
        """Return the N most frequent source IPs, optionally filtered by event type."""
        counter: Counter = Counter()
        for event in self.events:
            if event_type and event.get("event_type") != event_type:
                continue
            ip = event.get("source_ip")
            if ip:
                counter[ip] += 1
        return counter.most_common(n)

    def get_timeline(self) -> List[Dict[str, Any]]:
        """Return events sorted by timestamp."""
        events_with_ts = [e for e in self.events if e.get("raw_timestamp")]
        return sorted(events_with_ts, key=lambda x: x.get("raw_timestamp", ""))

    def summarize(self) -> Dict[str, Any]:
        """Return a structured analysis summary."""
        event_type_counts: Counter = Counter(e.get("event_type") for e in self.events)
        severity_counts: Counter = Counter(e.get("severity") for e in self.events)

        return {
            "total_lines_parsed": self.line_count,
            "total_events_found": len(self.events),
            "parse_errors": self.parse_errors,
            "event_type_counts": dict(event_type_counts),
            "severity_counts": dict(severity_counts),
            "brute_force_ips": self.detect_brute_force(),
            "top_source_ips": self.get_top_source_ips(10),
            "events": self.events,
        }

    # ------------------------------------------------------------------
    # Private parsing
    # ------------------------------------------------------------------

    def _parse_line(self, line: str, source: str):
        """Try all patterns against a log line."""
        for event_type, pattern in PATTERNS.items():
            m = pattern.search(line)
            if m:
                event = {
                    "event_type": event_type,
                    "severity": SEVERITY.get(event_type, "info"),
                    "source_file": source,
                    "raw_line": line[:512],
                    "raw_timestamp": self._extract_timestamp(line),
                    "groups": list(m.groups()),
                }
                # Enrich specific fields
                self._enrich_event(event, event_type, m)
                self.events.append(event)
                break  # Only match first applicable pattern per line

    def _enrich_event(self, event: Dict, event_type: str, match: re.Match):
        """Add structured fields based on event type."""
        groups = match.groups()
        if event_type in ("ssh_failed", "ssh_accepted", "ssh_invalid_user"):
            event["username"] = groups[0] if groups else None
            event["source_ip"] = groups[1] if len(groups) > 1 else None
        elif event_type == "sudo_command":
            event["username"] = groups[0] if groups else None
            event["command"] = groups[1] if len(groups) > 1 else None
        elif event_type in ("user_added", "user_deleted"):
            event["username"] = groups[0] if groups else None
        elif event_type == "oom_kill":
            event["pid"] = groups[0] if groups else None
            event["process_name"] = groups[1] if len(groups) > 1 else None

    @staticmethod
    def _extract_timestamp(line: str) -> Optional[str]:
        """Try to extract a timestamp from a log line."""
        # Syslog format: "Jan 15 14:32:11"
        syslog_pat = re.compile(
            r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        )
        m = syslog_pat.match(line)
        if m:
            return m.group(1)
        # ISO format
        iso_pat = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
        m = iso_pat.search(line)
        if m:
            return m.group(1)
        return None
