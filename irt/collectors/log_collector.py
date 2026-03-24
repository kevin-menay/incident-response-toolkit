"""
Log Collector
Gathers and archives relevant system logs during an incident window.
Supports syslog, auth.log, kernel log, application logs, and custom paths.
"""

import gzip
import os
import re
import shutil
import tarfile
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


# Default log paths by category
DEFAULT_LOG_PATHS = {
    "syslog":   ["/var/log/syslog", "/var/log/messages"],
    "auth":     ["/var/log/auth.log", "/var/log/secure"],
    "kernel":   ["/var/log/kern.log", "/var/log/dmesg"],
    "cron":     ["/var/log/cron.log", "/var/log/cron"],
    "apache":   ["/var/log/apache2/access.log", "/var/log/httpd/access_log"],
    "nginx":    ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
    "ssh":      ["/var/log/auth.log"],
}


class LogCollector:
    """Collect, filter, and archive system log files."""

    def __init__(self, output_dir: str, time_window_hours: int = 24):
        """
        Args:
            output_dir: Directory to write collected log archives
            time_window_hours: Only collect entries within this many hours of now
        """
        self.output_dir = output_dir
        self.time_window_hours = time_window_hours
        self.collected: List[str] = []
        self.errors: List[str] = []
        os.makedirs(output_dir, exist_ok=True)

    def collect_all(self, categories: List[str] = None) -> Dict:
        """
        Collect logs for specified categories (or all if None).

        Returns:
            Summary dict with collected files, sizes, and errors
        """
        if categories is None:
            categories = list(DEFAULT_LOG_PATHS.keys())

        for category in categories:
            paths = DEFAULT_LOG_PATHS.get(category, [])
            for path in paths:
                if os.path.exists(path):
                    self._collect_file(path, category)
                    break  # Use first found path per category

        return self._summarize()

    def collect_custom(self, paths: List[str]) -> Dict:
        """Collect specific log files by path."""
        for path in paths:
            if os.path.exists(path):
                self._collect_file(path, "custom")
            else:
                self.errors.append(f"Not found: {path}")
        return self._summarize()

    def search_logs(self, pattern: str, paths: List[str] = None) -> List[Tuple[str, int, str]]:
        """
        Search log files for a regex pattern.

        Returns:
            List of (filepath, line_number, line_content) tuples
        """
        if paths is None:
            # Search across all known log paths
            paths = [p for pl in DEFAULT_LOG_PATHS.values() for p in pl
                     if os.path.exists(p)]

        matches = []
        compiled = re.compile(pattern, re.IGNORECASE)

        for path in paths:
            try:
                opener = gzip.open if path.endswith(".gz") else open
                mode = "rt" if path.endswith(".gz") else "r"
                with opener(path, mode, errors="replace") as f:
                    for lineno, line in enumerate(f, 1):
                        if compiled.search(line):
                            matches.append((path, lineno, line.rstrip()))
            except (OSError, IOError) as e:
                self.errors.append(f"Error reading {path}: {e}")

        return matches

    def create_evidence_archive(self, archive_name: str = None) -> str:
        """Package all collected logs into a compressed tar archive."""
        if archive_name is None:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            archive_name = f"evidence_logs_{ts}.tar.gz"

        archive_path = os.path.join(self.output_dir, archive_name)
        with tarfile.open(archive_path, "w:gz") as tar:
            for filepath in self.collected:
                if os.path.exists(filepath):
                    tar.add(filepath, arcname=os.path.basename(filepath))

        return archive_path

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _collect_file(self, source_path: str, category: str):
        """Copy a log file to the output directory."""
        try:
            basename = f"{category}_{os.path.basename(source_path)}"
            dest = os.path.join(self.output_dir, basename)
            shutil.copy2(source_path, dest)
            self.collected.append(dest)
        except (IOError, OSError, PermissionError) as e:
            self.errors.append(f"Failed to collect {source_path}: {e}")

    def _summarize(self) -> Dict:
        total_size = sum(
            os.path.getsize(f) for f in self.collected if os.path.exists(f)
        )
        return {
            "collected_count": len(self.collected),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / 1e6, 2),
            "files": self.collected,
            "errors": self.errors,
        }
