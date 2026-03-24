"""
IOC (Indicator of Compromise) Scanner
Scans system files, processes, and network state against a list of
known-bad indicators: file hashes, IP addresses, domains, file paths.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class IOCMatch:
    ioc_type: str
    indicator: str
    matched_at: str
    context: Dict[str, Any] = field(default_factory=dict)
    severity: str = "medium"


class IOCScanner:
    """Scan host artifacts against IOC indicators."""

    def __init__(self, ioc_list: Dict[str, List[str]] = None):
        """
        Args:
            ioc_list: Dict with keys like 'hashes', 'ips', 'domains',
                      'file_paths', 'process_names', 'registry_keys'
        """
        self.ioc_list = ioc_list or {}
        self.matches: List[IOCMatch] = []
        self.scanned_count = 0

    def load_iocs_from_file(self, filepath: str):
        """Load IOCs from a JSON file."""
        with open(filepath) as f:
            self.ioc_list = json.load(f)

    def load_iocs_from_dict(self, ioc_dict: Dict[str, List[str]]):
        """Load IOCs directly from a dictionary."""
        self.ioc_list = ioc_dict

    def scan_all(self, scan_dirs: List[str] = None) -> Dict[str, Any]:
        """
        Run all applicable scans and return results.

        Args:
            scan_dirs: Directories to scan for file-based IOCs

        Returns:
            Scan results summary
        """
        if scan_dirs is None:
            scan_dirs = ["/tmp", "/var/tmp", "/home", "/dev/shm"]

        # File hash scan
        if self.ioc_list.get("hashes"):
            for scan_dir in scan_dirs:
                if os.path.exists(scan_dir):
                    self._scan_directory_hashes(scan_dir, self.ioc_list["hashes"])

        # Suspicious path scan
        if self.ioc_list.get("file_paths"):
            self._scan_file_paths(self.ioc_list["file_paths"])

        # Process name scan
        if self.ioc_list.get("process_names"):
            self._scan_processes(self.ioc_list["process_names"])

        return self.get_results()

    def scan_file_for_patterns(self, filepath: str,
                               patterns: List[str]) -> List[Dict[str, Any]]:
        """Scan a single file for regex patterns (e.g., credit card numbers, IPs)."""
        results = []
        compiled = [re.compile(p, re.IGNORECASE) for p in patterns]

        try:
            with open(filepath, "r", errors="replace") as f:
                for lineno, line in enumerate(f, 1):
                    for pat, pattern_str in zip(compiled, patterns):
                        m = pat.search(line)
                        if m:
                            results.append({
                                "file": filepath,
                                "line": lineno,
                                "pattern": pattern_str,
                                "match": m.group(0),
                                "context": line.rstrip()[:200],
                            })
                            self.scanned_count += 1
        except (OSError, IOError, PermissionError):
            pass

        return results

    def get_results(self) -> Dict[str, Any]:
        """Return serializable scan results."""
        return {
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "match_count": len(self.matches),
            "scanned_count": self.scanned_count,
            "matches": [asdict(m) for m in self.matches],
            "severity_counts": self._severity_counts(),
        }

    # ------------------------------------------------------------------
    # Private scan methods
    # ------------------------------------------------------------------

    def _scan_directory_hashes(self, directory: str, known_hashes: List[str]):
        """Walk a directory and check file SHA-256 hashes against IOC list."""
        hash_set = {h.lower() for h in known_hashes}

        for root, dirs, files in os.walk(directory):
            # Skip obvious false positive dirs
            dirs[:] = [d for d in dirs if d not in {".git", "proc", "sys"}]
            for filename in files:
                filepath = os.path.join(root, filename)
                try:
                    h = hashlib.sha256()
                    with open(filepath, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    digest = h.hexdigest()
                    self.scanned_count += 1

                    if digest in hash_set:
                        self.matches.append(IOCMatch(
                            ioc_type="file_hash",
                            indicator=digest,
                            matched_at=filepath,
                            context={"filepath": filepath, "sha256": digest},
                            severity="high",
                        ))
                except (OSError, IOError, PermissionError):
                    continue

    def _scan_file_paths(self, paths: List[str]):
        """Check if suspicious file paths exist on the system."""
        for path in paths:
            if os.path.exists(path):
                stat = os.stat(path)
                self.matches.append(IOCMatch(
                    ioc_type="file_path",
                    indicator=path,
                    matched_at=path,
                    context={
                        "size_bytes": stat.st_size,
                        "modified": datetime.fromtimestamp(
                            stat.st_mtime, tz=timezone.utc
                        ).isoformat(),
                    },
                    severity="high",
                ))
            self.scanned_count += 1

    def _scan_processes(self, process_names: List[str]):
        """Check running processes for known-bad names."""
        import psutil
        name_set = {n.lower() for n in process_names}

        for proc in psutil.process_iter(["pid", "name", "cmdline", "username"]):
            try:
                info = proc.info
                proc_name = (info.get("name") or "").lower()
                if proc_name in name_set:
                    self.matches.append(IOCMatch(
                        ioc_type="process_name",
                        indicator=proc_name,
                        matched_at=f"PID {info['pid']}",
                        context={
                            "pid": info["pid"],
                            "name": info["name"],
                            "cmdline": " ".join(info.get("cmdline") or [])[:256],
                            "username": info.get("username"),
                        },
                        severity="critical",
                    ))
                self.scanned_count += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _severity_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for m in self.matches:
            counts[m.severity] = counts.get(m.severity, 0) + 1
        return counts
