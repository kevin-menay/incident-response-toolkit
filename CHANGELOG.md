# Changelog

All notable changes to the Incident Response Toolkit will be documented here.

## [1.0.0] - 2024-01-15

### Added
- **System Snapshot Collector**: Point-in-time host state capture including processes,
  network connections, logged-in users, disk/memory stats, and environment variables
- **Log Collector**: Automated collection of syslog, auth, kernel, and application logs
  with compressed archival
- **Log Analyzer**: Pattern-based event detection for 11 threat categories including
  brute-force detection, privilege escalation, and account manipulation
- **Network Collector**: Active connection enumeration, ARP cache, routing table,
  DNS server discovery, and IOC network checking
- **IOC Scanner**: File hash comparison, suspicious path checking, and process name
  matching against threat intelligence feeds
- **HTML Reporter**: Self-contained dark-themed incident reports with severity
  tagging, alert cards, and event timelines
- **CLI Interface**: `irt_cli.py` with `triage`, `analyze-logs`, `scan-iocs`,
  and `full-triage` subcommands
- **GitHub Actions CI**: Matrix testing across Python 3.8-3.11 with coverage reporting
- **Unit Tests**: 14 pytest tests covering log analysis and brute-force detection logic

### Security
- Environment variable collection redacts secrets (keys, tokens, passwords)
- Output directories default to local evidence paths (not network shares)
- All file operations use safe read-only access; no modifications to scanned systems

## [Unreleased]

### Planned
- Windows registry key scanning for IOC detection
- MISP and OpenCTI threat intelligence feed integration
- Scheduled monitoring mode with alerting via webhook
- SQLite-backed evidence database for cross-incident comparison
- Volatility memory forensics integration
- Docker container for isolated evidence collection
