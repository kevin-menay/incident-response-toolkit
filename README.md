# 🔐 Incident Response Toolkit (IRT)

A Python-based IT incident response toolkit for rapidly triaging compromised or suspicious systems. Collects host evidence, analyzes logs, scans for indicators of compromise (IOCs), and generates professional HTML reports — all from the command line.

---

## Features

| Module | Description |
|--------|-------------|
| **System Snapshot** | Captures running processes, open connections, logged-in users, disk/memory usage, and environment variables |
| **Log Collector** | Archives syslog, auth.log, Apache/Nginx logs, and custom paths with time-windowed filtering |
| **Log Analyzer** | Detects brute-force attacks, privilege escalation, account creation, service crashes, and OOM kills |
| **Network Collector** | Captures ARP cache, routing table, DNS servers, interface addresses, and active connections |
| **IOC Scanner** | Scans files, processes, and paths against known-bad indicators (hashes, names, file paths) |
| **HTML Reporter** | Generates self-contained, dark-themed HTML incident reports with timeline and severity tagging |

---

## Quick Start

### Prerequisites

- Python 3.8+
- Linux/macOS (most collectors also work on Windows with reduced functionality)

### Installation

```bash
# Clone the repository
git clone https://github.com/kevin-menay/incident-response-toolkit.git
cd incident-response-toolkit

# Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# (Optional) Install as CLI tool
pip install -e .
```

---

## Usage

### Full Automated Triage (Recommended)

Runs all collectors, analyzes logs, scans IOCs, and produces an HTML report:

```bash
python irt_cli.py full-triage \
  --incident-id INC-2024-001 \
  --output-dir ./evidence/INC-2024-001 \
  --log-files /var/log/auth.log /var/log/syslog
```

**Output:**
```
evidence/INC-2024-001/
├── system_snapshot.json
├── network_state.json
├── log_analysis.json
├── ioc_scan.json
└── incident_report_INC-2024-001_20240115_143022.html
```

---

### Individual Commands

#### System Snapshot

Captures a point-in-time host state snapshot:

```bash
python irt_cli.py triage --output-dir ./evidence --hashes
```

#### Log Analysis

Parse auth logs for brute-force, privilege escalation, and account changes:

```bash
python irt_cli.py analyze-logs /var/log/auth.log /var/log/syslog \
  --output-dir ./evidence
```

Example output:
```
[14:32:01] [INFO]  Lines parsed:   45,231
[14:32:01] [INFO]  Events found:   187
[14:32:01] [WARNING] Brute force IPs detected: 2
[14:32:01] [WARNING]   192.168.1.50 — 847 attempts
[14:32:01] [WARNING]   10.0.0.99 — 124 attempts
```

#### IOC Scan

Check the system against a JSON IOC list:

```bash
python irt_cli.py scan-iocs \
  --ioc-file examples/sample_iocs.json \
  --scan-dir /tmp
```

#### Network Collection

Collect current network state (run as root for full connection list):

```bash
sudo python irt_cli.py triage --output-dir ./evidence
```

---

## IOC File Format

Create a JSON file with your threat intelligence:

```json
{
  "hashes": [
    "e3b0c44298fc1c149afbf4c8996fb924..."
  ],
  "ips": [
    "185.220.101.1",
    "45.142.212.100"
  ],
  "domains": [
    "malicious-c2.example.com"
  ],
  "file_paths": [
    "/tmp/.hidden",
    "/dev/shm/.bash_history"
  ],
  "process_names": [
    "xmrig",
    "cryptominer"
  ]
}
```

---

## Detection Capabilities

### Log Analysis Patterns

| Pattern | Description | Severity |
|---------|-------------|----------|
| `ssh_failed` | Failed SSH login attempts | Medium |
| `ssh_invalid_user` | Login attempts for nonexistent users | Medium |
| `sudo_auth_failure` | Failed sudo authentication | High |
| `user_added` | New user account creation | High |
| `user_deleted` | User account deletion | High |
| `su_to_root` | Successful su to root | High |
| `oom_kill` | Out-of-memory process kills | Medium |
| `service_crash` | Systemd service failures | Medium |
| `port_scan` | Port scan detection (firewall logs) | Critical |

### Brute-Force Detection

Automatically flags source IPs with **10+ failed authentication attempts** within the analyzed log window. IPs with 50+ attempts are marked **Critical**.

---

## Project Structure

```
incident-response-toolkit/
├── irt/
│   ├── collectors/
│   │   ├── system_snapshot.py    # Host state collection
│   │   ├── log_collector.py      # Log file archiving
│   │   └── network_collector.py  # Network evidence
│   ├── analyzers/
│   │   ├── log_analyzer.py       # Pattern-based log parsing
│   │   └── ioc_scanner.py        # IOC matching engine
│   ├── reporters/
│   │   └── html_report.py        # HTML report generator
│   └── utils/
│       ├── logger.py             # Colored logging
│       └── hash.py               # File integrity hashing
├── tests/
│   └── test_log_analyzer.py      # Pytest unit tests
├── examples/
│   ├── quick_triage.py           # Minimal usage example
│   └── sample_iocs.json          # Sample IOC list
├── irt_cli.py                    # CLI entry point
├── requirements.txt
└── setup.py
```

---

## Running Tests

```bash
pip install pytest pytest-cov
pytest tests/ -v --cov=irt
```

---

## Security Notes

- **Run as root/admin** for complete process and network visibility
- Evidence output directories should be on **write-protected or remote storage** to prevent tampering
- This tool collects sensitive system data — treat output files accordingly
- Do not run on production systems without change management approval

---

## Use Cases

- **Rapid triage** after a security alert or anomaly detection
- **Evidence collection** prior to forensic imaging
- **Threat hunting** — scan endpoints for known-bad indicators
- **SOC automation** — integrate into SOAR playbooks via JSON output
- **Compliance audits** — document system state at a point in time

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

**Kevin Menay** — IT Systems & Security  
[GitHub: kevin-menay](https://github.com/kevin-menay)
