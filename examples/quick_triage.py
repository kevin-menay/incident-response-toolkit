#!/usr/bin/env python3
"""
Quick Triage Example
Demonstrates basic IRT usage: snapshot + network collection + IOC scan.
Run from the project root:
    python examples/quick_triage.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from irt.collectors.system_snapshot import SystemSnapshot
from irt.collectors.network_collector import NetworkCollector
from irt.analyzers.ioc_scanner import IOCScanner
from irt.utils.logger import get_logger

log = get_logger("quick_triage", verbose=True)

OUTPUT_DIR = "/tmp/irt_quick_triage"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# 1. System snapshot
log.info("Collecting system snapshot...")
snapshot = SystemSnapshot()
snap_data = snapshot.collect()
log.info(f"  Processes: {len(snap_data['processes'])}")
log.info(f"  Open connections: {len(snap_data['network_connections'])}")
log.info(f"  Logged-in users: {len(snap_data['users'])}")

with open(f"{OUTPUT_DIR}/snapshot.json", "w") as f:
    json.dump(snap_data, f, indent=2, default=str)

# 2. Network state
log.info("Collecting network state...")
net = NetworkCollector()
net_data = net.collect()
log.info(f"  Interfaces found: {len(net_data['interfaces'])}")

# 3. IOC scan (demo IOCs)
log.info("Running IOC scan...")
scanner = IOCScanner()
scanner.load_iocs_from_dict({
    "file_paths": ["/tmp/.hidden", "/dev/shm/.x", "/etc/cron.d/.update"],
    "process_names": ["xmrig", "cryptominer"],
})
results = scanner.scan_all(scan_dirs=["/tmp"])
log.info(f"  IOC matches: {results['match_count']}")

log.info(f"\nOutput saved to: {OUTPUT_DIR}/")
log.info("Quick triage complete!")
