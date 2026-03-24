#!/usr/bin/env python3
"""
IRT - Incident Response Toolkit
Command-line interface for running triage, collection, and analysis.

Usage:
    python irt_cli.py triage [--output-dir DIR] [--hashes]
    python irt_cli.py analyze-logs FILE [FILE ...]
    python irt_cli.py scan-iocs [--ioc-file FILE] [--scan-dir DIR]
    python irt_cli.py collect-network [--check-iocs IP,DOMAIN,...]
    python irt_cli.py full-triage [--incident-id ID] [--output-dir DIR]
"""

import argparse
import json
import os
import socket
import sys
from datetime import datetime, timezone

from irt.collectors.system_snapshot import SystemSnapshot
from irt.collectors.log_collector import LogCollector
from irt.collectors.network_collector import NetworkCollector
from irt.analyzers.ioc_scanner import IOCScanner
from irt.analyzers.log_analyzer import LogAnalyzer
from irt.reporters.html_report import HTMLReporter
from irt.utils.logger import get_logger

log = get_logger("irt", verbose=True)


def cmd_triage(args):
    """Collect a full system snapshot and write to JSON."""
    output_dir = args.output_dir or f"./evidence/{args.incident_id}"
    os.makedirs(output_dir, exist_ok=True)

    log.info("Starting system triage...")
    snapshot = SystemSnapshot(include_hashes=args.hashes)
    data = snapshot.collect()

    out_file = os.path.join(output_dir, "system_snapshot.json")
    with open(out_file, "w") as f:
        json.dump(data, f, indent=2, default=str)

    log.info(f"System snapshot saved: {out_file}")
    log.info(f"  Processes found:     {len(data.get('processes', []))}")
    log.info(f"  Open connections:    {len(data.get('network_connections', []))}")
    log.info(f"  Logged-in users:     {len(data.get('users', []))}")
    return data


def cmd_analyze_logs(args):
    """Parse and analyze log files for suspicious events."""
    analyzer = LogAnalyzer(verbose=args.verbose if hasattr(args, "verbose") else False)

    for logfile in args.files:
        if not os.path.exists(logfile):
            log.warning(f"File not found: {logfile}")
            continue
        log.info(f"Analyzing: {logfile}")
        analyzer.analyze_file(logfile)

    summary = analyzer.summarize()
    log.info(f"Lines parsed:   {summary['total_lines_parsed']}")
    log.info(f"Events found:   {summary['total_events_found']}")

    brute = summary.get("brute_force_ips", [])
    if brute:
        log.warning(f"Brute force IPs detected: {len(brute)}")
        for entry in brute[:5]:
            log.warning(f"  {entry['ip']} — {entry['attempt_count']} attempts")

    # Write JSON summary
    output_dir = args.output_dir or "./evidence"
    os.makedirs(output_dir, exist_ok=True)
    out_file = os.path.join(output_dir, "log_analysis.json")
    with open(out_file, "w") as f:
        json.dump(summary, f, indent=2, default=str)
    log.info(f"Log analysis saved: {out_file}")
    return summary


def cmd_scan_iocs(args):
    """Scan host for IOC matches."""
    scanner = IOCScanner()

    if args.ioc_file:
        log.info(f"Loading IOCs from: {args.ioc_file}")
        scanner.load_iocs_from_file(args.ioc_file)
    else:
        # Demo IOC set
        scanner.load_iocs_from_dict({
            "file_paths": [
                "/tmp/.hidden", "/dev/shm/.x", "/var/tmp/.bash",
                "/etc/cron.d/.system_update",
            ],
            "process_names": ["cryptominer", "kworker2", "xmrig", "minerd"],
        })

    scan_dirs = [args.scan_dir] if hasattr(args, "scan_dir") and args.scan_dir else None
    results = scanner.scan_all(scan_dirs=scan_dirs)

    log.info(f"Items scanned: {results['scanned_count']}")
    log.info(f"IOC matches:   {results['match_count']}")
    if results["matches"]:
        log.warning("MATCHES FOUND:")
        for match in results["matches"]:
            log.warning(f"  [{match['severity'].upper()}] {match['ioc_type']}: {match['indicator']} @ {match['matched_at']}")

    output_dir = getattr(args, "output_dir", None) or "./evidence"
    os.makedirs(output_dir, exist_ok=True)
    out_file = os.path.join(output_dir, "ioc_scan.json")
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2, default=str)
    log.info(f"IOC scan saved: {out_file}")
    return results


def cmd_full_triage(args):
    """Run all collectors/analyzers and generate an HTML report."""
    incident_id = args.incident_id or f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    output_dir = args.output_dir or f"./evidence/{incident_id}"
    os.makedirs(output_dir, exist_ok=True)

    log.info(f"=== Full Incident Triage: {incident_id} ===")
    log.info(f"Output directory: {output_dir}")

    # 1. System snapshot
    log.info("[1/4] Collecting system snapshot...")
    args.hashes = False
    snapshot_data = cmd_triage(args)

    # 2. Network collection
    log.info("[2/4] Collecting network state...")
    net_collector = NetworkCollector()
    net_data = net_collector.collect()
    net_file = os.path.join(output_dir, "network_state.json")
    with open(net_file, "w") as f:
        json.dump(net_data, f, indent=2, default=str)

    # 3. Log analysis (if log files specified)
    log_summary = {}
    if hasattr(args, "log_files") and args.log_files:
        log.info("[3/4] Analyzing log files...")
        args.files = args.log_files
        log_summary = cmd_analyze_logs(args)
    else:
        log.info("[3/4] No log files specified, skipping log analysis")

    # 4. IOC scan
    log.info("[4/4] Running IOC scan...")
    ioc_results = cmd_scan_iocs(args)

    # Generate HTML report
    log.info("Generating HTML report...")
    reporter = HTMLReporter(output_dir=output_dir)

    processes_sorted = sorted(
        snapshot_data.get("processes", []),
        key=lambda x: x.get("memory_percent") or 0,
        reverse=True
    )[:20]

    alerts = []
    brute_force = log_summary.get("brute_force_ips", [])
    for bf in brute_force:
        alerts.append({
            "severity": bf["severity"],
            "message": f"Brute force from {bf['ip']} — {bf['attempt_count']} attempts",
            "detail": f"Usernames tried: {', '.join(bf['unique_usernames'][:5])}",
        })
    if ioc_results.get("match_count", 0) > 0:
        alerts.append({
            "severity": "critical",
            "message": f"{ioc_results['match_count']} IOC matches found on this host",
            "detail": "Review ioc_scan.json for details",
        })

    overall_severity = "critical" if any(a["severity"] == "critical" for a in alerts) else \
                       "high" if any(a["severity"] == "high" for a in alerts) else "medium"

    report_data = {
        "hostname": socket.gethostname(),
        "analyst": "IRT Automated Triage",
        "overall_severity": overall_severity,
        "summary": (
            f"Automated incident response triage completed for host "
            f"{socket.gethostname()}. "
            f"Found {len(alerts)} alert(s) across system snapshot, "
            f"network state, and IOC scanning."
        ),
        "stats": [
            {"label": "Running Processes", "value": len(snapshot_data.get("processes", []))},
            {"label": "Open Connections", "value": len(snapshot_data.get("network_connections", []))},
            {"label": "Logged-in Users", "value": len(snapshot_data.get("users", []))},
            {"label": "IOC Matches", "value": ioc_results.get("match_count", 0)},
            {"label": "Log Events", "value": log_summary.get("total_events_found", 0)},
            {"label": "Alerts", "value": len(alerts)},
        ],
        "alerts": alerts,
        "brute_force_ips": brute_force,
        "ioc_matches": ioc_results.get("matches", []),
        "processes": processes_sorted,
        "network_connections": net_data.get("connections", [])[:50],
        "system_info": snapshot_data.get("system", {}),
        "timeline": log_summary.get("events", [])[:100],
    }

    report_path = reporter.generate(incident_id, report_data)
    log.info(f"HTML report generated: {report_path}")
    log.info(f"=== Triage complete for {incident_id} ===")
    return report_path


def main():
    parser = argparse.ArgumentParser(
        description="Incident Response Toolkit (IRT)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--incident-id", default=None, help="Incident identifier")
    parser.add_argument("--output-dir", default=None, help="Output directory")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")

    subparsers = parser.add_subparsers(dest="command")

    # triage subcommand
    p_triage = subparsers.add_parser("triage", help="Collect system snapshot")
    p_triage.add_argument("--hashes", action="store_true", help="Hash critical binaries")

    # analyze-logs subcommand
    p_logs = subparsers.add_parser("analyze-logs", help="Analyze log files")
    p_logs.add_argument("files", nargs="+", help="Log files to analyze")

    # scan-iocs subcommand
    p_ioc = subparsers.add_parser("scan-iocs", help="Scan for IOCs")
    p_ioc.add_argument("--ioc-file", default=None, help="JSON file with IOC lists")
    p_ioc.add_argument("--scan-dir", default=None, help="Directory to scan for file IOCs")

    # full-triage subcommand
    p_full = subparsers.add_parser("full-triage", help="Full automated triage + HTML report")
    p_full.add_argument("--log-files", nargs="*", default=[], help="Log files to analyze")
    p_full.add_argument("--ioc-file", default=None, help="JSON file with IOC lists")

    args = parser.parse_args()

    if args.command == "triage":
        cmd_triage(args)
    elif args.command == "analyze-logs":
        cmd_analyze_logs(args)
    elif args.command == "scan-iocs":
        cmd_scan_iocs(args)
    elif args.command == "full-triage":
        cmd_full_triage(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
