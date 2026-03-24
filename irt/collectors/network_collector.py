"""
Network Evidence Collector
Captures active connections, ARP cache, routing table, DNS resolution,
and performs basic reachability checks against known-bad indicators.
"""

import ipaddress
import os
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil


class NetworkCollector:
    """Collect network state evidence from the local host."""

    def __init__(self):
        self.timestamp = datetime.now(timezone.utc).isoformat()

    def collect(self) -> Dict[str, Any]:
        """Run all network collectors."""
        return {
            "meta": {"collected_at": self.timestamp},
            "interfaces": self._interfaces(),
            "connections": self._connections(),
            "arp_cache": self._arp_cache(),
            "routing_table": self._routing_table(),
            "dns_servers": self._dns_servers(),
            "open_ports_summary": self._open_ports_summary(),
        }

    def check_iocs(self, indicators: List[str]) -> Dict[str, Any]:
        """
        Check network IOCs (IPs, domains) against current connections and DNS.

        Args:
            indicators: List of IP addresses or hostnames to check

        Returns:
            Dict mapping each indicator to match results
        """
        results = {}
        active_remote_ips = set()

        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.raddr:
                    active_remote_ips.add(conn.raddr.ip)
        except psutil.AccessDenied:
            pass

        for indicator in indicators:
            indicator = indicator.strip()
            result = {
                "indicator": indicator,
                "type": self._classify_indicator(indicator),
                "active_connection": False,
                "resolved_ips": [],
                "reverse_dns": None,
            }

            # Check if it's a known active connection
            if result["type"] == "ip":
                result["active_connection"] = indicator in active_remote_ips
                try:
                    result["reverse_dns"] = socket.gethostbyaddr(indicator)[0]
                except (socket.herror, socket.gaierror):
                    pass
            elif result["type"] == "domain":
                try:
                    resolved = socket.getaddrinfo(indicator, None)
                    result["resolved_ips"] = list({r[4][0] for r in resolved})
                    result["active_connection"] = bool(
                        active_remote_ips.intersection(result["resolved_ips"])
                    )
                except socket.gaierror:
                    result["resolved_ips"] = ["resolution_failed"]

            results[indicator] = result

        return results

    def port_scan_localhost(self, ports: List[int] = None) -> Dict[int, bool]:
        """Check which ports are open on localhost."""
        if ports is None:
            # Common service ports
            ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                     3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]

        results = {}
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.3)
            try:
                connected = sock.connect_ex(("127.0.0.1", port)) == 0
                results[port] = connected
            except OSError:
                results[port] = False
            finally:
                sock.close()

        return results

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _interfaces(self) -> Dict[str, Any]:
        interfaces = {}
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()

        for iface, addr_list in addrs.items():
            interfaces[iface] = {
                "addresses": [],
                "is_up": stats[iface].isup if iface in stats else False,
                "speed_mbps": stats[iface].speed if iface in stats else 0,
            }
            for addr in addr_list:
                interfaces[iface]["addresses"].append({
                    "family": str(addr.family),
                    "address": addr.address,
                    "netmask": addr.netmask,
                    "broadcast": addr.broadcast,
                })
        return interfaces

    def _connections(self) -> List[Dict[str, Any]]:
        conns = []
        try:
            for c in psutil.net_connections(kind="inet"):
                conns.append({
                    "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                    "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                    "status": c.status,
                    "pid": c.pid,
                    "family": str(c.family),
                })
        except psutil.AccessDenied:
            conns.append({"error": "Requires root/admin privileges"})
        return conns

    def _arp_cache(self) -> List[str]:
        try:
            result = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=5)
            return result.stdout.strip().splitlines()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return ["arp command not available"]

    def _routing_table(self) -> List[str]:
        try:
            result = subprocess.run(
                ["ip", "route", "show"], capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip().splitlines()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            try:
                result = subprocess.run(
                    ["netstat", "-rn"], capture_output=True, text=True, timeout=5
                )
                return result.stdout.strip().splitlines()
            except (FileNotFoundError, subprocess.TimeoutExpired):
                return ["routing table not available"]

    def _dns_servers(self) -> List[str]:
        dns_servers = []
        try:
            with open("/etc/resolv.conf") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        dns_servers.append(line.split()[1])
        except (OSError, IOError):
            pass
        return dns_servers

    def _open_ports_summary(self) -> Dict[str, int]:
        listening = {"tcp": 0, "udp": 0}
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status in ("LISTEN", ""):
                    proto = "tcp" if "TCP" in str(conn.type) else "udp"
                    listening[proto] = listening.get(proto, 0) + 1
        except psutil.AccessDenied:
            pass
        return listening

    @staticmethod
    def _classify_indicator(value: str) -> str:
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            if "." in value and not value.startswith("/"):
                return "domain"
            return "unknown"
