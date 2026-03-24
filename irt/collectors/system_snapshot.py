"""
System Snapshot Collector
Captures a point-in-time snapshot of host state for incident triage:
running processes, open network connections, logged-in users, loaded
kernel modules, and key system file hashes.
"""

import os
import platform
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List

import psutil


class SystemSnapshot:
    """Collect and serialize a host system snapshot."""

    def __init__(self, include_hashes: bool = False):
        self.include_hashes = include_hashes
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.hostname = socket.gethostname()

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def collect(self) -> Dict[str, Any]:
        """Run all collectors and return the full snapshot dict."""
        snapshot = {
            "meta": self._meta(),
            "system": self._system_info(),
            "processes": self._processes(),
            "network_connections": self._network_connections(),
            "listening_ports": self._listening_ports(),
            "users": self._logged_in_users(),
            "disk_usage": self._disk_usage(),
            "memory": self._memory(),
            "env_variables": self._env_variables(),
        }
        if self.include_hashes:
            snapshot["binary_hashes"] = self._critical_binary_hashes()
        return snapshot

    # ------------------------------------------------------------------
    # Private collectors
    # ------------------------------------------------------------------

    def _meta(self) -> Dict[str, str]:
        return {
            "collected_at": self.timestamp,
            "hostname": self.hostname,
            "collector_version": "1.0.0",
        }

    def _system_info(self) -> Dict[str, Any]:
        uname = platform.uname()
        boot_time = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat()
        return {
            "os": uname.system,
            "node": uname.node,
            "release": uname.release,
            "version": uname.version,
            "machine": uname.machine,
            "processor": uname.processor,
            "boot_time": boot_time,
            "uptime_seconds": int((datetime.now(timezone.utc).timestamp() - psutil.boot_time())),
            "python_version": platform.python_version(),
        }

    def _processes(self) -> List[Dict[str, Any]]:
        procs = []
        for proc in psutil.process_iter(
            ["pid", "name", "username", "status", "cpu_percent",
             "memory_percent", "create_time", "cmdline", "ppid"]
        ):
            try:
                info = proc.info
                info["create_time"] = datetime.fromtimestamp(
                    info["create_time"], tz=timezone.utc
                ).isoformat() if info.get("create_time") else None
                info["cmdline"] = " ".join(info.get("cmdline") or [])[:512]
                procs.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return sorted(procs, key=lambda x: x.get("pid", 0))

    def _network_connections(self) -> List[Dict[str, Any]]:
        connections = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
                connections.append({
                    "fd": conn.fd,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "local_address": laddr,
                    "remote_address": raddr,
                    "status": conn.status,
                    "pid": conn.pid,
                })
        except psutil.AccessDenied:
            connections.append({"error": "Access denied — run as root for full connection list"})
        return connections

    def _listening_ports(self) -> List[Dict[str, Any]]:
        listening = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "LISTEN":
                    listening.append({
                        "port": conn.laddr.port if conn.laddr else None,
                        "address": conn.laddr.ip if conn.laddr else None,
                        "pid": conn.pid,
                        "family": str(conn.family),
                    })
        except psutil.AccessDenied:
            pass
        return sorted(listening, key=lambda x: x.get("port") or 0)

    def _logged_in_users(self) -> List[Dict[str, Any]]:
        users = []
        for user in psutil.users():
            users.append({
                "name": user.name,
                "terminal": user.terminal,
                "host": user.host,
                "started": datetime.fromtimestamp(
                    user.started, tz=timezone.utc
                ).isoformat() if user.started else None,
                "pid": user.pid,
            })
        return users

    def _disk_usage(self) -> List[Dict[str, Any]]:
        partitions = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                partitions.append({
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / 1e9, 2),
                    "used_gb": round(usage.used / 1e9, 2),
                    "free_gb": round(usage.free / 1e9, 2),
                    "percent": usage.percent,
                })
            except (PermissionError, OSError):
                continue
        return partitions

    def _memory(self) -> Dict[str, Any]:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        return {
            "ram_total_gb": round(vm.total / 1e9, 2),
            "ram_used_gb": round(vm.used / 1e9, 2),
            "ram_available_gb": round(vm.available / 1e9, 2),
            "ram_percent": vm.percent,
            "swap_total_gb": round(sw.total / 1e9, 2),
            "swap_used_gb": round(sw.used / 1e9, 2),
            "swap_percent": sw.percent,
        }

    def _env_variables(self) -> Dict[str, str]:
        """Capture environment variables (redact secrets)."""
        sensitive_keys = {"password", "secret", "token", "key", "credential", "auth"}
        env = {}
        for k, v in os.environ.items():
            if any(s in k.lower() for s in sensitive_keys):
                env[k] = "***REDACTED***"
            else:
                env[k] = v[:256]  # cap length
        return env

    def _critical_binary_hashes(self) -> Dict[str, Any]:
        """Hash critical system binaries to detect tampering."""
        from irt.utils.hash import hash_file
        targets = [
            "/bin/ls", "/bin/ps", "/bin/netstat", "/bin/ss",
            "/usr/bin/python3", "/usr/bin/sudo", "/sbin/sshd",
        ]
        result = {}
        for path in targets:
            if os.path.exists(path):
                result[path] = hash_file(path)
        return result
