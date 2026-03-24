"""
HTML Report Generator
Produces a self-contained, professional HTML incident report
from collected evidence and analysis data.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from jinja2 import Template
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False


REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Incident Response Report - {{ incident_id }}</title>
<style>
  :root {
    --bg: #0f172a; --surface: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #3b82f6;
    --green: #22c55e; --yellow: #eab308; --red: #ef4444;
    --critical: #dc2626; --high: #ea580c; --medium: #ca8a04;
    --info: #0284c7;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; font-size: 14px; line-height: 1.6; }
  .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
  header { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 24px; margin-bottom: 24px; }
  header h1 { font-size: 1.8rem; color: var(--accent); margin-bottom: 8px; }
  header .meta { color: var(--muted); font-size: 0.9rem; display: flex; gap: 24px; flex-wrap: wrap; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
  .badge-critical { background: #7f1d1d; color: #fca5a5; }
  .badge-high { background: #431407; color: #fdba74; }
  .badge-medium { background: #422006; color: #fde68a; }
  .badge-info { background: #0c4a6e; color: #7dd3fc; }
  .badge-low { background: #052e16; color: #86efac; }
  .section { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; margin-bottom: 20px; }
  .section h2 { font-size: 1.1rem; color: var(--accent); margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .stat-card { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 16px; text-align: center; }
  .stat-card .value { font-size: 2rem; font-weight: 700; color: var(--accent); }
  .stat-card .label { color: var(--muted); font-size: 0.8rem; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th { background: var(--bg); color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.05em; padding: 8px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  td { padding: 8px 12px; border-bottom: 1px solid var(--border); word-break: break-all; max-width: 400px; }
  tr:hover td { background: rgba(255,255,255,0.03); }
  .monospace { font-family: 'Courier New', monospace; font-size: 0.8rem; color: #93c5fd; }
  pre { background: var(--bg); border: 1px solid var(--border); border-radius: 4px; padding: 12px; font-size: 0.8rem; overflow-x: auto; color: #93c5fd; white-space: pre-wrap; }
  .alert { border-left: 4px solid; padding: 12px 16px; border-radius: 0 4px 4px 0; margin-bottom: 8px; }
  .alert-critical { border-color: var(--critical); background: rgba(220,38,38,0.1); }
  .alert-high { border-color: var(--high); background: rgba(234,88,12,0.1); }
  .alert-medium { border-color: var(--medium); background: rgba(202,138,4,0.1); }
  .footer { text-align: center; color: var(--muted); font-size: 0.8rem; padding: 24px 0; }
</style>
</head>
<body>
<div class="container">

<header>
  <h1>🔐 Incident Response Report</h1>
  <div class="meta">
    <span><strong>Incident ID:</strong> {{ incident_id }}</span>
    <span><strong>Host:</strong> {{ hostname }}</span>
    <span><strong>Generated:</strong> {{ generated_at }}</span>
    <span><strong>Analyst:</strong> {{ analyst }}</span>
    <span><strong>Severity:</strong> <span class="badge badge-{{ overall_severity }}">{{ overall_severity }}</span></span>
  </div>
</header>

{% if summary %}
<div class="section">
  <h2>📋 Executive Summary</h2>
  <p style="color: var(--muted); line-height: 1.8;">{{ summary }}</p>
</div>
{% endif %}

{% if stats %}
<div class="section">
  <h2>📊 Overview</h2>
  <div class="stats-grid">
    {% for stat in stats %}
    <div class="stat-card">
      <div class="value">{{ stat.value }}</div>
      <div class="label">{{ stat.label }}</div>
    </div>
    {% endfor %}
  </div>
</div>
{% endif %}

{% if alerts %}
<div class="section">
  <h2>🚨 Alerts & Findings</h2>
  {% for alert in alerts %}
  <div class="alert alert-{{ alert.severity }}">
    <strong>[{{ alert.severity | upper }}]</strong> {{ alert.message }}
    {% if alert.detail %}<br><small style="color: var(--muted);">{{ alert.detail }}</small>{% endif %}
  </div>
  {% endfor %}
</div>
{% endif %}

{% if brute_force_ips %}
<div class="section">
  <h2>⚡ Brute Force Attempts</h2>
  <table>
    <thead>
      <tr><th>Source IP</th><th>Attempts</th><th>Usernames Tried</th><th>Severity</th></tr>
    </thead>
    <tbody>
      {% for ip_data in brute_force_ips %}
      <tr>
        <td class="monospace">{{ ip_data.ip }}</td>
        <td>{{ ip_data.attempt_count }}</td>
        <td>{{ ip_data.unique_usernames | join(', ') }}</td>
        <td><span class="badge badge-{{ ip_data.severity }}">{{ ip_data.severity }}</span></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

{% if ioc_matches %}
<div class="section">
  <h2>🎯 IOC Matches</h2>
  <table>
    <thead>
      <tr><th>Type</th><th>Indicator</th><th>Matched At</th><th>Severity</th></tr>
    </thead>
    <tbody>
      {% for match in ioc_matches %}
      <tr>
        <td>{{ match.ioc_type }}</td>
        <td class="monospace">{{ match.indicator }}</td>
        <td class="monospace">{{ match.matched_at }}</td>
        <td><span class="badge badge-{{ match.severity }}">{{ match.severity }}</span></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

{% if processes %}
<div class="section">
  <h2>⚙️ Running Processes (Top 20 by Memory)</h2>
  <table>
    <thead>
      <tr><th>PID</th><th>Name</th><th>User</th><th>CPU %</th><th>Mem %</th><th>Command</th></tr>
    </thead>
    <tbody>
      {% for proc in processes %}
      <tr>
        <td>{{ proc.pid }}</td>
        <td>{{ proc.name }}</td>
        <td>{{ proc.username }}</td>
        <td>{{ "%.1f" | format(proc.cpu_percent or 0) }}</td>
        <td>{{ "%.1f" | format(proc.memory_percent or 0) }}</td>
        <td class="monospace" style="max-width:300px; overflow:hidden; text-overflow:ellipsis;">{{ proc.cmdline[:100] if proc.cmdline else '' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

{% if network_connections %}
<div class="section">
  <h2>🌐 Active Network Connections</h2>
  <table>
    <thead>
      <tr><th>Local Address</th><th>Remote Address</th><th>Status</th><th>PID</th></tr>
    </thead>
    <tbody>
      {% for conn in network_connections %}
      <tr>
        <td class="monospace">{{ conn.local }}</td>
        <td class="monospace">{{ conn.remote }}</td>
        <td>{{ conn.status }}</td>
        <td>{{ conn.pid }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

{% if system_info %}
<div class="section">
  <h2>💻 System Information</h2>
  <pre>{{ system_info | tojson(indent=2) }}</pre>
</div>
{% endif %}

{% if timeline %}
<div class="section">
  <h2>📅 Event Timeline</h2>
  <table>
    <thead>
      <tr><th>Timestamp</th><th>Event Type</th><th>Severity</th><th>Details</th></tr>
    </thead>
    <tbody>
      {% for event in timeline %}
      <tr>
        <td class="monospace">{{ event.raw_timestamp or 'N/A' }}</td>
        <td>{{ event.event_type }}</td>
        <td><span class="badge badge-{{ event.severity }}">{{ event.severity }}</span></td>
        <td style="max-width:400px; overflow:hidden; text-overflow:ellipsis;">{{ event.raw_line[:120] if event.raw_line else '' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

<div class="footer">
  <p>Generated by <strong>Incident Response Toolkit (IRT) v1.0.0</strong> &bull; {{ generated_at }}</p>
</div>
</div>
</body>
</html>"""


class HTMLReporter:
    """Generate HTML incident reports."""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate(
        self,
        incident_id: str,
        data: Dict[str, Any],
        output_filename: str = None,
    ) -> str:
        """
        Generate an HTML report.

        Args:
            incident_id: Unique incident identifier (e.g., INC-2024-001)
            data: Report data dict (see template variables)
            output_filename: Override output filename

        Returns:
            Path to generated HTML report
        """
        if not JINJA2_AVAILABLE:
            return self._generate_json_fallback(incident_id, data)

        template = Template(REPORT_TEMPLATE)
        template.globals["tojson"] = json.dumps

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        if output_filename is None:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            output_filename = f"incident_report_{incident_id}_{ts}.html"

        html = template.render(
            incident_id=incident_id,
            generated_at=now,
            hostname=data.get("hostname", "unknown"),
            analyst=data.get("analyst", "IRT Automated"),
            overall_severity=data.get("overall_severity", "medium"),
            summary=data.get("summary", ""),
            stats=data.get("stats", []),
            alerts=data.get("alerts", []),
            brute_force_ips=data.get("brute_force_ips", []),
            ioc_matches=data.get("ioc_matches", []),
            processes=data.get("processes", []),
            network_connections=data.get("network_connections", []),
            system_info=data.get("system_info", {}),
            timeline=data.get("timeline", []),
        )

        output_path = os.path.join(self.output_dir, output_filename)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    def _generate_json_fallback(self, incident_id: str, data: Dict[str, Any]) -> str:
        """Fallback: write JSON if Jinja2 is not available."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join(self.output_dir, f"incident_{incident_id}_{ts}.json")
        with open(output_path, "w") as f:
            json.dump({"incident_id": incident_id, **data}, f, indent=2, default=str)
        return output_path
