"""Client-ready Infrastructure Health Audit Report generator (Markdown & HTML)."""

from __future__ import annotations

import datetime as dt
import html
from typing import Any

from opsguard.storage import OpsStore


def build_audit_data(store: OpsStore, client_name: str) -> dict[str, Any]:
    findings = store.list_active_findings()
    drifts = store.list_drifts(limit=20)
    incidents = store.list_incidents(limit=20)
    stats = store.storm_stats()

    sev_counts = {"critical": 0, "high": 0, "warning": 0, "info": 0}
    for f in findings:
        s = f["severity"].lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    for d in drifts:
        for rf in d["risk_flags"]:
            s = rf.get("severity", "warning").lower()
            sev_counts[s] = sev_counts.get(s, 0) + 1

    # Compute overall readiness score (0..100)
    penalty = sev_counts["critical"] * 18 + sev_counts["high"] * 10 + sev_counts["warning"] * 4
    health_score = max(0, 100 - penalty)

    return {
        "client_name": client_name,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "health_score": health_score,
        "severity_counts": sev_counts,
        "findings": findings,
        "drifts": drifts,
        "incidents": incidents,
        "storm_stats": stats,
    }


def render_markdown_report(store: OpsStore, client_name: str) -> str:
    data = build_audit_data(store, client_name)
    stats = data["storm_stats"]
    sev = data["severity_counts"]

    lines = [
        f"# Infrastructure Reliability Audit — {data['client_name']}",
        f"Generated: {data['generated_at']}  ",
        f"**Overall Reliability Score:** {data['health_score']}/100  ",
        f"**Open Risks:** {sev['critical']} critical · {sev['high']} high · {sev['warning']} warning",
        "",
        "## 1. Executive Summary",
        f"- **Proxmox / PBS Active Findings:** {len(data['findings'])}",
        f"- **MikroTik Config Drifts Recorded:** {len(data['drifts'])}",
        f"- **Zabbix Alert-Storm Suppression:** {stats['raw_problem_alerts']} raw alerts -> "
        f"{stats['total_incidents']} correlated incidents (**{stats['noise_reduction_pct']}% noise reduction**)",
        "",
        "## 2. Proxmox VE & PBS Backup Health Findings",
    ]

    if not data["findings"]:
        lines.append("- All monitored nodes, VMs, and PBS datastores passed checks.")
    else:
        for f in data["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['title']}** (`{f['target']}`): {f['detail']}")

    lines.extend(["", "## 3. MikroTik Configuration Drift & Security Audit"])
    if not data["drifts"]:
        lines.append("- No unreviewed configuration drift recorded.")
    else:
        for d in data["drifts"]:
            risk_txt = (
                f" — **SECURITY FLAGS ({len(d['risk_flags'])})**"
                if d["risk_flags"]
                else " — no high-risk security rules triggered"
            )
            lines.append(
                f"- **{d['router']}** (site `{d['site']}`, commit `{d['commit_sha']}`, {d['changed_lines']} changed lines){risk_txt}"
            )
            for rf in d["risk_flags"]:
                lines.append(f"  - [{rf['severity'].upper()}] {rf['detail']}")

    lines.extend(["", "## 4. Zabbix Alert-Storm Correlation Summary"])
    if not data["incidents"]:
        lines.append("- No Zabbix alert incidents recorded.")
    else:
        for inc in data["incidents"]:
            lines.append(
                f"- **[{inc['status']}] {inc['title']}** — {inc['alert_count']} raw alerts collapsed "
                f"({inc['suppressed_count']} suppressed, {len(inc['affected_hosts'])} hosts affected). {inc['summary']}"
            )

    lines.extend(
        [
            "",
            "## 5. Prioritized Remediation Plan",
            "1. Resolve all CRITICAL silent backup gaps and PBS verification failures immediately.",
            "2. Review and lock down any MikroTik WAN firewall/management drift flagged above (use Safe Mode before applying).",
            "3. Verify Zabbix trigger parent-child dependencies match the correlated site topology.",
        ]
    )
    return "\n".join(lines) + "\n"


def render_html_report(store: OpsStore, client_name: str) -> str:
    data = build_audit_data(store, client_name)
    stats = data["storm_stats"]
    sev = data["severity_counts"]
    e = html.escape

    finding_rows = "".join(
        f"<tr><td><span class='badge {e(f['severity'])}'>{e(f['severity'].upper())}</span></td>"
        f"<td><code>{e(f['target'])}</code></td><td><strong>{e(f['title'])}</strong><br><small>{e(f['detail'])}</small></td></tr>"
        for f in data["findings"]
    ) or "<tr><td colspan='3'>No active Proxmox/PBS backup risks detected.</td></tr>"

    drift_blocks = "".join(
        f"<div class='card'><h4>{e(d['router'])} (site: {e(d['site'])} · commit {e(d['commit_sha'])} · {d['changed_lines']} lines)</h4>"
        + "".join(
            f"<div class='risk'><strong>[{e(rf['severity'].upper())}]</strong> {e(rf['detail'])}</div>"
            for rf in d["risk_flags"]
        )
        + f"<pre>{e(d['diff_text'][:2500])}</pre></div>"
        for d in data["drifts"]
    ) or "<p>No MikroTik configuration drift recorded.</p>"

    inc_rows = "".join(
        f"<tr><td><span class='badge {e(inc['severity'])}'>{e(inc['status'])}</span></td>"
        f"<td><strong>{e(inc['root_host'])}</strong> ({e(inc['root_role'])})</td>"
        f"<td>{inc['alert_count']} raw -> {inc['suppressed_count']} suppressed</td>"
        f"<td>{e(inc['summary'])}</td></tr>"
        for inc in data["incidents"]
    ) or "<tr><td colspan='4'>No Zabbix incidents recorded.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>OpsGuard Audit Report — {e(data['client_name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; max-width: 980px; margin: 32px auto; padding: 0 20px; color: #111827; line-height: 1.5; }}
  h1, h2 {{ border-bottom: 1px solid #e5e7eb; padding-bottom: 6px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0 24px; }}
  .kpi {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 14px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; color: #fff; }}
  .critical {{ background: #dc2626; }} .high {{ background: #ea580c; }} .warning {{ background: #d97706; }} .info {{ background: #2563eb; }}
  .card {{ border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 14px; margin-bottom: 14px; }}
  .risk {{ background: #fef2f2; border-left: 3px solid #dc2626; padding: 6px 10px; margin: 6px 0; font-size: 13px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
</style>
</head>
<body>
  <h1>Infrastructure Reliability Audit — {e(data['client_name'])}</h1>
  <p>Generated {e(data['generated_at'])} by OpsGuard</p>
  <div class="kpi-grid">
    <div class="kpi"><div>Reliability Score</div><div class="val">{data['health_score']}/100</div></div>
    <div class="kpi"><div>Critical / High Risks</div><div class="val">{sev['critical']} / {sev['high']}</div></div>
    <div class="kpi"><div>Zabbix Noise Cut</div><div class="val">{stats['noise_reduction_pct']}%</div></div>
    <div class="kpi"><div>MikroTik Drifts</div><div class="val">{len(data['drifts'])}</div></div>
  </div>
  <h2>1. Proxmox VE &amp; PBS Silent-Backup Findings</h2>
  <table><thead><tr><th>Severity</th><th>Target</th><th>Finding</th></tr></thead><tbody>{finding_rows}</tbody></table>
  <h2>2. MikroTik Config Drift &amp; Security Audit</h2>
  {drift_blocks}
  <h2>3. Zabbix Alert-Storm Correlation</h2>
  <table><thead><tr><th>Status</th><th>Root Cause</th><th>Collapse</th><th>Summary</th></tr></thead><tbody>{inc_rows}</tbody></table>
</body>
</html>
"""
