"""Self-contained dark-mode operational dashboard HTML for OpsGuard."""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>OpsGuard — Proxmox · MikroTik · Zabbix Guard</title>
<style>
  :root { --bg:#0b0f17; --panel:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --crit:#ef4444; --high:#f97316; --warn:#eab308; --ok:#22c55e; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; padding:16px 24px; border-bottom:1px solid var(--border); background:#0f1623; }
  header h1 { margin:0; font-size:18px; letter-spacing:0.3px; }
  header .sub { color:var(--muted); font-size:13px; margin-top:2px; }
  .actions { display:flex; gap:10px; }
  .btn { background:#1e293b; color:var(--text); border:1px solid #334155; padding:8px 14px; border-radius:6px; font-size:13px; cursor:pointer; text-decoration:none; }
  .btn:hover { border-color:var(--accent); color:#fff; }
  .btn.primary { background:#0284c7; border-color:#0284c7; color:#fff; }
  main { max-width:1280px; margin:22px auto; padding:0 20px 40px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:14px; margin-bottom:22px; }
  .kpi { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .kpi .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.6px; }
  .kpi .value { font-size:28px; font-weight:700; margin-top:6px; }
  .kpi .hint { color:var(--muted); font-size:12px; margin-top:4px; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:18px; }
  @media (max-width: 960px) { .grid { grid-template-columns:1fr; } }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px 18px; margin-bottom:18px; }
  .panel h2 { margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; }
  .item { border-top:1px solid var(--border); padding:10px 0; }
  .item:first-of-type { border-top:none; padding-top:2px; }
  .row { display:flex; justify-content:space-between; gap:10px; align-items:flex-start; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:11px; font-weight:700; text-transform:uppercase; }
  .critical { background:rgba(239,68,68,.18); color:#f87171; border:1px solid rgba(239,68,68,.35); }
  .high { background:rgba(249,115,22,.18); color:#fb923c; border:1px solid rgba(249,115,22,.35); }
  .warning { background:rgba(234,179,8,.18); color:#facc15; border:1px solid rgba(234,179,8,.35); }
  .info, .RESOLVED { background:rgba(34,197,94,.16); color:#4ade80; border:1px solid rgba(34,197,94,.35); }
  .OPEN { background:rgba(239,68,68,.18); color:#f87171; border:1px solid rgba(239,68,68,.35); }
  .meta { color:var(--muted); font-size:12px; margin-top:4px; }
  pre.diff { background:#090d14; border:1px solid var(--border); border-radius:6px; padding:10px; font-size:12px; overflow-x:auto; margin:8px 0 0; line-height:1.45; }
  .diff-add { color:#4ade80; } .diff-del { color:#f87171; } .diff-hdr { color:#38bdf8; }
  .risk-flag { background:rgba(239,68,68,.12); border-left:3px solid var(--crit); padding:6px 10px; margin-top:6px; font-size:12px; border-radius:0 4px 4px 0; }
  .empty { color:var(--muted); font-size:13px; padding:8px 0; }
</style>
</head>
<body>
<header>
  <div>
    <h1>OpsGuard</h1>
    <div class="sub" id="clientName">Loading fleet telemetry...</div>
  </div>
  <div class="actions">
    <a class="btn" href="/api/audit-report?format=html" target="_blank">HTML Audit Report</a>
    <a class="btn" href="/api/audit-report?format=md" target="_blank">Markdown Report</a>
    <button class="btn primary" onclick="refreshAll()">Refresh</button>
  </div>
</header>
<main>
  <section class="kpis">
    <div class="kpi"><div class="label">Reliability Score</div><div class="value" id="kpiScore">--</div><div class="hint" id="kpiRisks">Active risks</div></div>
    <div class="kpi"><div class="label">Zabbix Noise Cut</div><div class="value" id="kpiNoise">--</div><div class="hint" id="kpiAlerts">Raw alerts collapsed</div></div>
    <div class="kpi"><div class="label">Proxmox / PBS Alerts</div><div class="value" id="kpiBackup">--</div><div class="hint">Silent gaps &amp; verify checks</div></div>
    <div class="kpi"><div class="label">MikroTik Drifts</div><div class="value" id="kpiDrifts">--</div><div class="hint">Git-tracked RouterOS diffs</div></div>
  </section>

  <div class="grid">
    <section class="panel">
      <h2><span>Proxmox VE &amp; PBS Silent-Backup Watchdog</span></h2>
      <div id="findingsList" class="empty">Loading...</div>
    </section>

    <section class="panel">
      <h2><span>Zabbix Alert-Storm Correlator</span></h2>
      <div id="incidentsList" class="empty">Loading...</div>
    </section>
  </div>

  <section class="panel">
    <h2><span>MikroTik RouterOS Config Drift &amp; Security Audit</span></h2>
    <div id="driftsList" class="empty">Loading...</div>
  </section>
</main>
<script>
function esc(s) { return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function colorDiff(txt) {
  return esc(txt).split('\\n').map(l => {
    if (l.startsWith('+') && !l.startsWith('+++')) return '<span class="diff-add">' + l + '</span>';
    if (l.startsWith('-') && !l.startsWith('---')) return '<span class="diff-del">' + l + '</span>';
    if (l.startsWith('@@') || l.startsWith('---') || l.startsWith('+++')) return '<span class="diff-hdr">' + l + '</span>';
    return l;
  }).join('\\n');
}
async function refreshAll() {
  const res = await fetch('/api/summary');
  const d = await res.json();
  document.getElementById('clientName').textContent = d.client_name + ' · Updated ' + d.generated_at;
  document.getElementById('kpiScore').textContent = d.health_score + '/100';
  document.getElementById('kpiRisks').textContent = d.severity_counts.critical + ' critical · ' + d.severity_counts.high + ' high · ' + d.severity_counts.warning + ' warn';
  document.getElementById('kpiNoise').textContent = d.storm_stats.noise_reduction_pct + '%';
  document.getElementById('kpiAlerts').textContent = d.storm_stats.raw_problem_alerts + ' raw -> ' + d.storm_stats.total_incidents + ' incidents (' + d.storm_stats.suppressed_alerts + ' suppressed)';
  document.getElementById('kpiBackup').textContent = d.findings.length;
  document.getElementById('kpiDrifts').textContent = d.drifts.length;

  const fEl = document.getElementById('findingsList');
  fEl.innerHTML = d.findings.length ? d.findings.map(f => `
    <div class="item">
      <div class="row"><strong>${esc(f.title)}</strong><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></div>
      <div class="meta">${esc(f.target)} · ${esc(f.category)}</div>
      <div class="meta">${esc(f.detail)}</div>
    </div>`).join('') : '<div class="empty">All Proxmox VE &amp; PBS backup checks passed.</div>';

  const iEl = document.getElementById('incidentsList');
  iEl.innerHTML = d.incidents.length ? d.incidents.map(inc => `
    <div class="item">
      <div class="row"><strong>${esc(inc.title)}</strong><span class="badge ${esc(inc.status)}">${esc(inc.status)}</span></div>
      <div class="meta">Root: ${esc(inc.root_host)} (${esc(inc.root_role)}) · Site: ${esc(inc.site)} · ${inc.alert_count} raw alerts (${inc.suppressed_count} suppressed)</div>
      <div class="meta">${esc(inc.summary)}</div>
    </div>`).join('') : '<div class="empty">No Zabbix incidents received yet. Point your Zabbix webhook to /webhook/zabbix.</div>';

  const dEl = document.getElementById('driftsList');
  dEl.innerHTML = d.drifts.length ? d.drifts.map(dr => `
    <div class="item">
      <div class="row"><strong>${esc(dr.router)}</strong><span class="meta">site ${esc(dr.site)} · commit ${esc(dr.commit_sha)} · ${dr.changed_lines} changed lines</span></div>
      ${dr.risk_flags.map(rf => `<div class="risk-flag"><span class="badge ${esc(rf.severity)}">${esc(rf.severity)}</span> ${esc(rf.detail)}</div>`).join('')}
      <pre class="diff">${colorDiff(dr.diff_text)}</pre>
    </div>`).join('') : '<div class="empty">No RouterOS config drift recorded yet.</div>';
}
refreshAll();
setInterval(refreshAll, 15000);
</script>
</body>
</html>
"""
