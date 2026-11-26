# OpsGuard

[![Live Demo](https://img.shields.io/badge/Live%20Demo-opsguard--demo.k3s.ksm.in.ua-0284c7?style=flat-square)](https://opsguard-demo.k3s.ksm.in.ua)
[![Landing Page](https://img.shields.io/badge/Website-GitHub%20Pages-22c55e?style=flat-square)](https://leev1tan.github.io/opsguard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg?style=flat-square)](requirements.txt)

**Self-hosted reliability guard for small MSPs, WISPs, and Linux infrastructure teams running Proxmox VE/PBS, MikroTik RouterOS, and Zabbix.**

Zero per-device SaaS licensing. Single lightweight container (~25 MB RAM). Read-only API credentials.

> **Try the Live Interactive Demo (zero install, simulated MSP fleet):** **[https://opsguard-demo.k3s.ksm.in.ua](https://opsguard-demo.k3s.ksm.in.ua)**  
> View the live HTML Client Audit Report: **[https://opsguard-demo.k3s.ksm.in.ua/api/audit-report?format=html](https://opsguard-demo.k3s.ksm.in.ua/api/audit-report?format=html)**

## Screenshots

### Operational Dashboard (Proxmox/PBS/Ceph Watchdog + Zabbix Storm Correlator)
![OpsGuard Dashboard](docs/screenshots/dashboard.png)

### MikroTik RouterOS Config Drift & Security Audit
![MikroTik RouterOS Config Drift and Security Audit](docs/screenshots/mikrotik-diff.png)

### Client-Ready HTML Infrastructure Reliability Audit Report
![OpsGuard HTML Audit Report](docs/screenshots/audit-report.png)

## Why OpsGuard Exists

Small MSPs and regional ISPs migrate off VMware/Auvik/PRTG onto **Proxmox + MikroTik + Zabbix** to escape per-socket and per-device SaaS taxes — and immediately hit three operational blind spots:

1. **Silent Proxmox, PBS & Ceph Failures:** Default Zabbix templates track host CPU/RAM/disk, but miss running VMs excluded from backup jobs, failed VZDump snapshot locks, unverified PBS snapshots, filling PBS datastores, sudden backup size drops, slow Ceph BlueStore OSD latency, node iowait/swap thrashing, and hung VMs whose guest agent stopped responding.
2. **MikroTik Config Drift, Security Regressions & Runtime Traps:** Zabbix is a monitor, not a config-management tool. RouterOS `.rsc` exports sit unversioned until someone opens Winbox/DNS on WAN or breaks a BGP filter — while conntrack exhaustion, single-core RSS CPU pinning, and unset router clocks quietly degrade throughput.
3. **Zabbix Alert Storms (and False Outage Collapses):** One client WAN drop or Proxmox host reboot blasts 20–40 disconnected switch/VM alerts into Telegram/Slack, burying the actual root cause — while blocked SNMP/exporter polling can falsely look like a site-wide outage if not separated from ICMP reachability.

OpsGuard fixes all three in one tiny self-hosted service and generates client-ready HTML/Markdown Infrastructure Health Audit Reports.

## Features (v0.2.0)

- **Proxmox VE, PBS & Ceph Watchdog (`opsguard/collectors/proxmox.py`)**
  - Detects running VMs/LXCs with missing or stale backups (`max_backup_age_hours`).
  - Catches failed/errored VZDump tasks and stuck backup jobs (>8h).
  - Monitors PBS datastore usage thresholds, failed/outdated snapshot verification (`verification.state`), and sudden backup size drops (>40% shrinkage).
  - **v0.2.0 Production Checks:** Catches slow Ceph BlueStore OSD commit/apply latency (>=60ms/100ms), node iowait/swap pressure, hung-but-running VMs (QEMU guest agent unresponsive), and NTP/year-2000 clock skew.
- **MikroTik Git-Backed Config Audit & Runtime Health (`opsguard/collectors/mikrotik.py`)**
  - Supports RouterOS v7 REST API and RouterOS v6/v7 SSH (`/export terse`).
  - Strips volatile header timestamps so Git commits only real config changes.
  - Flags high-risk security drift automatically (WAN Winbox/SSH/API exposure, open DNS resolver, plaintext telnet/HTTP enabled, new full-admin user, removed firewall drop rules, BGP/OSPF filter edits).
  - **v0.2.0 Runtime Checks:** Detects conntrack table exhaustion, single-core RSS CPU pinning (elephant flow saturation), and unset router clocks.
- **Topology-Aware Zabbix Alert-Storm Correlator (`opsguard/correlator.py`)**
  - Drops in via ready-to-import Zabbix 7.0 Webhook Media Type (`integrations/zabbix/opsguard_mediatype.yaml`).
  - Collapses cascading downstream VM/switch/hypervisor alerts into a single root-cause incident — even when downstream VMs alert before the upstream MikroTik gateway.
  - **v0.2.0 Split Reachability Guard:** Separates SNMP/exporter scrape failures from ICMP host-down signals so a blocked exporter never triggers a fake site-wide outage collapse.
  - Auto-closes incidents when all correlated Zabbix events send `RESOLVED`.
- **Operational Web Console & Audit Report Export (`opsguard/ui.py`, `opsguard/reporting.py`)**
  - Zero-build dark-mode dashboard (`/`) with colored unified diffs and live noise-reduction KPIs.
  - One-click Markdown and print-ready HTML client audit reports (`/api/audit-report?format=html|md`).
  - Container-friendly `--host 0.0.0.0` bind flag for Kubernetes/k3s and Docker demos.
- **Notifications (`opsguard/notifier.py`)**
  - Built-in Telegram, Slack, Discord, and generic webhook routing with severity gating.

## 10-Second Interactive Demo (No Hardware Needed)

Run a full simulated MSP fleet (3 Proxmox hosts, PBS datastore with silent gaps & 62% size drop, 2 MikroTik routers with WAN firewall drift, and a 21-alert Zabbix WAN storm collapsed into 1 root incident):

```bash
python3 -m opsguard demo --port 8090
# Open http://127.0.0.1:8090
```

Or print the Markdown audit report straight to stdout:

```bash
python3 -m opsguard demo --report-only
```

## Production Deployment

### Option A: Docker Compose (Recommended)

```bash
cp config.example.yaml config.yaml
# Edit config.yaml and put secrets in .env (PVE_TOKEN_SECRET, PBS_TOKEN_SECRET, MIKROTIK_PASS, etc.)
docker compose up -d --build
```

### Option B: Systemd on Debian / Ubuntu / Proxmox Monitoring VM

```bash
pip install -r requirements.txt
sudo cp deploy/opsguard.service /etc/systemd/system/opsguard.service
sudo systemctl daemon-reload
sudo systemctl enable --now opsguard.service
```

### Zabbix 7.0 Setup

1. In Zabbix UI: **Alerts -> Media types -> Import** and upload `integrations/zabbix/opsguard_mediatype.yaml`.
2. Set `OPSGUARD_URL` to `http://<opsguard-host>:8090/webhook/zabbix` and `OPSGUARD_TOKEN` to match `server.webhook_secret`.
3. Tag your Zabbix hosts with `site` (and optionally `parent` / `role`) or define parent-child links in `config.yaml` under `topology:`.

## Read-Only Security Model

- Proxmox VE: create a dedicated `opsguard@pve` user with `PVEAuditor` role only (zero write permissions).
- Proxmox Backup Server: create `opsguard@pbs` with `Audit` role only.
- MikroTik: create `opsguard-ro` group with `read,ssh,rest-api` (or `read,api` / `sensitive` omitted so passwords are never exported).

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Documentation & Sample Output

- [Production Setup Guide](docs/PRODUCTION_SETUP.md) — exact read-only `PVEAuditor`, PBS `Audit`, MikroTik `opsguard-ro`, and Zabbix 7.0 commands.
- [Sample Client Audit Report (Markdown)](docs/SAMPLE_AUDIT_REPORT.md) and [HTML](docs/SAMPLE_AUDIT_REPORT.html) generated by `opsguard demo`.

## License

MIT
