# OpsGuard

[![CI](https://github.com/Leev1tan/opsguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Leev1tan/opsguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Self-hosted reliability guard for small MSPs, WISPs, and Linux infrastructure teams running Proxmox VE/PBS, MikroTik RouterOS, and Zabbix.**

Zero per-device SaaS licensing. Single lightweight container (~25 MB RAM). Read-only API credentials.

## Screenshots

### Operational Dashboard (Proxmox/PBS Watchdog + Zabbix Storm Correlator)
![OpsGuard Dashboard](docs/screenshots/dashboard.png)

### MikroTik RouterOS Config Drift & Security Audit
![MikroTik RouterOS Config Drift and Security Audit](docs/screenshots/mikrotik-diff.png)

### Client-Ready HTML Infrastructure Reliability Audit Report
![OpsGuard HTML Audit Report](docs/screenshots/audit-report.png)

## Why OpsGuard Exists

Small MSPs and regional ISPs migrate off VMware/Auvik/PRTG onto **Proxmox + MikroTik + Zabbix** to escape per-socket and per-device SaaS taxes — and immediately hit three operational blind spots:

1. **Silent Proxmox & PBS Backup Failures:** Default Zabbix templates track host CPU/RAM/disk, but miss running VMs excluded from backup jobs, failed VZDump snapshot locks, unverified PBS snapshots, filling PBS datastores, and sudden backup size drops (empty/corrupted volumes).
2. **MikroTik Config Drift & Security Regressions:** Zabbix is a monitor, not a config-management tool. RouterOS `.rsc` exports sit unversioned until someone opens Winbox/DNS on WAN or breaks a BGP filter.
3. **Zabbix Alert Storms:** One client WAN drop or Proxmox host reboot blasts 20–40 disconnected switch/VM alerts into Telegram/Slack, burying the actual root cause.

OpsGuard fixes all three in one tiny self-hosted service and generates client-ready HTML/Markdown Infrastructure Health Audit Reports.

## Features

- **Proxmox VE & PBS Watchdog (`opsguard/collectors/proxmox.py`)**
  - Detects running VMs/LXCs with missing or stale backups (`max_backup_age_hours`).
  - Catches failed/errored VZDump tasks and stuck backup jobs (>8h).
  - Monitors PBS datastore usage thresholds, failed/outdated snapshot verification (`verification.state`), and sudden backup size drops (>40% shrinkage).
- **MikroTik Git-Backed Config Audit (`opsguard/collectors/mikrotik.py`)**
  - Supports RouterOS v7 REST API and RouterOS v6/v7 SSH (`/export terse`).
  - Strips volatile header timestamps so Git commits only real config changes.
  - Flags high-risk security drift automatically (WAN Winbox/SSH/API exposure, open DNS resolver, plaintext telnet/HTTP enabled, new full-admin user, removed firewall drop rules, BGP/OSPF filter edits).
- **Topology-Aware Zabbix Alert-Storm Correlator (`opsguard/correlator.py`)**
  - Drops in via ready-to-import Zabbix 7.0 Webhook Media Type (`integrations/zabbix/opsguard_mediatype.yaml`).
  - Collapses cascading downstream VM/switch/hypervisor alerts into a single root-cause incident — even when downstream VMs alert before the upstream MikroTik gateway.
  - Auto-closes incidents when all correlated Zabbix events send `RESOLVED`.
- **Operational Web Console & Audit Report Export (`opsguard/ui.py`, `opsguard/reporting.py`)**
  - Zero-build dark-mode dashboard (`/`) with colored unified diffs and live noise-reduction KPIs.
  - One-click Markdown and print-ready HTML client audit reports (`/api/audit-report?format=html|md`).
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
