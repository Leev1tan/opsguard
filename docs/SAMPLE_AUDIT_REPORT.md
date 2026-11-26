# Infrastructure Reliability Audit — Demo MSP — Proxmox + MikroTik + Zabbix Fleet
Generated: 2026-11-26 22:16 UTC  
**Overall Reliability Score:** 0/100  
**Open Risks:** 5 critical · 4 high · 1 warning

## 1. Executive Summary
- **Proxmox / PBS Active Findings:** 6
- **MikroTik Config Drifts Recorded:** 2
- **Zabbix Alert-Storm Suppression:** 22 raw alerts -> 2 correlated incidents (**90.9% noise reduction**)

## 2. Proxmox VE & PBS Backup Health Findings
- **[CRITICAL] VZDump backup failed on pve-site-a-02 (103)** (`cluster-eu-msp/pve-site-a-02/103`): Task exited with status 'job errors: snapshot lock timeout' (UPID: UPID:pve-02:err103).
- **[CRITICAL] Silent backup gap: billing-radius-01 (VMID 102) has NO recorded backup** (`cluster-eu-msp/pve-site-a-01/vm-102`): Running QEMU billing-radius-01 on pve-site-a-01 is missing from successful VZDump task history.
- **[HIGH] Stale backup: dc01-ad-primary (VMID 103) last backed up 42.0h ago** (`cluster-eu-msp/pve-site-a-02/vm-103`): Exceeds SLA threshold of 26h on node pve-site-a-02.
- **[HIGH] PBS datastore 'pbs-primary' is 89.0% full** (`pbs-eu-01/pbs-primary`): Used 3560.0 GiB of 4000.0 GiB (threshold 85%). Check prune + GC jobs.
- **[HIGH] Sudden backup size drop (-62.5%) on vm/101** (`pbs-eu-01/pbs-primary/vm-101`): Snapshot shrank from 120.00 GiB to 45.00 GiB in 'pbs-primary'. Inspect for truncated/empty volume.
- **[CRITICAL] PBS verification FAILED for vm/103 in 'pbs-primary'** (`pbs-eu-01/pbs-primary/vm-103`): Corrupted or missing chunks detected during PBS verify (UPID: UPID:pbs:verify103).

## 3. MikroTik Configuration Drift & Security Audit
- **gw-site-b-rb5009** (site `site-b`, commit `56327c0`, 1 changed lines) — **SECURITY FLAGS (1)**
  - [WARNING] Dynamic routing (BGP/OSPF/filter) configuration modified: `/routing filter rule add chain=uplink-in rule="accept"`
- **gw-site-a-ccr2116** (site `site-a`, commit `3e40747`, 4 changed lines) — **SECURITY FLAGS (3)**
  - [HIGH] allow-remote-requests=yes enabled on DNS — verify UDP/TCP 53 is dropped on WAN: `/ip dns set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9`
  - [CRITICAL] Firewall drop rule modified or removed: `/ip firewall filter add chain=input in-interface-list=WAN action=drop comment="drop all WAN input"`
  - [CRITICAL] Management port (SSH/Telnet/HTTP/Winbox/API) accepted on input chain without strict restriction: `/ip firewall filter add chain=input action=accept protocol=tcp dst-port=8291 comment="temp remote winbox"`

## 4. Zabbix Alert-Storm Correlation Summary
- **[OPEN] [site-b] pve-site-b-01: ZFS pool rpool degraded (1 NVMe SMART wearout)** — 1 raw alerts collapsed (0 suppressed, 1 hosts affected). Root candidate: pve-site-b-01 (hypervisor). Monitoring for cascading downstream alerts.
- **[OPEN] [site-a] ROOT gw-site-a-ccr2116 (gateway): Unavailable by ICMP ping** — 21 raw alerts collapsed (20 suppressed, 21 hosts affected). Root cause: gw-site-a-ccr2116 (gateway) at site 'site-a'. Collapsed 21 alerts across 21 hosts (20 downstream alerts suppressed).

## 5. Prioritized Remediation Plan
1. Resolve all CRITICAL silent backup gaps and PBS verification failures immediately.
2. Review and lock down any MikroTik WAN firewall/management drift flagged above (use Safe Mode before applying).
3. Verify Zabbix trigger parent-child dependencies match the correlated site topology.

