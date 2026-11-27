"""Realistic MSP/ISP fleet simulator for zero-setup live demos and sales calls."""

from __future__ import annotations

import time
from pathlib import Path

from opsguard.collectors.heartbeats import analyze_heartbeats
from opsguard.collectors.mikrotik import analyze_router_runtime_health, commit_router_config
from opsguard.collectors.proxmox import analyze_node_and_ceph_health, analyze_pbs_datastore, analyze_pve_snapshot
from opsguard.config import HeartbeatConfig, OpsGuardConfig, TopologyNode
from opsguard.correlator import StormCorrelator
from opsguard.storage import OpsStore


def build_demo_heartbeats() -> list[HeartbeatConfig]:
    return [
        HeartbeatConfig(name="pbs-nightly-gc", max_age_minutes=1500, severity="high", description="PBS prune+GC cron"),
        HeartbeatConfig(name="influx-voltage-collector", max_age_minutes=15, severity="high", description="Telemetry writer"),
        HeartbeatConfig(name="k3s-bot-poller", max_age_minutes=10, severity="high", description="App polling loop"),
    ]


def build_demo_topology() -> list[TopologyNode]:
    nodes = [
        TopologyNode(host="gw-site-a-ccr2116", site="site-a", role="gateway", parent=""),
        TopologyNode(host="sw-site-a-crs326", site="site-a", role="switch", parent="gw-site-a-ccr2116"),
        TopologyNode(host="pve-site-a-01", site="site-a", role="hypervisor", parent="sw-site-a-crs326"),
        TopologyNode(host="pve-site-a-02", site="site-a", role="hypervisor", parent="sw-site-a-crs326"),
        TopologyNode(host="gw-site-b-rb5009", site="site-b", role="gateway", parent=""),
        TopologyNode(host="pve-site-b-01", site="site-b", role="hypervisor", parent="gw-site-b-rb5009"),
    ]
    for i in range(101, 118):
        parent = "pve-site-a-01" if i < 110 else "pve-site-a-02"
        nodes.append(TopologyNode(host=f"vm-site-a-{i}", site="site-a", role="workload", parent=parent))
    return nodes


def populate_demo_data(store: OpsStore, data_dir: Path) -> StormCorrelator:
    """Populate realistic Proxmox/PBS, MikroTik drift, and Zabbix storm data."""
    now = time.time()

    # 1. Proxmox VE cluster snapshot: 1 silent missing backup, 1 failed vzdump, 1 stale backup
    resources = [
        {"type": "node", "node": "pve-site-a-01", "status": "online"},
        {"type": "node", "node": "pve-site-a-02", "status": "online"},
        {"type": "node", "node": "pve-site-b-01", "status": "online"},
        {"type": "qemu", "vmid": 101, "name": "erp-postgres-prod", "node": "pve-site-a-01", "status": "running"},
        {"type": "qemu", "vmid": 102, "name": "billing-radius-01", "node": "pve-site-a-01", "status": "running"},
        {"type": "qemu", "vmid": 103, "name": "dc01-ad-primary", "node": "pve-site-a-02", "status": "running"},
        {"type": "lxc", "vmid": 201, "name": "zabbix-proxy-site-a", "node": "pve-site-a-02", "status": "running"},
    ]
    tasks = [
        {"type": "vzdump", "node": "pve-site-a-01", "id": "101", "status": "OK", "endtime": now - 4 * 3600, "upid": "UPID:pve-01:ok101"},
        # VM 102 silently missing from backup schedule!
        {"type": "vzdump", "node": "pve-site-a-02", "id": "103", "status": "OK", "endtime": now - 42 * 3600, "upid": "UPID:pve-02:old103"},
        {"type": "vzdump", "node": "pve-site-a-02", "id": "103", "status": "job errors: snapshot lock timeout", "endtime": now - 5 * 3600, "upid": "UPID:pve-02:err103"},
        {"type": "vzdump", "node": "pve-site-a-02", "id": "201", "status": "OK", "endtime": now - 6 * 3600, "upid": "UPID:pve-02:ok201"},
    ]
    pve_findings = analyze_pve_snapshot("cluster-eu-msp", resources, tasks, max_backup_age_hours=26, now=now)

    # 2. PBS datastore snapshot: 89% full, 1 verify failed, 1 sudden 62% backup size drop
    gib = 1024**3
    pbs_usage = {"store": "pbs-primary", "total": 4000 * gib, "used": 3560 * gib}
    pbs_snaps = [
        {"backup-type": "vm", "backup-id": "101", "backup-time": now - 28 * 3600, "size": 120 * gib, "verification": {"state": "ok"}},
        {"backup-type": "vm", "backup-id": "101", "backup-time": now - 4 * 3600, "size": 45 * gib, "verification": {"state": "ok"}},
        {"backup-type": "vm", "backup-id": "103", "backup-time": now - 42 * 3600, "size": 85 * gib, "verification": {"state": "failed", "upid": "UPID:pbs:verify103"}},
    ]
    pbs_findings = analyze_pbs_datastore("pbs-eu-01", "pbs-primary", pbs_usage, pbs_snaps, store=store, now=now)
    node_ceph_findings = analyze_node_and_ceph_health(
        "cluster-eu-msp",
        nodes_status=[
            {
                "node": "pve-site-a-02",
                "wait_pct": 22.4,
                "swap_total": 8 * gib,
                "swap_used": 2.4 * gib,
                "hung_vms": [{"vmid": 108, "name": "legacy-accounting-win"}],
            }
        ],
        ceph_status={"health": "HEALTH_WARN", "summary": "2 slow ops, oldest 38s on osd.4 (HDD BlueStore)"},
        osd_perf=[{"id": 4, "commit_latency_ms": 138.0, "apply_latency_ms": 142.0}],
        now=now,
    )
    router_runtime_findings = analyze_router_runtime_health(
        "gw-site-a-ccr2116",
        "site-a",
        conntrack_entries=221000,
        conntrack_max=262144,
        cpu_cores=[96.0, 14.0, 12.0, 11.0, 15.0, 10.0, 13.0, 12.0],
    )
    store.replace_source_findings("proxmox", pve_findings + pbs_findings + node_ceph_findings + router_runtime_findings)

    # 2b. Dead-man's-switch heartbeats: 1 wedged collector (disk full), 2 healthy cron/app jobs
    demo_hb_cfg = build_demo_heartbeats()
    store.record_heartbeat("pbs-nightly-gc", status="ok", message="GC freed 142 GiB", ping_at=now - 3600)
    store.record_heartbeat("influx-voltage-collector", status="ok", message="Last write before /var/lib full", ping_at=now - 4 * 3600)
    store.record_heartbeat("k3s-bot-poller", status="ok", message="Poll loop active", ping_at=now - 90)
    store.replace_source_findings("heartbeats", analyze_heartbeats(demo_hb_cfg, store.list_heartbeats(), now=now))

    # 3. MikroTik Git-backed drift + high-risk firewall exposure
    repo_dir = data_dir / "mikrotik-configs"
    base_cfg = """# 2026-11-25 02:00:01 by RouterOS 7.16.1
/system identity set name=gw-site-a-ccr2116
/ip dns set allow-remote-requests=no servers=1.1.1.1,9.9.9.9
/ip service set telnet disabled=yes
/ip service set www disabled=yes
/ip firewall filter add chain=input connection-state=established,related action=accept
/ip firewall filter add chain=input in-interface-list=WAN action=drop comment="drop all WAN input"
"""
    drifted_cfg = """# 2026-11-26 14:22:09 by RouterOS 7.16.1
/system identity set name=gw-site-a-ccr2116
/ip dns set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9
/ip service set telnet disabled=yes
/ip service set www disabled=yes
/ip firewall filter add chain=input connection-state=established,related action=accept
/ip firewall filter add chain=input action=accept protocol=tcp dst-port=8291 comment="temp remote winbox"
"""
    commit_router_config(repo_dir, "gw-site-a-ccr2116", "site-a", base_cfg, store=store)
    commit_router_config(repo_dir, "gw-site-a-ccr2116", "site-a", drifted_cfg, store=store)

    branch_base = """# 2026-11-25 02:00:02 by RouterOS 7.16.1
/system identity set name=gw-site-b-rb5009
/routing bgp connection add name=uplink-1 remote.as=64512
"""
    branch_drift = """# 2026-11-26 16:05:11 by RouterOS 7.16.1
/system identity set name=gw-site-b-rb5009
/routing bgp connection add name=uplink-1 remote.as=64512
/routing filter rule add chain=uplink-in rule="accept"
"""
    commit_router_config(repo_dir, "gw-site-b-rb5009", "site-b", branch_base, store=store)
    commit_router_config(repo_dir, "gw-site-b-rb5009", "site-b", branch_drift, store=store)

    # 4. Zabbix Alert Storm: 17 VMs + 2 Proxmox hosts + 1 switch + 1 gateway = 21 alerts collapsed into 1 root incident
    correlator = StormCorrelator(store=store, topology=build_demo_topology(), storm_window_seconds=300)
    simulate_wan_storm(correlator)
    # Plus one unrelated non-connectivity alert on site-b
    correlator.ingest_alert(
        {
            "event_id": "9001",
            "host": "pve-site-b-01",
            "ip": "10.20.0.10",
            "severity": "High",
            "nseverity": 4,
            "status": "PROBLEM",
            "subject": "ZFS pool rpool degraded (1 NVMe SMART wearout)",
            "message": "zpool status reports DEGRADED on /dev/nvme1n1",
            "tags": [{"tag": "site", "value": "site-b"}],
        }
    )
    return correlator


def simulate_wan_storm(correlator: StormCorrelator, event_prefix: int = 5000) -> dict[str, int]:
    """Replay a realistic 21-alert site-a WAN outage where downstream VMs fire BEFORE the gateway."""
    ev_num = event_prefix
    # Downstream VMs fire first (the real-world race condition!)
    for vmid in range(101, 118):
        ev_num += 1
        correlator.ingest_alert(
            {
                "event_id": str(ev_num),
                "host": f"vm-site-a-{vmid}",
                "ip": f"10.10.1.{vmid}",
                "severity": "Average",
                "nseverity": 3,
                "status": "PROBLEM",
                "subject": "Zabbix agent is not available (unreachable)",
                "message": "Host unreachable by ICMP ping",
                "tags": [{"tag": "site", "value": "site-a"}],
            }
        )
    # Then hypervisors & switch
    for host, ip, sev, nsev in [
        ("pve-site-a-01", "10.10.0.11", "High", 4),
        ("pve-site-a-02", "10.10.0.12", "High", 4),
        ("sw-site-a-crs326", "10.10.0.2", "High", 4),
        ("gw-site-a-ccr2116", "10.10.0.1", "Disaster", 5),
    ]:
        ev_num += 1
        correlator.ingest_alert(
            {
                "event_id": str(ev_num),
                "host": host,
                "ip": ip,
                "severity": sev,
                "nseverity": nsev,
                "status": "PROBLEM",
                "subject": "Unavailable by ICMP ping",
                "message": "Upstream WAN link down",
                "tags": [{"tag": "site", "value": "site-a"}],
            }
        )
    return {"alerts_replayed": ev_num - event_prefix}


def make_demo_config(data_dir: str = "./data/demo", port: int = 8090, host: str = "127.0.0.1") -> OpsGuardConfig:
    return OpsGuardConfig(
        client_name="Demo MSP — Proxmox + MikroTik + Zabbix Fleet",
        data_dir=data_dir,
        bind_host=host,
        bind_port=port,
        topology=build_demo_topology(),
        heartbeats=build_demo_heartbeats(),
    )
