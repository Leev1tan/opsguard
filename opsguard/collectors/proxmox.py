"""Proxmox VE & Proxmox Backup Server (PBS) silent-backup & health watchdog.

Detects the five real failure modes default Zabbix templates miss:
1. VMs/LXCs with no successful backup within max_backup_age_hours (missed/excluded guests).
2. Failed or error-exited VZDump tasks (`status != 'OK'`).
3. PBS datastore usage above threshold (default 85%).
4. PBS snapshot verification failures (`state == 'failed'`, `'outdated'`, or unverified > threshold).
5. Sudden backup size drops (>40% vs previous baseline -> corrupted/empty backup).
"""

from __future__ import annotations

import time
from typing import Any

import requests
import urllib3

from opsguard.config import PbsConfig, ProxmoxNodeConfig
from opsguard.storage import OpsStore

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def analyze_pve_snapshot(
    cluster_name: str,
    resources: list[dict[str, Any]],
    tasks: list[dict[str, Any]],
    *,
    max_backup_age_hours: int = 26,
    exclude_vmids: list[str] | None = None,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Pure analyzer for Proxmox VE cluster resources + vzdump tasks."""
    now_ts = now if now is not None else time.time()
    excluded = {str(v) for v in (exclude_vmids or [])}
    findings: list[dict[str, Any]] = []

    # 1. Offline cluster nodes
    for res in resources:
        if res.get("type") == "node" and res.get("status") != "online":
            findings.append(
                {
                    "target": f"{cluster_name}/{res.get('node', 'unknown')}",
                    "category": "proxmox_node_offline",
                    "severity": "critical",
                    "title": f"Proxmox node {res.get('node')} is {res.get('status', 'offline')}",
                    "detail": f"Cluster {cluster_name} reports node {res.get('node')} not online.",
                    "metadata": {"cluster": cluster_name, "node": res.get("node")},
                }
            )

    # Index latest successful and failed vzdump tasks by guest ID (if present) and node-wide jobs
    latest_ok_by_vmid: dict[str, float] = {}
    latest_node_ok: dict[str, float] = {}
    recent_window = max_backup_age_hours * 3600

    for task in tasks:
        if task.get("type") != "vzdump":
            continue
        status = str(task.get("status") or task.get("exitstatus") or "").strip()
        endtime = float(task.get("endtime") or task.get("starttime") or 0)
        node = str(task.get("node") or "unknown")
        vmid = str(task.get("id") or "").strip()

        if not status:
            # Still running; flag if stuck > 8 hours
            starttime = float(task.get("starttime") or 0)
            if starttime > 0 and (now_ts - starttime) > 8 * 3600:
                findings.append(
                    {
                        "target": f"{cluster_name}/{node}/{vmid or 'job'}",
                        "category": "backup_stuck",
                        "severity": "high",
                        "title": f"Stuck VZDump task on {node} ({vmid or 'batch'})",
                        "detail": f"Task {task.get('upid', '')} has been running for {(now_ts - starttime) / 3600:.1f}h.",
                        "metadata": {"cluster": cluster_name, "node": node, "upid": task.get("upid", "")},
                    }
                )
            continue

        if status.upper() == "OK":
            if vmid:
                latest_ok_by_vmid[vmid] = max(latest_ok_by_vmid.get(vmid, 0.0), endtime)
            else:
                latest_node_ok[node] = max(latest_node_ok.get(node, 0.0), endtime)
        elif (now_ts - endtime) <= recent_window:
            findings.append(
                {
                    "target": f"{cluster_name}/{node}/{vmid or 'vzdump'}",
                    "category": "backup_task_failed",
                    "severity": "critical",
                    "title": f"VZDump backup failed on {node} ({vmid or 'scheduled job'})",
                    "detail": f"Task exited with status '{status}' (UPID: {task.get('upid', 'n/a')}).",
                    "metadata": {"cluster": cluster_name, "node": node, "vmid": vmid, "status": status},
                }
            )

    # 2. Detect active non-template VMs/LXCs with missing or stale backups
    for res in resources:
        rtype = res.get("type")
        if rtype not in ("qemu", "lxc"):
            continue
        if res.get("template") == 1:
            continue
        vmid = str(res.get("vmid", ""))
        if not vmid or vmid in excluded:
            continue
        if res.get("status") != "running":
            continue
        node = str(res.get("node", "unknown"))
        name = str(res.get("name") or f"{rtype}-{vmid}")
        last_ok = latest_ok_by_vmid.get(vmid)
        if last_ok is None:
            # Only fall back to node-level batch OK if explicitly no per-VM IDs exist
            last_ok = latest_node_ok.get(node) if not latest_ok_by_vmid else None

        if last_ok is None:
            findings.append(
                {
                    "target": f"{cluster_name}/{node}/vm-{vmid}",
                    "category": "backup_missing",
                    "severity": "critical",
                    "title": f"Silent backup gap: {name} (VMID {vmid}) has NO recorded backup",
                    "detail": f"Running {rtype.upper()} {name} on {node} is missing from successful VZDump task history.",
                    "metadata": {"cluster": cluster_name, "node": node, "vmid": vmid, "guest_name": name},
                }
            )
        else:
            age_hours = (now_ts - last_ok) / 3600.0
            if age_hours > max_backup_age_hours:
                findings.append(
                    {
                        "target": f"{cluster_name}/{node}/vm-{vmid}",
                        "category": "backup_stale",
                        "severity": "high",
                        "title": f"Stale backup: {name} (VMID {vmid}) last backed up {age_hours:.1f}h ago",
                        "detail": f"Exceeds SLA threshold of {max_backup_age_hours}h on node {node}.",
                        "metadata": {
                            "cluster": cluster_name,
                            "node": node,
                            "vmid": vmid,
                            "age_hours": round(age_hours, 1),
                        },
                    }
                )

    return findings


def analyze_pbs_datastore(
    pbs_name: str,
    datastore: str,
    usage: dict[str, Any] | None,
    snapshots: list[dict[str, Any]],
    *,
    store: OpsStore | None = None,
    max_usage_pct: float = 85.0,
    max_unverified_hours: int = 168,
    size_drop_alert_pct: float = 40.0,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Pure analyzer for PBS datastore capacity, verify state, and backup size drops."""
    now_ts = now if now is not None else time.time()
    findings: list[dict[str, Any]] = []

    if usage:
        total = float(usage.get("total") or 0)
        used = float(usage.get("used") or 0)
        if total > 0:
            pct = (used / total) * 100.0
            if pct >= max_usage_pct:
                sev = "critical" if pct >= 93.0 else "high"
                findings.append(
                    {
                        "target": f"{pbs_name}/{datastore}",
                        "category": "pbs_capacity",
                        "severity": sev,
                        "title": f"PBS datastore '{datastore}' is {pct:.1f}% full",
                        "detail": f"Used {used / (1024**3):.1f} GiB of {total / (1024**3):.1f} GiB (threshold {max_usage_pct:.0f}%). Check prune + GC jobs.",
                        "metadata": {"pbs": pbs_name, "datastore": datastore, "used_pct": round(pct, 1)},
                    }
                )

    # Group snapshots by (backup-type, backup-id) and keep latest two by backup-time
    by_guest: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for snap in snapshots:
        btype = str(snap.get("backup-type") or "vm")
        bid = str(snap.get("backup-id") or "")
        if not bid:
            continue
        by_guest.setdefault((btype, bid), []).append(snap)

    for (btype, bid), items in by_guest.items():
        items.sort(key=lambda s: float(s.get("backup-time") or 0), reverse=True)
        latest = items[0]
        btime = float(latest.get("backup-time") or 0)
        size = int(latest.get("size") or 0)
        ver = latest.get("verification") or {}
        vstate = str(ver.get("state") or "").lower()

        if vstate == "failed":
            findings.append(
                {
                    "target": f"{pbs_name}/{datastore}/{btype}-{bid}",
                    "category": "pbs_verify_failed",
                    "severity": "critical",
                    "title": f"PBS verification FAILED for {btype}/{bid} in '{datastore}'",
                    "detail": f"Corrupted or missing chunks detected during PBS verify (UPID: {ver.get('upid', 'n/a')}).",
                    "metadata": {"pbs": pbs_name, "datastore": datastore, "backup_id": bid},
                }
            )
        elif vstate in ("", "none", "outdated"):
            age_h = (now_ts - btime) / 3600.0 if btime > 0 else 0.0
            if vstate == "outdated" or age_h > max_unverified_hours:
                findings.append(
                    {
                        "target": f"{pbs_name}/{datastore}/{btype}-{bid}",
                        "category": "pbs_unverified",
                        "severity": "warning",
                        "title": f"PBS snapshot {btype}/{bid} unverified ({vstate or 'never verified'})",
                        "detail": f"Latest snapshot in '{datastore}' has not passed verification; schedule a PBS verify job.",
                        "metadata": {"pbs": pbs_name, "datastore": datastore, "backup_id": bid},
                    }
                )

        # Size-drop anomaly check against previous snapshot OR persisted baseline
        prev_size = int(items[1].get("size") or 0) if len(items) >= 2 else 0
        if prev_size == 0 and store is not None:
            baseline = store.get_backup_baseline(f"{pbs_name}/{datastore}", f"{btype}-{bid}")
            if baseline:
                prev_size = baseline[1]

        if prev_size > 0 and size > 0:
            drop_pct = ((prev_size - size) / prev_size) * 100.0
            if drop_pct >= size_drop_alert_pct:
                findings.append(
                    {
                        "target": f"{pbs_name}/{datastore}/{btype}-{bid}",
                        "category": "backup_size_drop",
                        "severity": "high",
                        "title": f"Sudden backup size drop (-{drop_pct:.1f}%) on {btype}/{bid}",
                        "detail": (
                            f"Snapshot shrank from {prev_size / (1024**3):.2f} GiB to "
                            f"{size / (1024**3):.2f} GiB in '{datastore}'. Inspect for truncated/empty volume."
                        ),
                        "metadata": {
                            "pbs": pbs_name,
                            "datastore": datastore,
                            "backup_id": bid,
                            "drop_pct": round(drop_pct, 1),
                        },
                    }
                )

        if store is not None and size > 0 and vstate != "failed":
            store.upsert_backup_baseline(f"{pbs_name}/{datastore}", f"{btype}-{bid}", btime, size)

    return findings


def analyze_node_and_ceph_health(
    cluster_name: str,
    nodes_status: list[dict[str, Any]],
    ceph_status: dict[str, Any] | None = None,
    osd_perf: list[dict[str, Any]] | None = None,
    *,
    max_iowait_pct: float = 15.0,
    max_swap_pct: float = 20.0,
    max_osd_commit_ms: float = 60.0,
    max_clock_skew_sec: float = 300.0,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Detect real-world ISP/MSP Proxmox & Ceph killers: slow BlueStore OSDs, host swap/iowait, hung VMs, and clock drift."""
    now_ts = now if now is not None else time.time()
    findings: list[dict[str, Any]] = []

    for node_info in nodes_status:
        node = str(node_info.get("node") or "unknown")
        iowait = float(node_info.get("wait_pct") or 0.0)
        if iowait >= max_iowait_pct:
            sev = "critical" if iowait >= 30.0 else "high"
            findings.append(
                {
                    "target": f"{cluster_name}/{node}",
                    "category": "proxmox_high_iowait",
                    "severity": sev,
                    "title": f"High disk I/O wait ({iowait:.1f}%) on {node}",
                    "detail": f"Node {node} I/O wait exceeds {max_iowait_pct:.0f}% — check HDD/SSD wearout or Ceph/ZFS bottleneck.",
                    "metadata": {"cluster": cluster_name, "node": node, "wait_pct": round(iowait, 1)},
                }
            )

        swap_total = float(node_info.get("swap_total") or 0.0)
        swap_used = float(node_info.get("swap_used") or 0.0)
        if swap_total > 0:
            swap_pct = (swap_used / swap_total) * 100.0
            if swap_pct >= max_swap_pct:
                findings.append(
                    {
                        "target": f"{cluster_name}/{node}",
                        "category": "proxmox_host_swap",
                        "severity": "high",
                        "title": f"Proxmox host {node} swapping ({swap_pct:.1f}% swap used)",
                        "detail": "Hypervisor swap pressure causes VM soft-lockups and hung ACPI shutdowns. Check ZFS ARC cap & RAM overcommit.",
                        "metadata": {"cluster": cluster_name, "node": node, "swap_pct": round(swap_pct, 1)},
                    }
                )

        # Year-2000 / broken NTP clock drift check
        node_time = node_info.get("node_time")
        if node_time is not None:
            nt = float(node_time)
            if nt < 1_704_067_200.0 or abs(now_ts - nt) > max_clock_skew_sec:
                findings.append(
                    {
                        "target": f"{cluster_name}/{node}",
                        "category": "clock_skew",
                        "severity": "high",
                        "title": f"Clock skew / NTP failure on {node} (delta {abs(now_ts - nt):.0f}s)",
                        "detail": "Unsynchronized clocks break Corosync quorum, Ceph monitors, and backup freshness calculations.",
                        "metadata": {"cluster": cluster_name, "node": node, "skew_sec": round(abs(now_ts - nt), 1)},
                    }
                )

        # Running-but-hung VMs (QEMU guest agent ping failed)
        for vm in node_info.get("hung_vms", []):
            vmid = str(vm.get("vmid") or "?")
            name = str(vm.get("name") or f"vm-{vmid}")
            findings.append(
                {
                    "target": f"{cluster_name}/{node}/vm-{vmid}",
                    "category": "vm_guest_hung",
                    "severity": "high",
                    "title": f"VM {name} (VMID {vmid}) running but guest agent unresponsive",
                    "detail": f"Running guest on {node} failed QEMU guest-agent ping — possible kernel soft-lockup or I/O stall.",
                    "metadata": {"cluster": cluster_name, "node": node, "vmid": vmid},
                }
            )

    # Ceph cluster health & per-OSD BlueStore commit latency
    if ceph_status:
        health = str(ceph_status.get("health") or "HEALTH_OK").upper()
        if health != "HEALTH_OK":
            sev = "critical" if health == "HEALTH_ERR" else "high"
            summary = str(ceph_status.get("summary") or "Check `ceph health detail`")
            findings.append(
                {
                    "target": f"{cluster_name}/ceph",
                    "category": "ceph_health",
                    "severity": sev,
                    "title": f"Ceph cluster reported {health}",
                    "detail": summary,
                    "metadata": {"cluster": cluster_name, "health": health},
                }
            )

    for osd in osd_perf or []:
        osd_id = str(osd.get("id") or "?")
        commit_ms = float(osd.get("commit_latency_ms") or 0.0)
        apply_ms = float(osd.get("apply_latency_ms") or 0.0)
        worst_ms = max(commit_ms, apply_ms)
        if worst_ms >= max_osd_commit_ms:
            sev = "critical" if worst_ms >= 100.0 else "high"
            findings.append(
                {
                    "target": f"{cluster_name}/ceph/osd.{osd_id}",
                    "category": "ceph_slow_osd",
                    "severity": sev,
                    "title": f"Slow Ceph BlueStore OSD.{osd_id} (commit {commit_ms:.0f}ms / apply {apply_ms:.0f}ms)",
                    "detail": f"Exceeds {max_osd_commit_ms:.0f}ms threshold — slow HDD/SSD OSDs cause severe VM stalls and 40+ min installs.",
                    "metadata": {"cluster": cluster_name, "osd": osd_id, "commit_ms": commit_ms, "apply_ms": apply_ms},
                }
            )

    return findings


def poll_proxmox_cluster(cfg: ProxmoxNodeConfig, timeout: int = 15) -> list[dict[str, Any]]:
    """Live poll a Proxmox VE cluster over its official REST API."""
    headers = {"Authorization": f"PVEAPIToken={cfg.token_id}={cfg.token_secret}"}
    session = requests.Session()
    session.verify = cfg.verify_ssl
    session.headers.update(headers)

    res_resp = session.get(f"{cfg.url}/api2/json/cluster/resources", timeout=timeout)
    res_resp.raise_for_status()
    resources = res_resp.json().get("data", [])

    nodes = [r["node"] for r in resources if r.get("type") == "node" and r.get("status") == "online"]
    all_tasks: list[dict[str, Any]] = []
    for node in nodes:
        t_resp = session.get(
            f"{cfg.url}/api2/json/nodes/{node}/tasks",
            params={"typefilter": "vzdump", "limit": 200},
            timeout=timeout,
        )
        t_resp.raise_for_status()
        all_tasks.extend(t_resp.json().get("data", []))

    findings = analyze_pve_snapshot(
        cfg.name,
        resources,
        all_tasks,
        max_backup_age_hours=cfg.max_backup_age_hours,
        exclude_vmids=cfg.exclude_vmids,
    )

    # Best-effort live node runtime & Ceph OSD latency checks (non-fatal if cluster has no Ceph or restricted ACL)
    nodes_status: list[dict[str, Any]] = []
    for node in nodes:
        try:
            s_resp = session.get(f"{cfg.url}/api2/json/nodes/{node}/status", timeout=timeout)
            if s_resp.ok:
                sd = s_resp.json().get("data") or {}
                swap = sd.get("swap") or {}
                nodes_status.append(
                    {
                        "node": node,
                        "wait_pct": float(sd.get("wait") or 0.0) * 100.0,
                        "swap_total": float(swap.get("total") or 0.0),
                        "swap_used": float(swap.get("used") or 0.0),
                        "node_time": sd.get("time"),
                    }
                )
        except Exception:
            pass

    ceph_status: dict[str, Any] | None = None
    osd_perf: list[dict[str, Any]] = []
    if nodes:
        try:
            c_resp = session.get(f"{cfg.url}/api2/json/cluster/ceph/status", timeout=timeout)
            if c_resp.ok:
                cd = c_resp.json().get("data") or {}
                health_obj = cd.get("health") or {}
                if health_obj.get("status"):
                    checks = health_obj.get("checks") or {}
                    summary = "; ".join(
                        f"{k}: {(v.get('summary') or {}).get('message', '')}"
                        for k, v in list(checks.items())[:3]
                        if isinstance(v, dict)
                    )
                    ceph_status = {"health": health_obj.get("status"), "summary": summary or "Check ceph health detail"}
        except Exception:
            pass

        try:
            o_resp = session.get(f"{cfg.url}/api2/json/nodes/{nodes[0]}/ceph/osd", timeout=timeout)
            if o_resp.ok:
                tree = (o_resp.json().get("data") or {}).get("root", {})
                stack = [tree]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        if cur.get("type") == "osd":
                            osd_perf.append(
                                {
                                    "id": cur.get("id"),
                                    "commit_latency_ms": float(cur.get("commit_latency_ms") or 0.0),
                                    "apply_latency_ms": float(cur.get("apply_latency_ms") or 0.0),
                                }
                            )
                        for ch in cur.get("children") or []:
                            stack.append(ch)
        except Exception:
            pass

    if nodes_status or ceph_status or osd_perf:
        findings.extend(analyze_node_and_ceph_health(cfg.name, nodes_status, ceph_status, osd_perf))

    return findings


def poll_pbs_server(cfg: PbsConfig, store: OpsStore | None = None, timeout: int = 15) -> list[dict[str, Any]]:
    """Live poll a Proxmox Backup Server for datastore usage and snapshot verification."""
    headers = {"Authorization": f"PBSAPIToken={cfg.token_id}:{cfg.token_secret}"}
    session = requests.Session()
    session.verify = cfg.verify_ssl
    session.headers.update(headers)

    usage_resp = session.get(f"{cfg.url}/api2/json/status/datastore-usage", timeout=timeout)
    usage_resp.raise_for_status()
    usage_by_store = {item.get("store"): item for item in usage_resp.json().get("data", [])}

    stores = cfg.datastores or list(usage_by_store.keys())
    findings: list[dict[str, Any]] = []
    for ds in stores:
        snap_resp = session.get(f"{cfg.url}/api2/json/admin/datastore/{ds}/snapshots", timeout=timeout)
        snap_resp.raise_for_status()
        snapshots = snap_resp.json().get("data", [])
        findings.extend(
            analyze_pbs_datastore(
                cfg.name,
                ds,
                usage_by_store.get(ds),
                snapshots,
                store=store,
                max_usage_pct=cfg.max_usage_pct,
                max_unverified_hours=cfg.max_unverified_hours,
            )
        )
    return findings
