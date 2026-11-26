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

    return analyze_pve_snapshot(
        cfg.name,
        resources,
        all_tasks,
        max_backup_age_hours=cfg.max_backup_age_hours,
        exclude_vmids=cfg.exclude_vmids,
    )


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
