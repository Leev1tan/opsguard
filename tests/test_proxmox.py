"""Unit tests for Proxmox VE and Proxmox Backup Server (PBS) silent-failure detection."""

from __future__ import annotations

import time
import unittest

from opsguard.collectors.proxmox import analyze_node_and_ceph_health, analyze_pbs_datastore, analyze_pve_snapshot
from opsguard.storage import OpsStore


class TestProxmoxAnalyzer(unittest.TestCase):
    def test_detects_offline_node_missing_stale_failed_and_stuck_tasks(self) -> None:
        now = 1_700_000_000.0
        resources = [
            {"type": "node", "node": "pve-01", "status": "online"},
            {"type": "node", "node": "pve-02", "status": "offline"},
            {"type": "qemu", "vmid": 101, "name": "healthy-db", "node": "pve-01", "status": "running"},
            {"type": "qemu", "vmid": 102, "name": "silent-gap-vm", "node": "pve-01", "status": "running"},
            {"type": "qemu", "vmid": 103, "name": "stale-app", "node": "pve-01", "status": "running"},
            {"type": "qemu", "vmid": 104, "name": "excluded-dev", "node": "pve-01", "status": "running"},
            {"type": "qemu", "vmid": 105, "name": "template-win", "node": "pve-01", "status": "stopped", "template": 1},
            {"type": "lxc", "vmid": 201, "name": "stopped-ct", "node": "pve-01", "status": "stopped"},
        ]
        tasks = [
            # Healthy recent backup for 101
            {"type": "vzdump", "node": "pve-01", "id": "101", "status": "OK", "endtime": now - 3 * 3600, "upid": "UPID:101"},
            # Stale backup (36h old > 26h SLA) + recent failed task for 103
            {"type": "vzdump", "node": "pve-01", "id": "103", "status": "OK", "endtime": now - 36 * 3600, "upid": "UPID:103-old"},
            {"type": "vzdump", "node": "pve-01", "id": "103", "status": "snapshot lock timeout", "endtime": now - 2 * 3600, "upid": "UPID:103-err"},
            # Stuck running backup (> 8h, empty status)
            {"type": "vzdump", "node": "pve-01", "id": "106", "status": "", "starttime": now - 10 * 3600, "upid": "UPID:106-stuck"},
        ]

        findings = analyze_pve_snapshot(
            "cluster-eu",
            resources,
            tasks,
            max_backup_age_hours=26,
            exclude_vmids=["104"],
            now=now,
        )
        categories = {f["category"] for f in findings}
        self.assertIn("proxmox_node_offline", categories)
        self.assertIn("backup_missing", categories)
        self.assertIn("backup_stale", categories)
        self.assertIn("backup_task_failed", categories)
        self.assertIn("backup_stuck", categories)

        # Excluded VMID 104, template 105, stopped LXC 201, and healthy 101 must NOT be flagged
        targets = " ".join(f["target"] for f in findings)
        self.assertNotIn("vm-101", targets)
        self.assertNotIn("vm-104", targets)
        self.assertNotIn("vm-105", targets)
        self.assertNotIn("vm-201", targets)

        missing = [f for f in findings if f["category"] == "backup_missing"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["severity"], "critical")
        self.assertIn("102", missing[0]["target"])

    def test_pbs_capacity_verify_failed_unverified_and_size_drop(self) -> None:
        now = 1_700_000_000.0
        gib = 1024**3
        store = OpsStore(":memory:")
        try:
            # First run seeds SQLite baseline for vm-300 (100 GiB)
            store.upsert_backup_baseline("pbs-1/main", "vm-300", now - 24 * 3600, 100 * gib)

            usage = {"store": "main", "total": 1000 * gib, "used": 940 * gib}  # 94% -> critical
            snapshots = [
                # vm-101 has two snapshots in payload: 100 GiB -> 40 GiB (-60% drop)
                {"backup-type": "vm", "backup-id": "101", "backup-time": now - 26 * 3600, "size": 100 * gib, "verification": {"state": "ok"}},
                {"backup-type": "vm", "backup-id": "101", "backup-time": now - 2 * 3600, "size": 40 * gib, "verification": {"state": "ok"}},
                # vm-102 failed verification
                {"backup-type": "vm", "backup-id": "102", "backup-time": now - 4 * 3600, "size": 50 * gib, "verification": {"state": "failed", "upid": "UPID:v102"}},
                # ct-201 outdated verification
                {"backup-type": "ct", "backup-id": "201", "backup-time": now - 5 * 3600, "size": 12 * gib, "verification": {"state": "outdated"}},
                # vm-300 single snapshot drops 55% vs SQLite baseline
                {"backup-type": "vm", "backup-id": "300", "backup-time": now - 1 * 3600, "size": 45 * gib, "verification": {"state": "ok"}},
            ]

            findings = analyze_pbs_datastore(
                "pbs-1",
                "main",
                usage,
                snapshots,
                store=store,
                max_usage_pct=85.0,
                max_unverified_hours=168,
                size_drop_alert_pct=40.0,
                now=now,
            )

            by_cat = {}
            for f in findings:
                by_cat.setdefault(f["category"], []).append(f)

            self.assertEqual(len(by_cat.get("pbs_capacity", [])), 1)
            self.assertEqual(by_cat["pbs_capacity"][0]["severity"], "critical")
            self.assertEqual(len(by_cat.get("pbs_verify_failed", [])), 1)
            self.assertEqual(len(by_cat.get("pbs_unverified", [])), 1)
            self.assertEqual(len(by_cat.get("backup_size_drop", [])), 2)
        finally:
            store.close()

    def test_node_and_ceph_health_catches_slow_osd_swap_iowait_hung_vm_and_clock_skew(self) -> None:
        now = 1_795_000_000.0
        findings = analyze_node_and_ceph_health(
            "cluster-isp",
            nodes_status=[
                {
                    "node": "pve-03",
                    "wait_pct": 31.5,
                    "swap_total": 8 * (1024**3),
                    "swap_used": 3 * (1024**3),
                    "node_time": 946_684_800.0,  # Year 2000 clock bug
                    "hung_vms": [{"vmid": 120, "name": "radius-02"}],
                }
            ],
            ceph_status={"health": "HEALTH_WARN", "summary": "slow BlueStore ops"},
            osd_perf=[{"id": 7, "commit_latency_ms": 145.0, "apply_latency_ms": 152.0}],
            now=now,
        )
        cats = {f["category"] for f in findings}
        self.assertEqual(
            cats,
            {"proxmox_high_iowait", "proxmox_host_swap", "clock_skew", "vm_guest_hung", "ceph_health", "ceph_slow_osd"},
        )


if __name__ == "__main__":
    unittest.main()
