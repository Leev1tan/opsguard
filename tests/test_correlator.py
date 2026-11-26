"""Unit tests for Zabbix alert-storm correlation, root-cause promotion, and auto-resolution."""

from __future__ import annotations

import unittest

from opsguard.config import TopologyNode
from opsguard.correlator import StormCorrelator
from opsguard.demo import build_demo_topology, simulate_wan_storm
from opsguard.storage import OpsStore


class TestStormCorrelator(unittest.TestCase):
    def test_21_alert_wan_storm_collapses_and_promotes_gateway(self) -> None:
        store = OpsStore(":memory:")
        try:
            correlator = StormCorrelator(store=store, topology=build_demo_topology(), storm_window_seconds=300)
            sim = simulate_wan_storm(correlator)
            self.assertEqual(sim["alerts_replayed"], 21)

            stats = store.storm_stats()
            self.assertEqual(stats["raw_problem_alerts"], 21)
            self.assertEqual(stats["suppressed_alerts"], 20)
            self.assertEqual(stats["total_incidents"], 1)
            self.assertEqual(stats["open_incidents"], 1)
            self.assertGreater(stats["noise_reduction_pct"], 95.0)

            incidents = store.list_incidents()
            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            # Even though 17 VMs fired BEFORE the gateway, the gateway must be promoted to root!
            self.assertEqual(inc["root_host"], "gw-site-a-ccr2116")
            self.assertEqual(inc["root_role"], "gateway")
            self.assertEqual(inc["severity"], "critical")
            self.assertEqual(inc["alert_count"], 21)
            self.assertEqual(inc["suppressed_count"], 20)
            self.assertEqual(len(inc["affected_hosts"]), 21)
        finally:
            store.close()

    def test_non_connectivity_alerts_stay_distinct_and_resolve_lifecycle(self) -> None:
        store = OpsStore(":memory:")
        try:
            topo = [
                TopologyNode(host="gw-pop1", site="pop1", role="gateway", parent=""),
                TopologyNode(host="pve-pop1-01", site="pop1", role="hypervisor", parent="gw-pop1"),
            ]
            correlator = StormCorrelator(store=store, topology=topo, storm_window_seconds=120)

            r1 = correlator.ingest_alert(
                {
                    "event_id": "1001",
                    "host": "pve-pop1-01",
                    "severity": "High",
                    "nseverity": 4,
                    "status": "PROBLEM",
                    "subject": "ZFS pool tank degraded",
                    "message": "Disk /dev/sdb faulted",
                }
            )
            self.assertEqual(r1["action"], "opened")
            self.assertTrue(r1["notify"])

            r2 = correlator.ingest_alert(
                {
                    "event_id": "1002",
                    "host": "pve-pop1-01",
                    "severity": "Warning",
                    "nseverity": 2,
                    "status": "PROBLEM",
                    "subject": "High memory utilization (>92%)",
                    "message": "Available RAM below 8%",
                }
            )
            self.assertEqual(r2["action"], "opened")
            self.assertNotEqual(r1["incident_id"], r2["incident_id"])

            # Resolve event 1001 -> incident 1 auto-closes
            res1 = correlator.ingest_alert(
                {
                    "event_id": "1001",
                    "host": "pve-pop1-01",
                    "severity": "High",
                    "nseverity": 4,
                    "status": "RESOLVED",
                    "subject": "ZFS pool tank degraded",
                    "message": "Pool ONLINE",
                }
            )
            self.assertEqual(res1["action"], "resolved")
            self.assertTrue(res1["notify"])
            self.assertEqual(store.storm_stats()["open_incidents"], 1)
        finally:
            store.close()

    def test_tag_only_correlation_without_static_topology(self) -> None:
        store = OpsStore(":memory:")
        try:
            correlator = StormCorrelator(store=store, topology=[], storm_window_seconds=120)
            a1 = correlator.ingest_alert(
                {
                    "event_id": "2001",
                    "host": "app-vm-01",
                    "severity": "Average",
                    "nseverity": 3,
                    "status": "PROBLEM",
                    "subject": "Host unreachable by ICMP ping",
                    "tags": [{"tag": "site", "value": "branch-pl"}, {"tag": "parent", "value": "gw-branch-pl"}],
                }
            )
            a2 = correlator.ingest_alert(
                {
                    "event_id": "2002",
                    "host": "gw-branch-pl",
                    "severity": "Disaster",
                    "nseverity": 5,
                    "status": "PROBLEM",
                    "subject": "Unavailable by ICMP ping",
                    "tags": [{"tag": "site", "value": "branch-pl"}],
                }
            )
            self.assertEqual(a1["incident_id"], a2["incident_id"])
            self.assertEqual(a2["action"], "promoted_root")
            self.assertEqual(a2["root_host"], "gw-branch-pl")
        finally:
            store.close()

    def test_snmp_or_exporter_blocked_does_not_trigger_fake_site_outage_collapse(self) -> None:
        store = OpsStore(":memory:")
        try:
            correlator = StormCorrelator(store=store, topology=build_demo_topology(), storm_window_seconds=300)
            a1 = correlator.ingest_alert(
                {
                    "event_id": "3001",
                    "host": "sw-site-a-crs326",
                    "severity": "Warning",
                    "nseverity": 2,
                    "status": "PROBLEM",
                    "subject": "No SNMP data collection (port 161 timeout)",
                    "message": "SNMP agent unavailable on port 161",
                    "tags": [{"tag": "site", "value": "site-a"}],
                }
            )
            a2 = correlator.ingest_alert(
                {
                    "event_id": "3002",
                    "host": "pve-site-a-01",
                    "severity": "Warning",
                    "nseverity": 2,
                    "status": "PROBLEM",
                    "subject": "node_exporter metrics endpoint timeout on port 9100",
                    "message": "Exporter unreachable",
                    "tags": [{"tag": "site", "value": "site-a"}],
                }
            )
            # Separate per-host trigger incidents — NOT falsely merged into a site-a WAN outage!
            self.assertNotEqual(a1["incident_id"], a2["incident_id"])
            self.assertEqual(store.storm_stats()["total_incidents"], 2)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
