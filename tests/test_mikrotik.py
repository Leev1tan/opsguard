"""Unit tests for MikroTik RouterOS export sanitization, Git drift tracking, and security rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from opsguard.collectors.mikrotik import (
    analyze_router_runtime_health,
    commit_router_config,
    detect_security_risks,
    sanitize_rsc,
)
from opsguard.storage import OpsStore


class TestMikroTikCollector(unittest.TestCase):
    def test_sanitize_rsc_ignores_volatile_timestamps_and_serials(self) -> None:
        exp1 = (
            "# 2026-11-25 02:00:01 by RouterOS 7.16.1\n"
            "# software id = ABCD-1234\n"
            "# serial number = HFA098765\n"
            "/system identity set name=rtr-01\n"
            "/ip dns set allow-remote-requests=no\n\n"
        )
        exp2 = (
            "# nov/26/2026 03:00:01 by RouterOS 7.16.1\r\n"
            "# software id = ABCD-1234\r\n"
            "# serial number = HFA098765\r\n"
            "/system identity set name=rtr-01   \r\n"
            "/ip dns set allow-remote-requests=no\r\n"
        )
        self.assertEqual(sanitize_rsc(exp1), sanitize_rsc(exp2))

    def test_git_commit_skips_false_drift_and_catches_security_risks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "mikrotik-configs"
            store = OpsStore(":memory:")
            try:
                base = (
                    "# 2026-11-25 02:00:00 by RouterOS 7.16.1\n"
                    "/system identity set name=gw-core-01\n"
                    "/ip dns set allow-remote-requests=no\n"
                    "/ip service set telnet disabled=yes\n"
                    "/ip firewall filter add chain=input in-interface-list=WAN action=drop\n"
                )
                # 1. Initial backup -> committed, initial=True, changed=False
                r1 = commit_router_config(repo_dir, "gw-core-01", "site-a", base, store=store)
                self.assertTrue(r1["initial"])
                self.assertFalse(r1["changed"])
                self.assertEqual(len(store.list_drifts()), 0)

                # 2. Only timestamp changes -> NO drift recorded
                same_body = base.replace("2026-11-25 02:00:00", "2026-11-26 02:00:00")
                r2 = commit_router_config(repo_dir, "gw-core-01", "site-a", same_body, store=store)
                self.assertFalse(r2["changed"])
                self.assertEqual(r2["changed_lines"], 0)
                self.assertEqual(len(store.list_drifts()), 0)

                # 3. Dangerous drift: open DNS, Winbox input accept, telnet enabled, full admin added, BGP edit, drop rule removed
                risky = (
                    "# 2026-11-26 15:10:00 by RouterOS 7.16.1\n"
                    "/system identity set name=gw-core-01\n"
                    "/ip dns set allow-remote-requests=yes\n"
                    "/ip service set telnet port=23\n"
                    "/user add name=tempadmin group=full\n"
                    "/routing filter rule add chain=in rule=\"accept\"\n"
                    "/ip firewall filter add chain=input action=accept protocol=tcp dst-port=8291\n"
                )
                r3 = commit_router_config(repo_dir, "gw-core-01", "site-a", risky, store=store)
                self.assertTrue(r3["changed"])
                self.assertGreater(r3["changed_lines"], 0)

                triggered = {rf["rule"] for rf in r3["risk_flags"]}
                self.assertEqual(
                    triggered,
                    {
                        "wan_mgmt_exposed",
                        "open_dns_resolver",
                        "telnet_or_http_enabled",
                        "admin_user_added",
                        "routing_filter_change",
                        "firewall_drop_removed",
                    },
                )
                drifts = store.list_drifts()
                self.assertEqual(len(drifts), 1)
                self.assertEqual(drifts[0]["router"], "gw-core-01")
                self.assertEqual(len(drifts[0]["risk_flags"]), 6)
            finally:
                store.close()

    def test_detect_security_risks_ignores_safe_changes(self) -> None:
        safe_diff = (
            "--- a/rtr.rsc\n"
            "+++ b/rtr.rsc\n"
            "@@ -1,2 +1,3 @@\n"
            " /system identity set name=rtr-01\n"
            "+/ip service set www disabled=yes\n"
            "+/ip address add address=10.0.50.1/24 interface=vlan50\n"
        )
        self.assertEqual(detect_security_risks(safe_diff), [])

    def test_router_runtime_health_detects_conntrack_rss_pinning_and_clock(self) -> None:
        findings = analyze_router_runtime_health(
            "bng-01",
            "pop-central",
            conntrack_entries=245000,
            conntrack_max=262144,
            cpu_cores=[98.0, 12.0, 10.0, 11.0],
            router_year=2000,
        )
        cats = {f["category"] for f in findings}
        self.assertEqual(cats, {"mikrotik_conntrack_high", "mikrotik_rss_core_pinned", "clock_skew"})


if __name__ == "__main__":
    unittest.main()
