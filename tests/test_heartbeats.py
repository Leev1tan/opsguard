"""Unit and HTTP integration tests for dead-man's-switch cron/collector heartbeats."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

import requests

from opsguard.collectors.heartbeats import analyze_heartbeats
from opsguard.config import HeartbeatConfig, OpsGuardConfig
from opsguard.server import OpsGuardApp, create_http_server


class TestHeartbeats(unittest.TestCase):
    def test_analyze_heartbeats_missing_overdue_failed_and_healthy(self) -> None:
        now = 1_795_000_000.0
        cfgs = [
            HeartbeatConfig(name="healthy-cron", max_age_minutes=60, severity="high"),
            HeartbeatConfig(name="wedged-collector", max_age_minutes=15, severity="critical", description="Influx writer"),
            HeartbeatConfig(name="failed-backup", max_age_minutes=60, severity="high"),
            HeartbeatConfig(name="never-ran", max_age_minutes=30, severity="warning"),
        ]
        recorded = {
            "healthy-cron": {"last_ping_at": now - 120, "last_status": "ok", "last_message": "done"},
            "wedged-collector": {"last_ping_at": now - 3600, "last_status": "ok", "last_message": "disk 99%"},
            "failed-backup": {"last_ping_at": now - 60, "last_status": "fail", "last_message": "exit 1"},
        }
        findings = analyze_heartbeats(cfgs, recorded, now=now)
        by_cat = {f["category"]: f for f in findings}
        self.assertEqual(set(by_cat.keys()), {"heartbeat_overdue", "heartbeat_failed", "heartbeat_missing"})
        self.assertEqual(by_cat["heartbeat_overdue"]["severity"], "critical")
        self.assertEqual(by_cat["heartbeat_failed"]["severity"], "critical")
        self.assertEqual(by_cat["heartbeat_missing"]["severity"], "warning")

    def test_http_heartbeat_endpoint_auth_and_recording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = OpsGuardConfig(
                client_name="HB Test",
                data_dir=tmp,
                bind_host="127.0.0.1",
                bind_port=0,
                webhook_secret="hb-secret",
                heartbeats=[HeartbeatConfig(name="pbs-gc", max_age_minutes=60, severity="high")],
            )
            app = OpsGuardApp(cfg)
            httpd = create_http_server(app)
            port = httpd.server_port
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # Missing auth -> 401
                r_unauth = requests.post(f"{base}/api/heartbeat/pbs-gc", timeout=5)
                self.assertEqual(r_unauth.status_code, 401)

                # Valid ping -> 200 & clears missing finding
                r_ok = requests.post(
                    f"{base}/api/heartbeat/pbs-gc",
                    headers={"X-OpsGuard-Token": "hb-secret"},
                    json={"status": "ok", "message": "freed 20 GiB"},
                    timeout=5,
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertTrue(r_ok.json()["ok"])
                self.assertEqual(len(app.store.list_active_findings("heartbeats")), 0)

                # Explicit fail ping -> triggers critical finding
                r_fail = requests.post(
                    f"{base}/api/heartbeat/pbs-gc",
                    headers={"Authorization": "Bearer hb-secret"},
                    json={"status": "fail", "message": "cron PATH missing"},
                    timeout=5,
                )
                self.assertEqual(r_fail.status_code, 200)
                active = app.store.list_active_findings("heartbeats")
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0]["category"], "heartbeat_failed")

                # GET /api/heartbeats lists recorded check-in
                r_list = requests.get(f"{base}/api/heartbeats", timeout=5)
                self.assertEqual(r_list.status_code, 200)
                self.assertEqual(r_list.json()["heartbeats"][0]["ping_count"], 2)

                # Unknown heartbeat name -> 404 (prevents unbounded table growth on public demo)
                r_unknown = requests.post(
                    f"{base}/api/heartbeat/arbitrary-unlisted-job",
                    headers={"X-OpsGuard-Token": "hb-secret"},
                    timeout=5,
                )
                self.assertEqual(r_unknown.status_code, 404)

                # Prometheus /metrics endpoint returns valid text exposition
                r_metrics = requests.get(f"{base}/metrics", timeout=5)
                self.assertEqual(r_metrics.status_code, 200)
                self.assertIn("opsguard_health_score", r_metrics.text)
                self.assertIn("opsguard_heartbeats_registered_total 1", r_metrics.text)
            finally:
                httpd.shutdown()
                httpd.server_close()
                app.stop()


if __name__ == "__main__":
    unittest.main()
