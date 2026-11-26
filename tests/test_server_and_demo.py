"""Integration tests for OpsGuard HTTP API, webhook auth, demo mode, reports, and YAML configs."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

import requests
import yaml

from opsguard.config import OpsGuardConfig, load_config
from opsguard.demo import build_demo_topology, populate_demo_data
from opsguard.reporting import build_audit_data, render_html_report, render_markdown_report
from opsguard.server import OpsGuardApp, create_http_server


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestServerDemoAndConfigs(unittest.TestCase):
    def test_example_config_and_zabbix_yaml_are_valid(self) -> None:
        cfg = load_config(REPO_ROOT / "config.example.yaml")
        self.assertGreaterEqual(len(cfg.proxmox_clusters), 1)
        self.assertGreaterEqual(len(cfg.pbs_servers), 1)
        self.assertGreaterEqual(len(cfg.mikrotik_routers), 1)
        self.assertGreaterEqual(len(cfg.topology), 1)

        zbx = yaml.safe_load((REPO_ROOT / "integrations" / "zabbix" / "opsguard_mediatype.yaml").read_text(encoding="utf-8"))
        self.assertEqual(zbx["zabbix_export"]["version"], "7.0")
        mt = zbx["zabbix_export"]["media_types"][0]
        self.assertEqual(mt["type"], "WEBHOOK")
        self.assertIn("HttpRequest", mt["script"])

    def test_live_http_endpoints_webhook_auth_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "demo-data"
            cfg = OpsGuardConfig(
                client_name="Test MSP Client",
                data_dir=str(data_dir),
                bind_host="127.0.0.1",
                bind_port=0,  # OS assigns an ephemeral port
                webhook_secret="super-secret-token",
                topology=build_demo_topology(),
            )
            app = OpsGuardApp(cfg)
            app.correlator = populate_demo_data(app.store, data_dir)
            httpd = create_http_server(app)
            port = httpd.server_port
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1. Dashboard UI
                r_ui = requests.get(f"{base}/", timeout=5)
                self.assertEqual(r_ui.status_code, 200)
                self.assertIn("OpsGuard", r_ui.text)

                # 2. Health & Summary
                r_health = requests.get(f"{base}/api/health", timeout=5)
                self.assertEqual(r_health.status_code, 200)
                self.assertEqual(r_health.json()["status"], "ok")

                r_sum = requests.get(f"{base}/api/summary", timeout=5)
                self.assertEqual(r_sum.status_code, 200)
                summary = r_sum.json()
                self.assertGreaterEqual(len(summary["findings"]), 5)
                self.assertEqual(len(summary["drifts"]), 2)
                self.assertEqual(len(summary["incidents"]), 2)
                self.assertLess(summary["health_score"], 80)

                # 3. Audit reports (Markdown + HTML)
                r_md = requests.get(f"{base}/api/audit-report?format=md", timeout=5)
                self.assertEqual(r_md.status_code, 200)
                self.assertIn("Infrastructure Reliability Audit", r_md.text)
                self.assertIn("gw-site-a-ccr2116", r_md.text)

                r_html = requests.get(f"{base}/api/audit-report?format=html", timeout=5)
                self.assertEqual(r_html.status_code, 200)
                self.assertIn("<html", r_html.text.lower())
                self.assertIn("Test MSP Client", r_html.text)

                # 4. Webhook auth enforcement: missing token -> 401
                payload = {
                    "event_id": "9999",
                    "host": "pve-site-b-01",
                    "severity": "Warning",
                    "nseverity": 2,
                    "status": "PROBLEM",
                    "subject": "CPU load high",
                    "message": "Load average > 12",
                }
                r_unauth = requests.post(f"{base}/webhook/zabbix", json=payload, timeout=5)
                self.assertEqual(r_unauth.status_code, 401)

                # 5. Webhook with Bearer token -> 200
                r_ok = requests.post(
                    f"{base}/webhook/zabbix",
                    json=payload,
                    headers={"Authorization": "Bearer super-secret-token"},
                    timeout=5,
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(r_ok.json()["action"], "opened")

                # 6. Webhook with X-OpsGuard-Token header -> 200 & RESOLVED
                payload_res = dict(payload, status="RESOLVED")
                r_res = requests.post(
                    f"{base}/webhook/zabbix",
                    json=payload_res,
                    headers={"X-OpsGuard-Token": "super-secret-token"},
                    timeout=5,
                )
                self.assertEqual(r_res.status_code, 200)
                self.assertEqual(r_res.json()["action"], "resolved")
            finally:
                httpd.shutdown()
                httpd.server_close()
                app.stop()

    def test_report_renderer_handles_clean_fleet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = OpsGuardConfig(client_name="Clean Fleet", data_dir=tmp)
            app = OpsGuardApp(cfg)
            try:
                data = build_audit_data(app.store, cfg.client_name)
                self.assertEqual(data["health_score"], 100)
                md = render_markdown_report(app.store, cfg.client_name)
                html = render_html_report(app.store, cfg.client_name)
                self.assertIn("100/100", md)
                self.assertIn("100/100", html)
            finally:
                app.stop()


if __name__ == "__main__":
    unittest.main()
