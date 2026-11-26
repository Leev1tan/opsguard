"""HTTP API, Zabbix webhook receiver, web console, and background polling scheduler."""

from __future__ import annotations

import json
import logging
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from opsguard import __version__
from opsguard.collectors.mikrotik import commit_router_config, fetch_router_export
from opsguard.collectors.proxmox import poll_pbs_server, poll_proxmox_cluster
from opsguard.config import OpsGuardConfig
from opsguard.correlator import StormCorrelator
from opsguard.notifier import Notifier
from opsguard.reporting import build_audit_data, render_html_report, render_markdown_report
from opsguard.storage import OpsStore
from opsguard.ui import DASHBOARD_HTML

logger = logging.getLogger("opsguard.server")


class OpsGuardApp:
    """Core application container shared by HTTP handlers, scheduler, and CLI."""

    def __init__(self, cfg: OpsGuardConfig, store: OpsStore | None = None) -> None:
        self.cfg = cfg
        self.data_dir = Path(cfg.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = store or OpsStore(self.data_dir / "opsguard.sqlite3")
        self.correlator = StormCorrelator(
            store=self.store,
            topology=cfg.topology,
            storm_window_seconds=cfg.storm_window_seconds,
        )
        self.notifier = Notifier(cfg.notifier)
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None

    def run_poll_cycle(self) -> dict[str, Any]:
        """Run one synchronous poll across all configured Proxmox, PBS, and MikroTik targets."""
        proxmox_findings: list[dict[str, Any]] = []
        errors: list[str] = []

        for pve in self.cfg.proxmox_clusters:
            try:
                proxmox_findings.extend(poll_proxmox_cluster(pve))
            except Exception as exc:
                msg = f"Proxmox poll failed ({pve.name}): {exc}"
                logger.warning(msg)
                errors.append(msg)
                proxmox_findings.append(
                    {
                        "target": pve.name,
                        "category": "collector_error",
                        "severity": "high",
                        "title": f"Proxmox API unreachable: {pve.name}",
                        "detail": str(exc),
                        "metadata": {"cluster": pve.name},
                    }
                )

        for pbs in self.cfg.pbs_servers:
            try:
                proxmox_findings.extend(poll_pbs_server(pbs, store=self.store))
            except Exception as exc:
                msg = f"PBS poll failed ({pbs.name}): {exc}"
                logger.warning(msg)
                errors.append(msg)
                proxmox_findings.append(
                    {
                        "target": pbs.name,
                        "category": "collector_error",
                        "severity": "high",
                        "title": f"PBS API unreachable: {pbs.name}",
                        "detail": str(exc),
                        "metadata": {"pbs": pbs.name},
                    }
                )

        if self.cfg.proxmox_clusters or self.cfg.pbs_servers:
            self.store.replace_source_findings("proxmox", proxmox_findings)
            for f in proxmox_findings:
                if f["severity"] in ("critical", "high"):
                    self.notifier.send(f["title"], f"{f['target']}\n{f['detail']}", severity=f["severity"])

        drifts_detected = 0
        repo_dir = self.data_dir / "mikrotik-configs"
        for rtr in self.cfg.mikrotik_routers:
            try:
                raw = fetch_router_export(rtr)
                res = commit_router_config(repo_dir, rtr.name, rtr.site, raw, store=self.store)
                if res.get("changed"):
                    drifts_detected += 1
                    sev = "critical" if any(rf["severity"] == "critical" for rf in res["risk_flags"]) else "warning"
                    risk_summary = "\n".join(f"- [{rf['severity'].upper()}] {rf['detail']}" for rf in res["risk_flags"])
                    body = f"Site: {rtr.site} | Commit: {res['commit_sha']} | {res['changed_lines']} changed lines"
                    if risk_summary:
                        body += f"\nSecurity flags:\n{risk_summary}"
                    self.notifier.send(f"MikroTik config drift: {rtr.name}", body, severity=sev)
            except Exception as exc:
                msg = f"MikroTik backup failed ({rtr.name}): {exc}"
                logger.warning(msg)
                errors.append(msg)

        return {
            "proxmox_findings": len(proxmox_findings),
            "mikrotik_drifts": drifts_detected,
            "errors": errors,
        }

    def start_background_poller(self) -> None:
        if not (self.cfg.proxmox_clusters or self.cfg.pbs_servers or self.cfg.mikrotik_routers):
            return

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.run_poll_cycle()
                except Exception as exc:
                    logger.exception("Poll cycle error: %s", exc)
                self._stop_event.wait(max(15, self.cfg.poll_interval_seconds))

        self._poll_thread = threading.Thread(target=_loop, daemon=True, name="opsguard-poller")
        self._poll_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.store.close()


def create_http_server(app: OpsGuardApp) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("%s - %s", self.address_string(), format % args)

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, text: str, content_type: str, status: int = HTTPStatus.OK) -> None:
            raw = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._send_text(DASHBOARD_HTML, "text/html")
                return
            if path == "/api/health":
                self._send_json(
                    {
                        "status": "ok",
                        "version": __version__,
                        "client_name": app.cfg.client_name,
                        "storm_stats": app.store.storm_stats(),
                    }
                )
                return
            if path == "/api/summary":
                self._send_json(build_audit_data(app.store, app.cfg.client_name))
                return
            if path == "/api/findings":
                self._send_json({"findings": app.store.list_active_findings()})
                return
            if path == "/api/drifts":
                self._send_json({"drifts": app.store.list_drifts()})
                return
            if path == "/api/incidents":
                self._send_json({"incidents": app.store.list_incidents(), "storm_stats": app.store.storm_stats()})
                return
            if path == "/api/audit-report":
                fmt = (qs.get("format", ["md"])[0] or "md").lower()
                if fmt == "html":
                    self._send_text(render_html_report(app.store, app.cfg.client_name), "text/html")
                else:
                    self._send_text(render_markdown_report(app.store, app.cfg.client_name), "text/markdown")
                return

            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/webhook/zabbix":
                self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
                return

            if app.cfg.webhook_secret:
                auth = self.headers.get("Authorization", "")
                token_hdr = self.headers.get("X-OpsGuard-Token", "")
                if auth != f"Bearer {app.cfg.webhook_secret}" and token_hdr != app.cfg.webhook_secret:
                    self._send_json({"error": "unauthorized"}, status=HTTPStatus.UNAUTHORIZED)
                    return

            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > 1_000_000:
                self._send_json({"error": "invalid content length"}, status=HTTPStatus.BAD_REQUEST)
                return

            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send_json({"error": "invalid json"}, status=HTTPStatus.BAD_REQUEST)
                return

            result = app.correlator.ingest_alert(payload)
            if result.get("notify"):
                app.notifier.send(
                    result.get("title", "Zabbix Incident"),
                    result.get("summary", payload.get("message", "")),
                    severity=result.get("severity", "warning"),
                )
            self._send_json(result, status=HTTPStatus.OK)

    return ThreadingHTTPServer((app.cfg.bind_host, app.cfg.bind_port), Handler)
