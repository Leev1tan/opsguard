"""OpsGuard CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
from pathlib import Path

from opsguard.config import load_config
from opsguard.demo import make_demo_config, populate_demo_data
from opsguard.reporting import render_html_report, render_markdown_report
from opsguard.server import OpsGuardApp, create_http_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="opsguard",
        description="OpsGuard — Proxmox/PBS backup watchdog, MikroTik Git drift audit, and Zabbix alert-storm correlator.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run HTTP dashboard, Zabbix webhook receiver, and background pollers")
    p_serve.add_argument("-c", "--config", default="config.yaml", help="Path to config.yaml")

    p_check = sub.add_parser("check", help="Run a single Proxmox/PBS/MikroTik poll cycle and print JSON summary")
    p_check.add_argument("-c", "--config", default="config.yaml", help="Path to config.yaml")

    p_rep = sub.add_parser("report", help="Generate a Client Infrastructure Health Audit Report")
    p_rep.add_argument("-c", "--config", default="config.yaml", help="Path to config.yaml")
    p_rep.add_argument("--format", choices=("md", "html"), default="md")
    p_rep.add_argument("-o", "--output", default="", help="Optional output file path")

    p_demo = sub.add_parser("demo", help="Launch realistic simulated MSP fleet demo (no real routers/PVE needed)")
    p_demo.add_argument("--host", default="127.0.0.1", help="Bind host (use 0.0.0.0 inside containers/k3s)")
    p_demo.add_argument("--port", type=int, default=8090)
    p_demo.add_argument("--data-dir", default="./data/demo")
    p_demo.add_argument("--report-only", action="store_true", help="Populate demo data, print Markdown audit report, and exit")

    p_init = sub.add_parser("init-config", help="Copy config.example.yaml to config.yaml")
    p_init.add_argument("-o", "--output", default="config.yaml")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.cmd == "init-config":
        src = Path(__file__).resolve().parent.parent / "config.example.yaml"
        dst = Path(args.output)
        if dst.exists():
            print(f"Refusing to overwrite existing {dst}", file=sys.stderr)
            return 1
        shutil.copyfile(src, dst)
        print(f"Wrote starter config to {dst}")
        return 0

    if args.cmd == "demo":
        data_dir = Path(args.data_dir)
        if data_dir.exists():
            shutil.rmtree(data_dir)
        cfg = make_demo_config(data_dir=str(data_dir), port=args.port, host=args.host)
        app = OpsGuardApp(cfg)
        app.correlator = populate_demo_data(app.store, data_dir)
        if args.report_only:
            print(render_markdown_report(app.store, cfg.client_name))
            app.stop()
            return 0
        httpd = create_http_server(app)
        print(f"OpsGuard DEMO running at http://{cfg.bind_host}:{cfg.bind_port} (Ctrl+C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
            app.stop()
        return 0

    cfg = load_config(args.config)
    app = OpsGuardApp(cfg)
    try:
        if args.cmd == "check":
            res = app.run_poll_cycle()
            print(json.dumps(res, indent=2))
            return 0
        if args.cmd == "report":
            rendered = (
                render_html_report(app.store, cfg.client_name)
                if args.format == "html"
                else render_markdown_report(app.store, cfg.client_name)
            )
            if args.output:
                Path(args.output).write_text(rendered, encoding="utf-8")
                print(f"Audit report written to {args.output}")
            else:
                print(rendered)
            return 0
        if args.cmd == "serve":
            app.start_background_poller()
            httpd = create_http_server(app)
            print(f"OpsGuard listening on http://{cfg.bind_host}:{cfg.bind_port}")
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                httpd.server_close()
            return 0
    finally:
        app.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
