"""Dead-man's-switch heartbeat watchdog for cron jobs, data collectors, and app polling threads.

Catches three silent failure modes that host/pod liveness checks miss:
1. Collector daemon alive (Running 1/1) but wedged on a full disk or dead DB reconnect loop.
2. Cron jobs that work manually but silently fail under cron (broken PATH, missing env).
3. Explicit failure pings reported by a script wrapper.
"""

from __future__ import annotations

import time
from typing import Any

from opsguard.config import HeartbeatConfig


def analyze_heartbeats(
    configs: list[HeartbeatConfig],
    recorded: dict[str, dict[str, Any]],
    *,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Pure analyzer comparing expected heartbeat schedules against recorded check-ins."""
    now_ts = now if now is not None else time.time()
    findings: list[dict[str, Any]] = []

    for cfg in configs:
        rec = recorded.get(cfg.name)
        if not rec:
            findings.append(
                {
                    "target": f"heartbeat/{cfg.name}",
                    "category": "heartbeat_missing",
                    "severity": cfg.severity,
                    "title": f"Heartbeat '{cfg.name}' has NEVER checked in",
                    "detail": (
                        f"Expected ping every {cfg.max_age_minutes}m"
                        + (f" ({cfg.description})" if cfg.description else "")
                        + ". Check cron PATH or collector startup."
                    ),
                    "metadata": {"job": cfg.name, "max_age_minutes": cfg.max_age_minutes},
                }
            )
            continue

        last_status = str(rec.get("last_status") or "ok").lower()
        last_ping = float(rec.get("last_ping_at") or 0.0)
        last_msg = str(rec.get("last_message") or "").strip()

        if last_status in ("fail", "error", "critical"):
            findings.append(
                {
                    "target": f"heartbeat/{cfg.name}",
                    "category": "heartbeat_failed",
                    "severity": "critical",
                    "title": f"Job '{cfg.name}' reported FAILURE",
                    "detail": last_msg or f"Heartbeat pinged with status='{last_status}'.",
                    "metadata": {"job": cfg.name, "status": last_status},
                }
            )
            continue

        age_min = (now_ts - last_ping) / 60.0 if last_ping > 0 else float("inf")
        if age_min > cfg.max_age_minutes:
            findings.append(
                {
                    "target": f"heartbeat/{cfg.name}",
                    "category": "heartbeat_overdue",
                    "severity": cfg.severity,
                    "title": f"Stale heartbeat: '{cfg.name}' silent for {age_min:.0f}m (SLA {cfg.max_age_minutes}m)",
                    "detail": (
                        f"No fresh ping received — daemon may be wedged (disk full / dead thread) or cron failed."
                        + (f" Last message: {last_msg}" if last_msg else "")
                    ),
                    "metadata": {"job": cfg.name, "age_minutes": round(age_min, 1), "max_age_minutes": cfg.max_age_minutes},
                }
            )

    return findings
