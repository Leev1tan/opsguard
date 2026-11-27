"""SQLite WAL state store for OpsGuard findings, MikroTik drifts, and Zabbix incidents."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    resolved_at REAL
);

CREATE INDEX IF NOT EXISTS idx_findings_active ON findings(source, resolved_at);

CREATE TABLE IF NOT EXISTS mikrotik_drifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    router TEXT NOT NULL,
    site TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    changed_lines INTEGER NOT NULL,
    diff_text TEXT NOT NULL,
    risk_flags_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drifts_created ON mikrotik_drifts(created_at DESC);

CREATE TABLE IF NOT EXISTS zabbix_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    host TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT 'default',
    severity TEXT NOT NULL,
    nseverity INTEGER NOT NULL DEFAULT 2,
    status TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    incident_id INTEGER,
    suppressed INTEGER NOT NULL DEFAULT 0,
    received_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_event ON zabbix_alerts(event_id, received_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    site TEXT NOT NULL,
    root_host TEXT NOT NULL,
    root_role TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    alert_count INTEGER NOT NULL DEFAULT 1,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    affected_hosts_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '',
    opened_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    resolved_at REAL
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS backup_baselines (
    cluster TEXT NOT NULL,
    vmid TEXT NOT NULL,
    last_ok_time REAL NOT NULL,
    last_size_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cluster, vmid)
);

CREATE TABLE IF NOT EXISTS heartbeats (
    name TEXT PRIMARY KEY,
    last_ping_at REAL NOT NULL,
    last_status TEXT NOT NULL DEFAULT 'ok',
    last_message TEXT NOT NULL DEFAULT '',
    ping_count INTEGER NOT NULL DEFAULT 1
);
"""


class OpsStore:
    """Thread-safe SQLite store for OpsGuard runtime state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def replace_source_findings(self, source: str, findings: list[dict[str, Any]]) -> None:
        """Replace active findings for a collector source cleanly."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                "UPDATE findings SET resolved_at = ? WHERE source = ? AND resolved_at IS NULL",
                (now, source),
            )
            for item in findings:
                self._conn.execute(
                    """
                    INSERT INTO findings (source, target, category, severity, title, detail, metadata_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source,
                        item["target"],
                        item["category"],
                        item["severity"],
                        item["title"],
                        item["detail"],
                        json.dumps(item.get("metadata", {}), ensure_ascii=False),
                        item.get("created_at", now),
                    ),
                )
            self._conn.commit()

    def list_active_findings(self, source: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if source:
                rows = self._conn.execute(
                    "SELECT * FROM findings WHERE source = ? AND resolved_at IS NULL ORDER BY created_at DESC",
                    (source,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM findings WHERE resolved_at IS NULL ORDER BY created_at DESC"
                ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "source": row["source"],
            "target": row["target"],
            "category": row["category"],
            "severity": row["severity"],
            "title": row["title"],
            "detail": row["detail"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "created_at": row["created_at"],
        }

    def get_backup_baseline(self, cluster: str, vmid: str) -> tuple[float, int] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT last_ok_time, last_size_bytes FROM backup_baselines WHERE cluster = ? AND vmid = ?",
                (cluster, vmid),
            ).fetchone()
        if not row:
            return None
        return float(row["last_ok_time"]), int(row["last_size_bytes"])

    def upsert_backup_baseline(self, cluster: str, vmid: str, ok_time: float, size_bytes: int) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO backup_baselines (cluster, vmid, last_ok_time, last_size_bytes)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cluster, vmid) DO UPDATE SET
                    last_ok_time = excluded.last_ok_time,
                    last_size_bytes = CASE
                        WHEN excluded.last_size_bytes > 0 THEN excluded.last_size_bytes
                        ELSE backup_baselines.last_size_bytes
                    END
                """,
                (cluster, vmid, ok_time, size_bytes),
            )
            self._conn.commit()

    def record_drift(
        self,
        router: str,
        site: str,
        commit_sha: str,
        changed_lines: int,
        diff_text: str,
        risk_flags: list[dict[str, str]],
        created_at: float | None = None,
    ) -> int:
        ts = created_at or time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO mikrotik_drifts (router, site, commit_sha, changed_lines, diff_text, risk_flags_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    router,
                    site,
                    commit_sha,
                    changed_lines,
                    diff_text,
                    json.dumps(risk_flags, ensure_ascii=False),
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_drifts(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM mikrotik_drifts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "router": r["router"],
                "site": r["site"],
                "commit_sha": r["commit_sha"],
                "changed_lines": r["changed_lines"],
                "diff_text": r["diff_text"],
                "risk_flags": json.loads(r["risk_flags_json"] or "[]"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def find_open_incident(self, fingerprint: str, within_seconds: float | None = None) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE fingerprint = ? AND status = 'OPEN' ORDER BY updated_at DESC LIMIT 1",
                (fingerprint,),
            ).fetchone()
        if not row:
            return None
        if within_seconds is not None and (time.time() - float(row["updated_at"])) > within_seconds:
            return None
        return self._row_to_incident(row)

    def create_incident(
        self,
        fingerprint: str,
        site: str,
        root_host: str,
        root_role: str,
        severity: str,
        title: str,
        affected_hosts: list[str],
        summary: str,
        opened_at: float | None = None,
    ) -> int:
        ts = opened_at or time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO incidents (
                    fingerprint, site, root_host, root_role, severity, title,
                    status, alert_count, suppressed_count, affected_hosts_json,
                    summary, opened_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'OPEN', 1, 0, ?, ?, ?, ?)
                """,
                (
                    fingerprint,
                    site,
                    root_host,
                    root_role,
                    severity,
                    title,
                    json.dumps(sorted(set(affected_hosts))),
                    summary,
                    ts,
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def update_incident(
        self,
        incident_id: int,
        *,
        root_host: str | None = None,
        root_role: str | None = None,
        severity: str | None = None,
        title: str | None = None,
        alert_count: int | None = None,
        suppressed_count: int | None = None,
        affected_hosts: list[str] | None = None,
        summary: str | None = None,
        status: str | None = None,
        resolved_at: float | None = None,
    ) -> None:
        fields: list[str] = ["updated_at = ?"]
        params: list[Any] = [time.time()]
        if root_host is not None:
            fields.append("root_host = ?")
            params.append(root_host)
        if root_role is not None:
            fields.append("root_role = ?")
            params.append(root_role)
        if severity is not None:
            fields.append("severity = ?")
            params.append(severity)
        if title is not None:
            fields.append("title = ?")
            params.append(title)
        if alert_count is not None:
            fields.append("alert_count = ?")
            params.append(alert_count)
        if suppressed_count is not None:
            fields.append("suppressed_count = ?")
            params.append(suppressed_count)
        if affected_hosts is not None:
            fields.append("affected_hosts_json = ?")
            params.append(json.dumps(sorted(set(affected_hosts))))
        if summary is not None:
            fields.append("summary = ?")
            params.append(summary)
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if resolved_at is not None:
            fields.append("resolved_at = ?")
            params.append(resolved_at)
        params.append(incident_id)
        with self._lock:
            self._conn.execute(f"UPDATE incidents SET {', '.join(fields)} WHERE id = ?", params)
            self._conn.commit()

    def record_alert(
        self,
        event_id: str,
        host: str,
        ip: str,
        site: str,
        severity: str,
        nseverity: int,
        status: str,
        subject: str,
        message: str,
        tags: list[dict[str, Any]],
        incident_id: int | None,
        suppressed: bool,
        received_at: float | None = None,
    ) -> int:
        ts = received_at or time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO zabbix_alerts (
                    event_id, host, ip, site, severity, nseverity, status,
                    subject, message, tags_json, incident_id, suppressed, received_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    host,
                    ip,
                    site,
                    severity,
                    nseverity,
                    status,
                    subject,
                    message,
                    json.dumps(tags, ensure_ascii=False),
                    incident_id,
                    1 if suppressed else 0,
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_incident_by_event(self, event_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT i.* FROM incidents i
                JOIN zabbix_alerts a ON a.incident_id = i.id
                WHERE a.event_id = ?
                ORDER BY a.received_at DESC LIMIT 1
                """,
                (event_id,),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def unresolved_problem_hosts_for_incident(self, incident_id: int) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT event_id, host, status FROM zabbix_alerts
                WHERE incident_id = ?
                ORDER BY received_at ASC, id ASC
                """,
                (incident_id,),
            ).fetchall()
        latest_by_event: dict[str, tuple[str, str]] = {}
        for r in rows:
            latest_by_event[r["event_id"]] = (r["host"], str(r["status"]).upper())
        return {host for host, st in latest_by_event.values() if st == "PROBLEM"}

    def list_incidents(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "fingerprint": row["fingerprint"],
            "site": row["site"],
            "root_host": row["root_host"],
            "root_role": row["root_role"],
            "severity": row["severity"],
            "title": row["title"],
            "status": row["status"],
            "alert_count": row["alert_count"],
            "suppressed_count": row["suppressed_count"],
            "affected_hosts": json.loads(row["affected_hosts_json"] or "[]"),
            "summary": row["summary"],
            "opened_at": row["opened_at"],
            "updated_at": row["updated_at"],
            "resolved_at": row["resolved_at"],
        }

    def storm_stats(self) -> dict[str, Any]:
        with self._lock:
            raw_problems = self._conn.execute(
                "SELECT COUNT(*) FROM zabbix_alerts WHERE UPPER(status) = 'PROBLEM'"
            ).fetchone()[0]
            suppressed = self._conn.execute(
                "SELECT COUNT(*) FROM zabbix_alerts WHERE UPPER(status) = 'PROBLEM' AND suppressed = 1"
            ).fetchone()[0]
            total_incidents = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            open_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'OPEN'"
            ).fetchone()[0]
        reduction_pct = round((suppressed / raw_problems) * 100.0, 1) if raw_problems > 0 else 0.0
        return {
            "raw_problem_alerts": int(raw_problems),
            "suppressed_alerts": int(suppressed),
            "total_incidents": int(total_incidents),
            "open_incidents": int(open_incidents),
            "noise_reduction_pct": reduction_pct,
        }

    def record_heartbeat(
        self,
        name: str,
        status: str = "ok",
        message: str = "",
        ping_at: float | None = None,
    ) -> dict[str, Any]:
        ts = ping_at if ping_at is not None else time.time()
        clean_status = (status or "ok").strip().lower()
        clean_msg = (message or "").strip()[:500]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO heartbeats (name, last_ping_at, last_status, last_message, ping_count)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(name) DO UPDATE SET
                    last_ping_at = excluded.last_ping_at,
                    last_status = excluded.last_status,
                    last_message = excluded.last_message,
                    ping_count = heartbeats.ping_count + 1
                """,
                (name, ts, clean_status, clean_msg),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM heartbeats WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else {"name": name, "last_ping_at": ts, "last_status": clean_status, "last_message": clean_msg, "ping_count": 1}

    def list_heartbeats(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM heartbeats ORDER BY name ASC").fetchall()
        return {r["name"]: dict(r) for r in rows}
