"""Topology- and time-window-aware Zabbix alert-storm correlator.

Collapses cascading WAN/gateway/switch/hypervisor outages into a single root-cause
incident, even when downstream VM alerts arrive slightly before the upstream router alert.
"""

from __future__ import annotations

import time
from typing import Any

from opsguard.config import TopologyNode
from opsguard.storage import OpsStore

ROLE_RANK = {
    "gateway": 4,
    "router": 4,
    "switch": 3,
    "hypervisor": 2,
    "proxmox": 2,
    "storage": 2,
    "workload": 1,
    "vm": 1,
}

SEVERITY_RANK = {
    "not classified": 0,
    "info": 1,
    "information": 1,
    "warning": 2,
    "average": 3,
    "high": 4,
    "disaster": 5,
    "critical": 5,
}


def normalize_severity(sev: str, nseverity: int | None = None) -> str:
    low = (sev or "").strip().lower()
    if low in ("disaster", "critical"):
        return "critical"
    if low in ("high",):
        return "high"
    if low in ("average", "warning"):
        return "warning"
    if nseverity is not None:
        if nseverity >= 5:
            return "critical"
        if nseverity >= 4:
            return "high"
        if nseverity >= 2:
            return "warning"
    return "info"


class StormCorrelator:
    """Correlates incoming Zabbix webhook alerts into root-cause incidents."""

    def __init__(
        self,
        store: OpsStore,
        topology: list[TopologyNode] | None = None,
        storm_window_seconds: int = 120,
    ) -> None:
        self.store = store
        self.storm_window_seconds = max(10, int(storm_window_seconds))
        self._nodes: dict[str, TopologyNode] = {n.host.lower(): n for n in (topology or [])}

    def _extract_tags(self, raw_tags: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        if isinstance(raw_tags, list):
            for item in raw_tags:
                if isinstance(item, dict) and "tag" in item:
                    out[str(item["tag"]).lower()] = str(item.get("value", "")).strip()
        elif isinstance(raw_tags, dict):
            for k, v in raw_tags.items():
                out[str(k).lower()] = str(v).strip()
        return out

    def _resolve_node_info(self, host: str, tags: dict[str, str]) -> tuple[str, str, str]:
        """Return (site, role, root_ancestor_host) for a Zabbix host."""
        key = host.lower()
        node = self._nodes.get(key)
        site = (node.site if node else "") or tags.get("site") or self._infer_site(host)
        role = (node.role if node else "") or tags.get("role", "").lower() or self._infer_role(host)

        # Walk up explicit parent chain to find root infrastructure element
        ancestor = host
        visited: set[str] = {key}
        curr_parent = (node.parent if node else "") or tags.get("parent", "")
        while curr_parent:
            pkey = curr_parent.lower()
            if pkey in visited:
                break
            visited.add(pkey)
            ancestor = curr_parent
            parent_node = self._nodes.get(pkey)
            curr_parent = parent_node.parent if parent_node else ""

        return site, role, ancestor

    @staticmethod
    def _infer_site(host: str) -> str:
        parts = host.lower().replace("_", "-").split("-")
        for idx, p in enumerate(parts):
            if p in ("site", "dc", "pop", "branch", "office") and idx + 1 < len(parts):
                return f"{p}-{parts[idx + 1]}"
        return parts[0] if len(parts) >= 2 else "default"

    @staticmethod
    def _infer_role(host: str) -> str:
        low = host.lower()
        if any(tok in low for tok in ("gw", "rtr", "router", "mikrotik", "ccr", "wan", "edge")):
            return "gateway"
        if any(tok in low for tok in ("sw-", "switch", "crs")):
            return "switch"
        if any(tok in low for tok in ("pve", "proxmox", "esxi", "hv-", "node")):
            return "hypervisor"
        return "workload"

    @staticmethod
    def _is_exporter_only_alert(subject: str, message: str) -> bool:
        """Detect pure SNMP/exporter port blocks so they do NOT trigger false site-wide outage storms."""
        blob = f"{subject} {message}".lower()
        has_exporter = any(kw in blob for kw in ("snmp", "exporter", "node_exporter", "port 9100", "port 161", "metrics endpoint"))
        has_icmp_down = any(kw in blob for kw in ("icmp", "ping", "host is down", "wan link down"))
        return has_exporter and not has_icmp_down

    @staticmethod
    def _is_connectivity_alert(subject: str, message: str) -> bool:
        if StormCorrelator._is_exporter_only_alert(subject, message):
            return False
        blob = f"{subject} {message}".lower()
        return any(
            kw in blob
            for kw in (
                "unavailable",
                "unreachable",
                "icmp",
                "ping",
                "down",
                "timeout",
                "no data",
                "agent is not available",
                "link down",
                "host is down",
            )
        )

    def ingest_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Process a Zabbix webhook alert payload and return correlation outcome."""
        event_id = str(payload.get("event_id") or payload.get("EVENT_ID") or f"ev-{int(time.time() * 1000)}")
        host = str(payload.get("host") or payload.get("HOST_NAME") or "unknown-host").strip()
        ip = str(payload.get("ip") or payload.get("HOST_IP") or "").strip()
        status = str(payload.get("status") or payload.get("EVENT_STATUS") or "PROBLEM").strip().upper()
        raw_sev = str(payload.get("severity") or payload.get("EVENT_SEVERITY") or "Warning")
        nsev = int(payload.get("nseverity") or payload.get("EVENT_NSEVERITY") or 2)
        sev = normalize_severity(raw_sev, nsev)
        subject = str(payload.get("subject") or payload.get("ALERT_SUBJECT") or "Zabbix Alert").strip()
        message = str(payload.get("message") or payload.get("ALERT_MESSAGE") or "").strip()
        raw_tags = payload.get("tags") or []
        tags = self._extract_tags(raw_tags)

        site, role, ancestor = self._resolve_node_info(host, tags)
        is_conn = self._is_connectivity_alert(subject, message)

        # Handle RESOLVED events cleanly
        if status in ("OK", "RESOLVED"):
            inc = self.store.get_incident_by_event(event_id)
            inc_id = inc["id"] if inc else None
            self.store.record_alert(
                event_id=event_id,
                host=host,
                ip=ip,
                site=site,
                severity=sev,
                nseverity=nsev,
                status="RESOLVED",
                subject=subject,
                message=message,
                tags=raw_tags if isinstance(raw_tags, list) else [],
                incident_id=inc_id,
                suppressed=False,
            )
            auto_closed = False
            if inc is not None and inc["status"] == "OPEN":
                remaining = self.store.unresolved_problem_hosts_for_incident(inc["id"])
                if not remaining:
                    self.store.update_incident(
                        inc["id"],
                        status="RESOLVED",
                        resolved_at=time.time(),
                        summary=f"All {inc['alert_count']} correlated alerts cleared.",
                    )
                    auto_closed = True
            return {
                "action": "resolved" if auto_closed else "updated",
                "incident_id": inc_id,
                "suppressed": False,
                "notify": auto_closed,
            }

        # Build correlation fingerprint:
        # Connectivity/outage alerts group by (site, root_ancestor) so a gateway or hypervisor failure
        # collapses all cascading child alerts into ONE incident.
        if is_conn:
            fingerprint = f"outage:{site}:{ancestor.lower()}"
        else:
            fingerprint = f"trigger:{site}:{host.lower()}:{subject.lower()[:80]}"

        existing = self.store.find_open_incident(fingerprint, within_seconds=self.storm_window_seconds)

        if existing is None:
            title = f"[{site}] {host}: {subject}"
            summary = f"Root candidate: {host} ({role}). Monitoring for cascading downstream alerts."
            inc_id = self.store.create_incident(
                fingerprint=fingerprint,
                site=site,
                root_host=host,
                root_role=role,
                severity=sev,
                title=title,
                affected_hosts=[host],
                summary=summary,
            )
            self.store.record_alert(
                event_id=event_id,
                host=host,
                ip=ip,
                site=site,
                severity=sev,
                nseverity=nsev,
                status="PROBLEM",
                subject=subject,
                message=message,
                tags=raw_tags if isinstance(raw_tags, list) else [],
                incident_id=inc_id,
                suppressed=False,
            )
            return {
                "action": "opened",
                "incident_id": inc_id,
                "root_host": host,
                "suppressed": False,
                "notify": True,
                "title": title,
                "severity": sev,
            }

        # Existing open incident -> suppress alert & optionally promote higher-rank upstream host as root cause
        new_alert_count = int(existing["alert_count"]) + 1
        new_suppressed = int(existing["suppressed_count"]) + 1
        affected = list(existing["affected_hosts"])
        if host not in affected:
            affected.append(host)

        root_host = existing["root_host"]
        root_role = existing["root_role"]
        title = existing["title"]
        promoted = False

        if ROLE_RANK.get(role, 1) > ROLE_RANK.get(root_role, 1):
            root_host = host
            root_role = role
            title = f"[{site}] ROOT {host} ({role}): {subject}"
            promoted = True

        best_sev = sev if SEVERITY_RANK.get(sev, 1) > SEVERITY_RANK.get(existing["severity"], 1) else existing["severity"]
        summary = (
            f"Root cause: {root_host} ({root_role}) at site '{site}'. "
            f"Collapsed {new_alert_count} alerts across {len(set(affected))} hosts "
            f"({new_suppressed} downstream alerts suppressed)."
        )

        self.store.update_incident(
            existing["id"],
            root_host=root_host,
            root_role=root_role,
            severity=best_sev,
            title=title,
            alert_count=new_alert_count,
            suppressed_count=new_suppressed,
            affected_hosts=affected,
            summary=summary,
        )
        self.store.record_alert(
            event_id=event_id,
            host=host,
            ip=ip,
            site=site,
            severity=sev,
            nseverity=nsev,
            status="PROBLEM",
            subject=subject,
            message=message,
            tags=raw_tags if isinstance(raw_tags, list) else [],
            incident_id=existing["id"],
            suppressed=True,
        )
        return {
            "action": "promoted_root" if promoted else "suppressed",
            "incident_id": existing["id"],
            "root_host": root_host,
            "suppressed": True,
            "notify": promoted,
            "title": title,
            "severity": best_sev,
            "summary": summary,
        }
