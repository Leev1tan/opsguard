"""MikroTik RouterOS config backup, Git versioning, diffing, and security drift audit."""

from __future__ import annotations

import difflib
import re
import subprocess
from pathlib import Path
from typing import Any

import requests
import urllib3

from opsguard.config import MikroTikRouterConfig
from opsguard.storage import OpsStore

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_VOLATILE_LINE_PATTERNS = [
    re.compile(r"^#\s*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+by\s+RouterOS", re.I),
    re.compile(r"^#\s*[a-z]{3}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}\s+by\s+RouterOS", re.I),
    re.compile(r"^#\s*software\s+id\s*=", re.I),
    re.compile(r"^#\s*serial\s+number\s*=", re.I),
]

SECURITY_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "wan_mgmt_exposed",
        "critical",
        re.compile(r"chain=input.*action=accept.*dst-port=[^\s]*(22|23|80|8291|8728|8729)", re.I),
        "Management port (SSH/Telnet/HTTP/Winbox/API) accepted on input chain without strict restriction",
    ),
    (
        "open_dns_resolver",
        "high",
        re.compile(r"/ip\s+dns\s+set.*allow-remote-requests=yes", re.I),
        "allow-remote-requests=yes enabled on DNS — verify UDP/TCP 53 is dropped on WAN",
    ),
    (
        "telnet_or_http_enabled",
        "high",
        re.compile(r"/ip\s+service\s+set\s+(telnet|ftp|www)\b(?!.*disabled=yes)", re.I),
        "Insecure plaintext service (telnet/ftp/www) modified or enabled",
    ),
    (
        "admin_user_added",
        "critical",
        re.compile(r"/user\s+add\b.*group=full", re.I),
        "New full-privilege RouterOS user added",
    ),
    (
        "routing_filter_change",
        "warning",
        re.compile(r"/routing\s+(filter|bgp|ospf)", re.I),
        "Dynamic routing (BGP/OSPF/filter) configuration modified",
    ),
    (
        "firewall_drop_removed",
        "critical",
        re.compile(r"chain=(input|forward).*action=drop", re.I),
        "Firewall drop rule modified or removed",
    ),
]


def sanitize_rsc(raw_export: str) -> str:
    """Strip volatile header timestamps so Git only records real config drift."""
    cleaned: list[str] = []
    for line in raw_export.replace("\r\n", "\n").splitlines():
        stripped = line.rstrip()
        if any(pat.search(stripped) for pat in _VOLATILE_LINE_PATTERNS):
            continue
        cleaned.append(stripped)
    while cleaned and not cleaned[-1]:
        cleaned.pop()
    return "\n".join(cleaned) + "\n"


def detect_security_risks(diff_text: str) -> list[dict[str, str]]:
    """Inspect added/removed diff lines for high-risk MikroTik security changes."""
    flags: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            body = line[1:]
            for rule_id, severity, pattern, desc in SECURITY_RULES:
                if rule_id == "firewall_drop_removed":
                    continue
                if pattern.search(body) and rule_id not in seen:
                    seen.add(rule_id)
                    flags.append({"rule": rule_id, "severity": severity, "detail": f"{desc}: `{body.strip()}`"})
        elif line.startswith("-"):
            body = line[1:]
            for rule_id, severity, pattern, desc in SECURITY_RULES:
                if rule_id != "firewall_drop_removed":
                    continue
                if pattern.search(body) and rule_id not in seen:
                    seen.add(rule_id)
                    flags.append({"rule": rule_id, "severity": severity, "detail": f"{desc}: `{body.strip()}`"})
    return flags


def analyze_router_runtime_health(
    router_name: str,
    site: str,
    *,
    conntrack_entries: int = 0,
    conntrack_max: int = 0,
    cpu_cores: list[float] | None = None,
    router_year: int | None = None,
    max_conntrack_pct: float = 80.0,
) -> list[dict[str, Any]]:
    """Detect edge-router runtime hazards: conntrack exhaustion, RSS single-core pinning, and unset clocks."""
    findings: list[dict[str, Any]] = []

    if conntrack_max > 0:
        pct = (conntrack_entries / conntrack_max) * 100.0
        if pct >= max_conntrack_pct:
            sev = "critical" if pct >= 90.0 else "high"
            findings.append(
                {
                    "target": f"{site}/{router_name}/conntrack",
                    "category": "mikrotik_conntrack_high",
                    "severity": sev,
                    "title": f"MikroTik {router_name} conntrack table {pct:.1f}% full ({conntrack_entries}/{conntrack_max})",
                    "detail": "Approaching NAT connection-tracking exhaustion — new client flows will drop silently.",
                    "metadata": {"router": router_name, "site": site, "conntrack_pct": round(pct, 1)},
                }
            )

    if cpu_cores and len(cpu_cores) >= 2:
        peak = max(cpu_cores)
        avg = sum(cpu_cores) / len(cpu_cores)
        if peak >= 90.0 and avg <= 55.0:
            findings.append(
                {
                    "target": f"{site}/{router_name}/cpu",
                    "category": "mikrotik_rss_core_pinned",
                    "severity": "high",
                    "title": f"Single-core CPU pinning on {router_name} (peak {peak:.0f}% vs avg {avg:.0f}%)",
                    "detail": "Likely BNG/NAT elephant flow or RSS queue imbalance pinning one CPU core while total CPU looks healthy.",
                    "metadata": {"router": router_name, "site": site, "peak_cpu": peak, "avg_cpu": round(avg, 1)},
                }
            )

    if router_year is not None and router_year < 2024:
        findings.append(
            {
                "target": f"{site}/{router_name}/clock",
                "category": "clock_skew",
                "severity": "warning",
                "title": f"MikroTik {router_name} clock unset (year {router_year})",
                "detail": "Device NTP clock is not synced — breaks TLS validation, log correlation, and last-seen alerts.",
                "metadata": {"router": router_name, "site": site, "year": router_year},
            }
        )

    return findings


def ensure_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    if not (repo_dir / ".git").exists():
        subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.name", "OpsGuard"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.email", "opsguard@localhost"], cwd=repo_dir, check=True)


def commit_router_config(
    repo_dir: Path,
    router_name: str,
    site: str,
    raw_export: str,
    store: OpsStore | None = None,
) -> dict[str, Any]:
    """Sanitize, diff, commit to local Git, and flag security drift."""
    ensure_git_repo(repo_dir)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", router_name).strip("_") or "router"
    cfg_file = repo_dir / f"{safe_name}.rsc"

    normalized = sanitize_rsc(raw_export)
    previous = cfg_file.read_text(encoding="utf-8") if cfg_file.exists() else ""

    if previous == normalized:
        return {"router": router_name, "changed": False, "changed_lines": 0, "risk_flags": [], "diff": ""}

    diff_lines = list(
        difflib.unified_diff(
            previous.splitlines(),
            normalized.splitlines(),
            fromfile=f"a/{safe_name}.rsc",
            tofile=f"b/{safe_name}.rsc",
            lineterm="",
            n=2,
        )
    )
    diff_text = "\n".join(diff_lines)
    changed_lines = sum(
        1
        for line in diff_lines
        if (line.startswith("+") and not line.startswith("+++"))
        or (line.startswith("-") and not line.startswith("---"))
    )
    risk_flags = detect_security_risks(diff_text) if previous else []

    cfg_file.write_text(normalized, encoding="utf-8")
    subprocess.run(["git", "add", cfg_file.name], cwd=repo_dir, check=True)
    msg = f"Initial backup: {router_name}" if not previous else f"Drift on {router_name} ({changed_lines} lines)"
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=repo_dir, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=repo_dir, text=True).strip()

    if store is not None and previous:
        store.record_drift(
            router=router_name,
            site=site,
            commit_sha=sha,
            changed_lines=changed_lines,
            diff_text=diff_text,
            risk_flags=risk_flags,
        )

    return {
        "router": router_name,
        "site": site,
        "changed": bool(previous),
        "initial": not bool(previous),
        "commit_sha": sha,
        "changed_lines": changed_lines,
        "risk_flags": risk_flags,
        "diff": diff_text,
    }


def fetch_router_export(cfg: MikroTikRouterConfig, timeout: int = 20) -> str:
    """Fetch RouterOS configuration via v7 REST API or SSH `/export terse`."""
    if cfg.method == "rest":
        scheme = "https" if cfg.use_ssl else "http"
        url = f"{scheme}://{cfg.host}:{cfg.port}/rest/export"
        resp = requests.post(
            url,
            json={"terse": True},
            auth=(cfg.username, cfg.password),
            verify=cfg.verify_ssl,
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict) and "ret" in data:
            return str(data["ret"])
        return resp.text

    # SSH method (works on both RouterOS v6 and v7)
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"ConnectTimeout={timeout}",
        "-p",
        str(cfg.port),
    ]
    if cfg.ssh_key_path:
        cmd.extend(["-i", cfg.ssh_key_path])
    cmd.extend([f"{cfg.username}@{cfg.host}", "/export terse"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5, check=True)
    return proc.stdout


def poll_mikrotik_runtime_health(cfg: MikroTikRouterConfig, timeout: int = 12) -> list[dict[str, Any]]:
    """Best-effort live RouterOS v7 REST check for conntrack usage, per-core RSS pinning, and clock year."""
    if cfg.method != "rest":
        return []
    scheme = "https" if cfg.use_ssl else "http"
    base = f"{scheme}://{cfg.host}:{cfg.port}/rest"
    session = requests.Session()
    session.auth = (cfg.username, cfg.password)
    session.verify = cfg.verify_ssl

    ct_entries, ct_max = 0, 0
    cpu_cores: list[float] = []
    router_year: int | None = None

    try:
        r = session.get(f"{base}/ip/firewall/connection/tracking", timeout=timeout)
        if r.ok and isinstance(r.json(), dict):
            d = r.json()
            ct_entries = int(d.get("total-entries") or 0)
            ct_max = int(d.get("max-entries") or 0)
    except Exception:
        pass

    try:
        r = session.get(f"{base}/system/resource/cpu", timeout=timeout)
        if r.ok and isinstance(r.json(), list):
            cpu_cores = [float(item.get("load") or 0.0) for item in r.json() if isinstance(item, dict)]
    except Exception:
        pass

    try:
        r = session.get(f"{base}/system/clock", timeout=timeout)
        if r.ok and isinstance(r.json(), dict):
            date_str = str(r.json().get("date") or "")
            m = re.search(r"(19\d{2}|20\d{2})", date_str)
            if m:
                router_year = int(m.group(1))
    except Exception:
        pass

    return analyze_router_runtime_health(
        cfg.name,
        cfg.site,
        conntrack_entries=ct_entries,
        conntrack_max=ct_max,
        cpu_cores=cpu_cores or None,
        router_year=router_year,
    )
