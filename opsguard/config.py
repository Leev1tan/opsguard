"""Configuration loader for OpsGuard with ${ENV_VAR} expansion."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def _repl(match: re.Match[str]) -> str:
            var = match.group(1)
            default = match.group(2)
            env_val = os.getenv(var)
            if env_val is not None:
                return env_val
            return default if default is not None else ""
        return _ENV_RE.sub(_repl, value)
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


@dataclass
class ProxmoxNodeConfig:
    name: str
    url: str
    token_id: str
    token_secret: str
    verify_ssl: bool = False
    max_backup_age_hours: int = 26
    size_drop_alert_pct: float = 40.0
    exclude_vmids: list[str] = field(default_factory=list)


@dataclass
class PbsConfig:
    name: str
    url: str
    token_id: str
    token_secret: str
    datastores: list[str] = field(default_factory=list)
    verify_ssl: bool = False
    max_usage_pct: float = 85.0
    max_unverified_hours: int = 168


@dataclass
class MikroTikRouterConfig:
    name: str
    host: str
    method: str = "rest"  # "rest" (RouterOS v7) or "ssh" (v6/v7)
    username: str = "opsguard-ro"
    password: str = ""
    ssh_key_path: str = ""
    port: int = 443
    use_ssl: bool = True
    verify_ssl: bool = False
    site: str = "default"


@dataclass
class TopologyNode:
    host: str
    site: str = "default"
    role: str = "workload"  # gateway, switch, hypervisor, workload
    parent: str = ""


@dataclass
class HeartbeatConfig:
    name: str
    max_age_minutes: int = 60
    severity: str = "high"  # warning, high, critical
    description: str = ""


@dataclass
class NotifierConfig:
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    slack_webhook_url: str = ""
    discord_webhook_url: str = ""
    generic_webhook_url: str = ""
    min_severity: str = "warning"  # info, warning, high, critical


@dataclass
class OpsGuardConfig:
    client_name: str = "Default MSP Fleet"
    data_dir: str = "./data"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8090
    webhook_secret: str = ""
    poll_interval_seconds: int = 300
    storm_window_seconds: int = 20
    proxmox_clusters: list[ProxmoxNodeConfig] = field(default_factory=list)
    pbs_servers: list[PbsConfig] = field(default_factory=list)
    mikrotik_routers: list[MikroTikRouterConfig] = field(default_factory=list)
    topology: list[TopologyNode] = field(default_factory=list)
    heartbeats: list[HeartbeatConfig] = field(default_factory=list)
    notifier: NotifierConfig = field(default_factory=NotifierConfig)


def load_config(path: str | Path) -> OpsGuardConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    data = _expand_env(raw)

    server = data.get("server", {})
    proxmox_list = [
        ProxmoxNodeConfig(
            name=item["name"],
            url=item["url"].rstrip("/"),
            token_id=item.get("token_id", ""),
            token_secret=item.get("token_secret", ""),
            verify_ssl=bool(item.get("verify_ssl", False)),
            max_backup_age_hours=int(item.get("max_backup_age_hours", 26)),
            size_drop_alert_pct=float(item.get("size_drop_alert_pct", 40.0)),
            exclude_vmids=[str(v) for v in item.get("exclude_vmids", [])],
        )
        for item in data.get("proxmox", [])
    ]
    pbs_list = [
        PbsConfig(
            name=item["name"],
            url=item["url"].rstrip("/"),
            token_id=item.get("token_id", ""),
            token_secret=item.get("token_secret", ""),
            datastores=list(item.get("datastores", [])),
            verify_ssl=bool(item.get("verify_ssl", False)),
            max_usage_pct=float(item.get("max_usage_pct", 85.0)),
            max_unverified_hours=int(item.get("max_unverified_hours", 168)),
        )
        for item in data.get("pbs", [])
    ]
    mikrotik_list = [
        MikroTikRouterConfig(
            name=item["name"],
            host=item["host"],
            method=str(item.get("method", "rest")).lower(),
            username=item.get("username", "opsguard-ro"),
            password=item.get("password", ""),
            ssh_key_path=item.get("ssh_key_path", ""),
            port=int(item.get("port", 443 if str(item.get("method", "rest")).lower() == "rest" else 22)),
            use_ssl=bool(item.get("use_ssl", True)),
            verify_ssl=bool(item.get("verify_ssl", False)),
            site=item.get("site", "default"),
        )
        for item in data.get("mikrotik", [])
    ]
    topo_list = [
        TopologyNode(
            host=item["host"],
            site=item.get("site", "default"),
            role=str(item.get("role", "workload")).lower(),
            parent=item.get("parent", ""),
        )
        for item in data.get("topology", [])
    ]
    hb_list = [
        HeartbeatConfig(
            name=item["name"],
            max_age_minutes=int(item.get("max_age_minutes", 60)),
            severity=str(item.get("severity", "high")).lower(),
            description=str(item.get("description", "")),
        )
        for item in data.get("heartbeats", [])
    ]
    notif_raw = data.get("notifier", {})
    notifier = NotifierConfig(
        telegram_bot_token=notif_raw.get("telegram_bot_token", ""),
        telegram_chat_id=str(notif_raw.get("telegram_chat_id", "")),
        slack_webhook_url=notif_raw.get("slack_webhook_url", ""),
        discord_webhook_url=notif_raw.get("discord_webhook_url", ""),
        generic_webhook_url=notif_raw.get("generic_webhook_url", ""),
        min_severity=str(notif_raw.get("min_severity", "warning")).lower(),
    )

    return OpsGuardConfig(
        client_name=data.get("client_name", "Default MSP Fleet"),
        data_dir=str(data.get("data_dir", "./data")),
        bind_host=str(server.get("host", "127.0.0.1")),
        bind_port=int(server.get("port", 8090)),
        webhook_secret=str(server.get("webhook_secret", "")),
        poll_interval_seconds=int(data.get("poll_interval_seconds", 300)),
        storm_window_seconds=int(data.get("storm_window_seconds", 20)),
        proxmox_clusters=proxmox_list,
        pbs_servers=pbs_list,
        mikrotik_routers=mikrotik_list,
        topology=topo_list,
        heartbeats=hb_list,
        notifier=notifier,
    )
