"""Multi-channel notification dispatcher (Telegram, Slack, Discord, generic webhook)."""

from __future__ import annotations

import logging
from typing import Any

import requests

from opsguard.config import NotifierConfig

logger = logging.getLogger("opsguard.notifier")

_SEV_ORDER = {"info": 1, "warning": 2, "high": 3, "critical": 4}


class Notifier:
    def __init__(self, cfg: NotifierConfig) -> None:
        self.cfg = cfg

    def should_send(self, severity: str) -> bool:
        min_rank = _SEV_ORDER.get(self.cfg.min_severity.lower(), 2)
        cur_rank = _SEV_ORDER.get(severity.lower(), 2)
        return cur_rank >= min_rank

    def send(self, title: str, body: str, severity: str = "warning") -> list[str]:
        """Deliver notification to all configured channels. Returns list of channels sent."""
        if not self.should_send(severity):
            return []

        sent: list[str] = []
        text = f"[{severity.upper()}] {title}\n{body}"

        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            try:
                url = f"https://api.telegram.org/bot{self.cfg.telegram_bot_token}/sendMessage"
                resp = requests.post(
                    url,
                    json={"chat_id": self.cfg.telegram_chat_id, "text": text[:4000]},
                    timeout=10,
                )
                resp.raise_for_status()
                sent.append("telegram")
            except Exception as exc:
                logger.warning("Telegram notify failed: %s", exc)

        if self.cfg.slack_webhook_url:
            try:
                resp = requests.post(self.cfg.slack_webhook_url, json={"text": text}, timeout=10)
                resp.raise_for_status()
                sent.append("slack")
            except Exception as exc:
                logger.warning("Slack notify failed: %s", exc)

        if self.cfg.discord_webhook_url:
            try:
                resp = requests.post(self.cfg.discord_webhook_url, json={"content": text[:1900]}, timeout=10)
                resp.raise_for_status()
                sent.append("discord")
            except Exception as exc:
                logger.warning("Discord notify failed: %s", exc)

        if self.cfg.generic_webhook_url:
            try:
                payload: dict[str, Any] = {"severity": severity, "title": title, "body": body}
                resp = requests.post(self.cfg.generic_webhook_url, json=payload, timeout=10)
                resp.raise_for_status()
                sent.append("webhook")
            except Exception as exc:
                logger.warning("Generic webhook notify failed: %s", exc)

        return sent
