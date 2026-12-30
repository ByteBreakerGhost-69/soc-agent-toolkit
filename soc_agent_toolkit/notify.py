"""Send incident notifications to a webhook (Slack, Discord, Microsoft Teams or plain JSON)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

import requests

from . import config, network
from .iocs import defang
from .logging_setup import get_logger

logger = get_logger(__name__)


class WebhookError(ValueError):
    """The webhook URL cannot be used."""


def detect_style(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if host == "hooks.slack.com":
        return "slack"
    if host in ("discord.com", "discordapp.com"):
        return "discord"
    if host.endswith((".webhook.office.com", ".logic.azure.com", ".powerplatform.com")):
        return "teams"
    return "json"


def validate_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1"):
        raise WebhookError("The webhook URL must use https")
    if not parts.hostname:
        raise WebhookError("The webhook URL has no host")


def _plain(text: str) -> str:
    """Neutralize mentions, links and formatting that could be planted in a log."""
    text = re.sub(r"[<>`*_~\[\]|]", " ", text).replace("@", "@\u200b")
    return re.sub(r"https?://", "hxxp://", re.sub(r"\s+", " ", text), flags=re.IGNORECASE).strip()


def _message(incident: dict[str, Any]) -> str:
    entities = incident["entities"]
    lines = [f"[{incident['priority_tier']} {incident['priority_score']}/100] {_plain(incident['title'])}"]
    if incident["techniques"]:
        lines.append("ATT&CK: " + ", ".join(f"{t['technique_id']} {t['technique']}" for t in incident["techniques"][:4]))
    if entities["hosts"]:
        lines.append("Hosts: " + _plain(", ".join(entities["hosts"][:5])))
    if entities["external_ips"]:
        # Defanged after _plain, which would strip the brackets.
        lines.append("External: " + ", ".join(defang(_plain(ip)) for ip in entities["external_ips"][:5]))
    lines.append("Next: " + incident["recommended_actions"][0])
    lines.append(incident["id"])
    return "\n".join(lines)


def build_payload(incident: dict[str, Any], style: str) -> dict[str, Any]:
    text = _message(incident)
    if style == "slack":
        return {"text": text.replace("&", "&amp;")}
    if style == "discord":
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    if style == "teams":
        blocks = [{"type": "TextBlock", "text": line, "wrap": True} for line in text.splitlines()]
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                "version": "1.4", "body": blocks}  # fmt: skip
        return {
            "type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}],
        }
    return {"text": text, "incident": incident}


def send(url: str, incident: dict[str, Any], style: str | None = None) -> bool:
    """Deliver one notification. The URL is a secret, so errors never include it."""
    validate_url(url)
    network.check(url)
    try:
        response = requests.post(
            url,
            json=build_payload(incident, style or detect_style(url)),
            timeout=config.HTTP_TIMEOUT_SECONDS,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        logger.error("Webhook delivery failed: %s", type(exc).__name__)
        return False
    if response.status_code >= 300:
        logger.error("Webhook delivery failed: HTTP %s", response.status_code)
        return False
    return True
