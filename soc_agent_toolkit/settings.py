"""Saved choices and API keys: ~/.config/soc-agent-toolkit/config.json, readable by its owner only.

Environment variables always win over the file, so CI and containers need no file.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .logging_setup import get_logger

logger = get_logger(__name__)

# Service -> environment variable.
KEY_VARS = {
    "claude": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "custom": "SOC_AI_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "otx": "OTX_API_KEY",
}


def path() -> Path:
    override = os.environ.get("SOC_CONFIG_FILE")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "soc-agent-toolkit" / "config.json"


def load() -> dict[str, Any]:
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring unreadable settings file %s: %s", path(), type(exc).__name__)
        return {}


def save(data: dict[str, Any]) -> None:
    """Replace the file atomically. mkstemp creates it with mode 0600."""
    target = path()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".config-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(temporary, target)
    except BaseException:
        os.unlink(temporary)
        raise


def update(**values: Any) -> None:
    """Set top-level settings; None removes one."""
    data = load()
    for name, value in values.items():
        if value is None:
            data.pop(name, None)
        else:
            data[name] = value
    save(data)


def _section(name: str) -> dict[str, str]:
    value = load().get(name)
    return dict(value) if isinstance(value, dict) else {}


def api_key(service: str) -> str | None:
    return os.environ.get(KEY_VARS[service]) or _section("keys").get(service) or None


def key_source(service: str) -> str | None:
    """Where the key comes from: "environment", "saved" or None."""
    if os.environ.get(KEY_VARS[service]):
        return "environment"
    return "saved" if _section("keys").get(service) else None


def set_key(service: str, value: str | None) -> None:
    keys = _section("keys")
    if value:
        keys[service] = value.strip()
    else:
        keys.pop(service, None)
    update(keys=keys)


def model_for(provider: str) -> str | None:
    return _section("models").get(provider)


def choose_model(provider: str, model: str | None, base_url: str | None = None) -> None:
    """Make a provider (and optionally one of its models) the default."""
    models, urls = _section("models"), _section("base_urls")
    if model:
        models[provider] = model
    if base_url:
        urls[provider] = base_url
    update(provider=provider, models=models, base_urls=urls)


def base_url_for(provider: str) -> str | None:
    return _section("base_urls").get(provider)


def mask(value: str) -> str:
    return f"{value[:3]}…{value[-4:]}" if len(value) >= 16 else "…"
