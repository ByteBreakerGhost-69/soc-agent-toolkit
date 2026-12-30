"""Replace identifying data with stable placeholders before text goes to an AI provider.

Hosts, accounts, internal addresses, e-mail addresses and secrets on command
lines never leave in clear text. Placeholders are consistent (HOST_1 is always
the same machine), so the model can still reason about them, and they are
translated back in its answers and tool calls.

This works on what the analysis knows and on patterns. It lowers the exposure;
it cannot promise that free text holds nothing sensitive.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from .iocs import is_internal_domain, is_ip, is_private_ip

SECRET = "[SECRET REMOVED]"  # noqa: S105 - a placeholder
_SECRET_RES = (
    re.compile(r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|access[-_]?key)(\"?\s*[=:]\s*\"?)[^\s\"',;&]+"),
    re.compile(r"(?i)(?<!\S)([-/](?:p|pw|pass|password|token)(?:\s+|:))(?![-/])()[^\s\"']+"),
    re.compile(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(://[^/\s:@]+)(:)[^/\s:@]+(?=@)"),
    re.compile(r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+)(\s+)(?![/])\S+"),
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_PLACEHOLDER_RE = re.compile(r"\b(?:HOST|USER|INTERNAL_IP|EMAIL)_\d+\b")
# Replacing these would garble the text and protects nobody.
_COMMON = {
    "system", "root", "admin", "administrator", "guest", "local", "localhost", "unknown", "service", "network",
    "user", "users", "host", "server", "test", "none", "null", "default", "security", "windows", "linux",
}  # fmt: skip


class Redactor:
    def __init__(self, result: dict[str, Any], enabled: bool = True) -> None:
        self.enabled = enabled
        self._forward: dict[str, str] = {}
        self._back: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        for alert in result["alerts"] if enabled else ():
            for key in ("host", "src_host", "dest_host"):
                self._learn_host(alert.get(key))
            for user in [alert.get("user"), *(alert.get("users") or [])]:
                self._learn_user(user)
            for domain in (alert.get("iocs") or {}).get("domains", []):
                if is_internal_domain(domain):
                    self._learn_host(domain)
        names = sorted(self._forward, key=len, reverse=True)
        self._names = (
            re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])", re.IGNORECASE)
            if names
            else None
        )

    def _placeholder(self, kind: str, value: str) -> str:
        known = self._forward.get(value.lower())
        if known:
            return known
        self._counts[kind] = self._counts.get(kind, 0) + 1
        placeholder = f"{kind}_{self._counts[kind]}"
        self._forward[value.lower()] = placeholder
        self._back[placeholder] = value
        return placeholder

    def _learn_host(self, name: Any) -> None:
        name = str(name or "")
        if len(name) < 3 or is_ip(name) or name.lower() in _COMMON:
            return
        self._placeholder("HOST", name)
        short = name.split(".")[0]
        if len(short) >= 3 and short.lower() not in _COMMON:
            self._placeholder("HOST", short)

    def _learn_user(self, name: Any) -> None:
        name = str(name or "")
        bare = re.split(r"\\", name)[-1].split("@")[0]
        if len(bare) < 3 or bare.lower() in _COMMON:
            return
        if name != bare:
            self._placeholder("USER", name)
        self._placeholder("USER", bare)

    def hide(self, text: str) -> str:
        if not self.enabled:
            return text
        for pattern in _SECRET_RES:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}{SECRET}", text)
        text = _AWS_KEY_RE.sub(SECRET, text)
        # JSON doubles the backslash of CORP\ann; match both spellings.
        if self._names:
            text = self._names.sub(lambda m: self._forward[m.group(0).lower()], text)
        text = _EMAIL_RE.sub(lambda m: self._placeholder("EMAIL", m.group(0)), text)
        return _IPV4_RE.sub(
            lambda m: self._placeholder("INTERNAL_IP", m.group(0)) if is_private_ip(m.group(0)) else m.group(0), text
        )

    def hide_data(self, value: Any) -> Any:
        """Redact every string inside JSON-like data, keys excepted."""
        if isinstance(value, str):
            return self.hide(value)
        if isinstance(value, dict):
            return {k: self.hide_data(v) for k, v in value.items()}
        return [self.hide_data(v) for v in value] if isinstance(value, (list, tuple)) else value

    def show(self, text: str) -> str:
        """Put the real values back into an answer."""
        return _PLACEHOLDER_RE.sub(lambda m: self._back.get(m.group(0), m.group(0)), text)

    def show_arguments(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return {k: self.show(v) if isinstance(v, str) else v for k, v in arguments.items()}

    def summary(self) -> str:
        labels = {"HOST": "host names", "USER": "account names", "INTERNAL_IP": "internal addresses", "EMAIL": "e-mails"}
        parts: Iterable[str] = (f"{count} {labels[kind]}" for kind, count in self._counts.items())
        return ", ".join(parts) or "nothing"
