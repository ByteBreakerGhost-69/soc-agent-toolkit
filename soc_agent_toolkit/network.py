"""The one switch that decides whether anything may leave this machine.

Every function that opens a connection calls ``check()`` first. In offline mode
that raises, wherever the call comes from, so a new code path cannot forget the
promise without a test noticing (tests/test_offline.py intercepts the sockets).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit

_offline: ContextVar[bool] = ContextVar("soc_agent_offline", default=False)


class OfflineError(RuntimeError):
    """A connection was attempted in offline mode."""


@contextmanager
def offline(enabled: bool = True) -> Iterator[None]:
    """Forbid connections to other machines inside the block. Nesting cannot lift it."""
    token = _offline.set(_offline.get() or enabled)
    try:
        yield
    finally:
        _offline.reset(token)


def is_offline() -> bool:
    return _offline.get()


def is_loopback(url: str | None) -> bool:
    host = urlsplit(url or "").hostname
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def check(url: str) -> None:
    """Raise OfflineError when offline mode forbids connecting to ``url``."""
    if is_offline() and not is_loopback(url):
        raise OfflineError(f"Offline mode: refused to connect to {urlsplit(url).hostname}")
