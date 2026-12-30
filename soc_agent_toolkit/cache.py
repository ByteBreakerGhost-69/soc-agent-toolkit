"""TTL cache for threat-intelligence lookups.

The default backend is a small SQLite file, so repeated runs do not spend API
quota on IOCs that were just checked. ``SOC_CACHE_BACKEND=memory`` keeps
everything in the process; ``SOC_REDIS_URL`` shares the cache between machines.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Protocol

from . import config
from .logging_setup import get_logger

logger = get_logger(__name__)


class TTLCache(Protocol):
    def get(self, key: str) -> Any | None: ...
    def set(self, key: str, value: Any, ttl_seconds: int) -> None: ...
    def clear(self) -> None: ...


class InMemoryTTLCache:
    def __init__(self) -> None:
        self._store: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        if time.time() >= entry[0]:
            self._store.pop(key, None)
            return None
        return entry[1]

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        self._store[key] = (time.time() + ttl_seconds, value)

    def clear(self) -> None:
        self._store.clear()


class SQLiteTTLCache:
    def __init__(self, path: str) -> None:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, timeout=5, check_same_thread=False)
        with self._lock, self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, expires REAL, value TEXT)")
            self._db.execute("DELETE FROM cache WHERE expires < ?", (time.time(),))

    def get(self, key: str) -> Any | None:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM cache WHERE key = ? AND expires > ?", (key, time.time())
            ).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        try:
            with self._lock, self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                    (key, time.time() + ttl_seconds, json.dumps(value, default=str)),
                )
        except sqlite3.Error as exc:  # a full disk must not stop triage
            logger.warning("Could not write the enrichment cache: %s", exc)

    def clear(self) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM cache")


class RedisTTLCache:
    _PREFIX = "soc-agent:"

    def __init__(self, url: str) -> None:
        import redis  # type: ignore[import-not-found]  # optional dependency: pip install "soc-agent-toolkit[redis]"

        self._client = redis.Redis.from_url(url)
        self._client.ping()

    def get(self, key: str) -> Any | None:
        raw = self._client.get(self._PREFIX + key)
        return json.loads(raw) if raw else None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        self._client.set(self._PREFIX + key, json.dumps(value, default=str), ex=ttl_seconds)

    def clear(self) -> None:
        for key in self._client.scan_iter(self._PREFIX + "*"):
            self._client.delete(key)


_CACHE_INSTANCE: TTLCache | None = None


def get_cache() -> TTLCache:
    """The process-wide cache; falls back to memory when the backend is unavailable."""
    global _CACHE_INSTANCE
    if _CACHE_INSTANCE is None:
        _CACHE_INSTANCE = _open_cache()
    return _CACHE_INSTANCE


def _open_cache() -> TTLCache:
    try:
        if config.REDIS_URL:
            return RedisTTLCache(config.REDIS_URL)
        if config.CACHE_BACKEND == "sqlite":
            return SQLiteTTLCache(config.ENRICHMENT_CACHE_PATH)
    except Exception as exc:  # noqa: BLE001 - any backend failure means "use memory"
        # The Redis URL can hold a password, so only the error type is logged.
        logger.warning("Cache backend unavailable (%s), using memory", type(exc).__name__)
    return InMemoryTTLCache()
