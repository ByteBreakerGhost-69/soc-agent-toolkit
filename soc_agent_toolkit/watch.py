"""Follow a growing log file and report incidents as they develop."""

from __future__ import annotations

import os
import time
from collections import deque
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO

from . import config, correlate, enrichment, parser, pipeline, sigma, triage
from .logging_setup import get_logger
from .scoring import TIERS, at_least

logger = get_logger(__name__)

MAX_BUFFERED_ALERTS = 20_000
_READ_SIZE = 4 * 1024 * 1024


class FileFollower:
    """Read complete new lines from a file, surviving truncation and rotation."""

    def __init__(self, path: str, from_start: bool = False) -> None:
        self.path = path
        self._file: BinaryIO | None = open(path, "rb")  # noqa: SIM115 - stays open between polls
        self._partial = b""
        if not from_start:
            self._file.seek(0, os.SEEK_END)

    def _read(self) -> bytes:
        return self._file.read(_READ_SIZE) if self._file else b""

    def read_lines(self) -> list[str]:
        data = b""
        if self._file is not None:
            if os.fstat(self._file.fileno()).st_size < self._file.tell():  # truncated in place
                self._file.seek(0)
                self._partial = b""
            data = self._read()
        if not data:
            data = self._reopen_if_rotated()
        *lines, self._partial = (self._partial + data).split(b"\n")
        return [line.decode("utf-8", "replace") for line in lines if line.strip()]

    def _reopen_if_rotated(self) -> bytes:
        try:
            current = os.stat(self.path)
        except FileNotFoundError:
            return b""  # between "rename old" and "create new"
        if self._file is not None:
            opened = os.fstat(self._file.fileno())
            if (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino):
                return b""
            self._file.close()
        self._file = open(self.path, "rb")  # noqa: SIM115
        leftover, self._partial = self._partial, b""
        return (leftover + b"\n" if leftover else b"") + self._read()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


class Watcher:
    """Keep a sliding window of events and yield incidents that are new or got worse."""

    def __init__(
        self,
        rules: sigma.RuleSet | None = None,
        asset_criticality: dict[str, int] | None = None,
        min_tier: str = "P2",
        offline: bool = False,
        window_minutes: int | None = None,
    ) -> None:
        self._rules = rules
        self._assets = asset_criticality
        self._min_tier = min_tier
        self._offline = offline
        self._window = timedelta(minutes=window_minutes or config.CORRELATION_WINDOW_MINUTES)
        self._buffer: deque[tuple[datetime, dict[str, Any]]] = deque(maxlen=MAX_BUFFERED_ALERTS)
        # Per alert fingerprint: best tier and attack chains already reported.
        self._reported: dict[str, tuple[int, frozenset[str], datetime]] = {}
        self._sequence = 0
        self.events_seen = 0
        self.lines_skipped = 0

    def feed(self, lines: list[str], now: datetime | None = None) -> list[dict[str, Any]]:
        """Process new log lines; return the incidents worth telling somebody about."""
        now = now or datetime.now(timezone.utc)
        parsed = parser.parse_events("\n".join(lines))
        self.events_seen += len(parsed.alerts)
        self.lines_skipped += len(parsed.skipped)
        if not parsed.alerts:
            return []
        for alert in pipeline.prepare_alerts(parsed.alerts, self._rules):
            # Identical lines in different batches are different events.
            self._sequence += 1
            alert["id"] = f"{alert['id']}-{self._sequence}"
            self._buffer.append((now, alert))
        while self._buffer and now - self._buffer[0][0] > self._window:
            self._buffer.popleft()
        for key in [k for k, (_, _, at) in self._reported.items() if now - at > self._window]:
            del self._reported[key]

        alerts = triage.dedup_alerts([alert for _, alert in self._buffer])
        triage.detect_login_attacks(alerts)
        if not self._offline:
            alerts = enrichment.enrich_alerts(alerts)
        alerts = triage.triage_alerts(alerts, self._assets, dedup=False)
        return [i for i in correlate.correlate_alerts(alerts) if self._is_news(i, now)]

    def _is_news(self, incident: dict[str, Any], now: datetime) -> bool:
        if not at_least(incident["priority_tier"], self._min_tier):
            return False
        rank = TIERS.index(incident["priority_tier"])
        chains = frozenset(chain["name"] for chain in incident["attack_chains"])
        known = [self._reported[fp] for fp in incident["fingerprints"] if fp in self._reported]
        best = min((entry[0] for entry in known), default=len(TIERS))
        reported_chains = frozenset().union(*(entry[1] for entry in known))
        news = rank < best or bool(chains - reported_chains)
        if news or known:
            for fp in incident["fingerprints"]:
                self._reported[fp] = (min(rank, best), chains | reported_chains, now)
        return news


def follow(
    path: str,
    watcher: Watcher,
    interval: float = 2.0,
    from_start: bool = False,
    should_stop: Callable[[], bool] = lambda: False,
) -> Iterator[dict[str, Any]]:
    """Yield noteworthy incidents until ``should_stop`` returns True."""
    follower = FileFollower(path, from_start=from_start)
    try:
        while not should_stop():
            lines = follower.read_lines()
            if lines:
                yield from watcher.feed(lines)
            else:
                time.sleep(interval)
    finally:
        follower.close()
