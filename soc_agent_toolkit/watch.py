"""Follow a growing log file and report incidents as they develop."""

from __future__ import annotations

import json
import os
import sys
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO

from . import config, correlate, enrichment, network, parser, pipeline, sigma, triage
from .logging_setup import get_logger
from .scoring import TIERS, at_least

logger = get_logger(__name__)

MAX_BUFFERED_ALERTS = 20_000
_READ_SIZE = 4 * 1024 * 1024


def _open_log(path: str) -> BinaryIO:
    """Open for reading without stopping others from renaming or deleting the file."""
    if sys.platform != "win32":
        return open(path, "rb")
    # Windows locks an open file against rotation unless FILE_SHARE_DELETE is asked for.
    import _winapi
    import msvcrt

    share_all = 0x1 | 0x2 | 0x4  # read, write, delete
    handle = _winapi.CreateFile(path, _winapi.GENERIC_READ, share_all, 0, _winapi.OPEN_EXISTING, 0, 0)
    return open(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb")


class FileFollower:
    """Read complete new lines from a file, surviving truncation and rotation."""

    def __init__(self, path: str, from_start: bool = False, position: dict[str, int] | None = None) -> None:
        self.path = path
        self._file: BinaryIO | None = _open_log(path)  # stays open between polls
        self._partial = b""
        status = os.fstat(self._file.fileno())
        if position:
            # Another inode or a shorter file means it was rotated: everything in it is new.
            same = position.get("inode") == status.st_ino and position.get("offset", 0) <= status.st_size
            self._file.seek(position["offset"] if same else 0)
        elif not from_start:
            self._file.seek(0, os.SEEK_END)

    def position(self) -> dict[str, int]:
        """Start of the first line that was not returned yet."""
        if self._file is None:
            return {}
        return {"inode": os.fstat(self._file.fileno()).st_ino, "offset": self._file.tell() - len(self._partial)}

    def bytes_behind(self) -> int:
        return max(0, os.fstat(self._file.fileno()).st_size - self._file.tell()) if self._file else 0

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
        self._file = _open_log(self.path)
        leftover, self._partial = self._partial, b""
        return (leftover + b"\n" if leftover else b"") + self._read()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


@dataclass
class Metrics:
    """What monitoring did, and above all what it may have missed."""

    events: int = 0
    lines_skipped: int = 0  # could not be parsed
    batches: int = 0
    incidents_reported: int = 0
    dropped_from_window: int = 0  # left the buffer before their time, so correlation lost context
    buffered: int = 0
    buffer_capacity: int = 0
    bytes_behind: int = 0
    read_errors: int = 0
    last_batch_seconds: float = 0.0
    notifications_sent: int = 0
    notifications_pending: int = 0
    notifications_failed: int = 0

    def problems(self) -> list[str]:
        """Reasons why results may be incomplete."""
        found = []
        if self.dropped_from_window:
            found.append(f"{self.dropped_from_window} event(s) left the full buffer early; correlation may miss links")
        if self.lines_skipped:
            found.append(f"{self.lines_skipped} line(s) could not be parsed")
        if self.bytes_behind > _READ_SIZE:
            found.append(f"{self.bytes_behind // 1024} KiB of the log still to be read")
        if self.notifications_failed:
            found.append(f"{self.notifications_failed} notification(s) could not be delivered")
        if self.read_errors:
            found.append(f"{self.read_errors} error(s) while reading the file")
        return found

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "healthy": not self.problems(), "problems": self.problems()}


class Notifier:
    """Delivers incidents to a webhook and retries, so that a short outage loses nothing."""

    DELAYS = (5, 30, 120, 600)
    MAX_PENDING = 1000

    def __init__(self, send: Callable[[dict[str, Any]], bool], metrics: Metrics) -> None:
        self._send = send
        self._metrics = metrics
        self._queue: deque[tuple[float, int, dict[str, Any]]] = deque()

    def notify(self, incident: dict[str, Any]) -> None:
        self._attempt(incident, 0, time.monotonic())

    def retry_due(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        for _ in range(len(self._queue)):
            due, attempt, incident = self._queue.popleft()
            if due <= now:
                self._attempt(incident, attempt, now)
            else:
                self._queue.append((due, attempt, incident))
        self._metrics.notifications_pending = len(self._queue)

    def give_up(self) -> None:
        """Count what is still undelivered when monitoring ends."""
        self._metrics.notifications_failed += len(self._queue)
        self._queue.clear()
        self._metrics.notifications_pending = 0

    def _attempt(self, incident: dict[str, Any], attempt: int, now: float) -> None:
        if self._send(incident):
            self._metrics.notifications_sent += 1
        elif attempt < len(self.DELAYS) and len(self._queue) < self.MAX_PENDING:
            self._queue.append((now + self.DELAYS[attempt], attempt + 1, incident))
        else:
            self._metrics.notifications_failed += 1
        self._metrics.notifications_pending = len(self._queue)


class Watcher:
    """Keep a sliding window of events and return incidents that are new or got worse."""

    def __init__(
        self,
        rules: sigma.RuleSet | None = None,
        asset_criticality: dict[str, int] | None = None,
        min_tier: str = "P2",
        offline: bool = False,
        window_minutes: int | None = None,
        no_lookups: bool = False,
        capacity: int = MAX_BUFFERED_ALERTS,
    ) -> None:
        self._rules = rules
        self._assets = asset_criticality
        self._min_tier = min_tier
        self._offline = offline
        self._no_lookups = no_lookups or offline
        self._window = timedelta(minutes=window_minutes or config.CORRELATION_WINDOW_MINUTES)
        self._buffer: deque[tuple[datetime, dict[str, Any]]] = deque()
        self._capacity = capacity
        # Per alert fingerprint: best tier and attack chains already reported.
        self._reported: dict[str, tuple[int, frozenset[str], datetime]] = {}
        self._sequence = 0
        self.metrics = Metrics(buffer_capacity=capacity)

    def feed(self, lines: list[str], now: datetime | None = None) -> list[dict[str, Any]]:
        """Process new log lines; return the incidents worth telling somebody about."""
        with network.offline(self._offline):
            return self._feed(lines, now or datetime.now(timezone.utc))

    def _feed(self, lines: list[str], now: datetime) -> list[dict[str, Any]]:
        started = time.monotonic()
        parsed = parser.parse_events("\n".join(lines))
        self.metrics.batches += 1
        self.metrics.events += len(parsed.alerts)
        self.metrics.lines_skipped += len(parsed.skipped)
        if not parsed.alerts:
            return []
        for alert in pipeline.prepare_alerts(parsed.alerts, self._rules):
            # Identical lines in different batches are different events.
            self._sequence += 1
            alert["id"] = f"{alert['id']}-{self._sequence}"
            self._buffer.append((now, alert))
        while self._buffer and now - self._buffer[0][0] > self._window:
            self._buffer.popleft()

        alerts = triage.dedup_alerts([alert for _, alert in self._buffer])
        while len(self._buffer) > self._capacity:  # after the analysis, so a burst is seen in full once
            self._buffer.popleft()
            self.metrics.dropped_from_window += 1
        self.metrics.buffered = len(self._buffer)
        for key in [k for k, (_, _, at) in self._reported.items() if now - at > self._window]:
            del self._reported[key]

        triage.detect_login_attacks(alerts)
        if not self._no_lookups:
            alerts = enrichment.enrich_alerts(alerts)
        alerts = triage.triage_alerts(alerts, self._assets, dedup=False)
        news = [i for i in correlate.correlate_alerts(alerts) if self._is_news(i, now)]
        self.metrics.incidents_reported += len(news)
        self.metrics.last_batch_seconds = round(time.monotonic() - started, 3)
        return news

    def _is_news(self, incident: dict[str, Any], now: datetime) -> bool:
        if not at_least(incident["priority_tier"], self._min_tier):
            return False
        rank = TIERS.index(incident["priority_tier"])
        chains = frozenset(chain["name"] for chain in incident["attack_chains"] if chain["confirmed"])
        known = [self._reported[fp] for fp in incident["fingerprints"] if fp in self._reported]
        best = min((entry[0] for entry in known), default=len(TIERS))
        reported_chains = frozenset().union(*(entry[1] for entry in known))
        news = rank < best or bool(chains - reported_chains)
        if news or known:
            for fp in incident["fingerprints"]:
                self._reported[fp] = (min(rank, best), chains | reported_chains, now)
        return news

    # --- State across restarts ---

    def state(self) -> dict[str, Any]:
        return {
            "reported": {fp: [rank, sorted(chains), at.isoformat()] for fp, (rank, chains, at) in self._reported.items()}
        }

    def restore(self, state: dict[str, Any]) -> None:
        for fp, (rank, chains, at) in (state.get("reported") or {}).items():
            self._reported[fp] = (int(rank), frozenset(chains), datetime.fromisoformat(at))


def load_state(path: str) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring the unreadable state file: %s", type(exc).__name__)
        return {}


def save_state(path: str, state: dict[str, Any]) -> None:
    temporary = f"{path}.tmp"
    with os.fdopen(os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(temporary, path)


def follow(
    path: str,
    watcher: Watcher,
    interval: float = 2.0,
    from_start: bool = False,
    should_stop: Callable[[], bool] = lambda: False,
    state_path: str | None = None,
    on_cycle: Callable[[], None] = lambda: None,
) -> Iterator[dict[str, Any]]:
    """Yield noteworthy incidents until ``should_stop`` returns True.

    With ``state_path``, a restart continues where the last run stopped and does
    not report the same incidents again. Events read before the restart are no
    longer in the window.
    """
    state = load_state(state_path) if state_path else {}
    watcher.restore(state)
    follower = FileFollower(path, from_start=from_start, position=state.get("position"))
    try:
        while not should_stop():
            try:
                lines = follower.read_lines()
            except OSError as exc:  # a network share can disappear for a while
                watcher.metrics.read_errors += 1
                logger.warning("Cannot read %s: %s", path, type(exc).__name__)
                lines = []
            watcher.metrics.bytes_behind = follower.bytes_behind()
            if lines:
                yield from watcher.feed(lines)
                if state_path:  # only after the incidents were handed over
                    save_state(state_path, {"position": follower.position(), **watcher.state()})
            else:
                time.sleep(interval)
            on_cycle()
    finally:
        follower.close()
