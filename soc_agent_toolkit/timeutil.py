"""Turn the timestamp formats found in security logs into UTC."""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from dateutil import parser as dateutil_parser

_NUMERIC_RE = re.compile(r"^\d{9,19}(\.\d+)?$")
_YEAR_RE = re.compile(r"\b(19|20)\d{2}\b")


def _from_epoch(value: float) -> datetime | None:
    if not math.isfinite(value):
        return None
    # Seconds, milliseconds, microseconds or nanoseconds, told apart by size.
    while value > 1e11:
        value /= 1000
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse_timestamp(value: Any) -> datetime | None:
    """Best-effort conversion to an aware UTC datetime; None when unparseable.

    Timestamps without a zone are read as UTC. Syslog timestamps have no year:
    they get the most recent year that does not put them in the future.
    """
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        return _from_epoch(float(value)) if value > 1e8 else None
    else:
        text = str(value).strip()
        if _NUMERIC_RE.match(text):
            return _from_epoch(float(text))
        ms_date = re.match(r"^/Date\((\d+)\)/$", text)  # PowerShell ConvertTo-Json
        if ms_date:
            return _from_epoch(float(ms_date.group(1)))
        now = datetime.now(timezone.utc)
        text = text.replace(" @ ", " ")  # Kibana exports
        try:
            # ISO 8601, by far the most common; dateutil is 20 times slower.
            parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        except ValueError:
            try:
                parsed = dateutil_parser.parse(text, default=datetime(now.year, 1, 1))
            except (ValueError, OverflowError, TypeError):
                return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        if not _YEAR_RE.search(text) and parsed > now + timedelta(days=1):
            try:
                parsed = parsed.replace(year=parsed.year - 1)
            except ValueError:  # 29 February
                return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def to_iso(value: datetime | None) -> str | None:
    """Format as ISO 8601 UTC, for example 2025-01-01T10:00:00Z."""
    if value is None:
        return None
    timespec = "milliseconds" if value.microsecond else "seconds"
    return value.astimezone(timezone.utc).isoformat(timespec=timespec).replace("+00:00", "Z")


def normalize_timestamp(value: Any) -> str | None:
    return to_iso(parse_timestamp(value))


def now_iso() -> str:
    return to_iso(datetime.now(timezone.utc).replace(microsecond=0)) or ""
