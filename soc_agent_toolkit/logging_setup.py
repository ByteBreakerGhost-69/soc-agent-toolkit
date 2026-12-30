"""Logging helpers. Importing the package never configures the host application's logging."""

from __future__ import annotations

import logging
import os
import sys


def configure_logging(level: str | None = None) -> None:
    """Log to stderr. Used by the CLI only; the level falls back to $SOC_TOOLKIT_LOG_LEVEL."""
    name = (level or os.environ.get("SOC_TOOLKIT_LOG_LEVEL") or "WARNING").upper()
    logging.basicConfig(
        level=getattr(logging, name, logging.WARNING),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        stream=sys.stderr,
        force=True,
    )
    # These log full request URLs, which contain the indicators being checked.
    for noisy in ("httpx", "httpcore", "httpx2", "httpcore2", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
