"""Persistent incident tracking in a local SQLite database.

Saving an analysis opens a case per incident. When the same activity shows up
again, the open case is updated instead of duplicated; when it was closed
before, a new case is opened that points at the earlier one and its verdict.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from . import config
from .scoring import TIERS, at_least
from .timeutil import now_iso

STATUSES = ("open", "investigating", "contained", "closed")
VERDICTS = ("true_positive", "false_positive", "benign")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    tier TEXT NOT NULL,
    score INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    verdict TEXT,
    assignee TEXT,
    previous_case INTEGER REFERENCES cases(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    incident TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_fingerprints (
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    PRIMARY KEY (case_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_fingerprint ON case_fingerprints(fingerprint);
CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL
);
"""


class CaseError(ValueError):
    """Invalid case operation; the message is meant for the user."""


class CaseStore:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or config.CASES_DB_PATH
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Cases hold raw evidence: create the file readable by its owner only.
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(self.path, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        with self._db:
            self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> CaseStore:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _log(self, case_id: int, kind: str, text: str) -> None:
        self._db.execute(
            "INSERT INTO case_events (case_id, at, kind, text) VALUES (?, ?, ?, ?)", (case_id, now_iso(), kind, text)
        )

    def _find_related(self, fingerprints: list[str], closed: bool) -> sqlite3.Row | None:
        marks = ",".join("?" * len(fingerprints))
        comparison = "=" if closed else "!="
        return self._db.execute(
            f"SELECT c.* FROM cases c JOIN case_fingerprints f ON f.case_id = c.id "  # noqa: S608  # nosec B608
            f"WHERE f.fingerprint IN ({marks}) AND c.status {comparison} 'closed' "
            f"GROUP BY c.id ORDER BY COUNT(*) DESC, c.id DESC LIMIT 1",
            fingerprints,
        ).fetchone()

    def save_result(self, result: dict[str, Any], min_tier: str = "P2") -> list[dict[str, Any]]:
        """Open or update a case for every incident at least as urgent as ``min_tier``."""
        saved = []
        for incident in result["incidents"]:
            if at_least(incident["priority_tier"], min_tier):
                saved.append(self.save_incident(incident))
        return saved

    def save_incident(self, incident: dict[str, Any]) -> dict[str, Any]:
        now = now_iso()
        fingerprints = incident["fingerprints"][:500]
        with self._db:
            existing = self._find_related(fingerprints, closed=False)
            if existing:
                case_id, action = existing["id"], "updated"
                more_urgent = incident["priority_score"] >= existing["score"]
                seen_already = json.loads(existing["incident"])["id"] == incident["id"]
                if more_urgent:
                    self._db.execute(
                        "UPDATE cases SET title = ?, tier = ?, score = ?, incident = ?, updated_at = ? WHERE id = ?",
                        (
                            incident["title"], incident["priority_tier"], incident["priority_score"],
                            json.dumps(incident, ensure_ascii=False), now, case_id,
                        ),
                    )  # fmt: skip
                if not seen_already:
                    self._log(case_id, "recurrence", f"Seen again as {incident['id']}: {incident['title']}")
                    self._db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
            else:
                previous = self._find_related(fingerprints, closed=True)
                cursor = self._db.execute(
                    "INSERT INTO cases (title, tier, score, previous_case, created_at, updated_at, incident) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        incident["title"], incident["priority_tier"], incident["priority_score"],
                        previous["id"] if previous else None, now, now, json.dumps(incident, ensure_ascii=False),
                    ),
                )  # fmt: skip
                case_id, action = int(cursor.lastrowid or 0), "opened"
                self._log(case_id, "opened", f"Opened from {incident['id']}")
                if previous:
                    verdict = previous["verdict"] or "no verdict"
                    self._log(case_id, "related", f"Same activity as closed case #{previous['id']} ({verdict})")
            self._db.executemany(
                "INSERT OR IGNORE INTO case_fingerprints VALUES (?, ?)", [(case_id, fp) for fp in fingerprints]
            )
        return {**self.get(case_id), "action": action}

    def list(self, status: str | None = None, min_tier: str = "P4") -> list[dict[str, Any]]:
        """Cases, most urgent first; without a status, everything that is not closed."""
        if status == "all":
            rows = self._db.execute("SELECT * FROM cases").fetchall()
        elif status:
            rows = self._db.execute("SELECT * FROM cases WHERE status = ?", (status,)).fetchall()
        else:
            rows = self._db.execute("SELECT * FROM cases WHERE status != 'closed'").fetchall()
        cases = [self._summary(row) for row in rows if at_least(row["tier"], min_tier)]
        return sorted(cases, key=lambda c: (TIERS.index(c["tier"]), -c["score"], c["id"]))

    @staticmethod
    def _summary(row: sqlite3.Row) -> dict[str, Any]:
        return {key: row[key] for key in row.keys() if key != "incident"}  # noqa: SIM118 - sqlite3.Row iterates values

    def get(self, case_id: int) -> dict[str, Any]:
        row = self._db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseError(f"There is no case #{case_id}")
        events = self._db.execute("SELECT at, kind, text FROM case_events WHERE case_id = ? ORDER BY id", (case_id,))
        return {**self._summary(row), "incident": json.loads(row["incident"]), "events": [dict(e) for e in events]}

    def update(
        self,
        case_id: int,
        status: str | None = None,
        verdict: str | None = None,
        assignee: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        case = self.get(case_id)
        if status and status not in STATUSES:
            raise CaseError(f"Status must be one of: {', '.join(STATUSES)}")
        if verdict and verdict not in VERDICTS:
            raise CaseError(f"Verdict must be one of: {', '.join(VERDICTS)}")
        if status == "closed" and not (verdict or case["verdict"]):
            raise CaseError(f"Closing a case needs a verdict: {', '.join(VERDICTS)}")
        with self._db:
            for column, value in (("status", status), ("verdict", verdict), ("assignee", assignee)):
                if value and value != case[column]:
                    self._db.execute(f"UPDATE cases SET {column} = ? WHERE id = ?", (value, case_id))  # noqa: S608  # nosec B608
                    self._log(case_id, column, f"{column}: {case[column] or 'none'} -> {value}")
            if note:
                self._log(case_id, "note", note)
            self._db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))
        return self.get(case_id)
