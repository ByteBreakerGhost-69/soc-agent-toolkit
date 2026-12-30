"""Persistent incident tracking in a local SQLite database.

Saving an analysis opens a case per incident. When the same activity shows up
again, the open case is updated instead of duplicated; when it was closed
before, a new case is opened that points at the earlier one and its verdict.
Sharing a single alert is not enough: at least half of the smaller side's
fingerprints have to match, otherwise the cases are only linked.

Every change is an entry in a history that the database refuses to change or
delete, and that is chained by hashes. ``verify()`` finds entries that were
altered with other tools, and case fields that do not follow from the history.
That makes tampering evident, not impossible: somebody who can write the file
can also rebuild it completely.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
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
    text TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    data TEXT,
    hash TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS case_events_no_update BEFORE UPDATE ON case_events
BEGIN SELECT RAISE(ABORT, 'case history cannot be changed'); END;
CREATE TRIGGER IF NOT EXISTS case_events_no_delete BEFORE DELETE ON case_events
BEGIN SELECT RAISE(ABORT, 'case history cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS cases_no_delete BEFORE DELETE ON cases
BEGIN SELECT RAISE(ABORT, 'cases cannot be deleted, close them instead'); END;
"""
_TRACKED = ("title", "tier", "score", "status", "verdict", "assignee")
MIN_OVERLAP = 0.5
Problems = list[str]


def _event_hash(previous: str, case_id: int, at: str, kind: str, text: str, actor: str, data: str | None) -> str:
    content = json.dumps([previous, case_id, at, kind, text, actor, data], ensure_ascii=False)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _actor() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "unknown"


class CaseError(ValueError):
    """Invalid case operation; the message is meant for the user."""


class CaseStore:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or config.CASES_DB_PATH
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Cases hold raw evidence: create the file readable by its owner only.
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        # Transactions are explicit: BEGIN IMMEDIATE makes "look for a case, then
        # create it" one step, even when two analyses are saved at the same time.
        self._db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._prepare()

    def _prepare(self) -> None:
        with self._transaction():
            known = {row["name"] for row in self._db.execute("PRAGMA table_info(case_events)")}
            for name, definition in (("actor", "TEXT NOT NULL DEFAULT ''"), ("data", "TEXT"), ("hash", "TEXT NOT NULL DEFAULT ''")):
                if known and name not in known:  # created by an earlier version
                    self._db.execute(f"ALTER TABLE case_events ADD COLUMN {name} {definition}")
            statement = ""
            for line in _SCHEMA.splitlines():
                statement += line + "\n"
                if sqlite3.complete_statement(statement):
                    self._db.execute(statement)
                    statement = ""

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> CaseStore:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _log(self, case_id: int, kind: str, text: str, data: dict[str, Any] | None = None) -> None:
        last = self._db.execute("SELECT hash FROM case_events ORDER BY id DESC LIMIT 1").fetchone()
        at, actor = now_iso(), _actor()
        encoded = json.dumps(data, ensure_ascii=False, sort_keys=True) if data is not None else None
        digest = _event_hash(last["hash"] if last else "", case_id, at, kind, text, actor, encoded)
        self._db.execute(
            "INSERT INTO case_events (case_id, at, kind, text, actor, data, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (case_id, at, kind, text, actor, encoded, digest),
        )

    def _set(self, case_id: int, changes: dict[str, Any]) -> None:
        """Change tracked fields together with their history entry."""
        row = self._db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        for column, value in changes.items():
            if column in _TRACKED and value != row[column]:
                self._db.execute(f"UPDATE cases SET {column} = ? WHERE id = ?", (value, case_id))  # noqa: S608  # nosec B608
                before = "none" if row[column] is None else row[column]
                self._log(case_id, column, f"{column}: {before} -> {value}", {"field": column, "old": row[column], "new": value})
        self._db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))

    def _find_related(self, fingerprints: list[str], closed: bool) -> tuple[sqlite3.Row | None, float]:
        """The case that shares most fingerprints, and which part of the smaller set they are."""
        marks = ",".join("?" * len(fingerprints))
        comparison = "=" if closed else "!="
        rows = self._db.execute(
            f"SELECT c.*, COUNT(*) AS shared, "  # noqa: S608  # nosec B608
            f"(SELECT COUNT(*) FROM case_fingerprints t WHERE t.case_id = c.id) AS total "
            f"FROM cases c JOIN case_fingerprints f ON f.case_id = c.id "
            f"WHERE f.fingerprint IN ({marks}) AND c.status {comparison} 'closed' GROUP BY c.id",
            fingerprints,
        ).fetchall()
        if not rows:
            return None, 0.0
        best = max(rows, key=lambda r: (r["shared"] / min(r["total"], len(fingerprints)), r["shared"], r["id"]))
        return best, best["shared"] / min(best["total"], len(fingerprints))

    def save_result(self, result: dict[str, Any], min_tier: str = "P2") -> list[dict[str, Any]]:
        """Open or update a case for every incident at least as urgent as ``min_tier``."""
        saved = []
        for incident in result["incidents"]:
            if at_least(incident["priority_tier"], min_tier):
                saved.append(self.save_incident(incident))
        return saved

    def save_incident(self, incident: dict[str, Any]) -> dict[str, Any]:
        fingerprints = list(dict.fromkeys(incident["fingerprints"]))[:500]
        encoded = json.dumps(incident, ensure_ascii=False)
        with self._transaction():
            existing, overlap = self._find_related(fingerprints, closed=False)
            if existing is not None and overlap >= MIN_OVERLAP:
                case_id, action = int(existing["id"]), "updated"
                if json.loads(existing["incident"])["id"] != incident["id"]:
                    # The full incident goes into the history, so nothing is lost when the case shows another one.
                    self._log(case_id, "recurrence", f"Seen again as {incident['id']}: {incident['title']}", incident)
                if incident["priority_score"] >= existing["score"]:
                    self._db.execute("UPDATE cases SET incident = ? WHERE id = ?", (encoded, case_id))
                    self._set(
                        case_id,
                        {
                            "title": incident["title"],
                            "tier": incident["priority_tier"],
                            "score": incident["priority_score"],
                        },
                    )
            else:
                case_id, action = self._open(incident, encoded, fingerprints), "opened"
                if existing is not None:
                    self._log(case_id, "related", f"Shares some alerts with open case #{existing['id']}")
            self._db.executemany(
                "INSERT OR IGNORE INTO case_fingerprints VALUES (?, ?)", [(case_id, fp) for fp in fingerprints]
            )
        return {**self.get(case_id), "action": action}

    def _open(self, incident: dict[str, Any], encoded: str, fingerprints: list[str]) -> int:
        previous, overlap = self._find_related(fingerprints, closed=True)
        recurring = previous is not None and overlap >= MIN_OVERLAP
        now = now_iso()
        cursor = self._db.execute(
            "INSERT INTO cases (title, tier, score, previous_case, created_at, updated_at, incident) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                incident["title"], incident["priority_tier"], incident["priority_score"],
                previous["id"] if previous is not None and recurring else None, now, now, encoded,
            ),
        )  # fmt: skip
        case_id = int(cursor.lastrowid or 0)
        start = {"title": incident["title"], "tier": incident["priority_tier"], "score": incident["priority_score"],
                 "status": "open", "verdict": None, "assignee": None, "incident": incident}  # fmt: skip
        self._log(case_id, "opened", f"Opened from {incident['id']}", start)
        if previous is not None:
            verdict = previous["verdict"] or "no verdict"
            words = "Same activity as" if recurring else "Shares some alerts with"
            self._log(case_id, "related", f"{words} closed case #{previous['id']} ({verdict})")
        return case_id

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
        events = self._db.execute("SELECT at, kind, text, actor FROM case_events WHERE case_id = ? ORDER BY id", (case_id,))
        return {**self._summary(row), "incident": json.loads(row["incident"]), "events": [dict(e) for e in events]}

    def update(
        self,
        case_id: int,
        status: str | None = None,
        verdict: str | None = None,
        assignee: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        if status and status not in STATUSES:
            raise CaseError(f"Status must be one of: {', '.join(STATUSES)}")
        if verdict and verdict not in VERDICTS:
            raise CaseError(f"Verdict must be one of: {', '.join(VERDICTS)}")
        with self._transaction():
            case = self.get(case_id)
            if status == "closed" and not (verdict or case["verdict"]):
                raise CaseError(f"Closing a case needs a verdict: {', '.join(VERDICTS)}")
            if note:
                self._log(case_id, "note", note)
            changes = {"status": status, "verdict": verdict, "assignee": assignee}
            self._set(case_id, {column: value for column, value in changes.items() if value})
        return self.get(case_id)

    def verify(self) -> Problems:
        """Check the history; return what is wrong with it, or an empty list."""
        problems: Problems = []
        previous = ""
        state: dict[int, dict[str, Any]] = {}
        for row in self._db.execute("SELECT * FROM case_events ORDER BY id"):
            if row["hash"]:
                expected = _event_hash(
                    previous, row["case_id"], row["at"], row["kind"], row["text"], row["actor"], row["data"]
                )
                if row["hash"] != expected:
                    problems.append(f"History entry {row['id']} of case #{row['case_id']} was changed, or one before it is missing")
            elif previous:
                problems.append(f"History entry {row['id']} of case #{row['case_id']} has no hash")
            previous = row["hash"]
            data = json.loads(row["data"]) if row["data"] else {}
            if row["kind"] == "opened" and data:
                state[row["case_id"]] = {field: data.get(field) for field in _TRACKED}
            elif "field" in data and row["case_id"] in state:
                state[row["case_id"]][data["field"]] = data["new"]
        for row in self._db.execute("SELECT * FROM cases"):
            if previous and row["id"] not in state:
                problems.append(f"Case #{row['id']} has no complete history")
            for field, value in state.get(row["id"], {}).items():
                if row[field] != value:
                    problems.append(f"Case #{row['id']}: {field} is {row[field]!r}, but the history says {value!r}")
        return problems
