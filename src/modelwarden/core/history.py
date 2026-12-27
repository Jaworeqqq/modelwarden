"""Explicit, local storage of scored evaluations. Never ingest raw replays here."""
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from modelwarden.core.evaluation import outcome_changes

_APPLICATION = 0x4D574852
_VERSION = 1


@contextmanager
def database(
    path: Path, *, create: bool = False, write: bool = False
) -> Iterator[sqlite3.Connection]:
    mode = "rwc" if create else "rw" if write else "ro"
    try:
        uri = f"{path.resolve().as_uri()}?mode={mode}"
        with closing(sqlite3.connect(uri, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if create or write else "BEGIN")
            app = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if create and not app and not version and not db.execute(
                "SELECT 1 FROM sqlite_master LIMIT 1"
            ).fetchone():
                db.execute("""CREATE TABLE runs (
                    id TEXT PRIMARY KEY, saved_at TEXT NOT NULL, model TEXT NOT NULL,
                    source TEXT NOT NULL, dataset TEXT NOT NULL, dataset_sha256 TEXT NOT NULL,
                    revision TEXT, score TEXT NOT NULL, min_correct INTEGER,
                    passed INTEGER NOT NULL)""")
                db.execute("""CREATE TABLE baselines (
                    name TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id))""")
                db.execute(f"PRAGMA application_id = {_APPLICATION}")
                db.execute(f"PRAGMA user_version = {_VERSION}")
            elif (app, version) != (_APPLICATION, _VERSION):
                raise ValueError("not a supported ModelWarden history database")
            yield db
    except sqlite3.Error as exc:
        raise ValueError(f"history database: {exc}") from exc


def save(
    path: Path, report: dict, digest: str, *, revision: str | None = None,
    minimum: int | None = None,
) -> str:
    fields = ("schema_version", "model", "dataset", "source", "dataset_sha256", "replay_sha256",
              "total", "counts", "outcomes", "execution", "categories", "gate")
    score = {key: report[key] for key in fields if key in report}
    if "gate" in score:
        passed = not score["gate"]["failures"]
    else:
        minimum = score["total"] if minimum is None else minimum
        passed = score["counts"].get("correct", 0) >= minimum
    identifier = uuid4().hex
    with database(path, create=True) as db:
        db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            identifier, datetime.now(UTC).isoformat(), score["model"], score["source"],
            score["dataset"], digest, revision, json.dumps(score), minimum, passed,
        ))
    return identifier


def get(db: sqlite3.Connection, identifier: str) -> dict:
    if identifier.startswith("@"):
        row = db.execute("SELECT run_id FROM baselines WHERE name=?", (identifier[1:],)).fetchone()
        if row is None:
            raise ValueError("unknown baseline")
        identifier = row[0]
    row = db.execute("SELECT * FROM runs WHERE id=?", (identifier,)).fetchone()
    if row is None:
        raise ValueError("unknown run")
    return _decode(row)


def _decode(row: sqlite3.Row) -> dict:
    return {**dict(row), "score": json.loads(row["score"]), "passed": bool(row["passed"])}


def matching(
    db: sqlite3.Connection, *, dataset: str, digest: str, source: str,
) -> Iterator[dict]:
    """Yield comparable scores newest first without loading unrelated runs."""
    query = ("SELECT * FROM runs WHERE dataset=? AND dataset_sha256=? AND source=? "
             "ORDER BY rowid DESC")
    for row in db.execute(query, (dataset, digest, source)):
        yield _decode(row)


def timeline(db: sqlite3.Connection, model: str | None, *, trends: bool) -> list[dict]:
    previous = {}
    results = []
    query = "SELECT * FROM runs WHERE ? IS NULL OR model=? ORDER BY rowid"
    for row in db.execute(query, (model, model)):
        run = _decode(row)
        score = run["score"]
        entry = {key: value for key, value in run.items() if key != "score"}
        entry.update(total=score["total"], correct=score["counts"].get("correct", 0),
                     incomplete=score["counts"].get("incomplete", 0))
        for key in ("duration_ms", "input_tokens", "output_tokens"):
            entry[key] = score.get("execution", {}).get(key)
        if trends:
            group = (run["model"], run["source"], run["dataset"], run["dataset_sha256"])
            prior = previous.get(group)
            entry["previous"] = prior["id"] if prior else None
            if prior:
                entry.update(changes(prior, run))
                correct = prior["score"]["counts"].get("correct", 0)
                entry["correct_delta"] = entry["correct"] - correct
            previous[group] = run
        results.append(entry)
    return results


def changes(before: dict, after: dict) -> dict:
    if any(before[key] != after[key] for key in ("dataset", "dataset_sha256", "source")):
        raise ValueError("runs require matching dataset fingerprints and sources")
    return outcome_changes(before["score"], after["score"], before["score"]["outcomes"].keys())


def promote(db: sqlite3.Connection, name: str, identifier: str) -> dict:
    if not name.strip() or name.startswith("@"):
        raise ValueError("expected a nonblank baseline name without a leading @")
    run = get(db, identifier)
    db.execute("""INSERT INTO baselines VALUES (?, ?)
                  ON CONFLICT(name) DO UPDATE SET run_id=excluded.run_id""", (name, run["id"]))
    return {"baseline": name, "run_id": run["id"]}


def prune(db: sqlite3.Connection, keep: int, *, apply: bool) -> dict:
    if not 0 <= keep <= 2**63 - 1:
        raise ValueError("keep must be a nonnegative SQLite integer")
    selection = """SELECT id FROM runs WHERE id NOT IN (SELECT run_id FROM baselines)
                   ORDER BY rowid DESC LIMIT -1 OFFSET ?"""
    ids = [row[0] for row in db.execute(selection, (keep,))]
    if apply:
        db.executemany("DELETE FROM runs WHERE id=?", ((key,) for key in ids))
    return {"applied": apply, "run_ids": ids}
