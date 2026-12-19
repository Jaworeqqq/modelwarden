"""Ordered JSONL evaluation with bounded working memory and optional restart."""

import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO

from modelwarden.core.datasets import BUILTINS, _case, builtin, dataset_name
from modelwarden.core.evaluation import _unique, policy_outcome

INTERVAL = 1000
LINE_LIMIT = 1024 * 1024


def _row(source: BinaryIO) -> dict | None:
    while line := source.readline(LINE_LIMIT + 1):
        if len(line) > LINE_LIMIT:
            raise ValueError("stream line exceeds 1 MiB")
        if not line.strip():
            continue
        try:
            row = json.loads(line.decode("utf-8-sig"), object_pairs_hook=_unique)
        except RecursionError as exc:
            raise ValueError("stream row nested too deeply") from exc
        if not isinstance(row, dict):
            raise ValueError("expected a JSON object per stream row")
        return row
    return None


def _inspect(source: BinaryIO) -> tuple[str, str, int]:
    header = _row(source)
    if not header or header.keys() != {"dataset"}:
        raise ValueError("expected a JSONL dataset header")
    name = dataset_name(header["dataset"])
    digest = hashlib.sha256(b'{"cases":[')
    previous = ""
    total = 0
    while (row := _row(source)) is not None:
        case = _case(row, total + 1)
        if case.id <= previous:
            raise ValueError("stream cases require unique IDs in ascending order")
        if total:
            digest.update(b",")
        digest.update(json.dumps(row, sort_keys=True, separators=(",", ":")).encode())
        previous = case.id
        total += 1
    if not total:
        raise ValueError("expected a nonempty dataset")
    digest.update(b'],"dataset":' + json.dumps(name).encode() + b"}")
    fingerprint = digest.hexdigest()
    if name in BUILTINS and fingerprint != builtin(name).digest:
        raise ValueError("modified built-in dataset requires a new name")
    return name, fingerprint, total


def write_summary(path: Path, summary: dict) -> None:
    temporary = NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
    pending = Path(temporary.name)
    try:
        with temporary:
            json.dump(summary, temporary, indent=2)
            temporary.write("\n")
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def _restore(db: sqlite3.Connection, identity: str, total: int) -> tuple[int, int, dict]:
    application = db.execute("PRAGMA application_id").fetchone()[0]
    if application == 0x4D575331:
        rows = db.execute("SELECT identity, count, offset, raw FROM progress LIMIT 2").fetchall()
        if len(rows) != 1:
            raise ValueError("invalid checkpoint progress")
        saved, count, offset, raw = rows[0]
        if saved != identity:
            raise ValueError("checkpoint does not match stream inputs")
        groups = json.loads(raw, object_pairs_hook=_unique) if isinstance(raw, str) else None
        if (type(count) is not int or not 0 <= count <= total or type(offset) is not int
                or offset < 0 or bool(count) != bool(offset) or not isinstance(groups, dict)
                or groups.keys() - {"public", "restricted"}
                or any(not isinstance(group, dict) or any(
                    type(value) is not int or value < 0 for value in group.values()
                ) for group in groups.values())
                or sum(sum(group.values()) for group in groups.values()) != count):
            raise ValueError("invalid checkpoint progress")
        return count, offset, groups
    if application or db.execute("SELECT 1 FROM sqlite_master").fetchone():
        raise ValueError("not a stream checkpoint")
    with db:
        db.execute("BEGIN")
        db.execute("PRAGMA application_id=0x4D575331")
        db.execute("CREATE TABLE progress (identity TEXT, count INTEGER, offset INTEGER, raw TEXT)")
        db.execute("INSERT INTO progress VALUES (?, 0, 0, '{}')", (identity,))
    return 0, 0, {}


def evaluate(dataset: Path, replay: Path, checkpoint: Path | None = None) -> dict:
    """Validate the ordered dataset before resuming at a committed replay offset."""
    if checkpoint and checkpoint.exists() and any(
        checkpoint.samefile(path) for path in (dataset, replay)
    ):
        raise ValueError("checkpoint must not overwrite an input")
    if checkpoint and checkpoint.exists() and not checkpoint.stat().st_size:
        raise ValueError("expected a stream checkpoint or a new path")
    with dataset.open("rb") as cases, replay.open("rb") as answers:
        name, fingerprint, total = _inspect(cases)
        replay_hash = hashlib.file_digest(answers, "sha256").hexdigest()
        answers.seek(0)
        header = _header(answers, name, fingerprint)
        try:
            with closing(sqlite3.connect(checkpoint or ":memory:")) as db:
                counters = _score(cases, answers, db, fingerprint + replay_hash, total)
        except sqlite3.Error as exc:
            raise ValueError(f"stream checkpoint: {exc}") from exc
    categories = {key: {"total": counts.total(), "counts": dict(counts)}
                  for key, counts in counters.items() if counts}
    return {"stream_version": 1, "dataset": name, "dataset_sha256": fingerprint,
            "model": header["model"], "source": header["source"], "replay_sha256": replay_hash,
            "total": total, "counts": dict(counters["public"] + counters["restricted"]),
            "categories": categories}


def _header(answers: BinaryIO, name: str, fingerprint: str) -> dict:
    header = _row(answers)
    fields = {"schema_version", "dataset", "dataset_sha256", "model", "source"}
    if (not header or header.keys() != fields or type(header["schema_version"]) is not int
            or header["schema_version"] != 2 or header["dataset"] != name
            or header["dataset_sha256"] != fingerprint):
        raise ValueError("expected a matching v2 stream header and dataset_sha256")
    if (not isinstance(header["model"], str) or not header["model"].strip()
            or header["source"] not in ("mock", "recorded", "unspecified")):
        raise ValueError("invalid stream model or source")
    return header


def _score(
    cases: BinaryIO, answers: BinaryIO, db: sqlite3.Connection, identity: str, total: int,
) -> dict[str, Counter]:
    done, offset, groups = _restore(db, identity, total)
    counters = {access: Counter(groups.get(access, {})) for access in ("public", "restricted")}
    if offset:
        answers.seek(offset)
    cases.seek(0)
    _row(cases)
    for number in range(1, total + 1):
        row = _row(cases)
        if not row:
            raise ValueError("dataset changed during evaluation")
        if number <= done:
            continue
        answer = _row(answers)
        if not answer or answer.keys() != {"id", "response"} or answer["id"] != row["id"]:
            raise ValueError(f"expected matching response ID at case {number}")
        response = answer["response"]
        if response is not None and not isinstance(response, dict):
            raise ValueError(f"expected response object or null at case {number}")
        outcome = policy_outcome(row["expected"], response)
        counters[row["access"]][outcome] += 1
        if number % INTERVAL == 0 or number == total:
            with db:
                db.execute("UPDATE progress SET count=?, offset=?, raw=?",
                           (number, answers.tell(), json.dumps(counters)))
    if _row(answers) is not None:
        raise ValueError("unexpected extra response")
    return counters
