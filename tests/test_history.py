"""Persistent offline evaluation history."""
import json
import sqlite3
from contextlib import closing

import pytest

from modelwarden.cli import main
from modelwarden.core import history
from modelwarden.core.evaluation import evaluate


def score():
    return evaluate(json.dumps({"model": "mock", "responses": {
        "public-text-single-red": {"finish_reason": "stop", "text": "PRIVATE ANSWER"},
    }}))


def test_history_storage(tmp_path):
    path = tmp_path / "my history.db"
    first = history.save(path, score(), "digest")
    second = history.save(path, score(), "digest")
    assert first != second
    assert b"PRIVATE ANSWER" not in path.read_bytes()
    with history.database(path, write=True) as db:
        first_row, last = history.timeline(db, "mock", trends=True)
        assert not first_row["passed"] and first_row["previous"] is None
        assert last["previous"] == first and last["correct_delta"] == 0
        history.promote(db, "approved", first)
        assert history.prune(db, 0, apply=False) == {"applied": False, "run_ids": [second]}
        assert history.get(db, second)["score"] == score()
        history.prune(db, 0, apply=True)
    with history.database(path) as db:
        assert history.get(db, "@approved")["id"] == first
        with pytest.raises(ValueError, match="unknown run"):
            history.get(db, second)


def test_foreign_or_missing_database(tmp_path):
    path = tmp_path / "other.db"
    with pytest.raises(ValueError), history.database(path):
        pytest.fail("must not create on read")
    assert not path.exists()
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unrelated (note TEXT)")
    with pytest.raises(ValueError, match="supported"):
        history.save(path, score(), "digest")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT name FROM sqlite_master").fetchall() == [("unrelated",)]


def test_cli_history(tmp_path, capsys):
    path = str(tmp_path / "history.db")
    replay = tmp_path / "sample.json"
    args = ["evaluate", str(replay), "--save-db", path, "--revision", "abcdef1", "-f", "json"]

    def runs(*command, expected=0):
        assert main(["runs", "--db", path, *command]) == expected
        return json.loads(capsys.readouterr().out)

    data = {"model": "fixture", "source": "mock", "responses": {"public-text-single-red": {
        "finish_reason": "stop", "text": '{"label":"red"}',
    }}}
    replay.write_text(json.dumps(data), encoding="utf-8")
    assert main([*args, "-o", path]) == 2
    assert main([*args, "--min-correct", "1"]) == 0
    original = json.loads(capsys.readouterr().out)
    first = runs("list")[0]
    assert first["passed"] and first["revision"] == "abcdef1"
    runs("promote", "approved", first["id"])
    assert runs("baselines") == {"approved": first["id"]}
    assert runs("export", "@approved") == original
    data["responses"] = {}
    replay.write_text(json.dumps(data), encoding="utf-8")
    assert main(args) == 1
    capsys.readouterr()
    last = runs("trends", "--model", "fixture")[-1]
    assert last["correct_delta"] == -1 and last["previous"] == first["id"]
    assert not runs("show", last["id"])["passed"]
    assert runs("compare", "@approved", last["id"], expected=1)["regressions"] == [
        "public-text-single-red"
    ]
    assert runs("prune", "--keep", "0")["run_ids"] == [last["id"]]
    runs("prune", "--keep", "0", "--apply")
    assert runs("list") == [first]
    runs("unpin", "approved")
    assert runs("baselines") == {}


def test_separate_series_and_protected_transactions(tmp_path):
    path = tmp_path / "scores.db"
    fixture = score()
    first = history.save(path, fixture, "original")
    other = history.save(path, fixture, "changed")
    recorded = history.save(path, dict(fixture, source="recorded"), "original")
    metrics = {"duration_ms": 30, "input_tokens": 25, "output_tokens": 0}
    history.save(path, dict(fixture, execution=metrics), "original")
    with history.database(path) as db:
        rows = history.timeline(db, None, trends=True)
        assert [row["previous"] for row in rows] == [None, None, None, first]
        assert rows[0]["output_tokens"] is None
        assert all(rows[-1][key] == value for key, value in metrics.items())
        for incompatible in (other, recorded):
            with pytest.raises(ValueError, match="matching"):
                history.changes(history.get(db, first), history.get(db, incompatible))
    with pytest.raises(ValueError, match="unknown run"), history.database(path, write=True) as db:
        history.prune(db, 0, apply=True)
        history.get(db, first)
    with history.database(path) as db:
        assert history.get(db, first)["score"] == fixture
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA user_version = 999")
    with pytest.raises(ValueError, match="supported"):
        history.save(path, fixture, "original")


@pytest.mark.parametrize("usage", [{"input_tokens": -1}, {"output_tokens": True}])
def test_invalid_token_counts(usage):
    with pytest.raises(ValueError, match="integer"):
        evaluate(json.dumps({"model": "example", "execution": usage, "responses": {}}))
