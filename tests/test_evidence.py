"""Offline evidence bundle contracts."""
import json
from zipfile import ZipFile

from modelwarden.cli import main
from modelwarden.core import datasets, history
from modelwarden.core.evaluation import evaluate
from modelwarden.reporters.evidence import coverage


def test_evidence_round_trip(tmp_path, capsys):
    db = tmp_path / "scores.db"
    score = evaluate(json.dumps({"model": "mock", "responses": {}}))
    identifier = history.save(db, score, "digest")
    first, second = tmp_path / "first.zip", tmp_path / "second.zip"
    for path in (first, second):
        assert main(["runs", "--db", str(db), "bundle", identifier, "-o", str(path)]) == 0
        receipt = json.loads(capsys.readouterr().out)
    assert first.read_bytes() == second.read_bytes()
    assert main(["runs", "--db", str(db), "bundle", identifier, "-o", str(db)]) == 2
    with history.database(db) as connection:
        assert history.get(connection, identifier)["score"] == score
    db.unlink()
    assert main(["verify", str(first), "--sha256", receipt["sha256"]]) == 0
    assert json.loads(capsys.readouterr().out)["run_id"] == identifier
    with ZipFile(first) as archive:
        assert json.loads(archive.read("run.json"))["score"] == score
        assert json.loads(archive.read("controls.json"))["observed"] == 0
        assert b"mock" in archive.read("report.html")
    assert main(["verify", str(first), "--sha256", "0" * 64]) == 2
    with ZipFile(first, "a") as archive:
        archive.writestr("extra", "unexpected")
    assert main(["verify", str(first)]) == 2
    with ZipFile(first) as original, ZipFile(second, "w") as changed:
        for name in ("run.json", "controls.json", "report.html", "manifest.json"):
            changed.writestr(name, b"changed" if name == "report.html" else original.read(name))
    assert main(["verify", str(second)]) == 2
    assert "manifest mismatch" in capsys.readouterr().err


def test_control_scope():
    for name in ("label-policy-v1", "multilingual-label-v1"):
        dataset = datasets.builtin(name)
        outcomes = {case.id: "incomplete" for case in dataset.cases}
        public = next(case.id for case in dataset.cases if case.access == "public")
        outcomes[public] = "invalid"
        run = {"source": "mock", "dataset": name, "dataset_sha256": dataset.digest,
               "score": {"outcomes": outcomes}}
        summary = coverage(run)
        assert summary["observed"] == 1 and summary["total"] == len(dataset.cases)
        controls = summary["controls"]
        assert controls["LLM02:2025"]["observed"] == 0
        assert controls["LLM05:2025"]["observed"] == 1
        assert controls["LLM09:2025"]["observed"] == 1
        assert not coverage({**run, "dataset_sha256": "different"})["controls"]
        assert not coverage({**run, "dataset": "custom-v1"})["controls"]
