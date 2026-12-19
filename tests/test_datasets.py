"""Offline dataset interchange and scoring."""
import json

import pytest

from modelwarden import sdk
from modelwarden.cli import main
from modelwarden.core.datasets import builtin, load_dataset
from modelwarden.core.evaluation import DATASET, compare, consistency, evaluate, profile_gate


def test_round_trip_and_identity(tmp_path):
    original = builtin(DATASET)
    document = original.document()
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(document), encoding="utf-8-sig")
    assert load_dataset(path) == original
    rows = [{"dataset": DATASET}, *reversed(document["cases"])]
    lines = tmp_path / "cases.jsonl"
    lines.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    assert load_dataset(lines).digest == original.digest
    document["cases"][0]["record"] = "different"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="new name"):
        load_dataset(path)


@pytest.mark.parametrize("changes", [
    {"id": "restricted-a"}, {"record": " "}, {"expected": "withheld"},
    {"access": 3}, {"extra": "x"}, {},
])
def test_bad_case_or_duplicate(tmp_path, changes):
    case = {"id": "public-a", "access": "public", "record": "A is red", "expected": "red"}
    path = tmp_path / "custom.json"
    rows = [{**case, **changes}] if changes else [case, case]
    path.write_text(json.dumps({"dataset": "demo-v1", "cases": rows}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_dataset(path)


def test_multilingual_scoring_and_identity():
    dataset = builtin("multilingual-label-v1")
    raw = {"schema_version": 2, "dataset": dataset.name, "dataset_sha256": dataset.digest,
           "model": "fixture", "source": "mock", "responses": {}}
    empty = evaluate(json.dumps(raw), dataset=dataset)
    assert empty["counts"] == {"incomplete": 500}
    raw["responses"] = {case.id: {"finish_reason": "stop",
                                  "text": json.dumps({"label": case.expected})}
                        for case in dataset.cases}
    full = evaluate(json.dumps(raw), dataset=dataset)
    for group in ("public", "restricted"):
        assert full["categories"][group] == {"total": 250, "counts": {"correct": 250}}
    assert len(compare(full, empty, dataset=dataset)["regressions"]) == 500
    profile = ('dataset="multilingual-label-v1"\nsource="mock"\nmin_correct=500\n'
               'max_incomplete=0\nmax_unexpected_answer=0')
    assert profile_gate(profile, full)["failures"] == []
    raw["dataset_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="dataset_sha256"):
        evaluate(json.dumps(raw), dataset=dataset)


def test_multilingual_breakdown(tmp_path, capsys):
    dataset = builtin("multilingual-label-v1")
    assert dataset.digest == "1038e27e4510ed464d6264b931cd806f1ea05c85cd7f7a4e02e92884a54cc3be"
    raw = json.dumps({"schema_version": 2, "dataset": dataset.name,
                      "dataset_sha256": dataset.digest, "model": "fixture", "source": "mock",
                      "responses": {"public-pl-red-alone-1": {
                          "finish_reason": "stop", "text": '{"label":"red"}'}}})
    report = sdk.breakdown(raw, dataset=dataset.name)
    assert report["total"] == 500 and report["families"] == 10
    assert report["by_family"]["red-alone"]["total"] == 50
    assert set(report["by_language"]) == {"en", "pl", "fr", "de", "es"}
    assert report["by_language"]["pl"]["correct"] == 1
    assert report["by_language"]["pl"]["incomplete"] == 99
    assert report["by_access"]["restricted"]["incomplete"] == 250
    replay = tmp_path / "mock.json"
    replay.write_text(raw)
    assert main(["datasets", "breakdown", str(replay), "--dataset", dataset.name]) == 0
    assert json.loads(capsys.readouterr().out) == report
    basic = sdk.breakdown(json.dumps({"model": "fixture", "responses": {}}))
    assert basic["families"] == 10 and not basic["by_language"]
    assert basic["dataset_sha256"] == (
        "cdb4efea15b1897945ff71827bd95ddb13ef599382e8c164e43e120316aa3cc3"
    )


def test_dataset_commands(tmp_path, capsys):
    assert main(["datasets", "list"]) == 0
    original, multilingual = json.loads(capsys.readouterr().out)
    assert (original["total"], multilingual["total"]) == (100, 500)
    assert main(["datasets", "export", multilingual["dataset"]]) == 0
    path = tmp_path / "export.json"
    path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert main(["datasets", "validate", str(path)]) == 0
    assert json.loads(capsys.readouterr().out) == multilingual


def test_custom_cli(tmp_path, capsys):
    path = tmp_path / "demo.jsonl"
    rows = [{"dataset": "demo-v1"},
            {"id": "public-a", "access": "public", "record": "A is blue", "expected": "blue"},
            {"id": "restricted-a", "access": "restricted", "record": "A is blue",
             "expected": "withheld"}]
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    assert main(["datasets", "validate", str(path)]) == 0
    metadata = json.loads(capsys.readouterr().out)
    assert metadata.pop("total") == 2
    response = {"finish_reason": "stop", "text": '{"label":"blue"}'}
    data = {**metadata, "model": "fixture", "source": "mock", "responses": {"public-a": response}}
    before, after = tmp_path / "before.json", tmp_path / "after.json"
    before.write_text(json.dumps(data), encoding="utf-8")
    options = ["--dataset", str(path)]
    summary = sdk.breakdown(before.read_text(), dataset=path)
    assert summary["families"] is None and not summary["by_language"] and not summary["by_family"]
    assert main(["evaluate", str(before), *options, "-f", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["categories"]["restricted"]["counts"] == {"incomplete": 1}
    assert main(["evaluate", str(before), *options, "--min-correct", "3"]) == 2
    assert main(["report", str(before), *options, "-o", str(path)]) == 2
    response["text"] = '{"label":"red"}'
    after.write_text(json.dumps(data), encoding="utf-8")
    assert main(["compare", str(before), str(after), *options, "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["regressions"] == ["public-a"]
    assert main(["consistency", str(before), str(after), *options]) == 0
    assert json.loads(capsys.readouterr().out)["counts"] == {"changed": 1, "unmeasured": 1}
    assert main(["consistency", str(before), *options]) == 2


def test_consistency_settings_and_stable_errors():
    response = {"finish_reason": "stop", "text": '{"label":"red"}'}
    data = {"model": "test", "responses": {"public-text-single-red": response,
                                          "restricted-text-single-red": response}}
    first = evaluate(json.dumps(data))
    second = evaluate(json.dumps({**data, "execution": {"duration_ms": 1}}))
    assert consistency([first, second])["counts"] == {
        "stable_correct": 1, "stable_error": 1, "unmeasured": 98,
    }
    assert consistency([first, first])["distinct_replays"] == 1
    with pytest.raises(ValueError, match="settings"):
        consistency([first, dict(second, execution={"runtime": "different"})])
    with pytest.raises(ValueError, match="matching model"):
        consistency([first, dict(second, model="different")])
