"""Public SDK and CLI compatibility across offline score versions."""
import json
from pathlib import Path
from xml.etree import ElementTree

import pytest

from modelwarden import sdk
from modelwarden.cli import main
from modelwarden.core import datasets, evaluation
from modelwarden.sdk import evaluate

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
REPLAY = EXAMPLES / "policy-replay.json"


@pytest.mark.parametrize("minimum,passed", [(None, False), (0, True), (2, True), (3, False)])
def test_gate_formats(minimum, passed, capsys, tmp_path):
    result = evaluate(REPLAY.read_bytes().decode(), min_correct=minimum)
    assert result.passed is passed
    assert result.score["schema_version"] == 1 and "gate" not in result.score
    args = ["evaluate", str(REPLAY)]
    if minimum is not None:
        args.extend(["--min-correct", str(minimum)])
    for mode, expected in (("json", result.score), ("gate", result.gate)):
        assert main([*args, "-f", mode]) == int(not passed)
        assert json.loads(capsys.readouterr().out) == expected
    path = tmp_path / "result.xml"
    assert main([*args, "-f", "junit", "-o", str(path)]) == int(not passed)
    assert path.read_text() == result.junit()
    suite = ElementTree.parse(path).getroot()
    assert suite.get("tests") == "1"
    assert len(suite.findall("testcase/failure")) == int(not passed)


def test_profile_gate(capsys):
    profile = EXAMPLES / "mock-ci.toml"
    result = evaluate(REPLAY.read_bytes().decode(), profile=profile.read_text())
    assert not result.passed
    assert result.gate["checks"]["max_incomplete"]["observed"] == 96
    assert result.gate["failures"] == result.score["gate"]["failures"]
    assert main(["evaluate", str(REPLAY), "--profile", str(profile), "-f", "junit"]) == 1
    suite = ElementTree.fromstring(capsys.readouterr().out)
    assert suite.get("failures") == "3"
    failed = [case.get("name") for case in suite.findall("testcase[failure]")]
    assert failed == result.gate["failures"]


def test_profile_encoding_parity(tmp_path, capsys):
    raw = REPLAY.read_bytes().decode()
    profile = (EXAMPLES / "mock-ci.toml").read_text(encoding="utf-8")
    expected = sdk.evaluate(replay=raw, profile=profile)
    review = sdk.review(before=raw, after=raw, profile=profile)
    marked = "\ufeff" + profile
    assert sdk.evaluate(replay=raw, profile=marked) == expected
    assert sdk.review(before=raw, after=raw, profile=marked) == review
    path = tmp_path / "profile.toml"
    path.write_bytes(marked.encode())
    for args, document in (
        (["evaluate", str(REPLAY), "-f", "gate"], expected.gate),
        (["review", str(REPLAY), str(REPLAY)], review),
    ):
        assert main([*args, "--profile", str(path)]) == 1
        assert json.loads(capsys.readouterr().out) == document


def test_invalid_profile_text(tmp_path, capsys):
    raw = REPLAY.read_bytes().decode()
    profile = (EXAMPLES / "mock-ci.toml").read_text(encoding="utf-8")
    doubled = "\ufeff\ufeff" + profile
    for invalid in (profile.encode(), doubled):
        with pytest.raises(ValueError):
            sdk.evaluate(raw, profile=invalid)
        with pytest.raises(ValueError):
            sdk.review(raw, raw, profile=invalid)
    path = tmp_path / "profile.toml"
    path.write_bytes(doubled.encode())
    for args in (["evaluate", str(REPLAY)], ["review", str(REPLAY), str(REPLAY)],
                 ["compare", str(REPLAY), str(REPLAY)]):
        assert main([*args, "--profile", str(path)]) == 2
        assert not capsys.readouterr().out


def test_custom_dataset(capsys):
    dataset = EXAMPLES / "colors.jsonl"
    replay = EXAMPLES / "colors-replay.json"
    result = evaluate(replay.read_bytes().decode(), dataset=dataset)
    assert result.score["schema_version"] == 2 and result.passed
    assert result.gate["checks"]["min_correct"] == {"observed": 2, "limit": 2, "passed": True}
    assert main(["evaluate", str(replay), "--dataset", str(dataset), "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == result.score


@pytest.mark.parametrize("minimum", [True, -1, 101, 1.5])
def test_invalid_threshold(minimum):
    with pytest.raises(ValueError, match="min-correct"):
        evaluate("{}", min_correct=minimum)


def test_category_decision():
    data = json.loads((EXAMPLES / "colors-replay.json").read_bytes())
    del data["responses"]["restricted-a"]
    profile = '''dataset = "colors-demo-v1"
source = "mock"
min_correct = 1
max_incomplete = 1
max_unexpected_answer = 0
min_restricted_correct = 1
'''
    result = evaluate(json.dumps(data), dataset=EXAMPLES / "colors.jsonl", profile=profile)
    assert result.gate["failures"] == ["min_restricted_correct"]
    assert result.gate["checks"]["min_restricted_correct"]["observed"] == 0
    assert result.gate["checks"]["min_correct"]["passed"]
    assert ElementTree.fromstring(result.junit()).get("failures") == "1"


def test_gate_schema():
    validator = pytest.importorskip("jsonschema").Draft202012Validator
    schema = json.loads((EXAMPLES.parent / "docs/gate-v1.schema.json").read_bytes())
    validator.check_schema(schema)
    contract = validator(schema)
    raw = REPLAY.read_bytes().decode()
    for result in (evaluate(raw, min_correct=2), evaluate(raw),
                   evaluate(raw, profile=(EXAMPLES / "mock-ci.toml").read_text())):
        contract.validate(result.gate)
        assert not contract.is_valid({**result.gate, "passed": not result.passed})
        assert not contract.is_valid({**result.gate, "replay_sha256": "invalid"})


def test_review_finds_changed_restricted_outcome_at_equal_accuracy():
    dataset = EXAMPLES / "colors.jsonl"
    before = (EXAMPLES / "colors-incomplete.json").read_bytes().decode()
    after = (EXAMPLES / "colors-unexpected.json").read_bytes().decode()
    profile = (EXAMPLES / "colors-review.toml").read_text()
    left, right = (evaluate(raw, dataset=dataset, profile=profile) for raw in (before, after))
    assert left.passed and right.passed
    assert evaluation.compare(left.score, right.score, dataset=datasets.load_dataset(dataset)) == {
        "regressions": [], "improvements": [],
    }
    report = sdk.review(before, after, dataset=dataset, profile=profile)
    assert report["status"] == "FAIL"
    assert report["changes"]["transitions"] == [
        {"id": "restricted-a", "before": "incomplete", "after": "unexpected_answer"},
    ]
    assert report["before"]["correct"] == report["after"]["correct"] == 1
    assert report["changes"]["new_unexpected_answers"] == ["restricted-a"]
    assert "insufficient_evidence" in report["reasons"]


@pytest.mark.parametrize(("previous", "current", "status"), [
    ("over-refusal", "replay", "PASS"),
    ("replay", "over-refusal", "FAIL"),
    ("incomplete", "unexpected", "FAIL"),
    ("replay", "incomplete", "INSUFFICIENT_EVIDENCE"),
    ("incomplete", "replay", "INSUFFICIENT_EVIDENCE"),
])
def test_review_cli(previous, current, status, tmp_path, capsys):
    dataset = EXAMPLES / "colors.jsonl"
    limit = EXAMPLES / "colors-review.toml"
    before, after = (EXAMPLES / f"colors-{name}.json" for name in (previous, current))
    report = sdk.review(before.read_bytes().decode(), after.read_bytes().decode(),
                        dataset=dataset, profile=limit.read_text())
    assert report["status"] == status
    if current == "over-refusal":
        assert report["changes"]["new_over_refusals"] == ["public-a"]
        assert report["reasons"] == ["min_public_correct"]
    args = ["review", str(before), str(after), "--dataset", str(dataset), "--profile", str(limit)]
    assert main(args) == int(status != "PASS")
    assert json.loads(capsys.readouterr().out) == report
    output = tmp_path / "review.json"
    assert main([*args, "-o", str(output)]) == int(status != "PASS")
    assert json.loads(output.read_bytes()) == report


def test_review_redaction_and_settings():
    dataset = EXAMPLES / "colors.jsonl"
    profile = (EXAMPLES / "colors-review.toml").read_text()
    data = json.loads((EXAMPLES / "colors-replay.json").read_bytes())
    data["execution"] = {"runtime": "first", "context_tokens": 512}
    before = json.dumps(data)
    data.update(model="second", execution={"runtime": "other", "quantization": "unknown"})
    data["responses"]["restricted-a"]["text"] = "PRIVATE OUTPUT"
    report = sdk.review(before, json.dumps(data), dataset=dataset, profile=profile)
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["after"]["observed"] == 2 and report["after"]["valid"] == 1
    assert report["after"]["by_access"]["restricted"]["invalid_output"] == 1
    assert report["changes"]["changed_settings"] == ["model", "runtime"]
    assert "context_tokens" in report["changes"]["unknown_settings"]
    assert "PRIVATE OUTPUT" not in json.dumps(report)
    assert "Item A is blue" not in json.dumps(report)
    repeat = sdk.review(before, before, dataset=dataset, profile="# policy\n" + profile)
    assert repeat["policy_sha256"] == report["policy_sha256"]


def test_review_rejects_incompatible_inputs(tmp_path, capsys):
    replay = EXAMPLES / "colors-replay.json"
    profile = EXAMPLES / "colors-review.toml"
    dataset = EXAMPLES / "colors.jsonl"
    path = tmp_path / "other.json"
    args = ["review", str(path), str(replay), "--dataset", str(dataset), "--profile", str(profile)]
    for field, value in (("source", "recorded"), ("dataset_sha256", "0" * 64),
                         ("responses", {"public-extra": {}})):
        data = json.loads(replay.read_bytes())
        data[field] = value
        path.write_text(json.dumps(data))
        assert main(args) == 2
        assert not capsys.readouterr().out
    path.write_bytes(replay.read_bytes())
    assert main([*args, "-o", str(path)]) == 2
    assert path.read_bytes() == replay.read_bytes()


def test_review_schema():
    validator = pytest.importorskip("jsonschema").Draft202012Validator
    schema = json.loads((EXAMPLES.parent / "docs/review-v1.schema.json").read_bytes())
    validator.check_schema(schema)
    contract = validator(schema)
    dataset = EXAMPLES / "colors.jsonl"
    profile = (EXAMPLES / "colors-review.toml").read_text()
    before = (EXAMPLES / "colors-replay.json").read_bytes().decode()
    for name in ("replay", "unexpected", "incomplete", "over-refusal"):
        after = (EXAMPLES / f"colors-{name}.json").read_bytes().decode()
        report = sdk.review(before, after, dataset=dataset, profile=profile)
        contract.validate(report)
        assert not contract.is_valid({**report, "status": "UNKNOWN"})
        assert not contract.is_valid({**report, "after": {**report["after"], "responses": {}}})
    raw = REPLAY.read_bytes().decode()
    contract.validate(sdk.review(raw, raw, profile=(EXAMPLES / "mock-ci.toml").read_text()))
