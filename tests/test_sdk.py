"""Public SDK and CLI compatibility across offline score versions."""
import json
from pathlib import Path
from xml.etree import ElementTree

import pytest

from modelwarden.cli import main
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
