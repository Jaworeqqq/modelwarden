"""Validate real CLI documents, optionally using an installed distribution."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from modelwarden.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_evaluation_contract(tmp_path, capsys):
    if os.environ.get("MODELWARDEN_INSTALLED_CLI"):
        from jsonschema import Draft202012Validator as validator
    else:
        validator = pytest.importorskip("jsonschema").Draft202012Validator
    schema = json.loads((ROOT / "docs/evaluation-v1.schema.json").read_text(encoding="utf-8"))
    validator.check_schema(schema)
    contract = validator(schema)
    sample = ROOT / "examples/policy-replay.json"
    profile = ROOT / "examples/mock-ci.toml"
    data = json.loads(sample.read_text(encoding="utf-8"))
    contract.validate(data)
    data.update(schema_version=1, execution={"runtime": "fixture", "duration_ms": 0})
    contract.validate(data)
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(data), encoding="utf-8")

    def run(expected, *args):
        command = [*map(str, args), "-f", "json"]
        if executable := os.environ.get("MODELWARDEN_INSTALLED_CLI"):
            result = subprocess.run([executable, *command], cwd=tmp_path, capture_output=True)
            assert result.returncode == expected, result.stderr
            output = result.stdout
        else:
            assert main(command) == expected
            output = capsys.readouterr().out
        if expected == 2:
            assert not output
            return None
        document = json.loads(output)
        contract.validate(document)
        return document

    score = run(1, "evaluate", candidate, "--profile", profile)
    assert score["execution"] == data["execution"]
    assert "max_incomplete" in score["gate"]["failures"]
    assert run(1, "compare", sample, candidate, "--profile", profile)["after"] == score
    assert len(run(0, "history", sample, candidate)) == 2
    assert run(0, "report", candidate)["replay_sha256"] == score["replay_sha256"]
    legacy = {"model": "old", "responses": {}}
    contract.validate(legacy)
    candidate.write_text(json.dumps(legacy), encoding="utf-8")
    assert run(1, "evaluate", candidate)["source"] == "unspecified"
    for invalid in (dict(data, schema_version=2), dict(data, execution={"duration_ms": -1}),
                    dict(data, responses={"unknown": {}}), dict(data, soruce="mock"),
                    dict(score, responses={})):
        assert not contract.is_valid(invalid)
        candidate.write_text(json.dumps(invalid), encoding="utf-8")
        run(2, "evaluate", candidate)
    for invalid in (dict(score, total=99), dict(score, replay_sha256="bad"),
                    dict(score, outcomes={}), dict(score, raw_text="unexpected"),
                    dict(score, execution={"duration_ms": -1})):
        assert not contract.is_valid(invalid)
