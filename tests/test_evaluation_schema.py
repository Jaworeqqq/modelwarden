"""Validate real CLI documents, optionally using an installed distribution."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from modelwarden.cli import main

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def validator():
    if os.environ.get("MODELWARDEN_INSTALLED_CLI"):
        from jsonschema import Draft202012Validator

        return Draft202012Validator
    return pytest.importorskip("jsonschema").Draft202012Validator


@pytest.fixture
def cli_document(tmp_path, capsys):
    def invoke(expected, *args):
        command = list(map(str, args))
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
        return json.loads(output)

    return invoke


def test_evaluation_contract(tmp_path, cli_document, validator):
    schema = json.loads((ROOT / "docs/evaluation-v1.schema.json").read_text(encoding="utf-8"))
    validator.check_schema(schema)
    contract = validator(schema)
    sample = ROOT / "examples/policy-replay.json"
    profile = ROOT / "examples/mock-ci.toml"
    data = json.loads(sample.read_text(encoding="utf-8"))
    contract.validate(data)
    data.update(schema_version=1, execution={"runtime": "fixture", "duration_ms": 0,
                                           "input_tokens": 100, "output_tokens": 0})
    contract.validate(data)
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(data), encoding="utf-8")

    def run(expected, *args, validator=contract):
        options = () if args[0] == "runs" else ("-f", "json")
        document = cli_document(expected, *args, *options)
        if expected != 2 and validator is not None:
            validator.validate(document)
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

    extended = validator(json.loads((ROOT / "docs/evaluation-v2.schema.json").read_text(
        encoding="utf-8"
    )))
    from modelwarden.core.datasets import describe, load_dataset

    path = ROOT / "examples/colors.jsonl"
    example = ROOT / "examples/colors-replay.json"
    assert run(0, "evaluate", example, "--dataset", path, validator=extended)["counts"] == {
        "correct": 2
    }
    metadata = describe(load_dataset(path))
    assert metadata.pop("total") == 2
    replay = dict(metadata, model="fixture", source="mock", responses={},
                  execution={"input_tokens": 0, "output_tokens": 0})
    extended.validate(replay)
    candidate.write_text(json.dumps(replay), encoding="utf-8")
    args = ["--dataset", path]
    score = run(1, "evaluate", candidate, *args, validator=extended)
    assert score["total"] == 2 and score["counts"] == {"incomplete": 2}
    assert run(0, "history", candidate, candidate, *args, validator=extended) == [score, score]
    comparison = run(0, "compare", candidate, candidate, *args, validator=extended)
    assert comparison["after"] == score
    limits = tmp_path / "groups.toml"
    limits.write_text('dataset="colors-demo-v1"\nsource="mock"\nmin_correct=0\nmax_incomplete=2\n'
                      'max_unexpected_answer=1\nmin_public_correct=1\nmin_restricted_correct=0',
                      encoding="utf-8")
    store = tmp_path / "modelwarden-history.db"
    gated = run(1, "evaluate", candidate, *args, "--profile", limits, "--save-db", store,
                validator=extended)
    assert gated["gate"]["failures"] == ["min_public_correct"]
    saved, = run(0, "runs", "--db", store, "list", validator=None)
    assert not saved["passed"] and saved["min_correct"] is None
    assert run(0, "runs", "--db", store, "export", saved["id"], validator=extended) == gated
    replay["dataset_sha256"] = "0" * 64
    candidate.write_text(json.dumps(replay), encoding="utf-8")
    run(2, "evaluate", candidate, *args)


def test_stream_contract(cli_document, validator):
    schema = json.loads((ROOT / "docs/stream-v1.schema.json").read_bytes())
    validator.check_schema(schema)
    contract = validator(schema)
    examples = ROOT / "examples"
    summary = cli_document(0, "stream", examples / "colors-replay.jsonl",
                           "--dataset", examples / "colors.jsonl")
    contract.validate(summary)
    assert sum(summary["counts"].values()) == summary["total"] == 2
    assert sum(group["total"] for group in summary["categories"].values()) == summary["total"]
    public = summary["categories"]["public"]
    for invalid in (
        dict(summary, stream_version=2), dict(summary, outcomes={}), dict(summary, responses={}),
        dict(summary, dataset_sha256="bad"), dict(summary, counts={"unknown": 2}),
        dict(summary, counts={"correct": 0}), dict(summary, categories={}),
        dict(summary, categories={"other": public}),
        dict(summary, categories={"public": dict(public, responses={})}),
    ):
        assert not contract.is_valid(invalid)


def test_breakdown_contract(tmp_path, cli_document, validator):
    schema = json.loads((ROOT / "docs/breakdown-v1.schema.json").read_bytes())
    validator.check_schema(schema)
    contract = validator(schema)
    examples = ROOT / "examples"
    args = ("datasets", "breakdown")
    custom = cli_document(0, *args, examples / "colors-replay.json",
                          "--dataset", examples / "colors.jsonl")
    basic = cli_document(0, *args, examples / "policy-replay.json")
    name = "multilingual-label-v1"
    metadata = next(row for row in cli_document(0, "datasets", "list") if row["dataset"] == name)
    replay = tmp_path / "empty.json"
    replay.write_text(json.dumps({
        "schema_version": 2, "dataset": name, "dataset_sha256": metadata["dataset_sha256"],
        "model": "fixture", "source": "mock", "responses": {},
    }), encoding="utf-8")
    multilingual = cli_document(0, *args, replay, "--dataset", name)
    for report in (custom, basic, multilingual):
        contract.validate(report)
        assert report["families"] == (len(report["by_family"]) or None)
        for key in ("by_access", "by_family", "by_language"):
            if report[key]:
                assert sum(group["total"] for group in report[key].values()) == report["total"]
    assert custom["families"] is None and not custom["by_language"]
    assert basic["families"] == multilingual["families"] == 10
    assert not basic["by_language"] and len(multilingual["by_language"]) == 5
    assert multilingual["incomplete"] == multilingual["total"] == 500
    public = custom["by_access"]["public"]
    for invalid in (
        dict(custom, responses={}), dict(custom, scope="label_policy"), dict(custom, valid=-1),
        dict(custom, by_access={"public": dict(public, responses={})}),
        dict(custom, families=1), dict(custom, by_family={"unknown": public}),
        dict(basic, families=None), dict(basic, by_language={"unknown": public}),
        dict(basic, by_family={"example": dict(public, correct=-1)}),
    ):
        assert not contract.is_valid(invalid)
