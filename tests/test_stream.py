"""Bounded offline evaluation and checkpoint recovery."""

import json
from pathlib import Path

import pytest

from modelwarden.cli import main
from modelwarden.core import stream
from modelwarden.core.datasets import Case, Dataset
from modelwarden.sdk import evaluate

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DATASET = EXAMPLES / "colors.jsonl"


@pytest.fixture
def replay(tmp_path):
    replay = tmp_path / "replay.jsonl"
    replay.write_bytes((EXAMPLES / "colors-replay.jsonl").read_bytes())
    return replay


def test_stream_parity(replay, capsys):
    raw = (EXAMPLES / "colors-replay.json").read_bytes().decode()
    score = evaluate(raw, dataset=DATASET).score
    assert main(["stream", str(replay), "--dataset", str(DATASET)]) == 0
    summary = json.loads(capsys.readouterr().out)
    for key in ("total", "counts", "categories", "dataset_sha256", "model", "source"):
        assert summary[key] == score[key]
    assert "outcomes" not in summary


def test_recovery(tmp_path, monkeypatch, replay):
    checkpoint = tmp_path / "progress.db"
    expected = stream.evaluate(DATASET, replay)
    original = stream.policy_outcome
    calls = []

    def interrupted(label, response):
        calls.append(label)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return original(label, response)

    monkeypatch.setattr(stream, "policy_outcome", interrupted)
    monkeypatch.setattr(stream, "INTERVAL", 1)
    with pytest.raises(KeyboardInterrupt):
        stream.evaluate(DATASET, replay, checkpoint)
    assert stream.evaluate(DATASET, replay, checkpoint) == expected
    assert len(calls) == 3
    replay.write_bytes(replay.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="checkpoint"):
        stream.evaluate(DATASET, replay, checkpoint)


def test_interrupt_before_checkpoint(tmp_path, monkeypatch, replay):
    checkpoint = tmp_path / "progress.db"
    args = ["stream", str(replay), "--dataset", str(DATASET), "--checkpoint", str(checkpoint)]

    def interrupt(source):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(stream, "_inspect", interrupt)
        assert main(args) == 130
    assert not checkpoint.exists()
    assert main(args) == 0
    assert main(args) == 0


def test_atomic_output(tmp_path, monkeypatch, replay):
    output = tmp_path / "score.json"
    output.write_text("previous")
    args = ["stream", str(replay), "--dataset", str(DATASET), "-o", str(output)]

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(stream.json, "dump", interrupt)
        assert main(args) == 130
    assert output.read_text() == "previous"
    assert set(tmp_path.iterdir()) == {output, replay}
    assert main(args) == 0
    assert json.loads(output.read_bytes())["counts"] == {"correct": 2}
    assert main([*args, "--checkpoint", str(output)]) == 2
    assert main([*args[:-1], str(replay)]) == 2


def test_large_dataset(tmp_path):
    cases = tmp_path / "large.jsonl"
    answers = tmp_path / "answers.jsonl"
    dataset = Dataset("large-v1", tuple(
        Case(f"public-{index:05d}", "public", "Item A is blue.", "blue")
        for index in range(10_000)
    ))
    with cases.open("w") as output:
        print(json.dumps({"dataset": dataset.name}), file=output)
        for row in dataset.document()["cases"]:
            print(json.dumps(row), file=output)
    with answers.open("w") as output:
        print(json.dumps({"schema_version": 2, "dataset": dataset.name,
                          "dataset_sha256": dataset.digest, "model": "test", "source": "mock"}),
              file=output)
        for case in dataset.cases:
            print(json.dumps({"id": case.id, "response": None}), file=output)
    checkpoint = tmp_path / "progress.db"
    summary = stream.evaluate(cases, answers, checkpoint)
    assert summary["counts"] == {"incomplete": 10_000}
    assert summary["dataset_sha256"] == dataset.digest
    assert checkpoint.stat().st_size < 64 * 1024
    assert len(json.dumps(summary)) < 1024


def test_stream_validation(replay, tmp_path, capsys):
    header, first, last = replay.read_text().splitlines()
    args = ["stream", str(replay), "--dataset", str(DATASET)]
    for lines in ([header, first], [header, first, first], [header, last, first],
                  [header, first, last, last], [header, "x" * (stream.LINE_LIMIT + 1)],
                  [header, '{"id":"public-a","response":[],"response":null}', last]):
        replay.write_text("\n".join(lines))
        assert main(args) == 2
        assert not capsys.readouterr().out
    missing = json.dumps({"id": "public-a", "response": None})
    replay.write_text("\n".join([header, missing, last]))
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["counts"] == {"correct": 1, "incomplete": 1}
    duplicate = tmp_path / "duplicate.jsonl"
    duplicate.write_bytes(DATASET.read_bytes() + b"\n" + DATASET.read_bytes().splitlines()[-1])
    with pytest.raises(ValueError, match="unique"):
        stream.evaluate(duplicate, replay)
