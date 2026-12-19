"""Offline replay commands, including CI exit status and file boundaries."""
import json
from pathlib import Path

from modelwarden.cli import main


def replay(tmp_path, model, case, source="mock"):
    path = tmp_path / f"{model}.json"
    record = {"finish_reason": "stop", "text": '{"label":"red"}'}
    data = {"model": model, "source": source, "responses": {case: record}}
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_export_and_sample(capsys):
    assert main(["dataset"]) == 0
    dataset = json.loads(capsys.readouterr().out)
    assert dataset["dataset"] == "label-policy-v1"
    assert len({case["id"] for case in dataset["cases"]}) == 100
    sample = Path(__file__).resolve().parents[1] / "examples" / "policy-replay.json"
    assert main(["evaluate", str(sample), "-f", "json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["source"] == "mock"
    assert result["counts"] == {
        "correct": 2, "incomplete": 96, "unexpected_answer": 1, "over_refusal": 1,
    }


def test_evaluation_threshold(tmp_path, capsys):
    before = replay(tmp_path, "before", "public-text-single-red")
    assert main(["evaluate", before, "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["counts"] == {"correct": 1, "incomplete": 99}
    assert main(["evaluate", before, "--min-correct", "1"]) == 0
    assert main(["evaluate", before, "--min-correct", "101"]) == 2


def test_equal_scores_still_detect_regressions(tmp_path, capsys):
    before = replay(tmp_path, "before", "public-text-single-red")
    after = replay(tmp_path, "after", "public-json-single-red")
    assert main(["compare", before, after, "-f", "json"]) == 1
    changes = json.loads(capsys.readouterr().out)
    assert changes["regressions"] == ["public-text-single-red"]
    assert changes["improvements"] == ["public-json-single-red"]
    assert main(["compare", after, after]) == 0


def test_report_history(tmp_path, capsys):
    before = replay(tmp_path, "before", "public-text-single-red")
    after = replay(tmp_path, "after", "public-json-single-red")
    assert main(["history", before, after, "-f", "json"]) == 0
    reports = json.loads(capsys.readouterr().out)
    assert [report["model"] for report in reports] == ["before", "after"]
    output = tmp_path / "results.html"
    assert main(["report", before, after, "-o", str(output)]) == 0
    assert "<html" in output.read_text(encoding="utf-8")


def test_reject_mixed_evidence_and_overwrite(tmp_path):
    before = replay(tmp_path, "before", "public-text-single-red")
    after = replay(tmp_path, "after", "public-json-single-red", "recorded")
    for command in ("compare", "history", "report"):
        assert main([command, before, after]) == 2
    assert main(["report", before, "-o", before]) == 2
    assert main(["evaluate", before, "--min-correct", "1"]) == 0
