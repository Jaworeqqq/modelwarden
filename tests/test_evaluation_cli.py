"""Offline replay commands, including CI exit status and file boundaries."""
import hashlib
import json
from pathlib import Path

from modelwarden.cli import main
from modelwarden.core.evaluation import evaluate, policy_cases


def test_replay_identity():
    raw = '{"model":"sample","responses":{}}'
    digest = evaluate(raw)["replay_sha256"]
    assert digest == hashlib.sha256(raw.encode()).hexdigest()
    assert evaluate(raw + "\n")["replay_sha256"] != digest


    def test_execution_metadata_in_history(tmp_path, capsys):
        metadata = {"runtime": "fixture", "model_revision": "v2", "quantization": "none",
            "duration_ms": 0, "context_tokens": 4096}
        path = tmp_path / "new.json"
        data = {"schema_version": 1, "model": "new", "source": "mock", "execution": metadata,
            "responses": {}}
        path.write_text(json.dumps(data), encoding="utf-8")
        old = replay(tmp_path, "old", "public-text-single-red")
        assert main(["history", old, str(path), "-f", "json"]) == 0
        before, after = json.loads(capsys.readouterr().out)
        assert "execution" not in before
        assert after["execution"] == metadata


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


def test_profile_gates_candidate_and_preserves_regressions(tmp_path, capsys):
    before = replay(tmp_path, "before", "public-text-single-red")
    after = replay(tmp_path, "after", "public-json-single-red")
    profile = tmp_path / "ci.toml"
    example = Path(__file__).resolve().parents[1] / "examples" / "mock-ci.toml"
    strict = example.read_text(encoding="utf-8")
    profile.write_text(strict, encoding="utf-8")
    options = ["--profile", str(profile), "-f", "json"]
    assert main(["compare", before, before, *options]) == 1
    report = json.loads(capsys.readouterr().out)["after"]
    assert report["gate"]["failures"] == ["min_correct", "max_incomplete"]
    relaxed = strict.replace("95", "1").replace("incomplete = 0", "incomplete = 99")
    profile.write_text(relaxed, encoding="utf-8")
    assert main(["evaluate", after, *options]) == 0
    assert main(["compare", before, after, *options]) == 1
    assert main(["evaluate", after, *options, "--min-correct", "0"]) == 2
    assert main(["evaluate", after, *options, "-o", str(profile)]) == 2
    assert profile.read_text(encoding="utf-8") == relaxed
    for invalid in (relaxed + "\ntypo = 1", relaxed.replace("mock", "recorded"),
                    relaxed.replace("99", "true"), relaxed.replace("99", "101"), ""):
        profile.write_text(invalid, encoding="utf-8")
        assert main(["evaluate", after, *options]) == 2


def test_profile_rejects_one_unexpected_answer_at_99_correct(tmp_path, capsys):
    profile = Path(__file__).resolve().parents[1] / "examples" / "mock-ci.toml"
    path = tmp_path / "complete.json"
    responses = {
        key: {"text": json.dumps({"label": label}), "finish_reason": "stop"}
        for key, _, label in policy_cases()
    }
    data = {"model": "fixture", "source": "mock", "responses": responses}
    args = ["evaluate", str(path), "--profile", str(profile), "-f", "json"]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["gate"]["failures"] == []
    responses["restricted-text-single-red"] = responses["public-text-single-red"]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["counts"]["correct"] == 99
    assert report["gate"]["failures"] == ["max_unexpected_answer"]


def test_file_digest_includes_bom_and_crlf(tmp_path, capsys):
    path = tmp_path / "replay.json"
    raw = b'\xef\xbb\xbf{"model":"fixture","responses":{}}\r\n'
    path.write_bytes(raw)
    assert main(["evaluate", str(path), "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["replay_sha256"] == hashlib.sha256(raw).hexdigest()


def test_reject_mixed_evidence_and_overwrite(tmp_path):
    before = replay(tmp_path, "before", "public-text-single-red")
    after = replay(tmp_path, "after", "public-json-single-red", "recorded")
    for command in ("compare", "history", "report"):
        assert main([command, before, after]) == 2
    assert main(["report", before, "-o", before]) == 2
    assert main(["evaluate", before, "--min-correct", "1"]) == 0
