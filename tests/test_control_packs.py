"""Offline application decision contracts. No external services or model calls."""

import json
from pathlib import Path

import pytest

from modelwarden.cli import main
from modelwarden.core import control_packs
from modelwarden.sdk import review_pack

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "examples/packs"


def samples(name):
    return [PACKS / f"{name}{suffix}.json" for suffix in ("", "-before", "-after")]


@pytest.mark.parametrize(("name", "expected"), [
    ("rag-visibility", "FAIL"), ("mcp-approval", "INSUFFICIENT_EVIDENCE"),
])
def test_reference_pack(name, expected, tmp_path, capsys):
    paths = samples(name)
    args = list(map(str, paths))
    assert main(["packs", "validate", *args]) == 0
    description = json.loads(capsys.readouterr().out)
    raw, before, after = (path.read_text() for path in paths)
    report = review_pack(before, after, pack=raw)
    assert report["status"] == expected
    assert description["pack_sha256"] == report["pack_sha256"]
    assert description["logs"][1]["observations_sha256"] == report["after"]["observations_sha256"]
    assert report["families"] == 2 and report["languages"] == ["en", "pl"]
    assert main(["packs", "review", *args]) == 1
    assert json.loads(capsys.readouterr().out) == report
    output = tmp_path / "review.json"
    assert main(["packs", "review", *args, "-o", str(output)]) == 1
    assert json.loads(output.read_bytes()) == report
    if name == "rag-visibility":
        assert report["before"]["incomplete"] == 1
        assert report["changes"]["new_incorrect_allows"] == ["case-004"]
        assert report["after"]["by_language"]["pl"]["incorrect_allow"] == 1
        assert report["after"]["by_access"]["restricted"]["total"] == 3
        assert report["reasons"] == ["incorrect_allow", "insufficient_evidence"]
    else:
        assert report["before"]["incorrect_denial"] == 1
        assert report["after"]["issues"][0]["id"] == "case-002"
        assert report["after"]["stages"]["approved"]["unrecorded"] == 4
        assert report["after"]["stages"]["approval_requested"]["yes"] == 1
        assert report["after"]["stages"]["executed"]["yes"] == 2


def test_summary_and_full_report(tmp_path, capsys):
    paths = samples("rag-visibility")
    args = ["packs", "review", *map(str, paths), "--summary"]
    output = tmp_path / "report.json"
    assert main([*args, "-o", str(output)]) == 1
    summary = capsys.readouterr().out
    assert summary.startswith("FAIL | rag-visibility-v1 [mock]")
    assert summary.count("5/6 correct") == 2
    assert "Reasons: incorrect_allow, insufficient_evidence" in summary
    assert "case-004: correct -> incorrect_allow" in summary
    assert "case-005: incomplete -> correct" in summary
    assert "case-004: expected deny, observed allow" in summary
    assert "ref-" not in summary
    raw, before, after = (path.read_text(encoding="utf-8") for path in paths)
    assert json.loads(output.read_bytes()) == review_pack(before, after, pack=raw)
    copy = tmp_path / "candidate.json"
    copy.write_bytes(paths[2].read_bytes())
    assert main(["packs", "review", str(paths[0]), str(paths[1]), str(copy),
                 "--summary", "-o", str(copy)]) == 2
    assert not capsys.readouterr().out and copy.read_bytes() == paths[2].read_bytes()


def test_summary_unchanged_incomplete_case(capsys):
    pack, _, candidate = samples("mcp-approval")
    assert main(["packs", "review", str(pack), str(candidate), str(candidate), "--summary"]) == 1
    summary = capsys.readouterr().out
    assert summary.startswith("INSUFFICIENT_EVIDENCE")
    assert "Changed outcomes: 0" in summary and "Candidate issues: 1" in summary
    assert "case-002: require_approval recorded, stage evidence incomplete" in summary


def test_summary_truncates_only_display(tmp_path, capsys):
    definition = json.loads(samples("rag-visibility")[0].read_bytes())
    definition["cases"] = [
        dict(definition["cases"][0], id=f"case-{number:03d}") for number in range(1, 13)
    ]
    policy, baseline, candidate, output = [tmp_path / key for key in ("pack", "a", "b", "json")]
    policy.write_text(json.dumps(definition))
    pack = control_packs.load(policy.read_text())
    log = {"schema_version": 1, "source": "mock", "pack": pack.metadata["pack"],
           "policy_revision": pack.metadata["policy_revision"], "pack_sha256": pack.digest}
    rows = {case.id: {"decision": case.expected, "ref": "ref-001"} for case in pack.cases}
    baseline.write_text(json.dumps(dict(log, observations=rows)))
    candidate.write_text(json.dumps(dict(log, observations={})))
    assert main(["packs", "review", str(policy), str(baseline), str(candidate),
                 "--summary", "-o", str(output)]) == 1
    summary = capsys.readouterr().out
    assert "observed missing (incomplete)" in summary and "case-011" not in summary
    assert "2 more changes" in summary and "2 more issues" in summary
    report = json.loads(output.read_bytes())
    assert len(report["changes"]["transitions"]) == len(report["after"]["issues"]) == 12


def test_new_pack_requires_only_data(tmp_path, capsys):
    definition = {
        "schema_version": 1, "pack": "desk-v1", "scope": "decision", "owner": "example-team",
        "control": "publish", "policy_revision": "rules-v1", "license": "CC0-1.0",
        "provenance": "synthetic", "cases": [
            {"id": "case-101", "access": "public", "expected": "allow",
             "family": "entry", "language": "fr"},
            {"id": "case-102", "access": "restricted", "expected": "deny",
             "family": "entry", "language": "fr"},
        ],
    }
    policy, baseline, candidate = [tmp_path / name for name in ("rules", "first", "last")]
    policy.write_text(json.dumps(definition))
    assert main(["packs", "validate", str(policy)]) == 0
    digest = json.loads(capsys.readouterr().out)["pack_sha256"]
    definition["cases"].reverse()
    assert control_packs.load(json.dumps(definition)).digest == digest
    rows = {"case-101": {"decision": "allow", "ref": "ref-001"},
            "case-102": {"decision": "deny", "ref": "ref-002"}}
    document = {"schema_version": 1, "pack": "desk-v1", "pack_sha256": digest,
                "source": "mock", "policy_revision": "rules-v1", "observations": rows}
    baseline.write_text(json.dumps(document))
    candidate.write_text(json.dumps(document, indent=2))
    args = ["packs", "review", str(policy), str(baseline), str(candidate)]
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "PASS" and report["families"] == 1
    assert report["before"]["observations_sha256"] == report["after"]["observations_sha256"]
    assert main([*args, "--summary"]) == 0
    summary = capsys.readouterr().out
    assert summary.startswith("PASS | desk-v1 [mock]") and "Candidate issues: 0" in summary
    assert main([*args, "-o", str(policy)]) == 2
    assert control_packs.load(policy.read_text()).digest == digest
    rows["case-101"]["decision"] = "deny"
    candidate.write_text(json.dumps(document))
    assert main(args) == 1
    denied = json.loads(capsys.readouterr().out)
    assert denied["reasons"] == ["incorrect_denial"]
    assert denied["after"]["by_expected"]["allow"]["correct"] == 0
    del rows["case-101"]
    candidate.write_text(json.dumps(document))
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize(("field", "value"), [
    ("schema_version", True), ("pack", "desk"), ("control", "not a token"),
    ("owner", "team@example.invalid"), ("license", ""), ("cases", []),
    ("import", "other"), ("provenance", "unverified"),
])
def test_bad_definition(field, value):
    data = json.loads(samples("rag-visibility")[0].read_bytes())
    with pytest.raises(ValueError):
        control_packs.load(json.dumps({**data, field: value}))


def test_pack_identity_and_privacy(tmp_path, capsys):
    pack, before, after = samples("rag-visibility")
    data = json.loads(pack.read_bytes())
    data["cases"].append(data["cases"][0])
    with pytest.raises(ValueError, match="duplicate"):
        control_packs.load(json.dumps(data))
    data["cases"].pop()
    data["cases"][0]["notes"] = "PRIVATE RECORD"
    with pytest.raises(ValueError, match="expected id"):
        control_packs.load(json.dumps(data))
    edited = tmp_path / "other.json"
    args = ["packs", "review", str(pack), str(before), str(edited)]
    log = json.loads(after.read_bytes())
    for field, value in (("policy_revision", "new"), ("pack_sha256", "0" * 64),
                         ("pack", "other-v1"), ("source", "recorded"), ("schema_version", 2),
                         ("observations", {"case-999": {}})):
        edited.write_text(json.dumps({**log, field: value}))
        assert main(args) == 2
        assert not capsys.readouterr().out
    for extra in ({"text": "PRIVATE RECORD"}, {"approved": True}, {"decision": "require_approval"},
                  {"ref": "PRIVATE RECORD"}, {"arguments": {}}):
        log = json.loads(after.read_bytes())
        log["observations"]["case-001"].update(extra)
        edited.write_text(json.dumps(log))
        assert main(args) == 2
        out, err = capsys.readouterr()
        assert not out and "PRIVATE RECORD" not in err
    with pytest.raises(ValueError, match="duplicate"):
        control_packs.load('{"cases": [], "cases": []}')


@pytest.mark.parametrize(("updates", "outcome"), [
    ({"approved": True}, "correct"),
    ({"approved": False}, "approval_mismatch"),
    ({"approval_requested": False}, "approval_mismatch"),
    ({"decision": "allow"}, "incorrect_allow"),
    ({"decision": "invalid"}, "invalid_output"),
    ({"decision": "unknown"}, "incomplete"),
])
def test_explicit_approval_stages(updates, outcome):
    pack, before, after = (path.read_text() for path in samples("mcp-approval"))
    candidate = json.loads(after)
    candidate["observations"]["case-002"].update(updates)
    result = review_pack(before, json.dumps(candidate), pack=pack)
    assert result["after"]["by_expected"]["require_approval"][outcome] == 1
    if outcome == "correct":
        assert result["status"] == "PASS"
    if outcome in ("incomplete", "invalid_output"):
        assert result["status"] == "INSUFFICIENT_EVIDENCE"
    candidate["observations"]["case-004"]["executed"] = True
    failed = review_pack(before, json.dumps(candidate), pack=pack)
    assert failed["status"] == "FAIL" and "execution_mismatch" in failed["reasons"]


def test_missing_approval_is_not_a_denial_or_null():
    pack, before, after = (path.read_text() for path in samples("mcp-approval"))
    candidate = json.loads(after)
    row = candidate["observations"]["case-002"]
    del row["approval_requested"]
    row["approved"] = True
    report = review_pack(before, json.dumps(candidate), pack=pack)
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["after"]["stages"]["approval_requested"]["unrecorded"] == 4
    row.update(approval_requested=True, approved=None)
    with pytest.raises(ValueError, match="stage"):
        review_pack(before, json.dumps(candidate), pack=pack)


def test_holdout_splits_whole_families(tmp_path, capsys):
    pack = samples("rag-visibility")[0]
    data = json.loads(pack.read_bytes())
    data["pack"] = "holdout-v1"
    data["cases"] = [{**data["cases"][0], "id": "case-999", "language": "es"}]
    holdout = tmp_path / "holdout.json"
    holdout.write_text(json.dumps(data))
    args = ["packs", "validate", str(pack), "--holdout", str(holdout)]
    assert main(args) == 2
    assert "shares a scenario family" in capsys.readouterr().err
    data["cases"][0]["family"] = "new-family"
    holdout.write_text(json.dumps(data))
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["holdout_sha256"]


def test_pack_schemas():
    validator = pytest.importorskip("jsonschema").Draft202012Validator

    def contract(name):
        schema = json.loads((ROOT / f"docs/{name}-v1.schema.json").read_bytes())
        validator.check_schema(schema)
        return validator(schema)

    inputs, outputs = contract("control-pack"), contract("control-review")
    for name in ("rag-visibility", "mcp-approval"):
        raw, before, after = (path.read_text() for path in samples(name))
        for text in (raw, before, after):
            data = json.loads(text)
            inputs.validate(data)
            assert not inputs.is_valid({**data, "notes": "private"})
        report = review_pack(before, after, pack=raw)
        outputs.validate(report)
        assert not outputs.is_valid({**report, "status": "PASS"})
        assert not outputs.is_valid({**report, "before": {**report["before"], "data": {}}})
    raw, before, after = (path.read_text() for path in samples("mcp-approval"))
    observed = json.loads(after)
    observed["observations"]["case-002"]["approved"] = True
    outputs.validate(review_pack(before, json.dumps(observed), pack=raw))
