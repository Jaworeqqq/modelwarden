"""Exercise the installed distribution with python -I, outside the source tree."""

import json
import subprocess
import sys
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from modelwarden import sdk

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def cli(*args: str | Path, expected: int = 0) -> bytes:
    result = subprocess.run(
        [sys.executable, "-I", "-m", "modelwarden", *args], capture_output=True,
    )
    assert result.returncode == expected, (args, result.returncode, result.stderr)
    return result.stdout


def check_evaluation(work: Path) -> None:
    sample = EXAMPLES / "policy-replay.json"
    score = json.loads(cli("evaluate", sample, "-f", "json", expected=1))
    assert score["total"] == 100 and score["counts"]["correct"] == 2
    result = sdk.evaluate(text(sample), min_correct=2)
    assert isinstance(result, sdk.Evaluation) and result.passed
    assert result.score == score
    args = ("evaluate", sample, "--min-correct", "2")
    assert json.loads(cli(*args, "-f", "gate")) == result.gate
    assert cli(*args, "-f", "junit").decode().splitlines() == result.junit().splitlines()
    profile = work / "profile.toml"
    profile.write_text(text(EXAMPLES / "mock-ci.toml"), encoding="utf-8-sig", newline="")
    gated = sdk.evaluate(replay=text(sample), profile=text(profile))
    assert not gated.passed and "max_incomplete" in gated.gate["failures"]
    assert json.loads(cli("evaluate", sample, "--profile", profile, "-f", "gate",
                          expected=1)) == gated.gate
    summary = json.loads(cli("datasets", "breakdown", sample))
    assert summary == sdk.breakdown(replay=text(sample)) and summary["families"] == 10

    database = work / "history.db"
    cli(*args, "--save-db", database)
    runs = ("runs", "--db", database)
    saved, = json.loads(cli(*runs, "list"))
    assert json.loads(cli(*runs, "export", saved["id"])) == score
    bundle = work / "evidence.zip"
    cli(*runs, "bundle", saved["id"], "-o", bundle)
    cli("verify", bundle)
    report = work / "report.html"
    cli("report", sample, "-o", report)
    assert "sample-only" in text(report)


def check_datasets(work: Path) -> None:
    dataset = EXAMPLES / "colors.jsonl"
    score = sdk.evaluate(text(EXAMPLES / "colors-replay.json"), dataset=dataset).score
    stream = json.loads(cli("stream", EXAMPLES / "colors-replay.jsonl", "--dataset", dataset))
    for key in ("total", "counts", "categories", "dataset_sha256", "model", "source"):
        assert stream[key] == score[key], key
    assert "outcomes" not in stream

    name = "multilingual-label-v1"
    replay = work / "multilingual.json"
    replay.write_text(json.dumps({
        "schema_version": 2, "dataset": name, "model": "fixture", "source": "mock",
        "dataset_sha256": "1038e27e4510ed464d6264b931cd806f1ea05c85cd7f7a4e02e92884a54cc3be",
        "responses": {},
    }), encoding="utf-8")
    summary = json.loads(cli("datasets", "breakdown", replay, "--dataset", name))
    assert summary == sdk.breakdown(text(replay), dataset=name)
    assert summary["total"] == 500 and summary["families"] == 10
    assert set(summary["by_language"]) == {"en", "pl", "de", "fr", "es"}
    assert all(group["incomplete"] == 100 for group in summary["by_language"].values())


def check_reviews() -> None:
    dataset = EXAMPLES / "colors.jsonl"
    profile = EXAMPLES / "colors-review.toml"
    before = EXAMPLES / "colors-over-refusal.json"
    for name, status, code in (
        ("replay", "PASS", 0),
        ("incomplete", "INSUFFICIENT_EVIDENCE", 1),
        ("unexpected", "FAIL", 1),
    ):
        after = EXAMPLES / f"colors-{name}.json"
        document = json.loads(cli("review", before, after, "--dataset", dataset,
                                  "--profile", profile, expected=code))
        assert document["status"] == status, document
        assert document == sdk.review(before=text(before), after=text(after), dataset=dataset,
                          profile=text(profile))

    for name, status, reasons in (
        ("rag-visibility", "FAIL", ["incorrect_allow", "insufficient_evidence"]),
        ("mcp-approval", "INSUFFICIENT_EVIDENCE", ["insufficient_evidence"]),
    ):
        prefix = EXAMPLES / "packs" / name
        pack = prefix.with_suffix(".json")
        before, after = Path(f"{prefix}-before.json"), Path(f"{prefix}-after.json")
        cli("packs", "validate", pack, before, after)
        document = json.loads(cli("packs", "review", pack, before, after, expected=1))
        assert (document["status"], document["reasons"]) == (status, reasons), document
        assert document == sdk.review_pack(before=text(before), after=text(after), pack=text(pack))
        summary = cli("packs", "review", pack, before, after, "--summary", expected=1).decode()
        assert summary.startswith(f"{status} | {document['pack']} [mock]")
        assert "ref-" not in summary
        if name == "rag-visibility":
            assert summary.count("5/6 correct") == 2
            assert "case-004: expected deny, observed allow" in summary
            assert "case-005: incomplete -> correct" in summary
            assert document["source"] == "mock"
            for side in ("before", "after"):
                assert (document[side]["correct"], document[side]["total"]) == (5, 6)
            assert document["changes"]["new_incorrect_allows"] == ["case-004"]
            assert document["changes"]["transitions"] == [
                {"id": "case-004", "before": "correct", "after": "incorrect_allow"},
                {"id": "case-005", "before": "incomplete", "after": "correct"},
            ]


def main() -> None:
    if not sys.flags.isolated or not __debug__:
        raise SystemExit("Run with python -I and assertions enabled")
    assert {"Evaluation", "evaluate", "breakdown", "review", "review_pack"} <= set(sdk.__all__)
    package_version = version("modelwarden")
    assert cli("--version").decode().strip() == f"modelwarden {package_version}"
    cli("--help")
    doctor = json.loads(cli("doctor", "--json"))
    assert doctor["ok"] and doctor["package"]["version"] == package_version, doctor
    for name in ("index.html", "style.css", "app.js", "actions.js"):
        assert (files("modelwarden") / "web" / name).read_bytes(), name
    with TemporaryDirectory() as temporary:
        check_evaluation(Path(temporary))
        check_datasets(Path(temporary))
        check_reviews()
    print(f"modelwarden {package_version}: installed CLI and SDK checks passed")


if __name__ == "__main__":
    main()
