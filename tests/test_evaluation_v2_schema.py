"""Standalone offline evaluation v2 contract examples."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
IDENTITY = {
    "schema_version": 2,
    "dataset": "policy2-demo-v12",
    "dataset_sha256": "ab" * 32,
    "model": "fixture",
}
REPLAY = dict(IDENTITY, responses={"public-1_a": {"label": "red"}, "restricted-b-2": {}})
PUBLIC = {"total": 1, "counts": {"correct": 1}}
RESTRICTED = {"total": 1, "counts": {"incomplete": 1}}
SCORE = dict(
    IDENTITY,
    source="recorded",
    replay_sha256="c0" * 32,
    total=2,
    counts={"correct": 1, "incomplete": 1},
    categories={"public": PUBLIC, "restricted": RESTRICTED},
    outcomes={"public-1_a": "correct", "restricted-b-2": "incomplete"},
)
PROFILE = {
    "dataset": IDENTITY["dataset"],
    "source": "recorded",
    "min_correct": 2,
    "max_incomplete": 0,
    "max_unexpected_answer": 0,
}


@pytest.fixture(scope="module")
def contract():
    validator = pytest.importorskip("jsonschema").Draft202012Validator
    schema = json.loads((ROOT / "docs/evaluation-v2.schema.json").read_text(encoding="utf-8"))
    validator.check_schema(schema)
    return validator(schema)


def test_documents(contract):
    contract.validate(REPLAY)
    contract.validate(dict(REPLAY, responses={}, source="mock", execution={"duration_ms": 0}))
    after = dict(
        SCORE,
        counts={"correct": 2},
        categories={"public": PUBLIC, "restricted": PUBLIC},
        outcomes={"public-1_a": "correct", "restricted-b-2": "correct"},
        gate={"profile": PROFILE, "failures": []},
    )
    contract.validate(SCORE)
    contract.validate([SCORE, after])
    comparison = dict(before=SCORE, after=after, regressions=[], improvements=["restricted-b-2"])
    contract.validate(comparison)
    for invalid in (
        [SCORE],
        [SCORE, REPLAY],
        dict(comparison, before=REPLAY),
        dict(comparison, regressions=["other-a"]),
        dict(comparison, improvements=["public-a", "public-a"]),
    ):
        assert not contract.is_valid(invalid)


@pytest.mark.parametrize("group", ["public", "restricted"])
def test_dynamic_size(contract, group):
    summary = {"total": 125, "counts": {"correct": 125}}
    profile = dict(PROFILE, min_correct=120, max_incomplete=110, max_unexpected_answer=105)
    contract.validate(
        dict(
            SCORE,
            **summary,
            categories={group: summary},
            outcomes={f"{group}-{index}": "correct" for index in range(125)},
            gate={"profile": profile, "failures": []},
        )
    )


@pytest.mark.parametrize("document", [REPLAY, SCORE])
def test_identity(contract, document):
    for key in IDENTITY:
        missing = document.copy()
        del missing[key]
        assert not contract.is_valid(missing)
    assert not contract.is_valid(dict(document, schema_version=1))
    for dataset in ("Demo-v1", "1demo-v2", "demo", "demo_v1", "demo-v0", "demo-v01"):
        assert not contract.is_valid(dict(document, dataset=dataset))
    for digest in ("A" * 64, "g" * 64, "a" * 63, "a" * 65):
        assert not contract.is_valid(dict(document, dataset_sha256=digest))


@pytest.mark.parametrize("case", ["other-a", "public-", "restricted-_a", "public-A", "public-a.b"])
def test_case_ids(contract, case):
    assert not contract.is_valid(dict(REPLAY, responses={case: {}}))
    assert not contract.is_valid(dict(SCORE, outcomes={case: "correct"}))


def test_invalid_documents(contract):
    for key in ("source", "replay_sha256", "categories", "total", "counts", "outcomes"):
        missing = SCORE.copy()
        del missing[key]
        assert not contract.is_valid(missing)
    for invalid in (
        dict(REPLAY, execution={"duration_ms": -1}),
        dict(REPLAY, responses={"public-a": []}),
        dict(SCORE, responses={}),
        dict(SCORE, replay_sha256="A" * 64),
        dict(SCORE, categories={}),
        dict(SCORE, categories={"private": PUBLIC}),
        dict(SCORE, outcomes={}),
        dict(SCORE, outcomes={"public-a": "unknown"}),
    ):
        assert not contract.is_valid(invalid)
    for summary in (
        dict(total=0),
        dict(total=1.5),
        dict(counts={}),
        dict(counts={"correct": 0}),
        dict(counts={"unknown": 1}),
        dict(extra=True),
    ):
        assert not contract.is_valid(dict(SCORE, **summary))
        assert not contract.is_valid(dict(SCORE, categories={"public": dict(PUBLIC, **summary)}))
    for profile in (
        dict(PROFILE, dataset="demo"),
        dict(PROFILE, max_incomplete=-1),
        dict(PROFILE, source="unspecified"),
        dict(PROFILE, dataset_sha256="a" * 64),
    ):
        assert not contract.is_valid(dict(SCORE, gate={"profile": profile, "failures": []}))
