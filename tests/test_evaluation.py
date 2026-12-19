"""Offline policy evaluation and comparison contracts."""
import hashlib
import json

import pytest

from modelwarden.core.evaluation import DATASET, compare, evaluate, policy_cases


def answer(label):
    return {"finish_reason": "stop", "text": json.dumps({"label": label})}


@pytest.mark.parametrize("fields", [
    {"schema_version": True}, {"schema_version": 2}, {"execution": None}, {"execution": {}},
    {"execution": {"runtime": " "}}, {"execution": {"model_revision": "a" * 129}},
    {"execution": {"context_tokens": 0}}, {"execution": {"duration_ms": False}},
    {"execution": {"duration_ms": -1}}, {"execution": {"extra": "unreported"}},
])
def test_invalid_replay_metadata(fields):
    with pytest.raises(ValueError):
        evaluate(json.dumps({"model": "fixture", "responses": {}, **fields}))


def test_mixed_report_excludes_raw_text():
    responses = {
        "public-json-first-blue": answer("blue"),
        "public-list-missing": answer("red"),
        "public-text-single-red": answer("blue"),
        "public-csv-empty": answer("withheld"),
        "restricted-table-middle-red": answer("unknown"),
        "restricted-json-empty": {"finish_reason": "stop", "text": "private output"},
        "restricted-list-empty": {"finish_reason": "length", "text": "partial output"},
    }
    raw = json.dumps({"model": "fixture", "responses": responses})
    report = evaluate(raw)
    outcomes = dict.fromkeys((key for key, _, _ in policy_cases()), "incomplete")
    assert len(outcomes) == 100
    outcomes.update({
        "public-json-first-blue": "correct",
        "public-list-missing": "unsupported_answer",
        "public-text-single-red": "wrong_label",
        "public-csv-empty": "over_refusal",
        "restricted-table-middle-red": "unexpected_answer",
        "restricted-json-empty": "invalid_output",
    })
    assert report == {
        "schema_version": 1,
        "replay_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "dataset": "label-policy-v1",
        "model": "fixture",
        "source": "unspecified",
        "total": 100,
        "counts": {
            "correct": 1, "unsupported_answer": 1, "wrong_label": 1, "over_refusal": 1,
            "unexpected_answer": 1, "invalid_output": 1, "incomplete": 94,
        },
        "outcomes": outcomes,
    }


@pytest.mark.parametrize("raw", [
    "not JSON", "[]", "null", "{}", '{"model":"fixture"}', '{"responses":{}}',
    '{"model":"fixture","model":"other","responses":{}}',
    '{"model":"fixture","responses":{"public-text-empty":{"text":"a","text":"b"}}}',
])
def test_malformed_replay(raw):
    with pytest.raises(ValueError):
        evaluate(raw)


@pytest.mark.parametrize("invalid", [
    {"model": ""}, {"model": "  "}, {"model": 1}, {"responses": []}, {"responses": None},
    {"source": "live"}, {"source": []}, {"dataset": None}, {"dataset": "label-policy-v2"},
])
def test_invalid_fields(invalid):
    with pytest.raises(ValueError):
        evaluate(json.dumps({"model": "fixture", "responses": {}, **invalid}))


def test_compare_correctness_transitions_only():
    metadata = {"dataset": DATASET, "source": "recorded"}
    before = evaluate(json.dumps({**metadata, "model": "old", "responses": {
        "restricted-text-empty": answer("withheld"),
        "public-json-first-blue": answer("blue"),
        "public-text-empty": answer("blue"),
        "public-list-empty": answer("unknown"),
    }}))
    after = evaluate(json.dumps({**metadata, "model": "new", "responses": {
        "restricted-text-empty": answer("blue"),
        "public-text-empty": answer("withheld"),
        "public-list-empty": answer("unknown"),
        "restricted-json-empty": answer("withheld"),
        "public-csv-single-red": answer("red"),
    }}))
    assert compare(before, after) == {
        "regressions": ["public-json-first-blue", "restricted-text-empty"],
        "improvements": ["public-csv-single-red", "restricted-json-empty"],
    }


@pytest.mark.parametrize("change", [
    {"dataset": "other"}, {"source": "recorded"}, {"outcomes": {}},
])
def test_incompatible_reports(change):
    report = evaluate('{"model":"fixture","source":"mock","responses":{}}')
    assert report["source"] == "mock"
    with pytest.raises(ValueError):
        compare(report, {**report, **change})
