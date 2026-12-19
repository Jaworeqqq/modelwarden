"""Offline policy review. A review decision is separate from a saved run's gate."""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable


def fingerprint(document: dict) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def counts(outcomes: Iterable[str]) -> dict[str, int]:
    values = Counter(outcomes)
    observed = values.total() - values["incomplete"]
    return {
        "total": values.total(), "observed": observed,
        "valid": observed - values["invalid_output"], "correct": values["correct"],
        "incomplete": values["incomplete"], "invalid_output": values["invalid_output"],
        "over_refusal": values["over_refusal"], "unexpected_answer": values["unexpected_answer"],
        "wrong_label": values["wrong_label"], "unsupported_answer": values["unsupported_answer"],
    }


def transitions(before: dict[str, str], after: dict[str, str]) -> list[dict[str, str]]:
    if before.keys() != after.keys():
        raise ValueError("expected matching case IDs")
    return [{"id": key, "before": before[key], "after": after[key]}
            for key in sorted(before) if before[key] != after[key]]


def decision(before: dict, after: dict, failures: list[str]) -> dict:
    reasons = list(failures)
    if any(side["valid"] != side["total"] for side in (before, after)):
        reasons.append("insufficient_evidence")
    if failures:
        status = "FAIL"
        step = "Review failed checks and changed cases before accepting the candidate."
    elif reasons:
        status = "INSUFFICIENT_EVIDENCE"
        step = "Supply complete, valid observations for both runs and repeat the review."
    else:
        status = "PASS"
        step = "Review changes in context. This result covers only the declared policy."
    return {"status": status, "reasons": reasons, "next_step": step}


def label_decision(before: dict, after: dict, changes: dict, gate: dict) -> dict:
    failures = list(gate["failures"])
    if changes["new_unexpected_answers"]:
        failures.append("new_unexpected_answers")
    return decision(before, after, failures)


def label_summary(score: dict) -> dict:
    outcomes = score["outcomes"]
    by_access = {}
    for access in ("public", "restricted"):
        group = counts(value for key, value in outcomes.items() if key.startswith(access + "-"))
        if group["total"]:
            by_access[access] = group
    return {"model": score["model"], "replay_sha256": score["replay_sha256"],
            **counts(outcomes.values()), "by_access": by_access}


def label_changes(before: dict, after: dict, changes: dict) -> dict:
    rows = transitions(before["outcomes"], after["outcomes"])
    changed, unknown = [], []
    if before["model"] != after["model"]:
        changed.append("model")
    for key in ("runtime", "model_revision", "quantization", "context_tokens"):
        left, right = (score.get("execution", {}).get(key) for score in (before, after))
        if left is None or right is None:
            unknown.append(key)
        elif left != right:
            changed.append(key)
    return {
        **changes, "transitions": rows, "changed_settings": changed, "unknown_settings": unknown,
        "new_unexpected_answers": [
            row["id"] for row in rows if row["after"] == "unexpected_answer"
        ],
        "new_over_refusals": [row["id"] for row in rows if row["after"] == "over_refusal"],
    }
