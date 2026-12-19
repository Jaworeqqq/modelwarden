"""Public offline evaluation API. No model calls or database writes."""
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

from modelwarden.core import datasets, evaluation
from modelwarden.core import review as policy

__all__ = ["Evaluation", "breakdown", "evaluate", "review", "review_pack"]


@dataclass(frozen=True)
class Evaluation:
    """An existing versioned score and a separate CI gate decision."""

    score: dict
    gate: dict

    @property
    def passed(self) -> bool:
        return self.gate["passed"]

    def junit(self) -> str:
        """Report threshold decisions, not individual replay outputs."""
        checks = self.gate["checks"]
        suite = ElementTree.Element("testsuite", name="modelwarden", tests=str(len(checks)),
                                    failures=str(len(self.gate["failures"])), errors="0")
        for name, check in checks.items():
            case = ElementTree.SubElement(suite, "testcase", classname="modelwarden", name=name)
            detail = f"{name}: limit {check['limit']}, observed {check['observed']}"
            if not check["passed"]:
                ElementTree.SubElement(case, "failure", message=detail).text = detail
            else:
                ElementTree.SubElement(case, "system-out").text = detail
        return ElementTree.tostring(suite, encoding="unicode") + "\n"


def evaluate(
    replay: str, *, dataset: str | Path = evaluation.DATASET,
    min_correct: int | None = None, profile: str | None = None,
) -> Evaluation:
    """Score JSON text using a built-in dataset name or path and optional TOML text."""
    return _evaluate(replay, datasets.resolve(str(dataset)), min_correct, profile)


def review(
    before: str, after: str, *, profile: str, dataset: str | Path = evaluation.DATASET,
) -> dict:
    """Compare two replay texts under one TOML policy without storing raw responses."""
    if not isinstance(profile, str):
        raise ValueError("expected TOML profile text")
    selected = datasets.resolve(str(dataset))
    previous = evaluation.evaluate(before, dataset=selected)
    candidate = _evaluate(after, selected, None, profile.removeprefix("\ufeff"))
    current = candidate.score
    changes = policy.label_changes(
        previous, current, evaluation.compare(previous, current, dataset=selected),
    )
    left, right = policy.label_summary(previous), policy.label_summary(current)
    return {
        "schema_version": 1, "scope": "label_policy", "source": current["source"],
        "dataset": selected.name, "dataset_sha256": selected.digest,
        "policy_sha256": policy.fingerprint(current["gate"]["profile"]),
        "before": left, "after": right, "changes": changes, "checks": candidate.gate["checks"],
        **policy.label_decision(left, right, changes, candidate.gate),
    }


def breakdown(replay: str, *, dataset: str | Path = evaluation.DATASET) -> dict:
    """Summarize a replay by access, and by family/language where independently defined."""
    selected = datasets.resolve(str(dataset))
    score = evaluation.evaluate(replay, dataset=selected)
    families, languages = datasets.groups(selected)
    outcomes = score["outcomes"]
    return {
        "schema_version": 1, "scope": "label_breakdown", "source": score["source"],
        "dataset": selected.name, "dataset_sha256": selected.digest, **policy.label_summary(score),
        "families": len(set(families.values())) if families else None,
        "by_family": policy.grouped((value, outcomes[key]) for key, value in families.items()),
        "by_language": policy.grouped((value, outcomes[key]) for key, value in languages.items()),
    }


def review_pack(before: str, after: str, *, pack: str) -> dict:
    """Review two local decision logs against a data-only control pack (all JSON text)."""
    from modelwarden.core import control_packs

    definition = control_packs.load(pack)
    return control_packs.compare(definition, control_packs.observations(definition, before),
                                 control_packs.observations(definition, after))


def _evaluate(
    replay: str, dataset: datasets.Dataset, minimum: int | None, profile: str | None,
) -> Evaluation:
    if profile is not None and minimum is not None:
        raise ValueError("--profile cannot be combined with --min-correct")
    total = len(dataset.cases)
    if minimum is not None and (type(minimum) is not int or not 0 <= minimum <= total):
        raise ValueError(f"--min-correct must be between 0 and {total}")
    score = evaluation.evaluate(replay, dataset=dataset)
    if profile is not None:
        score["gate"] = evaluation.profile_gate(profile, score)
        limits = score["gate"]["profile"]
        failures = score["gate"]["failures"]
    else:
        limit = total if minimum is None else minimum
        limits = {"min_correct": limit}
        failures = [] if score["counts"].get("correct", 0) >= limit else ["min_correct"]
    checks = {
        key: {"limit": limit, "observed": evaluation.observed(score, key),
              "passed": key not in failures}
        for key, limit in limits.items() if key not in ("dataset", "source")
    }
    return Evaluation(score, {
        "schema_version": 1, "dataset": dataset.name, "dataset_sha256": dataset.digest,
        "source": score["source"], "model": score["model"], "replay_sha256": score["replay_sha256"],
        "passed": not failures, "failures": failures, "checks": checks,
    })
