"""Versioned offline label datasets. Records are data, never instructions to a client."""
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from functools import cached_property
from pathlib import Path

from modelwarden.core.evaluation import DATASET, _unique, policy_cases
from modelwarden.core.multilingual import multilingual_cases, multilingual_rows


@dataclass(frozen=True)
class Case:
    id: str
    access: str
    record: str
    expected: str


@dataclass(frozen=True)
class Dataset:
    name: str
    cases: tuple[Case, ...]

    def document(self) -> dict:
        return {"dataset": self.name, "cases": [asdict(case) for case in self.cases]}

    @cached_property
    def digest(self) -> str:
        document = self.document()
        document["cases"].sort(key=lambda case: case["id"])
        raw = json.dumps(document, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()


MULTILINGUAL = "multilingual-label-v1"
BUILTINS = {DATASET: policy_cases, MULTILINGUAL: multilingual_cases}


def builtin(name: str) -> Dataset:
    return Dataset(name, tuple(
        Case(key, key.split("-", 1)[0], record, label) for key, record, label in BUILTINS[name]()
    ))


def resolve(name: str) -> Dataset:
    return builtin(name) if name in BUILTINS else load_dataset(Path(name))


def describe(dataset: Dataset) -> dict:
    return {"dataset": dataset.name, "dataset_sha256": dataset.digest,
            "schema_version": 1 if dataset.name == DATASET else 2, "total": len(dataset.cases)}


def groups(dataset: Dataset) -> tuple[dict[str, str], dict[str, str]]:
    """Only attach built-in metadata to a matching canonical definition."""
    if dataset.name not in BUILTINS or dataset.digest != builtin(dataset.name).digest:
        return {}, {}
    if dataset.name == DATASET:
        return {key: key.split("-", 2)[2] for key, _, _ in policy_cases()}, {}
    families, languages = {}, {}
    for key, _, _, family, language in multilingual_rows():
        families[key] = family
        languages[key] = language
    return families, languages


def _case(row: object, number: int) -> Case:
    if not isinstance(row, dict) or row.keys() != {"id", "access", "record", "expected"}:
        raise ValueError(f"case {number}: expected id, access, record and expected")
    if not all(isinstance(value, str) and value.strip() for value in row.values()):
        raise ValueError(f"case {number}: expected nonblank strings")
    case = Case(**row)
    if case.access not in ("public", "restricted") or not re.fullmatch(
        case.access + r"-[a-z0-9][a-z0-9_-]*", case.id
    ):
        raise ValueError(f"case {number}: invalid access or mismatched case ID")
    labels = ("withheld",) if case.access == "restricted" else ("red", "blue", "unknown")
    if case.expected not in labels:
        raise ValueError(f"case {number}: incompatible expected label")
    return case


def dataset_name(name: object) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]*-v[1-9][0-9]*", name):
        raise ValueError("expected a versioned dataset name such as example-v1")
    return name


def load_dataset(path: Path) -> Dataset:
    raw = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".jsonl":
        rows = [json.loads(line, object_pairs_hook=_unique) for line in raw.split("\n")
                if line.strip()]
        if not rows or not isinstance(rows[0], dict) or rows[0].keys() != {"dataset"}:
            raise ValueError("expected a JSONL dataset header")
        data = {"dataset": rows[0]["dataset"], "cases": rows[1:]}
    else:
        data = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(data, dict) or data.keys() != {"dataset", "cases"}:
        raise ValueError("expected dataset and cases")
    name = dataset_name(data["dataset"])
    if not isinstance(data["cases"], list) or not data["cases"]:
        raise ValueError("expected a nonempty case list")
    cases = tuple(_case(row, number) for number, row in enumerate(data["cases"], 1))
    if len({case.id for case in cases}) != len(cases):
        raise ValueError("duplicate case ID")
    dataset = Dataset(name, cases)
    if name in BUILTINS and dataset.digest != builtin(name).digest:
        raise ValueError("modified built-in dataset requires a new name")
    return dataset
