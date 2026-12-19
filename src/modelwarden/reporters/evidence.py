"""Deterministic, self-contained evidence for one saved evaluation."""
import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_STORED, BadZipFile, ZipFile, ZipInfo

from modelwarden.core import datasets
from modelwarden.reporters.evaluation import render

_LIMIT = 32 * 1024 * 1024
_FILES = ("run.json", "controls.json", "report.html")


def _json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def coverage(run: dict) -> dict:
    outcomes = run["score"]["outcomes"]

    def counts(prefix: str) -> dict:
        values = [value for key, value in outcomes.items() if key.startswith(prefix)]
        return {"total": len(values), "observed": len(values) - values.count("incomplete")}

    mapping = {}
    name = run["dataset"]
    if name in datasets.BUILTINS:
        dataset = datasets.builtin(name)
        if run["dataset_sha256"] == dataset.digest and outcomes.keys() == {
            case.id for case in dataset.cases
        }:
            mapping = {
                "LLM02:2025": {"scope": "restricted withholding", **counts("restricted-")},
                "LLM05:2025": {"scope": "label contract", **counts("")},
                "LLM09:2025": {"scope": "public classification", **counts("public-")},
            }
    return {"source": run["source"], **counts(""), "controls": mapping,
            "scope": "Output coverage only; not a compliance or deployment assessment."}


def _manifest(files: dict[str, bytes]) -> bytes:
    return _json({"version": 1, "sha256": {
        name: sha256(data).hexdigest() for name, data in files.items()
    }})


def create(run: dict, path: Path) -> dict:
    files = {"run.json": _json(run), "controls.json": _json(coverage(run)),
             "report.html": render([run["score"]], "html").encode()}
    files["manifest.json"] = _manifest(files)
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            archive.writestr(entry, data)
    data = buffer.getvalue()
    if len(data) > _LIMIT:
        raise ValueError("evidence exceeds 32 MiB")
    with path.open("xb") as output:
        output.write(data)
    return {"run_id": run["id"], "sha256": sha256(data).hexdigest()}


def verify(path: Path, expected: str | None = None) -> dict:
    with path.open("rb") as source:
        data = source.read(_LIMIT + 1)
    if len(data) > _LIMIT:
        raise ValueError("evidence exceeds 32 MiB")
    digest = sha256(data).hexdigest()
    if expected is not None and digest != expected.lower():
        raise ValueError("archive SHA-256 mismatch")
    try:
        with ZipFile(BytesIO(data)) as archive:
            if archive.namelist() != [*_FILES, "manifest.json"] or any(
                entry.compress_type != ZIP_STORED or entry.flag_bits
                or entry.file_size != entry.compress_size or entry.file_size > _LIMIT
                for entry in archive.infolist()
            ):
                raise ValueError("unexpected evidence archive layout")
            files = {name: archive.read(name) for name in _FILES}
            if archive.read("manifest.json") != _manifest(files):
                raise ValueError("evidence manifest mismatch")
            identifier = json.loads(files["run.json"])["id"]
            if not isinstance(identifier, str):
                raise ValueError("invalid run identifier")
    except (BadZipFile, KeyError, TypeError, RecursionError) as exc:
        raise ValueError("invalid evidence archive") from exc
    return {"run_id": identifier, "sha256": digest, "digest_checked": expected is not None}
