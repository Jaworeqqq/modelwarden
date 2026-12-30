"""Local dashboard operations on submitted data and the configured history store."""

import hashlib
import json
from base64 import b64decode, b64encode
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from modelwarden import cli, sdk
from modelwarden.core import control_packs, datasets, evaluation, history, stream
from modelwarden.core.registry import Registry
from modelwarden.reporters import evidence
from modelwarden.reporters.evaluation import pack_summary, render

_FIELDS = {
    "evaluate": "dataset cases replay profile minimum save revision project_zip",
    "compare": "dataset cases before after profile",
    "review": "dataset cases before after profile",
    "consistency": "dataset cases before after",
    "breakdown": "dataset cases replay",
    "dataset": "dataset cases profile before after",
    "impact": "dataset cases profile",
    "stream": "cases replay",
    "validate-pack": "pack before after holdout",
    "review-pack": "pack before after",
    "verify": "archive digest",
    "bundle": "id",
    "pin": "id name",
    "unpin": "id name",
    "prune": "keep confirm",
    "doctor": "",
    "rules": "",
    "trends": "model",
}


def _result(report: dict, status: str = "Complete", **extra) -> dict:
    return {"report": report, "status": status, **extra}


def _history(path: Path, action: str, data: dict, work: Path) -> dict:
    write = action in ("pin", "unpin") or "confirm" in data
    with history.database(path, write=write) as db:
        if action == "bundle":
            output = work / "evidence.zip"
            info = evidence.create(history.get(db, data["id"]), output)
            return _result(info, archive=b64encode(output.read_bytes()).decode())
        if action == "prune":
            keep = data["keep"]
            if type(keep) is not int:
                raise ValueError("Expected a number of runs to keep")
            preview = history.prune(db, keep, apply=False)
            if not write:
                return _result(preview, "Preview")
            if data["confirm"] != preview["run_ids"] or not data["confirm"]:
                raise ValueError("History changed. Preview the selection again.")
            return _result(history.prune(db, keep, apply=True), "Removed")
        name = data["name"].strip()
        if action == "pin":
            if db.execute("SELECT 1 FROM baselines WHERE name=?", (name,)).fetchone():
                raise ValueError("Baseline already exists. Unpin it first.")
            return _result(history.promote(db, name, data["id"]), "Pinned")
        if not db.execute("DELETE FROM baselines WHERE name=? AND run_id=?",
                          (data["name"], data["id"])).rowcount:
            raise ValueError("Baseline changed. Refresh the run list.")
        return _result({"unpinned": data["name"]}, "Unpinned")


def _impact(path: Path, selected: datasets.Dataset, raw: str) -> dict:
    profile = evaluation.load_profile(raw, selected)
    digest = selected.digest
    runs = []
    with history.database(path) as db:
        total = db.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        for run in history.matching(
            db, dataset=selected.name, digest=digest, source=profile["source"],
        ):
            failures = evaluation.failed_limits(profile, run["score"])
            runs.append({
                "id": run["id"], "model": run["model"], "revision": run["revision"],
                "saved_at": run["saved_at"], "saved": run["passed"], "draft": not failures,
                "failures": failures,
            })
    return _result({"profile": profile, "runs": runs, "excluded": total - len(runs)})


def _project_archive(selected: datasets.Dataset, data: dict, response: dict) -> str:
    """Package the evaluated mock inputs, not browser history or unevaluated edits."""
    if response["report"]["source"] != "mock" or "profile" not in data:
        raise ValueError("A project ZIP requires a mock replay and policy")
    profile = evaluation.load_profile(data["profile"], selected)
    settings = {key: str(value) for key, value in profile.items() if key != "dataset"}
    project = {
        "dataset": selected.document(), "digest": selected.digest, "step": 3,
        "mock": {"model": response["report"]["model"], "index": 0, "before": data["replay"],
                 "answers": evaluation.mock_answers(data["replay"], selected)},
        "policy": {"settings": settings, "profile": data["profile"]},
    }

    def encode(value: dict) -> bytes:
        return json.dumps(value, ensure_ascii=False, indent=2).encode()

    files = {
        "project.json": encode({"format": "modelwarden-project", "version": 1, "project": project}),
        "dataset.json": encode(project["dataset"]), "replay.json": data["replay"].encode(),
        "policy.toml": data["profile"].encode(), "report.json": encode(response["report"]),
        "gate.json": encode(response["gate"]), "junit.xml": response["junit"].encode(),
        "report.html": response["html"].encode(), "report.csv": response["csv"].encode(),
    }
    if len(files["project.json"]) > 8 * 1024 * 1024:
        raise ValueError("Project JSON exceeds 8 MiB. Run again without the project ZIP.")
    files["manifest.json"] = encode({
        "format": "modelwarden-project-archive", "version": 1, "status": response["status"],
        "sha256": {name: hashlib.sha256(content).hexdigest() for name, content in files.items()},
    })
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(ZipInfo(name), content, compress_type=ZIP_DEFLATED)
    return b64encode(buffer.getvalue()).decode("ascii")


def _run(path: Path, action: str, data: dict, work: Path) -> dict:
    if action == "doctor":
        report = cli.diagnostics()
        return _result(report, "OK" if report["ok"] else "FAIL")
    if action == "rules":
        rules = [{"id": rule.id, "title": rule.title, "severity": str(rule.default_severity),
                  "atlas": list(rule.atlas), "owasp": list(rule.owasp)}
                 for rule in Registry.default().rules]
        return _result({"rules": rules})
    if action == "trends":
        with history.database(path) as db:
            return _result({"trends": history.timeline(db, data.get("model"), trends=True)})
    if action in ("pin", "unpin", "prune", "bundle"):
        return _history(path, action, data, work)
    if action == "verify":
        archive = work / "evidence.zip"
        archive.write_bytes(b64decode(data["archive"], validate=True))
        return _result(evidence.verify(archive, data.get("digest")), "Verified")
    if action == "validate-pack":
        logs = (data[key] for key in ("before", "after") if key in data)
        info = control_packs.validate(data["pack"], logs, data.get("holdout"))
        return _result(info, "Valid")
    if action == "review-pack":
        report = sdk.review_pack(data["before"], data["after"], pack=data["pack"])
        return _result(report, report["status"], summary=pack_summary(report))

    if action == "stream":
        cases = work / "cases.jsonl"
        cases.write_bytes(data["cases"].encode())
        replay = work / "replay.jsonl"
        replay.write_bytes(data["replay"].encode())
        report = stream.evaluate(cases, replay)
        passed = report["counts"].get("correct", 0) == report["total"]
        return _result(report, "PASS" if passed else "FAIL")
    dataset = data.get("dataset", evaluation.DATASET)
    if dataset in ("json", "jsonl"):
        cases = work / f"cases.{dataset}"
        cases.write_bytes(data["cases"].encode())
        dataset = str(cases)
    elif dataset not in datasets.BUILTINS or "cases" in data:
        raise ValueError("Select a built-in dataset or upload cases")
    if action == "breakdown":
        return _result(sdk.breakdown(data["replay"], dataset=dataset))
    if action == "review":
        report = sdk.review(data["before"], data["after"], profile=data["profile"], dataset=dataset)
        return _result(report, report["status"])
    selected = datasets.resolve(dataset)
    if action == "impact":
        return _impact(path, selected, data["profile"])
    if action == "dataset":
        result = _result(datasets.describe(selected), "Valid", dataset=selected.document())
        for key in ("before", "after"):
            if key in data:
                try:
                    result[key] = evaluation.mock_answers(data[key], selected)
                except ValueError as error:
                    raise ValueError(f"{key.capitalize()}: {error}") from error
        if "profile" in data:
            try:
                result["profile"] = evaluation.load_profile(data["profile"], selected)
            except ValueError as error:
                raise ValueError(f"Profile: {error}") from error
        return result
    if action == "evaluate":
        minimum = data.get("minimum")
        result = sdk._evaluate(data["replay"], selected, minimum, data.get("profile"))
        response = _result(result.score, "PASS" if result.passed else "FAIL", gate=result.gate,
                           junit=result.junit(), html=render([result.score], "html"),
                           csv=render([result.score], "csv"))
        if data.get("project_zip"):
            response["project_zip"] = _project_archive(selected, data, response)
        if data.get("save") is True:
            response["run_id"] = history.save(path, result.score, selected.digest,
                                              revision=data.get("revision"), minimum=minimum)
        return response
    before = evaluation.evaluate(data["before"], dataset=selected)
    after = evaluation.evaluate(data["after"], dataset=selected)
    if action == "consistency":
        return _result(evaluation.consistency([before, after]))
    if before["source"] != after["source"]:
        raise ValueError("Expected matching sources")
    if "profile" in data:
        after["gate"] = evaluation.profile_gate(data["profile"], after)
    changes = evaluation.compare(before, after, dataset=selected)
    failed = changes["regressions"] or after.get("gate", {}).get("failures")
    return _result({"before": before, "after": after, **changes}, "FAIL" if failed else "PASS",
                   html=render([before, after], "html"), csv=render([before, after], "csv"))


def execute(path: Path, action: str, data: dict) -> dict:
    if action not in _FIELDS or not isinstance(data, dict):
        raise ValueError("Unsupported operation")
    if data.keys() - set(_FIELDS[action].split()):
        raise ValueError("Unsupported operation or field")
    for key, value in data.items():
        if key in ("save", "project_zip"):
            if type(value) is not bool:
                raise ValueError(f"Invalid {key} option")
        elif key not in ("minimum", "keep", "confirm") and not isinstance(value, str):
            raise ValueError("Expected text input")
    with TemporaryDirectory() as directory:
        return _run(path, action, data, Path(directory))
