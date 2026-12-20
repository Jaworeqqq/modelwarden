"""Rehearse an installed v0.5.0 upgrade and rollback on synthetic scan data."""

import argparse
import json
import os
import pickle
import subprocess
import venv
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


class ExampleRecord:
    """An inert, project-specific class for the allow-file example."""


def rehearse(previous: Path, work: Path) -> None:
    environment = work / "env"
    venv.create(environment, with_pip=True)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    def install(source: Path) -> None:
        subprocess.run([python, "-I", "-m", "pip", "install", "-q", "--no-deps", "--no-cache-dir",
                        "--force-reinstall", source], cwd=work, check=True)
        subprocess.run([python, "-I", "-m", "pip", "check"], cwd=work, check=True)

    def scan(*options: str, expected: int = 0) -> dict:
        result = subprocess.run(
            [python, "-I", "-m", "modelwarden", "scan", "sample.pkl", "-f", "json", *options],
            cwd=work, capture_output=True,
        )
        assert result.returncode == expected, (options, result.returncode, result.stderr)
        if expected == 2:
            assert not result.stdout
            return {}
        report = json.loads(result.stdout)
        assert report["summary"]["scanned"] == 1 and report["summary"]["skipped"] == 0
        if "--allow-file" in options:
            allowed, = report["findings"]
            assert allowed["severity"] == "info" and allowed["evidence"] == "__main__:ExampleRecord"
        if "--baseline" in options:
            assert report["findings"] == []
            assert b"suppressed 1 finding" in result.stderr
        return report

    sample = work / "sample.pkl"
    sample.write_bytes(pickle.dumps(ExampleRecord(), protocol=4))
    policy = work / "allowed.txt"
    policy.write_text("__main__:ExampleRecord\n", encoding="utf-8")
    invalid = work / "unsupported.json"
    invalid.write_text('{"version":999,"findings":[]}', encoding="utf-8")
    baseline = work / "original.json"
    candidate = work / "candidate.json"

    install(previous)
    original = scan("--save-baseline", baseline.name, expected=1)
    assert original["tool"]["version"] == "0.5.0" and "schema_version" not in original
    finding, = original["findings"]
    assert finding["severity"] == "high" and finding["evidence"] == "__main__:ExampleRecord"
    scan("--allow-file", policy.name)
    untouched = {path: path.read_bytes() for path in (sample, policy, baseline, invalid)}

    install(ROOT)
    current = scan("--save-baseline", candidate.name, expected=1)
    assert current["schema_version"] == 1
    assert current["summary"] == original["summary"]
    upgraded, = current["findings"]
    assert all(upgraded[key] == value for key, value in finding.items())
    entry, = json.loads(untouched[baseline])["findings"]
    assert upgraded["fingerprint"] == entry["fingerprint"]
    assert scan("--baseline", baseline.name)["summary"]["suppressed"] == 1
    scan("--allow-file", policy.name)
    scan("--baseline", invalid.name, expected=2)
    assert all(path.read_bytes() == data for path, data in untouched.items())

    install(previous)
    assert scan(expected=1) == original
    scan("--baseline", candidate.name)
    scan("--allow-file", policy.name)
    assert all(path.read_bytes() == data for path, data in untouched.items())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="trusted v0.5.0 source checkout")
    previous = parser.parse_args().previous.resolve()
    if not __debug__ or not (previous / "pyproject.toml").is_file() or previous.samefile(ROOT):
        parser.error("enable assertions and supply a separate v0.5.0 checkout")
    with TemporaryDirectory() as directory:
        rehearse(previous, Path(directory).resolve())
    print("v0.5.0 upgrade and rollback: scan JSON, exit codes, allow-file and baselines passed")


if __name__ == "__main__":
    main()
