"""Rehearse a history v1 upgrade and rollback using two trusted source trees."""

import argparse
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def cli(root: Path, *args: str | Path, expected: int = 0) -> dict | list | None:
    bootstrap = (
        "import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
        "runpy.run_module('modelwarden', run_name='__main__')"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", bootstrap, root / "src", *args],
        capture_output=True,
    )
    assert result.returncode == expected, (root, args, result.returncode, result.stderr)
    if expected == 2:
        assert not result.stdout, (args, result.stdout)
        return None
    document = json.loads(result.stdout)
    assert isinstance(document, dict | list), (args, document)
    return document


def snapshot(source: Path, target: Path) -> None:
    with (closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)) as original,
          closing(sqlite3.connect(target)) as copy):
        assert original.execute("PRAGMA application_id").fetchone() == (0x4D574852,)
        assert original.execute("PRAGMA user_version").fetchone() == (1,)
        original.backup(copy)


def check_unsupported(source: Path, target: Path) -> None:
    snapshot(source, target)
    with closing(sqlite3.connect(target)) as database:
        database.execute("PRAGMA user_version = 999")
    untouched = target.read_bytes()
    cli(ROOT, "runs", "--db", target, "list", expected=2)
    cli(ROOT, "evaluate", EXAMPLES / "policy-replay.json", "--save-db", target,
        "-f", "json", expected=2)
    assert target.read_bytes() == untouched


def rehearse(previous: Path, work: Path) -> None:
    original = work / "original.db"
    candidate = work / "upgrade copy.db"
    sample = EXAMPLES / "policy-replay.json"
    first = cli(previous, "evaluate", sample, "--min-correct", "2", "--save-db", original,
                "--revision", "previous", "-f", "json")
    old = ("runs", "--db", original)
    baseline, = cli(previous, *old, "list")
    cli(previous, *old, "promote", "reference", baseline["id"])
    untouched = original.read_bytes()
    snapshot(original, candidate)
    runs = ("runs", "--db", candidate)
    assert cli(ROOT, *runs, "export", "@reference") == first
    assert cli(ROOT, *runs, "list") == [baseline]
    assert cli(ROOT, "evaluate", sample, "--min-correct", "2", "-f", "json") == first
    failing = ("evaluate", sample, "-f", "gate")
    gate = cli(ROOT, *failing, expected=1)
    assert gate == cli(previous, *failing, expected=1)
    assert gate["passed"] is False and gate["failures"] == ["min_correct"]

    custom = ("evaluate", EXAMPLES / "colors-replay.json", "--dataset", EXAMPLES / "colors.jsonl")
    second = cli(ROOT, *custom, "--save-db", candidate, "--revision", "candidate", "-f", "json")
    assert cli(previous, *custom, "-f", "json") == second
    assert cli(ROOT, *custom, "-f", "gate") == cli(previous, *custom, "-f", "gate")
    rows = cli(ROOT, *runs, "list")
    assert len(rows) == 2 and rows[0] == baseline and rows[1]["revision"] == "candidate"
    assert cli(previous, *runs, "list") == rows
    assert cli(previous, *runs, "export", rows[1]["id"]) == second
    assert cli(previous, *runs, "export", "@reference") == first

    third = cli(previous, "evaluate", sample, "--save-db", candidate, "--revision", "rollback",
                "-f", "json", expected=1)
    restored = cli(ROOT, *runs, "list")
    assert len(restored) == 3 and restored[:2] == rows
    assert restored[2]["revision"] == "rollback" and not restored[2]["passed"]
    assert cli(ROOT, *runs, "export", restored[2]["id"]) == third
    assert cli(ROOT, *runs, "baselines") == {"reference": baseline["id"]}
    assert cli(ROOT, *runs, "export", "@reference") == first
    check_unsupported(candidate, work / "unsupported.db")
    assert original.read_bytes() == untouched


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="trusted earlier ModelWarden checkout")
    previous = parser.parse_args().previous.resolve()
    if not __debug__:
        parser.error("run with assertions enabled")
    if not (previous / "src/modelwarden/__main__.py").is_file():
        parser.error("expected an earlier checkout containing src/modelwarden")
    if (previous / "src/modelwarden").samefile(ROOT / "src/modelwarden"):
        parser.error("the previous checkout must be separate from the candidate")
    with TemporaryDirectory() as directory:
        rehearse(previous, Path(directory).resolve())
    print("History v1: baseline and exports preserved, rollback write readable, original intact")
    print("Scores v1/v2 and gate match; unsupported history refused without changes")


if __name__ == "__main__":
    main()
