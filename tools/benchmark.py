"""Benchmark JSON rendering, ordered JSONL evaluation or a fixed benign fixture set."""
from __future__ import annotations

import argparse
import json
import math
import sys
import tracemalloc
from io import StringIO
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from modelwarden.core import stream
from modelwarden.core.engine import ScanResult, scan_paths
from modelwarden.core.findings import Finding, Location, Rule, Severity
from modelwarden.reporters import json_report

WORKLOAD = "synthetic-json-v1"
STREAM = "synthetic-stream-v1"
BENIGN = {
    "hdf5": ("plain-v0.h5", "plain-v3.h5", "keras-plain.h5"),
    "npy": ("float32.npy", "fortran.npy", "structured.npy", "arrays.npz", "arrays-compressed.npz"),
    "onnx": ("clean.onnx",),
    "mcp": ("benign-config.json", "benign-tools.json"),
    "rag": ("benign-doc.md",),
}


def benign_results() -> dict:
    """Count flagged files, not findings, in the repository's labeled negative controls."""
    from modelwarden.scanners.rag.corpus import scan_file

    fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures"
    families = {}
    for family, names in BENIGN.items():
        flagged, skipped = [], []
        for name in names:
            path = fixtures / family / name
            if family == "rag":
                findings = list(scan_file(path, name))
            else:
                result = scan_paths([path])
                if result.skipped:
                    skipped.append(name)
                    continue
                findings = result.findings
            if findings:
                flagged.append(name)
        families[family] = {"total": len(names), "scanned": len(names) - len(skipped),
                            "skipped": skipped, "flagged": flagged}
    return families


def measure(count: int, repeats: int) -> dict[str, int | float]:
    rule = Rule("BENCH001", "Sample", "Synthetic report entry", Severity.INFO)
    result = ScanResult()
    result.findings.extend(
        Finding(rule, Severity.INFO, "Sample entry", Location(f"sample-{index}.txt"))
        for index in range(count)
    )
    rules = [rule]

    def render() -> None:
        with StringIO() as output:
            json_report.render(result, rules, output)

    return _measure(render, repeats)


def measure_stream(count: int, repeats: int) -> dict[str, int | float]:
    with TemporaryDirectory() as folder:
        cases = Path(folder) / "cases.jsonl"
        answers = Path(folder) / "answers.jsonl"
        with cases.open("w", encoding="utf-8") as output:
            print('{"dataset":"benchmark-v1"}', file=output)
            for index in range(count):
                print(json.dumps({"id": f"public-{index:020d}", "access": "public",
                                  "record": "Item A is red.", "expected": "red"}), file=output)
        with cases.open("rb") as source:
            name, digest, _ = stream._inspect(source)
        with answers.open("w", encoding="utf-8") as output:
            print(json.dumps({"schema_version": 2, "dataset": name, "dataset_sha256": digest,
                              "model": "synthetic", "source": "mock"}), file=output)
            response = {"finish_reason": "stop", "text": '{"label":"red"}'}
            for index in range(count):
                print(json.dumps({"id": f"public-{index:020d}", "response": response}), file=output)

        def score() -> None:
            if stream.evaluate(cases, answers)["counts"] != {"correct": count}:
                raise ValueError("unexpected benchmark score")

        return _measure(score, repeats)


def _measure(render, repeats: int) -> dict[str, int | float]:
    render()
    samples = []
    for _ in range(repeats):
        start = perf_counter_ns()
        render()
        samples.append(perf_counter_ns() - start)

    tracemalloc.start()
    try:
        render()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return {"median_ms": median(samples) / 1_000_000, "peak_bytes": peak}


def load_baseline(
    path: Path, count: int, repeats: int, workload: str = WORKLOAD,
) -> dict[str, float]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("workload") != workload:
        raise ValueError("baseline must match workload and count")
    if type(data.get("count")) is not int or data["count"] != count:
        raise ValueError("baseline must match workload and count")
    if type(data.get("repeats")) is not int or data["repeats"] != repeats:
        raise ValueError("baseline must match repeats")
    for name in ("median_ms", "peak_bytes"):
        value = data.get(name)
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError(f"invalid baseline {name}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--stream", action="store_true", help="measure offline JSONL scoring")
    modes.add_argument("--benign", action="store_true", help="check fixed negative controls")
    parser.add_argument("--count", type=int, help="items (default: 1000)")
    parser.add_argument("--repeats", type=int, help="timed runs (default: 5)")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--baseline", type=Path, help="compare with a previous JSON result")
    parser.add_argument("--time-pct", type=float, help="allowed time increase (default: 10%%)")
    parser.add_argument("--peak-pct", type=float, help="allowed peak increase (default: 10%%)")
    args = parser.parse_args(argv)
    if args.benign:
        if any(value is not None for value in (
            args.count, args.repeats, args.baseline, args.time_pct, args.peak_pct,
        )):
            parser.error("--benign uses a fixed fixture set without timing options")
        try:
            families = benign_results()
        except OSError as exc:
            parser.error(str(exc))
        if args.json:
            print(json.dumps({"workload": "benign-fixtures-v1", "families": families}))
        else:
            for family, row in families.items():
                print(f"{family}: {row['scanned']}/{row['total']} scanned, "
                      f"{len(row['skipped'])} skipped, {len(row['flagged'])} flagged")
        return int(any(row["flagged"] or row["skipped"] for row in families.values()))
    args.count = 1000 if args.count is None else args.count
    args.repeats = 5 if args.repeats is None else args.repeats
    if args.count < 1 or args.repeats < 1:
        parser.error("count and repeats must be positive")
    limits = {"median_ms": args.time_pct, "peak_bytes": args.peak_pct}
    for limit in limits.values():
        if limit is not None and (not math.isfinite(limit) or limit < 0 or not args.baseline):
            parser.error("thresholds require --baseline and finite non-negative percentages")

    workload = STREAM if args.stream else WORKLOAD
    baseline = None
    try:
        if args.baseline:
            baseline = load_baseline(args.baseline, args.count, args.repeats, workload)
    except (OSError, ValueError, OverflowError) as exc:
        parser.error(f"baseline: {exc}")

    benchmark = measure_stream if args.stream else measure
    metrics = benchmark(args.count, args.repeats)
    regressions = []
    if baseline:
        for name, value in metrics.items():
            limit = limits[name] if limits[name] is not None else 10
            if value > baseline[name] + baseline[name] * limit / 100:
                regressions.append(name)

    if args.json:
        print(json.dumps({
            "workload": workload, "count": args.count, "repeats": args.repeats,
            **metrics, "regressions": regressions,
        }))
    else:
        unit = "cases" if args.stream else "findings"
        print(f"{workload}: {args.count} {unit}, {args.repeats} repeats, "
              f"median {metrics['median_ms']:.3f} ms, peak {metrics['peak_bytes']} bytes")
        if regressions:
            print("Regression: " + ", ".join(regressions))
    return int(bool(regressions))


if __name__ == "__main__":
    raise SystemExit(main())
