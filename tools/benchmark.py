"""Benchmark in-memory JSON report rendering on fixed synthetic data."""
from __future__ import annotations

import argparse
import json
import math
import sys
import tracemalloc
from io import StringIO
from pathlib import Path
from statistics import median
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from modelwarden.core.engine import ScanResult
from modelwarden.core.findings import Finding, Location, Rule, Severity
from modelwarden.reporters import json_report

WORKLOAD = "synthetic-json-v1"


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


def load_baseline(path: Path, count: int, repeats: int) -> dict[str, float]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("workload") != WORKLOAD:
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
    parser.add_argument("--count", type=int, default=1000, help="findings (default: 1000)")
    parser.add_argument("--repeats", type=int, default=5, help="timed renders (default: 5)")
    parser.add_argument("--json", action="store_true", help="print baseline-compatible JSON")
    parser.add_argument("--baseline", type=Path, help="compare with a previous JSON result")
    parser.add_argument("--time-pct", type=float, help="allowed time increase (default: 10%%)")
    parser.add_argument("--peak-pct", type=float, help="allowed peak increase (default: 10%%)")
    args = parser.parse_args(argv)
    if args.count < 1 or args.repeats < 1:
        parser.error("count and repeats must be positive")
    limits = {"median_ms": args.time_pct, "peak_bytes": args.peak_pct}
    for limit in limits.values():
        if limit is not None and (not math.isfinite(limit) or limit < 0 or not args.baseline):
            parser.error("thresholds require --baseline and finite non-negative percentages")

    try:
        baseline = load_baseline(args.baseline, args.count, args.repeats) if args.baseline else None
    except (OSError, ValueError, OverflowError) as exc:
        parser.error(f"baseline: {exc}")

    metrics = measure(args.count, args.repeats)
    regressions = []
    if baseline:
        for name, value in metrics.items():
            limit = limits[name] if limits[name] is not None else 10
            if value > baseline[name] + baseline[name] * limit / 100:
                regressions.append(name)

    if args.json:
        print(json.dumps({
            "workload": WORKLOAD, "count": args.count, "repeats": args.repeats,
            **metrics, "regressions": regressions,
        }))
    else:
        print(f"{WORKLOAD}: {args.count} findings, {args.repeats} repeats, "
              f"median {metrics['median_ms']:.3f} ms, peak {metrics['peak_bytes']} bytes")
        if regressions:
            print("Regression: " + ", ".join(regressions))
    return int(bool(regressions))


if __name__ == "__main__":
    raise SystemExit(main())
