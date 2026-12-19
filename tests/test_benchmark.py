"""Focused checks for the synthetic rendering benchmark."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
original_path = sys.path.copy()
sys.path.insert(0, str(ROOT / "tools"))
try:
    import benchmark
finally:
    sys.path[:] = original_path


def test_cli_json():
    output = subprocess.check_output(
        [sys.executable, str(ROOT / "tools/benchmark.py"), "--count", "3", "--repeats", "2",
         "--json"],
        text=True,
    )
    data = json.loads(output)
    assert data["count"] == 3 and data["repeats"] == 2
    assert data["median_ms"] > 0 and data["peak_bytes"] > 0
    assert data["regressions"] == []


def test_repeatable_report(monkeypatch):
    reports = []
    render = benchmark.json_report.render

    def capture(result, rules, out):
        render(result, rules, out)
        reports.append(out.getvalue())

    monkeypatch.setattr(benchmark.json_report, "render", capture)
    benchmark.measure(3, 2)
    assert len(reports) == 4
    assert len(set(reports)) == 1
    report = json.loads(reports[0])
    assert report["summary"] == {"scanned": 0, "skipped": 0, "by_severity": {"info": 3}}
    assert len(report["findings"]) == 3


@pytest.mark.parametrize(("time", "peak", "expected"), [
    (115, 120, []),
    (116, 120, ["median_ms"]),
    (115, 121, ["peak_bytes"]),
])
def test_thresholds(time, peak, expected, tmp_path, monkeypatch, capsys):
    metrics = {"median_ms": 100, "peak_bytes": 100}
    monkeypatch.setattr(benchmark, "measure", lambda count, repeats: metrics)
    assert benchmark.main(["--json"]) == 0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(capsys.readouterr().out, encoding="utf-8")
    metrics.update(median_ms=time, peak_bytes=peak)
    args = ["--baseline", str(baseline), "--time-pct", "15", "--peak-pct", "20", "--json"]
    assert benchmark.main(args) == int(bool(expected))
    assert json.loads(capsys.readouterr().out)["regressions"] == expected


@pytest.mark.parametrize("args", [
    ["--count", "0"], ["--repeats", "-1"], ["--time-pct", "10"],
    ["--baseline", "unused", "--peak-pct", "nan"],
])
def test_invalid_arguments(args):
    with pytest.raises(SystemExit) as error:
        benchmark.main(args)
    assert error.value.code == 2


@pytest.mark.parametrize("content", [
    "{", "[]", json.dumps({"workload": benchmark.WORKLOAD, "count": 1}),
    json.dumps(dict(workload=benchmark.WORKLOAD, count=1000, median_ms=1, peak_bytes=1)),
    json.dumps(dict(workload=benchmark.WORKLOAD, count=1000, repeats=3, median_ms=1, peak_bytes=1)),
    json.dumps(dict(workload=benchmark.WORKLOAD, count=1000, repeats=5, median_ms=1, peak_bytes=0)),
])
def test_invalid_baseline(content, tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(content, encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        benchmark.main(["--baseline", str(baseline)])
    assert error.value.code == 2
