"""Offline presentation of policy evaluations and control pack reviews."""

import csv
import io
import json
from html import escape

_FIELDS = ("schema_version", "dataset", "model", "source", "total", "counts", "outcomes")
_OUTCOMES = (
    "correct", "incomplete", "invalid_output", "unexpected_answer", "unsupported_answer",
    "wrong_label", "over_refusal",
)


def _rate(count: int, total: int) -> str:
    return f"{count}/{total} ({count / total:.1%})" if total else "0/0 (N/A)"


def pack_summary(report: dict) -> str:
    """Summarize the scored report without exposing evidence references."""
    lines = [
        f"{report['status']} | {report['pack']} [{report['source']}]",
        f"Policy: {report['policy_revision']} | Scope: {report['scope']}",
    ]
    for side in ("before", "after"):
        score = report[side]
        lines.append(
            f"{side.capitalize()}: {score['correct']}/{score['total']} correct, "
            f"{score['incomplete']} incomplete, {score['invalid_output']} invalid"
        )
    if report["reasons"]:
        lines.append("Reasons: " + ", ".join(report["reasons"]))
    changes = report["changes"]["transitions"]
    issues = report["after"]["issues"]
    limit = 10
    lines.append(f"Changed outcomes: {len(changes)}")
    for row in changes[:limit]:
        lines.append(f"  {row['id']}: {row['before']} -> {row['after']}")
    if len(changes) > limit:
        lines.append(f"  ... {len(changes) - limit} more changes")
    lines.append(f"Candidate issues: {len(issues)}")
    for row in issues[:limit]:
        if row["decision"] == "require_approval" and row["outcome"] == "incomplete":
            lines.append(f"  {row['id']}: require_approval recorded, stage evidence incomplete")
            continue
        lines.append(
            f"  {row['id']}: expected {row['expected']}, "
            f"observed {row['decision'] or 'missing'} ({row['outcome']})"
        )
    if len(issues) > limit:
        lines.append(f"  ... {len(issues) - limit} more issues")
    lines.append(report["next_step"])
    return "\n".join(lines)


def _console(report: dict) -> str:
    counts = report["counts"]
    errors = [f"{name}={counts[name]}" for name in _OUTCOMES[1:] if counts.get(name)]
    score = _rate(counts.get("correct", 0), report["total"])
    line = f"{report['model']} [{report['source']}] {score} correct"
    return " | ".join([line, *errors])


def _cell(value: str) -> str:
    if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(tuple("=+-@")):
        return "'" + value
    return value


def _csv(reports: list[dict]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("run", "dataset", "model", "source", "case_id", "outcome"))
    for run, report in enumerate(reports, 1):
        metadata = [_cell(report[key]) for key in ("dataset", "model", "source")]
        for case, outcome in sorted(report["outcomes"].items()):
            writer.writerow((run, *metadata, _cell(case), _cell(outcome)))
    return output.getvalue()


_STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#f4f7f6;color:#172f31;font:1rem/1.5 'Segoe UI',sans-serif}
main{max-width:76rem;margin:auto;padding:2rem 5%}
header{border-top:5px solid #007463;padding-top:1rem}
h1,h2,p{margin:.4rem 0}h2{margin-top:2rem;font-size:1.35rem}
nav{display:flex;gap:1.5rem;flex-wrap:wrap;margin-top:1rem}a{color:#005e53}
section{overflow:auto;max-height:75vh;border:1px solid #cddbd8;border-radius:6px}
:focus-visible{outline:3px solid #995000;outline-offset:3px}
table{width:100%;background:white;border-spacing:0;font-variant-numeric:tabular-nums}
th,td{padding:.65rem 1rem;text-align:left;border-bottom:1px solid #dae4e1}
th{min-width:11rem;overflow-wrap:anywhere}td{white-space:nowrap}
thead th{position:sticky;top:0;background:#173f42;color:white;z-index:2}
tbody th{position:sticky;left:0;background:#edf3f1}
thead th:first-child{left:0;z-index:3}
small{display:block;font-size:.875rem;color:#bcece0}
tr:hover td{background:#f4f8f8}.pass{color:#006451}.miss{color:#92320e;font-weight:600}
@media print{section{max-height:none;overflow:visible}th,td{padding:.25rem}nav{display:none}}
"""


def _html(reports: list[dict]) -> str:
    cases = sorted({case for report in reports for case in report["outcomes"]})
    columns = "".join(
        f'<th scope="col">{run}. {escape(report["model"])}'
        f'<small>{escape(report["source"])} / {escape(report["dataset"])}</small></th>'
        for run, report in enumerate(reports, 1)
    )
    parts = [
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<title>Modelwarden | Evaluation</title><style>{_STYLE}</style><body><main>',
        '<header>Modelwarden<h1>Evaluation history</h1>',
        '<p>Mock runs use simulated answers. Recorded runs use saved answers. '
        'Unspecified runs have no declared source.</p>',
        '<nav><a href="#summary">Summary</a><a href="#public">Public cases</a>',
        '<a href="#restricted">Restricted cases</a></nav></header>',
    ]

    def start_table(anchor: str, title: str, label: str) -> None:
        parts.append(
            f'<h2 id="{anchor}">{title}</h2><section tabindex="0" aria-labelledby="{anchor}">'
            f'<table aria-labelledby="{anchor}"><thead><tr><th scope="col">{label}</th>'
            f'{columns}</tr></thead><tbody>'
        )

    start_table("summary", "Summary", "Outcome / all cases")
    for name in _OUTCOMES:
        parts.append(f'<tr><th scope="row">{name.replace("_", " ").capitalize()}</th>')
        for report in reports:
            rate = _rate(report["counts"].get(name, 0), report["total"])
            parts.append(f"<td>{escape(rate)}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table></section>")

    for group in ("public", "restricted"):
        ids = [case for case in cases if case.startswith(group + "-")]
        start_table(group, group.capitalize() + " cases", "Case ID")
        parts.append('<tr><th scope="row">Correct / group</th>')
        for report in reports:
            outcomes = report["outcomes"]
            values = [outcomes[case] for case in ids if case in outcomes]
            parts.append(f'<td>{_rate(values.count("correct"), len(values))}</td>')
        parts.append("</tr>")
        for case in ids:
            parts.append(f'<tr><th scope="row">{escape(case)}</th>')
            for report in reports:
                outcome = report["outcomes"].get(case, "Not evaluated")
                status = "pass" if outcome == "correct" else "miss"
                parts.append(f'<td class="{status}">{escape(outcome)}</td>')
            parts.append("</tr>")
        parts.append("</tbody></table></section>")
    return "".join(parts) + "</main></body></html>\n"


def render(reports: list[dict], format: str) -> str:
    """Render runs in input order without including response payloads."""
    if format == "json":
        fields = (*_FIELDS, "replay_sha256", "gate", "execution", "dataset_sha256", "categories")
        data = [{key: report[key] for key in fields if key in report} for report in reports]
        return json.dumps(data[0] if len(data) == 1 else data, indent=2) + "\n"
    if format == "console":
        return "".join(_console(report) + "\n" for report in reports)
    if format == "csv":
        return _csv(reports)
    if format == "html":
        return _html(reports)
    raise ValueError(f"Unknown evaluation format: {format}")
