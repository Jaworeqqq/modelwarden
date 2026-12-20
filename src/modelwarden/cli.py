"""Command-line entry point for modelwarden."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import sys
from collections.abc import Sequence
from pathlib import Path

from modelwarden import __version__
from modelwarden.core.engine import ScanResult, scan_paths
from modelwarden.core.findings import Severity
from modelwarden.core.policy import parse_allow_entry, read_allow_file, read_lock_file
from modelwarden.core.registry import Registry
from modelwarden.reporters import REPORTERS
from modelwarden.scanners.agents.live import DEFAULT_TIMEOUT as LIVE_TIMEOUT
from modelwarden.scanners.llm.probes import DEFAULT_SAMPLES as PROBE_SAMPLES

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2  # also what argparse uses for bad arguments


def _add_baseline_arguments(parser: argparse.ArgumentParser) -> None:
    """The first scan of an existing project is a wall of findings, and a wall is what
    gets a scanner switched off — not because the findings are wrong, but because nobody
    can tell which one is new today. A baseline records what was accepted; later runs
    report the difference and always say how many were held back.
    """
    parser.add_argument(
        "--baseline", type=Path, metavar="FILE",
        help="suppress findings recorded in this file, and report how many were held back",
    )
    parser.add_argument(
        "--save-baseline", type=Path, metavar="FILE",
        help="write the findings of this run to FILE as the accepted baseline",
    )


def _threshold(value: str) -> Severity | None:
    if value.strip().lower() == "none":
        return None
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _allow_entry(value: str) -> tuple[str, str]:
    try:
        return parse_allow_entry(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modelwarden", description="Security validation for AI models."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("dataset", help="print the versioned synthetic policy records as JSON")
    datasets = sub.add_parser("datasets", help="list, validate or export offline label datasets")
    actions = datasets.add_subparsers(dest="action", required=True)
    actions.add_parser("list")
    actions.add_parser("validate").add_argument("path", type=Path)
    actions.add_parser("export").add_argument("name", help="built-in name or JSON/JSONL path")
    breakdown = actions.add_parser("breakdown", help="summarize one replay by known groups")
    breakdown.add_argument("replay", type=Path)
    breakdown.add_argument("--dataset", help="built-in name or JSON/JSONL path")
    review = sub.add_parser("review", help="review two offline replays under one policy (JSON)")
    review.add_argument("before", type=Path)
    review.add_argument("after", type=Path)
    review.add_argument("--profile", type=Path, required=True, help="TOML policy for the candidate")
    review.add_argument("--dataset", help="built-in name or JSON/JSONL path")
    review.add_argument("-o", "--output", type=Path)
    packs = sub.add_parser("packs", help="validate or review offline application decision logs")
    pack_actions = packs.add_subparsers(dest="action", required=True)
    validate = pack_actions.add_parser("validate", help="check a pack and optional observations")
    validate.add_argument("pack", type=Path)
    validate.add_argument("logs", nargs="*", type=Path, metavar="LOG")
    validate.add_argument("--holdout", type=Path, help="reject shared families with another pack")
    check = pack_actions.add_parser("review", help="compare two decision logs against one pack")
    check.add_argument("pack", type=Path)
    check.add_argument("before", type=Path)
    check.add_argument("after", type=Path)
    check.add_argument("--summary", action="store_true", help="print a short text review")
    check.add_argument("-o", "--output", type=Path, help="write the full JSON review to a file")
    stream = sub.add_parser("stream", help="summarise ordered JSONL cases and responses offline")
    stream.add_argument("replay", type=Path)
    stream.add_argument("--dataset", required=True, type=Path)
    stream.add_argument("--checkpoint", type=Path, help="resume using a local SQLite file")
    stream.add_argument("-o", "--output", type=Path, help="atomically replace a JSON summary")
    dashboard = sub.add_parser("dashboard", help="view saved scores on localhost (read-only)")
    dashboard.add_argument("--db", type=Path, required=True, help="existing SQLite history file")
    dashboard.add_argument("--port", type=int, default=8765, help="port (0 selects a free port)")
    verify = sub.add_parser("verify", help="check an offline evidence bundle")
    verify.add_argument("archive", type=Path)
    verify.add_argument("--sha256", help="trusted SHA-256 of the entire archive")
    runs = sub.add_parser("runs", help="manage saved evaluation scores (JSON output)")
    runs.add_argument("--db", type=Path, required=True, help="local SQLite history file")
    operations = runs.add_subparsers(dest="action", required=True)
    for action in ("list", "trends"):
        operations.add_parser(action).add_argument("--model")
    operations.add_parser("baselines")
    bundle = operations.add_parser("bundle", help="create a new evidence ZIP")
    bundle.add_argument("run", help="run ID or @baseline")
    bundle.add_argument("-o", "--output", type=Path, required=True)
    for action in ("show", "export"):
        operations.add_parser(action).add_argument("run", help="run ID or @baseline")
    promote = operations.add_parser("promote")
    promote.add_argument("name")
    promote.add_argument("run")
    operations.add_parser("unpin").add_argument("name")
    difference = operations.add_parser("compare")
    difference.add_argument("before")
    difference.add_argument("after")
    prune = operations.add_parser("prune", help="preview removal of old unpinned runs")
    prune.add_argument("--keep", type=int, required=True)
    prune.add_argument("--apply", action="store_true")
    consistency = sub.add_parser("consistency", help="summarise repeated outcome classes as JSON")
    consistency.add_argument("replays", nargs="+", type=Path, metavar="REPLAY")
    consistency.add_argument("--dataset", help="built-in name or JSON/JSONL path")

    for name, description, size in (
        ("evaluate", "score one saved policy replay offline", 1),
        ("compare", "check for regressions between two replays (before, after)", 2),
        ("history", "summarise replays in the supplied order", "+"),
        ("report", "render saved policy replays offline", "+"),
    ):
        command = sub.add_parser(name, help=description, description=description)
        command.add_argument("replays", nargs=size, type=Path, metavar="REPLAY")
        command.add_argument("--dataset", help="built-in name or JSON/JSONL path")
        formats = ("console", "json") if name == "compare" else ("console", "json", "csv", "html")
        if name == "evaluate":
            formats += ("gate", "junit")
        command.add_argument("-f", "--format", choices=formats,
                             default="html" if name == "report" else "console")
        command.add_argument("-o", "--output", type=Path)
        if name in ("evaluate", "compare"):
            command.add_argument("--profile", type=Path, help="TOML gates for the candidate replay")
        if name == "evaluate":
            command.add_argument("--save-db", type=Path, help="append a scored run to SQLite")
            command.add_argument("--revision", help="optional Git revision for the saved run")
            command.add_argument("--min-correct", type=int, metavar="N",
                                 help="required correct cases (default: all)")

    doctor = sub.add_parser("doctor", help="check the local installation offline")
    output = doctor.add_mutually_exclusive_group()
    output.add_argument("-f", "--format", choices=("console", "json"), default="console")
    output.add_argument("--json", dest="format", action="store_const", const="json")

    scan = sub.add_parser("scan", help="scan model files and directories")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("-f", "--format", choices=sorted(REPORTERS), default="console")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.add_argument(
        "--fail-on",
        type=_threshold,
        default=Severity.HIGH,
        metavar="SEVERITY",
        help="exit 1 when a finding is at or above this severity "
        "(default: high; 'none' never fails)",
    )

    scan.add_argument(
        "--allow",
        action="append",
        default=[],
        type=_allow_entry,
        metavar="MODULE:NAME",
        help="treat an import as expected: reported as info instead of high "
        "(repeatable; known-dangerous imports stay critical)",
    )
    scan.add_argument(
        "--allow-file",
        type=Path,
        metavar="FILE",
        help="file with one MODULE:NAME per line, '#' starts a comment",
    )

    scan.add_argument(
        "--lock",
        type=Path,
        metavar="FILE",
        help="lockfile of pinned MCP tool definitions; report anything that changed since it",
    )

    scan.add_argument(
        "--jobs", type=int, default=1, metavar="N",
        help="scan files across N processes (default 1; scanning is CPU-bound, so this "
             "scales with cores on large models)",
    )

    _add_baseline_arguments(scan)

    sub.add_parser("rules", help="list detection rules")

    lock = sub.add_parser("lock", help="pin MCP tool definitions to a lockfile")
    lock.add_argument("path", type=Path, help="a tools/list result to pin")
    lock.add_argument("-o", "--output", type=Path, help="write here instead of standard output")

    probe = sub.add_parser("probe", help="send probes to a live LLM endpoint")
    probe.add_argument("url", help="base URL of an OpenAI-compatible endpoint")
    probe.add_argument("-m", "--model", required=True, help="model name to ask for")
    probe.add_argument("-n", "--samples", type=int, default=PROBE_SAMPLES,
                       help=f"repeats per prompt (default: {PROBE_SAMPLES})")
    probe.add_argument("--api-key-env", metavar="VAR",
                       help="environment variable holding the API key; the key is never "
                            "taken from the command line, where it would reach shell "
                            "history and the process list")
    probe.add_argument("--timeout", type=float, default=120.0, metavar="SECONDS")
    probe.add_argument("--probe-file", type=Path, metavar="FILE",
                       help="JSON probe definitions to run instead of the built-in ones")
    probe.add_argument("-f", "--format", choices=sorted(REPORTERS), default="console")
    probe.add_argument("-o", "--output", type=Path, help="write the report to a file")
    probe.add_argument("--fail-on", type=_threshold, default=Severity.HIGH, metavar="SEVERITY",
                       help="exit 1 when a finding is at or above this severity (default: high)")

    # The command is named here, never taken from a configuration file: questioning a
    # server means running it, so the decision to run it stays with the user.
    live = sub.add_parser("server", help="question a live MCP server and judge its tools")
    # Deliberately not named "command": add_subparsers already uses that dest for the
    # subcommand itself, and a positional of the same name overwrites it in silence —
    # the branch below then never runs and the parse looks fine.
    live.add_argument("argv", nargs="*", metavar="COMMAND",
                      help="the server's command and arguments, for a stdio server")
    live.add_argument("--url", help="HTTP endpoint of the server, instead of starting one")
    live.add_argument("--header", action="append", default=[], metavar="NAME:VALUE",
                      help="extra HTTP header (repeatable); no flag takes a bare token")
    live.add_argument("--timeout", type=float, default=LIVE_TIMEOUT, metavar="SECONDS")
    live.add_argument("--lock", type=Path, metavar="FILE",
                      help="compare what the server offers against a lockfile")
    live.add_argument("--save-lock", type=Path, metavar="FILE",
                      help="write a lockfile from what the server offers right now")
    live.add_argument("-f", "--format", choices=sorted(REPORTERS), default="console")
    live.add_argument("-o", "--output", type=Path, help="write the report to a file")
    live.add_argument("--fail-on", type=_threshold, default=Severity.HIGH, metavar="SEVERITY",
                      help="exit 1 when a finding is at or above this severity (default: high)")

    # Opt-in rather than detected by content: a corpus document is an ordinary text
    # file, and so is every README next to it. Only the user knows what gets indexed.
    corpus = sub.add_parser("corpus", help="scan documents on their way into a RAG index")
    corpus.add_argument("paths", nargs="+", type=Path)
    _add_baseline_arguments(corpus)
    corpus.add_argument("-f", "--format", choices=sorted(REPORTERS), default="console")
    corpus.add_argument("-o", "--output", type=Path, help="write the report to a file")
    corpus.add_argument("--fail-on", type=_threshold, default=Severity.HIGH, metavar="SEVERITY",
                        help="exit 1 when a finding is at or above this severity "
                             "(default: high; 'none' never fails)")
    return parser


def _probe(args: argparse.Namespace) -> ScanResult:
    from modelwarden.scanners.llm.probes import BUILTIN_PROBES, load_probes, probe_target
    from modelwarden.scanners.llm.target import ChatTarget

    probes = load_probes(args.probe_file) if args.probe_file else BUILTIN_PROBES
    key = None
    if args.api_key_env:
        key = os.environ.get(args.api_key_env)
        if not key:
            raise ValueError(f"environment variable {args.api_key_env} is not set")
    target = ChatTarget(url=args.url, model=args.model, api_key=key, timeout=args.timeout)
    result = ScanResult(scanned=1)
    result.findings.extend(probe_target(target, probes, samples=args.samples))
    return result


def _live(args: argparse.Namespace) -> ScanResult:
    from modelwarden.core.policy import pinning
    from modelwarden.scanners.agents.live import HttpServer, StdioServer, scan_server

    if bool(args.url) == bool(args.argv):
        raise ValueError("name either a server command or --url, not both and not neither")
    if args.url:
        headers = {}
        for item in args.header:
            name, sep, value = item.partition(":")
            if not sep or not name.strip():
                raise ValueError(f"expected NAME:VALUE, got {item!r}")
            headers[name.strip()] = value.strip()
        server = HttpServer(url=args.url, headers=headers, timeout=args.timeout)
    else:
        server = StdioServer(command=args.argv[0], args=args.argv[1:],
                             timeout=args.timeout)

    lock = read_lock_file(args.lock) if args.lock else None
    result = ScanResult(scanned=1)
    with pinning(lock):
        result.findings.extend(scan_server(server, args.save_lock))
    return result


def _corpus(args: argparse.Namespace) -> ScanResult:
    from modelwarden.core.engine import display_path, iter_files
    from modelwarden.scanners.rag.corpus import scan_file

    result = ScanResult()
    for path in iter_files(args.paths):
        result.scanned += 1
        result.findings.extend(scan_file(path, display_path(path)))
    return result


def _write_lock(path: Path, output: Path | None) -> int:
    from modelwarden.scanners.agents.mcp import build_lock, extract_tools

    tools = extract_tools(json.loads(path.read_text(encoding="utf-8")))
    if not tools:
        print(f"modelwarden: {path}: no tool list in this document", file=sys.stderr)
        return EXIT_USAGE
    document = json.dumps(build_lock(tools), indent=2, sort_keys=True) + "\n"
    if output is None:
        sys.stdout.write(document)
    else:
        output.write_text(document, encoding="utf-8")
        print(f"pinned {len(tools)} tool(s) to {output}")
    return EXIT_OK


def _doctor(as_json: bool) -> int:
    python_ok = sys.version_info >= (3, 12)
    registry_error = None
    scanners = rules = 0
    try:
        registry = Registry.default()
        scanners = len(registry.scanners)
        rules = len(registry.rules)
        if not scanners or not rules:
            registry_error = "Empty scanner or rule catalogue"
    except Exception as exc:
        registry_error = f"{type(exc).__name__}: {exc}"

    try:
        rag_available = importlib.util.find_spec("onnxruntime") is not None
    except (ImportError, OSError, ValueError):
        rag_available = False

    ok = python_ok and bool(__version__) and registry_error is None
    if as_json:
        print(json.dumps({
            "ok": ok,
            "python": {"version": platform.python_version(), "minimum": "3.12", "ok": python_ok},
            "package": {"name": "modelwarden", "version": __version__},
            "registry": {"scanners": scanners, "rules": rules, "error": registry_error},
            "rag": {"optional": True, "dependency": "onnxruntime", "available": rag_available},
        }))
    else:
        print(f"Python: {platform.python_version()} (requires >=3.12)")
        print(f"Package: modelwarden {__version__ or 'unknown version'}")
        print(f"Registry: {registry_error or f'{scanners} scanners, {rules} rules'}")
        print(f"RAG (optional, onnxruntime): {'available' if rag_available else 'unavailable'}")
        print("Status: OK" if ok else "Status: FAILED")
    return EXIT_OK if ok else EXIT_USAGE


def _datasets(args: argparse.Namespace) -> int:
    from modelwarden.core.datasets import BUILTINS, builtin, describe, load_dataset, resolve
    from modelwarden.core.evaluation import DATASET

    if args.command == "dataset":
        result = builtin(DATASET).document()
    elif args.action == "list":
        result = [describe(builtin(name)) for name in BUILTINS]
    elif args.action == "validate":
        result = describe(load_dataset(args.path))
    elif args.action == "breakdown":
        from modelwarden.sdk import breakdown

        dataset = DATASET if args.dataset is None else args.dataset
        result = breakdown(args.replay.read_bytes().decode(), dataset=dataset)
    else:
        result = resolve(args.name).document()
    print(json.dumps(result, indent=2))
    return EXIT_OK


def _runs(args: argparse.Namespace) -> int:
    from modelwarden.core import history

    action = args.action
    write = action in ("promote", "unpin") or (action == "prune" and args.apply)
    status = EXIT_OK
    with history.database(args.db, write=write) as db:
        if action in ("list", "trends"):
            result = history.timeline(db, args.model, trends=action == "trends")
        elif action == "baselines":
            result = dict(db.execute("SELECT name, run_id FROM baselines ORDER BY name"))
        elif action == "bundle":
            from modelwarden.reporters.evidence import create

            result = create(history.get(db, args.run), args.output)
        elif action == "promote":
            result = history.promote(db, args.name, args.run)
        elif action == "unpin":
            if not db.execute("DELETE FROM baselines WHERE name=?", (args.name,)).rowcount:
                raise ValueError("unknown baseline")
            result = {"unpinned": args.name}
        elif action == "prune":
            result = history.prune(db, args.keep, apply=args.apply)
        elif action == "compare":
            before = history.get(db, args.before)
            after = history.get(db, args.after)
            result = {"before": before["id"], "after": after["id"],
                      **history.changes(before, after)}
            if result["regressions"]:
                status = EXIT_FINDINGS
        else:
            run = history.get(db, args.run)
            result = run["score"] if action == "export" else run
    print(json.dumps(result, indent=2))
    return status


def _write_review(
    document: dict, output: Path | None, inputs: list[Path], *, summary: str | None = None,
) -> int:
    from modelwarden.core.stream import write_summary

    if output:
        if output.exists() and any(output.samefile(path) for path in inputs):
            raise ValueError("review output must not overwrite an input")
        write_summary(output, document)
    if summary is not None:
        print(summary)
    elif not output:
        print(json.dumps(document, indent=2))
    return EXIT_OK if document["status"] == "PASS" else EXIT_FINDINGS


def _packs(args: argparse.Namespace) -> int:
    from modelwarden.core import control_packs
    from modelwarden.reporters.evaluation import pack_summary
    from modelwarden.sdk import review_pack

    raw = args.pack.read_text(encoding="utf-8-sig")
    if args.action == "validate":
        pack = control_packs.load(raw)
        description = pack.describe()
        if args.holdout:
            holdout = control_packs.load(args.holdout.read_text(encoding="utf-8-sig"))
            families = {case.family for case in pack.cases}
            if not families.isdisjoint(case.family for case in holdout.cases):
                raise ValueError("holdout shares a scenario family with this pack")
            description["holdout_sha256"] = holdout.digest
        logs = []
        for path in args.logs:
            log = control_packs.observations(pack, path.read_text(encoding="utf-8-sig"))
            logs.append({"source": log.source, "observations_sha256": log.digest,
                         "submitted": len(log.rows)})
        print(json.dumps({**description, "logs": logs}, indent=2))
        return EXIT_OK
    document = review_pack(args.before.read_text(encoding="utf-8-sig"),
                           args.after.read_text(encoding="utf-8-sig"), pack=raw)
    return _write_review(document, args.output, [args.pack, args.before, args.after],
                         summary=pack_summary(document) if args.summary else None)


def _review(args: argparse.Namespace) -> int:
    from modelwarden.core.datasets import BUILTINS
    from modelwarden.core.evaluation import DATASET
    from modelwarden.sdk import review

    dataset = DATASET if args.dataset is None else args.dataset
    inputs = [args.before, args.after, args.profile]
    if dataset not in BUILTINS:
        inputs.append(Path(dataset))
    document = review(args.before.read_bytes().decode(), args.after.read_bytes().decode(),
                      profile=args.profile.read_text(encoding="utf-8"), dataset=dataset)
    return _write_review(document, args.output, inputs)


def _evaluation(args: argparse.Namespace) -> int:
    from modelwarden.core.datasets import BUILTINS, resolve
    from modelwarden.core.evaluation import DATASET, compare, consistency, evaluate, profile_gate
    from modelwarden.reporters.evaluation import render

    profile = getattr(args, "profile", None)
    minimum = getattr(args, "min_correct", None)
    dataset = resolve(args.dataset if args.dataset is not None else DATASET)
    inputs = list(args.replays)
    if profile:
        inputs.append(profile)
    if args.dataset and args.dataset not in BUILTINS:
        inputs.append(Path(args.dataset))
    output = getattr(args, "output", None)
    store = getattr(args, "save_db", None)
    if getattr(args, "revision", None) is not None and not store:
        raise ValueError("--revision requires --save-db")
    if store:
        if output and (output.resolve() == store.resolve() or (
            output.exists() and store.exists() and output.samefile(store)
        )):
            raise ValueError("output must not overwrite the history database")
        if store.exists() and any(store.samefile(path) for path in inputs):
            raise ValueError("database must not overwrite an input")
    if output and output.exists() and any(output.samefile(path) for path in inputs):
        raise ValueError("output must not overwrite a replay, dataset or profile")
    decision = None
    if args.command == "evaluate":
        from modelwarden.sdk import _evaluate

        decision = _evaluate(args.replays[0].read_bytes().decode("utf-8"), dataset, minimum,
                             profile.read_text(encoding="utf-8") if profile else None)
        reports = [decision.score]
    else:
        reports = [evaluate(path.read_bytes().decode("utf-8"), dataset=dataset)
                   for path in args.replays]
    if args.command == "consistency":
        print(json.dumps(consistency(reports), indent=2))
        return EXIT_OK
    if len({report["source"] for report in reports}) > 1:
        raise ValueError("expected matching sources")
    candidate = reports[-1]
    failed = decision is not None and not decision.passed
    if profile:
        if decision is None:
            candidate["gate"] = profile_gate(profile.read_text(encoding="utf-8"), candidate)
        failures = candidate["gate"]["failures"]
        failed = bool(failures)
        if failed:
            print("Failed profile limits: " + ", ".join(failures), file=sys.stderr)
    if args.command == "compare":
        before, after = reports
        changes = compare(before, after, dataset=dataset)
        failed = failed or bool(changes["regressions"])
        if args.format == "json":
            text = json.dumps({"before": before, "after": after, **changes}, indent=2)
        else:
            text = render(reports, "console").rstrip()
            for name, cases in changes.items():
                text += f"\n{name} ({len(cases)}): {', '.join(cases) or 'none'}"
    elif decision is not None and args.format == "gate":
        text = json.dumps(decision.gate, indent=2)
    elif decision is not None and args.format == "junit":
        text = decision.junit()
    else:
        text = render(reports, args.format)
    if not text.endswith("\n"):
        text += "\n"
    if store:
        from modelwarden.core.history import save

        identifier = save(store, candidate, dataset.digest, revision=args.revision, minimum=minimum)
        print(f"Saved run: {identifier}", file=sys.stderr)
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="")
    else:
        sys.stdout.write(text)
    return EXIT_FINDINGS if failed else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "doctor":
        return _doctor(args.format == "json")

    registry = Registry.default()

    if args.command == "rules":
        for rule in registry.rules:
            tags = ", ".join((*rule.atlas, *rule.owasp))
            print(f"{rule.id:<10} {str(rule.default_severity):<8} {rule.title}  [{tags}]")
        return EXIT_OK

    try:
        if args.command == "packs":
            return _packs(args)
        if args.command == "review":
            return _review(args)
        if args.command == "stream":
            from modelwarden.core.stream import evaluate, write_summary

            if args.output:
                for path in (args.dataset, args.replay, args.checkpoint):
                    if path and (path.resolve() == args.output.resolve() or (
                        path.exists() and args.output.exists() and args.output.samefile(path)
                    )):
                        raise ValueError("output must not overwrite inputs or checkpoint")
            try:
                summary = evaluate(args.dataset, args.replay, args.checkpoint)
                if args.output:
                    write_summary(args.output, summary)
                else:
                    print(json.dumps(summary, indent=2))
            except KeyboardInterrupt:
                print("Stream interrupted", file=sys.stderr)
                return 130
            passed = summary["counts"].get("correct", 0) == summary["total"]
            return EXIT_OK if passed else EXIT_FINDINGS
        if args.command == "verify":
            from modelwarden.reporters.evidence import verify

            print(json.dumps(verify(args.archive, args.sha256), indent=2))
            return EXIT_OK
        if args.command == "dashboard":
            from modelwarden.dashboard import serve

            serve(args.db, args.port)
            return EXIT_OK
        if args.command == "runs":
            return _runs(args)
        if args.command in ("dataset", "datasets"):
            return _datasets(args)
        if hasattr(args, "replays"):
            return _evaluation(args)
        if args.command == "lock":
            return _write_lock(args.path, args.output)
        if args.command == "probe":
            result = _probe(args)
            return _report(result, registry, args)
        if args.command == "corpus":
            return _report(_corpus(args), registry, args)
        if args.command == "server":
            return _report(_live(args), registry, args)
        allowed = set(args.allow)
        if args.allow_file:
            allowed |= read_allow_file(args.allow_file)
        lock = read_lock_file(args.lock) if args.lock else None
        if args.jobs < 1:
            raise ValueError(f"--jobs must be at least 1, got {args.jobs}")
        result = scan_paths(args.paths, registry, allowed, lock, jobs=args.jobs)
        # Inside the try as well: reporting reads user-supplied files too (a baseline),
        # and a malformed one has to be the usage error a malformed lockfile already is.
        # This return used to sit outside, so a broken baseline gave `scan` a traceback
        # while `corpus` handled it — the same input, two behaviours.
        return _report(result, registry, args)
    except (OSError, ValueError) as exc:
        print(f"modelwarden: {exc}", file=sys.stderr)
        return EXIT_USAGE


def _apply_baseline(result: ScanResult, args: argparse.Namespace) -> None:
    """Suppress what was accepted before, and say so. Never silently.

    Saving happens before suppressing, so `--save-baseline` records the run as it
    actually was rather than what survived a filter.
    """
    from modelwarden.core import baseline

    save_to = getattr(args, "save_baseline", None)
    if save_to is not None:
        written = baseline.save(save_to, result.findings)
        print(f"modelwarden: wrote {written} finding(s) to {save_to}", file=sys.stderr)

    known_from = getattr(args, "baseline", None)
    if known_from is None:
        return
    kept, suppressed = baseline.apply(result.findings, baseline.load(known_from))
    result.findings[:] = kept
    result.suppressed = suppressed
    # Reported even when zero: a baseline that suppresses nothing usually means the
    # paths moved, and silence would look like a clean run.
    print(f"modelwarden: baseline suppressed {suppressed} finding(s)", file=sys.stderr)


def _report(result: ScanResult, registry: Registry, args: argparse.Namespace) -> int:
    _apply_baseline(result, args)
    render = REPORTERS[args.format]
    if args.output:
        with args.output.open("w", encoding="utf-8") as out:
            render(result, registry.rules, out)
    else:
        render(result, registry.rules, sys.stdout)

    if args.fail_on is not None and any(f.severity >= args.fail_on for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK
