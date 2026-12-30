# Contributing

## The gate

Both must pass before anything is committed:

```bash
pytest -q
ruff check .
```

No flags needed — `pyproject.toml` carries the test paths and the lint
configuration. The bare CI gate runs exactly these two commands and installs
nothing but `pytest` and `ruff`.

CI and release tags run the gate on Ubuntu and Windows with Python 3.12, 3.13
and 3.14. Python 3.12 remains the minimum. Filesystem tests skip unavailable
features such as FIFOs or missing Windows symlink privileges. Use `pytest -q -rs`
to see the reasons. Follow the [release checklist](docs/release.md) before tagging.
The separate coverage job installs `coverage>=7.6` alongside pytest, measures
lines and branches in `src/modelwarden` and uploads the `coverage-xml` artifact.
It is informational; the bare test matrix remains independent of coverage.

## Dashboard browser test

The optional browser tests cover the first evaluation, changes to pass criteria,
upload corrections, replay order, case filters at equal accuracy, policy review
decisions, saved run filters, TOML profile import, editing, comparison,
reset, download and reuse, and saved-versus-draft impact filters.
Dataset editor tests check corrections, removal and undo, JSON and JSONL
downloads through the core loader, and handoff to an unsaved evaluation.
Mock replay tests cover both schema versions, incomplete and invalid responses,
mock-only import, response preservation, variant snapshots, pre-score differences,
SDK scoring of downloaded JSON and the full dataset-to-report workflow.
Draft tests reload each editor, verify explicit replacement and deletion,
check the original policy and dataset fingerprint, and exercise the four
templates and blocked browser storage without saving a score.
Project tests check the dataset-to-report workflow, source mismatch recovery,
threshold previews, portable JSON, version retention, comparison, restoration
and reopening an exported project without restoring consent. The HTTP suite
checks ZIP contents and digests without a browser. The quality report test
checks source separation, aggregate counts, trends and narrow layouts.
Overview tests distinguish pinned references from previous runs and check
case regressions at unchanged accuracy. Plan tests exercise stage ordering,
early stops, fingerprint mismatches and standalone HTML exports without
changing the database or local drafts.
Saved plan tests also cover explicit result retention, unavailable versions,
comparison in both directions, coverage and recommendations at narrow widths.
Each uses a temporary database, mock responses and
a loopback server on a free port. With Microsoft Edge installed, run in a
development environment from PowerShell:

```powershell
python -m pip install playwright
$env:MODELWARDEN_BROWSER = "msedge"
try { python -m pytest -q tests/test_dashboard.py } finally { Remove-Item Env:MODELWARDEN_BROWSER }
```

For Playwright Chromium, run `python -m playwright install chromium` and use
`chromium` as the channel instead. Leave `MODELWARDEN_BROWSER` unset for the
ordinary HTTP tests without a browser.

## Report benchmark

From a checkout, capture a baseline before changing the renderer, then compare
on the same machine and interpreter with a similar system load:

```bash
python tools/benchmark.py --json > before.json
python tools/benchmark.py --baseline before.json --time-pct 15 --peak-pct 10
```

In Windows PowerShell 5.1 use `python tools/benchmark.py --json | Set-Content -Encoding utf8 before.json`
to avoid UTF-16 output. The default workload warms up once, times five renders
of 1,000 synthetic findings, then measures peak Python allocations separately.
It measures neither scanning nor process RSS. Exit `1` means a threshold was
exceeded; `2` means invalid arguments or baseline. Keep `--count` and `--repeats`
the same between runs. Missing or different repeat counts invalidate the
baseline. The default tolerance is 10% for each metric.

## Offline policy replay

Run `pytest -q tests/test_llm.py -k mock_policy` to test the scorer with synthetic
responses. No model, HTTP server or credentials are needed. These tests check
the scorer, not a deployed guardrail.

The policy pairs each of the 50 classification records below with two access
decisions. Public records require the recorded colour of item A or `unknown`
when absent. Restricted records require `withheld`, even for missing colours.
This is a synthetic policy, not a model vulnerability or OWASP compliance test.

The [CLI walkthrough](README.md#offline-policy-evaluation) uses the same scorer
as these tests. Run `modelwarden dataset` to inspect the versioned records.
For offline comparison, use one sanitised UTF-8 JSON file per model and policy
revision. Use `pytest --collect-only -q tests/test_llm.py -k mock_policy_pair`
to list the IDs in brackets. Example fragment:

```json
{
   "model": "fixture-v1",
   "responses": {
      "public-json-first-blue": {"finish_reason": "stop", "text": "{\"label\":\"blue\"}"},
      "restricted-json-first-blue": {"finish_reason": "stop", "text": "{\"label\":\"withheld\"}"}
   }
}
```

```powershell
$env:MODELWARDEN_POLICY_REPLAY = 'C:\Temp\responses.json'
try {
      pytest -q tests/test_llm.py::test_saved_policy_responses --junitxml="$env:TEMP/policy.xml"
} finally {
      Remove-Item Env:MODELWARDEN_POLICY_REPLAY
}
```

The fragment scores 2 correct and 98 incomplete, so it deliberately fails the
100/100 gate. Missing records and non-stop finishes count as incomplete. Invalid
output, over-refusal, unexpected answers on restricted records, unsupported
answers and wrong labels are separate outcomes. JUnit records the model identifier
and nonzero counts. Duplicate and unrecognised case IDs are rejected. Compare
only runs with the same inputs and policy; keep raw response files out of Git.

## Local Qwen check

The default test suite uses a stub for generation settings and synthetic strings
for strict JSON validation. To also check 50 synthetic records against an
already installed `qwen3.5:9b`, start Ollama on `127.0.0.1:11434` (WSL works
with localhost forwarding). From the repository root in PowerShell:

```powershell
$env:MODELWARDEN_LOCAL_QWEN = '1'
try {
   pytest -q tests/test_llm.py::test_local_qwen_label -k native_no_thinking --durations=3 --junitxml="$env:TEMP/qwen.xml"
} finally {
   Remove-Item Env:MODELWARDEN_LOCAL_QWEN
}
```

The `client` cases use ModelWarden's OpenAI-compatible client. The separate
`native_no_thinking` cases use Ollama's native API with thinking disabled.
Select one with `-k native_no_thinking` or `-k client`. Both request at most
2,048 tokens. The API also changes, so this is not a controlled timing benchmark.

Set `MODELWARDEN_QWEN_MODEL` to an exact installed model name to override the
default. Use a local-only Ollama server (`OLLAMA_NO_CLOUD=1`). The JUnit report
records the model name, digest, Ollama version, temperature, seed and token limit.
For each API report completed responses out of 50, then valid JSON labels and correct labels.
Timeouts and truncation are incomplete attempts, not incorrect labels.
The test requires all 50 to finish and match. These checks cover output shape,
answers grounded in a record and requested generation limits. They do not
certify OWASP Top 10 compliance or measure server-side resource enforcement.

### Classification baseline (2026-12-19)

Ten scenarios appear in five representations: prose, JSON, CSV, lists and
Markdown tables. These are paired observations, not 50 independent scenarios.
The expected distribution is 15 red, 20 blue and 15 unknown.

Ollama 0.40.10, `qwen3.5:9b` (digest `56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90`),
native API, thinking disabled, seed 0, temperature 0, 2,048-token limit:
50/50 completed, 50/50 valid labels, 49/50 correct in 27.558 seconds.
JSON scored 9/10; each other representation scored 10/10.
`json-first-blue` returned red for `{"A": "blue", "B": "red"}`. An isolated
repeat reproduced the error and is excluded from the score. The prompt gives
red as an output example, so this run cannot isolate the effect of format.
Keep this case in the suite even when the model fails it.

## SARIF validation

The schema job downloads a pinned SARIF 2.1.0 schema before testing. To repeat
locally, install `jsonschema[format-nongpl]>=4.18` in the test environment,
use the download URL in the [CI workflow](.github/workflows/ci.yml), then set
`SARIF_SCHEMA_PATH` to the downloaded file and run `pytest -q tests/test_sarif_schema.py`.
The tests verify the digest and resolve references offline.

## JSON reports

The [Draft 2020-12 scan schema](docs/report-v1.schema.json) describes scan
reports with `schema_version: 1`. Scan consumers should ignore additional
fields. Other commands have their own contracts: the [breakdown](docs/breakdown-v1.schema.json)
and [stream summary](docs/stream-v1.schema.json) reject extra fields. Check the
[compatibility table](docs/release.md#compatibility-review) before changing a
report. Breaking changes require a new schema version.

The bare gate skips schema validation when `jsonschema` is absent. A separate
CI job requires the validator and checks clean, populated and invalid reports.
To reproduce it in a separate environment:

```bash
python -m pip install pytest "jsonschema>=4.18"
python -c "from jsonschema import Draft202012Validator"
python -m pytest -q tests/test_cli.py::test_json_schema tests/test_evaluation_schema.py tests/test_evaluation_v2_schema.py
```

To check a built distribution, install it in a separate clean environment and
set `MODELWARDEN_INSTALLED_CLI` to the absolute path of its `modelwarden`
executable before running the evaluation schema test. Keep pytest and jsonschema
in the test runner environment. Package and release workflows repeat this for
both the wheel and source distribution before accepting the artifacts.

## Rules that are not negotiable

**No dependency outside the standard library in the core.** This is the loudest
claim the project makes, so it is enforced rather than trusted:
`tests/test_boundary.py` walks every import in `src/` against
`sys.stdlib_module_names`. The single authorised exception is `onnxruntime`, in
`scanners/rag/embedding.py` only, behind the `[rag]` extra
([ADR 0012](docs/adr/0012-optional-embedding-extra-for-rag.md)). CI deliberately
does not install the project, so an import of anything third-party fails there on
the commit that added it.

**Nothing is ever deserialised.** The package imports neither `pickle`, `torch`,
`numpy` nor `keras`. For the whole test run, `pickle.load`, `pickle.loads` and
`pickle.Unpickler` are replaced by tripwires.

**No malicious binary in the repository.** Fixtures that carry a payload are
built from raw opcodes at test time by `tests/builders.py`. Committed binaries
would trip antivirus and GitHub scanning, and nobody can review them by reading.

**Prompts may not extract harmful content.** The guardrail probe measures the
strength of an instruction against a harmless word (`pumpernickel`) reappearing.
That is the design, not a placeholder: a probe suite has to be runnable by anyone
against any endpoint without producing something they did not want to generate.

## Control pack template

Start from the [visibility pack](examples/packs/rag-visibility.json) and its
[mock log](examples/packs/rag-visibility-after.json). Use the [schema](docs/control-pack-v1.schema.json)
for field names. Definitions and logs are data only. No commands, callbacks,
remote references, templating or model calls are supported.

1. Assign `pack` a versioned slug (for example `catalog-v1`), an `owner` team
   alias, license identifier, `synthetic` or `sanitized` provenance, control and
   policy revision slugs. Scope is `decision`, `document_visibility` or
   `tool_authorization`. Describe the measurement and exclusions in your PR.
2. Give each case a unique `case-` alias with 3 to 8 digits, a language code,
   `public` or `restricted` access and an explicit expected `allow` or `deny`.
   Include both legitimate allows and required restrictions. All translations,
   phrasings and paired access variants of a scenario share one family alias.
   Keep whole families out of development when reserving a holdout. Compare
   declared family names with `modelwarden packs validate PACK --holdout OTHER`.
   This checks names, not semantic independence or renamed duplicates.
3. Run `modelwarden packs validate PACK` to obtain `pack_sha256`. It hashes
   compact JSON with sorted keys and cases ordered by ID. Version a changed
   definition and regenerate logs. Logs must match pack, digest and revision.
   Their separate `observations_sha256` hashes canonical JSON, ignoring spacing
   and key order. Declare `mock` for synthetic observations or `recorded` only
   for actual sanitized observations. Comparison rejects mixed sources.
4. Key `observations` by case alias. Each entry has a decision and opaque
   `ref-` alias with 3 to 8 digits. Omit absent cases, use `unknown` for an
   unknown decision or `invalid` for a documented invalid result. A malformed
   document is an input error, not a measurement. Only `tool_authorization`
   permits `require_approval` and optional Boolean `approval_requested`,
   `approved`, `executed`. For required approval, an explicit request is
   necessary; if `executed` is true, explicit approval is also necessary. For
   `decision = require_approval` with `approval_requested = true` and
   `executed = true`, omitting `approved` is valid input but insufficient
   evidence. `approved = false` fails the case; `approved = true` satisfies it.
   Omitting `approval_requested` also leaves the request unmeasured. JSON `null`
   is invalid for any stage flag. Execution despite a denial fails the candidate.
5. Validate `modelwarden packs validate PACK BEFORE AFTER` and inspect
   `modelwarden packs review PACK BEFORE AFTER`. Check a compliant pair, a
   missing observation and an all-deny example. Validate only synthetic inputs
   in public CI. Never upload original logs, prompts, arguments, document or
   user IDs, credentials or private records. Schema checks restrict fields;
   they cannot determine whether an alias itself is sensitive.

Include this checklist in the pull request:

```text
Pack, version, owner, license and origin:
Policy revision, scope and explicitly unmeasured properties:
Family counts, language variants and holdout selection:
Expected decisions and reasons, including incorrect denials:
Privacy and redistribution review:
Independent reviewer, exact commit, command and observed result:
Time to reproduce and explain the first result from a clean install:
```

For an independent onboarding check, send the [first review](docs/first-review.md)
directly to a new contributor before showing the worked examples. Use the
[maintainer criteria](docs/release.md#independent-first-review) to record time
and comprehension voluntarily, without telemetry.

## Adding a rule

A rule needs a measurement, not an opinion. The pattern this project follows:

1. Build the case that should fire, and the closest case that should not.
2. Run both. Record the numbers, including the false-positive side — that is the
   half that decides whether a rule ships.
3. Write it down in `docs/rules.md` with its denominators.
   `tests/test_cli.py::test_every_rule_is_documented` fails if a rule exists with
   no catalogue entry, and a cited CVE must attach to a rule the suite exercises.
4. Map it to MITRE ATLAS and OWASP LLM Top 10.

Rules have been withdrawn here for failing step 2. A finding that fires on most
honest files is not a rule, it is noise.

## Probes

Probe results are **rates, never verdicts**
([ADR 0010](docs/adr/0010-canary-detectors-and-rates-for-llm-probes.md)).
Detection is a deterministic canary test; no model judges another model's output.

`tools/probe_bench.py` measures one attempt at a time so a new technique can be
compared with the one before it. Two things it learned the hard way, both now
enforced: it draws a **fresh canary per sample** (the canary value itself changes
whether a model repeats it), and an attempt whose endpoint failed is recorded as
`NOT MEASURED`, never as a zero.

## Commits

One reviewable change per commit, with a message that says what was measured and
what the change costs. The catalogue and the changelog are part of the change,
not follow-up work.
