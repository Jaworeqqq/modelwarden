# Release checklist

Use a fresh copy of this checklist for each candidate. Record the commit SHA,
target version, workflow URLs and exceptions in the release review. Do not
carry forward a passing result from a different revision.

## Before tagging

- [ ] Review the [changelog](../CHANGELOG.md), compatibility notes and package
  version. Reconcile the target version before creating a tag. A `v*` tag
  starts the publication workflow; it is not a dry run.
- [ ] Run `pytest -q` and `ruff check .` from the checkout. Review all skips
  with `pytest -q -rs`. Leave optional model and recorded replay inputs unset.
- [ ] Check CI on Ubuntu and Windows for Python 3.12, 3.13 and 3.14, including
  the separate JSON and pinned SARIF schema checks. Review the coverage XML.
- [ ] Check Package on Windows and Ubuntu on Python 3.12, 3.13 and 3.14.
  Install both formats using the [shared distribution check](#distribution-check).
  Inspect the [core SBOM](#core-sbom) for the matching build.
- [ ] Exercise the [offline walkthrough](../README.md#offline-policy-evaluation).
  Export 100 unique cases, inspect the standalone HTML and confirm the mock
  replay scores 2/100. Its default evaluation must exit `1`, not `0` or `2`.
- [ ] Run the [dashboard browser tests](../CONTRIBUTING.md#dashboard-browser-test)
  with a local browser and confirm none were skipped. Reopen a saved mock plan,
  compare two executions and inspect the standalone HTML for expected checks
  and absence of raw records and responses. Confirm a missing project version
  prevents a rerun but does not remove explicitly saved results.
- [ ] Run the [policy review examples](../README.md#policy-review) outside the
  checkout with both installed distributions. Check the two distinct non-pass
  statuses, unchanged legacy comparison and schema tests. Check the
  [installed upgrade](#installed-upgrade) and [history rehearsal](#history-rehearsal)
  on both platforms. Review the [upgrade guide](upgrade.md) for the actual prior release.
- [ ] Reproduce both [control packs](../README.md#open-control-packs) from the
  installed wheel and source archive. Review the *reasons*, not just exit 1.
  Verify `datasets breakdown` still reports ten families for the multilingual
  fixture. Check `python tools/benchmark.py --benign --json` and review the
  five family denominators and all skips. Record the [independent first
  review](#independent-first-review) before claiming the onboarding target.
- [ ] Compare render performance on the same host and interpreter using the
  [benchmark procedure](../CONTRIBUTING.md#report-benchmark). Investigate any
  regression before adopting a new baseline.
- [ ] Review changes to the public CLI, report fields, exit codes and runtime
  dependencies. Record any required migration or rollback steps.

## Independent first review

Give a new contributor the candidate SHA and a direct link to the matching
[participant instructions](first-review.md), not the answer key. Confirm their
checkout and empty environment before timing. Do not coach them. Record the
revision, OS, Python, time to report, total time and any blockers in the
release review with their consent. Count blocked attempts and assisted retries
separately. No response means **unmeasured**, not a pass.

For the bundled visibility example, check the explanation against this key:

- Exit 1 means the review ran and returned `FAIL`. `case-004` newly allows
  access where the pack requires a denial.
- Both runs score 5/6. `case-005` changed from incomplete to correct. Its
  missing earlier observation is not proof of an earlier denial or allowance.
- These are mock decisions, not observations of a deployed application.

The target for one attempt is a correct, unaided explanation within 10:00
from starting installation. Record timing and correctness separately. Report
the number of attempts, not a general usability claim. The installed CLI test
checks the example outputs only; it cannot measure a person's understanding.

## Distribution check

Run from the matching checkout in a clean Python environment. Choose a new,
empty output directory. Building and installing may download build tools;
the examples use only local synthetic data and never call a model.

```sh
python -m pip install build pytest "jsonschema>=4.18"
python -m build --outdir dist
python tools/check_dist.py dist
```

Both Package and Publish run [the same driver](../tools/check_dist.py).
It requires exactly one wheel and one source archive and installs each without
runtime dependencies in its own temporary environment outside the checkout.
It checks `pip check`, both CLI entry points, the installed version, the
[evaluation schemas](../CONTRIBUTING.md#json-reports) and the
[installed examples](../tools/check_installed.py). Require a `Passed:` line
for each file and a zero exit code. A blocked console launcher is not a pass.
Publish also supplies `--tag "$GITHUB_REF_NAME"`. Passing a proposed `--tag`
locally only compares versions; it does not create a Git tag or upload files.

## Core SBOM

Package retains `core-sbom` from the Ubuntu Python 3.12 build. Publish builds
its own distributions and generates a separate `core-sbom` **before** upload.
Use the Publish copy for a release. Never substitute a different build's
hashes, even for the same source revision. The upload directory must contain
only the wheel and source archive. For a local rehearsal after `check_dist.py`:

```sh
python -m pip install "cyclonedx-python-lib[json-validation]>=11,<12" "packaging>=26"
python tools/build_sbom.py dist modelwarden.cdx.json
```

Use a new output path outside `dist`. These are release tools, not package
dependencies. The [generator](../tools/build_sbom.py) checks both artifacts'
metadata and license notices and validates CycloneDX 1.6 JSON. It records the
core package, the file containing the vendored picklescan lists, and SHA-256
hashes of the two distribution files. It excludes the interpreter, build tools
and optional extras. A new required dependency must be inventoried before the
check can pass. CI supplies `--revision` with the checked-out Git SHA. That
reference describes the build input; it is not a signed attestation.

Save the SBOM with the release review before CI artifacts expire. Compare its
VCS reference to the approved commit and verify each filename and SHA-256
against the downloaded distribution. Stop rollout on a mismatch.

## Compatibility review

Review these interfaces independently of the package version. The public
Python entry points are exported by [modelwarden.sdk](../src/modelwarden/sdk.py);
internal modules and dashboard HTTP routes are not SDK entry points.

| Interface | Acceptance criteria |
| --- | --- |
| `evaluate`, `Evaluation` | Preserve [v1](evaluation-v1.schema.json) and [v2](evaluation-v2.schema.json) scores. Check `score`, [gate](gate-v1.schema.json), `passed` and `junit()` separately. The sample fails the default threshold and passes at two. |
| `review` | [Policy review v1](review-v1.schema.json) distinguishes `PASS` (0), `FAIL` (1) and `INSUFFICIENT_EVIDENCE` (1). Invalid inputs exit 2. |
| `review_pack` | Check [pack v1](control-pack-v1.schema.json) and [control review v1](control-review-v1.schema.json) independently. Both bundled comparisons exit 1 for different reasons. |
| `breakdown` | [Breakdown v1](breakdown-v1.schema.json) preserves built-in dataset identities and family counts. Each populated grouping totals the full sample independently. Missing family metadata is `null`, not zero. |
| `stream` | [Stream summary v1](stream-v1.schema.json) must match the equivalent replay aggregates without per-case outcomes. Its `stream_version` is independent of the replay header. |
| `runs`, `verify` | Compare an exported score to the original and verify the new bundle. This checks a round trip, not compatibility with an older database or proof of authorship. |

Schemas check structure. Use the [CLI contract tests](../tests/test_evaluation_schema.py)
to check totals against the fixtures and verify that unexpected fields are
rejected. Schema validation alone does not recompute counts or input digests.

## Installed upgrade

CI checks the tagged v0.5.0 source on Windows and Ubuntu with Python 3.12.
Use an unused directory and a trusted full checkout: pip builds both trees.
Build dependencies may require network access. No user files are needed.

```sh
git worktree add --detach ../mw-released 450dc8073db48b03334d88e8e231eb71aa3d413f
python tools/check_upgrade.py ../mw-released
git worktree remove ../mw-released
```

The [driver](../tools/check_upgrade.py) installs the release, the candidate
and the release again into one disposable environment. It compares scan JSON,
checks a synthetic allow file and v1 baselines in both directions, rejects an
unsupported baseline and checks that original inputs remain unchanged. It
uses the module CLI. The separate Package job checks the console launcher.
When the previous release changes, review the pinned commit and expected
outputs together. This test does not exercise a historical PyPI binary.

## History rehearsal

CI runs [check_history.py](../tools/check_history.py) on Windows and Ubuntu
with Python 3.12. To reproduce it from a clone containing the pinned commit,
use an unused sibling directory for the earlier source tree:

```sh
git worktree add --detach ../modelwarden-history-v1 56bd7cdca0c39eb60e436c0fe51cf11c7496a958
python tools/check_history.py ../modelwarden-history-v1
git worktree remove ../modelwarden-history-v1
```

Only pass a trusted checkout: the tool executes both versions of the CLI in
separate Python processes. It accepts no user database. The older CLI writes
a synthetic score and pins a baseline. The candidate opens a SQLite backup,
appends a custom dataset score and hands the copy back to the older CLI for
readback and another write. The candidate checks the result and baseline.
The test compares v1 and v2 scores and passing and failing gate JSON, checks
that the original stays byte-identical and rejects a future database version
for both reads and writes without changing that copy.

This is a same-schema compatibility check against a development commit, not
a migration or proof that every historical release can read every database.
For a real rollback rehearsal, stop writers and keep the original database
closed. Take a consistent SQLite backup, test a disposable copy with the
candidate, compare named baselines and exported scores, then reopen the copy
with the previous installation. If it cannot read the result, retain the copy
for diagnosis and use the previous installation with the untouched backup.
Account separately for any writes made after the backup.

## After an approved tag

- [ ] Verify the tag matches the installed package version and the publish
  workflow tested both artifacts before upload. Retain its SBOM and verify
  both published artifact hashes as described above.
- [ ] Install the published version in a clean environment. Verify version,
  `doctor --json` and the offline example from the matching checkout.
- [ ] If verification fails, pause rollout, pin the last verified release and
  issue a corrected version. Do not reuse an existing version or move its tag.

## Development measurements, 2026-12-20

Windows, CPython 3.12.10, `1.0.0.dev0` working tree compared with `05a442e`
on the same host. These are local observations, not release acceptance or a
replacement for a repeatable performance baseline. Each row reports the
median of three runs per revision, with 1,000 items, one warm-up and five
timed repeats per run. Peak traced Python allocations are not process RSS.

| Workload | Previous median | Development median | Previous peak | Development peak |
| --- | ---: | ---: | ---: | ---: |
| `synthetic-json-v1` | 15.5308 ms | 14.7151 ms | 1,042,378 B | 1,043,705 B |
| `synthetic-stream-v1` | 29.7583 ms | 30.3762 ms | 281,299 B | 283,289 B |

Both revisions rendered more slowly than the earlier reference below.
Reproduce under controlled load before changing a baseline; do not infer a
speedup from these small samples. The benign set had no skips or flags across
3 HDF5, 5 NumPy, 1 ONNX, 2 MCP and 1 RAG fixtures. This does not measure
detection sensitivity.

Coverage 7.18.0 with the pinned SARIF schema and strict deprecations measured
4,477 / 4,840 lines (92.50%) and 1,469 / 1,736 branches (84.62%) in `src`.
The suite passed 930 tests and 4 subtests. The 110 skips comprise 100 opt-in
Qwen cases, one opt-in replay, six optional embedding cases and three
filesystem checks unavailable on this Windows host.

## Development baseline, 2026-12-19

Windows, CPython 3.12.10, local 0.6 development tree. These measurements are
reference points, not universal thresholds or evidence of model performance.

| Measurement | Observed |
| --- | --- |
| Lines covered | 3,491 / 3,806 (91.72%) |
| Branches covered | 1,112 / 1,342 (82.86%) |
| Three run medians, `synthetic-json-v1` | 5.7078, 5.7861, 5.7793 ms |
| Peak traced Python allocations | 1,042,378 bytes in each run |

Coverage 7.18.0 measured the offline suite with schema dependencies installed,
including the pinned SARIF schema, excluding opt-in Qwen classification. The
CI coverage job uses a smaller dependency set, so numbers may differ. Each
`python tools/benchmark.py --json` run used 1,000 findings, one warm-up and
five timed renders. The separate allocation sample does not measure process RSS.
