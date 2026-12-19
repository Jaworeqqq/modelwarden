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
- [ ] Check Package on Python 3.12 and 3.14. Install the wheel and source
  archive separately outside the checkout. Require `pip check`, CLI version,
  help, `doctor --json` and the [installed contract test](../CONTRIBUTING.md#json-reports).
- [ ] Exercise the [offline walkthrough](../README.md#offline-policy-evaluation).
  Export 100 unique cases, inspect the standalone HTML and confirm the mock
  replay scores 2/100. Its default evaluation must exit `1`, not `0` or `2`.
- [ ] Run the [policy review examples](../README.md#policy-review) outside the
  checkout with both installed distributions. Check the two distinct non-pass
  statuses, unchanged legacy comparison and schema tests. Open a copy of a v1
  history store, verify its baselines and exports, and reopen it with the prior
  version. Keep the original closed and untouched.
- [ ] Reproduce both [control packs](../README.md#open-control-packs) from the
  installed wheel and source archive. Review the *reasons*, not just exit 1.
  Verify `datasets breakdown` still reports ten families for the multilingual
  fixture. Check `python tools/benchmark.py --benign --json` and review the
  five family denominators and all skips. Request a separate contributor's
  timed walkthrough before claiming the onboarding target has been met.
- [ ] Compare render performance on the same host and interpreter using the
  [benchmark procedure](../CONTRIBUTING.md#report-benchmark). Investigate any
  regression before adopting a new baseline.
- [ ] Review changes to the public CLI, report fields, exit codes and runtime
  dependencies. Record any required migration or rollback steps.

## After an approved tag

- [ ] Verify the tag matches the installed package version and the publish
  workflow tested both artifacts before upload. Record the artifact hashes.
- [ ] Install the published version in a clean environment. Verify version,
  `doctor --json` and the offline example from the matching checkout.
- [ ] If verification fails, pause rollout, pin the last verified release and
  issue a corrected version. Do not reuse an existing version or move its tag.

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
