# Upgrading ModelWarden

## From v0.5.0

Keep the previous environment available until you have reviewed the results.
Record the exact installed version, source revision or artifact digest, Python
version, command line, working directory and exit code. Back up your allow
files, baselines, lock files and existing reports. Never overwrite an accepted
baseline just to make an upgrade pass.

1. Use Python 3.12 or newer. From a trusted checkout of the candidate, create
   a fresh environment with `python -m venv ../mw-candidate`. Activate it using
   `..\mw-candidate\Scripts\Activate.ps1` in PowerShell or
   `. ../mw-candidate/bin/activate` in a POSIX shell. Install with
   `python -m pip install .` or install the exact reviewed wheel instead.
2. Run `python -m pip check`, `modelwarden --version`,
   `python -I -m modelwarden --version` and `python -I -m modelwarden doctor --json`.
   Both versions must match and the diagnostic must report `ok: true`. If an
   application policy blocks the console script, report the failed step.
   A successful module invocation alone does not verify the launcher.
3. Compare the same local inputs with the same paths and options from both
   environments. Use different output files. For example, from the same
   candidate checkout run `python -I -m modelwarden scan tests/fixtures/mcp/benign-tools.json -f json`
   with each interpreter. Expect one scanned file, no skips, no findings and
   exit 0. For your own inputs check rule IDs, severity, skipped files and
   baseline matches as well as the exit code.
4. Update report consumers before switching CI. Keep the old environment,
   original inputs and reports until all consumers accept the new results.

| Interface | What to check |
| --- | --- |
| Scan JSON | v0.5.0 did not write `schema_version`. New reports carry `schema_version: 1`; findings can include `line` and `fingerprint`. Read historical reports as legacy input, not validated v1. |
| Baselines | Keep v1 files and the same paths. `summary.suppressed` counts findings removed by a baseline, not skipped inputs. An absent count is not a measured zero. An unsupported baseline version must fail with exit 2. |
| Allow files | Keep one `MODULE:NAME` per line. Allowing an unknown class can lower a finding from high to informational without removing it. |
| History and SDK | v0.5.0 did not provide evaluation history or the offline SDK. There is no v0.5.0 SQLite migration. For development databases follow the [history rehearsal](release.md#history-rehearsal). |

**Rollback:** stop writers, switch CI and users back to the preserved interpreter
and original configuration, then repeat the comparison. Restore original data
from the untouched backup, not from a newer writer. Keep newer reports and
post-upgrade writes separately for reconciliation. Do not point v0.5.0 at
evaluation history or invoke commands it did not have.

## Compatibility policy

Before 1.0, pin the exact revision or distribution. From 1.0, use semantic
versioning for the public interfaces below. Patch releases fix defects; minor
releases can add compatible features. Removing or incompatibly changing a
public interface requires a major release. Announce planned removals in the
changelog with a replacement and migration instructions before removal.

- Public interfaces are documented CLI commands, flags and exit semantics,
  the exports of `modelwarden.sdk` and their documented arguments and results,
  and the [versioned report contracts](release.md#compatibility-review).
  Dashboard HTTP routes, internal imports, console wording and text summaries
  are not machine interfaces.
- Package and schema versions are independent. Breaking report changes need
  a new schema version. Preserve old contracts within a major series. Ignore
  additional fields only where the schema permits them; do not add fields to
  closed schemas. Reject unknown versions rather than guessing their meaning.
- New rules and corrected classifications may change results on the same
  inputs. Review the changelog and compare representative fixtures before
  updating a gate. A passing scan is not a guarantee of safe execution.
- Test clean installs on Windows and Ubuntu with Python 3.12, 3.13 and 3.14.
  Document supported runtimes and any future minimum-version change before
  dropping a supported runtime in a major release.
