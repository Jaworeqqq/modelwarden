# Security policy

## Status

ModelWarden is in beta. Development builds are not stable releases. Include
the exact version and, for a checkout, the commit in a report. See the
[compatibility policy](docs/upgrade.md#compatibility-policy).

Static inspection is not a sandbox and does not make a model safe to load.
Offline evaluations describe the supplied observations only. They do not
establish that a deployed application enforces a policy. Bundle verification
checks integrity, not authorship.

Keep the local dashboard on loopback. Protect databases, baselines, reports
and exports as project data: paths, metadata, evidence and identifiers can
be sensitive. Inspect them before sharing. Use synthetic records to report
an issue; never submit credentials, private conversations or production data.

The dashboard is read-only by default and has no authentication. Run it only
on a trusted machine. Do not share, proxy or forward its port. With `--actions`,
other local clients can also save scores, change baselines and delete history.
Browser origin and header checks are not client authentication. Back up the
database before cleanup. Selected inputs are processed locally and some are
written to temporary files for the duration of the action. Temporary file
cleanup is not secure erasure. Stop the server when finished.

**Save locally** stores unencrypted editor drafts in browser local storage,
including case records, imported mock responses and policy files. A draft is
scoped to the browser profile and origin, not the SQLite database. Another
application served from the same address and port could read it. Use only
synthetic data, delete drafts when finished and clear site data on shared
machines. Deleting evaluation history does not remove browser drafts.
Each project can retain five older versions, including inputs removed from
the latest version. Delete the local project to remove all retained versions.
Downloaded project JSON and project ZIP files are unencrypted. Project JSON
can include original attachments. The optional ZIP contains the evaluated
dataset, raw mock responses, policy and reports. Its internal checksums do
not authenticate the archive. It is not a verified evidence bundle. Quality
exports include run identifiers, models and revisions across compatible runs,
regardless of sidebar filters. The overview HTML covers all saved series and
includes baseline names. Plan HTML includes project names, versions, thresholds
and fingerprints. Neither HTML summary contains raw responses or records, but
both can identify private work. Review them before sharing. Plan execution
uses the selected local mock snapshots and does not save scores to SQLite.
Named plans and explicitly saved results use unencrypted browser storage at
the same origin as drafts. They retain project references and up to ten result
summaries per plan, including model names, limits, counts and fingerprints,
not raw responses. Removing a project does not erase saved plan results.
Delete the plan separately. Local history is editable, not audit proof.
Treat these downloads as private data.
The dataset fingerprint checks compatibility, not
authorship. Review imported answers and thresholds before evaluating a project.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). That keeps the report private until a
fix exists. Please do not open a public issue for a security problem.

Expect a first reply within a week. This is a spare-time project with no bounty.

## What is worth reporting

Reports are welcome for the CLI, SDK, local dashboard and release artifacts,
including unintended disclosure of data, unexpected writes, incorrect
acceptance of incomplete evidence as a passing gate, or integrity checks
that accept inconsistent reports. Include the affected interface, expected
and actual outcome, OS and Python version. A minimal synthetic example helps.

The highest-value report against a scanner is **a bypass**: a file that a loader
would treat as dangerous and that modelwarden reports as clean. The project's own
catalogue (`docs/rules.md`) records several of these found during development —
a padded MCP file that slipped past a size limit, an ONNX model whose classifier
gave up early, one flipped bit that erased a finding while leaving the file valid.
Each was a real gap and each is now a test.

Concretely, please report:

- a payload reaching `REDUCE`, `INST`, `OBJ` or `BUILD` that is not reported;
- a container (zip, npz, HDF5, safetensors) whose member a loader reads and the
  scanner skips;
- any input where the scanner reports **nothing at all** rather than reporting
  that it could not parse something — silence is the failure mode this project
  is built against;
- a crash or hang on a crafted file, including unbounded memory or time.

## What is not a vulnerability

- **False positives.** Unknown imports are HIGH by design; `--allow`,
  `--allow-file` and `--baseline` exist for that. Report them as ordinary issues.
- **The scanner not executing anything.** It never deserialises, never imports
  the model's code, and never resolves external data. That is the design.
- **Findings about your model being accurate.** A reported custom operator or
  external tensor path is information, not a bug.

## Handling proof of concept

Do not attach a working malicious model file. Describe the structure, or supply
a script that generates it — that is how this repository's own fixtures work, and
it is why no malicious binary is committed here.
