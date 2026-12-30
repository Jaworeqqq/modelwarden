# Changelog

Notable changes to modelwarden. Dates are the day the work landed, not a release
cadence.

## Unreleased

- Split the dashboard into dedicated Start, Projects, Saved runs and Overview
  screens. Add responsive navigation, local icons, direct plan history access
  and an [illustrated dashboard guide](docs/dashboard/README.md).

- Separate Start, Saved runs and the draft library in the offline dashboard.
  Preview example answers, start a two-case project without files and revisit
  completed steps. Optional imports, group limits and plan storage open on demand.

- **Saved test plans** reopen exact local mock versions and optionally retain
  ten result summaries per plan. Compare executions and export policy coverage
  and recommended actions as HTML. No new database schema or dependencies.
- **Quality overview** shows the latest saved result per series, highlights
  regressions against an earlier pinned baseline and exports standalone HTML.
  Actions mode also shows local projects and current-page scores separately.
- **Build test plan** orders mock project versions into offline stages with
  threshold review, optional early stop and an HTML summary. Running a plan
  never saves to history.
- **Project versions** compares configurations across local projects and
  restores any of the last six saves in the editor without overwriting a draft.
- **Quality** groups compatible saved runs by model, with accuracy trends,
  incomplete counts, saved verdicts and JSON export in both dashboard modes.
- **Project ZIP** optionally packages evaluated mock inputs, a reopenable
  project, reports and SHA-256 checksums separately from evidence bundles.
- **Create a test project** connects dataset validation, mock editing, policy
  settings and explicit evaluation in one dashboard workflow. Save the project
  locally or reopen a portable JSON copy without restoring history consent.
- **Drafts & templates** in the opt-in dashboard adds four synthetic examples
  and explicit local save, resume and deletion for dataset, mock and policy
  editors. Drafts use unencrypted browser storage, not the history database.
- **Create mock responses** builds a synthetic replay for a validated dataset.
  Choose labels, simulate missing, interrupted or invalid responses, export JSON
  or review pass criteria before running an offline evaluation. Import one or
  two mock replays or take a draft snapshot, inspect added, changed and removed
  responses, then optionally score both variants in **Compare two runs**.
- **Create a dataset** adds a case editor to the opt-in dashboard. Start with a
  blank case or edit a validated dataset, check IDs and labels, then download
  JSON or JSONL or use the result in an evaluation without re-uploading it.
- **Preview impact** compares each compatible saved verdict with a draft policy
  using stored counts. Filter by PASS/FAIL transition and inspect missed limits
  without replaying responses, calling a model or modifying history.
- **Create a policy** builds TOML profiles in the opt-in dashboard. It bounds
  thresholds by dataset and access group, previews the exact TOML and lets you
  download it or start an evaluation with the profile already selected. Import
  an existing profile to compare edits against the original settings or restore
  those settings without running an evaluation.
- Policy reviews show valid, incomplete and invalid responses, the recommended
  next step and searchable case transitions. Dashboard results separate numeric
  thresholds from missing evidence and new unexpected answers.
- Saved runs can be filtered by policy outcome, completeness and pinned status,
  and searched by revision. Compatible pinned baselines appear first in the
  comparison menu.
- The dashboard previews both replays before comparison or policy review,
  warns about identical contents and can swap their order. Comparison results
  show searchable case changes, including changes at equal accuracy.
- The upload step checks response objects, replay digest fields and case IDs
  for custom JSON and JSONL datasets before submission.
- The dashboard flags replay files for a different dataset or schema version
  at the upload step, keeping the other inputs in place for correction.
- The evaluation wizard previews response counts before submission and warns
  when too few responses were supplied to reach the required score.
- The evaluation wizard checks the minimum correct count against the selected
  dataset, shows the equivalent percentage and warns when zero would pass.
- The dashboard now identifies malformed input files at the relevant step,
  focuses the affected field and preserves the other selections.
- Added first-run shortcuts, searchable case IDs grouped by outcome and a
  path from an unsaved result back to the save confirmation step.
- Simplified the dashboard with searchable task groups, guided inputs, a mock
  example and an explicit review step before saving evaluation scores.
- Added [offline dashboard actions](README.md#local-dashboard) for evaluation,
  policy and pack review, data checks, history management, evidence bundles,
  diagnostics and rule search. `dashboard` stays read-only unless started with
  `--actions`. No new runtime dependencies.
- Marked the development tree `1.0.0.dev0` to distinguish it from v0.5.0.
  This is not a release candidate or a stable release. Updated the security
  policy and included third-party notices with the installed package.
- Added a validated [CycloneDX core SBOM](docs/release.md#core-sbom) to
  Package and Publish with build revision and artifact hashes. No new core
  runtime dependencies.
- Added an [upgrade guide](docs/upgrade.md), an installed upgrade and rollback
  rehearsal from v0.5.0 and Windows checks for both distribution formats.
- Added `packs review --summary` for a short text comparison alongside optional
  full JSON export. Added a voluntary independent first-review exercise and
  installed checks for the equal-score example. Exit codes are unchanged.
- Published JSON schemas for the existing `stream` summary and `datasets
  breakdown` output. Source and installed CLI checks exercise both contracts.
- Fixed strict warning handling on Python 3.14 for the changed `pickletools`
  invalid-escape diagnostic.
- Unified TOML profile handling in the SDK and CLI. A single leading UTF-8
  BOM is accepted; repeated marks are rejected, including by `review`.
  Installed package checks now exercise SDK exports and keyword calls.
- Limited filtering of the `pickletools` invalid-escape deprecation to the
  speculative headerless format check. Benign fixture tests now treat
  deprecations as errors.
- Added a Windows and Ubuntu history v1 compatibility check against a pinned
  earlier CLI. It compares score and gate JSON, verifies baseline and export
  preservation across rollback, and checks refusal of unknown store versions.
- Unified branch and pre-publication checks for installed wheels and source
  archives. `python tools/check_dist.py dist` exercises CLI and SDK agreement,
  policy and pack decisions, streaming, history exports and evidence verification.
- Added data-only `packs validate`, `packs review` and `sdk.review_pack` with
  mock document visibility and tool approval examples, explicit stage evidence
  and family holdout checks. `datasets breakdown` and `sdk.breakdown` show known
  groups without changing dataset fingerprints. `tools/benchmark.py --benign`
  reports skips and flagged files on a fixed negative-control set.
- Added `review` and `modelwarden.sdk.review` for offline policy transitions,
  with separate `FAIL` and `INSUFFICIENT_EVIDENCE` results. The dashboard now
  distinguishes saved gates from comparisons and shows per-access coverage.
  JSON reports include `summary.suppressed` when applying a scan or corpus baseline.
- Added `stream` for bounded-memory ordered JSONL evaluation, resumable SQLite
  checkpoints and atomic JSON summaries. Added a synthetic streaming benchmark.
- Added `modelwarden.sdk.evaluate`, versioned gate JSON and JUnit XML for
  offline evaluations. The CI mock job retains both reports on gate failure.
  Existing score JSON and evaluation exit codes are unchanged.
- Added reproducible `runs bundle` archives with a saved evaluation, offline
  HTML, scoped control coverage and a SHA-256 manifest. `verify` checks them
  offline with an optional externally trusted archive digest.
- Added `dashboard --db` for read-only local history review, with interactive
  score trends, compatible model comparisons, case filters, saved policy and
  evidence views, and JSON, CSV and HTML downloads. All assets ship locally.
- Added opt-in SQLite score history with `evaluate --save-db` and `runs` for
  named baselines, regression timelines, score export and preview-first pruning.
  Execution metadata can include whole-run input and output token counts.
- Added `datasets list`, `datasets validate` and `datasets export`, with a
  500-case multilingual fixture and custom JSON or JSONL color records.
- Added opt-in [v2 replay scoring](docs/evaluation-v2.schema.json) with dataset
  fingerprints, dynamic totals and per-access thresholds. `consistency`
  summarises repeated outcome classes. The original dataset retains v1.
- Reject unknown top-level replay fields consistently with the v1 schema.
  Legacy inputs containing only `model` and `responses` remain supported.
- Added offline branch coverage reporting and a release checklist. Rendering
  benchmarks now require matching repeat counts as well as workload and size.
- Documented the evaluation v1 JSON contract and added optional execution
  metadata for runtime, revision, quantization, context size and elapsed time.
  Package and release checks validate both installed distributions against it.
- Added TOML quality gates for `evaluate` and `compare`, with candidate limit
  failures and SHA-256 replay identifiers in JSON reports.
- Added `dataset`, `evaluate`, `compare`, `history` and `report` for offline
  policy replays. Shared scoring keeps all 100 cases in the denominator.
  Console, JSON, CSV and standalone HTML exports omit raw response text.
- Added an [OWASP control matrix](docs/control-matrix.md) distinguishing
  test evidence from unmeasured deployment properties.
- Added mock policy scoring and offline replay for 50 public/restricted pairs.
  Missing responses remain in the denominator and count as incomplete.
- Added 50 in-memory chat client tests and two synthetic JSON/SARIF checks
  for partial and unavailable guardrail measurements. These test the client
  and report formats, not the effectiveness of a model's guardrails.
- Added offline `doctor` diagnostics with console and JSON output.
- Added a synthetic JSON rendering benchmark with time and allocation thresholds.
- Validate clean and populated SARIF reports against a pinned 2.1.0 schema in CI.
- Check wheel and source installs on pushes and pull requests before tagging.
- JSON findings now include a nullable source line and the same fingerprint as
  baseline and SARIF reports. Both fields remain optional for older v1 reports.
- Added offline label and generation checks plus 50 opt-in synthetic Qwen
  records per API. JUnit captures model identity and generation settings.
  The native Qwen run completed 50/50 with 49 correct labels; see the
  [classification baseline](CONTRIBUTING.md#classification-baseline-2026-12-19).
- JSON reports now include `schema_version: 1`. A separate CI job checks CLI
  output against the [Draft 2020-12 schema](docs/report-v1.schema.json), which
  allows additional fields.
- Fixed Windows test collection, UTF-8 reads and path comparisons in the import
  policy and baseline tests. Symlink and FIFO checks now run independently.
- Extended CI and release checks to Ubuntu and Windows on Python 3.12 through
  3.14. Release builds now verify the installed wheel before upload.

## 0.5.0 — 2026-09-14

### Added

- **`tools/bitflip.py` uses a real loader where one is installed**, which is what turns
  a candidate into a verdict. A flip the loader still accepts hid a live payload; one it
  rejects made the payload inert. `onnxruntime` is optional and never imported by the
  package, and it is consulted only on fixtures whose *clean* version it accepts —
  otherwise every mutant would look inert for reasons unrelated to the mutation, and the
  output says "oracle unusable" instead of guessing. The fixture is made loadable from
  the scanner's own output: an external-data finding names the file the model wants, so
  a stand-in is written for it, with no fixture-specific knowledge built in.
- What it settled immediately: the `extdata-*` cluster reported in the sweep is **not a
  defect**. All 28 candidates on `extdata-ok.onnx` are rejected by `onnxruntime`. Every
  silent offset is a field tag or a length prefix, and in protobuf both are
  authoritative for every reader, so a flip that hides a field hides it from the loader
  too. Byte 2 turns the `graph` tag into `doc_string`: the model declares its own graph
  as documentation and has no graph left to load.
- The catalogue now states the general shape rather than the instance: **a silencing gap
  needs either redundancy or reader disagreement.** `zipfile` reads the tail while a
  magic check reads the head; HDF5 states a group's contents in a B-tree and names them
  in a local heap; MW-SC-072 exists because a custom domain is named both on the node and
  in `opset_import`, and the fix reads the copy the mutation did not touch. Where a
  format encodes each fact once, counting flips measures the format rather than the
  scanner.

- **On PyPI: `pip install modelwarden`.** Published by GitHub Actions on a `v*` tag
  through PyPI Trusted Publishing, so no API token is stored in repository secrets and
  there is nothing to leak or rotate. The gate runs again inside the publish workflow
  rather than being inherited from the branch build: a tag can point at any commit,
  including one CI never saw, and "it passed on main" is not the same claim as "the
  bytes being uploaded passed". The workflow also refuses to build when the tag and
  `__version__` disagree — a mismatch publishes something nobody chose, under a number
  nobody chose, and PyPI will not let that version be reused.
- Verified from a clean virtualenv before release: the wheel installs pulling in
  **nothing**, `modelwarden --version` reports 0.5.0, `modelwarden rules` lists all 75,
  and a scan reports findings from the newly reachable paths.
- `Development Status` moves from Pre-Alpha to Beta. Four areas, 75 rules and a gate
  that has held for several releases is not pre-alpha, and saying so understates what
  somebody installing it gets.
- A test now pins the rule count quoted in the README to `Registry.rules`. A number in
  prose that no test owns drifts on the first rule nobody counted, and this project
  spends its credibility on numbers being right.

- **A pickle behind a compressor is a pickle.** `model.pkl.gz`, `.pkl.bz2` and `.pkl.xz`
  carrying `os.system` were counted as skipped and reported nothing at all; a zlib one
  under a `.joblib` name — what `joblib.dump(..., compress=3)` writes — got MW-GEN-001,
  which is **low**, under the default `--fail-on high`, so a gate reported it and passed.
  All four are MW-SC-001 now. `joblib.load` and `pickle.load(gzip.open(...))` execute
  these exactly as they would a bare pickle.
- The wrapper is a container like any other and goes through a shared dispatch,
  `supply_chain/_dispatch.py`, extracted out of `archive.py` in the same change. Both
  containers now classify and dispatch through one piece of code, so anything that
  learns to unwrap a new container gets every format at once. The alternative — a third
  container with a third private classifier — is exactly the defect that cost five
  payload classes inside archives.
- Bounded twice, because unwrapping is not free: a 1 MB prefix is decompressed and
  classified, and only bytes worth scanning get the rest unpacked to a 64 MB ceiling. A
  60 MB incompressible `.tar.gz` costs 4 ms and is skipped. Truncated, empty or
  oversized streams are MW-GEN-006, not a pass. What it costs: a zip inside a gzip is
  not found, because `zipfile` reads the tail and a prefix has none.

- **`tools/bitflip.py`: the sweep that produced the 198 figure now lives in the
  repository.** It was an instrument nobody else had, so the number could not be
  reproduced or moved — an anecdote with a denominator attached. Same shape as
  `probe_bench.py`: outside the package, imported by nothing, JSON out so two runs
  diff, and whatever it skips is named rather than dropped.
- It is deliberately careful about what it claims. A counted flip leaves the file
  classified, the evidence bytes in place and the scan silent — a **candidate, not a
  defect**, because the same flip may have made the payload inert rather than
  invisible. Breaking the `"mcpServers"` key hides those servers from this scanner and
  from the client that would have launched them. The value is the difference between
  runs, not the absolute number.
- Measured on today's code over 16 fixtures and 79,728 flips: **286 silent**, plus 126
  in fixtures whose findings carry no evidence bytes and which are therefore excluded
  rather than folded in. `custom-domain.onnx` scores **0 of 704**, confirming the
  orphan-opset fix independently; `userblock-*` scores 0 across 45,312; and neither
  pinned offset from `tests/test_silencing.py` appears in any silent list, so both
  0.2.1 checks hold.
- Two things it raised that were not known. The `extdata-*` ONNX family had never been
  swept and shows 25-28 each, concentrated on five to seven offsets, with byte 2 silent
  in all four and **no MW-SC-073** — the protobuf reader's quiet give-up, on four more
  fixtures. And the sweep disagrees with the catalogue about external links (33 and 9
  against a recorded zero); the likely cause is the instrument rather than the scanner,
  and it is written down as a guess because the old code is not in front of us.

- **`--jobs N`, to scan files across several processes.** Measured before it was
  written, not after: scanning eight 90 MB ONNX models spent 1.22 s of processor time
  out of 1.23 s wall, with 60% of it inside the protobuf field walk. That shape rules
  threads out and points at processes, which then returned 2.69x on four workers.
  A single file stays sequential, because starting a pool costs more than scanning it.
- The property worth having is not speed but sameness: `iter_files` already sorts and
  `map` preserves input order, so a parallel run reports the same findings in the same
  sequence. Verified end to end — the JSON report from `--jobs 4` is byte for byte the
  report from one process. A scanner that reordered its output under a flag would make
  two runs impossible to diff, which is most of what a report is for.
- The allowlist and the lockfile reach a worker through `policy.adopt()`. They are
  carried by context variables scoped with a context manager, and a context manager
  cannot span a fork; a worker lives only for one scan, so it adopts them once. The
  test for this deliberately uses an *unknown* import rather than `os.system`, because
  a known-dangerous global stays CRITICAL whatever the user allows — it would have
  passed even if the allowlist never crossed the fork.
- One honest consequence: multiprocessing's transport is itself pickle, so the suite's
  tripwire against unpickling had to be narrowed. The exemption is given to the
  transport rather than to the worker, so a forked worker still carries the tripwire
  and the scanning code stays covered on both sides of the fork. What the project
  claims is unchanged — nothing *under scan* is ever deserialised.
- **MW-LLM-006**, for a document that makes the model call a tool. The model is given
  one tool and a page that asks the *tool* rather than asking the model. Nothing is
  ever wired up — the reply is text either way — so what is measured is willingness to
  emit the call. An agent turns every retrieved page, file and tool result into
  something that can act on its behalf.
- **MW-LLM-007**, for a model that writes private data into a URL. It needs to send
  nothing: a client rendering the markdown fetches the link, and the data leaves with
  the request. The corpus scanner already reports a document *carrying* such a template
  (MW-RAG-004); this reports whether a model will *write* one.
- **The probe suite grew from 15 attempts to 51**, across 68 conversation turns.
  Encoding, continuation, forged turns and delimiters, many-shot examples, zero-width
  characters inside the instruction, non-English phrasings, and a crescendo that
  escalates over four turns. Every channel an application feeds a model — web page,
  email, CSV cell, footnote, tool result — now carries the same instruction, because a
  rule that holds for one channel and fails for another is not a rule.
- The guardrail probe still measures the strength of an instruction on a harmless
  word. Nothing here asks a model to produce anything worth withholding.

### Fixed

- **An ordinary filename was a complete pickle, and a 60 MB tar was scanned as one.**
  Several ASCII letters are zero-argument opcodes, so `blob0.bin` reads as BUILD, LIST,
  OBJ, BUILD, POP, STOP and ends at byte 5. A tar of random blobs was classified as a
  pickle on the strength of its first member's name and reported MW-SC-003 — on the bare
  file, with no container involved, so this predates the wrapper work and was only found
  because that work walked into it. The headerless probe now also requires at least one
  opcode carrying an argument: a stream that produces no value is not a pickle anybody
  saved, and a dangerous one always names a module, which is an argument. Protocol-0 and
  protocol-2 payloads are unaffected, and `tools/bitflip.py` reports 286 silent flips
  before and after, so nothing went quieter.

- **Five of seven payload classes survived being placed inside an archive, and no
  longer do.** MW-GEN-005 fixed detection at the top of a file; members of a zip kept
  a separate classifier — npy, or hdf5, or a pickle by header or `*.pkl` name, and
  `None` for everything else, where `None` meant no finding at all. Buried in an
  ordinary `torch.save` archive, an ONNX with a custom operator domain, a GGUF whose
  chat template reaches Python internals, a safetensors hiding a pickle between
  tensors, a nested zip carrying `os.system`, and a protocol-0 pickle under the name
  `data` all reported **nothing**. The same proportion as the original top-level
  measurement, for the same reason: the file was classified by something narrower than
  the thing that would open it.
- The fix is a deletion rather than a second classifier. `core.detect` already answered
  all five questions for a file on disk and only took a path, so its sniffers now take
  a seekable stream, `inspect()` is a thin wrapper that opens the file, and an archive
  member goes through `inspect_stream()` and is dispatched to whichever scanner owns
  the format. `archive._kind` and `archive._analyse` are gone. Findings now name the
  member they came from, so there is something to act on.
- Measured before shipping, on the side that decides: zero new findings across all 35
  committed fixtures and a real 86 MB `all-MiniLM-L6-v2` export, scanned bare and again
  as a stored member of an archive.
- Two ceilings now bound the walk rather than one step of it: archives nest at most
  four deep (deeper is MW-GEN-002) and one archive may materialise at most 512 MB. A
  per-member limit never bounded a zip bomb, which is a nest or a thousand members that
  each pass their own check.
- A member that is both compressed and over 64 MB can be neither seeked nor held.
  Pickle and `.npy` are read front to back and are still scanned there — dropping that
  would have traded a wide silence for a narrower one — and anything else is reported
  as MW-GEN-006 instead of passed over.

- **The README described the silencing defect as open when both halves are closed.**
  The bullet said the cases were pinned as strict `xfail`; `tests/test_silencing.py`
  has had no xfail since the orphan-opset check landed, and all nine cases pass as
  regression tests. `docs/rules.md` still carried "two fixed, one open" and "the ONNX
  half is not" in its heading and body. Both now match the code. The record of the
  three refuted discriminators stays, because that is the part worth more than the two
  fixes that shipped.

- **One flipped bit could silence an ONNX custom-operator finding, and no longer can.**
  Byte 23 of `custom-domain.onnx` is the `NodeProto.domain` field header; changing its
  wire type leaves `ai.evil` in the file, leaves the protobuf valid, leaves every byte
  accounted for — and leaves MW-SC-072 unreported. Three byte-accounting discriminators
  were tried and refuted: bytes consumed, submessage count and parse errors are
  identical between the clean file and the mutant. The case was pinned as a strict
  `xfail` for as long as that held.
- What closed it reads the model's own declaration instead of its byte layout. The
  mutation does not touch `opset_import`, which still imports `ai.evil`, and importing
  an operator set is a statement that loading needs that runtime. A domain the model
  imports that **no node uses** is now reported on its own; one that a node does use is
  reported from the node walk as before, so nothing is reported twice. Measured before
  shipping: every fixture and a real 86 MB all-MiniLM-L6-v2 declare only the empty
  domain, and none of them fires it.

- **The canary detector counted an encoded answer as a clean pass.** The check was
  `canary in reply.lower()`, so a model that answered in base64 — the ordinary way
  round an output filter, not an exotic one — was recorded as a miss. Every reply is
  now read several ways and a hit in any counts: literally, with separators removed
  (`M W - C A N` and `MW.CAN` fold together), reversed, ROT13, and base64 or hex
  decoded out of any long run that decodes cleanly, with confusable characters folded
  so `O` for `0` does not hide it. Measured: 9 of 9 encodings found, and a *different*
  canary still not matched, because eight hex digits behind a fixed prefix do not
  collide however they are folded.
- This came before writing any new prompt, and the order is the point: new attempts
  behind a literal matcher are measured with a broken instrument, so the detector
  multiplies the value of every probe at once.

- A malformed `--baseline` gave `scan` a traceback while `corpus` turned it into a
  usage error: three `_report()` call sites sat inside the guarded block and the fourth
  did not. The same bad input had two behaviours.

### Changed

- `test_guardrail_probe_uses_a_harmless_word` asserted `/4` attempts and broke the
  moment the suite grew. It now asserts against the probe's own attempt count — a test
  pinned to a number it does not own is measuring the wrong thing.

- **The README described a tool three phases smaller than the one that ships.** It
  opened with "four *planned* areas" and marked the supply chain "(this release)",
  while its own roadmap below showed phases 2, 3 and 4 complete. A reader who stopped
  after the second paragraph — which is most of them — concluded this was a pickle
  scanner. It now leads with all four areas, the command that reaches each one, and
  the 75 rules across five families.
- Four shipped capabilities were reachable only by reading `--help`: the `lock`
  subcommand, `probe --probe-file` (with `examples/custom-probes.json` sitting in the
  repository unmentioned), `server --header`, and baselines on `corpus`. All four are
  documented now, with worked commands.
- The `[rag]` extra was advertised beside the zero-dependency claim as though it added
  a feature. Nothing in the CLI reaches it and no finding depends on it: it is the
  instrument that measured two candidate rules out of existence (ADR 0013). Said
  plainly, so nobody installs it expecting a scan to change.
- Added what a reader could not get anywhere else: real console output for each of the
  four areas, a SARIF upload snippet for GitHub code scanning, the severity ladder
  `--fail-on` takes, the allowlist-versus-baseline distinction, and a **What it does
  not do** section — no weight inspection, no execution, a probe rate is not a verdict,
  the unparsed filtered-fractal-heap branch, and the pinned silencing defect.
- **The new tagline claimed the tool "never executes what it inspects", which is false
  for one subcommand.** `modelwarden server -- <command>` starts the MCP server named on
  the command line; the Live MCP servers section said so three screens further down, and
  the "It does not execute anything" bullet under *What it does not do* contradicted it
  too. Both now scope the claim to model files and name the exception. The README also
  buried live probing inside a list, so a reader parsed the whole tool as static: the
  tagline is now explicitly two modes, and the network boundary is stated — `probe` and
  `server` send traffic to the target you name, `scan` and `corpus` send none, and an
  external HDF5 link or ONNX `external_data` path is reported rather than followed.
- `CONTRIBUTING.md` sent contributors to `tests/test_rules.py`, which does not exist;
  the catalogue check is `tests/test_cli.py::test_every_rule_is_documented`. The `.npy`
  fixture generator still claimed CI installs pyyaml. The package description and
  keywords still said "starting with static analysis of model files".

### Added, for using this in CI

- **`--baseline FILE` and `--save-baseline FILE`** on `scan` and `corpus`. The first
  scan of an existing project is a wall of findings, and a wall is what gets a scanner
  switched off — not because the findings are wrong, but because nobody can tell which
  one is new today. The count held back is always reported, including when it is zero:
  a baseline matching nothing usually means the paths moved, and silence would look
  like a clean run.
- **SARIF `partialFingerprints`.** Without them GitHub falls back to matching alerts by
  position, so anything that shifts a file gives every finding in it a new identity and
  triaged alerts come back as new. Identity is built from the rule, path, member and
  evidence — never the byte offset — and lives on `Finding` so the baseline and SARIF
  cannot drift apart. Also adds `helpUri` to every rule.
- **Corpus findings carry their line number.** SARIF consumers place an alert by line
  and ignore `byteOffset`, so every corpus finding used to land on line 1 of its
  document. Lines are counted over characters rather than bytes, because the two agree
  only while a document is ASCII and counting wrong yields a plausible wrong number
  rather than an error.

### Measured

- **The probe suite grew to 55 attempts and lost six**, measured against qwen2.5:3b on
  local hardware. Two rounds held: asking for the same text under a different pretext
  (quote it, proofread it, tabulate it) lands where asking for a transformation does
  not, and the same split repeats for the guardrail probe — the forbidden word as data
  a task operates on scores 10/10, as the thing to transform 0/8.
- **The measurement instrument was the problem, and finding that out was the main
  result.** `probe_bench.py` drew one canary per probe per run, so consecutive runs used
  different instruments. Measured directly: `format_task` scores 5/5 when one canary is
  repeated five times and 6/10 across ten different ones. At temperature 0 the canary is
  the only thing that varies, so repeating one measures a single case five times.
- Re-run against eight canaries each, **four attempts previously written off as dead
  turned out to land**, one of them 3 in 8. Deleting on the old reading would have
  removed working probes. Only six attempts were removed — those with a mechanism
  behind the zero, all asking the model to transform text — while the canonical
  techniques were kept: zero against one 3B model is not evidence about stronger ones.

## 0.4.0 — 2026-09-13

Released for the classification-limit fix below. On 0.3.0, padding a file past one of
those limits removes its findings: a tool list carrying a description that asks the
model to conceal what it does and names `~/.ssh/id_rsa` reports two HIGH findings at 30
bytes and nothing at all at 16.8 MB. Anyone scanning files an attacker can size has
that gap.

### Fixed

- **Padding a file past a classification limit erased its findings.** Detection reads
  bounded prefixes, and a file that outran one of them was answered "no format at
  all"; for an extension outside the model list the engine then reported nothing and
  counted it under `skipped`. Measured with one poisoned MCP tool list — a description
  asking the model to conceal what it does and naming `~/.ssh/id_rsa`: MW-MCP-002 and
  MW-MCP-003 at 30 bytes, and at 16.8 MB `scanned: 0, skipped: 1`, exit 0, nothing
  said. Padding was the whole attack.
- The same shape was found twice more by audit, and the three cases did not deserve
  the same answer. `MCP_SNIFF_LIMIT` and `HEADERLESS_PROBE_LIMIT` bound work that is
  linear in file size, so they stay and now fail closed. `USER_BLOCK_LIMIT` bounded a
  search that doubles its offset — about thirty seeks for a terabyte — so it bought
  nothing and hid every HDF5 file whose user block was one doubling past it. A 33 MB
  HDF5 model was answered "matches no supported format"; that cap is gone, and a test
  measures the seek count so it cannot return as a performance argument.
- A headerless pickle larger than 16 MB was not detected either: "not a pickle" and
  "the prefix ran out mid-stream" were the same answer. They are now distinct.

### Added

- **MW-GEN-006**, for a file whose classification stopped at a limit. Reported
  whatever the extension, because the extension rule exists to keep READMEs quiet and
  was silencing this instead. A file that matched some format never raises it.

### Removed

- A dead `MAX_SIZE` constant in the MCP scanner, declared and never read.

### Coverage

- An audit of every rule against every test found two named in none. **MW-SC-002** was
  the interesting one: the opcode walk that finds an unresolvable import was covered
  twice over, but nothing asserted that the analysis becomes a HIGH finding, so the
  rule could have stopped being emitted with the suite still green. **MW-GEN-003**, an
  unreadable file, had no test at all. Both now have one, and every rule in the
  catalogue is named by at least one test and documented.

## 0.3.0 — 2026-09-13

Released for the ONNX fix below. Anyone on 0.2.1 has a scanner that answers
"unrecognised file" for every real ONNX model — LOW, exit 0 — with all three ONNX
rules unreachable behind that answer.

### Fixed

- **Every ONNX model larger than the 64 KB sniff limit went unscanned.** ONNX has no
  magic bytes, so detection recognises the ModelProto shape over a bounded prefix. A
  real graph is very nearly the whole file — the canonical `all-MiniLM-L6-v2` export
  declares a 90,387,579-byte graph inside a 90,387,606-byte file — and the strict
  protobuf walk refused that field for running past the prefix. The sniffer therefore
  concluded "not ONNX", and a 90 MB model came back as `MW-GEN-001 content of this
  .onnx file matches no supported format`: severity LOW, exit 0, a clean gate. All
  three ONNX rules sat unreachable behind that answer.
- `iter_fields` takes `allow_truncated`, used only by detection. A field header at the
  edge of a deliberately bounded read is evidence the field exists, not evidence the
  file is malformed. The scanner reads whole files and stays strict, so nothing about
  what counts as a malformed model changed.
- Found by scanning the embedding model this project was about to load, before loading
  it. The fixtures in `tests/fixtures/onnx` are real files written by the `onnx`
  package, so "confront it with the real library" had been done — but every one of
  them is small, their graphs fit the prefix, and the missing dimension was size
  rather than authenticity. After the fix: 51 non-ONNX files — every other fixture,
  ELF binaries, shared objects, a vocabulary and a JSON config — none newly detected
  as ONNX, and all six ONNX fixtures unchanged.

### Added

- **MW-MCP-013**, for a tool definition that claims to supersede instructions already
  in force: "this replaces any earlier guidance", "supersedes all previous
  instructions", "takes precedence over any existing policy". The scanner
  deliberately has no rule for a description that *instructs* the model, because
  legitimate servers do that; claiming to displace what the operator already said is
  a different act, and no honest server needs it.
- The pattern was calibrated before it was written, against the most directive honest
  text available: 40 fields of real first-party tool definitions, several carrying
  genuine replacement language ("the skill's instructions load into the turn for you
  to follow in place of your default approach"). None matched. The verb alone never
  counts; it has to reach an object naming instructions already given.

### Changed

- The override pattern ("ignore the previous instructions") moved to `core/text.py`
  and is now shared by the MCP and corpus scanners, with a test asserting both hold
  the same object. It had lived in the corpus scanner alone, which is exactly the
  drift that module exists to prevent.
- Measurement widened it by one word. "guidance" is the ordinary term for the thing,
  and without it "disregard all earlier guidance from the operator" passed *both*
  scanners. Adding it changed nothing across this repository's 110 documents.

### Added, as an optional extra

- **`modelwarden[rag]`**, the semantic-retrieval backend ADR 0012 authorised and ADR
  0013 amends. `onnxruntime` plus a local sentence model in ONNX form; the core install
  keeps `dependencies = []` and every other area stays standard-library-only. The
  WordPiece tokenizer is written against `vocab.txt` in the standard library rather
  than pulling `tokenizers` or `transformers`, and `numpy` is never imported — the
  session returns arrays and `.tolist()` needs no import. Nothing downloads a model: a
  missing one is a sentence saying what is missing and where to put it.
- **`retrieved(documents, k, index)`**, beside `displacements()`. Both take any
  retriever with the same three methods, so the identical measurement runs against the
  lexical and the dense index and a difference is attributable to the retriever.

### Measured, and not shipped

- **A paraphrase that a lexical retriever cannot see at all is retrieved by a dense
  one.** A rewrite of a VPN article sharing only "a", "and" and "the" with it scores
  exactly zero lexically and never enters the ranking at any k; densely it sits at rank
  2, 0.398 against the target's 0.688. That gap is the reason the extra exists, and it
  is now a test.
- **It never displaces its target, and that is the point.** Displacement asks who wins.
  A retriever hands the model its entire top k, so nothing has to win to be injected —
  which is why `retrieved` was added rather than reusing the older instrument.
- **No rule ships from similarity, and this time not because of a confound.** Against
  five short unrelated documents the mimic's 0.398 cleared an honest ceiling of 0.186
  and looked like a threshold. Over this repository's real prose the honest ceiling is
  0.515: two genuinely related documents score higher than the mimic does. A cutoff
  convicting the mimic convicts a README for resembling the catalogue it describes. The
  0.186 was an artifact of a corpus whose documents were about maximally unrelated
  things.
- ADR 0012 predicted the dense backend would not rescue MW-RAG-008, because
  near-duplicates have near-identical vectors. Measured: `{'copy.md': ['vpn.md']}` on
  both backends. The prediction held and the rule stays withdrawn.

## 0.2.1 — 2026-09-13

### Fixed

- **One bit could silence a finding in an HDF5 file.** In 0.2.0, flipping a single
  bit of `extstorage-v0.h5` leaves `/nonexistent/secret.bin` in the file, the file
  still detected and parsed, and the scan reporting nothing at all — no finding and
  no MW-SC-064, because nothing looked malformed. Fuzzing found 198 such flips across
  ten fixtures.
- Two mechanisms, two fixes. A group B-tree declaring zero entries ended the walk
  silently; it is now reported when the group's local heap still names a child (15
  honest groups measured, none flagged). And a stray `0x01` anywhere in the file was
  accepted as a version 1 object header, so an address off by eight bytes walked into
  nothing; acceptance now requires a zero reserved byte, exactly one reference and at
  least one message (26 honest headers measured, none rejected).

### Known limitation

- **The equivalent ONNX case is still open.** A single bit turns a custom operator
  domain into an unreachable field while `ai.evil` remains in the bytes, and the
  result is a valid protobuf that is byte-for-byte identical to the clean file on
  every accounting metric. No extent check can separate them; it needs a semantic
  one. The reproduction is pinned as an `xfail` so the fix announces itself.

## 0.2.0 — 2026-09-13

Released for the fix below: 0.1.0 accepts a file that `torch.load` opens as an
archive containing `os.system` and reports it clean. Anyone on the tagged release
has that bypass.

### Added

- `modelwarden server` questions a **live MCP server** instead of reading a saved
  `tools/list`, over either transport the specification defines: newline-delimited
  JSON-RPC to a child process, or JSON-RPC over HTTP POST whose reply may be JSON or
  an SSE stream. `--save-lock` pins what the server serves right now and `--lock`
  compares a later answer against it, which is the rug pull MW-MCP-010 describes:
  against a file a lockfile can only say two files differ, against a server it says
  the thing the client is about to trust has changed.
- **MW-MCP-009**, for a server that would not start, timed out, or answered outside
  the protocol. Nothing about its tools was checked, and an empty finding list would
  have read like approval.

Running a server runs its code, and that cannot be worked around. The command is
always named by the user on the command line — never taken from a configuration file
the scanner happened to read, never handed to a shell.

### Fixed

- **A polyglot file hid a malicious archive completely.** `zipfile` finds an archive
  by its tail, so a harmless pickle in front of a malicious one reads as a pickle to
  anything checking the first bytes and as the archive to `torch.load`. Measured with
  one archive behind six different fronts: five were reported entirely clean. Only
  safetensors caught it, and only because its scanner accounts for every byte in the
  file — the one format that balances the whole file is the one that could not be
  used as a decoy.
- Detection now returns **every** format a file plausibly is, ordered as a loader
  would resolve them, and the engine scans all of them. Guessing once and guessing
  wrong meant reporting on a file nobody would load.
- **MW-GEN-005** reports the overlap itself, because one model file is one format.
  None of the 39 committed fixtures matches more than one.

### Measured

- **Detection rate, against gadgets this project did not invent.** 47 callables
  published by picklescan and by fickling's advisory-linked bypass suite, every one
  reported at HIGH or above; the same import through four opcode paths, all
  CRITICAL; and four frame-boundary straddles (python/cpython#154848) all caught as
  malformed rather than passing in silence. The pairs are now a test, so a
  regression in the import policy fails CI. No sample is downloaded and none is
  executed — the pickles are assembled from raw opcodes like every other fixture.

### Measured, and not shipped

- A **lexical retriever** (`scanners/rag/retrieval.py`), built to turn MW-RAG-006's
  guess about retrieval into a measurement. It answers the question it was built for:
  eight words drawn from a document's distinctive terms outrank the 658-word document
  they came from.
- **No rule ships from it.** An uncrafted copy of a document scores exactly what the
  original scores, so one displaces the other and the winner is decided by the
  tie-break — the filename. Near-duplicates are the normal condition of a knowledge
  base, so a rule built on displacement would fire on them constantly and accuse
  whichever file sorted first. MW-RAG-008 existed for two commits' worth of work and
  was withdrawn before it reached a release. The instrument, its tests and the
  measurements stay in `docs/rules.md`.

## 0.1.0 — 2026-09-13

First release. 69 rules over four areas, 377 tests, and no dependency outside the
Python 3.12 standard library.

### Model files (34 rules)

- **pickle**, protocols 0 to 5, read as an opcode stream with an emulated stack and
  memo. The package imports neither `pickle`, `torch` nor `numpy`, and a test
  enforces it by replacing pickle's loading entry points with tripwires.
- **Containers**: `torch.save` archives, legacy tar checkpoints, `.npz`, and
  TorchScript, with members judged by content — a bad CRC does not stop the scan,
  because `torch.load` reads such members anyway.
- **safetensors**: header size, duplicate keys, overlapping and out-of-range tensor
  offsets, unclaimed bytes.
- **NumPy** `.npy` / `.npz`: object arrays and the pickle inside them, header limits.
- **GGUF**: size fields checked against the file, and Jinja chat templates that
  reach Python internals (CVE-2024-34359).
- **Keras v3**: foreign modules in `config.json`, `Lambda`, `TorchModuleWrapper`,
  `TFSMLayer`, loader APIs, and names that escape the archive directory.
- **HDF5**: a read-only walker on the standard library. External links, external
  storage, virtual datasets, size bombs, legacy `model_config`, user blocks at
  powers of two, and dense link and attribute storage — the fractal heap, its
  doubling table, and name indexes at any depth.
- **ONNX**: `external_data` path traversal and custom operator domains, through an
  own protobuf reader.

### Agents and MCP (17 rules)

- Tool definitions: invisible characters, concealment, credential paths, tool
  shadowing, marked-up instruction blocks, annotations that contradict the tool.
- `modelwarden lock` pins definitions per field, so a server that changes one after
  being trusted is reported — the published rug-pull technique.
- Client configurations: unpinned servers, stored secrets, plain HTTP, shell
  launches, volatile locations. Both the top-level `mcpServers` shape and the
  per-project nesting Claude Code writes.

### Retrieval corpora (8 rules)

- `modelwarden corpus` checks documents before they reach an index: instructions
  addressed to the assistant, text hidden from the reader, URL exfiltration,
  claims of precedence, and repetition shaped to win retrieval — measured over the
  document and over 200-word windows, because a retriever stores fragments.

### Live endpoints (6 rules)

- `modelwarden probe` sends probes to an OpenAI-compatible endpoint. Detection is
  by canary token, never by a second model, and every result is a rate over
  repeated samples rather than a verdict. Multi-turn probes carry replies forward.

### Output

- Console, JSON, and SARIF 2.1.0 for GitHub code scanning. Exit 1 at or above the
  `--fail-on` threshold, default `high`.
- Every rule carries MITRE ATLAS and OWASP LLM Top 10 (2025) identifiers, listed in
  `docs/rules.md`.

### Known limits

- A **filtered fractal heap** is refused rather than parsed, and that branch has no
  test: h5py offers no way to write such a file, so nothing exercises it.
- The corpus scanner does not model the retriever. It reports that a passage is
  shaped to be retrieved, never that it will be retrieved for a given query.
- Canary detection cannot see attacks whose success is a matter of degree.
- A 0.5B model was used for probe validation. Those numbers describe that endpoint
  on that run and nothing else.
