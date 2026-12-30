# ModelWarden dashboard guide

Start with four example responses, then build a two-case project and see exactly
which check fails when you change one answer. The walkthrough needs no model,
API key or input files. All examples are synthetic.

[First result](#first-result) | [Projects](#build-a-project) | [Test plans](#run-a-plan) |
[Saved runs](#compare-saved-runs) | [Your own files](#use-your-own-files) |
[All tasks](#task-directory) | [Troubleshooting](#troubleshooting)

## Open the dashboard

With ModelWarden installed, run this in a writable directory on a trusted machine:

```bash
modelwarden dashboard --actions --db demo-history.db --port 8765
```

Open the printed address, normally `http://127.0.0.1:8765/`. Keep the terminal
open. Stop the server with Ctrl+C. The server has no login. Leave it on loopback
and do not forward the port. See [local data handling](../../SECURITY.md).

`--actions` enables the editors and can create a database. For read-only access
to an **existing** database, omit `--actions`. You will see saved results and
exports directly, without the workspace controls. Use `--port 0` for a free
port, but return to the same address and port to see browser-local drafts.

## First result

![Start screen: Try an example, New test project, and All tasks are numbered.](workflows.png)

1. On **Start**, choose **Try an example**. Compare **Expected** and **Response**.
   A replay is a set of answers indexed by test case ID. The example contains
   four answers for 100 cases.
2. Select **Continue to pass criteria**. Keep the default of all 100 correct.
   The warning is intentional: 96 cases have no answer.
3. Choose **Continue to review**. Leave **Save score to history** unchecked,
   then select **Run evaluation**.
4. Expect **FAIL**, **2/100 correct** and **Not saved**. Two submitted answers
   match, two do not. Expand **Incomplete** to inspect missing IDs. This is a
   completed evaluation, not a software error.
5. Select **Done** to leave without saving. To keep a score instead, use
   **Review and save** and confirm with **Run and save**. This reruns the check.

## Build a project

Create a passing version and a failing version of the same project:

1. Select **Projects > New project** or **Start > New test project**. Keep
   **Starter · Access rules (2 cases)** and select **Check dataset**.
2. In **Mock responses**, select **Fill missing with expected**. Both cases
   describe a blue item. The public answer is `blue`; the restricted answer is
   `withheld`. Filling from expected answers creates test data, not independent
   evidence about a model.
3. Expand **Save draft**, enter `Access check`, and select **Save locally**.
   Wait for `v1`. This saves the project, including its current policy settings.
4. Select `public-a` under **Test case**. Change **Mock response** to `red`.
   Save again under the same name and confirm. Expect `v2`. Close the editor.

![Mock editor: choose the test case, set its response, then expand Save draft.](editor.png)

**To evaluate just one version:** select the project in **Projects**, continue
to **Policy settings**, and keep the strict limits. Expand **Limits by access
group** for separate public and restricted minimums. Continue to **Review**,
inspect the counts, and choose **Run evaluation**. Version 2 should fail with
one correct answer out of two. **Back** or a completed step returns to editing.

**To recover an earlier version:** open **Drafts & templates > Versions**,
choose A and B, inspect the changed answers or thresholds and choose
**Restore A in editor**. Save under a new name to preserve both projects.
Up to six versions per project are retained, including the current version.

## Run a plan

A project contains editable inputs. A plan selects exact project versions and
their order. A saved result describes one execution of that plan.

1. In **Projects**, choose **Build test plan**. Select `Access check · v1`
   first and choose **Add stage**. Add `v2` second. Use the stage numbers to
   correct the order. Leave **Stop after the first failed policy** off.
2. Expand **Save for reuse**, enter `Access regression`, and select
   **Save plan locally**. This saves the definition only.
3. Select **Review plan**. Check the order and thresholds. Select **Run offline**.
   Expect one passing stage (`v1`, 2/2) and one failing stage (`v2`, 1/2).
4. Select **Save result locally**, then **Close**. **Projects** now lists the
   project and the plan separately. **Saved runs** can still be empty: a plan
   never writes scores to SQLite.

![Projects: resume the latest draft, build a plan, or open a saved plan's history.](projects.png)

### Read the audit

Open **History** next to `Access regression`. The two stages use three checks
each. Five checks pass and one fails: `v2` has one correct answer against a
minimum of two. **Not set** means there was no limit. **Not evaluated** means
the stage did not produce a score. Neither is counted as a pass.

![Policy coverage: six checks evaluated, one failed minimum and a recommendation.](audit.png)

Use **Download plan HTML** for the stage results, coverage and recommendations.
To compare executions, use **Open plan**, review, run and explicitly save another
result. Select **History**, then choose **Reference** and **Selected result**.
Changing a dataset, model or policy is flagged instead of presenting a score
delta as a like-for-like change. The latest ten saved results per plan are kept.

## Compare saved runs

1. Evaluate the same dataset twice. For each evaluation check **Save score to
   history**, set a distinct **Revision** and choose **Run and save**.
2. In **All tasks > History > Pin a baseline**, select the earlier saved run
   and name it `stable`. The comparison picker displays `@stable`.
3. Open **Overview** to see the latest run per model, dataset name, dataset
   fingerprint and response source. Each row uses the most recently saved
   compatible earlier pin in that series. **Not compared** means no such pin.
4. Select a row to inspect the pair in **Saved runs**. **Compare with** lets
   you change the reference. Without an explicit selection, run history normally
   compares with the previous compatible run, which may not be the pin.
5. Inspect **Cases** for changed IDs, **Policy** for limits and coverage,
   **Evidence** for settings and reasons, or **Quality** for comparable model
   trends. **Export** downloads the selected report. **Overview > Download HTML**
   covers all series, regardless of history filters.

A regression means a previously correct case is no longer correct. A different
case can improve at the same time, leaving total accuracy unchanged. Passing a
saved numeric policy does not rule out regressions or establish deployment safety.

## Use your own files

| Goal | Start here | Inputs and result |
| --- | --- | --- |
| Score one replay | **Evaluate responses** | Select the matching dataset and replay JSON. Choose all correct, a minimum count or a TOML policy. A zero minimum permits zero correct answers. |
| Compare two files | **Compare two runs** | Supply the dataset and earlier/later replay JSON. Check the order, then choose **Compare runs**. Use **Swap order** if needed. |
| Check a policy change | **Review a policy** | Supply both replays and a TOML policy. Inspect changes and evidence completeness, not just numeric limits. |
| Create cases | **Create a dataset** | Edit case IDs, records, access and expected answers. **Validate dataset**, then export JSON or JSONL or start a project. |
| Edit mock answers | **Create mock responses** | Pick a dataset and optionally import mock replays. Edit choices, compare variants or download replay JSON. Recorded answers cannot be edited here. |
| Set thresholds | **Create a policy** | Select a dataset, optionally import TOML, then **Check dataset**. Edit limits, **Preview impact** on matching saved runs or **Download TOML**. |

**Reproduce a comparison from the repository:** choose **Custom dataset** and
[colors.jsonl](../../examples/colors.jsonl). Use [colors-replay.json](../../examples/colors-replay.json)
first and [colors-incomplete.json](../../examples/colors-incomplete.json) second.
`restricted-a` goes from correct to incomplete. Run **Review a policy** with
[colors-review.toml](../../examples/colors-review.toml) to see why this yields
**INSUFFICIENT EVIDENCE** even though the numeric limits pass.

## Task directory

Open **All tasks** and search by the names below. On narrow screens the category
list becomes a selector. The six editors and comparisons above and **Create a
test project** are also in the catalog.

| Category | Task | What to do |
| --- | --- | --- |
| Evaluation | Check consistency | Select two replays of the same model and dataset to inspect disagreement. |
| Evaluation | View a score breakdown | Load one replay to inspect group or language counts where available. |
| Evaluation | Score a JSONL stream | Supply ordered case and response JSONL files. Use the CLI for large inputs. |
| Data and packs | Check a dataset | Validate a built-in or custom dataset before editing or reusing it. |
| Data and packs | Validate a control pack | Select a pack and optional decision logs or holdout. Check compatibility before review. |
| Data and packs | Review a control pack | Supply a pack and earlier/later decision logs. Read the reasons for the decision. |
| History | View run trends | Select a model or all models to inspect historical accuracy. |
| History | Pin a baseline / Unpin a baseline | Name a saved reference or remove its name without deleting the run. |
| History | Clean up history | Enter how many recent unpinned runs to keep. Preview before confirming removal across the database. Back up first. |
| Evidence | Create an evidence bundle | Choose a saved run and download its ZIP. |
| Evidence | Verify an evidence bundle | Select the ZIP and optionally provide a trusted SHA-256 digest. A valid manifest does not establish authorship. |
| System | Check installation / Browse rules | Inspect package diagnostics or search the local rule catalog. |

## What gets saved

| Action | Location | Contents |
| --- | --- | --- |
| **Run evaluation** without saving | Current result | Transient score and downloads. No history entry. |
| **Save draft**, **Save plan locally**, **Save result locally** | Browser, same origin | Unencrypted drafts, version references or execution summaries. Project drafts can include raw case records and imported content. |
| **Run and save** | SQLite database | Score and metadata for history, not raw replay text. |
| **Download project JSON** | Downloaded file | Portable, unencrypted editable inputs. Reopen through **Drafts & templates > Open project JSON**. |
| **Include project ZIP with raw mock inputs and reports** | Downloaded project ZIP | Project, dataset, replay, policy, reports and manifest. Extract `project.json` to resume. This is not an evidence bundle. |

## Troubleshooting

- **No Start screen:** check for **Read-only**. Restart with `--actions` only on
  a trusted machine where you intend to allow changes.
- **Missing project:** use the same browser profile, host and port as before.
  An exported project JSON can be imported at a new address. Clearing browser
  storage can permanently remove local drafts and plans.
- **No Build test plan:** save a project draft at step 2 or later. A standalone
  dataset or policy draft is not a complete project.
- **Plan cannot reopen:** a referenced version may have been removed or aged
  out. **History** remains available for retained results. Create a new plan
  with available versions; deleting the old plan also deletes its saved results.
- **File rejected:** check dataset name, version, fingerprint, case IDs and
  source. Replace the flagged file. The 8 MiB limit applies to the entire
  encoded request, not each attachment. See the [dashboard reference](../../README.md#local-dashboard).