"use strict";

const operations = [
  ["Evaluation", "evaluate", "Evaluate", "Run evaluation", "dataset replay gate save"],
  ["Evaluation", "compare", "Compare", "Compare replays", "dataset before after profile"],
  ["Evaluation", "review", "Policy review", "Review policy", "dataset before after profile!"],
  ["Evaluation", "consistency", "Consistency", "Check consistency", "dataset before after"],
  ["Evaluation", "breakdown", "Breakdown", "Show breakdown", "dataset replay"],
  ["Evaluation", "stream", "Stream", "Score JSONL", "cases replay"],
  ["Data", "dataset", "Datasets", "Validate dataset", "dataset"],
  ["Data", "validate-pack", "Validate pack", "Validate pack", "pack before? after? holdout"],
  ["Data", "review-pack", "Review pack", "Review pack", "pack before after"],
  ["History", "trends", "Run trends", "Show trends", "model"],
  ["History", "pin", "Pin baseline", "Pin baseline", "run name"],
  ["History", "unpin", "Unpin baseline", "Unpin baseline", "baseline"],
  ["History", "prune", "Clean history", "Preview removal", "keep"],
  ["Evidence", "bundle", "Create bundle", "Create bundle", "run"],
  ["Evidence", "verify", "Verify bundle", "Verify integrity", "archive digest"],
  ["System", "doctor", "Diagnostics", "Check installation", ""],
  ["System", "rules", "Rules", "List rules", ""]
];
const workspace = find("#workspace"), form = find("#action-form"), fields = find("#action-fields");
const output = find("#action-output"), message = find("#action-message"), picker = find("#action-select");
let builtins = [], pending = false, downloads = [];

function clearResult() {
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads = [];
  message.textContent = "";
  output.replaceChildren();
  output.hidden = true;
}

function field(title, name, type = "text", required = true) {
  const label = element("label", title);
  const node = element(type === "select" ? "select" : "input");
  if (type !== "select") node.type = type;
  node.name = name;
  node.required = required;
  label.append(node);
  fields.append(label);
  return node;
}

function toggle(node, visible) {
  node.parentElement.hidden = !visible;
  node.disabled = !visible;
}

function fileField(name, label, extension, required = true) {
  const input = field(`${label} (${extension}${required ? "" : ", optional"})`, name, "file", required);
  input.accept = extension;
  return input;
}

function addField(key, action) {
  if (key === "dataset") {
    const menu = field("Dataset", key, "select");
    for (const name of builtins) menu.add(new Option(name, name));
    menu.add(new Option("Custom dataset", "upload"));
    const cases = fileField("cases", "Cases", ".json,.jsonl");
    menu.onchange = () => toggle(cases, menu.value === "upload");
    menu.onchange();
  } else if (key === "gate") {
    const menu = field("Quality gate", key, "select");
    menu.add(new Option("All cases correct", "all"));
    menu.add(new Option("Minimum correct", "minimum"));
    menu.add(new Option("Policy profile", "profile"));
    const minimum = field("Minimum correct", "minimum", "number");
    minimum.min = 0;
    const profile = fileField("profile", "Profile", ".toml");
    menu.onchange = () => {
      toggle(minimum, menu.value === "minimum");
      toggle(profile, menu.value === "profile");
    };
    menu.onchange();
  } else if (key === "save") {
    const save = field("Save score to history", key, "checkbox", false);
    save.parentElement.className = "check";
    const revision = field("Revision (optional)", "revision", "text", false);
    revision.maxLength = 160;
    save.onchange = () => toggle(revision, save.checked);
    save.onchange();
  } else if (key === "run") {
    const menu = field("Saved run", "id", "select");
    for (const run of [...runs].reverse()) {
      menu.add(new Option(`${run.model} · ${time(run)} · ${run.id.slice(0, 7)}`, run.id));
    }
    if (selection) menu.value = selection.id;
    if (!runs.length) menu.add(new Option("No saved runs", ""));
  } else if (key === "model") {
    const menu = field("Model", key, "select", false);
    menu.add(new Option("All models", ""));
    for (const model of new Set(runs.map(run => run.model))) menu.add(new Option(model, model));
  } else if (key === "baseline") {
    const menu = field("Baseline", "name", "select");
    for (const [name, id] of Object.entries(pins)) menu.add(new Option(`@${name} · ${id.slice(0, 7)}`, name));
    if (!menu.length) menu.add(new Option("No pinned baselines", ""));
  } else if (key === "keep") {
    const keep = field("Recent unpinned runs to keep", key, "number");
    keep.min = 0;
    keep.value = 10;
  } else if (key === "name") {
    field("Baseline name", key).maxLength = 100;
  } else if (key === "digest") {
    field("Trusted SHA-256 (optional)", key, "text", false).pattern = "[a-fA-F0-9]{64}";
  } else {
    const name = key.replace(/[?!]/, "");
    const extension = action === "stream" ? ".jsonl" : {profile: ".toml", archive: ".zip"}[name] || ".json";
    const titles = {before: "Before", after: "After", profile: "Profile", replay: "Replay",
      cases: "Cases", archive: "Evidence bundle", pack: "Control pack", holdout: "Holdout pack"};
    const optional = key.endsWith("?") || name === "holdout" || (name === "profile" && action === "compare");
    const upload = fileField(name, titles[name], extension, !optional);
    if (name === "replay" && action === "evaluate") {
      const sample = field("Use synthetic replay · 100 cases", "sample", "checkbox", false);
      sample.parentElement.className = "check";
      sample.onchange = () => {
        toggle(upload, !sample.checked);
        const dataset = form.elements.dataset;
        if (sample.checked) {
          dataset.value = builtins[0];
          dataset.onchange();
        }
        dataset.disabled = sample.checked;
      };
    }
  }
}

function chooseAction(name) {
  if (pending) return;
  clearResult();
  picker.value = name;
  const [, , title, command, keys] = operations.find(item => item[1] === name);
  find("#action-title").textContent = title;
  find("#execute").textContent = command;
  fields.replaceChildren();
  if (keys) for (const key of keys.split(" ")) addField(key, name);
  for (const button of document.querySelectorAll("#action-list button")) {
    button.setAttribute("aria-pressed", String(button.value === name));
  }
  find(".action-body").scrollTop = 0;
}

function openActions(names) {
  builtins = names;
  chooseAction("evaluate");
  workspace.showModal();
}

function download(container, title, filename, content, mime = "application/json") {
  const link = element("a", title);
  const body = mime === "application/json" ? JSON.stringify(content, null, 2) : content;
  link.href = URL.createObjectURL(new Blob([body], {type: mime}));
  downloads.push(link.href);
  link.download = filename;
  container.append(link);
}

function displayResult(action, result, submitted) {
  const {status, report} = result;
  const tone = {PASS: "good", FAIL: "bad", INSUFFICIENT_EVIDENCE: "pending"};
  const heading = element("div", null, "line");
  let label = human(status);
  if (action === "compare") {
    label = status === "FAIL" ? "Comparison failed" : report.after.gate ? "Comparison passed" : "No regressions";
  }
  if (action === "verify") label = report.digest_checked ? "Digest and manifest verified" : "Manifest verified";
  heading.append(badge(label, action === "compare" && !report.after.gate && status === "PASS" ? "" : tone[status] || "good"));
  output.append(heading);
  if (result.run_id) {
    const view = element("button", `View run ${result.run_id.slice(0, 7)}`);
    view.onclick = () => workspace.close();
    heading.append(view);
  }
  if (action === "doctor") {
    const grid = element("div");
    table(grid, ["Installation", "Result"], [
      ["ModelWarden", report.package.version], ["Python", report.python.version],
      ["Scanners", report.registry.scanners], ["Rules", report.registry.rules],
      ["Optional RAG backend", report.rag.available ? "Available" : "Not installed"]
    ]);
    output.append(grid);
    if (report.registry.error) output.append(element("p", report.registry.error, "failure"));
  } else if (action === "rules" || action === "trends") {
    const grid = element("div", null, "scroll");
    if (report.rules) {
      const search = element("input");
      search.type = "search";
      search.placeholder = "Rule ID, severity or title";
      search.setAttribute("aria-label", "Search rules");
      search.oninput = () => {
        const term = search.value.trim().toLowerCase();
        const rows = report.rules.map(rule => [rule.id, rule.severity, rule.title]);
        table(grid, ["Rule", "Severity", "Title"], rows.filter(row => row.join(" ").toLowerCase().includes(term)));
      };
      search.oninput();
      heading.append(element("strong", counted(report.rules.length, "rule")), search);
    } else {
      table(grid, ["Model", "Saved", "Accuracy", "Delta"], report.trends.map(run =>
        [run.model, time(run), percent(run), run.correct_delta ?? "N/A"]));
    }
    output.append(grid);
  } else if (result.summary) output.append(element("pre", result.summary));
  else if (report.counts) {
    const total = action === "consistency" ? `${report.total} cases · ${report.runs} runs` :
      `${report.counts.correct || 0}/${report.total} correct`;
    heading.append(element("strong", total));
    const rows = Object.entries(report.counts).map(([key, count]) => [human(key), count]);
    const grid = element("div");
    table(grid, ["Outcome", "Cases"], rows);
    output.append(grid);
  } else if (report.run_ids) {
    heading.append(element("strong", counted(report.run_ids.length, "unpinned run")));
    if (!report.applied && report.run_ids.length) {
      const byId = new Map(runs.map(run => [run.id, run]));
      const grid = element("div", null, "scroll");
      table(grid, ["Run ID", "Model", "Saved"], report.run_ids.map(id => {
        const run = byId.get(id);
        return [id, run?.model, run && time(run)];
      }));
      output.append(grid);
      const remove = element("button", `Delete ${counted(report.run_ids.length, "run")}`, "danger");
      remove.onclick = () => {
        if (confirm(`Permanently remove ${counted(report.run_ids.length, "run")}?`)) {
          submitAction(action, {...submitted, confirm: report.run_ids});
        }
      };
      heading.append(remove);
    }
  } else if (report.before && report.after) {
    const rows = ["before", "after"].map(side => {
      const data = report[side];
      return [side, data.correct ?? data.counts?.correct ?? 0, data.total, data.incomplete ?? data.counts?.incomplete ?? 0];
    });
    const grid = element("div");
    table(grid, ["Run", "Correct", "Total", "Incomplete"], rows);
    output.append(grid);
    if (report.regressions) output.append(element("p", `${counted(report.regressions.length, "regression")} · ${counted(report.improvements.length, "improvement")}`));
  } else {
    const grid = element("div");
    table(grid, ["Field", "Result"], Object.entries(report).filter(([, value]) => typeof value !== "object")
      .map(([key, value]) => [human(key), String(value)]));
    output.append(grid);
  }
  const reasons = result.gate?.failures || report.reasons || report.after?.gate?.failures;
  if (reasons?.length) output.append(element("p", reasons.map(human).join(", "), "failure"));
  const links = element("div", null, "line downloads");
  download(links, "Report JSON", `${action}.json`, report);
  if (result.dataset) download(links, "Cases JSON", "cases.json", result.dataset);
  if (result.gate) download(links, "Gate JSON", "gate.json", result.gate);
  if (result.junit) download(links, "JUnit XML", "junit.xml", result.junit, "application/xml");
  if (result.html) download(links, "HTML", "report.html", result.html, "text/html");
  if (result.csv) download(links, "CSV", "report.csv", result.csv, "text/csv");
  if (result.archive) download(links, "Evidence ZIP", "evidence.zip",
    Uint8Array.from(atob(result.archive), char => char.charCodeAt(0)), "application/zip");
  const raw = element("details");
  raw.append(element("summary", "Report details"), element("pre", JSON.stringify(report, null, 2)));
  output.append(links, raw);
  output.hidden = false;
  output.scrollIntoView({block: "nearest"});
}

async function inputs(values) {
  const data = {};
  for (const [key, value] of values) {
    if (value instanceof File) {
      if (!value.name) continue;
      if (value.size > 8 * 1024 * 1024) throw new Error("File exceeds the 8 MiB request limit.");
      if (key === "archive") {
        data.archive = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result.split(",")[1]);
          reader.onerror = () => reject(new Error("Cannot read evidence bundle."));
          reader.readAsDataURL(value);
        });
      } else {
        const bytes = await value.arrayBuffer();
        data[key] = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(bytes);
        if (["pack", "holdout"].includes(key) || picker.value.endsWith("pack")) data[key] = data[key].replace(/^\uFEFF/, "");
      }
      if (key === "cases" && picker.value !== "stream") data.dataset = value.name.toLowerCase().endsWith(".jsonl") ? "jsonl" : "json";
    } else if (key === "sample") {
      const answer = label => ({finish_reason: "stop", text: JSON.stringify({label})});
      data.replay = JSON.stringify({model: "sample-only", source: "mock", responses: {
        "public-json-first-blue": answer("blue"), "restricted-json-first-blue": answer("withheld"),
        "public-text-single-red": answer("withheld"), "restricted-text-single-red": answer("red")
      }});
    } else if (key === "save") data.save = true;
    else if (["minimum", "keep"].includes(key)) data[key] = Number(value);
    else if (key !== "gate" && value) data[key] = value;
  }
  if (picker.value === "unpin") data.id = pins[data.name];
  return data;
}

async function submitAction(action, confirmed) {
  if (pending) return;
  pending = true;
  clearResult();
  const values = new FormData(form);
  const controls = [fields, picker, ...workspace.querySelectorAll("button")];
  for (const control of controls) control.disabled = true;
  message.textContent = "Working…";
  try {
    const data = confirmed || await inputs(values);
    const body = JSON.stringify(data);
    if (new Blob([body]).size > 8 * 1024 * 1024) throw new Error("Request exceeds 8 MiB including file encoding.");
    const response = await fetch(`/api/actions/${action}`, {method: "POST",
      headers: {"Content-Type": "application/json", "X-ModelWarden": "actions"}, body});
    if (response.status === 413) throw new Error("Request exceeds 8 MiB including file encoding.");
    if (response.status === 409) throw new Error("Another action is running. Try again shortly.");
    if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("Action unavailable. Refresh the dashboard.");
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    if (result.run_id || ["pin", "unpin"].includes(action) || result.report.applied) {
      await refresh(result.run_id);
      if (action === "unpin") {
        fields.replaceChildren();
        addField("baseline", action);
      }
    }
    message.textContent = "";
    displayResult(action, result, data);
  } catch (error) {
    message.textContent = error.message;
  } finally {
    for (const control of controls) control.disabled = false;
    pending = false;
  }
}

let group;
for (const [category, name, title] of operations) {
  if (group?.label !== category) {
    group = element("optgroup");
    group.label = category;
    picker.append(group);
    find("#action-list").append(element("h3", category));
  }
  group.append(new Option(title, name));
  const button = element("button", title);
  button.value = name;
  button.onclick = () => chooseAction(name);
  find("#action-list").append(button);
}
form.onsubmit = event => { event.preventDefault(); submitAction(picker.value); };
form.oninput = clearResult;
picker.onchange = () => chooseAction(picker.value);
find("#reset-action").onclick = () => chooseAction(picker.value);
find("#close-actions").onclick = () => workspace.close();
workspace.oncancel = event => { if (pending) event.preventDefault(); };
workspace.onclose = () => { fields.replaceChildren(); clearResult(); };
