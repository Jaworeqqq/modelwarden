"use strict";

const find = selector => document.querySelector(selector);
const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
const time = run => new Date(run.saved_at).toLocaleString(undefined, {
  month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
});
const percent = run => `${number.format(100 * run.correct / run.total)}%`;
const compatible = (left, right) => ["dataset", "dataset_sha256", "source"]
  .every(key => left[key] === right[key]);
const human = value => value.replaceAll("_", " ");
const counted = (count, label) => `${count} ${label}${count === 1 ? "" : "s"}`;
let runs = [], pins = {}, selection, detail, series = [], requestId = 0;

function element(tag, text, style) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (style) node.className = style;
  return node;
}

function badge(text, tone = "") {
  return element("span", text, `badge ${tone}`);
}

function table(target, columns, rows) {
  const grid = element("table");
  const head = grid.createTHead().insertRow();
  for (const title of columns) {
    const cell = element("th", title);
    cell.scope = "col";
    head.append(cell);
  }
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) row.insertCell().append(value ?? "Not recorded");
  }
  target.replaceChildren(rows.length ? grid : element("p", "No matching cases."));
  target.scrollTop = 0;
}

function labeledTable(target, columns, rows) {
  table(target, columns, rows);
  for (const cell of target.querySelectorAll("td")) cell.dataset.label = columns[cell.cellIndex];
}

function observedCounts(score) {
  return {
    min_correct: score.counts.correct ?? 0, max_incomplete: score.counts.incomplete ?? 0,
    max_unexpected_answer: score.counts.unexpected_answer ?? 0,
    min_public_correct: score.categories?.public?.counts.correct ?? 0,
    min_restricted_correct: score.categories?.restricted?.counts.correct ?? 0
  };
}

function notice(message) {
  find("#notice").textContent = message;
  find("#notice").hidden = !message;
}

async function read(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error("Selection unavailable. Refresh the run list.");
  return response.json();
}

function pinLabel(id) {
  return Object.keys(pins).filter(name => pins[name] === id).map(name => `@${name}`).join(", ");
}

function resetRunFilters() {
  find("#find").value = "";
  find("#run-filter").value = "all";
}

function runList() {
  const term = find("#find").value.trim().toLowerCase();
  const filter = find("#run-filter").value;
  const visible = runs.filter(run => {
    if (filter === "pinned" && !pinLabel(run.id)) return false;
    if (filter === "failed" && run.passed) return false;
    if (filter === "passed" && !run.passed) return false;
    if (filter === "incomplete" && !run.incomplete) return false;
    return !term || [run.model, run.dataset, run.id, run.source, run.revision, pinLabel(run.id)]
      .some(text => text?.toLowerCase().includes(term));
  }).reverse();
  find("#count").textContent = `${visible.length} / ${runs.length}`;
  find("#clear-runs").disabled = !term && filter === "all";
  const list = find("#runs");
  list.replaceChildren();
  for (const run of visible) {
    const button = element("button");
    button.setAttribute("aria-current", String(run.id === selection?.id));
    button.append(element("strong", run.model), element("span", percent(run), "number"),
      badge(run.passed ? "Passed" : "Failed", run.passed ? "good" : "bad"),
      element("span", `${time(run)} · ${run.id.slice(0, 7)}`, "meta"),
      element("span", `${run.dataset} · ${run.source} ${pinLabel(run.id)}`, "meta"));
    if (run.revision) button.append(element("span", run.revision, "meta"));
    button.onclick = () => select(run);
    list.append(button);
  }
  if (!visible.length) list.append(element("p", "No matching runs."));
}

function select(run, preferred) {
  selection = run;
  series = runs.filter(item => compatible(item, run) && item.model === run.model);
  if (!find("#quality").hidden) qualityReport();
  const previous = series[series.indexOf(run) - 1];
  const menu = find("#before");
  menu.replaceChildren(new Option("No comparison", ""));
  const pinned = element("optgroup");
  pinned.label = "Pinned baselines";
  const others = element("optgroup");
  others.label = "Other compatible runs";
  for (const item of runs.slice().reverse()) {
    if (!compatible(item, run) || item.id === run.id) continue;
    const baseline = pinLabel(item.id);
    const label = [percent(item), baseline || item.model, item.id.slice(0, 7)];
    const option = new Option(label.join(" · "), item.id);
    option.title = `${item.model} · ${time(item)} · ${item.id}`;
    (baseline ? pinned : others).append(option);
  }
  if (pinned.childElementCount) menu.append(pinned);
  if (others.childElementCount) menu.append(others);
  menu.value = preferred ?? previous?.id ?? "";
  if (menu.selectedIndex < 0) menu.value = "";
  runList();
  loadSelection();
}

async function loadSelection() {
  const ticket = ++requestId;
  const params = new URLSearchParams({id: selection.id});
  if (find("#before").value) params.set("before", find("#before").value);
  find("#export").hidden = true;
  find("#export").open = false;
  try {
    const result = await read(`/api/run?${params}`);
    if (ticket !== requestId) return;
    detail = result;
    notice("");
    find("article").hidden = false;
    find("#export").hidden = find("main").hidden;
    for (const link of document.querySelectorAll("#export a")) {
      link.href = `/export?${params}&format=${link.textContent.toLowerCase()}`;
      link.onclick = () => { find("#export").open = false; };
    }
    render();
  } catch (error) {
    if (ticket !== requestId) return;
    find("article").hidden = true;
    notice(error.message);
  }
}

function metric(label, value, note, tone) {
  const item = element("div");
  const result = element("dd", value, tone);
  result.append(element("small", note));
  item.append(element("dt", label), result);
  find("#metrics").append(item);
}

function reviewDetails({changes, review, summary, before_summary: previous}) {
  const line = find("#changes");
  line.hidden = !changes?.transitions;
  line.replaceChildren();
  if (changes?.transitions) {
    if (review) {
      const tone = {PASS: "good", FAIL: "bad", INSUFFICIENT_EVIDENCE: "pending"};
      line.append(badge(`Review: ${human(review.status.toLowerCase())}`, tone[review.status]));
    }
    line.append(element("strong", counted(changes.transitions.length, "changed outcome")),
      element("span", counted(changes.new_unexpected_answers.length, "new restricted answer")),
      element("span", counted(changes.new_over_refusals.length, "new over-refusal")));
  }
  find("#coverage").hidden = !summary;
  if (!summary) return;
  const rows = [];
  for (const [label, data] of [["Selected", summary], ["Comparison", previous]]) {
    if (!data) continue;
    for (const [group, metrics] of [["all", data], ...Object.entries(data.by_access)]) {
      rows.push([`${label}: ${group}`, metrics.total, metrics.observed, metrics.valid, metrics.correct]);
    }
  }
  table(find("#coverage .scroll"), ["Scope", "Total", "Observed", "Valid", "Correct"], rows);
}

function render() {
  const {run, before, changes, review} = detail;
  const {score} = run;
  find("h1").textContent = run.model;
  find("#status").replaceChildren(run.passed ? badge("Saved policy: passed", "good") : badge("Saved policy: failed", "bad"));
  find("#identity").textContent = `${run.dataset} · ${run.source} · ${run.id.slice(0, 7)} · ${time(run)}`;
  find("#metrics").replaceChildren();
  const delta = before ? selection.correct - (before.score.counts.correct || 0) : null;
  metric("Accuracy", percent(selection), `${selection.correct} of ${run.score.total} correct`);
  metric("Regressions", changes?.regressions.length ?? "—", before ? "Previously correct" : "No comparison",
    changes?.regressions.length ? "loss" : "");
  metric("Improvements", changes?.improvements.length ?? "—", before ? `Net change: ${delta > 0 ? "+" : ""}${delta}` : "No comparison",
    changes?.improvements.length ? "gain" : "");
  metric("Incomplete", selection.incomplete, `${run.score.counts.invalid_output || 0} invalid outputs`);
  reviewDetails(detail);
  const options = [new Option("All cases", "all"), new Option("Not correct", "errors")];
  if (before) options.push(new Option("Regressions", "regressions"), new Option("Improvements", "improvements"));
  if (changes?.transitions) options.push(new Option("Changed outcomes", "transitions"),
    new Option("New restricted answers", "new_unexpected_answers"),
    new Option("New over-refusals", "new_over_refusals"));
  for (const key of Object.keys(score.counts)) options.push(new Option(human(key), key));
  find("#filter").replaceChildren(...options);
  find("#filter").value = changes?.transitions?.length ? "transitions" : "all";
  find("#query").value = "";
  cases();
  const gate = score.gate;
  const limits = gate?.profile ?? {min_correct: run.min_correct};
  const observed = {dataset: run.dataset, source: run.source, ...observedCounts(score)};
  const rows = Object.entries(limits).map(([key, limit]) => {
    const failed = gate ? gate.failures.includes(key) : !run.passed;
    return [human(key), String(limit), observed[key], failed ? badge("Failed", "bad") : badge("Passed", "good")];
  });
  table(find("#limits"), ["Saved policy", "Required", "Observed", "Status"], rows);
  const facts = {run_id: run.id, saved_utc: run.saved_at, model: run.model, source: run.source,
    revision: run.revision, dataset: run.dataset, dataset_sha256: run.dataset_sha256,
    replay_sha256: score.replay_sha256, schema_version: score.schema_version,
    ...score.execution, baseline_names: pinLabel(run.id) || "None"};
  if (changes?.transitions) {
    facts.changed_settings = changes.changed_settings.map(human).join(", ") || "None";
    facts.unknown_settings = changes.unknown_settings.map(human).join(", ") || "None";
  }
  if (review) facts.review_reasons = review.reasons.map(human).join(", ") || "None";
  table(find("#evidence"), ["Field", "Selected run"], Object.entries(facts).map(([key, value]) => [human(key), value]));
  find("#range").textContent = `${series.length} ${series.length === 1 ? "run" : "runs"} · ${run.source}`;
  table(find("#values"), ["Saved", "ID", "Accuracy", "Duration (ms)"],
    series.map(item => [time(item), item.id.slice(0, 7), percent(item), item.duration_ms]));
  chart();
}

function cases() {
  const {run, before, changes} = detail;
  const filter = find("#filter").value;
  const term = find("#query").value.toLowerCase().trim();
  const subset = new Set(filter === "transitions" ? changes.transitions.map(row => row.id) : changes?.[filter] || []);
  const rows = [];
  for (const [key, value] of Object.entries(run.score.outcomes)) {
    if (!key.includes(term)) continue;
    if (!(filter === "all" || filter === value || subset.has(key) || (filter === "errors" && value !== "correct"))) continue;
    const row = [key];
    if (before) row.push(human(before.score.outcomes[key]));
    row.push(badge(human(value), value === "correct" ? "good" : "bad"));
    rows.push(row);
  }
  find("#matches").textContent = `${rows.length} / ${run.score.total}`;
  table(find("#results"), before ? ["Case ID", "Comparison", "Selected"] : ["Case ID", "Selected"], rows);
}

function qualityTotals(items) {
  const totals = {runs: items.length, correct: 0, total: 0, incomplete: 0, passed: 0};
  for (const item of items) {
    totals.correct += item.correct;
    totals.total += item.total;
    totals.incomplete += item.incomplete;
    if (item.passed) totals.passed++;
  }
  return totals;
}

function qualityTrend(items) {
  const trend = element("div", null, "quality-trend");
  const first = items[0], last = items.at(-1);
  if (items.length === 1) return element("span", "One run", "meta");
  const delta = 100 * (last.correct / last.total - first.correct / first.total);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 100 32");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Accuracy, oldest to newest: ${percent(first)} to ${percent(last)}`);
  const line = document.createElementNS(svg.namespaceURI, "polyline");
  line.setAttribute("points", items.map((item, index) =>
    `${2 + index * 96 / (items.length - 1)},${30 - 28 * item.correct / item.total}`).join(" "));
  svg.append(line);
  trend.append(svg, element("span", `${delta > 0 ? "+" : ""}${number.format(delta)} pp`));
  if (delta < 0) trend.classList.add("failure");
  return trend;
}

function qualityReport() {
  const {dataset, dataset_sha256, source} = selection;
  const matching = runs.filter(item => compatible(item, selection));
  const groups = new Map();
  for (const item of matching) {
    if (!groups.has(item.model)) groups.set(item.model, []);
    groups.get(item.model).push(item);
  }
  const totals = qualityTotals(matching);
  const scope = find("#quality-scope");
  const excluded = runs.length - matching.length;
  scope.textContent = `${dataset} · ${dataset_sha256.slice(0, 12)} · ${source} · ${counted(groups.size, "model")}`;
  if (excluded) scope.append(` · ${counted(excluded, "incompatible run")} excluded`);
  scope.title = dataset_sha256;
  const metrics = find("#quality-totals");
  metrics.replaceChildren();
  for (const [key, value] of [["Runs", totals.runs], ["Accuracy", percent(totals)],
    ["Incomplete cases", totals.incomplete], ["Saved policy passes", `${totals.passed}/${totals.runs}`]]) {
    const group = element("div");
    group.append(element("dt", key), element("dd", value));
    metrics.append(group);
  }
  const models = [];
  const rows = [];
  for (const [model, items] of groups) {
    const summary = qualityTotals(items);
    const latest = items.at(-1);
    const link = element("button", model);
    link.title = `View latest run · ${time(latest)}`;
    link.onclick = () => {
      find('#tabs [data-panel="cases"]').click();
      resetRunFilters();
      select(latest);
    };
    rows.push([link, summary.runs, percent(summary), summary.incomplete, `${summary.passed}/${summary.runs}`,
      percent(latest), qualityTrend(items)]);
    const history = items.map(({id, saved_at, revision, correct, total, incomplete, passed}) =>
      ({id, saved_at, revision, correct, total, incomplete, passed}));
    models.push({model, ...summary, history});
  }
  const columns = ["Model", "Runs", "Accuracy", "Incomplete", "Passed", "Latest", "Trend"];
  labeledTable(find("#quality-models"), columns, rows);
  find("#quality-download").onclick = () => {
    const report = {schema_version: 1, dataset, dataset_sha256, source, totals, models};
    const link = element("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: "application/json"}));
    link.download = "quality.json";
    link.click();
    URL.revokeObjectURL(link.href);
  };
}

function chart() {
  const plot = find("#plot");
  if (!detail || !plot.clientWidth) return;
  const width = plot.clientWidth;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("aria-label", "Correct cases as a percentage, oldest to newest");
  function draw(tag, attrs, text) {
    const node = document.createElementNS(svg.namespaceURI, tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    if (text != null) node.textContent = text;
    svg.append(node);
    return node;
  }
  const right = width - 18;
  for (const tick of [0, 25, 50, 75, 100]) {
    const height = 154 - tick * 1.36;
    draw("line", {x1: 42, x2: right, y1: height, y2: height, stroke: "var(--line)"});
    draw("text", {x: 0, y: height + 4}, `${tick}%`);
  }
  const points = series.map((item, index) => [42 + (right - 42) * (series.length === 1 ? 0.5 : index / (series.length - 1)),
    154 - 136 * item.correct / item.total]);
  draw("polyline", {points: points.join(" "), stroke: "var(--accent)", "stroke-width": 2.5, fill: "none"});
  const stride = Math.max(1, Math.ceil(series.length / Math.max(1, Math.floor(width / 90))));
  points.forEach(([cx, cy], index) => {
    const item = series[index];
    const current = item.id === selection.id;
    const dot = draw("circle", {cx, cy, r: current ? 5 : 3.5, class: current ? "selected" : ""});
    const title = document.createElementNS(svg.namespaceURI, "title");
    title.textContent = `${time(item)} · ${percent(item)} · ${item.id.slice(0, 7)}`;
    dot.append(title);
    dot.onclick = () => select(item);
    if (index % stride === 0) draw("text", {x: Math.min(cx, width - 24), y: 176, "text-anchor": "middle"}, `#${index + 1}`);
  });
  plot.replaceChildren(svg);
}

function downloadReport(title, filename, scope, columns, rows, appendix) {
  const report = document.implementation.createHTMLDocument(title);
  const encoding = report.createElement("meta");
  encoding.charset = "utf-8";
  report.head.prepend(encoding);
  const style = element("style", `body{font:15px/1.5 'Segoe UI',sans-serif;color:#232834;margin:3%}
    table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:13px}
    th,td{text-align:left;vertical-align:top;border-bottom:1px solid #dce0e8;padding:8px;
    overflow-wrap:anywhere;white-space:pre-line}th{background:#edf2ff}tr{break-inside:avoid}
    @page{size:landscape} @media screen{table{min-width:900px}}`);
  report.head.append(style);
  const content = element("div");
  table(content, columns, rows);
  report.body.append(element("h1", title), element("p", `ModelWarden · Exported ${new Date().toISOString()}`),
    element("p", scope), content);
  if (appendix) report.body.append(appendix.cloneNode(true));
  const link = element("a");
  link.download = filename;
  link.href = URL.createObjectURL(new Blob(["<!doctype html>", report.documentElement.outerHTML], {type: "text/html;charset=utf-8"}));
  link.click();
  URL.revokeObjectURL(link.href);
}

function savedOverview() {
  const latest = runs.filter(run => run.overview).reverse();
  find("#no-overview").hidden = !!latest.length;
  find("#no-overview").textContent = runs.length
    ? "This server does not provide series summaries. Your results are available in Saved runs."
    : "No evaluations saved in this database.";
  find("#saved-overview").hidden = !latest.length;
  const rows = find("#overview-rows");
  rows.replaceChildren();
  find("#overview-count").textContent = latest.length ? ` · ${latest.length} saved series` : "";
  const failed = latest.filter(run => !run.passed).length;
  const regressed = latest.filter(run => run.overview.regressions).length;
  const missing = latest.filter(run => !run.overview.baseline).length;
  find("#overview-alerts").replaceChildren(badge(`${failed} failed policy`, failed ? "bad" : "good"),
    badge(`${regressed} with regressions`, regressed ? "bad" : "good"), badge(`${missing} without baseline`));
  const report = [];
  for (const run of latest) {
    const {baseline, regressions, improvements} = run.overview;
    const reference = baseline ? pinLabel(baseline) : "No earlier baseline";
    const changes = baseline ? `${counted(regressions, "regression")} · ${counted(improvements, "improvement")}` : "Not compared";
    const row = element("button", null, "overview-row");
    const identity = element("span");
    identity.append(element("strong", run.model), element("small", `${run.dataset} · ${run.dataset_sha256.slice(0, 12)} · ${run.source}`));
    const status = element("span");
    status.append(badge(run.passed ? "Passed" : "Failed", run.passed ? "good" : "bad"),
      element("small", `${percent(run)} · ${run.incomplete} incomplete`));
    const comparison = element("span");
    comparison.append(element("strong", changes, regressions ? "failure" : ""), element("small", reference));
    row.append(identity, status, comparison);
    row.onclick = () => {
      resetRunFilters();
      showView("runs");
      find('#tabs [data-panel="cases"]').click();
      select(run, baseline ?? "");
      find("#before").focus();
    };
    rows.append(row);
    report.push([`${run.model}\n${run.source}\n${run.revision || ""}`, `${run.dataset}\n${run.dataset_sha256}`,
      `${run.saved_at}\n${run.id}`, `${run.passed ? "PASS" : "FAIL"}\n${run.correct}/${run.total} correct\n${run.incomplete} incomplete`,
      `${reference}\n${baseline || ""}`, changes]);
  }
  find("#overview-download").onclick = () => downloadReport("Saved quality overview", "quality-overview.html",
    `${latest.length} series · ${failed} failed policy · ${regressed} with regressions · ${missing} without baseline. ` +
    "Latest saved run per model, dataset fingerprint and source compared with its most recent earlier pinned run. " +
    "Verdicts use each run's saved policy. Mock results are synthetic.",
    ["Model / source / revision", "Dataset / SHA-256", "Saved / run ID", "Policy / cases", "Baseline / ID", "Case changes"], report);
}

let currentView = "start";

function showView(requested) {
  const readOnly = find("#actions").hidden;
  currentView = readOnly ? "runs" : requested === "runs" && !runs.length ? "start" : requested;
  const history = !!runs.length && currentView === "runs";
  find("#views").hidden = readOnly;
  find("#runs-view").disabled = !runs.length;
  find("#run-total").textContent = runs.length;
  for (const button of document.querySelectorAll("#views [data-view]")) {
    button.setAttribute("aria-pressed", String(currentView === button.dataset.view));
  }
  find("#start").hidden = currentView !== "start";
  find("#projects").hidden = currentView !== "projects";
  find("#overview").hidden = readOnly ? find("#saved-overview").hidden : currentView !== "overview";
  find("#new-evaluation").hidden = readOnly || !history;
  find("main").hidden = !history;
  find("#export").hidden = !history || !detail || find("article").hidden;
  if (!history) find("#export").open = false;
}

for (const button of document.querySelectorAll("#views [data-view]")) {
  button.onclick = () => showView(button.dataset.view);
}

async function refresh(preferredId) {
  const ticket = ++requestId;
  try {
    const data = await read("/api/runs");
    if (ticket !== requestId) return;
    runs = data.runs;
    pins = data.baselines;
    savedOverview();
    find("#actions").hidden = !data.datasets;
    showView(preferredId ? "runs" : currentView);
    if (data.datasets) {
      projectOverview();
      find(".mode").textContent = "Local · Offline";
      find("#actions").onclick = () => openActions(data);
      find("#new-evaluation").onclick = () => openActions(data, "evaluate");
      find("#create-project").onclick = () => openActions(data, "project");
      find("#project-library").onclick = find("#library-view").onclick = () => {
        openActions(data);
        find("#library").open = true;
        find("#library summary").focus();
      };
      for (const button of document.querySelectorAll("[data-start]")) {
        button.onclick = () => openActions(data, button.dataset.start);
      }
    }
    if (!runs.length) {
      selection = detail = null;
      series = [];
      find("#export").hidden = true;
      notice(data.datasets ? "" : "No saved evaluations in this database.");
      return;
    }
    if (preferredId) resetRunFilters();
    const retained = runs.find(item => item.id === (preferredId || selection?.id));
    select(retained || runs.at(-1), retained && !preferredId ? find("#before").value : undefined);
  } catch (error) {
    if (ticket === requestId) notice(error.message);
  }
}

for (const button of document.querySelectorAll("#tabs button")) {
  button.onclick = () => {
    if (button.dataset.panel === "quality" && selection) qualityReport();
    for (const tab of document.querySelectorAll("#tabs button")) {
      tab.setAttribute("aria-pressed", String(tab === button));
      document.getElementById(tab.dataset.panel).hidden = tab !== button;
    }
  };
}
find("#before").onchange = loadSelection;
find("#refresh").onclick = () => refresh();
find("#find").oninput = runList;
find("#run-filter").onchange = runList;
find("#clear-runs").onclick = () => {
  resetRunFilters();
  runList();
  find("#find").focus();
};
find("#query").oninput = cases;
find("#filter").onchange = cases;
new ResizeObserver(chart).observe(find("#plot"));
document.addEventListener("DOMContentLoaded", () => refresh());
