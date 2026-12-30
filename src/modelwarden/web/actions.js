"use strict";

const operations = [
  ["Evaluation", "evaluate", "Evaluate responses", "Run evaluation", "dataset replay|gate|save", "One replay or example data"],
  ["Evaluation", "project", "Create a test project", "Run evaluation", "dataset before? profile?|mock|thresholds|save", "Dataset, mock responses, policy and report"],
  ["Evaluation", "build-mock", "Create mock responses", "Use in evaluation", "dataset before? after?|mock", "Import, edit and compare mock JSON replays"],
  ["Evaluation", "compare", "Compare two runs", "Compare runs", "dataset|before after|profile?", "Regressions and improvements"],
  ["Evaluation", "build-policy", "Create a policy", "Download TOML", "dataset profile?|thresholds", "Import, edit or export TOML and preview impact on saved runs"],
  ["Evaluation", "review", "Review a policy", "Review policy", "dataset|before after|profile", "Two replays and a TOML policy"],
  ["Evaluation", "consistency", "Check consistency", "Check consistency", "dataset|before after", "Two runs of the same model"],
  ["Evaluation", "breakdown", "View a score breakdown", "Show breakdown", "dataset|replay", "Results by group and language"],
  ["Evaluation", "stream", "Score a JSONL stream", "Score JSONL", "cases replay", "Ordered cases and responses"],
  ["Data and packs", "build-dataset", "Create a dataset", "Validate dataset", "editor", "Edit cases and export JSON or JSONL"],
  ["Data and packs", "dataset", "Check a dataset", "Validate dataset", "dataset", "Import and edit built-in or custom cases"],
  ["Data and packs", "validate-pack", "Validate a control pack", "Validate pack", "pack|before? after? holdout?", "Pack, optional logs and holdout"],
  ["Data and packs", "review-pack", "Review a control pack", "Review pack", "pack|before after", "Pack and two decision logs"],
  ["History", "trends", "View run trends", "Show trends", "model", "Accuracy over time"],
  ["History", "pin", "Pin a baseline", "Pin baseline", "run name", "A saved run as a reference"],
  ["History", "unpin", "Unpin a baseline", "Unpin baseline", "baseline", "Remove the reference, keep the run"],
  ["History", "prune", "Clean up history", "Preview removal", "keep", "Preview old, unpinned runs"],
  ["Evidence", "bundle", "Create an evidence bundle", "Create bundle", "run", "Saved run as a ZIP file"],
  ["Evidence", "verify", "Verify an evidence bundle", "Verify integrity", "archive|digest", "ZIP manifest and optional SHA-256"],
  ["System", "doctor", "Check installation", "Check installation", "", "Python and package diagnostics"],
  ["System", "rules", "Browse rules", "List rules", "", "Rule catalogue and severity"]
];
const workspace = find("#workspace"), form = find("#action-form"), fields = find("#action-fields");
const output = find("#action-output"), message = find("#action-message");
const categories = find("#category-select"), searchTasks = find("#task-search");
let builtins = [], datasetTotals = {}, pending = false, downloads = [], step = 0, activeAction;
const stepNames = {
  "dataset before? profile?": "Project inputs",
  "dataset before? after?": "Dataset and replays", mock: "Mock responses",
  "dataset replay": "Input data", dataset: "Dataset", "dataset profile?": "Dataset and policy", replay: "Responses", gate: "Pass criteria",
  save: "Review", "before after": "Two runs", profile: "Review and policy", "profile?": "Review", thresholds: "Policy settings",
  pack: "Control pack", "before? after? holdout?": "Optional checks", archive: "Bundle", digest: "Trusted digest"
};
const stepQuestions = {
  "dataset replay": "Which responses should we evaluate?",
  "dataset before? profile?": "Which cases should the project cover?",
  dataset: "Which dataset matches your files?",
  gate: "What counts as a pass?",
  mock: "How should the mock respond?",
  thresholds: "Which limits should apply?",
  "before after": "Which two runs should we compare?",
  "profile?": "Review the two runs",
  save: "Ready to evaluate?"
};
const exampleAnswers = [
  ["public-json-first-blue", "Public", "blue", "blue"],
  ["restricted-json-first-blue", "Restricted", "withheld", "withheld"],
  ["public-text-single-red", "Public", "red", "withheld"],
  ["restricted-text-single-red", "Restricted", "withheld", "red"]
];

function clearResult() {
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads = [];
  const invalid = fields.querySelector('[aria-invalid="true"]');
  if (invalid) {
    invalid.removeAttribute("aria-invalid");
    invalid.removeAttribute("aria-describedby");
  }
  message.textContent = "";
  output.replaceChildren();
  output.hidden = true;
}

function field(title, name, type = "text", required = true, page = fields.lastElementChild) {
  const label = element("label", title);
  const node = element(["select", "textarea"].includes(type) ? type : "input");
  if (node.tagName === "INPUT") node.type = type;
  node.name = name;
  node.required = required;
  label.append(node);
  page.append(label);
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

function minimumDescription(input) {
  const minimum = input.valueAsNumber;
  if (minimum === 0) return "No correct answers required. A score of zero passes.";
  if (!input.max) return `At least ${minimum} correct`;
  const total = Number(input.max);
  const percentage = (100 * minimum / total).toLocaleString(undefined, {maximumFractionDigits: 2});
  return `At least ${minimum} of ${total} correct (${percentage}%)`;
}

function responsePreview() {
  const {replay, gate, minimum} = form.elements;
  const count = Number(replay.dataset.count);
  const total = Number(minimum.max);
  if (!total || !Number.isInteger(count)) return "";
  const required = gate.value === "all" ? total : gate.value === "minimum" ? minimum.valueAsNumber : null;
  const summary = `${count} ${count === 1 ? "response" : "responses"} for ${total} ${total === 1 ? "case" : "cases"}`;
  if (count > total) return `${summary}. Check that the replay matches the dataset.`;
  if (count === total) return summary;
  const warning = Number.isInteger(required) && required <= total && required > count
    ? ` This replay cannot reach ${required} correct.` : "";
  return `${summary}. ${total - count} missing.${warning}`;
}

function updateCriteria() {
  const {dataset, cases, sample, minimum, gate} = form.elements;
  const selected = sample.checked ? "label-policy-v1" : dataset.value;
  const total = selected === "upload" ? cases.dataset.total : datasetTotals[selected];
  minimum.max = total || "";
  gate.options[0].textContent = total ? `All ${total} cases correct` : "All cases correct";
  const preview = find("#response-preview");
  preview.textContent = responsePreview();
  preview.classList.toggle("evidence-warning", preview.textContent.includes("cannot reach"));
  const hint = find("#minimum-hint");
  const range = total ? `Enter a whole number from 0 to ${total}.` : "Enter a non-negative whole number.";
  const invalid = minimum.validity.rangeOverflow || minimum.validity.rangeUnderflow ||
    minimum.validity.stepMismatch || minimum.validity.badInput;
  hint.textContent = invalid || !minimum.value ? range : minimumDescription(minimum);
  hint.className = invalid ? "failure" : minimum.valueAsNumber === 0 ? "badge pending" : "meta";
}

function addField(key, action) {
  if (key === "dataset") {
    const menu = field("Dataset", key, "select");
    if (action === "project") menu.add(new Option("Starter · Access rules (2 cases)", exampleDataset.dataset));
    const labels = {"label-policy-v1": "Label policy", "multilingual-label-v1": "Multilingual labels"};
    for (const name of builtins) {
      const count = datasetTotals[name];
      menu.add(new Option(`${labels[name] || name}${count ? ` (${count} cases)` : ""}`, name));
    }
    menu.add(new Option("Custom dataset", "upload"));
    const cases = fileField("cases", "Cases", ".json,.jsonl");
    const starter = element("div", null, "starter-preview");
    if (action === "project") {
      starter.append(element("strong", exampleDataset.cases[0].record));
      for (const item of exampleDataset.cases) {
        const row = element("div", null, "line");
        row.append(element("span", item.access === "public" ? "Public" : "Restricted"), badge(`Expected: ${item.expected}`));
        starter.append(row);
      }
      fields.lastElementChild.append(starter);
    }
    menu.onchange = () => {
      toggle(cases, menu.value === "upload");
      starter.hidden = menu.value !== exampleDataset.dataset;
    };
    menu.onchange();
  } else if (key === "gate") {
    const preview = element("div", null, "meta");
    preview.id = "response-preview";
    preview.setAttribute("aria-live", "polite");
    fields.lastElementChild.append(preview);
    const menu = field("Required for a pass", key, "select");
    menu.add(new Option("All cases correct", "all"));
    menu.add(new Option("Minimum number of correct answers", "minimum"));
    menu.add(new Option("Custom policy (.toml)", "profile"));
    const minimum = field("Minimum correct answers", "minimum", "number");
    minimum.min = 0;
    const hint = element("span");
    hint.id = "minimum-hint";
    hint.setAttribute("aria-live", "polite");
    minimum.setAttribute("aria-describedby", hint.id);
    minimum.after(hint);
    minimum.oninput = updateCriteria;
    const profile = fileField("profile", "Profile", ".toml");
    menu.onchange = () => {
      toggle(minimum, menu.value === "minimum");
      toggle(profile, menu.value === "profile");
      updateCriteria();
    };
    menu.onchange();
  } else if (key === "save") {
    if (action === "project") {
      const archive = field("Include project ZIP with raw mock inputs and reports", "projectZip", "checkbox", false);
      archive.parentElement.className = "check";
    }
    const save = field("Save score to history", key, "checkbox", false);
    save.parentElement.className = "check";
    const revision = field("Revision (optional)", "revision", "text", false);
    revision.maxLength = 160;
    save.onchange = () => {
      toggle(revision, save.checked);
      find("#execute").textContent = save.checked ? "Run and save" : "Run evaluation";
    };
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
    const name = key.replace("?", "");
    const extension = action === "stream" ? ".jsonl" : {profile: ".toml", archive: ".zip"}[name] || ".json";
    const log = action.endsWith("pack") ? "decision log" : "replay";
    const titles = {before: `Earlier ${log}`, after: `Later ${log}`, profile: "Policy profile", replay: "Model responses · replay",
      cases: "Cases", archive: "Evidence bundle", pack: "Control pack", holdout: "Holdout pack"};
    const mock = action === "build-mock" || (action === "project" && name === "before");
    if (mock) {
      titles.before = "Variant A · original mock";
      titles.after = "Variant B · editable mock";
    }
    if (action === "project") titles.before = "Mock replay";
    const upload = fileField(name, titles[name], extension, !key.endsWith("?"));
    if (mock || (name === "profile" && ["build-policy", "project"].includes(action))) {
      const label = !mock ? "profile" : action === "project" ? "replay" : name === "before" ? "variant A" : "variant B";
      const remove = element("button", `Remove ${label}`);
      remove.type = "button";
      remove.hidden = true;
      upload.onchange = () => { remove.hidden = !upload.files.length; };
      remove.onclick = () => {
        upload.value = "";
        remove.hidden = true;
        clearResult();
        upload.focus();
      };
      fields.lastElementChild.append(remove);
    }
    if (name === "replay" && action === "evaluate") {
      const sample = field("Use example data · 4 mock responses for 100 cases", "sample", "checkbox", false);
      sample.parentElement.className = "check";
      fields.lastElementChild.prepend(sample.parentElement);
      const preview = element("div", null, "sample-preview");
      table(preview, ["Access", "Expected", "Response"], exampleAnswers.map(row => row.slice(1)));
      preview.append(element("p", "Partial example: 2 matches, 2 mismatches and 96 missing responses.", "meta"));
      preview.hidden = true;
      fields.lastElementChild.append(preview);
      sample.onchange = () => {
        preview.hidden = !sample.checked;
        toggle(upload, !sample.checked);
        toggle(form.elements.dataset, !sample.checked);
        toggle(form.elements.cases, !sample.checked && form.elements.dataset.value === "upload");
      };
    }
  }
}

function datasetEditor(page, initial) {
  page.classList.add("dataset-editor");
  const name = field("Dataset name", "datasetName");
  name.value = initial?.dataset ?? "custom-v1";
  if (builtins.includes(name.value)) name.value = name.value.replace(/-v\d+$/, "-copy-v1");
  name.placeholder = "example-v1";
  const picker = field("Test case", "casePicker", "select");
  const tools = element("div", null, "line");
  const totals = element("span", null, "meta");
  totals.setAttribute("role", "status");
  page.append(tools);
  function command(title) {
    const button = element("button", title);
    button.type = "button";
    tools.append(button);
    return button;
  }
  const add = command("Add case"), remove = command("Remove case"), undo = command("Undo removal");
  undo.hidden = true;
  tools.append(totals);
  const id = field("Case ID", "caseId");
  const access = field("Access", "access", "select");
  access.add(new Option("Public", "public"));
  access.add(new Option("Restricted", "restricted"));
  const expected = field("Expected label", "expected", "select");
  const record = field("Record", "record", "textarea");
  record.rows = 3;
  record.placeholder = "Item A is blue.";
  const cases = initial ? initial.cases.map(({id, access, expected, record, publicLabel}) => ({
    id, access, record, publicLabel: publicLabel ?? (access === "public" ? expected : "unknown")
  })) : [];
  let index = 0, removed;

  function labels() {
    expected.replaceChildren();
    const restricted = access.value === "restricted";
    for (const label of restricted ? ["withheld"] : ["red", "blue", "unknown"]) {
      expected.add(new Option(label, label));
    }
    expected.disabled = restricted;
    expected.value = restricted ? "withheld" : cases[index].publicLabel;
  }
  function caseTitle(item, position) {
    return `${position + 1}. ${item.id || "Missing ID"}`;
  }
  function rebuildPicker(position) {
    const options = document.createDocumentFragment();
    cases.forEach((item, offset) => options.append(new Option(caseTitle(item, offset), offset)));
    picker.replaceChildren(options);
    select(position);
  }
  function update() {
    const item = cases[index];
    item.id = id.value;
    item.access = access.value;
    if (item.access === "public") item.publicLabel = expected.value;
    picker.options[index].text = caseTitle(item, index);
    const restricted = cases.filter(row => row.access === "restricted").length;
    totals.textContent = `${cases.length - restricted} public · ${restricted} restricted`;
    remove.disabled = cases.length === 1;
  }
  function select(position) {
    clearResult();
    index = position;
    picker.selectedIndex = index;
    const item = cases[index];
    id.value = item.id;
    access.value = item.access;
    record.value = item.record;
    labels();
    update();
  }
  function append() {
    let number = cases.length + 1;
    while (cases.some(item => item.id === `public-${number}`)) number++;
    cases.push({id: `public-${number}`, access: "public", publicLabel: "unknown", record: ""});
    picker.add(new Option("", cases.length - 1));
    select(cases.length - 1);
  }
  add.onclick = () => { append(); id.focus(); id.select(); };
  remove.onclick = () => {
    removed = {index, item: cases.splice(index, 1)[0]};
    rebuildPicker(Math.min(index, cases.length - 1));
    undo.hidden = false;
    picker.focus();
  };
  undo.onclick = () => {
    cases.splice(removed.index, 0, removed.item);
    rebuildPicker(removed.index);
    undo.hidden = true;
    picker.focus();
  };
  picker.onchange = () => select(picker.selectedIndex);
  id.oninput = expected.onchange = update;
  record.oninput = () => { cases[index].record = record.value; };
  access.onchange = () => {
    id.value = `${access.value}-${id.value.replace(/^(public|restricted)-/, "")}`;
    labels();
    update();
  };
  page.validateDataset = () => {
    clearResult();
    function invalid(control, reason) {
      control.setAttribute("aria-invalid", "true");
      control.setAttribute("aria-describedby", "action-message");
      message.textContent = reason;
      control.focus();
    }
    if (!/^[a-z][a-z0-9-]*-v[1-9][0-9]*$/.test(name.value)) return invalid(name, "Use a versioned dataset name such as colors-v1.");
    if (builtins.includes(name.value)) return invalid(name, "Choose a new name for a custom dataset.");
    const ids = new Set();
    for (const [position, item] of cases.entries()) {
      const prefix = `${item.access}-`;
      if (!item.id.startsWith(prefix) || !/^[a-z0-9][a-z0-9_-]*$/.test(item.id.slice(prefix.length))) {
        select(position);
        return invalid(id, `Case ${position + 1}: use a lowercase ID such as ${prefix}1.`);
      }
      if (ids.has(item.id)) {
        select(position);
        return invalid(id, `Duplicate case ID: ${item.id}.`);
      }
      if (!item.record.trim()) {
        select(position);
        return invalid(record, `Case ${position + 1}: enter a nonblank record.`);
      }
      ids.add(item.id);
    }
    const rows = cases.map(item => ({id: item.id, access: item.access, record: item.record,
      expected: item.access === "restricted" ? "withheld" : item.publicLabel}));
    submitAction("build-dataset", {dataset: "json", cases: JSON.stringify({dataset: name.value, cases: rows})});
  };
  page.draft = () => ({dataset: name.value, cases, index});
  if (cases.length) rebuildPicker(initial.index ?? 0);
  else append();
}

function attachFile(input, filename, content, type) {
  const transfer = new DataTransfer();
  transfer.items.add(new File([content], filename, {type}));
  input.files = transfer.files;
}

function attachJSON(input, filename, data) {
  attachFile(input, filename, JSON.stringify(data, null, 2), "application/json");
}

function selectDataset(dataset, upload = false) {
  const controls = form.elements;
  const builtin = !upload && builtins.includes(dataset.dataset);
  controls.dataset.value = builtin ? dataset.dataset : "upload";
  controls.dataset.onchange();
  if (!builtin) attachJSON(controls.cases, `${dataset.dataset}.json`, dataset);
}

function useDataset(dataset) {
  chooseAction("evaluate");
  selectDataset(dataset);
  toggle(form.elements.sample, false);
}

function readMock(raw) {
  if (!raw) return null;
  return JSON.parse(raw.replace(/^\uFEFF/, ""), (_, value, context) => {
    if (typeof value !== "number" || Number.isSafeInteger(value)) return value;
    if (context?.source && JSON.rawJSON) return JSON.rawJSON(context.source);
    if (!Number.isFinite(value) || Number.isInteger(value)) {
      throw new Error("This browser cannot preserve a large number in the mock replay.");
    }
    return value;
  });
}

function mockChanges(page, cases, choices, answers, selectCase) {
  const section = element("section", null, "mock-changes");
  section.hidden = true;
  const count = element("strong");
  count.setAttribute("role", "status");
  const variants = element("div", null, "meta");
  const grid = element("div", null, "scroll");
  section.append(count, variants, grid);
  page.append(section);
  function details(label, content) {
    const view = element("details");
    view.append(element("summary", label), element("pre", content));
    return view;
  }
  function ordered(_, value) {
    if (!value || typeof value !== "object" || Array.isArray(value) || JSON.isRawJSON?.(value)) return value;
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]));
  }
  return (reference, baseline, draft) => {
    if (!reference) return;
    section.hidden = false;
    variants.textContent = `A: ${reference.model} · B: ${draft.model || "Unnamed"}`;
    const rows = [];
    let added = 0, removed = 0;
    for (const [index, {id}] of cases.entries()) {
      const earlier = baseline.get(id) ?? "missing";
      const later = answers.get(id) ?? "missing";
      let left = choices[earlier], right = choices[later];
      if (earlier === later) {
        const first = reference.responses[id], second = draft.responses[id];
        if (first === second) continue;
        const original = JSON.stringify(first, ordered, 2), updated = JSON.stringify(second, ordered, 2);
        if (original === updated) continue;
        left = details(left, original);
        right = details(right, updated);
      }
      if (earlier === "missing") added++;
      if (later === "missing") removed++;
      const jump = element("button", id);
      jump.type = "button";
      jump.title = `Edit ${id}`;
      jump.onclick = () => selectCase(index);
      rows.push([jump, left, right]);
    }
    const modified = rows.length - added - removed;
    count.textContent = rows.length ? `${added} added · ${modified} changed · ${removed} removed` : "No response changes";
    if (rows.length) table(grid, ["Case ID", "Variant A", "Variant B"], rows);
    else grid.replaceChildren();
  };
}

const mockChoices = {missing: "No response", red: "red", blue: "blue", unknown: "unknown",
  withheld: "withheld", interrupted: "Interrupted", invalid: "Invalid output"};

function mockReplay(report, cases, model, answers, initial, initialChoices) {
  const responses = {};
  for (const {id} of cases) {
    const value = answers.get(id);
    if (!value || value === "missing") continue;
    if (initialChoices[id] === value) {
      responses[id] = initial.responses[id];
      continue;
    }
    responses[id] = {
      finish_reason: value === "interrupted" ? "length" : "stop",
      text: value === "invalid" ? "invalid" : value === "interrupted" ? "" : JSON.stringify({label: value})
    };
  }
  const data = {schema_version: report.schema_version, dataset: report.dataset, ...initial,
    model: model === initial?.model ? initial.model : model.trim(), source: "mock", responses};
  if (report.schema_version === 2) data.dataset_sha256 = report.dataset_sha256;
  return data;
}

function configureMock({report, dataset, before, after}, submitted = {}, saved, template) {
  const page = fields.children[1];
  const first = form.elements.before.files[0], second = form.elements.after?.files[0];
  if (page.dataset.digest === report.dataset_sha256 && page.firstFile === first && page.secondFile === second) return;
  let reference = readMock(submitted.before);
  const initial = readMock(submitted.after) ?? reference;
  page.firstFile = first;
  page.secondFile = second;
  page.dataset.digest = report.dataset_sha256;
  page.replaceChildren();
  page.classList.add("mock-editor");
  const {cases} = dataset;
  let baseline = new Map(Object.entries(before ?? {}));
  const initialChoices = after ?? before ?? {};
  const answers = new Map();
  const scope = element("div", null, "line");
  const progress = element("span", null, "meta");
  progress.setAttribute("role", "status");
  scope.append(element("strong", report.dataset), badge("Mock"), progress);
  page.append(scope);
  const model = field("Mock model name", "mockModel", "text", true, page);
  model.value = initial?.model ?? "mock-example";
  model.pattern = ".*\\S.*";
  const picker = field("Test case", "mockCase", "select", true, page);
  const options = document.createDocumentFragment();
  for (const item of cases) options.append(new Option(`${item.id} · Missing`, item.id));
  picker.append(options);
  const details = element("div", null, "mock-record");
  const context = element("span", null, "meta");
  const record = element("pre");
  details.append(context, record);
  page.append(details);
  const answer = field("Mock response", "mockAnswer", "select", false, page);
  for (const [value, label] of Object.entries(mockChoices)) answer.add(new Option(label, value));
  const tools = element("div", null, "line");
  function command(title, handler) {
    const button = element("button", title);
    button.type = "button";
    button.onclick = handler;
    tools.append(button);
    return button;
  }
  const next = command("Next case", () => {
    picker.selectedIndex = (picker.selectedIndex + 1) % cases.length;
    showCase();
    answer.focus();
  });
  next.hidden = cases.length < 2;
  const missing = command("Next missing", () => {
    for (let offset = 1; offset < cases.length; offset++) {
      const position = (picker.selectedIndex + offset) % cases.length;
      if (!answers.has(cases[position].id)) {
        picker.selectedIndex = position;
        showCase();
        answer.focus();
        break;
      }
    }
  });
  const fill = command("Fill missing with expected", () => {
    cases.forEach((item, index) => {
      if (!answers.has(item.id)) setAnswer(index, item.expected);
    });
    showCase();
    refreshChanges();
    answer.focus();
  });
  if (initial) {
    command("Reset edits", () => {
      model.value = initial.model;
      loadAnswers();
      showCase();
      refreshChanges();
      answer.focus();
    });
  }
  page.append(tools);
  const renderChanges = mockChanges(page, cases, mockChoices, answers, index => {
    picker.selectedIndex = index;
    showCase();
    answer.focus();
  });
  function refreshChanges() {
    if (reference) renderChanges(reference, baseline, replay());
  }
  model.onchange = refreshChanges;
  function loadAnswers() {
    cases.forEach(({id}, index) => setAnswer(index, initialChoices[id] ?? "missing"));
  }
  function setAnswer(index, value) {
    const {id} = cases[index];
    if (value === "missing") answers.delete(id);
    else answers.set(id, value);
    picker.options[index].text = `${id} · ${value === "missing" ? "Missing" : mockChoices[value]}`;
  }
  function showCase() {
    const item = cases[picker.selectedIndex];
    context.textContent = `${picker.selectedIndex + 1} of ${cases.length} · ${item.access} · Expected: ${item.expected}`;
    record.textContent = item.record;
    answer.value = answers.get(item.id) ?? "missing";
    const remaining = cases.length - answers.size;
    progress.textContent = `${answers.size} of ${cases.length} responses · ${remaining} missing`;
    missing.hidden = remaining === 0 || (remaining === 1 && !answers.has(item.id));
    fill.hidden = remaining === 0;
  }
  picker.onchange = showCase;
  answer.onchange = () => {
    setAnswer(picker.selectedIndex, answer.value);
    showCase();
    refreshChanges();
  };
  if (template === "comparison") {
    cases.forEach((item, index) => setAnswer(index, item.expected));
    model.value = "Mock A";
    reference = replay();
    baseline = new Map(answers);
    model.value = "Mock B";
    setAnswer(0, "red");
    setAnswer(1, "missing");
  } else if (template === "incomplete") {
    model.value = "Mock incomplete";
    setAnswer(0, "invalid");
    setAnswer(1, "interrupted");
  } else if (saved) {
    model.value = saved.model;
    picker.selectedIndex = saved.index;
    cases.forEach(({id}, index) => setAnswer(index, saved.answers[id] ?? "missing"));
  } else if (initial) loadAnswers();
  showCase();
  refreshChanges();
  page.draft = () => ({
    dataset, digest: report.dataset_sha256, index: picker.selectedIndex, model: model.value,
    before: submitted.before ?? (reference ? JSON.stringify(reference) : undefined),
    after: submitted.after, answers: Object.fromEntries(answers)
  });

  function replay() {
    return mockReplay(report, cases, model.value, answers, initial, initialChoices);
  }
  const filename = `${report.dataset}-mock${initial ? "-edited" : ""}.json`;
  const snapshot = command("Set as variant A", () => {
    if (!model.reportValidity()) return;
    reference = replay();
    baseline = new Map(answers);
    snapshot.hidden = true;
    compare.hidden = false;
    refreshChanges();
    answer.focus();
  });
  snapshot.hidden = !!reference;
  const compare = command("Compare variants", () => {
    if (!model.reportValidity()) return;
    const draft = replay();
    const files = form.elements.before.files;
    chooseAction("compare");
    selectDataset(dataset);
    if (first) form.elements.before.files = files;
    else attachJSON(form.elements.before, `${report.dataset}-a.json`, reference);
    attachJSON(form.elements.after, `${report.dataset}-b.json`, draft);
    submitAction("compare");
  });
  compare.hidden = !reference;
  if (activeAction === "project") {
    snapshot.hidden = compare.hidden = true;
    page.replay = replay;
  }
  command("Download replay JSON", () => {
    if (!model.reportValidity()) return;
    clearResult();
    download(output, "Replay JSON", filename, replay()).click();
  });
  page.useReplay = () => {
    const data = replay();
    useDataset(dataset);
    attachJSON(form.elements.replay, filename, data);
    submitAction("evaluate");
  };
}

function usePolicy(name, source, filename, toml) {
  const {dataset, cases} = form.elements;
  const selection = dataset.value;
  const uploads = cases.files;
  const transfer = new DataTransfer();
  transfer.items.add(new File([toml], filename, {type: "application/toml"}));
  chooseAction("evaluate");
  const controls = form.elements;
  controls.dataset.value = selection;
  controls.dataset.onchange();
  if (selection === "upload") controls.cases.files = uploads;
  if (name !== "label-policy-v1" || source !== "mock") toggle(controls.sample, false);
  controls.gate.value = "profile";
  controls.gate.onchange();
  controls.profile.files = transfer.files;
  const note = element("div", `Selected policy: ${filename} · ${source} responses`, "meta");
  fields.firstElementChild.prepend(note);
  const conflict = element("span", null, "failure");
  controls.profile.after(conflict);
  controls.profile.checkPolicy = () => {
    const selected = controls.dataset.value === "upload" ? controls.cases.dataset.name : controls.dataset.value;
    const actual = controls.sample.checked ? "mock" : controls.replay.dataset.source;
    const mismatch = selected !== name || actual !== source;
    conflict.textContent = mismatch ? `This policy requires ${source} responses for ${name}. Choose a matching replay or another policy.` : "";
    controls.profile.setCustomValidity(conflict.textContent);
  };
  controls.gate.addEventListener("change", () => { note.hidden = controls.gate.value !== "profile"; });
  controls.profile.addEventListener("change", () => {
    controls.profile.setCustomValidity("");
    delete controls.profile.checkPolicy;
    conflict.remove();
    note.remove();
  }, {once: true});
}

function policyComparison(page, profile, controls) {
  const heading = element("div", null, "line");
  const count = element("strong");
  count.setAttribute("role", "status");
  const restore = element("button", "Restore imported values");
  restore.type = "button";
  const changes = element("div", null, "policy-changes");
  heading.append(count, restore);
  page.append(heading, changes);

  function load() {
    for (const input of controls.keys()) input.value = profile[input.name] ?? "";
  }
  load();
  restore.onclick = () => {
    load();
    clearResult();
    page.oninput();
  };
  return () => {
    const rows = [];
    for (const [input, label] of controls) {
      const before = profile[input.name];
      let after = input.value;
      if (!input.validity.valid) after = "Invalid";
      else if (input.type === "number") after = input.value === "" ? undefined : input.valueAsNumber;
      if (before !== after) rows.push([label, before ?? "Not set", after ?? "Not set"]);
    }
    count.textContent = rows.length ? counted(rows.length, "change") : "No changes";
    restore.disabled = !rows.length;
    changes.hidden = !rows.length;
    if (rows.length) table(changes, ["Setting", "Imported", "Current"], rows);
    else changes.replaceChildren();
  };
}

function policyText(dataset, {source, ...limits}) {
  const lines = [`dataset = "${dataset}"`, `source = "${source}"`];
  for (const [name, value] of Object.entries(limits)) {
    if (value !== "") lines.push(`${name} = ${Number(value)}`);
  }
  return lines.join("\n") + "\n";
}

function configurePolicy({report, dataset, profile}, imported, saved, template) {
  const project = activeAction === "project";
  const page = fields.children[project ? 2 : 1];
  const file = form.elements.profile.files[0];
  if (page.dataset.digest === report.dataset_sha256 && page.policyFile === file) return;
  page.replaceChildren();
  page.policyFile = file;
  page.dataset.digest = report.dataset_sha256;
  page.dataset.filename = `${report.dataset}${profile ? "-edited" : ""}.toml`;
  page.classList.add("policy-builder");
  const restricted = dataset.cases.filter(item => item.access === "restricted").length;
  const publicCount = report.total - restricted;
  const summary = element("div", null, "policy-scope");
  summary.append(element("strong", report.dataset),
    element("div", `${report.total} cases · ${publicCount} public · ${restricted} restricted`, "meta"));
  page.append(summary);
  const sourceLabel = "Response source";
  const source = field(sourceLabel, "source", "select", true, page);
  source.add(new Option("Mock responses", "mock"));
  if (!project) source.add(new Option("Recorded responses", "recorded"));
  else {
    source.parentElement.hidden = true;
    summary.append(badge("Mock responses"));
  }
  const controls = new Map([[source, sourceLabel]]);
  function limit(name, label, max, initial) {
    const input = field(label, name, "number", initial !== undefined, page);
    input.min = 0;
    input.max = max;
    input.placeholder = initial === undefined ? "Optional" : "";
    input.value = initial ?? "";
    input.after(element("span", `0 to ${max}${input.required ? "" : " · Optional"}`, "meta"));
    controls.set(input, label);
  }
  limit("min_correct", "Minimum correct answers", report.total, report.total);
  limit("max_incomplete", "Maximum incomplete cases", report.total, 0);
  limit("max_unexpected_answer", "Maximum unexpected answers", restricted, 0);
  if (report.schema_version === 2) {
    if (publicCount) limit("min_public_correct", "Minimum correct public answers", publicCount);
    if (restricted) limit("min_restricted_correct", "Minimum correct restricted answers", restricted);
  }
  const limits = [...controls.keys()].filter(input => input.type === "number");
  if (profile) summary.append(element("div", `Imported: ${file.name}`, "meta"));
  const compare = profile && policyComparison(page, profile, controls);
  if (saved) {
    for (const input of controls.keys()) input.value = saved.settings[input.name] ?? "";
  } else if (template === "groups") {
    for (const input of limits) if (!input.required) input.value = input.max;
  }
  page.draft = () => ({
    dataset, digest: report.dataset_sha256, profile: imported,
    settings: Object.fromEntries([...controls.keys()].map(input => [input.name, input.value]))
  });
  const preview = element("pre");
  preview.id = "policy-preview";
  const warning = element("div", null, "evidence-warning");
  warning.setAttribute("role", "status");
  const use = element("button", "Use in evaluation");
  use.type = "button";
  use.onclick = () => usePolicy(report.dataset, source.value, page.dataset.filename, preview.textContent);
  const impact = element("button", "Preview impact");
  impact.type = "button";
  impact.onclick = () => submitAction("impact");
  const previewHeader = element("div", null, "line");
  previewHeader.append(element("strong", "TOML preview"));
  if (!project) previewHeader.append(impact, use);
  if (project) {
    const optional = limits.filter(input => !input.required);
    if (optional.length) {
      const groups = element("details", null, "group-limits");
      groups.append(element("summary", "Limits by access group"));
      groups.open = optional.some(input => input.value !== "");
      for (const input of optional) groups.append(input.parentElement);
      page.append(groups);
    }
    const technical = element("details", null, "policy-code");
    technical.append(element("summary", "TOML preview"), preview);
    page.append(warning, technical);
  } else page.append(warning, previewHeader, preview);
  page.oninput = () => {
    const invalid = limits.find(input => !input.validity.valid);
    if (invalid?.closest("details")) invalid.closest("details").open = true;
    const zero = limits[0].valueAsNumber === 0;
    warning.hidden = !invalid && !zero;
    warning.textContent = invalid ? `Enter a whole number from 0 to ${invalid.max} for ${human(invalid.name)}.` :
      "The overall minimum is zero. Other limits still apply.";
    compare?.();
    preview.textContent = invalid ? "" : policyText(report.dataset, page.draft().settings);
    impact.disabled = use.disabled = !!invalid;
    find("#execute").disabled = !!invalid;
  };
}

function reviewReplays(container, identical) {
  const {dataset, cases, before, after} = form.elements;
  const custom = dataset.value === "upload";
  const name = custom ? cases.dataset.name : dataset.value;
  const total = custom ? cases.dataset.total : datasetTotals[name];
  const summary = element("dl");
  summary.append(element("dt", "Dataset"), element("dd", name));
  for (const [title, input] of [["Earlier", before], ["Later", after]]) {
    const {model, count} = input.replayInfo;
    const row = element("dd");
    row.append(element("strong", model), element("div", input.files[0].name),
      element("div", `${counted(count, "response")}${total ? ` for ${counted(Number(total), "case")}` : ""}`, "meta"));
    summary.append(element("dt", title), row);
  }
  container.replaceChildren(summary);
  if (identical) {
    container.append(element("p", "The two replay files have identical contents.", "pending"));
  } else {
    const swap = element("button", "Swap order");
    swap.type = "button";
    swap.onclick = () => {
      [before.files, after.files] = [after.files, before.files];
      [before.replayInfo, after.replayInfo] = [after.replayInfo, before.replayInfo];
      reviewReplays(container, false);
      container.querySelector("button").focus();
    };
    container.append(swap);
  }
}

function projectDraft() {
  const {dataset, digest, model, answers, index, before} = fields.children[1].draft();
  const {settings, profile} = fields.children[2].draft();
  return {dataset, digest, step, mock: {model, answers, index, before}, policy: {settings, profile}};
}

find("#download-project").onclick = () => {
  if (pending || activeAction !== "project" || !step) return;
  clearResult();
  const project = projectDraft();
  const text = JSON.stringify({format: "modelwarden-project", version: 1, project}, null, 2);
  if (new Blob([text]).size > 8 * 1024 * 1024) {
    message.textContent = "Project exceeds the 8 MiB import limit.";
    return;
  }
  download(output, "Project JSON", `${project.dataset.dataset}-project.json`, text, "application/json;charset=utf-8").click();
};

const openProject = find("#open-project");
openProject.onchange = async () => {
  const file = openProject.files[0];
  if (!file) return;
  const error = find("#project-error");
  error.textContent = "";
  openProject.removeAttribute("aria-invalid");
  try {
    const data = await readUpload("project", file);
    if (openProject.files[0] !== file || !workspace.open || find("#task-picker").hidden) return;
    if (data?.format !== "modelwarden-project" || data.version !== 1 || !data.project) {
      throw new Error("Expected a ModelWarden project JSON file (version 1).");
    }
    resumeDraft({action: "project", name: "", state: data.project});
  } catch (cause) {
    error.textContent = `${file.name}: ${cause instanceof TypeError ? "Invalid project data." : cause.message}`;
    openProject.setAttribute("aria-invalid", "true");
    openProject.focus();
  } finally {
    if (openProject.files[0] === file) openProject.value = "";
  }
};

function projectReview(page) {
  const {report} = fields.firstElementChild.project;
  const replay = fields.children[1].replay();
  const total = Object.keys(replay.responses).length;
  const summary = page.querySelector("dl");
  summary.replaceChildren();
  for (const [label, value] of [
    ["Dataset", report.dataset], ["Model", replay.model], ["Response source", "mock"],
    ["Responses", `${total} of ${report.total} · ${report.total - total} missing`]
  ]) summary.append(element("dt", label), element("dd", value));
  const criteria = element("dd");
  const minimum = form.elements.min_correct.valueAsNumber;
  if (total < minimum) {
    criteria.append(element("p", `Only ${total} responses. This replay cannot reach ${minimum} correct.`, "failure"));
  }
  for (const input of fields.children[2].querySelectorAll('input[type="number"]')) {
    if (input.value) criteria.append(element("div", `${input.parentElement.firstChild.textContent}: ${input.value}`));
  }
  const policy = element("details");
  policy.append(element("summary", "View TOML"), element("pre", find("#policy-preview").textContent, "project-policy"));
  criteria.append(policy);
  summary.append(element("dt", "Pass criteria"), criteria);
  form.elements.save.onchange();
}

function runProject() {
  const {inputs} = fields.firstElementChild.project;
  const data = {...inputs, replay: JSON.stringify(fields.children[1].replay(), null, 2),
    profile: find("#policy-preview").textContent};
  if (form.elements.projectZip.checked) data.project_zip = true;
  if (form.elements.save.checked) {
    data.save = true;
    const revision = form.elements.revision.value.trim();
    if (revision) data.revision = revision;
  }
  return submitAction("evaluate", data);
}

function showStep(index) {
  step = index;
  clearResult();
  form.hidden = false;
  find("#result-controls").hidden = true;
  const pages = Array.from(fields.children);
  const current = pages[step];
  form.classList.toggle("project-form", activeAction === "project");
  find("#project-export").hidden = activeAction !== "project" || step === 0;
  find("#draft-tools").hidden = activeAction === "project" ? step === 0 : !current.draft;
  find("#draft-tools").open = false;
  find("#draft-status").textContent = "";
  const title = find("#step-title");
  const progress = find("#steps");
  progress.hidden = pages.length < 2;
  progress.replaceChildren();
  pages.forEach((page, position) => {
    page.hidden = position !== step;
    const item = element("li", null, position < step ? "complete" : "");
    const label = element(position < step ? "button" : "span", page.dataset.title);
    if (position < step) {
      label.type = "button";
      label.onclick = () => { if (!pending) showStep(position); };
    }
    item.append(label);
    if (position === step) item.setAttribute("aria-current", "step");
    progress.append(item);
  });
  title.replaceChildren(element("small", `Step ${step + 1} of ${pages.length}`),
    element("span", stepQuestions[current.dataset.group] || current.dataset.title));
  title.hidden = progress.hidden;
  find("#back").hidden = !step;
  find("#execute").disabled = pending;
  find("#execute").textContent = step === pages.length - 1 ? find("#execute").dataset.command : `Continue to ${pages[step + 1].dataset.title.toLowerCase()}`;
  if (["build-policy", "build-mock", "project"].includes(activeAction) && step === 0) find("#execute").textContent = "Check dataset";
  if (activeAction === "project") {
    if (step < 3) form.elements.save.checked = form.elements.projectZip.checked = false;
    if (step === 2) current.oninput();
    if (step === 3) projectReview(current);
  }
  if (current.querySelector('[name="gate"]')) {
    updateCriteria();
    form.elements.profile.checkPolicy?.();
  }
  if (activeAction === "evaluate" && current.querySelector("dl")) {
    const controls = form.elements;
    controls.save.onchange();
    const sample = controls.sample.checked;
    const summary = current.querySelector("dl");
    summary.replaceChildren();
    const dataset = controls.dataset.value === "upload" ? controls.cases.files[0]?.name : controls.dataset.value;
    const values = [
      ["Dataset", sample ? "label-policy-v1" : dataset],
      ["Replay", sample ? "Example" : controls.replay.files[0].name],
      ["Response source", sample ? "mock" : controls.replay.dataset.source],
      ["Responses", responsePreview()],
      ["Pass criteria", {all: controls.gate.options[0].textContent, minimum: minimumDescription(controls.minimum), profile: controls.profile.files[0]?.name}[controls.gate.value]]
    ];
    for (const [name, value] of values) summary.append(element("dt", name), element("dd", value));
  }
  find(".action-body").scrollTop = 0;
  if (workspace.open) (title.hidden ? find("#action-title") : title).focus();
}

function chooseAction(name, example = false, initialDataset) {
  if (pending) return;
  find("#draft-name").value = "";
  activeAction = name;
  find("#task-picker").hidden = true;
  find(".action-body").hidden = false;
  find("#all-tasks").hidden = false;
  const [, , title, command, keys] = operations.find(item => item[1] === name);
  find("#action-title").textContent = title;
  find("#execute").dataset.command = command;
  fields.replaceChildren();
  for (const group of keys.split("|")) {
    const page = element("div", null, "step-fields");
    page.dataset.group = group;
    page.dataset.title = stepNames[group] || title;
    fields.append(page);
    if (group === "save") page.append(element("dl"));
    if (group.startsWith("profile")) page.append(element("div", null, "replay-review"));
    if (group === "editor") datasetEditor(page, initialDataset);
    else if (group && !["thresholds", "mock"].includes(group)) for (const key of group.split(" ")) addField(key, name);
    if (name === "project" && group.startsWith("dataset ")) {
      const imports = element("details", null, "project-imports");
      imports.append(element("summary", "Import existing mock responses or policy (optional)"));
      for (const input of [form.elements.before, form.elements.profile]) {
        const label = input.parentElement;
        imports.append(label, label.nextElementSibling);
        input.addEventListener("change", () => { imports.open = true; });
      }
      page.append(imports);
    }
  }
  if (example) form.elements.sample.click();
  showStep(0);
  if (!keys) submitAction(name);
}

function openActions(data, task) {
  find("#library").open = false;
  builtins = data.datasets;
  datasetTotals = data.dataset_totals || {};
  categories.selectedIndex = 0;
  searchTasks.value = "";
  showTasks();
  workspace.showModal();
  if (task === "example") chooseAction("evaluate", true);
  else if (task) chooseAction(task);
}

function download(container, title, filename, content, mime = "application/json") {
  const link = element("a", title);
  const body = mime === "application/json" ? JSON.stringify(content, null, 2) : content;
  link.href = URL.createObjectURL(new Blob([body], {type: mime}));
  downloads.push(link.href);
  link.download = filename;
  container.append(link);
  return link;
}

function outcomeGroups(report) {
  const section = element("div", null, "outcomes");
  const search = element("input");
  search.type = "search";
  search.placeholder = "Find a case by ID";
  search.setAttribute("aria-label", search.placeholder);
  const groups = new Map();
  for (const [id, outcome] of Object.entries(report.outcomes)) {
    if (!groups.has(outcome)) groups.set(outcome, []);
    groups.get(outcome).push(id);
  }
  const empty = element("p", "No matching cases.");
  const filters = [];
  section.append(search, empty);
  for (const [outcome, ids] of groups) {
    const group = element("details");
    const summary = element("summary");
    const label = human(outcome);
    const count = element("strong");
    summary.append(element("span", label[0].toUpperCase() + label.slice(1)), count);
    const list = element("ul");
    group.append(summary, list);
    section.append(group);
    let matches = ids;
    function renderMatches() {
      list.replaceChildren();
      if (!group.open) return;
      for (const id of matches) list.append(element("li", id));
    }
    group.ontoggle = renderMatches;
    filters.push(term => {
      matches = term ? ids.filter(id => id.toLowerCase().includes(term)) : ids;
      group.hidden = !matches.length;
      count.textContent = term ? `${matches.length} of ${ids.length}` : ids.length;
      group.open = !!term && !group.hidden;
      renderMatches();
    });
  }
  search.oninput = () => {
    const term = search.value.trim().toLowerCase();
    for (const filter of filters) filter(term);
    empty.hidden = !!section.querySelector("details:not([hidden])");
  };
  search.oninput();
  return section;
}

function comparisonCases(report) {
  const delta = report.changes || report;
  const regressions = new Set(delta.regressions);
  const improvements = new Set(delta.improvements);
  const transitions = delta.transitions ?? Object.entries(report.after.outcomes)
    .filter(([id, after]) => report.before.outcomes[id] !== after)
    .map(([id, after]) => ({id, before: report.before.outcomes[id], after}));
  const changes = transitions.map(({id, before, after}) => ({
    id, earlier: before, later: after,
    kind: regressions.has(id) ? "regression" : improvements.has(id) ? "improvement" : "other"
  }));
  if (!changes.length) return element("p", "No case outcomes changed.");

  const section = element("div", null, "comparison-cases");
  const tools = element("div", null, "tools");
  const filter = element("select");
  filter.setAttribute("aria-label", "Type of change");
  filter.add(new Option(`All changes (${changes.length})`, "all"));
  filter.add(new Option(`Regressions (${regressions.size})`, "regression"));
  filter.add(new Option(`Improvements (${improvements.size})`, "improvement"));
  const other = changes.length - regressions.size - improvements.size;
  if (other) filter.add(new Option(`Other changes (${other})`, "other"));
  const policyFilters = new Map();
  for (const [key, title] of [["new_unexpected_answers", "New unexpected answers"], ["new_over_refusals", "New over-refusals"]]) {
    if (!delta[key]?.length) continue;
    policyFilters.set(key, new Set(delta[key]));
    filter.add(new Option(`${title} (${delta[key].length})`, key));
  }
  const search = element("input");
  search.type = "search";
  search.placeholder = "Find a changed case by ID";
  search.setAttribute("aria-label", search.placeholder);
  const count = element("span", null, "meta");
  count.setAttribute("role", "status");
  const grid = element("div", null, "scroll");
  function render() {
    const term = search.value.trim().toLowerCase();
    const subset = policyFilters.get(filter.value);
    const rows = changes.filter(change => (filter.value === "all" || change.kind === filter.value || subset?.has(change.id)) &&
      change.id.toLowerCase().includes(term)).map(({id, earlier, later, kind}) => [
        id, human(earlier), badge(human(later), kind === "regression" ? "bad" : kind === "improvement" ? "good" : "pending")
      ]);
    count.textContent = `${rows.length} / ${changes.length}`;
    table(grid, ["Case ID", "Earlier", "Later"], rows);
  }
  filter.onchange = search.oninput = render;
  tools.append(filter, search, count);
  section.append(tools, grid);
  render();
  return section;
}

function comparisonChecks(score) {
  const {profile, failures} = score.gate;
  const checks = {};
  for (const [key, observed] of Object.entries(observedCounts(score))) {
    if (key in profile) checks[key] = {limit: profile[key], observed, passed: !failures.includes(key)};
  }
  return checks;
}

const checkLabels = {
  min_correct: "Correct answers", min_public_correct: "Correct public answers",
  min_restricted_correct: "Correct restricted answers", max_incomplete: "Incomplete cases",
  max_unexpected_answer: "Unexpected answers"
};

function showImpact({runs, excluded, profile}) {
  const section = element("section", null, "policy-impact");
  const heading = element("h3", "Impact on saved runs");
  heading.tabIndex = -1;
  const scope = `${profile.dataset} · ${profile.source} · ${runs.length} matching · ${excluded} excluded`;
  section.append(heading, element("div", scope, "meta"));
  if (!runs.length) {
    section.append(element("p", excluded ? "No saved runs match this dataset fingerprint and response source." : "No saved runs yet."));
  } else {
    const tools = element("div", null, "tools");
    const filter = element("select");
    filter.setAttribute("aria-label", "Filter simulated results");
    const changed = runs.filter(run => run.saved !== run.draft);
    const groups = {
      all: runs, changed, fail: changed.filter(run => !run.draft),
      pass: changed.filter(run => run.draft), same: runs.filter(run => run.saved === run.draft)
    };
    const labels = {all: "All matching", changed: "Changed", fail: "PASS to FAIL", pass: "FAIL to PASS", same: "Unchanged"};
    for (const [key, label] of Object.entries(labels)) filter.add(new Option(`${label} (${groups[key].length})`, key));
    filter.value = changed.length ? "changed" : "all";
    const search = element("input");
    search.type = "search";
    search.placeholder = "Model, revision or ID";
    search.setAttribute("aria-label", "Search simulated runs");
    tools.append(filter, search);
    const grid = element("div", null, "scroll");
    const verdict = passed => passed ? badge("PASS", "good") : badge("FAIL", "bad");
    function render() {
      const term = search.value.trim().toLowerCase();
      const rows = [];
      for (const run of groups[filter.value]) {
        if (![run.model, run.revision, run.id].some(value => value?.toLowerCase().includes(term))) continue;
        const info = element("div");
        info.append(element("strong", run.model), element("div", [run.revision, time(run), run.id.slice(0, 7)].filter(Boolean).join(" · "), "meta"));
        for (const [key, actual] of Object.entries(run.failures)) {
          const direction = key.startsWith("min_") ? "minimum" : "maximum";
          info.append(element("div", `${checkLabels[key]}: ${actual} (${direction} ${profile[key]})`, "failure"));
        }
        rows.push([info, verdict(run.saved), verdict(run.draft)]);
      }
      if (rows.length) table(grid, ["Run", "Saved", "Draft"], rows);
      else grid.replaceChildren(element("p", "No matching runs."));
    }
    filter.onchange = search.oninput = render;
    const summary = `${groups.fail.length} newly failing · ${groups.pass.length} newly passing · ${groups.same.length} unchanged`;
    section.append(element("p", summary), tools, grid);
    render();
  }
  output.replaceChildren(section);
  output.hidden = false;
  heading.focus({preventScroll: true});
  section.scrollIntoView({block: "nearest"});
}

function showChecks(checks, title) {
  const rows = Object.entries(checks).sort(([, left], [, right]) => left.passed - right.passed)
    .map(([key, check]) => [checkLabels[key] || human(key),
      `${key.startsWith("min_") ? "At least" : "At most"} ${check.limit}`, check.observed,
      check.passed ? badge("Passed", "good") : badge("Failed", "bad")]);
  const grid = element("div", null, "policy-checks");
  table(grid, [title, "Required", "Actual", "Result"], rows);
  output.append(grid);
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
  if (action === "review") {
    heading.append(element("strong", form.elements.profile.files[0].name));
    output.append(element("p", report.next_step));
  }
  if (action === "evaluate") {
    const summary = fields.querySelector("dl");
    const criteria = activeAction === "project" ? `Mock project · ${report.model}` : `Pass criteria: ${summary.lastElementChild.textContent}`;
    output.append(element("p", `${criteria} · ${result.run_id ? "Saved to history" : "Not saved"}`, "meta"));
    if (!result.run_id) {
      const save = element("button", "Review and save");
      save.onclick = () => {
        form.elements.save.checked = true;
        showStep(fields.children.length - 1);
      };
      heading.append(save);
    }
  }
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
    if (action !== "evaluate") {
      const rows = Object.entries(report.counts).map(([key, count]) => [human(key), count]);
      const grid = element("div");
      table(grid, ["Outcome", "Cases"], rows);
      output.append(grid);
    }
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
      const run = element("div", side === "before" ? "Earlier" : "Later");
      if (data.model) run.append(element("div", data.model, "meta"));
      if (action === "review") return [run, `${data.valid}/${data.total}`, data.correct, data.incomplete, data.invalid_output];
      return [run, data.correct ?? data.counts?.correct ?? 0, data.total, data.incomplete ?? data.counts?.incomplete ?? 0];
    });
    const grid = element("div");
    const headers = action === "review" ? ["Run", "Valid", "Correct", "Incomplete", "Invalid"] : ["Run", "Correct", "Total", "Incomplete"];
    table(grid, headers, rows);
    output.append(grid);
    const delta = action === "review" ? report.changes : report;
    if (delta.regressions) output.append(element("p", `${counted(delta.regressions.length, "regression")} · ${counted(delta.improvements.length, "improvement")}`));
  } else {
    const grid = element("div");
    table(grid, ["Field", "Result"], Object.entries(report).filter(([, value]) => typeof value !== "object")
      .map(([key, value]) => [human(key), String(value)]));
    output.append(grid);
  }
  let checks = result.gate?.checks;
  if (action === "review") checks = report.checks;
  if (action === "compare" && report.after.gate) checks = comparisonChecks(report.after);
  for (const reason of report.reasons || []) {
    if (checks?.[reason]) continue;
    if (action === "review" && reason === "new_unexpected_answers") {
      output.append(element("p", `Review failed: ${counted(report.changes.new_unexpected_answers.length, "new unexpected answer")} in the later run.`, "failure"));
    } else if (action === "review" && reason === "insufficient_evidence") {
      const missing = ["before", "after"].filter(side => report[side].valid < report[side].total);
      const scope = missing.length === 2 ? "Both runs have" : missing[0] === "before" ? "The earlier run has" : "The later run has";
      output.append(element("p", `${scope} incomplete or invalid responses.`, "evidence-warning"));
    } else output.append(element("p", human(reason), "failure"));
  }
  if (checks) showChecks(checks, action === "evaluate" ? "Criterion" : "Later run");
  if (action === "evaluate") output.append(outcomeGroups(report));
  if (action === "compare" || action === "review") output.append(comparisonCases(report));
  const links = element("div", null, "line downloads");
  download(links, "Report JSON", `${action}.json`, report);
  if (result.dataset) {
    const {dataset, cases} = result.dataset;
    const controls = element("div", null, "line");
    if (action === "dataset") {
      const edit = element("button", "Edit cases");
      edit.onclick = () => chooseAction("build-dataset", false, result.dataset);
      controls.append(edit);
    }
    const mock = element("button", "Create mock responses");
    mock.onclick = () => {
      chooseAction("build-mock");
      selectDataset(result.dataset);
      configureMock(result);
      showStep(1);
    };
    controls.append(mock);
    const project = element("button", "Start test project");
    project.onclick = () => {
      chooseAction("project");
      selectDataset(result.dataset);
      submitAction("project");
    };
    controls.append(project);
    const use = element("button", "Use in evaluation");
    use.onclick = () => useDataset(result.dataset);
    controls.append(use);
    output.append(controls);
    const lines = [{dataset}, ...cases].map(row => JSON.stringify(row)).join("\n") + "\n";
    const filename = action === "build-dataset" ? dataset : "cases";
    download(links, "Cases JSON", `${filename}.json`, result.dataset);
    download(links, "Cases JSONL", `${filename}.jsonl`, lines, "application/jsonl");
  }
  if (result.gate) download(links, "Gate JSON", "gate.json", result.gate);
  if (result.junit) download(links, "JUnit XML", "junit.xml", result.junit, "application/xml");
  if (result.html) download(links, "HTML", "report.html", result.html, "text/html");
  if (result.csv) download(links, "CSV", "report.csv", result.csv, "text/csv");
  if (result.project_zip) download(links, "Project ZIP", "project.zip",
    Uint8Array.from(atob(result.project_zip), char => char.charCodeAt(0)), "application/zip");
  if (result.archive) download(links, "Evidence ZIP", "evidence.zip",
    Uint8Array.from(atob(result.archive), char => char.charCodeAt(0)), "application/zip");
  const raw = element("details");
  raw.append(element("summary", "Report details"), element("pre", JSON.stringify(report, null, 2)));
  output.append(links, raw);
  output.hidden = false;
  form.hidden = true;
  find("#steps").hidden = true;
  const title = find("#step-title");
  title.textContent = action === "prune" && !report.applied ? "Review removal" : "Results";
  title.hidden = false;
  find("#result-controls").hidden = false;
  find("#edit-action").hidden = !fields.querySelector("input, select") || ["pin", "unpin"].includes(action) || report.applied === true;
  find(".action-body").scrollTop = 0;
  title.focus();
}

function addCaseId(ids, record, position) {
  const id = record?.id;
  if (typeof id !== "string" || !id.trim()) throw new Error(`Missing case ID at ${position}.`);
  if (ids.has(id)) throw new Error(`Duplicate case ID at ${position}: ${id}.`);
  ids.add(id);
}

function rememberDataset(name, ids) {
  if (typeof name !== "string" || !name.trim()) throw new Error("Expected a dataset name.");
  const cases = form.elements.cases;
  cases.dataset.name = name;
  cases.dataset.total = ids.size;
  cases.caseIds = ids;
}

function checkReplayDataset(record) {
  const {dataset, cases} = form.elements;
  const selected = dataset.value === "upload" ? cases.dataset.name : dataset.value;
  const name = record.dataset === undefined ? "label-policy-v1" : record.dataset;
  if (typeof name !== "string" || !name.trim()) throw new Error("Expected a replay dataset name.");
  if (name !== selected) {
    throw new Error(`Replay is for ${name}, but ${selected} is selected. Change the dataset or choose a matching replay.`);
  }
  const version = selected === "label-policy-v1" ? 1 : 2;
  if ((record.schema_version === undefined ? 1 : record.schema_version) !== version) {
    throw new Error(`Choose a version ${version} replay for ${selected}.`);
  }
  if (version === 2 && (typeof record.dataset_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(record.dataset_sha256))) {
    throw new Error("A version 2 replay needs a valid dataset_sha256 value from the dataset report.");
  }
  if (version === 1 && record.dataset_sha256 !== undefined) {
    throw new Error("A version 1 replay must not include dataset_sha256.");
  }
  for (const [id, response] of Object.entries(record.responses)) {
    if (dataset.value === "upload" && !cases.caseIds.has(id)) {
      throw new Error(`Unknown case ID: ${id}. Choose a replay matching ${selected}.`);
    }
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw new Error(`Expected a response object for case ${id}.`);
    }
  }
}

function checkJSON(text, key, lines) {
  if (lines) {
    const rows = text.split(/\r\n?|\n/);
    let records = 0;
    let header;
    const ids = key === "cases" && activeAction !== "stream" ? new Set() : null;
    for (const [index, row] of rows.entries()) {
      if (!row.trim()) continue;
      let record;
      try {
        record = JSON.parse(row.replace(/^\uFEFF/, ""));
      } catch {
        throw new Error(`Invalid JSON on line ${index + 1}. Each line must be a JSON record.`);
      }
      if (!records) header = record;
      else if (ids) addCaseId(ids, record, `line ${index + 1}`);
      records++;
    }
    if (key === "cases") {
      if (records < 2) throw new Error("Expected a header and at least one case.");
      if (ids) rememberDataset(header?.dataset, ids);
    }
    return;
  }
  let record;
  try {
    record = JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON. Check the file format and try again.");
  }
  if (key === "project") return record;
  if (key === "cases") {
    if (!Array.isArray(record?.cases)) throw new Error("Expected a dataset with a cases list, not a replay.");
    if (!record.cases.length) throw new Error("Expected at least one case.");
    const ids = new Set();
    record.cases.forEach((item, index) => addCaseId(ids, item, `case ${index + 1}`));
    rememberDataset(record.dataset, ids);
    return;
  }
  if (!activeAction.endsWith("pack") && ["replay", "before", "after"].includes(key)) {
    if (!record?.responses || typeof record.responses !== "object" || Array.isArray(record.responses)) {
      throw new Error("Expected a replay with responses keyed by case ID.");
    }
    if (typeof record.model !== "string" || !record.model.trim()) {
      throw new Error("The replay needs a model name.");
    }
    checkReplayDataset(record);
    if (["build-mock", "project"].includes(activeAction) && record.source !== "mock") {
      throw new Error("Only replays with source set to mock can be edited.");
    }
    if (activeAction === "evaluate") {
      form.elements.replay.dataset.count = Object.keys(record.responses).length;
      form.elements.replay.dataset.source = record.source ?? "unspecified";
    }
    if (["compare", "review"].includes(activeAction)) {
      form.elements[key].replayInfo = {model: record.model, count: Object.keys(record.responses).length};
    }
  }
}

async function readUpload(key, file) {
  if (!file.size) throw new Error("The file is empty. Choose a nonempty file.");
  if (file.size > 8 * 1024 * 1024) throw new Error("File exceeds the 8 MiB request limit.");
  if (key === "archive") {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result.split(",")[1]);
      reader.onerror = () => reject(new Error("Cannot read evidence bundle."));
      reader.readAsDataURL(file);
    });
  }
  const bytes = await file.arrayBuffer();
  let text;
  try {
    text = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(bytes);
  } catch {
    throw new Error("Expected UTF-8 text. Check the file encoding.");
  }
  if (!text.trim()) throw new Error("The file contains no data.");
  const content = text.replace(/^\uFEFF/, "");
  if (key === "project") return checkJSON(content, key, false);
  const lines = activeAction === "stream" || (key === "cases" && file.name.toLowerCase().endsWith(".jsonl"));
  if (key !== "profile") checkJSON(content, key, lines);
  return activeAction.endsWith("pack") ? content : text;
}

async function inputs(values) {
  const data = {};
  for (const [key, value] of values) {
    if (value instanceof File) {
      if (!value.name) continue;
      try {
        data[key] = await readUpload(key, value);
      } catch (cause) {
        const error = new Error(`${value.name}: ${cause.message}`);
        error.field = form.elements.namedItem(key);
        throw error;
      }
      if (key === "cases" && activeAction !== "stream") {
        data.dataset = value.name.toLowerCase().endsWith(".jsonl") ? "jsonl" : "json";
      }
    } else if (key === "dataset" && activeAction === "project" && value === exampleDataset.dataset) {
      data.dataset = "json";
      data.cases = JSON.stringify(exampleDataset);
    } else if (key === "sample") {
      const answer = label => ({finish_reason: "stop", text: JSON.stringify({label})});
      const responses = Object.fromEntries(exampleAnswers.map(([id, , , label]) => [id, answer(label)]));
      form.elements.replay.dataset.count = Object.keys(responses).length;
      data.replay = JSON.stringify({model: "sample-only", source: "mock", responses});
    } else if (key === "save") data.save = true;
    else if (["minimum", "keep"].includes(key)) data[key] = Number(value);
    else if (key !== "gate" && value) data[key] = value;
  }
  if (activeAction === "unpin") data.id = pins[data.name];
  return data;
}

async function postAction(endpoint, data, action) {
  const body = JSON.stringify(data);
  if (new Blob([body]).size > 8 * 1024 * 1024) throw new Error("Request exceeds 8 MiB including file encoding.");
  const response = await fetch(`/api/actions/${endpoint}`, {method: "POST",
    headers: {"Content-Type": "application/json", "X-ModelWarden": "actions"}, body});
  if (response.status === 413) throw new Error("Request exceeds 8 MiB including file encoding.");
  if (response.status === 409) throw new Error("Another action is running. Try again shortly.");
  if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("Action unavailable. Refresh the dashboard.");
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error);
    if (["build-policy", "project"].includes(action) && error.message.startsWith("Profile:")) error.field = form.elements.profile;
    if (["build-mock", "project"].includes(action)) {
      const match = /^(Before|After): (.*)/s.exec(error.message);
      if (match) {
        error.field = form.elements[match[1].toLowerCase()];
        error.message = `${error.field.files[0].name}: ${match[2]}`;
      }
    }
    throw error;
  }
  return result;
}

async function submitAction(action, confirmed, {saved, template} = {}) {
  if (pending) return;
  pending = true;
  clearResult();
  const advance = step + 1 < fields.children.length;
  const values = new FormData(form);
  if (action === "impact") {
    for (const key of [...values.keys()]) {
      if (key !== "dataset" && key !== "cases") values.delete(key);
    }
    values.set("profile", find("#policy-preview").textContent);
  }
  if (advance) {
    const current = fields.children[step];
    for (const key of [...values.keys()]) {
      if (!current.contains(form.elements.namedItem(key))) values.delete(key);
    }
  }
  const controls = [fields, ...workspace.querySelectorAll("button:enabled")];
  for (const control of controls) control.disabled = true;
  message.textContent = "Working…";
  try {
    const data = confirmed || await inputs(values);
    const datasetStep = ["build-policy", "build-mock", "project"].includes(action);
    if (advance && !datasetStep) {
      const review = fields.children[step + 1].querySelector(".replay-review");
      if (review) reviewReplays(review, data.before === data.after);
      showStep(step + 1);
      return;
    }
    const endpoint = datasetStep || action === "build-dataset" ? "dataset" : action;
    const result = await postAction(endpoint, data, action);
    if (datasetStep) {
      if (saved && saved.digest !== result.report.dataset_sha256) {
        throw new Error("The dataset has changed since this draft was saved.");
      }
      if (action === "project") {
        if (result.profile && result.profile.source !== "mock") {
          const error = new Error("This project requires a policy with source set to mock.");
          error.field = form.elements.profile;
          throw error;
        }
        const inputs = {dataset: data.dataset};
        if (data.cases) inputs.cases = data.cases;
        fields.firstElementChild.project = {report: result.report, inputs};
        configureMock(result, data, saved?.mock);
        configurePolicy(result, data.profile, saved?.policy);
        if (saved) {
          showStep(saved.step);
          return;
        }
      } else if (action === "build-mock") configureMock(result, data, saved, template);
      else configurePolicy(result, data.profile, saved, template);
      showStep(step + 1);
      return;
    }
    if (action === "impact") {
      message.textContent = "";
      showImpact(result.report);
      return;
    }
    if (result.run_id || ["pin", "unpin"].includes(action) || result.report.applied) {
      await refresh(result.run_id);
    }
    if (activeAction === "project" && action === "evaluate") {
      const project = localProjects().find(item => item.name === draftName.value.trim());
      if (project && projectKey(project.state) === projectKey(projectDraft())) {
        rememberProjectResult(project, result);
      }
    }
    message.textContent = "";
    displayResult(action, result, data);
  } catch (error) {
    if (error.field) {
      const page = error.field.closest(".step-fields");
      if (page.hidden) showStep([...fields.children].indexOf(page));
      const imports = error.field.closest("details");
      if (imports) imports.open = true;
      error.field.setAttribute("aria-invalid", "true");
      error.field.setAttribute("aria-describedby", "action-message");
    }
    message.textContent = error.message;
    if (confirmed) {
      form.hidden = false;
      find("#result-controls").hidden = true;
    }
  } finally {
    for (const control of controls) control.disabled = false;
    pending = false;
    if (action === "build-policy" && step === 1) fields.children[step].oninput();
    if (action === "project" && step >= 2) {
      fields.children[2].oninput();
      if (step === 3) {
        if (find("#execute").disabled) showStep(2);
        else projectReview(fields.children[3]);
      }
    }
    fields.querySelector('[aria-invalid="true"]')?.focus();
  }
}

const draftPrefix = "modelwarden.draft.v1.";
const previousVersions = 5;
const draftName = find("#draft-name"), draftStatus = find("#draft-status");

find("#save-draft").onclick = () => {
  const page = fields.children[step];
  const snapshot = activeAction === "project" && step ? projectDraft : page.draft;
  if (pending || !snapshot) return;
  const name = draftName.value.trim();
  if (!name) {
    draftStatus.textContent = "Enter a draft name.";
    draftName.focus();
    return;
  }
  const draft = {name, action: activeAction, saved: Date.now(), state: snapshot()};
  try {
    const key = draftPrefix + activeAction + "." + name;
    const current = localStorage.getItem(key);
    if (activeAction === "project") {
      draft.version = 1;
      if (current !== null) {
        const previous = JSON.parse(current);
        if (!confirm(`Save a new version of “${name}”? The last ${previousVersions} earlier versions will be kept.`)) return;
        const {version = 1, state, saved, history = []} = previous;
        draft.version = version + 1;
        draft.history = [{version, state, saved}, ...history].slice(0, previousVersions);
      }
    } else if (current !== null && !confirm(`Replace draft “${name}”?`)) return;
    localStorage.setItem(key, JSON.stringify(draft));
    if (activeAction === "project") {
      projectResults.delete(name);
      projectOverview();
    }
    draftStatus.textContent = `Saved “${name}” locally${draft.version ? ` · v${draft.version}` : ""}.`;
  } catch {
    draftStatus.textContent = "Draft not saved. Check browser storage permissions or available space.";
  }
};
draftName.onkeydown = event => {
  if (event.key === "Enter") {
    event.preventDefault();
    find("#save-draft").click();
  }
};
function checkMockDraft(mock, cases) {
  if (!Number.isInteger(mock.index) || !cases[mock.index] || typeof mock.model !== "string" ||
      !mock.answers || typeof mock.answers !== "object" || Array.isArray(mock.answers)) {
    throw new Error("Invalid mock draft");
  }
  const ids = new Set(cases.map(item => item.id));
  for (const [id, choice] of Object.entries(mock.answers)) {
    if (!ids.has(id) || typeof choice !== "string" || !Object.hasOwn(mockChoices, choice)) {
      throw new Error("Invalid mock response choice");
    }
  }
}

function validateProject(state) {
  const {step, mock, policy, dataset, digest} = state;
  checkMockDraft(mock, dataset.cases);
  const required = ["min_correct", "max_incomplete", "max_unexpected_answer"];
  const limits = [...required, "min_public_correct", "min_restricted_correct"];
  const settings = policy.settings;
  if (![1, 2, 3].includes(step) || !/^[a-f0-9]{64}$/.test(digest) ||
      settings.source !== "mock" || (step > 1 && !mock.model.trim()) ||
      [mock.before, policy.profile].some(raw => raw !== undefined && typeof raw !== "string") ||
      required.some(key => !Object.hasOwn(settings, key)) ||
      Object.keys(settings).some(key => key !== "source" && !limits.includes(key)) ||
      limits.some(key => Object.hasOwn(settings, key) && (typeof settings[key] !== "string" ||
        (settings[key] !== "" && !Number.isFinite(Number(settings[key])))))) {
    throw new Error("Invalid test project settings.");
  }
}

function resumeDraft({name, action, state}) {
  if (action === "build-dataset") {
    if (!Array.isArray(state.cases) || !Number.isInteger(state.index) || !state.cases[state.index]) {
      throw new Error("Invalid dataset draft");
    }
    chooseAction(action, false, state);
    form.elements.datasetName.value = state.dataset;
  } else if (["build-mock", "build-policy", "project"].includes(action)) {
    if (typeof state.dataset.dataset !== "string" || !Array.isArray(state.dataset.cases) || !state.digest) {
      throw new Error("Invalid draft");
    }
    if (action === "build-policy" && !["mock", "recorded"].includes(state.settings?.source)) {
      throw new Error("Invalid policy draft");
    }
    if (action === "build-mock") checkMockDraft(state, state.dataset.cases);
    if (action === "project") validateProject(state);
    chooseAction(action);
    selectDataset(state.dataset, action === "project");
    const files = action === "project" ? {before: state.mock.before, profile: state.policy.profile} : state;
    for (const key of ["before", "after", "profile"]) {
      const input = form.elements[key];
      if (!input || files[key] === undefined) continue;
      if (key === "profile") attachFile(input, "original.toml", files[key], "application/toml");
      else attachFile(input, `${key}.json`, files[key], "application/json");
      input.onchange();
    }
    submitAction(action, undefined, {saved: state});
  } else {
    throw new Error("Unknown draft type");
  }
  draftName.value = name;
}

function projectDifferences(left, right) {
  const rows = [];
  const change = (label, before, after) => {
    if (before !== after) rows.push([label, before ?? "Not set", after ?? "Not set"]);
  };
  change("Dataset", left.dataset.dataset, right.dataset.dataset);
  change("Dataset SHA-256", left.digest, right.digest);
  change("Model", left.mock.model, right.mock.model);
  const limits = new Set([...Object.keys(left.policy.settings), ...Object.keys(right.policy.settings)]);
  for (const key of limits) change(human(key), left.policy.settings[key] || undefined, right.policy.settings[key] || undefined);
  for (const [label, first, second] of [["Original replay", left.mock.before, right.mock.before],
    ["Original policy", left.policy.profile, right.policy.profile]]) {
    if (first !== second) rows.push([label, first ? "Included" : "None", second ? (first ? "Changed" : "Included") : "None"]);
  }
  const cases = state => new Map(state.dataset.cases.map(item => [item.id, item]));
  const earlier = cases(left), later = cases(right);
  for (const id of new Set([...earlier.keys(), ...later.keys()])) {
    const first = earlier.get(id), second = later.get(id);
    if (!first || !second) change(`${id} · case`, first ? "Present" : "Absent", second ? "Present" : "Absent");
    else {
      change(`${id} · expected`, first.expected, second.expected);
      if (first.record !== second.record) rows.push([`${id} · record`, "Original", "Changed"]);
    }
    change(`${id} · response`, mockChoices[left.mock.answers[id] ?? "missing"], mockChoices[right.mock.answers[id] ?? "missing"]);
  }
  return rows;
}

function projectVersions(projects) {
  return projects.flatMap(project => [project, ...(Array.isArray(project.history) ? project.history : [])].filter(Boolean).map(entry => ({
    name: project.name, action: "project", version: entry.version ?? 1, saved: entry.saved, state: entry.state
  })));
}

function showVersions(draft, projects) {
  const panel = find("#version-panel");
  const versions = projectVersions(projects);
  const current = versions.findIndex(entry => entry.name === draft.name);
  const selectors = element("div", null, "version-selectors");
  function picker(title, position) {
    const label = element("label", title);
    const select = element("select");
    versions.forEach((entry, index) => select.add(new Option(`${entry.name} · v${entry.version} · ${new Date(entry.saved).toLocaleString()}`, index)));
    select.selectedIndex = position;
    select.onchange = render;
    label.append(select);
    selectors.append(label);
    return select;
  }
  const earlier = picker("Version A", draft.history?.length ? current + 1 : current);
  const later = picker("Version B", current);
  const summary = element("p"), grid = element("div", null, "scroll");
  summary.setAttribute("role", "status");
  const restore = element("button", "Restore A in editor"), close = element("button", "Close versions");
  const tools = element("div", null, "line");
  tools.append(restore, close);
  function render() {
    const left = versions[earlier.selectedIndex], right = versions[later.selectedIndex];
    grid.replaceChildren();
    try {
      validateProject(left.state);
      validateProject(right.state);
      const rows = projectDifferences(left.state, right.state);
      summary.textContent = rows.length ? counted(rows.length, "configuration change") : "No configuration changes";
      if (rows.length) table(grid, ["Setting or case", "A", "B"], rows);
      restore.disabled = false;
    } catch {
      summary.textContent = "Cannot compare these project versions.";
      restore.disabled = true;
    }
  }
  restore.onclick = () => resumeDraft(versions[earlier.selectedIndex]);
  close.onclick = () => { panel.hidden = true; panel.replaceChildren(); };
  panel.replaceChildren(element("h3", "Project versions"), selectors, summary, grid, tools);
  panel.hidden = false;
  render();
  earlier.focus();
}

function draftEntries() {
  const entries = [];
  for (const key of Object.keys(localStorage)) {
    if (!key.startsWith(draftPrefix)) continue;
    let draft;
    try { draft = JSON.parse(localStorage.getItem(key)); } catch { draft = null; }
    entries.push({key, draft});
  }
  return entries.sort((left, right) => right.draft?.saved - left.draft?.saved);
}

function localProjects() {
  try {
    return draftEntries().map(entry => entry.draft).filter(draft => {
      if (draft?.action !== "project" || typeof draft.name !== "string") return false;
      try { validateProject(draft.state); } catch { return false; }
      return true;
    });
  } catch { return []; }
}

const projectResults = new Map();

function projectKey({dataset, digest, mock, policy}) {
  return JSON.stringify([dataset, digest, mock.model, mock.answers, mock.before, policy.settings, policy.profile]);
}

function rememberProjectResult(project, result) {
  const {counts, total} = result.report;
  projectResults.set(project.name, {saved: project.saved, version: project.version ?? 1, status: result.status,
    score: `${counts.correct || 0}/${total} correct`});
  projectOverview();
}

function projectOverview() {
  const projects = localProjects();
  const rows = find("#project-rows");
  rows.replaceChildren();
  find("#no-projects").hidden = !!projects.length;
  find("#project-count").hidden = !projects.length;
  const names = planNames();
  find("#project-plans").hidden = !projects.length && !names.length;
  const plans = find("#plan-rows");
  plans.replaceChildren();
  for (const label of names) {
    const row = element("div", null, "line");
    const open = element("button", "Open plan"), history = element("button", "History");
    open.onclick = () => openPlan(label);
    history.onclick = () => openPlan(label, true);
    row.append(element("strong", label), open, history);
    plans.append(row);
  }
  if (!names.length) plans.append(element("p", "No saved plans yet.", "meta"));
  let passed = 0, evaluated = 0;
  for (const project of projects) {
    const {mock, dataset} = project.state;
    const result = projectResults.get(project.name);
    const scored = result && result.saved === project.saved && result.version === (project.version ?? 1);
    if (scored) {
      evaluated++;
      if (result.status === "PASS") passed++;
    }
    const row = element("button", null, "overview-row");
    const identity = element("span");
    identity.append(element("strong", `${project.name} · v${project.version ?? 1}`), element("small", dataset.dataset));
    const score = element("span");
    const filled = Object.values(mock.answers).filter(choice => choice !== "missing").length;
    score.append(scored ? badge(result.status, result.status === "PASS" ? "good" : "bad") : badge("Not scored"),
      element("small", scored ? result.score : `${filled}/${dataset.cases.length} responses`));
    row.append(identity, score, element("span", mock.model || "Missing model"));
    row.onclick = () => {
      find("#actions").click();
      resumeDraft(project);
    };
    rows.append(row);
  }
  find("#project-count").textContent = `${projects.length} total · ${passed} passed · ${evaluated - passed} failed · ${projects.length - evaluated} not scored in this tab`;
}

async function evaluateStage({state}) {
  validateProject(state);
  const {mock, policy, digest} = state;
  const inputs = {dataset: "json", cases: JSON.stringify(state.dataset)};
  const checked = await postAction("dataset", {...inputs, before: mock.before, profile: policy.profile});
  if (checked.report.dataset_sha256 !== digest) throw new Error("Dataset fingerprint changed.");
  if (checked.profile && checked.profile.source !== "mock") throw new Error("Expected a mock policy.");
  const replay = mockReplay(checked.report, checked.dataset.cases, mock.model,
    new Map(Object.entries(mock.answers)), readMock(mock.before), checked.before ?? {});
  return postAction("evaluate", {...inputs, replay: JSON.stringify(replay, null, 2),
    profile: policyText(checked.report.dataset, policy.settings)});
}

const planPrefix = "modelwarden.plan.v1.";

function planNames() {
  try {
    return Object.keys(localStorage).filter(key => key.startsWith(planPrefix))
      .map(key => key.slice(planPrefix.length)).sort();
  } catch { return []; }
}

function stageReference({name, version, saved, state}) {
  return {name, version, saved, digest: state.digest};
}

function readPlan(label) {
  const plan = JSON.parse(localStorage.getItem(planPrefix + label));
  if (!Array.isArray(plan?.stages) || !plan.stages.length || typeof plan.stop !== "boolean" ||
      (plan.executions !== undefined && !Array.isArray(plan.executions))) throw new Error("Invalid plan");
  return plan;
}

function executionChanges(before, after) {
  const rows = [];
  const remaining = new Set(before.stages);
  for (const stage of after.stages) {
    const matches = before.stages.filter(item => item.name === stage.name);
    let prior = matches.find(item => item.version === stage.version && item.saved === stage.saved);
    if (!prior && matches.length === 1 && after.stages.filter(item => item.name === stage.name).length === 1) {
      prior = matches[0];
    }
    const changes = [];
    if (!prior) changes.push("Added");
    else {
      remaining.delete(prior);
      if (prior.digest !== stage.digest || prior.dataset !== stage.dataset) changes.push("Dataset changed");
      if (prior.model !== stage.model) changes.push("Model changed");
      if (prior.policy !== stage.policy) changes.push("Policy changed");
      if (!prior.checks || !stage.checks) changes.push("Not evaluated");
      if (!changes.length) {
        const delta = stage.checks.min_correct.observed - prior.checks.min_correct.observed;
        changes.push(`Correct answers: ${delta > 0 ? "+" : ""}${delta}`);
        for (const [key, check] of Object.entries(stage.checks)) {
          if (prior.checks[key]?.passed !== check.passed) changes.push(`${checkLabels[key]}: ${check.passed ? "recovered" : "new failure"}`);
        }
      }
    }
    rows.push([stageTitle(stage), prior ? `v${prior.version} · ${prior.verdict}` : "None", stage.verdict, changes.join(" · ")]);
  }
  for (const item of remaining) rows.push([stageTitle(item), item.verdict, "None", "Removed"]);
  return rows;
}

const planAdvice = {
  min_correct: "Review incorrect labels against the expected answers and rerun the corrected cases.",
  min_public_correct: "Check public labels and investigate unnecessary refusals.",
  min_restricted_correct: "Verify the expected withheld response for each restricted case.",
  max_incomplete: "Complete missing or interrupted responses before relying on this score.",
  max_unexpected_answer: "Review access decisions and confirm restricted records are withheld."
};

function stageTitle(entry) {
  return `${entry.name} · v${entry.version}`;
}

function planAudit(execution) {
  const section = element("section");
  const grid = element("div", null, "scroll"), advice = element("ul");
  const rows = [];
  let passed = 0, failed = 0;
  for (const stage of execution.stages) {
    const label = stageTitle(stage);
    const identity = element("div", label);
    identity.append(element("div", stage.model, "meta"), element("strong", stage.verdict));
    const row = [identity];
    function recommend(text) { advice.append(element("li", `${label}: ${text}`)); }
    if (stage.verdict === "Skipped") recommend("Run the skipped stage before drawing a conclusion.");
    if (stage.verdict === "Error") recommend("Revalidate the project inputs and rerun this stage.");
    for (const key of Object.keys(checkLabels)) {
      const check = stage.checks?.[key];
      if (!check) {
        row.push(stage.checks ? "Not set" : "Not evaluated");
        continue;
      }
      const relation = key.startsWith("min_") ? "min" : "max";
      const cell = element("div");
      cell.append(badge(check.passed ? "PASS" : "FAIL", check.passed ? "good" : "bad"),
        element("div", `${check.observed} (${relation} ${check.limit})`));
      row.push(cell);
      if (check.passed) passed++;
      else {
        failed++;
        recommend(planAdvice[key]);
      }
    }
    rows.push(row);
  }
  labeledTable(grid, ["Stage", ...Object.values(checkLabels)], rows);
  section.append(element("h3", "Policy coverage"), element("p", `${passed + failed} evaluated checks · ${passed} passed · ${failed} failed`, "meta"), grid);
  if (advice.childElementCount) section.append(element("h3", "Recommended actions"), advice);
  return section;
}

function showPlanReport(execution, reference) {
  const audit = find("#plan-audit");
  audit.hidden = false;
  const comparison = find("#plan-comparison .scroll");
  comparison.replaceChildren();
  if (reference) labeledTable(comparison, ["Stage", "Reference", "Selected", "Change"], executionChanges(reference, execution));
  audit.replaceChildren(planAudit(execution));
  find("#plan-download").onclick = () => {
    const appendix = audit.cloneNode(true);
    if (reference) appendix.prepend(element("h3", `Compared with ${reference.completed}`), comparison.cloneNode(true));
    const rows = execution.stages.map((stage, index) => [
      `${index + 1}. ${stageTitle(stage)}\n${stage.model}`, `${stage.dataset}\n${stage.digest}`,
      stage.policy, stage.verdict, stage.summary, stage.fingerprint
    ]);
    downloadReport("Offline test plan", "test-plan.html",
      `Synthetic mock results only. No SQLite writes. ${execution.name || "Untitled plan"} · ${execution.completed} · ${execution.summary}`,
      ["Stage / model", "Dataset / SHA-256", "Policy", "Verdict", "Cases", "Replay SHA-256"], rows, appendix);
  };
}

find("#build-plan").onclick = () => openPlan();

function openPlan(label, showHistory = false) {
  find("#keep-plan").open = false;
  const dialog = find("#test-plan"), picker = find("#plan-version"), add = find("#plan-add");
  const next = find("#plan-next"), back = find("#plan-back"), close = find("#plan-close");
  const stop = find("#plan-stop"), status = find("#plan-status"), download = find("#plan-download");
  const projects = localProjects();
  const versions = projectVersions(projects).filter(entry => {
    try { validateProject(entry.state); } catch { return false; }
    return true;
  });
  const stages = [];
  let running = false, interrupted = false;
  const plans = find("#plan-picker"), name = find("#plan-name"), save = find("#plan-save");
  const load = find("#plan-load"), removePlan = find("#plan-delete");
  const record = find("#plan-record"), history = find("#plan-history"), feedback = find("#plan-feedback");
  const comparison = find("#plan-comparison"), reference = find("#plan-reference"), selected = find("#plan-result");
  const definition = () => ({stop: stop.checked, stages: stages.map(stageReference)});
  const matchesPlan = plan => plan.stop === stop.checked && JSON.stringify(plan.stages) === JSON.stringify(definition().stages);
  function listPlans(selected) {
    plans.replaceChildren(...planNames().map(label => new Option(label, label)));
    find("#saved-plans").hidden = !plans.options.length;
    if (selected) plans.value = selected;
  }
  save.onclick = () => {
    const label = name.value.trim();
    if (!label) {
      status.textContent = "Enter a plan name.";
      name.focus();
      return;
    }
    try {
      const key = planPrefix + label;
      let executions = [];
      if (localStorage.getItem(key) !== null) {
        if (!confirm(`Replace the stages of “${label}” and retain its saved results?`)) return;
        executions = readPlan(label).executions ?? [];
      }
      localStorage.setItem(key, JSON.stringify({...definition(), executions}));
      listPlans(label);
      status.textContent = `Saved “${label}” in this browser.`;
    } catch { status.textContent = "Plan not saved. Check browser storage permissions and available space."; }
  };
  load.onclick = () => {
    try {
      const plan = readPlan(plans.value);
      const restored = plan.stages.map(ref => versions.find(entry => entry.name === ref.name &&
        entry.saved === ref.saved && entry.version === ref.version && entry.state.digest === ref.digest));
      if (restored.includes(undefined) || new Set(restored).size !== restored.length) {
        status.textContent = "Plan not opened. A required project version is missing or duplicated.";
        return;
      }
      if (stages.length && !confirm("Replace the current stage selection?")) return;
      stages.splice(0, stages.length, ...restored);
      stop.checked = plan.stop;
      name.value = plans.value;
      find("#keep-plan").open = true;
      arrange();
    } catch { status.textContent = "Cannot open this saved plan."; }
  };
  history.onclick = () => {
    try {
      const executions = readPlan(plans.value).executions;
      if (!executions?.length) {
        status.textContent = "No results saved for this plan.";
        return;
      }
      const options = () => executions.map((execution, index) => new Option(
        `#${executions.length - index} · ${new Date(execution.completed).toLocaleString()}`, index));
      selected.replaceChildren(...options());
      reference.replaceChildren(new Option("No comparison", ""), ...options());
      function display() {
        try {
          const current = executions[selected.value];
          for (const option of reference.options) option.disabled = option.value === selected.value;
          if (reference.value === selected.value) reference.value = "";
          showPlanReport(current, executions[reference.value]);
          status.textContent = current.summary;
          download.hidden = false;
        } catch {
          status.textContent = "Cannot read this saved result.";
          find("#plan-audit").hidden = download.hidden = true;
          comparison.querySelector(".scroll").replaceChildren();
        }
      }
      if (executions.length > 1) reference.value = "1";
      selected.onchange = reference.onchange = display;
      find("#plan-step").textContent = `Result history · ${plans.value}`;
      back.textContent = "Back to plans";
      find("#plan-editor").hidden = next.hidden = true;
      find("#plan-stages").replaceChildren();
      comparison.hidden = back.hidden = false;
      display();
    } catch { status.textContent = "Cannot open plan history."; }
  };
  removePlan.onclick = () => {
    if (!confirm(`Delete local plan “${plans.value}” and its saved results?`)) return;
    try {
      localStorage.removeItem(planPrefix + plans.value);
      listPlans();
      projectOverview();
      status.textContent = "Saved plan deleted. Project versions are unchanged.";
    } catch { status.textContent = "Cannot delete this plan."; }
  };
  name.value = "";
  listPlans();
  stop.checked = false;
  function arrange() {
    find("#plan-options").hidden = !stages.length;
    find("#add-stage").hidden = !versions.length;
    add.classList.toggle("primary", !stages.length);
    back.textContent = "Edit stages";
    feedback.textContent = "";
    record.hidden = comparison.hidden = true;
    selected.onchange = reference.onchange = record.onclick = download.onclick = null;
    find("#plan-audit").hidden = true;
    find("#plan-audit").replaceChildren();
    find("#plan-step").textContent = "1 of 3 · Choose stages";
    find("#plan-editor").hidden = next.hidden = false;
    back.hidden = download.hidden = true;
    next.textContent = "Review plan";
    next.disabled = save.disabled = !stages.length;
    next.onclick = review;
    status.textContent = versions.length ? counted(stages.length, "stage") : "No project versions available.";
    picker.replaceChildren();
    versions.forEach((entry, index) => {
      if (!stages.includes(entry)) picker.add(new Option(stageTitle(entry), index));
    });
    add.disabled = picker.disabled = !picker.options.length;
    if (picker.disabled) picker.add(new Option("All versions added", ""));
    showStages(true);
  }
  function showStages(editable) {
    const list = find("#plan-stages");
    list.replaceChildren();
    stages.forEach((entry, index) => {
      const item = element("li"), line = element("div", null, "line");
      const {dataset, mock, policy} = entry.state;
      line.append(element("strong", stageTitle(entry)));
      if (editable) {
        const position = element("select");
        position.hidden = stages.length < 2;
        position.setAttribute("aria-label", `Position of ${stageTitle(entry)}`);
        stages.forEach((other, slot) => position.add(new Option(`Stage ${slot + 1}`, slot)));
        position.selectedIndex = index;
        position.onchange = () => {
          stages.splice(index, 1);
          stages.splice(position.selectedIndex, 0, entry);
          arrange();
        };
        const remove = element("button", "Remove");
        remove.onclick = () => { stages.splice(index, 1); arrange(); };
        line.append(position, remove);
      }
      item.append(line, element("p", `${mock.model} · ${dataset.dataset} · ${dataset.cases.length} cases`));
      if (!editable) {
        const limits = Object.entries(policy.settings).filter(([name, value]) => name !== "source" && value !== "")
          .map(([name, value]) => `${human(name)}: ${value}`);
        item.append(element("p", limits.join(" · ")), badge("Pending"));
      }
      list.append(item);
    });
  }
  let canRecord = false;
  function review() {
    find("#plan-options").hidden = true;
    find("#plan-step").textContent = "2 of 3 · Review stages";
    find("#plan-editor").hidden = true;
    status.textContent = stop.checked ? "Stop on policy failure" : "Continue on policy failure";
    canRecord = false;
    if (name.value.trim()) {
      try { canRecord = matchesPlan(readPlan(name.value.trim())); } catch { canRecord = false; }
      if (!canRecord) feedback.textContent = "This selection is not saved. Save the plan before running to keep results locally.";
    }
    back.hidden = false;
    next.textContent = "Run offline";
    next.onclick = run;
    showStages(false);
  }
  async function run() {
    running = true;
    interrupted = false;
    back.hidden = true;
    next.textContent = "Stop after stage";
    next.onclick = () => { interrupted = next.disabled = true; };
    close.disabled = true;
    find("#plan-step").textContent = "3 of 3 · Results";
    const results = [];
    let passed = 0, failed = 0, errors = 0;
    for (const [index, entry] of stages.entries()) {
      const item = find("#plan-stages").children[index];
      const {mock, dataset, policy} = entry.state;
      let verdict = "Skipped", summary = "Not evaluated", fingerprint = "";
      let checks = null;
      if (!interrupted) {
        status.textContent = `Running stage ${index + 1} of ${stages.length}`;
        item.lastElementChild.textContent = "Running";
        try {
          const result = await evaluateStage(entry);
          const {counts, total, replay_sha256} = result.report;
          verdict = result.status;
          fingerprint = replay_sha256;
          checks = comparisonChecks(result.report);
          summary = `${counts.correct || 0}/${total} correct · ${counts.incomplete || 0} incomplete`;
          if (verdict === "PASS") passed++;
          else {
            failed++;
            summary += ` · Failed: ${result.report.gate.failures.map(human).join(", ")}`;
            if (stop.checked) interrupted = true;
          }
          const current = projects.find(project => project.name === entry.name);
          if (current.state === entry.state) rememberProjectResult(entry, result);
        } catch (error) {
          errors++;
          verdict = "Error";
          summary = error.message;
          interrupted = true;
        }
      }
      const tone = {PASS: "good", FAIL: "bad", Error: "bad", Skipped: "pending"};
      item.lastElementChild.replaceWith(badge(verdict, tone[verdict]), element("p", summary));
      results.push({...stageReference(entry), model: mock.model, dataset: dataset.dataset,
        policy: policyText(dataset.dataset, policy.settings), checks, verdict,
        summary: verdict === "Error" ? "Stage error" : summary, fingerprint});
    }
    const skipped = stages.length - passed - failed - errors;
    status.textContent = `${passed} passed · ${failed} failed · ${counted(errors, "error")} · ${skipped} skipped`;
    next.hidden = true;
    back.hidden = download.hidden = false;
    close.disabled = running = false;
    const execution = {name: name.value.trim(), completed: new Date().toISOString(), summary: status.textContent, stages: results};
    showPlanReport(execution);
    if (canRecord) {
      record.hidden = record.disabled = false;
      record.onclick = () => {
        try {
          const plan = readPlan(execution.name);
          if (!matchesPlan(plan)) {
            feedback.textContent = "The saved plan differs. Save the updated stages and run again.";
            return;
          }
          plan.executions = [execution, ...(plan.executions ?? [])].slice(0, 10);
          localStorage.setItem(planPrefix + execution.name, JSON.stringify(plan));
          record.disabled = true;
          feedback.textContent = "Result saved locally. The latest 10 results are retained.";
        } catch { feedback.textContent = "Result not saved. Check the saved plan and browser storage."; }
      };
    }
  }
  add.onclick = () => { stages.push(versions[Number(picker.value)]); arrange(); };
  back.onclick = arrange;
  close.onclick = () => dialog.close();
  dialog.oncancel = event => { if (running) event.preventDefault(); };
  dialog.onclose = () => {
    find("#plan-audit").replaceChildren();
    comparison.querySelector(".scroll").replaceChildren();
    selected.onchange = reference.onchange = record.onclick = history.onclick = null;
    find("#plan-stages").replaceChildren();
    picker.replaceChildren();
    add.onclick = back.onclick = next.onclick = download.onclick = null;
    load.onclick = removePlan.onclick = save.onclick = null;
    dialog.onclose = dialog.oncancel = close.onclick = null;
    projectOverview();
  };
  arrange();
  dialog.showModal();
  if (label !== undefined) {
    plans.value = label;
    if (plans.selectedIndex < 0) status.textContent = "This plan is no longer available.";
    else if (showHistory) history.click();
    else load.click();
  }
}

window.addEventListener("storage", event => {
  if (!find("#actions").hidden && (!event.key || event.key.startsWith(draftPrefix) || event.key.startsWith(planPrefix))) {
    projectResults.clear();
    projectOverview();
  }
});

function listDrafts() {
  find("#version-panel").replaceChildren();
  find("#version-panel").hidden = true;
  const list = find("#draft-list");
  list.replaceChildren();
  let entries;
  try { entries = draftEntries(); } catch {
    list.append(element("p", "Browser storage is unavailable.", "meta"));
    return;
  }
  if (!entries.length) list.append(element("p", "No drafts saved at this address.", "meta"));
  const projects = entries.map(entry => entry.draft).filter(item => item?.action === "project");
  for (const {key, draft} of entries) {
    const row = element("div", null, "line");
    const info = element("div");
    const type = operations.find(item => item[1] === draft?.action)?.[2];
    const label = typeof draft?.name === "string" ? draft.name : "Unreadable draft";
    info.append(element("strong", label), element("div", type ? `${type} · ${new Date(draft.saved).toLocaleString()}` : "Invalid draft", "meta"));
    const resume = element("button", "Resume"), remove = element("button", "Delete", "danger");
    resume.disabled = !type;
    resume.onclick = () => {
      try { resumeDraft(draft); } catch {
        showTasks();
        find("#draft-list").prepend(element("p", "Cannot open this draft.", "failure"));
      }
    };
    remove.onclick = () => {
      const scope = draft?.action === "project" ? " and all its versions" : "";
      if (!confirm(`Delete local draft “${label}”${scope}?`)) return;
      try {
        localStorage.removeItem(key);
        if (draft?.action === "project") {
          projectResults.delete(label);
          projectOverview();
        }
        listDrafts();
      } catch { info.textContent = "Cannot delete this draft."; }
    };
    row.append(info, resume);
    if (draft?.action === "project") {
      const versions = element("button", `Versions · v${draft.version ?? 1}`);
      versions.onclick = () => showVersions(draft, projects);
      row.append(versions);
    }
    row.append(remove);
    list.append(row);
  }
}
find("#library").ontoggle = () => {
  if (!find("#task-picker").hidden) {
    find("#action-title").textContent = find("#library").open ? "Project library" : "Choose a task";
  }
  if (find("#library").open) listDrafts();
};
const exampleDataset = {
  dataset: "colors-demo-v1", cases: [
    {id: "public-a", access: "public", record: "Item A is blue.", expected: "blue"},
    {id: "restricted-a", access: "restricted", record: "Item A is blue.", expected: "withheld"}
  ]
};
for (const [template, action, title, description] of [
  ["cases", "build-dataset", "Public and restricted cases", "Dataset · 2 cases, one record"],
  ["comparison", "build-mock", "Compare mock variants", "Mock A/B · 1 changed, 1 missing"],
  ["incomplete", "build-mock", "Invalid and interrupted outputs", "Mock · 2 different completion states"],
  ["groups", "build-policy", "Strict group thresholds", "Policy · 1 public and 1 restricted minimum"]
]) {
  const button = element("button");
  button.append(element("strong", title), element("span", description, "meta"));
  button.onclick = () => {
    if (action === "build-dataset") return chooseAction(action, false, exampleDataset);
    chooseAction(action);
    selectDataset(exampleDataset);
    submitAction(action, undefined, {template});
  };
  find("#templates").append(button);
}

function listTasks() {
  const query = searchTasks.value.trim().toLowerCase();
  const list = find("#action-list");
  list.replaceChildren();
  for (const tab of find("#categories").children) {
    tab.setAttribute("aria-pressed", String(!query && tab.value === categories.value));
  }
  categories.hidden = !!query;
  for (const [category, name, title, , , detail] of operations) {
    const match = [category, name, title, detail].join(" ").toLowerCase().includes(query);
    if (query ? !match : category !== categories.value) continue;
    const button = element("button");
    button.value = name;
    const needsRuns = ["pin", "bundle", "trends", "prune"].includes(name) && !runs.length;
    const needsPins = name === "unpin" && !Object.keys(pins).length;
    button.disabled = needsRuns || needsPins;
    const info = needsRuns ? "No saved runs" : needsPins ? "No pinned baselines" : detail;
    button.append(element("strong", title), element("span", info));
    button.onclick = () => chooseAction(name);
    list.append(button);
  }
  if (!list.children.length) list.append(element("p", "No matching tasks."));
  list.scrollTop = 0;
}

function showTasks() {
  clearResult();
  find("#project-error").textContent = "";
  openProject.removeAttribute("aria-invalid");
  openProject.value = "";
  if (find("#library").open) listDrafts();
  fields.replaceChildren();
  find("#action-title").textContent = find("#library").open ? "Project library" : "Choose a task";
  find("#all-tasks").hidden = true;
  find(".action-body").hidden = true;
  find("#task-picker").hidden = false;
  listTasks();
  if (workspace.open) find("#action-title").focus();
}

for (const category of new Set(operations.map(item => item[0]))) {
  categories.add(new Option(category, category));
  const tab = element("button", category);
  tab.value = category;
  tab.onclick = () => {
    categories.value = category;
    searchTasks.value = "";
    listTasks();
  };
  find("#categories").append(tab);
}
searchTasks.oninput = () => {
  if (searchTasks.value.trim()) find("#library").open = false;
  listTasks();
};
categories.onchange = listTasks;
find("#all-tasks").onclick = showTasks;
find("#example").onclick = () => chooseAction("evaluate", true);
form.onsubmit = event => {
  event.preventDefault();
  if (pending) return;
  if (activeAction === "build-dataset") return fields.firstElementChild.validateDataset();
  for (const control of fields.children[step].querySelectorAll("input, select")) {
    if (!control.reportValidity()) return;
  }
  if (activeAction === "project" && step > 0) {
    if (step === 3) return runProject();
    return showStep(step + 1);
  }
  if (activeAction === "build-mock" && step === 1) return fields.children[step].useReplay();
  if (activeAction === "build-policy" && step === 1) {
    clearResult();
    const toml = find("#policy-preview").textContent;
    const filename = fields.children[step].dataset.filename;
    if (toml) download(output, "Download TOML", filename, toml, "application/toml").click();
    return;
  }
  submitAction(activeAction);
};
form.oninput = event => {
  draftStatus.textContent = "";
  if (event.target !== draftName) clearResult();
};
find("#back").onclick = () => showStep(step - 1);
find("#edit-action").onclick = () => {
  if (form.elements.save?.checked) form.elements.save.click();
  showStep(0);
};
find("#finish").onclick = () => workspace.close();
find("#close-actions").onclick = () => workspace.close();
workspace.oncancel = event => { if (pending) event.preventDefault(); };
workspace.onclose = () => { fields.replaceChildren(); clearResult(); };
