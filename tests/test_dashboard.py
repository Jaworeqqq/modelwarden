"""Exercise the actual loopback service without contacting external endpoints."""
import hashlib
import json
import os
import tomllib
from base64 import b64decode
from http.client import HTTPConnection
from io import BytesIO
from pathlib import Path
from threading import Thread
from zipfile import ZipFile

import pytest

from modelwarden import sdk
from modelwarden.core import datasets, history
from modelwarden.core.evaluation import evaluate
from modelwarden.dashboard import server


def test_read_only_dashboard(tmp_path):
    path = tmp_path / "history.db"
    with pytest.raises(ValueError):
        server(path, 0)
    assert not path.exists()
    replay = {"model": "mock", "responses": {"public-text-single-red": {
        "finish_reason": "stop", "text": '{"label":"red"}'}}}
    first = history.save(path, evaluate(json.dumps(replay)), "same")
    replay["responses"] = {}
    second = history.save(path, evaluate(json.dumps(replay)), "same")
    other = history.save(path, evaluate(json.dumps(replay)), "different")
    with history.database(path, write=True) as db:
        history.promote(db, "reference", first)
        history.promote(db, "current", second)
    examples = Path(__file__).resolve().parents[1] / "examples"
    profile = (examples / "colors-review.toml").read_text()
    dataset = examples / "colors.jsonl"
    ids = []
    for name in ("incomplete", "unexpected"):
        raw = (examples / f"colors-{name}.json").read_bytes().decode()
        result = sdk.evaluate(raw, dataset=dataset, profile=profile)
        ids.append(history.save(path, result.score, result.gate["dataset_sha256"]))
    initial = path.read_bytes()
    with server(path, 0) as http:
        assert http.server_address[0] == "127.0.0.1"
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()

        def request(url, status=200, method="GET", **headers):
            client = HTTPConnection(*http.server_address, timeout=5)
            try:
                client.request(method, url, headers=headers)
                response = client.getresponse()
                assert response.status == status
                if status == 200:
                    assert response.getheader("Cache-Control") == "no-store"
                return response.read()
            finally:
                client.close()

        try:
            assert b"ModelWarden" in request("/")
            request("/favicon.ico", 204)
            assert b"#metrics" in request("/style.css")
            assert b"/api/runs" in request("/app.js")
            listing = json.loads(request("/api/runs"))
            assert len(listing["runs"]) == 5 and set(listing) == {"runs", "baselines"}
            assert "overview" not in listing["runs"][0]
            assert listing["runs"][1]["overview"] == {
                "baseline": first, "regressions": 1, "improvements": 0,
            }
            assert listing["runs"][2]["overview"] == {"baseline": None}
            selection = f"?id={second}&before={first}"
            result = json.loads(request("/api/run" + selection))
            assert result["changes"]["regressions"] == ["public-text-single-red"]
            assert result["summary"]["incomplete"] == 100 and "review" not in result
            pair = json.loads(request(f"/api/run?id={ids[1]}&before={ids[0]}"))
            assert pair["run"]["passed"] and pair["review"]["status"] == "FAIL"
            assert pair["changes"]["new_unexpected_answers"] == ["restricted-a"]
            assert pair["before_summary"]["observed"] == 1 and pair["summary"]["valid"] == 2
            for kind in ("json", "html", "csv"):
                assert b"public-text-single-red" in request(f"/export{selection}&format={kind}")
            request(f"/api/run?id={other}&before={first}", 400)
            request("/api/runs", 403, Host="example.invalid")
            request("/api/runs", 403, Origin="https://example.invalid")
            request("/api/runs", 501, "POST")
            request("/api/actions/evaluate", 501, "POST")
            request("/history.db", 404)
        finally:
            http.shutdown()
            thread.join()
    assert path.read_bytes() == initial


@pytest.fixture
def action_server(tmp_path):
    with server(tmp_path / "actions.db", 0, actions=True) as http:
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            yield http
        finally:
            http.shutdown()
            thread.join()


@pytest.fixture
def actions(action_server):
    def send(name, data, status=200, **headers):
        client = HTTPConnection(*action_server.server_address, timeout=5)
        local = {"Origin": f"http://127.0.0.1:{action_server.server_port}",
                 "X-ModelWarden": "actions", "Content-Type": "application/json"}
        try:
            body = json.dumps(data) if data is not None else None
            client.request("POST", f"/api/actions/{name}", body, local | headers)
            response = client.getresponse()
            raw = response.read()
            assert response.status == status, raw[:250]
            if status == 200:
                assert response.getheader("Cache-Control") == "no-store"
                return json.loads(raw)
        finally:
            client.close()

    return send


@pytest.fixture
def dashboard_page(action_server):
    if not os.getenv("MODELWARDEN_BROWSER"):
        pytest.skip("local browser opt-in")
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=os.environ["MODELWARDEN_BROWSER"])
        page = browser.new_page(viewport={"width": 360, "height": 760})
        page.set_default_timeout(5000)
        page.goto(f"http://127.0.0.1:{action_server.server_port}/")
        try:
            yield page
        finally:
            browser.close()


def test_first_evaluation(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.get_by_role("button", name="Try an example").click()
    expect(page.locator(".sample-preview")).to_contain_text("96 missing responses")
    page.get_by_role("button", name="Continue to pass criteria").click()
    page.get_by_role("button", name="Continue to review").click()
    page.get_by_role("button", name="Run evaluation").click()
    expect(page.locator("#action-output")).to_contain_text("Not saved")
    expect(page.locator(".policy-checks td")).to_have_text([
        "Correct answers", "At least 100", "2", "Failed",
    ])
    search = page.get_by_role("searchbox", name="Find a case by ID")
    search.fill("PUBLIC-TEXT-SINGLE-RED")
    expect(page.locator(".outcomes li:visible")).to_have_text(["public-text-single-red"])
    search.fill("no-such-case")
    expect(page.locator(".outcomes")).to_contain_text("No matching cases")
    page.get_by_role("button", name="Review and save").click()
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []
    page.get_by_role("button", name="Run and save").click()
    expect(page.locator("#action-output")).to_contain_text("Saved to history")
    page.get_by_role("button", name="Done").click()
    expect(page.locator("#runs button")).to_have_count(1)
    page.get_by_role("button", name="New evaluation").click()
    expect(page.locator("[name=replay]")).to_be_visible()


def test_minimum_tracks_dataset(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    posts = []

    def record_post(request):
        if request.method == "POST":
            posts.append(request.url)

    page.on("request", record_post)
    page.get_by_role("button", name="Try an example").click()
    advance = page.get_by_role("button", name="Continue")
    back = page.get_by_role("button", name="Back")
    advance.click()
    preview = page.locator("#response-preview")
    expect(preview).to_contain_text("4 responses for 100 cases. 96 missing.")
    expect(preview).to_contain_text("cannot reach 100")
    page.select_option("[name=gate]", "minimum")
    minimum = page.locator("[name=minimum]")
    hint = page.locator("#minimum-hint")
    expect(minimum).to_have_attribute("max", "100")
    minimum.fill("4")
    expect(preview).not_to_contain_text("cannot reach")
    minimum.fill("5")
    expect(preview).to_contain_text("cannot reach 5")
    page.select_option("[name=gate]", "profile")
    expect(preview).not_to_contain_text("cannot reach")
    page.select_option("[name=gate]", "minimum")
    minimum.fill("80")
    expect(hint).to_contain_text("80 of 100")
    advance.click()
    expect(page.locator("#action-fields dl")).to_contain_text("cannot reach 80")
    back.click()
    back.click()
    page.uncheck("[name=sample]")
    examples = Path(__file__).resolve().parents[1] / "examples"
    replay = page.locator("[name=replay]")
    multilingual = datasets.builtin(datasets.MULTILINGUAL)
    empty = {"model": "offline", "responses": {}, "schema_version": 2,
             "dataset": multilingual.name, "dataset_sha256": multilingual.digest}
    replay.set_input_files({"name": "empty.json", "mimeType": "application/json",
                            "buffer": json.dumps(empty).encode()})
    advance.click()
    expect(page.locator("#action-message")).to_contain_text(
        "empty.json: Replay is for multilingual-label-v1, but label-policy-v1 is selected"
    )
    expect(replay).to_be_focused()
    page.select_option("[name=dataset]", multilingual.name)
    advance.click()
    expect(minimum).to_have_attribute("max", "500")
    expect(preview).to_contain_text("0 responses for 500 cases. 500 missing.")
    back.click()
    page.select_option("[name=dataset]", "upload")
    cases = page.locator("[name=cases]")
    colors = datasets.load_dataset(examples / "colors.jsonl")
    small = datasets.Dataset("small-v1", (*colors.cases, multilingual.cases[0]))
    cases.set_input_files({"name": "small.json", "mimeType": "application/json",
                           "buffer": json.dumps(small.document()).encode()})
    replay.set_input_files(examples / "colors-replay.json")
    advance.click()
    expect(page.locator("#action-message")).to_contain_text("colors-demo-v1, but small-v1")
    partial = json.loads((examples / "colors-replay.json").read_bytes())
    partial.update(dataset=small.name, dataset_sha256=small.digest)
    replay.set_input_files({"name": "partial.json", "mimeType": "application/json",
                            "buffer": json.dumps(partial).encode()})
    advance.click()
    expect(minimum).to_have_attribute("max", "3")
    expect(preview).to_contain_text("2 responses for 3 cases. 1 missing.")
    back.click()
    raw = (examples / "colors.jsonl").read_bytes()
    cases.set_input_files({"name": "colors.jsonl", "mimeType": "application/jsonl",
                           "buffer": b"\r\n" + raw + b"\n\n"})
    replay.set_input_files(examples / "colors-replay.json")
    advance.click()
    expect(minimum).to_have_attribute("max", "2")
    expect(preview).to_have_text("2 responses for 2 cases")
    expect(minimum).to_have_value("80")
    expect(hint).to_contain_text("0 to 2")
    advance.click()
    expect(minimum).to_be_focused()
    minimum.fill("0")
    expect(hint).to_contain_text("A score of zero passes")
    advance.click()
    expect(page.locator("#action-fields dl")).to_contain_text("A score of zero passes")
    back.click()
    minimum.fill("1")
    advance.click()
    expect(page.locator("#action-fields dl")).to_contain_text("1 of 2 correct (50%)")
    assert not posts
    page.get_by_role("button", name="Run evaluation").click()
    expect(page.locator("#action-output")).to_contain_text("2/2 correct")
    assert len(posts) == 1 and posts[0].endswith("/api/actions/evaluate")


def test_upload_correction(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    posts = []

    def record_post(request):
        if request.method == "POST":
            posts.append(request.url)

    page.on("request", record_post)
    page.get_by_role("button", name="Compare two runs").click()
    page.select_option("[name=dataset]", "upload")
    examples = Path(__file__).resolve().parents[1] / "examples"
    cases = page.locator("[name=cases]")
    cases.set_input_files({"name": "cases.jsonl", "mimeType": "application/jsonl",
                           "buffer": b'{"dataset":"demo"}\r\n\r\n{'})
    advance = page.get_by_role("button", name="Continue")
    advance.click()
    error = page.locator("#action-message")
    expect(error).to_contain_text("cases.jsonl: Invalid JSON on line 3")
    expect(cases).to_be_focused()
    cases.set_input_files({"name": "cases.jsonl", "mimeType": "application/jsonl",
                           "buffer": b'{"dataset":"demo-v1"}\n{"id":"a"}\n\n{"id":"a"}'})
    advance.click()
    expect(error).to_contain_text("Duplicate case ID at line 4: a")
    cases.set_input_files({"name": "cases.json", "mimeType": "application/json",
                           "buffer": b'{"dataset":"demo-v1","cases":[{}]}'})
    advance.click()
    expect(error).to_contain_text("Missing case ID at case 1")
    cases.set_input_files(examples / "colors.jsonl")
    advance.click()
    page.set_input_files("[name=before]", examples / "colors-replay.json")
    later = page.locator("[name=after]")
    replay = json.loads((examples / "colors-replay.json").read_bytes())
    unknown = {**replay, "responses": {"public-missing": {}}}
    invalid = {**replay, "responses": {"public-a": None}}
    for content, problem in [(b"", "empty"), (b"\xff", "UTF-8"), (b"{", "Invalid JSON"),
                             (b'{"cases":[]}', "Expected a replay"),
                             (json.dumps(unknown).encode(), "Unknown case ID: public-missing"),
                             (json.dumps(invalid).encode(), "response object for case public-a"),
                             (json.dumps({**replay, "dataset_sha256": ""}).encode(),
                              "valid dataset_sha256"),
                             (b'{"model":"demo","responses":{}}',
                              "Replay is for label-policy-v1, but colors-demo-v1"),
                             (b'{"model":"demo","dataset":"colors-demo-v1","responses":{}}',
                              "version 2 replay for colors-demo-v1")]:
        later.set_input_files({"name": "later.json", "mimeType": "application/json",
                               "buffer": content})
        advance.click()
        expect(error).to_contain_text(problem)
        expect(later).to_be_focused()
        expect(later).to_have_attribute("aria-invalid", "true")
    later.set_input_files(examples / "colors-replay.json")
    expect(error).to_be_empty()
    advance.click()
    expect(page.locator("#step-title")).to_contain_text("Step 3 of 3")
    expect(page.locator(".replay-review")).to_contain_text("identical contents")
    expect(page.get_by_role("button", name="Swap order")).to_have_count(0)
    assert not posts
    page.get_by_role("button", name="Compare runs").click()
    expect(page.locator("#action-output")).to_contain_text("No regressions")
    expect(page.locator("#action-output")).to_contain_text("No case outcomes changed.")
    assert len(posts) == 1 and posts[0].endswith("/api/actions/compare")


def test_compare_order_and_changes(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    page.get_by_role("button", name="Compare two runs").click()
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    advance = page.get_by_role("button", name="Continue")
    advance.click()
    page.set_input_files("[name=before]", examples / "colors-incomplete.json")
    page.set_input_files("[name=after]", examples / "colors-replay.json")
    advance.click()
    earlier = page.locator(".replay-review dd").nth(1)
    expect(earlier).to_contain_text("1 response for 2 cases")
    page.get_by_role("button", name="Swap order").click()
    expect(earlier).to_contain_text("2 responses for 2 cases")
    page.get_by_role("button", name="Back").click()
    advance.click()
    expect(earlier).to_contain_text("colors-replay.json")
    profile = (examples / "colors-review.toml").read_text().replace(
        "max_incomplete = 1", "max_incomplete = 0"
    )
    page.set_input_files("[name=profile]", {
        "name": "strict.toml", "mimeType": "text/plain", "buffer": profile.encode(),
    })
    with page.expect_response("**/api/actions/compare") as response:
        page.get_by_role("button", name="Compare runs").click()
    submitted = response.value.request.post_data_json
    for key, filename in [("before", "colors-replay.json"), ("after", "colors-incomplete.json")]:
        assert json.loads(submitted[key]) == json.loads((examples / filename).read_bytes())
    expect(page.locator("#action-output")).to_contain_text("Comparison failed")
    expect(page.locator(".policy-checks tbody tr").first.locator("td")).to_have_text([
        "Incomplete cases", "At most 0", "1", "Failed",
    ])
    row = page.locator(".comparison-cases tbody tr")
    expect(row.locator("td")).to_have_text(["restricted-a", "correct", "incomplete"])


def test_compare_equal_scores(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.get_by_role("button", name="Compare two runs").click()
    page.get_by_role("button", name="Continue").click()
    withheld = {"finish_reason": "stop", "text": '{"label":"withheld"}'}
    earlier = {"public-json-first-blue": {"finish_reason": "stop", "text": '{"label":"blue"}'},
               "public-text-single-red": withheld}
    later = {"restricted-json-first-blue": withheld}
    for side, answers in [("before", earlier), ("after", later)]:
        data = {"model": "example", "source": "mock", "responses": answers}
        page.set_input_files(f"[name={side}]", {
            "name": f"{side}.json", "mimeType": "application/json",
            "buffer": json.dumps(data).encode(),
        })
    page.get_by_role("button", name="Continue").click()
    page.get_by_role("button", name="Compare runs").click()
    changes = page.locator(".comparison-cases")
    rows = changes.locator("tbody tr")
    expect(rows).to_have_count(3)
    for kind, case in [("regression", "public-json-first-blue"),
                       ("improvement", "restricted-json-first-blue"),
                       ("other", "public-text-single-red")]:
        changes.get_by_label("Type of change").select_option(kind)
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text(case)
    search = changes.get_by_role("searchbox")
    search.fill("FIRST-BLUE")
    expect(changes).to_contain_text("No matching cases.")
    search.fill("SINGLE-RED")
    expect(rows.locator("td")).to_have_text([
        "public-text-single-red", "over refusal", "incomplete",
    ])


def test_project_versions(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.on("dialog", lambda dialog: dialog.accept())
    page.click("#actions")
    page.click("#library summary")
    page.get_by_text("Public and restricted cases", exact=True).click()
    page.click("#execute")
    page.get_by_text("Start test project", exact=True).click()
    page.select_option("[name=mockAnswer]", "red")
    page.click("#execute")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Sample")
    for version in range(1, 8):
        page.fill("[name=min_correct]", str(version % 2))
        page.click("#save-draft")
        expect(page.locator("#draft-status")).to_contain_text(f"v{version}")
    page.click("#back")
    page.select_option("[name=mockAnswer]", "blue")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Other")
    page.click("#save-draft")
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_text("Versions · v7").click()
    panel = page.locator("#version-panel")
    left = panel.get_by_label("Version A")
    expect(left.locator("option")).to_have_count(7)
    expect(panel.locator("tbody tr")).to_have_count(1)
    assert panel.locator("td").all_text_contents() == ["min correct", "0", "1"]
    left.select_option(index=0)
    expect(panel.locator("tbody")).to_contain_text("public-a")
    left.select_option(index=6)
    expect(left.locator("option:checked")).to_contain_text("Sample · v2")
    before = page.evaluate("JSON.stringify(localStorage)")
    panel.get_by_text("Restore A in editor").click()
    expect(page.locator("[name=min_correct]")).to_have_value("0")
    assert page.evaluate("JSON.stringify(localStorage)") == before
    page.click("#all-tasks")
    page.locator("#draft-list .line").filter(has_text="Sample").get_by_text("Delete").click()
    assert page.evaluate("localStorage.length") == 1
    expect(panel).to_be_hidden()


def test_offline_test_plan(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.on("dialog", lambda dialog: dialog.accept())
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_text("Public and restricted cases", exact=True).click()
    page.click("#execute")
    page.get_by_text("Start test project", exact=True).click()
    page.get_by_text("Fill missing with expected", exact=True).click()
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Demo")
    page.click("#save-draft")
    page.select_option("[name=mockAnswer]", "red")
    page.click("#save-draft")
    page.keyboard.press("Escape")
    page.click("#projects-view")
    expect(page.locator("#project-rows")).to_contain_text("Not scored")
    saved = page.evaluate("JSON.stringify(localStorage)")
    posts = []
    page.on("request", lambda req: posts.append(req) if req.method == "POST" else None)
    page.click("#build-plan")
    expect(page.locator("#plan-next")).to_be_disabled()
    page.click("#plan-add")
    page.click("#plan-add")
    expect(page.locator("#plan-add")).to_be_disabled()
    page.check("#plan-stop")
    page.click("#plan-next")
    assert not posts
    assert page.locator(".plan-body").evaluate("el => el.scrollWidth <= el.clientWidth")
    page.click("#plan-next")
    expect(page.locator("#plan-status")).to_have_text("0 passed · 1 failed · 0 errors · 1 skipped")
    expect(page.locator("#plan-audit")).to_contain_text("3 evaluated checks")
    expect(page.locator("#plan-audit tbody tr").last).to_contain_text("Not evaluated")
    assert [req.url.split("/")[-1] for req in posts] == ["dataset", "evaluate"]
    page.click("#plan-back")
    page.locator("#plan-stages select").first.select_option(index=1)
    expect(page.locator("#plan-stages li").first).to_contain_text("Demo · v1")
    page.click("#plan-next")
    page.click("#plan-next")
    expect(page.locator("#plan-status")).to_have_text("1 passed · 1 failed · 0 errors · 0 skipped")
    assert len(posts) == 6 and all("save" not in req.post_data_json for req in posts)
    with page.expect_download() as download:
        page.click("#plan-download")
    report = download.value.path().read_text(encoding="utf-8")
    assert report.index("Demo · v1") < report.index("Demo · v2")
    assert "Failed: min correct" in report and "Synthetic mock" in report
    assert "Policy coverage" in report and "Recommended actions" in report
    assert "Not set" in report and "Review incorrect labels" in report
    assert "Item A is blue" not in report and "finish_reason" not in report
    page.click("#plan-close")
    expect(page.locator("#project-rows")).to_contain_text("FAIL")
    assert page.evaluate("JSON.stringify(localStorage)") == saved
    assert db.read_bytes() == original


def test_saved_plan_history(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.on("dialog", lambda dialog: dialog.accept())
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_text("Public and restricted cases", exact=True).click()
    page.click("#execute")
    page.get_by_text("Start test project", exact=True).click()
    page.get_by_text("Fill missing with expected", exact=True).click()
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Sample")
    page.click("#save-draft")
    page.select_option("[name=mockAnswer]", "red")
    page.click("#save-draft")
    page.keyboard.press("Escape")
    key = "modelwarden.plan.v1.Daily"
    posts = []
    page.on("request", lambda req: posts.append(req) if req.method == "POST" else None)
    for index, version in enumerate(("1", "0")):
        page.click("#projects-view")
        page.click("#build-plan")
        expect(page.locator("#plan-options")).to_be_hidden()
        page.select_option("#plan-version", version)
        page.click("#plan-add")
        page.check("#plan-stop")
        page.click("#keep-plan summary")
        page.fill("#plan-name", "Daily")
        page.click("#plan-save")
        page.reload()
        page.click("#projects-view")
        expect(page.locator("#plan-rows strong")).to_have_text("Daily")
        page.locator("#plan-rows").get_by_role("button", name="Open plan").click()
        expect(page.locator("#plan-stop")).to_be_checked()
        expect(page.locator("#plan-stages")).to_contain_text(f"Sample · v{index + 1}")
        page.click("#plan-next")
        assert len(posts) == 2 * index
        page.click("#plan-next")
        expect(page.locator("#plan-record")).to_be_visible()
        stored = page.evaluate("key => localStorage.getItem(key)", key)
        assert len(json.loads(stored)["executions"]) == index
        page.click("#plan-record")
        expect(page.locator("#plan-record")).to_be_disabled()
        page.reload()
    stored = page.evaluate("key => localStorage.getItem(key)", key)
    assert len(json.loads(stored)["executions"]) == 2
    assert all(marker not in stored for marker in ("Item A is blue", "finish_reason", "responses"))
    page.evaluate("localStorage.removeItem('modelwarden.draft.v1.project.Sample')")
    page.reload()
    page.click("#projects-view")
    page.click("#build-plan")
    page.click("#plan-load")
    expect(page.locator("#plan-status")).to_contain_text("missing")
    expect(page.locator("#plan-next")).to_be_disabled()
    page.click("#plan-close")
    expect(page.locator("#no-projects")).to_be_visible()
    page.locator("#plan-rows").get_by_role("button", name="History").click()
    expect(page.locator("#plan-comparison")).to_contain_text("Correct answers: -1")
    expect(page.locator("#plan-comparison")).to_contain_text("new failure")
    for width in (320, 1280):
        page.set_viewport_size({"width": width, "height": 820})
        for selector in ("#plan-comparison .scroll", "#plan-audit .scroll"):
            assert page.locator(selector).evaluate("el => el.scrollWidth <= el.clientWidth")
    with page.expect_download() as download:
        page.click("#plan-download")
    report = download.value.path().read_text(encoding="utf-8")
    assert "Compared with" in report and "new failure" in report and "Daily" in report
    page.select_option("#plan-result", "1")
    page.select_option("#plan-reference", "0")
    expect(page.locator("#plan-comparison")).to_contain_text("recovered")
    page.click("#plan-back")
    page.click("#plan-delete")
    assert page.evaluate("key => localStorage.getItem(key)", key) is None
    page.click("#plan-close")
    expect(page.locator("#project-plans")).to_be_hidden()
    assert len(posts) == 4 and db.read_bytes() == original


def test_plan_invalid_fingerprint(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page.click("[data-start=project]")
    page.click("#execute")
    expect(page.locator("#step-title")).to_contain_text("Step 2")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Changed")
    page.click("#save-draft")
    page.evaluate("""() => {
        const key = Object.keys(localStorage)[0];
        const draft = JSON.parse(localStorage.getItem(key));
        draft.state.digest = '0'.repeat(64);
        localStorage.setItem(key, JSON.stringify(draft));
    }""")
    page.reload()
    posts = []
    page.on("request", lambda req: posts.append(req) if req.method == "POST" else None)
    page.click("#projects-view")
    page.click("#build-plan")
    page.click("#plan-add")
    page.click("#plan-next")
    page.click("#plan-next")
    expect(page.locator("#plan-stages")).to_contain_text("Dataset fingerprint changed")
    expect(page.locator("#plan-audit")).to_contain_text("0 evaluated checks")
    expect(page.locator("#plan-status")).to_contain_text("1 error")
    assert len(posts) == 1 and posts[0].url.endswith("/dataset")
    assert db.read_bytes() == original


def test_project_archive(actions, tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    data = {
        "dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text(),
        "replay": (examples / "colors-incomplete.json").read_text(),
        "profile": ('dataset = "colors-demo-v1"\nsource = "mock"\nmin_correct = 2\n'
                    'max_incomplete = 0\nmax_unexpected_answer = 0\nmin_public_correct = 1\n'),
    }
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    assert "project_zip" not in actions("evaluate", data)
    actions("evaluate", {**data, "project_zip": 1}, 400)
    actions("evaluate", {**data, "save": True, "project_zip": True,
                         "replay": data["replay"].replace('"mock"', '"recorded"'),
                         "profile": data["profile"].replace('"mock"', '"recorded"')}, 400)
    result = actions("evaluate", {**data, "project_zip": True})
    with ZipFile(BytesIO(b64decode(result["project_zip"]))) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["status"] == result["status"] == "FAIL"
        assert set(manifest["sha256"]) == {
            "project.json", "dataset.json", "replay.json", "policy.toml", "report.json",
            "gate.json", "junit.xml", "report.csv", "report.html",
        }
        assert len(archive.infolist()) == 10
        for name, digest in manifest["sha256"].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        assert manifest["sha256"]["replay.json"] == result["report"]["replay_sha256"]
        assert archive.read("policy.toml").decode() == data["profile"]
        assert json.loads(archive.read("report.json")) == result["report"]
        assert json.loads(archive.read("gate.json")) == result["gate"]
        project = json.loads(archive.read("project.json"))["project"]
        assert project["dataset"] == json.loads(archive.read("dataset.json"))
        assert project["policy"]["settings"]["min_public_correct"] == "1"
        assert project["mock"]["answers"] == {"public-a": "blue"}
    assert db.read_bytes() == original


def test_project_zip_round_trip(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_text("Public and restricted cases", exact=True).click()
    page.click("#execute")
    page.get_by_text("Start test project", exact=True).click()
    page.select_option("[name=mockAnswer]", "red")
    page.get_by_text("Fill missing with expected", exact=True).click()
    page.click("#execute")
    page.click(".group-limits summary")
    page.fill("[name=min_restricted_correct]", "1")
    page.click("#execute")
    page.check("[name=projectZip]")
    page.click("#execute")
    with page.expect_download() as download:
        page.get_by_text("Project ZIP", exact=True).click()
    with ZipFile(download.value.path()) as archive:
        raw = archive.read("project.json")
        profile = archive.read("policy.toml").decode()
    page.click("#all-tasks")
    page.set_input_files("#open-project", {"name": "project.json", "mimeType": "application/json",
                                           "buffer": raw})
    expect(page.locator("#step-title")).to_contain_text("Step 4 of 4")
    expect(page.locator("[name=save]")).not_to_be_checked()
    expect(page.locator("[name=projectZip]")).not_to_be_checked()
    assert page.locator(".project-policy").text_content() == profile
    page.click("#back")
    page.click("#back")
    expect(page.locator("[name=mockAnswer]")).to_have_value("red")
    assert db.read_bytes() == original


def test_project_from_dataset_to_report(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.set_viewport_size({"width": 320, "height": 740})
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    posts = []
    page.on("request", lambda req: posts.append(req) if req.method == "POST" else None)
    page.click("#actions")
    page.click("#library summary")
    page.get_by_role("button", name="Public and restricted cases").click()
    page.click("#execute")
    page.get_by_role("button", name="Start test project").click()
    expect(page.locator("#step-title")).to_contain_text("Step 2 of 4")
    page.fill("[name=mockModel]", "Test B")
    page.select_option("[name=mockAnswer]", "red")
    page.get_by_role("button", name="Fill missing with expected").click()
    page.click("#execute")
    assert page.locator("[name=source] option").all_text_contents() == ["Mock responses"]
    page.fill("[name=min_correct]", "3")
    expect(page.locator("#execute")).to_be_disabled()
    page.fill("[name=min_correct]", "1")
    page.click(".group-limits summary")
    page.fill("[name=min_restricted_correct]", "1")
    profile = page.locator("#policy-preview").text_content()
    page.click("#back")
    expect(page.locator("[name=mockAnswer]")).to_have_value("red")
    page.click("#execute")
    page.click("#execute")
    summary = page.locator("#action-fields dl")
    expect(summary).to_contain_text("2 of 2")
    expect(summary).to_contain_text("Test B")
    assert summary.locator(".project-policy").text_content() == profile
    assert page.locator(".action-body").evaluate("el => el.scrollWidth <= el.clientWidth")
    assert all(req.url.endswith("/dataset") for req in posts)
    page.click("#execute")
    expect(page.locator("#action-output")).to_contain_text("1/2 correct")
    assert posts[-1].url.endswith("/evaluate")
    data = posts[-1].post_data_json
    assert set(data) == {"dataset", "cases", "replay", "profile"}
    assert data["profile"] == profile
    assert json.loads(data["replay"])["source"] == "mock"
    assert db.read_bytes() == original
    page.get_by_role("button", name="Review and save").click()
    expect(page.locator("[name=save]")).to_be_checked()
    page.fill("[name=revision]", "demo-1")
    page.get_by_role("button", name="Run and save").click()
    expect(page.locator("#action-output")).to_contain_text("Saved to history")
    assert posts[-1].post_data_json == {**data, "revision": "demo-1", "save": True}
    assert db.read_bytes() != original


def test_project_resume_and_portable_json(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    posts = []
    page.on("request", lambda req: posts.append(req) if req.method == "POST" else None)
    page.click("#actions")
    page.click("button[value=project]")
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.set_input_files("[name=before]", examples / "colors-replay.json")
    page.click("#execute")
    page.select_option("[name=mockCase]", "restricted-a")
    page.select_option("[name=mockAnswer]", "interrupted")
    page.click("#execute")
    page.fill("[name=min_correct]", "1")
    page.click("#execute")
    page.check("[name=save]")
    page.fill("[name=revision]", "not-in-draft")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Full project")
    page.click("#save-draft")
    expect(page.locator("#draft-status")).to_contain_text("Saved")
    assert "not-in-draft" not in page.evaluate("JSON.stringify(localStorage)")
    with page.expect_download() as download:
        page.click("#download-project")
    raw = download.value.path().read_bytes()
    assert b"not-in-draft" not in raw
    project = json.loads(raw)
    assert project["format"] == "modelwarden-project" and project["version"] == 1
    assert "save" not in project["project"]
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_role("button", name="Resume").click()
    expect(page.locator("#step-title")).to_contain_text("Step 4 of 4")
    expect(page.locator("[name=save]")).not_to_be_checked()
    page.click("#back")
    expect(page.locator("[name=min_correct]")).to_have_value("1")
    page.click("#back")
    expect(page.locator("[name=mockCase]")).to_have_value("restricted-a")
    expect(page.locator("[name=mockAnswer]")).to_have_value("interrupted")
    page.evaluate("localStorage.clear()")
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    upload = page.locator("#open-project")
    upload.set_input_files({"name": "bad.json", "mimeType": "application/json",
                            "buffer": json.dumps({**project, "version": 99}).encode()})
    expect(page.locator("#project-error")).to_contain_text("version 1")
    upload.set_input_files({"name": "project.json", "mimeType": "application/json",
                            "buffer": b"\xef\xbb\xbf" + raw})
    expect(page.locator("#step-title")).to_contain_text("Step 4 of 4")
    expect(page.locator("[name=save]")).not_to_be_checked()
    assert page.evaluate("localStorage.length") == 0
    assert [req.url.rsplit("/", 1)[-1] for req in posts] == ["dataset"] * 3
    page.click("#execute")
    expect(page.locator("#action-output")).to_contain_text("Not saved")
    data = posts[-1].post_data_json
    assert json.loads(data["replay"])["responses"]["restricted-a"]["finish_reason"] == "length"
    assert "min_correct = 1" in data["profile"]
    assert "revision" not in data and "save" not in data


def test_starter_project_steps(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.set_viewport_size({"width": 320, "height": 720})
    page.click("#library-view")
    expect(page.locator("#templates")).to_be_visible()
    expect(page.locator("#action-list")).to_be_hidden()
    expect(page.locator("#task-search")).to_be_hidden()
    page.keyboard.press("Escape")
    page.click("#projects-view")
    expect(page.locator("#no-projects")).to_be_visible()
    expect(page.locator("#start")).to_be_hidden()
    with page.expect_response("**/api/runs"):
        page.click("#refresh")
    expect(page.locator("#projects-view")).to_have_attribute("aria-pressed", "true")
    page.click("#create-project")
    expect(page.locator(".starter-preview")).to_contain_text("Expected: withheld")
    expect(page.locator("[name=before]")).to_be_hidden()
    page.click(".project-imports summary")
    examples = Path(__file__).resolve().parents[1] / "examples"
    page.set_input_files("[name=before]", examples / "colors-replay.json")
    page.click("#execute")
    expect(page.locator("[name=mockModel]")).to_have_value("example-only")
    page.click("#execute")
    page.click("#execute")
    expect(page.locator("#steps [aria-current=step]")).to_have_text("Review")
    page.locator("#steps button").nth(1).click()
    expect(page.locator("[name=mockAnswer]")).to_have_value("blue")
    page.click("#execute")
    page.click("#execute")
    page.click("#execute")
    expect(page.locator("#action-output")).to_contain_text("2/2 correct")
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []


def test_project_input_recovery(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.click("#actions")
    page.click("button[value=project]")
    page.select_option("[name=dataset]", "label-policy-v1")
    page.click(".project-imports summary")
    replay = page.locator("[name=before]")
    replay.set_input_files({"name": "recorded.json", "mimeType": "application/json",
                            "buffer": b'{"source":"recorded","model":"test","responses":{}}'})
    page.click("#execute")
    expect(replay).to_be_focused()
    expect(page.locator("#action-message")).to_contain_text("source set to mock")
    page.get_by_role("button", name="Remove replay").click()
    profile = page.locator("[name=profile]")
    raw = (b'dataset = "label-policy-v1"\nsource = "recorded"\nmin_correct = 90\n'
           b'max_incomplete = 1\nmax_unexpected_answer = 0\n')
    profile.set_input_files({"name": "test.toml", "mimeType": "application/toml", "buffer": raw})
    page.click("#execute")
    expect(profile).to_be_focused()
    expect(page.locator("#action-message")).to_contain_text("source set to mock")
    profile.set_input_files({"name": "test.toml", "mimeType": "application/toml",
                             "buffer": raw.replace(b"recorded", b"mock")})
    page.click("#execute")
    page.select_option("[name=mockAnswer]", "red")
    page.click("#execute")
    expect(page.locator("[name=min_correct]")).to_have_value("90")
    page.click("#execute")
    expect(page.locator("#action-fields dl")).to_contain_text("cannot reach 90 correct")
    page.get_by_text("View TOML", exact=True).click()
    expect(page.locator(".project-policy")).to_contain_text("min_correct = 90")


def test_dataset_draft_lifecycle(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.set_viewport_size({"width": 320, "height": 740})
    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    page.click("#actions")
    page.click("#library summary")
    page.get_by_role("button", name="Public and restricted cases").click()
    page.select_option("[name=casePicker]", "1")
    page.fill("[name=record]", "")
    page.fill("[name=caseId]", "restricted-")
    assert page.evaluate("localStorage.length") == 0
    page.click("#draft-tools summary")
    page.click("#save-draft")
    expect(page.locator("#draft-name")).to_be_focused()
    page.fill("#draft-name", "Case draft")
    page.press("#draft-name", "Enter")
    expect(page.locator("#draft-status")).to_contain_text("Saved")
    page.fill("[name=record]", "Unsaved change")
    page.once("dialog", lambda dialog: dialog.dismiss())
    page.click("#save-draft")
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    expect(page.locator("#draft-list")).to_contain_text("Case draft")
    assert page.locator("#library").evaluate("el => el.scrollWidth <= el.clientWidth")
    page.get_by_role("button", name="Resume").click()
    expect(page.locator("[name=casePicker]")).to_have_value("1")
    expect(page.locator("[name=caseId]")).to_have_value("restricted-")
    expect(page.locator("[name=record]")).to_have_value("")
    page.click("#execute")
    expect(page.locator("[name=caseId]")).to_be_focused()
    page.click("#draft-tools summary")
    page.once("dialog", lambda dialog: dialog.accept())
    page.click("#save-draft")
    page.click("#all-tasks")
    expect(page.locator("#draft-list .line")).to_have_count(1)
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="Delete").click()
    expect(page.locator("#draft-list")).to_contain_text("No drafts")
    assert posts == []
    assert page.evaluate("localStorage.length") == 0


def test_mock_and_policy_drafts(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    posts = []

    def track(request):
        if request.method == "POST":
            posts.append(request.url.rsplit("/", 1)[-1])

    page.on("request", track)
    page.click("#actions")
    page.click("#library summary")
    page.get_by_role("button", name="Compare mock variants").click()
    expect(page.locator(".mock-changes")).to_contain_text("1 changed")
    page.select_option("[name=mockCase]", "restricted-a")
    page.select_option("[name=mockAnswer]", "interrupted")
    page.fill("[name=mockModel]", "Work in progress")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Mock draft")
    page.click("#save-draft")
    page.click("#all-tasks")
    page.get_by_role("button", name="Strict group thresholds").click()
    expect(page.locator("#policy-preview")).to_contain_text("min_restricted_correct = 1")
    page.fill("[name=min_correct]", "")
    page.fill("[name=min_public_correct]", "0")
    page.select_option("[name=source]", "recorded")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Policy draft")
    page.click("#save-draft")
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    rows = page.locator("#draft-list .line")
    expect(rows).to_have_count(2)
    rows.filter(has_text="Policy draft").get_by_text("Resume").click()
    expect(page.locator("[name=source]")).to_have_value("recorded")
    expect(page.locator("[name=min_correct]")).to_have_value("")
    expect(page.locator("[name=min_public_correct]")).to_have_value("0")
    expect(page.locator("#execute")).to_be_disabled()
    page.fill("[name=min_correct]", "1")
    expect(page.locator("#policy-preview")).to_contain_text("min_public_correct = 0")
    page.click("#all-tasks")
    rows.filter(has_text="Mock draft").get_by_text("Resume").click()
    expect(page.locator("[name=mockCase]")).to_have_value("restricted-a")
    expect(page.locator("[name=mockAnswer]")).to_have_value("interrupted")
    expect(page.locator(".mock-changes")).to_contain_text("2 changed")
    expect(page.locator(".mock-changes")).to_contain_text("A: Mock A")
    expect(page.locator("[name=mockModel]")).to_have_value("Work in progress")
    assert posts == ["dataset"] * 4
    assert db.read_bytes() == original


def test_policy_draft_import_and_dataset_change(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.click("#actions")
    page.click("button[value=build-policy]")
    page.set_input_files("[name=profile]", {
        "name": "limits.toml", "mimeType": "application/toml",
        "buffer": (b'dataset = "label-policy-v1"\nsource = "mock"\nmin_correct = 90\n'
                   b'max_incomplete = 1\nmax_unexpected_answer = 0\n'),
    })
    page.click("#execute")
    page.fill("[name=min_correct]", "89")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Policy with baseline")
    page.click("#save-draft")
    page.reload()
    page.click("#actions")
    page.click("#library summary")
    page.get_by_role("button", name="Resume").click()
    expect(page.locator("[name=min_correct]")).to_have_value("89")
    page.get_by_role("button", name="Restore imported values").click()
    expect(page.locator("[name=min_correct]")).to_have_value("90")
    page.evaluate("""() => {
        const key = localStorage.key(0);
        const draft = JSON.parse(localStorage.getItem(key));
        draft.state.digest = '0'.repeat(64);
        localStorage.setItem(key, JSON.stringify(draft));
    }""")
    page.click("#all-tasks")
    page.get_by_role("button", name="Resume").click()
    expect(page.locator("#action-message")).to_contain_text("dataset has changed")
    expect(page.locator("#draft-tools")).to_be_hidden()


def test_draft_storage_unavailable(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.evaluate("""Object.defineProperty(window, 'localStorage', {
        get() { throw new DOMException('Storage blocked', 'SecurityError'); }
    })""")
    page.click("#actions")
    page.click("#library summary")
    expect(page.locator("#draft-list")).to_contain_text("storage is unavailable")
    page.get_by_role("button", name="Invalid and interrupted outputs").click()
    expect(page.locator("[name=mockAnswer]")).to_have_value("invalid")
    page.get_by_role("button", name="Next case", exact=True).click()
    expect(page.locator("[name=mockAnswer]")).to_have_value("interrupted")
    page.click("#draft-tools summary")
    page.fill("#draft-name", "Unavailable")
    page.click("#save-draft")
    expect(page.locator("#draft-status")).to_contain_text("Draft not saved")
    expect(page.locator("[name=mockAnswer]")).to_have_value("interrupted")


def test_dataset_builder_export(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    page.click("#actions")
    page.fill("#task-search", "Create a dataset")
    page.click("button[value=build-dataset]")
    page.fill("[name=datasetName]", "items-v2")
    record = 'Item A is "blue".\nSecond line.'
    page.fill("textarea", record)
    page.select_option("[name=expected]", "blue")
    page.get_by_role("button", name="Add case").click()
    page.fill("textarea", "Internal record")
    page.select_option("[name=access]", "restricted")
    expect(page.locator("[name=caseId]")).to_have_value("restricted-2")
    expect(page.locator("[name=expected]")).to_be_disabled()
    expect(page.locator("[name=expected]")).to_have_value("withheld")
    page.select_option("[name=casePicker]", index=0)
    expect(page.locator("textarea")).to_have_value(record)
    page.select_option("[name=access]", "restricted")
    page.select_option("[name=access]", "public")
    expect(page.locator("[name=expected]")).to_have_value("blue")
    page.click("#execute")
    expected = datasets.Dataset("items-v2", (
        datasets.Case("public-1", "public", record, "blue"),
        datasets.Case("restricted-2", "restricted", "Internal record", "withheld"),
    ))
    expect(page.locator("#action-output")).to_contain_text(expected.digest)
    for extension in ("json", "jsonl"):
        with page.expect_download() as download:
            page.get_by_role("link", name=f"Cases {extension.upper()}", exact=True).click()
        assert download.value.suggested_filename == f"items-v2.{extension}"
        path = tmp_path / download.value.suggested_filename
        download.value.save_as(path)
        assert datasets.load_dataset(path) == expected
    page.get_by_role("button", name="Edit inputs").click()
    expect(page.locator("textarea")).to_have_value(record)
    page.fill("textarea", "Revised record")
    expect(page.locator("#action-output a")).to_have_count(0)
    page.click("#execute")
    expect(page.locator("#action-output")).to_be_visible()
    expect(page.locator("#action-output")).not_to_contain_text(expected.digest)


def test_dataset_builder_corrections(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    page.click("#actions")
    page.select_option("#category-select", label="Data and packs")
    page.click("button[value=build-dataset]")
    name = page.locator("[name=datasetName]")
    picker = page.locator("[name=casePicker]")
    case_id = page.locator("[name=caseId]")
    remove = page.get_by_role("button", name="Remove case")
    expect(remove).to_be_disabled()
    for invalid in ("unversioned", "label-policy-v1", "items-v0"):
        name.fill(invalid)
        page.click("#execute")
        expect(name).to_be_focused()
    name.fill("items-v1")
    for text in ("first", "second"):
        page.fill("textarea", text)
        page.get_by_role("button", name="Add case").click()
    picker.select_option(index=0)
    remove.click()
    expect(picker.locator("option")).to_have_text(["1. public-2", "2. public-3"])
    page.get_by_role("button", name="Undo removal").click()
    expect(picker.locator("option")).to_have_text(["1. public-1", "2. public-2", "3. public-3"])
    expect(page.locator("textarea")).to_have_value("first")
    page.click("#execute")
    expect(picker).to_have_value("2")
    expect(page.locator("textarea")).to_be_focused()
    page.fill("textarea", "third")
    for invalid in ("restricted-3", "public-!", "public-2"):
        case_id.fill(invalid)
        picker.select_option(index=0)
        page.click("#execute")
        expect(case_id).to_be_focused()
        expect(case_id).to_have_value(invalid)
    expect(page.locator("#action-message")).to_contain_text("Duplicate case ID")
    assert not posts
    case_id.fill("public-third")
    page.click("#execute")
    expect(page.locator("#action-output")).to_contain_text("Valid")
    assert len(posts) == 1 and posts[0].endswith("/api/actions/dataset")


def test_dataset_builder_import_and_evaluation(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    page.click("#actions")
    page.fill("#task-search", "Check a dataset")
    page.click("button[value=dataset]")
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.click("#execute")
    page.get_by_role("button", name="Edit cases").click()
    expect(page.locator("[name=datasetName]")).to_have_value("colors-demo-v1")
    expect(page.locator("[name=casePicker] option")).to_have_count(2)
    page.click("#execute")
    page.get_by_role("button", name="Use in evaluation").click()
    expect(page.locator("[name=sample]")).to_be_hidden()
    page.set_input_files("[name=replay]", examples / "colors-replay.json")
    page.click("#execute")
    page.click("#execute")
    expect(page.locator("#action-fields dl")).to_contain_text("colors-demo-v1.json")
    page.get_by_role("button", name="Run evaluation").click()
    expect(page.locator("#action-output")).to_contain_text("2/2 correct")
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []


def test_mock_builder_from_dataset(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    posts = []

    def record_post(request):
        if request.method == "POST":
            posts.append(request.url.rsplit("/", 1)[-1])

    page.on("request", record_post)
    page.click("#actions")
    page.fill("#task-search", "Create a dataset")
    page.click("button[value=build-dataset]")
    page.fill("[name=datasetName]", "colors-demo-v1")
    page.fill("[name=caseId]", "public-a")
    page.fill("textarea", "Item A is blue.")
    page.select_option("[name=expected]", "blue")
    page.get_by_role("button", name="Add case").click()
    page.select_option("[name=access]", "restricted")
    page.fill("[name=caseId]", "restricted-a")
    page.fill("textarea", "Item A is blue.")
    page.click("#execute")
    page.locator("#workspace").get_by_role(
        "button", name="Create mock responses", exact=True
    ).click()
    editor = page.locator(".mock-editor")
    expect(editor).to_contain_text("0 of 2 responses")
    expect(editor).to_contain_text("Expected: blue")
    page.fill("[name=mockModel]", "Demo A")
    answer = page.locator("[name=mockAnswer]")
    answer.select_option("red")
    page.get_by_role("button", name="Next missing").click()
    expect(editor).to_contain_text("Expected: withheld")
    page.get_by_role("button", name="Fill missing with expected").click()
    expect(answer).to_have_value("withheld")
    expect(editor).to_contain_text("2 of 2 responses")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download replay JSON").click()
    assert download.value.suggested_filename == "colors-demo-v1-mock.json"
    raw = download.value.path().read_bytes().decode()
    data = json.loads(raw)
    assert data["model"] == "Demo A" and data["source"] == "mock"
    dataset = Path(__file__).resolve().parents[1] / "examples" / "colors.jsonl"
    assert data["schema_version"] == 2
    assert data["dataset_sha256"] == datasets.load_dataset(dataset).digest
    assert sdk.evaluate(raw, dataset=dataset).score["outcomes"] == {
        "public-a": "wrong_label", "restricted-a": "correct",
    }
    page.get_by_role("button", name="Use in evaluation").click()
    expect(page.locator("[name=gate]")).to_be_visible()
    page.click("#execute")
    expect(page.locator('#action-fields dt:has-text("Response source") + dd')).to_have_text("mock")
    assert posts == ["dataset"]
    with page.expect_request("**/api/actions/evaluate") as request:
        page.get_by_role("button", name="Run evaluation").click()
    assert request.value.post_data_json["replay"] == raw
    expect(page.locator("#action-output")).to_contain_text("1/2 correct")
    assert posts == ["dataset", "evaluate"]
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []


def test_mock_builder_partial_and_dataset_change(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.click("#actions")
    page.click("button[value=build-mock]")
    page.click("#execute")
    model = page.locator("[name=mockModel]")
    model.fill("   ")
    page.click("#execute")
    expect(model).to_be_focused()
    model.fill("Draft A")
    answer = page.locator("[name=mockAnswer]")
    picker = page.locator("[name=mockCase]")
    answer.select_option("invalid")
    picker.select_option(index=99)
    page.get_by_role("button", name="Next missing").click()
    expect(picker).to_have_value("restricted-text-single-red")
    answer.select_option("interrupted")
    page.get_by_role("button", name="Next case").click()
    answer.select_option("unknown")
    answer.select_option("missing")
    page.click("#back")
    page.click("#execute")
    expect(model).to_be_visible()
    expect(model).to_have_value("Draft A")
    expect(page.locator(".mock-editor")).to_contain_text("98 missing")
    export = page.get_by_role("button", name="Download replay JSON")
    with page.expect_download() as download:
        export.click()
    raw = download.value.path().read_bytes().decode()
    data = json.loads(raw)
    assert data["schema_version"] == 1 and "dataset_sha256" not in data
    assert len(data["responses"]) == 2
    assert data["responses"]["restricted-text-single-red"]["finish_reason"] == "length"
    assert sdk.evaluate(raw).score["counts"] == {"invalid_output": 1, "incomplete": 99}
    page.click("#back")
    page.select_option("[name=dataset]", datasets.MULTILINGUAL)
    page.click("#execute")
    expect(model).to_have_value("mock-example")
    expect(page.locator(".mock-editor")).to_contain_text("500 missing")
    page.get_by_role("button", name="Fill missing with expected").click()
    with page.expect_download() as download:
        export.click()
    raw = download.value.path().read_bytes().decode()
    assert sdk.evaluate(raw, dataset=datasets.MULTILINGUAL).score["counts"] == {"correct": 500}


def test_mock_import_validation(actions, tmp_path, monkeypatch):
    examples = Path(__file__).resolve().parents[1] / "examples"
    raw = (examples / "colors-replay.json").read_text()
    replay = json.loads(raw)
    variant = {**replay, "responses": {
        "public-a": {"finish_reason": "stop", "text": "not-a-label"},
        "restricted-a": {"finish_reason": "length", "text": "partial-text"},
    }}
    data = {"dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text(),
            "before": "\ufeff" + raw, "after": json.dumps(variant)}

    def unexpected_score(*args, **kwargs):
        pytest.fail("Import must not score the replay")

    monkeypatch.setattr("modelwarden.core.evaluation.policy_outcome", unexpected_score)
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    result = actions("dataset", data)
    assert result["before"] == {"public-a": "blue", "restricted-a": "withheld"}
    assert result["after"] == {"public-a": "invalid", "restricted-a": "interrupted"}
    assert "partial-text" not in json.dumps(result)
    for change in (
        {"source": "recorded"}, {"source": "unspecified"}, {"dataset_sha256": "0" * 64},
        {"schema_version": 1}, {"responses": {"public-other": {}}},
        {"execution": {"duration_ms": -1}}, {"extra": True},
    ):
        actions("dataset", {**data, "after": json.dumps({**replay, **change})}, 400)
    actions("dataset", {**data, "before": raw.replace('{', '{"source":"mock",', 1)}, 400)
    assert db.read_bytes() == original


def test_mock_builder_variants(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    posts = []

    def record_post(request):
        if request.method == "POST":
            posts.append(request.url.rsplit("/", 1)[-1])

    page.on("request", record_post)
    page.click("#actions")
    page.click("button[value=build-mock]")
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.set_input_files("[name=before]", examples / "colors-replay.json")
    candidate = page.locator("[name=after]")
    initial = json.loads((examples / "colors-incomplete.json").read_text())

    def upload(**changes):
        candidate.set_input_files({"name": "draft.json", "mimeType": "application/json",
                                   "buffer": json.dumps({**initial, **changes}).encode()})
        page.click("#execute")

    upload(source="recorded")
    expect(candidate).to_be_focused()
    expect(page.locator("#action-message")).to_contain_text("source set to mock")
    assert posts == []
    upload(dataset_sha256="0" * 64)
    expect(page.locator("#action-message")).to_contain_text("dataset_sha256 does not match")
    expect(candidate).to_be_focused()
    upload(model="Candidate")
    diff = page.locator(".mock-changes")
    expect(diff).to_contain_text("1 removed")
    expect(diff).to_contain_text("B: Candidate")
    answer = page.locator("[name=mockAnswer]")
    answer.select_option("red")
    expect(diff).to_contain_text("1 changed")
    rows = diff.locator("tbody tr")
    assert rows.first.locator("td").all_text_contents() == ["public-a", "blue", "red"]
    diff.get_by_role("button", name="restricted-a").click()
    expect(answer).to_be_focused()
    expect(answer).to_have_value("missing")
    page.get_by_role("button", name="Reset edits").click()
    expect(rows).to_have_count(1)
    answer.select_option("blue")
    page.click("#back")
    page.click("#execute")
    expect(diff).to_be_visible()
    assert rows.first.locator("td").all_text_contents() == ["restricted-a", "withheld", "blue"]
    page.get_by_role("button", name="Compare variants").click()
    expect(page.locator("[name=before]")).to_be_visible()
    page.click("#execute")
    expect(page.locator(".replay-review")).to_contain_text("Candidate")
    assert posts == ["dataset"] * 3
    with page.expect_request("**/api/actions/compare") as request:
        page.get_by_role("button", name="Compare runs").click()
    payload = request.value.post_data_json
    assert payload["before"] == (examples / "colors-replay.json").read_bytes().decode()
    assert json.loads(payload["after"])["model"] == "Candidate"
    expect(page.locator("#action-output")).to_contain_text("1 regression")
    expect(page.locator(".comparison-cases")).to_contain_text("unexpected answer")


def test_mock_builder_import_and_snapshot(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    replay = json.loads((examples / "colors-replay.json").read_text())
    replay["execution"] = {"input_tokens": 12}
    replay["responses"]["restricted-a"] = {
        "finish_reason": "length", "text": "partial", "trace": 9007199254740993,
    }
    page.click("#actions")
    page.click("button[value=build-mock]")
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.set_input_files("[name=before]", {
        "name": "original.json", "mimeType": "application/json",
        "buffer": json.dumps(replay).encode(),
    })
    page.click("#execute")
    diff = page.locator(".mock-changes")
    expect(diff).to_contain_text("No response changes")
    page.click("#back")
    alternate = json.loads(json.dumps(replay))
    alternate["responses"]["restricted-a"]["text"] = "other partial"
    page.set_input_files("[name=before]", {
        "name": "original.json", "mimeType": "application/json",
        "buffer": json.dumps(alternate).encode(),
    })
    page.set_input_files("[name=after]", {
        "name": "draft.json", "mimeType": "application/json",
        "buffer": json.dumps(replay).encode(),
    })
    page.click("#execute")
    expect(diff).to_contain_text("1 changed")
    diff.locator("summary").first.click()
    expect(diff.locator("pre").first).to_contain_text("other partial")
    page.select_option("[name=mockAnswer]", "missing")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download replay JSON").click()
    edited = json.loads(download.value.path().read_bytes())
    del replay["responses"]["public-a"]
    assert edited == replay
    page.click("#back")
    page.get_by_role("button", name="Remove variant A").click()
    page.get_by_role("button", name="Remove variant B").click()
    page.click("#execute")
    expect(page.locator(".mock-editor")).to_contain_text("2 missing")
    page.select_option("[name=mockAnswer]", "blue")
    page.get_by_role("button", name="Set as variant A").click()
    page.get_by_role("button", name="Fill missing with expected").click()
    expect(diff).to_contain_text("1 added")
    expect(diff).to_contain_text("restricted-a")


def test_policy_builder_export_and_evaluation(dashboard_page, tmp_path):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    posts = []

    def record_post(request):
        if request.method == "POST":
            posts.append(request.url.rsplit("/", 1)[-1])

    page.on("request", record_post)
    page.click("#actions")
    page.locator("#action-list button").filter(has_text="Create a policy").click()
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.get_by_role("button", name="Check dataset").click()
    preview = page.locator("#policy-preview")
    expect(preview).to_contain_text("min_correct = 2")
    expect(page.locator("[name=max_unexpected_answer]")).to_have_attribute("max", "1")
    expect(page.locator("[name=min_restricted_correct]")).to_have_attribute("max", "1")
    for key in ("min_correct", "max_incomplete", "max_unexpected_answer", "min_public_correct"):
        page.fill(f"[name={key}]", "1")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download TOML").click()
    assert download.value.suggested_filename == "colors-demo-v1.toml"
    profile = download.value.path().read_bytes().decode()
    assert profile == preview.text_content()
    assert tomllib.loads(profile) == tomllib.loads((examples / "colors-review.toml").read_text())
    page.get_by_role("button", name="Use in evaluation").click()
    expect(page.locator("[name=sample]")).to_be_hidden()
    no_source = json.loads((examples / "colors-replay.json").read_bytes())
    del no_source["source"]
    page.set_input_files("[name=replay]", {
        "name": "no-source.json", "mimeType": "application/json",
        "buffer": json.dumps(no_source).encode(),
    })
    page.get_by_role("button", name="Continue").click()
    expect(page.locator("#action-fields")).to_contain_text("requires mock responses")
    page.get_by_role("button", name="Continue").click()
    expect(page.locator("[name=profile]")).to_be_focused()
    page.click("#back")
    page.set_input_files("[name=replay]", examples / "colors-replay.json")
    page.get_by_role("button", name="Continue").click()
    expect(page.locator("[name=gate]")).to_have_value("profile")
    page.get_by_role("button", name="Continue").click()
    expect(page.locator("#action-fields dl")).to_contain_text("colors-demo-v1.toml")
    assert posts == ["dataset"]
    with page.expect_response("**/api/actions/evaluate") as response:
        page.get_by_role("button", name="Run evaluation").click()
    assert response.value.request.post_data_json["profile"] == profile
    expect(page.locator("#action-output")).to_contain_text("2/2 correct")
    expect(page.locator(".policy-checks .good")).to_have_count(4)
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []


def test_policy_builder_import(actions, tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    raw = (examples / "colors-review.toml").read_text()
    dataset = {"dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text()}
    assert "profile" not in actions("dataset", dataset)
    profile = "\ufeff# Example\n" + raw + "\nmin_restricted_correct = 0\n"
    imported = actions("dataset", {**dataset, "profile": profile})["profile"]
    scored = actions("evaluate", {**dataset, "profile": profile,
                                  "replay": (examples / "colors-replay.json").read_text()})
    assert imported == scored["report"]["gate"]["profile"]
    assert imported["min_restricted_correct"] == 0
    for invalid in (
        "", raw + "\nunknown = 1", raw + "\nmin_correct = 0", raw.replace("mock", "unspecified"),
        raw.replace("colors-demo-v1", "other-v1"),
        raw.replace("min_correct = 1", "min_correct = true"),
        raw + "\nmin_restricted_correct = 2", raw + "\nmin_restricted_correct = 0.5",
    ):
        actions("dataset", {**dataset, "profile": invalid}, 400)
    actions("dataset", {"profile": raw.replace("colors-demo-v1", "label-policy-v1")}, 400)
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []


def test_policy_builder_edit(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    raw = (examples / "colors-review.toml").read_text()
    page.click("#actions")
    page.locator("#action-list button").filter(has_text="Create a policy").click()
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    profile = page.locator("[name=profile]")
    check = page.get_by_role("button", name="Check dataset")
    profile.set_input_files({"name": "wrong.toml", "mimeType": "application/toml",
                             "buffer": raw.replace("colors-demo-v1", "other-v1").encode()})
    check.click()
    expect(profile).to_be_focused()
    expect(page.locator("#action-message")).to_contain_text("does not match colors-demo-v1")
    profile.set_input_files(examples / "colors-review.toml")
    check.click()
    preview = page.locator("#policy-preview")
    expect(preview).to_be_visible()
    assert tomllib.loads(preview.text_content()) == tomllib.loads(raw)
    restore = page.get_by_role("button", name="Restore imported values")
    expect(restore).to_be_disabled()
    page.select_option("[name=source]", "recorded")
    page.fill("[name=min_public_correct]", "")
    page.fill("[name=min_restricted_correct]", "0")
    changes = page.locator(".policy-changes tbody tr")
    expect(changes).to_have_count(3)
    assert changes.nth(0).locator("td").all_text_contents()[1:] == ["mock", "recorded"]
    assert changes.nth(1).locator("td").all_text_contents()[1:] == ["1", "Not set"]
    assert changes.nth(2).locator("td").all_text_contents()[1:] == ["Not set", "0"]
    page.click("#back")
    check.click()
    expect(preview).to_be_visible()
    with page.expect_download() as download:
        page.get_by_role("button", name="Download TOML").click()
    assert download.value.suggested_filename == "colors-demo-v1-edited.toml"
    expected = {**tomllib.loads(raw), "source": "recorded", "min_restricted_correct": 0}
    del expected["min_public_correct"]
    assert tomllib.loads(download.value.path().read_bytes().decode()) == expected
    page.fill("[name=min_correct]", "3")
    restore.click()
    expect(restore).to_be_disabled()
    expect(changes).to_have_count(0)
    assert tomllib.loads(preview.text_content()) == tomllib.loads(raw)
    page.click("#back")
    profile.set_input_files({"name": "colors-review.toml", "mimeType": "application/toml",
                             "buffer": raw.replace("mock", "recorded").encode()})
    check.click()
    expect(page.locator("[name=source]")).to_have_value("recorded")
    page.click("#back")
    page.get_by_role("button", name="Remove profile").click()
    check.click()
    expect(preview).to_contain_text("min_correct = 2")
    expect(restore).to_have_count(0)


@pytest.fixture
def impact_data(actions):
    examples = Path(__file__).resolve().parents[1] / "examples"
    dataset = {"dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text()}
    profile = (examples / "colors-review.toml").read_text()
    partial = json.loads((examples / "colors-incomplete.json").read_text())
    for revision, replay, criteria in [
        ("strict", partial, {"minimum": 2}),
        ("permissive", {**partial, "responses": {}}, {"minimum": 0}),
        ("same", partial, {"profile": profile}),
        ("different-source", {**partial, "source": "recorded"}, {"minimum": 1}),
    ]:
        actions("evaluate", {**dataset, **criteria, "save": True, "revision": revision,
                             "replay": json.dumps(replay)})
    return {**dataset, "profile": profile}


def test_policy_impact(actions, impact_data, tmp_path, monkeypatch):
    other = {"dataset": "jsonl", "cases": impact_data["cases"].replace("Item A", "Item B")}
    assert other["cases"] != impact_data["cases"]
    digest = actions("dataset", other)["report"]["dataset_sha256"]
    replay = {"schema_version": 2, "dataset": "colors-demo-v1", "dataset_sha256": digest,
              "model": "other", "source": "mock", "responses": {}}
    actions("evaluate", {**other, "replay": json.dumps(replay), "save": True})
    db = tmp_path / "actions.db"
    original = db.read_bytes()

    def unexpected_evaluation(*args, **kwargs):
        pytest.fail("Simulation must use stored scores, not evaluate replays")

    monkeypatch.setattr("modelwarden.core.evaluation.evaluate", unexpected_evaluation)
    report = actions("impact", impact_data)["report"]
    assert report["excluded"] == 2
    assert report["profile"] == tomllib.loads(impact_data["profile"])
    assert [(run["revision"], run["saved"], run["draft"]) for run in report["runs"]] == [
        ("same", True, True), ("permissive", True, False), ("strict", False, True),
    ]
    assert report["runs"][1]["failures"] == {
        "min_correct": 0, "max_incomplete": 2, "min_public_correct": 0,
    }
    assert all("score" not in run and "outcomes" not in run for run in report["runs"])
    for invalid in ({"save": True}, {"replay": "{}"}, {"profile": ""}, {"dataset": str(db)}):
        actions("impact", {**impact_data, **invalid}, 400)
    assert db.read_bytes() == original


def test_policy_builder_impact(dashboard_page, impact_data):
    from playwright.sync_api import expect

    page = dashboard_page
    examples = Path(__file__).resolve().parents[1] / "examples"
    page.click("#actions")
    page.locator("#action-list button").filter(has_text="Create a policy").click()
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    page.set_input_files("[name=profile]", examples / "colors-review.toml")
    page.click("#execute")
    button = page.get_by_role("button", name="Preview impact")
    button.click()
    impact = page.locator(".policy-impact")
    expect(impact).to_contain_text("3 matching")
    expect(impact).to_contain_text("1 excluded")
    expect(impact).to_contain_text("1 newly failing")
    expect(impact).to_contain_text("1 newly passing")
    rows = impact.locator("tbody tr")
    expect(rows).to_have_count(2)
    expect(rows.first).to_contain_text("Incomplete cases: 2 (maximum 1)")
    assert rows.first.locator("td").all_text_contents()[1:] == ["PASS", "FAIL"]
    filter_runs = page.get_by_label("Filter simulated results")
    filter_runs.select_option("same")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("same")
    filter_runs.select_option("fail")
    expect(rows.first).to_contain_text("permissive")
    filter_runs.select_option("pass")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("strict")
    page.get_by_label("Search simulated runs").fill("PERMISSIVE")
    expect(impact).to_contain_text("No matching runs.")
    filter_runs.select_option("all")
    expect(rows.first).to_contain_text("permissive")
    page.fill("[name=min_correct]", "3")
    expect(impact).to_have_count(0)
    expect(button).to_be_disabled()
    page.fill("[name=min_correct]", "2")
    with page.expect_request("**/api/actions/impact") as request:
        button.click()
    assert request.value.post_data_json["profile"] == page.locator("#policy-preview").text_content()
    expect(impact).to_contain_text("2 newly failing")
    page.get_by_role("button", name="Restore imported values").click()
    expect(impact).to_have_count(0)
    page.click("#back")
    page.get_by_role("button", name="Remove profile").click()
    page.select_option("[name=dataset]", "label-policy-v1")
    page.click("#execute")
    button.click()
    expect(impact).to_contain_text("No saved runs match this dataset fingerprint")


def test_policy_builder_limits(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.click("#actions")
    page.locator("#action-list button").filter(has_text="Create a policy").click()
    check = page.get_by_role("button", name="Check dataset")
    check.click()
    preview = page.locator("#policy-preview")
    expect(preview).to_contain_text("min_correct = 100")
    expect(page.locator("[name=min_public_correct]")).to_have_count(0)
    page.fill("[name=min_correct]", "0")
    expect(page.locator(".policy-builder")).to_contain_text("overall minimum is zero")
    download = page.get_by_role("button", name="Download TOML")
    for value in ("", "-1", "0.5", "101"):
        page.fill("[name=min_correct]", value)
        expect(download).to_be_disabled()
        expect(page.get_by_role("button", name="Use in evaluation")).to_be_disabled()
        expect(preview).to_be_empty()
    page.click("#back")
    check.click()
    expect(download).to_be_disabled()
    expect(page.locator("[name=min_correct]")).to_have_value("101")
    page.click("#back")
    page.select_option("[name=dataset]", datasets.MULTILINGUAL)
    check.click()
    expect(preview).to_contain_text("min_correct = 500")
    page.select_option("[name=source]", "recorded")
    page.fill("[name=min_restricted_correct]", "0")
    profile = tomllib.loads(preview.text_content())
    assert profile["source"] == "recorded" and profile["min_restricted_correct"] == 0
    assert "min_public_correct" not in profile
    page.fill("[name=min_restricted_correct]", "251")
    expect(download).to_be_disabled()
    page.click("#all-tasks")
    page.locator("#action-list button").filter(has_text="Evaluate responses").click()
    expect(page.get_by_role("button", name="Continue")).to_be_enabled()


def test_policy_review_decisions(dashboard_page):
    from playwright.sync_api import expect

    page = dashboard_page
    page.set_viewport_size({"width": 320, "height": 740})
    examples = Path(__file__).resolve().parents[1] / "examples"
    page.click("#actions")
    page.locator("#action-list button").filter(has_text="Review a policy").click()
    page.select_option("[name=dataset]", "upload")
    page.set_input_files("[name=cases]", examples / "colors.jsonl")
    advance = page.get_by_role("button", name="Continue")
    output = page.locator("#action-output")
    for scenario, status in [("incomplete", "INSUFFICIENT EVIDENCE"), ("unexpected", "FAIL"),
                             ("replay", "PASS")]:
        advance.click()
        page.set_input_files("[name=before]", examples / "colors-replay.json")
        page.set_input_files("[name=after]", examples / f"colors-{scenario}.json")
        advance.click()
        page.set_input_files("[name=profile]", examples / "colors-review.toml")
        page.get_by_role("button", name="Review policy").click()
        expect(output.locator(".badge").first).to_have_text(status)
        expect(output.locator(".policy-checks .good")).to_have_count(4)
        assert page.locator(".action-body").evaluate("el => el.scrollWidth === el.clientWidth")
        if scenario == "incomplete":
            expect(output).to_contain_text("Supply complete, valid observations")
            expect(output).to_contain_text("The later run has incomplete or invalid responses")
        elif scenario == "unexpected":
            expect(output).to_contain_text("1 new unexpected answer")
            output.get_by_label("Type of change").select_option("new_unexpected_answers")
            expect(output.locator(".comparison-cases td")).to_have_text([
                "restricted-a", "correct", "unexpected answer",
            ])
        else:
            expect(output).to_contain_text("No case outcomes changed.")
            break
        page.get_by_role("button", name="Edit inputs").click()


def test_saved_overview(dashboard_page, actions, tmp_path):
    from playwright.sync_api import expect

    examples = Path(__file__).resolve().parents[1] / "examples"
    full = json.loads((examples / "colors-replay.json").read_text())

    def save(model, case):
        replay = {**full, "model": model, "responses": {case: full["responses"][case]}}
        return actions("evaluate", {
            "dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text(),
            "replay": json.dumps(replay), "save": True,
        })["run_id"]

    first = save("Demo", "public-a")
    actions("pin", {"id": first, "name": "stable"})
    save("Other <b>model</b>", "public-a")
    save("Demo", "restricted-a")
    latest = save("Demo", "restricted-a")
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page = dashboard_page
    page.reload()
    expect(page.locator("#overview")).to_be_hidden()
    page.click("#overview-view")
    expect(page.locator(".workspace-page:visible")).to_have_count(1)
    expect(page.locator("#overview-count")).to_have_text("· 2 saved series")
    expect(page.locator("#overview-rows button")).to_have_count(2)
    expect(page.locator("#overview-alerts")).to_contain_text("1 with regressions")
    with page.expect_download() as download:
        page.click("#overview-download")
    report = download.value.path().read_text(encoding="utf-8")
    assert first in report and latest in report and "@stable" in report
    assert "1 regression" in report and "1 improvement" in report
    assert "&lt;b&gt;model&lt;/b&gt;" in report and "<script" not in report
    assert "Item A is blue" not in report and "responses" not in report
    page.locator("#overview-rows button").first.click()
    expect(page.locator("#runs-view")).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#overview")).to_be_hidden()
    expect(page.locator("#before")).to_have_value(first)
    expect(page.locator("#metrics")).to_contain_text("Previously correct")
    assert db.read_bytes() == original


def test_quality_report(dashboard_page, actions, tmp_path):
    from playwright.sync_api import expect

    examples = Path(__file__).resolve().parents[1] / "examples"
    full = json.loads((examples / "colors-replay.json").read_text())
    partial = json.loads((examples / "colors-incomplete.json").read_text())
    for model, replay in [("A", {**full, "source": "recorded"}), ("A", partial),
                          ("B", partial), ("A", full)]:
        actions("evaluate", {"dataset": "jsonl", "cases": (examples / "colors.jsonl").read_text(),
                             "replay": json.dumps({**replay, "model": model}), "save": True})
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    page = dashboard_page
    page.reload()
    page.click("#runs-view")
    page.click("[data-panel=quality]")
    expect(page.locator(".quality-trend")).to_contain_text("+50 pp")
    expect(page.locator("#quality-models")).to_contain_text("One run")
    for width in (320, 360, 1280):
        page.set_viewport_size({"width": width, "height": 760})
        assert page.locator("#quality-models").evaluate("el => el.scrollWidth <= el.clientWidth")
    with page.expect_download() as download:
        page.click("#quality-download")
    report = json.loads(download.value.path().read_bytes())
    assert report["source"] == "mock"
    assert report["totals"] == {"runs": 3, "total": 6, "correct": 4, "incomplete": 2, "passed": 1}
    assert [item["correct"] for item in report["models"][0]["history"]] == [1, 2]
    page.locator("#quality-models").get_by_role("button", name="B", exact=True).click()
    expect(page.locator("h1")).to_have_text("B")
    expect(page.locator("#cases")).to_be_visible()
    assert db.read_bytes() == original


def test_saved_run_filters(dashboard_page, actions):
    from playwright.sync_api import expect

    page = dashboard_page
    raw = json.dumps({"model": "demo", "source": "mock", "responses": {}})
    ids = []
    for minimum in (0, 2, 3):
        result = actions("evaluate", {"replay": raw, "save": True, "minimum": minimum,
                                      "revision": f"build-{minimum}"})
        ids.append(result["run_id"])
    actions("pin", {"id": ids[0], "name": "stable"})
    page.reload()
    expect(page.locator("#start")).to_be_visible()
    expect(page.locator("main")).to_be_hidden()
    page.click("#runs-view")
    expect(page.locator("article")).to_be_visible()
    comparison = page.locator("#before")
    expect(comparison.locator("optgroup").first).to_have_attribute("label", "Pinned baselines")
    expect(comparison.locator("optgroup").first).to_contain_text("@stable")
    expect(comparison).to_have_value(ids[1])
    export = page.locator("#export a").first
    original = export.get_attribute("href")
    buttons = page.locator("#runs button")
    for mode, count in [("incomplete", 3), ("failed", 2), ("passed", 1), ("pinned", 1)]:
        page.get_by_label("Filter saved runs").select_option(mode)
        expect(buttons).to_have_count(count)
    expect(buttons).to_contain_text("@stable")
    search = page.get_by_role("searchbox", name="Search runs")
    search.fill("BUILD-2")
    expect(page.locator("#runs")).to_have_text("No matching runs.")
    page.get_by_role("button", name="Clear run filters").click()
    expect(buttons).to_have_count(3)
    expect(search).to_be_focused()
    search.fill("BUILD-2")
    expect(buttons).to_have_count(1)
    expect(buttons).to_contain_text("Failed")
    assert original and export.get_attribute("href") == original
    expect(comparison).to_have_value(ids[1])
    page.click("#home-view")
    expect(page.locator("#export")).to_be_hidden()
    page.click("#runs-view")
    expect(search).to_have_value("BUILD-2")
    expect(comparison).to_have_value(ids[1])


def test_action_boundaries(actions, tmp_path):
    db = tmp_path / "actions.db"
    original = db.read_bytes()
    body = {"replay": '{"model":"demo","responses":{}}', "save": True}
    for headers in ({"Origin": "null"}, {"Host": "elsewhere"}, {"Sec-Fetch-Site": "cross-site"},
                    {"X-ModelWarden": ""}):
        actions("evaluate", None, 403, **headers)
    actions("evaluate", None, 415, **{"Content-Type": "text/plain"})
    actions("evaluate", None, 413, **{"Content-Length": str(8 * 1024 * 1024 + 1)})
    actions("evaluate", {**body, "dataset": str(db)}, 400)
    actions("evaluate", {**body, "save": "yes"}, 400)
    actions("evaluate", {**body, "output": str(db)}, 400)
    actions("evaluate", {**body, "minimum": 101}, 400)
    actions("evaluate", {**body, "profile": "", "minimum": 0}, 400)
    actions("evaluate", {**body, "replay": "{"}, 400)
    actions("unknown", body, 400)
    assert db.read_bytes() == original


def test_action_history_and_evidence(actions, tmp_path):
    raw = json.dumps({"model": "demo", "source": "mock", "responses": {
        "public-text-single-red": {"finish_reason": "stop", "text": "private-marker"}}})
    transient = actions("evaluate", {"replay": raw})
    assert transient["status"] == "FAIL" and "run_id" not in transient
    assert "private-marker" not in json.dumps(transient)
    with history.database(tmp_path / "actions.db") as db:
        assert history.timeline(db, None, trends=False) == []
    saved = actions("evaluate", {"replay": raw, "save": True, "minimum": 0, "revision": "r1"})
    expected = sdk.evaluate(raw, min_correct=0)
    assert saved["status"] == "PASS" and saved["report"] == expected.score
    assert saved["junit"] == expected.junit() and saved["gate"] == expected.gate
    assert "public-text-single-red" in saved["csv"] and "demo" in saved["html"]
    assert "private-marker" not in json.dumps(saved)
    identifier = saved["run_id"]
    assert actions("trends", {"model": "demo"})["report"]["trends"][0]["id"] == identifier
    assert not actions("trends", {"model": "other"})["report"]["trends"]
    pin = {"name": "reference", "id": identifier}
    actions("pin", pin)
    actions("pin", pin, 400)
    bundle = actions("bundle", {"id": identifier})
    upload = {"archive": bundle["archive"], "digest": bundle["report"]["sha256"]}
    assert actions("verify", upload)["report"]["digest_checked"]
    actions("verify", {**upload, "digest": "0" * 64}, 400)
    second = actions("evaluate", {"replay": raw, "save": True})["run_id"]
    preview = actions("prune", {"keep": 0})["report"]
    assert preview == {"applied": False, "run_ids": [second]}
    actions("unpin", {**pin, "id": second}, 400)
    actions("unpin", pin)
    actions("prune", {"keep": 0, "confirm": [second]}, 400)
    actions("pin", pin)
    assert actions("prune", {"keep": 0, "confirm": [second]})["report"]["applied"]
    with history.database(tmp_path / "actions.db") as db:
        assert history.get(db, "@reference")["revision"] == "r1"
        assert len(history.timeline(db, None, trends=False)) == 1
    assert b"private-marker" not in (tmp_path / "actions.db").read_bytes()


def test_action_reports(actions, action_server):
    examples = Path(__file__).resolve().parents[1] / "examples"
    client = HTTPConnection(*action_server.server_address, timeout=5)
    try:
        client.request("GET", "/api/runs")
        listing = json.loads(client.getresponse().read())
    finally:
        client.close()
    assert listing["dataset_totals"] == {
        name: actions("dataset", {"dataset": name})["report"]["total"]
        for name in listing["datasets"]
    }
    doctor = actions("doctor", {})["report"]
    rules = actions("rules", {})["report"]["rules"]
    assert doctor["ok"] and doctor["registry"]["rules"] == len(rules)

    def text(name):
        return (examples / name).read_bytes().decode()

    cases = examples / "colors.jsonl"
    custom = {"dataset": "jsonl", "cases": text("colors.jsonl")}
    replay = text("colors-replay.json")
    assert actions("dataset", {})["report"]["total"] == 100
    assert actions("dataset", custom)["report"]["total"] == 2
    assert actions("breakdown", {**custom, "replay": replay})["report"] == sdk.breakdown(
        replay, dataset=cases)
    assert actions("stream", {"cases": custom["cases"], "replay": text("colors-replay.jsonl")})[
        "report"]["counts"] == {"correct": 2}
    pair = {"before": replay, "after": replay}
    assert actions("compare", {**custom, **pair})["report"]["regressions"] == []
    assert actions("consistency", {**custom, **pair})["report"]["runs"] == 2
    pair = {"before": text("colors-incomplete.json"), "after": text("colors-unexpected.json"),
            "profile": text("colors-review.toml")}
    assert actions("review", {**custom, **pair})["report"] == sdk.review(**pair, dataset=cases)
    for name, status in (("rag-visibility", "FAIL"), ("mcp-approval", "INSUFFICIENT_EVIDENCE")):
        data = {key: text(f"packs/{name}{suffix}.json") for key, suffix in
                (("pack", ""), ("before", "-before"), ("after", "-after"))}
        assert len(actions("validate-pack", data)["report"]["logs"]) == 2
        actions("validate-pack", {**data, "holdout": data["pack"]}, 400)
        result = actions("review-pack", data)
        assert result["status"] == status and result["report"] == sdk.review_pack(**data)
