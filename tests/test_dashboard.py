"""Exercise the actual loopback service without contacting external endpoints."""
import json
from http.client import HTTPConnection
from threading import Thread

import pytest

from modelwarden.core import history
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
            assert b"#metrics" in request("/style.css")
            assert b"/api/runs" in request("/app.js")
            assert len(json.loads(request("/api/runs"))["runs"]) == 3
            selection = f"?id={second}&before={first}"
            result = json.loads(request("/api/run" + selection))
            assert result["changes"]["regressions"] == ["public-text-single-red"]
            for kind in ("json", "html", "csv"):
                assert b"public-text-single-red" in request(f"/export{selection}&format={kind}")
            request(f"/api/run?id={other}&before={first}", 400)
            request("/api/runs", 403, Host="example.invalid")
            request("/api/runs", 403, Origin="https://example.invalid")
            request("/api/runs", 501, "POST")
            request("/history.db", 404)
        finally:
            http.shutdown()
            thread.join()
    assert path.read_bytes() == initial
