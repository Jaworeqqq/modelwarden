"""Loopback-only history with optional offline actions."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, urlsplit

from modelwarden.core import history, review
from modelwarden.reporters.evaluation import render

_ASSETS = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
           "/actions.js": ("actions.js", "text/javascript"),
           "/app.js": ("app.js", "text/javascript")}
_EXPORTS = {"json": "application/json", "csv": "text/csv", "html": "text/html"}


def _details(run: dict, before: dict | None, changes: dict) -> dict:
    score = run["score"]
    summary = review.label_summary(score)
    data = {"run": run, "summary": summary}
    if before is not None:
        previous = review.label_summary(before["score"])
        changes = review.label_changes(before["score"], score, changes)
        data.update(before=before, before_summary=previous, changes=changes)
        if "gate" in score:
            data["review"] = review.label_decision(previous, summary, changes, score["gate"])
    return data


def _overview(db, runs: list[dict], pins: dict) -> None:
    latest = {}
    references = {}
    pinned = set(pins.values())
    for run in runs:
        key = (run["model"], run["dataset"], run["dataset_sha256"], run["source"])
        latest[key] = (run, references.get(key))
        if run["id"] in pinned:
            references[key] = run["id"]
    for run, reference in latest.values():
        run["overview"] = {"baseline": reference}
        if reference:
            changes = history.changes(history.get(db, reference), history.get(db, run["id"]))
            run["overview"].update(regressions=len(changes["regressions"]),
                                   improvements=len(changes["improvements"]))


def server(path: Path, port: int, *, actions: bool = False) -> ThreadingHTTPServer:
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    path = path.resolve()
    with history.database(path, create=actions):
        pass
    if actions:
        from modelwarden.core import datasets

        totals = {name: len(datasets.builtin(name).cases) for name in datasets.BUILTINS}
    busy = Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def reply(self, body: bytes, mime: str, download: str | None = None, status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", f"{mime}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; "
                "base-uri 'none'; object-src 'none'; form-action 'none'"
            )
            if download:
                self.send_header("Content-Disposition", f'attachment; filename="report.{download}"')
            self.end_headers()
            self.wfile.write(body)

        def local(self, *, posting: bool = False) -> bool:
            port = self.server.server_port
            host = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
            origin = f"http://{host}"
            return (self.headers.get_all("Host") == [host]
                    and self.headers.get("Sec-Fetch-Site") in (None, "none", "same-origin")
                    and self.headers.get_all("Origin", [] if posting else [origin]) == [origin])

        def do_POST(self):
            if not actions or not self.path.startswith("/api/actions/"):
                self.send_error(501)
                return
            if not self.local(posting=True) or self.headers.get("X-ModelWarden") != "actions":
                self.send_error(403)
                return
            if self.headers.get("Content-Type") != "application/json":
                self.send_error(415)
                return
            lengths = self.headers.get_all("Content-Length", [])
            if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                    or not lengths[0].isdecimal() or len(lengths[0]) > 8):
                self.send_error(400)
                return
            size = int(lengths[0])
            if size > 8 * 1024 * 1024:
                self.send_error(413)
                return
            if not busy.acquire(blocking=False):
                self.send_error(409)
                return
            try:
                from modelwarden.dashboard_actions import execute

                self.connection.settimeout(15)
                body = self.rfile.read(size)
                if len(body) != size:
                    self.send_error(400)
                    return
                result = execute(path, self.path.removeprefix("/api/actions/"),
                                 json.loads(body.decode()))
                self.reply(json.dumps(result).encode(), "application/json")
            except (KeyError, TypeError, RecursionError, OverflowError, UnicodeError):
                self.reply(b'{"error":"Invalid or missing input"}', "application/json", status=400)
            except ValueError as exc:
                self.reply(json.dumps({"error": str(exc)[:240]}).encode(), "application/json",
                           status=400)
            except OSError:
                self.send_error(500, "Dashboard resource unavailable")
            finally:
                busy.release()

        def do_GET(self):
            if not self.local():
                self.send_error(403)
                return
            try:
                target = urlsplit(self.path)
                if target.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return
                if target.path in _ASSETS:
                    name, mime = _ASSETS[target.path]
                    self.reply((Path(__file__).with_name("web") / name).read_bytes(), mime)
                    return
                if target.path not in ("/api/runs", "/api/run", "/export"):
                    self.send_error(404)
                    return
                query = parse_qs(target.query, max_num_fields=3)
                with history.database(path) as db:
                    if target.path == "/api/runs":
                        pins = dict(db.execute("SELECT name, run_id FROM baselines ORDER BY name"))
                        data = {"runs": history.timeline(db, None, trends=False), "baselines": pins}
                        _overview(db, data["runs"], pins)
                        if actions:
                            data.update(datasets=list(totals), dataset_totals=totals)
                    else:
                        run = history.get(db, query["id"][0])
                        before = history.get(db, query["before"][0]) if "before" in query else None
                        changes = history.changes(before, run) if before is not None else {}
                        if target.path == "/api/run":
                            data = _details(run, before, changes)
                        else:
                            scores = [item["score"] for item in (before, run) if item is not None]
                if target.path == "/export":
                    kind = query["format"][0]
                    mime = _EXPORTS[kind]
                    self.reply(render(scores, kind).encode(), mime, kind)
                else:
                    self.reply(json.dumps(data).encode(), "application/json")
            except (KeyError, ValueError):
                self.send_error(400, "Invalid or incompatible selection")
            except OSError:
                self.send_error(500, "Dashboard resource unavailable")

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(path: Path, port: int, *, actions: bool = False) -> None:
    with server(path, port, actions=actions) as http:
        print(f"ModelWarden: http://127.0.0.1:{http.server_port}/", flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
