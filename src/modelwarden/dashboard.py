"""Loopback-only, read-only access to an existing evaluation store."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from modelwarden.core import history, review
from modelwarden.reporters.evaluation import render

_ASSETS = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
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


def server(path: Path, port: int) -> ThreadingHTTPServer:
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    path = path.resolve()
    with history.database(path):
        pass

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def reply(self, body: bytes, mime: str, download: str | None = None):
            self.send_response(200)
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

        def do_GET(self):
            port = self.server.server_port
            host = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
            if self.headers.get("Host") != host or self.headers.get("Sec-Fetch-Site") not in (
                None, "none", "same-origin"
            ) or self.headers.get("Origin", f"http://{host}") != f"http://{host}":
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


def serve(path: Path, port: int) -> None:
    with server(path, port) as http:
        print(f"ModelWarden: http://127.0.0.1:{http.server_port}/", flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
