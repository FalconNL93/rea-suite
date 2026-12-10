"""Serve the Perfetto UI (the release's perfetto-ui.zip, tools.yml `perfetto-ui`) and one trace on the
local computer, with no request to an outside host.

  python perfetto_serve.py --ui DIR [--trace FILE] [--port 10000] [--bind 127.0.0.1] [--public-port N]

`rea-suite perfetto view` starts it, in a container (common/perfetto/Dockerfile) or, without Docker,
directly. The standard library only: the container has nothing else.

The UI is served at the root of its own origin, as Perfetto's "Embedding the Perfetto UI" asks (else
its service worker does not register), and `.wasm` goes out as application/wasm. Telemetry is off in
three layers:

1. The origin is http://perfetto.localhost:PORT. The UI turns Google Analytics on only for
   *.perfetto.dev, http://localhost:* and http://127.0.0.1:* (create_embedder.ts); any other origin
   gets the DefaultEmbedder, which has no analytics id. A request for localhost or 127.0.0.1 is
   redirected to perfetto.localhost.
2. Before the UI starts, /rea-suite-defaults.js sets its "Enable UI telemetry" setting
   (analyticsEnable in localStorage's perfettoSettings) to off.
3. Every answer carries a Content-Security-Policy that allows this origin only, plus trace_processor's
   RPC on 127.0.0.1:9001 (the UI's native accelerator): a request to any other host is blocked, also
   when a later release adds one.

A Host header that names another host is refused (DNS rebinding), and only the one trace given is
served, at /trace/<its name>.
"""

from __future__ import annotations

import argparse
import mimetypes
import posixpath
import sys
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import quote, unquote, urlsplit

HOST = "perfetto.localhost"
DEFAULT_PORT = 10000
# trace_processor_shell --httpd: the UI asks it for /status on load and uses it when it answers.
RPC = "127.0.0.1:9001"
DEFAULTS_PATH = "/rea-suite-defaults.js"
TRACE_PREFIX = "/trace/"

CSP = "; ".join(
    [
        "default-src 'self'",
        # The UI's own inline loader and its WASM engines need these; no other origin.
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        f"connect-src 'self' blob: data: http://{RPC} ws://{RPC}",
        "worker-src 'self' blob:",
        "frame-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
)

# Layer 2: the setting off before the UI reads it. The key and the id are the bundle's
# (settings_manager.ts, PERFETTO_SETTINGS_STORAGE_KEY; the analyticsEnable setting).
DEFAULTS_JS = b"""// rea-suite: the Perfetto UI's telemetry off before the UI reads its settings.
(function () {
  try {
    var key = "perfettoSettings";
    var settings = JSON.parse(localStorage.getItem(key) || "{}");
    if (settings === null || typeof settings !== "object") settings = {};
    settings.analyticsEnable = false;
    localStorage.setItem(key, JSON.stringify(settings));
  } catch (e) {}
})();
"""


def trace_url(port: int, name: str) -> str:
    """The UI's address with the trace opened (#!/?url=, fetched from the same origin)."""
    base = f"http://{HOST}:{port}"
    return f"{base}/#!/?url={base}{TRACE_PREFIX}{quote(name)}"


def ui_url(port: int) -> str:
    return f"http://{HOST}:{port}/"


class Handler(SimpleHTTPRequestHandler):
    """The UI's files from `directory`, the defaults script, and the one trace."""

    extensions_map: ClassVar[dict[str, str]] = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "text/javascript",
        ".mjs": "text/javascript",
        ".json": "application/json",
        ".map": "application/json",
        ".pftrace": "application/octet-stream",
    }

    def __init__(self, *args, trace: Path | None, public_port: int, **kwargs):
        self.trace = trace
        self.public_port = public_port
        super().__init__(*args, **kwargs)

    # --- requests ---------------------------------------------------------------------------

    def do_GET(self) -> None:
        if self._route():
            super().do_GET()

    def do_HEAD(self) -> None:
        if self._route():
            super().do_HEAD()

    def _route(self) -> bool:
        """Answers what is not a UI file itself; True to serve a file from the UI's folder."""
        host = (self.headers.get("Host") or "").lower()
        name, _, port = host.rpartition(":")
        if not name or port != str(self.public_port):
            name, port = host, ""
        if name in ("localhost", "127.0.0.1", "[::1]"):
            self._redirect(f"http://{HOST}:{self.public_port}{self.path}")
            return False
        if name != HOST:
            self.send_error(HTTPStatus.MISDIRECTED_REQUEST, "unknown host")
            return False
        path = urlsplit(self.path).path
        if path == DEFAULTS_PATH:
            self._send_bytes(DEFAULTS_JS, "text/javascript")
            return False
        if path.startswith(TRACE_PREFIX):
            self._send_trace(unquote(path[len(TRACE_PREFIX) :]))
            return False
        if path in ("/", "/index.html"):
            self._send_index()
            return False
        return True

    def _redirect(self, location: str) -> None:
        self.send_response(HTTPStatus.FOUND)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_bytes(self, body: bytes, content_type: str) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_index(self) -> None:
        """index.html with the defaults script first in <head>, so it runs before the UI."""
        page = (Path(self.directory) / "index.html").read_bytes()
        tag = f'<script src="{DEFAULTS_PATH}"></script>'.encode()
        page = page.replace(b"<head>", b"<head>\n  " + tag, 1)
        self._send_bytes(page, "text/html; charset=utf-8")

    def _send_trace(self, name: str) -> None:
        if self.trace is None or name != self.trace.name:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        try:
            with self.trace.open("rb") as f:
                size = self.trace.stat().st_size
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if self.command != "HEAD":
                    self.copyfile(f, self.wfile)
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)

    # --- every answer -----------------------------------------------------------------------

    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def translate_path(self, path: str) -> str:
        # SimpleHTTPRequestHandler already keeps a path inside `directory`; normalized here too.
        path = posixpath.normpath(unquote(urlsplit(path).path))
        return super().translate_path(path)

    def log_message(self, format: str, *args) -> None:
        sys.stderr.write("%s\n" % (format % args))


def serve(
    ui: Path, trace: Path | None, port: int, bind: str, public_port: int | None = None
) -> None:
    mimetypes.add_type("application/wasm", ".wasm")
    if not (ui / "index.html").is_file():
        sys.exit(f"no Perfetto UI in {ui} (rea-suite tools install perfetto-ui)")
    handler = partial(Handler, directory=str(ui), trace=trace, public_port=public_port or port)
    with ThreadingHTTPServer((bind, port), handler) as server:
        server.daemon_threads = True
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ui", type=Path, required=True, help="the unpacked perfetto-ui.zip")
    parser.add_argument("--trace", type=Path, help="the one trace to serve at /trace/<name>")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument(
        "--public-port", type=int, help="the port the browser uses (a container's published one)"
    )
    args = parser.parse_args(argv)
    serve(args.ui, args.trace, args.port, args.bind, args.public_port)


if __name__ == "__main__":
    main()
