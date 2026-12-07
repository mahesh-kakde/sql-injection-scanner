from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlparse

import pytest


class _MockTargetHandler(BaseHTTPRequestHandler):
    """Minimal local target site with vulnerable, reflected-safe, and edge-case forms."""

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send_html(self, status_code, body):
        payload = body.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/vuln-page":
            self._send_html(
                200,
                """
                <html><body>
                  <form method="POST" action="/vuln-submit">
                    <input type="hidden" name="csrf" value="secret-token">
                    <input type="text" name="query">
                    <input type="submit" name="btn" value="Search">
                  </form>
                </body></html>
                """,
            )
            return

        if parsed.path == "/clean-page":
            self._send_html(
                200,
                """
                <html><body>
                  <form method="GET" action="/clean-search">
                    <input type="text" name="q">
                  </form>
                  <form method="dialog"><input name="ignored"></form>
                  <form action="javascript:void(0)"><input name="js_only"></form>
                </body></html>
                """,
            )
            return

        if parsed.path == "/clean-search":
            params = parse_qs(parsed.query)
            q_val = params.get("q", [""])[0]
            self._send_html(200, f"<p>Welcome, admin! Results for: {q_val}</p>")
            return

        if parsed.path == "/json-endpoint":
            payload = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self._send_html(404, "Not Found")

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        form_data = {k: v[0] for k, v in parse_qs(body).items()}

        if parsed.path == "/vuln-submit":
            if form_data.get("csrf") != "secret-token" or form_data.get("btn") != "Search":
                self._send_html(403, "Invalid CSRF or submit field")
                return
            query = form_data.get("query", "")
            if "'" in query:
                self._send_html(500, 'sqlite3.OperationalError: near "test": syntax error')
                return
            self._send_html(200, f"<p>Found 0 items for {query}</p>")
            return

        self._send_html(404, "Not Found")


@pytest.fixture()
def mock_target_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockTargetHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()