"""Внутрішня служба стенда lab05_vulnapp (доступна лише в ізольованій мережі bpz-isolated)."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os


class InternalHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_text(200, "ok")
            return
        if self.path == "/secret":
            self._send_text(200, "SSRF-FLAG: internal-service-reached-2026\n")
            return
        self._send_text(404, json.dumps({"error": "Not found"}))

    def _send_text(self, code: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def main() -> None:
    bind_host = os.environ.get("INTERNAL_BIND", "0.0.0.0")  # nosec B104 - ізольована мережа bpz-isolated
    HTTPServer((bind_host, 5001), InternalHandler).serve_forever()


if __name__ == "__main__":
    main()
