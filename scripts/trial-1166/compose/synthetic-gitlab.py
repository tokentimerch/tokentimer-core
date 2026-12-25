"""Synthetic GitLab-compatible server for the Compose upgrade trial.

Serves only fixed, invented data. The good token is "good-token"; any other
token gets 401. Not a GitLab implementation: it returns the endpoints the
trial's auto-sync configurations call, and empty lists for everything else.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

GOOD_TOKEN = "good-token"
USER = {"id": 17, "username": "trial-owner", "is_admin": False}
PATS = [
    {
        "id": 42,
        "user_id": 17,
        "name": "Trial deploy token",
        "active": True,
        "expires_at": "2099-01-01",
        "scopes": ["read_api"],
    }
]


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        token = self.headers.get("PRIVATE-TOKEN") or self.headers.get("Authorization", "").replace("Bearer ", "")
        page = int(parse_qs(url.query).get("page", ["1"])[0])
        if url.path == "/api/v4/user":
            if token != GOOD_TOKEN:
                return self._send(401, {"message": "401 Unauthorized"})
            return self._send(200, USER)
        if token != GOOD_TOKEN:
            return self._send(401, {"message": "401 Unauthorized"})
        if url.path == "/api/v4/personal_access_tokens":
            return self._send(200, PATS if page == 1 else [])
        return self._send(200, [])

    def log_message(self, fmt, *args):
        print("mock", self.command, self.path, flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8099), Handler).serve_forever()
