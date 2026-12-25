"""Synthetic GitLab-compatible server for the Compose upgrade trial.

Serves only invented data. Tokens "good-token" and "slow-token" are accepted;
any other token gets 401. "slow-token" holds the personal-access-token listing
for SLOW_SECONDS so that a run can be stopped in the middle. Control endpoints
(no auth; published on 127.0.0.1 only):
  GET /control/revoke/<id>   removes a token from the listing
  GET /control/state         lists revoked token ids
"""

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ACCEPTED = {"good-token", "slow-token"}
SLOW_SECONDS = 60
USER = {"id": 17, "username": "trial-owner", "is_admin": False}
PATS = [
    {"id": 42, "user_id": 17, "name": "Trial deploy token", "active": True,
     "expires_at": "2099-01-01", "scopes": ["read_api"]},
    {"id": 43, "user_id": 17, "name": "CI reader", "active": True,
     "expires_at": "2099-06-01", "scopes": ["read_api"]},
    {"id": 44, "user_id": 17, "name": "skip-me", "active": True,
     "expires_at": "2099-03-01", "scopes": ["read_api"]},
]
REVOKED = set()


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
        if url.path.startswith("/control/revoke/"):
            REVOKED.add(int(url.path.rsplit("/", 1)[1]))
            return self._send(200, {"revoked": sorted(REVOKED)})
        if url.path == "/control/state":
            return self._send(200, {"revoked": sorted(REVOKED)})
        token = self.headers.get("PRIVATE-TOKEN") or self.headers.get("Authorization", "").replace("Bearer ", "")
        page = int(parse_qs(url.query).get("page", ["1"])[0])
        if token not in ACCEPTED:
            return self._send(401, {"message": "401 Unauthorized"})
        if url.path == "/api/v4/user":
            return self._send(200, USER)
        if url.path == "/api/v4/personal_access_tokens":
            if token == "slow-token":
                time.sleep(SLOW_SECONDS)
            listing = [p for p in PATS if p["id"] not in REVOKED]
            return self._send(200, listing if page == 1 else [])
        return self._send(200, [])

    def log_message(self, fmt, *args):
        print("mock", self.command, self.path, flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8099), Handler).serve_forever()
