#!/usr/bin/env python3
"""Tiny Vault KV v2 read mock for mica-mcp tests.

Implements GET /v1/<mount>/data/<path> with X-Vault-Token validation and
GET /v1/sys/health for healthchecks. Secrets are loaded from
/runtime/vault_secrets.json at startup.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

RUNTIME_DIR = os.environ.get("RUNTIME_DIR", "/runtime")
PORT = int(os.environ.get("PORT", "8200"))


def load_fixtures():
    with open(os.path.join(RUNTIME_DIR, "vault_token"), encoding="utf-8") as f:
        token = f.read().strip()
    with open(os.path.join(RUNTIME_DIR, "vault_secrets.json"), encoding="utf-8") as f:
        secrets = json.load(f)
    return token, secrets


TOKEN, SECRETS = load_fixtures()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("vault-mock: " + (fmt % args) + "\n")

    def send_json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/v1/sys/health":
            self.send_json(200, {"initialized": True, "sealed": False, "standby": False})
            return
        if self.headers.get("X-Vault-Token", "") != TOKEN:
            self.send_json(403, {"errors": ["permission denied"]})
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) < 4 or parts[0] != "v1" or parts[2] != "data":
            self.send_json(404, {"errors": []})
            return
        mount = unquote(parts[1])
        rest = "/".join(unquote(p) for p in parts[3:])
        secret = SECRETS.get(rest)
        if secret is None:
            secret = SECRETS.get(mount + "/" + rest)
        if secret is None:
            self.send_json(404, {"errors": []})
            return
        self.send_json(
            200,
            {
                "request_id": "mica-testenv-vault-mock",
                "data": {"data": secret, "metadata": {"version": 1}},
            },
        )


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    sys.stderr.write(f"vault-mock: listening on 0.0.0.0:{PORT}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
