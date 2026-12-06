#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ.get("REMOTE_NAME", "remote:8448")
KEY = "/tmp/remote.pem"
subprocess.run(
    ["openssl", "genpkey", "-algorithm", "ed25519", "-out", KEY],
    check=True,
    capture_output=True,
)
der = subprocess.check_output(["openssl", "pkey", "-in", KEY, "-pubout", "-outform", "DER"])
PUBLIC = base64.b64encode(der[-32:]).decode().rstrip("=")
KEY_ID = "ed25519:1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(value):
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False) as data:
        data.write(canonical(value))
        path = data.name
    try:
        raw = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", KEY, "-in", path]
        )
    finally:
        os.unlink(path)
    return base64.b64encode(raw).decode().rstrip("=")


DOCUMENT = {
    "server_name": NAME,
    "valid_until_ts": int(time.time() * 1000) + 3_600_000,
    "verify_keys": {KEY_ID: {"key": PUBLIC}},
    "old_verify_keys": {},
}
DOCUMENT["signatures"] = {NAME: {KEY_ID: sign(DOCUMENT)}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/_matrix/key/v2/server":
            self.send_json(200, DOCUMENT)
        elif self.path == "/health":
            self.send_json(200, {"ok": True})
        else:
            self.send_json(404, {"errcode": "M_NOT_FOUND"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            value = json.loads(self.rfile.read(length))
        except Exception:
            return self.send_json(400, {"errcode": "M_NOT_JSON"})
        if self.path == "/xmatrix":
            signature = sign(value)
            header = (
                f'X-Matrix origin="{NAME}",key="{KEY_ID}",sig="{signature}"'
            )
            return self.send_json(200, {"header": header})
        if self.path == "/pdu":
            if "content" in value and "hashes" not in value:
                base = {k: v for k, v in value.items() if k not in ("hashes", "signatures", "unsigned")}
                digest = hashlib.sha256(canonical(base)).digest()
                value["hashes"] = {"sha256": base64.b64encode(digest).decode().rstrip("=")}
            signature = sign(value)
            value.setdefault("signatures", {}).setdefault(NAME, {})[KEY_ID] = signature
            return self.send_json(200, value)
        self.send_json(404, {"errcode": "M_NOT_FOUND"})


ThreadingHTTPServer(("0.0.0.0", 8448), Handler).serve_forever()
