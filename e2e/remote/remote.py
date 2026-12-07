#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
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

RECEIVED = []
RECEIVED_EDUS = []
OUR_KEY = None


def our_key():
    global OUR_KEY
    if OUR_KEY is None:
        with urllib.request.urlopen("http://edge:18016/_matrix/key/v2/server", timeout=5) as response:
            doc = json.load(response)
        OUR_KEY = doc["verify_keys"]["ed25519:1"]["key"]
    return OUR_KEY


def pem(raw_b64):
    der = bytes.fromhex("302a300506032b6570032100") + base64.b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))
    text = base64.b64encode(der).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + "\n-----END PUBLIC KEY-----\n"


def verify_signature(payload, signature):
    try:
        raw = base64.b64decode(signature + "=" * (-len(signature) % 4))
    except Exception:
        return False
    with tempfile.NamedTemporaryFile(delete=False) as keyfile:
        keyfile.write(pem(our_key()).encode())
        key_path = keyfile.name
    with tempfile.NamedTemporaryFile(delete=False) as sigfile:
        sigfile.write(raw)
        sig_path = sigfile.name
    with tempfile.NamedTemporaryFile(delete=False) as datafile:
        datafile.write(canonical(payload))
        data_path = datafile.name
    try:
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key_path, "-sigfile", sig_path, "-rawin", "-in", data_path],
            check=True,
            capture_output=True,
        )
        return True
    except Exception as error:
        print("VERIFY FAIL", error)
        return False
    finally:
        os.unlink(key_path)
        os.unlink(sig_path)
        os.unlink(data_path)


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
        elif self.path == "/received":
            self.send_json(200, {"pdus": RECEIVED})
        elif self.path == "/received/edus":
            self.send_json(200, {"edus": RECEIVED_EDUS})
        else:
            self.send_json(404, {"errcode": "M_NOT_FOUND"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            value = json.loads(self.rfile.read(length))
        except Exception:
            return self.send_json(400, {"errcode": "M_NOT_JSON"})
        if self.path.startswith("/_matrix/federation/v1/send/"):
            header = self.headers.get("Authorization", "")
            match = re.fullmatch(r'X-Matrix origin="([^"]+)",destination="([^"]+)",key="([^"]+)",sig="([^"]+)"', header)
            ok = bool(match) and match.group(1) == "example.org" and match.group(2) == NAME and verify_signature(
                {
                    "method": "PUT",
                    "uri": self.path,
                    "origin": "example.org",
                    "destination": NAME,
                    "content": value,
                },
                match.group(4),
            ) if match else False
            if not ok:
                return self.send_json(401, {"errcode": "M_UNAUTHORIZED"})
            results = {}
            for pdu in value.get("pdus", []):
                if not pdu.get("hashes", {}).get("sha256") or not pdu.get("signatures", {}).get("example.org"):
                    return self.send_json(400, {"errcode": "M_BAD_JSON"})
                base = {k: v for k, v in pdu.items() if k not in ("hashes", "signatures", "unsigned")}
                digest = base64.b64encode(hashlib.sha256(canonical(base)).digest()).decode().rstrip("=")
                if digest != pdu["hashes"]["sha256"]:
                    return self.send_json(400, {"errcode": "M_BAD_JSON"})
                results[pdu.get("event_id", "")] = {}
            RECEIVED.extend(value.get("pdus", []))
            RECEIVED_EDUS.extend(value.get("edus", []))
            return self.send_json(200, {"pdus": results})
        if self.path == "/xmatrix":
            payload = value
            if value.get("method") == "GET" or value.get("content") == {}:
                payload = {k: v for k, v in value.items() if k != "content"}
            signature = sign(payload)
            header = (
                f'X-Matrix origin="{NAME}",destination="example.org",key="{KEY_ID}",sig="{signature}"'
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

    do_PUT = do_POST


ThreadingHTTPServer(("0.0.0.0", 8448), Handler).serve_forever()
