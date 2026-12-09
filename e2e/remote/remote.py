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
from urllib.parse import parse_qs, unquote, urlsplit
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


REFERENCE_KEYS = (
    "event_id", "type", "room_id", "sender", "state_key", "hashes", "depth",
    "prev_events", "auth_events", "origin_server_ts",
)
PRE11_KEYS = ("origin", "membership", "prev_state", "redacts")


def retained_content(pdu, version):
    content = pdu.get("content")
    if not isinstance(content, dict):
        return {}
    kind = pdu.get("type")
    if kind == "m.room.member":
        keys = ["membership"]
        if version >= 9:
            keys.append("join_authorised_via_users_server")
        if version >= 11:
            keys.append("third_party_invite")
    elif kind == "m.room.create":
        return content if version >= 11 else {"creator": content.get("creator")}
    elif kind == "m.room.join_rules":
        keys = ("join_rule", "allow")
    elif kind == "m.room.power_levels":
        keys = [
            "users", "users_default", "events", "events_default", "state_default",
            "ban", "kick", "redact",
        ]
        if version >= 11:
            keys.append("invite")
    elif kind == "m.room.history_visibility":
        keys = ("history_visibility",)
    elif kind == "m.room.aliases":
        return content if version < 6 else {}
    elif kind == "m.room.redaction":
        keys = ("redacts",) if version >= 11 else ()
    else:
        return {}
    out = {key: content[key] for key in keys if key in content}
    invite = out.get("third_party_invite")
    if isinstance(invite, dict) and "signed" in invite:
        out["third_party_invite"] = {"signed": invite["signed"]}
    return out


def reference_ids(pdu):
    ids = []
    for version in (5, 10, 11):
        redacted = {}
        for key in REFERENCE_KEYS + (PRE11_KEYS if version < 11 else ()):
            if key in pdu:
                redacted[key] = retained_content(pdu, version) if key == "content" else pdu[key]
        digest = hashlib.sha256(canonical(redacted)).digest()
        for alphabet in (base64.urlsafe_b64encode, base64.b64encode):
            ids.append("$" + alphabet(digest).decode().rstrip("="))
    return list(dict.fromkeys(ids))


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
PUSHES = []
ATTEMPTS = {}
SPLIT_413 = 0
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

    def send_bytes(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/_matrix/key/v2/server":
            self.send_json(200, DOCUMENT)
        elif parsed.path == "/health":
            self.send_json(200, {"ok": True})
        elif parsed.path == "/received":
            self.send_json(200, {"pdus": RECEIVED})
        elif parsed.path == "/received/edus":
            self.send_json(200, {"edus": RECEIVED_EDUS})
        elif parsed.path == "/attempts":
            self.send_json(200, {
                "total": sum(ATTEMPTS.values()),
                "split_413": SPLIT_413,
            })
        elif parsed.path == "/pushes":
            self.send_json(200, {"pushes": PUSHES})
        elif parsed.path == "/_matrix/federation/v1/query/profile":
            user = query.get("user_id", [""])[0]
            field = query.get("field", [None])[0]
            if user != "@remote:remote:8448":
                self.send_json(404, {"errcode": "M_NOT_FOUND"})
            elif field == "m.tz":
                self.send_json(200, {"m.tz": "Europe/London"})
            elif field == "com.example.color":
                self.send_json(200, {"com.example.color": "blue"})
            elif field:
                self.send_json(404, {"errcode": "M_NOT_FOUND"})
            else:
                self.send_json(200, {"displayname": "Remote Dave", "avatar_url": "mxc://remote:8448/avatar", "m.tz": "Europe/London", "com.example.color": "blue"})
        elif parsed.path == "/_matrix/federation/v1/query/directory":
            alias = query.get("room_alias", [""])[0]
            if alias == "#remote:remote:8448":
                self.send_json(200, {"room_id": "!remote:remote:8448", "servers": [NAME]})
            else:
                self.send_json(404, {"errcode": "M_NOT_FOUND"})
        elif parsed.path == "/_matrix/federation/v1/publicRooms":
            self.send_json(200, {"chunk": [{"room_id": "!remote:remote:8448", "name": "Remote room", "num_joined_members": 1, "world_readable": True, "guest_can_join": False}], "total_room_count_estimate": 1})
        elif parsed.path.startswith("/_matrix/federation/v1/hierarchy/"):
            room = unquote(parsed.path.rsplit("/", 1)[-1])
            self.send_json(200, {"room": {"room_id": room, "name": "Remote child", "num_joined_members": 1, "world_readable": True, "guest_can_join": False, "join_rule": "invite", "children_state": []}, "children_state": []})
        elif parsed.path.startswith("/_matrix/federation/v1/media/download/"):
            png = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000000020001e221bc330000000049454e44ae426082")
            boundary = "BOUND"
            body = (b"--BOUND\r\nContent-Type: application/json\r\n\r\n{}\r\n--BOUND\r\n"
                    b"Content-Type: image/png\r\nContent-Disposition: inline; filename=remote.png\r\n\r\n" + png + b"\r\n--BOUND--\r\n")
            self.send_bytes(200, f"multipart/mixed; boundary={boundary}", body)
        else:
            self.send_json(404, {"errcode": "M_NOT_FOUND"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            value = json.loads(self.rfile.read(length))
        except Exception:
            return self.send_json(400, {"errcode": "M_NOT_JSON"})
        if self.path == "/_matrix/push/v1/notify":
            PUSHES.append(value)
            return self.send_json(200, {"rejected": []})
        if self.path == "/_matrix/federation/v1/publicRooms":
            return self.send_json(200, {"chunk": [{"room_id": "!remote:remote:8448", "name": "Remote room", "num_joined_members": 1, "world_readable": True, "guest_can_join": False}], "total_room_count_estimate": 1})
        if self.path == "/_matrix/federation/v1/user/keys/query":
            return self.send_json(200, {
                "device_keys": {"@remote:remote:8448": {"RDEVICE": {
                    "user_id": "@remote:remote:8448", "device_id": "RDEVICE",
                    "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
                    "keys": {"ed25519:RDEVICE": PUBLIC},
                    "signatures": {"@remote:remote:8448": {"ed25519:RDEVICE": sign({"k": "v"})}},
                }}},
                "failures": {},
            })
        if self.path == "/_matrix/federation/v1/user/keys/claim":
            return self.send_json(200, {
                "one_time_keys": {"@remote:remote:8448": {"RDEVICE": {
                    "signed_curve25519:AAAA": {
                        "key": PUBLIC,
                        "signatures": {"@remote:remote:8448": {"ed25519:RDEVICE": sign({"k": "v"})}},
                    },
                }}},
                "failures": {},
            })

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
            pdus = value.get("pdus", [])
            if len(pdus) > 1 and any(
                pdu.get("content", {}).get("test_split") for pdu in pdus
            ):
                global SPLIT_413
                SPLIT_413 += 1
                return self.send_json(413, {"errcode": "M_TOO_LARGE"})
            results = {}
            for pdu in pdus:
                if not pdu.get("hashes", {}).get("sha256") or not pdu.get("signatures", {}).get("example.org"):
                    return self.send_json(400, {"errcode": "M_BAD_JSON"})
                base = {k: v for k, v in pdu.items() if k not in ("hashes", "signatures", "unsigned")}
                digest = base64.b64encode(hashlib.sha256(canonical(base)).digest()).decode().rstrip("=")
                if digest != pdu["hashes"]["sha256"]:
                    return self.send_json(400, {"errcode": "M_BAD_JSON"})
                if pdu.get("event_id"):
                    event_keys = [pdu["event_id"]]
                else:
                    event_keys = reference_ids(pdu)
                event_id = event_keys[0]
                content = pdu.get("content", {})
                if content.get("test_500"):
                    failures = ATTEMPTS.get(event_id, 0)
                    if failures < int(content["test_500"]):
                        ATTEMPTS[event_id] = failures + 1
                        return self.send_json(500, {"errcode": "M_UNKNOWN"})
                if content.get("test_pdu_error"):
                    failures = ATTEMPTS.get(event_id, 0)
                    if failures < int(content["test_pdu_error"]):
                        ATTEMPTS[event_id] = failures + 1
                        for key in event_keys:
                            results[key] = {"error": "M_UNKNOWN"}
                        continue
                if content.get("test_malformed_200"):
                    failures = ATTEMPTS.get(event_id, 0)
                    if failures < int(content["test_malformed_200"]):
                        ATTEMPTS[event_id] = failures + 1
                        return self.send_json(200, {})
                if content.get("test_missing_pdu"):
                    failures = ATTEMPTS.get(event_id, 0)
                    if failures < int(content["test_missing_pdu"]):
                        ATTEMPTS[event_id] = failures + 1
                        return self.send_json(200, {"pdus": {}})
                for key in event_keys:
                    results[key] = {}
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
