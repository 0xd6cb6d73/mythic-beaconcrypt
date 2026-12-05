"""Raw Beaconcrypt agents for the fiend harness.

A Go helper (rawclient/) holds the beacon state with the real v0.7.6 library, on
either backend; this module does the transport straight to the HTTP C2 listener
and keeps an executable model of the receive rule each side must follow.
"""

import base64
import json
import random
import subprocess
import threading
import time
import uuid as uuidlib
from pathlib import Path

import lib
from harness import embedded_configs

BIN = Path(__file__).with_name("rawclient") / "bin"
MAX_GAP = 50
CAPACITY = 50
GET_TASKING = b'{"action":"get_tasking","tasking_size":1}'


# ---------------------------------------------------------------- the Go helper

class RawClient:
    """One rawclient process; it can hold several named beacons."""

    def __init__(self, backend, stderr_path=None):
        self.backend = backend
        self.stderr = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
        self.proc = subprocess.Popen([str(BIN / f"rawclient-{backend}")], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.stderr)
        self.lock = threading.Lock()
        hello = self.call("hello")
        if hello.get("backend") != backend:
            raise RuntimeError(f"rawclient reports backend {hello.get('backend')!r}, wanted {backend!r}")

    def call(self, op, **fields):
        body = {"op": op}
        for key, value in fields.items():
            if isinstance(value, (bytes, bytearray)):
                value = lib.b64(value)
            elif isinstance(value, list):
                value = [lib.b64(v) if isinstance(v, (bytes, bytearray)) else v for v in value]
            body[key] = value
        with self.lock:
            self.proc.stdin.write(json.dumps(body).encode() + b"\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"rawclient-{self.backend} exited with {self.proc.poll()}")
        reply = json.loads(line)
        if reply.get("kind") == "harness":
            raise RuntimeError("rawclient: " + reply["error"])
        for key in ("data",):
            if reply.get(key):
                reply[key] = base64.b64decode(reply[key])
        if reply.get("many"):
            reply["many"] = [base64.b64decode(v) for v in reply["many"]]
        for item in reply.get("outcomes") or []:
            if item.get("data"):
                item["data"] = base64.b64decode(item["data"])
        return reply

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.stderr is not subprocess.DEVNULL:
            self.stderr.close()


def material(payload):
    """The provider configuration a payload's agent pins, read from its binary."""
    for config in embedded_configs(payload["binary"]):
        if config.get("crypto_provider_config"):
            return json.loads(base64.b64decode(config["crypto_provider_config"]))
    raise RuntimeError(f"no provider configuration in {payload['binary']}")


# ---------------------------------------------------------------- CryptoFrame CBOR: [1, 2, seq, keyId, cipherText]

def _head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for code, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | code]) + value.to_bytes(size, "big")
    raise ValueError("CBOR value too large")


def _read(data, i):
    first = data[i]
    major, info = first >> 5, first & 31
    if info < 24:
        return major, info, i + 1
    size = {24: 1, 25: 2, 26: 4, 27: 8}[info]
    return major, int.from_bytes(data[i + 1:i + 1 + size], "big"), i + 1 + size


def parse_frame(data):
    if data[0] != 0x85:
        raise ValueError("not a five-element CBOR array")
    fields, i = [], 1
    for _ in range(4):
        _, value, i = _read(data, i)
        fields.append(value)
    major, length, i = _read(data, i)
    if major != 2:
        raise ValueError("cipherText is not a byte string")
    return {"version": fields[0], "kind": fields[1], "seq": fields[2], "kid": fields[3], "cipher": data[i:i + length]}


def build_frame(version, kind, seq, kid, cipher):
    return (b"\x85" + _head(0, version) + _head(0, kind) + _head(0, seq) + _head(0, kid)
            + _head(2, len(cipher)) + cipher)


# ---------------------------------------------------------------- the model

class Model:
    """The v0.7.6 receive rule: at most MAX_GAP skipped keys per frame; a full cache evicts the oldest."""

    def __init__(self):
        self.r = 0
        self.cache = []  # ascending skipped sequences still openable

    def predict(self, s):
        if s <= 0:
            return False, []
        if s <= self.r:
            return (s in self.cache), []
        if s - self.r - 1 > MAX_GAP:
            return False, []
        merged = self.cache + list(range(self.r + 1, s))
        return True, merged[:max(0, len(merged) - CAPACITY)]

    def apply(self, s):
        ok, evicted = self.predict(s)
        if ok:
            if s <= self.r:
                self.cache.remove(s)
            else:
                merged = self.cache + list(range(self.r + 1, s))
                self.cache, self.r = merged[len(evicted):], s
        return ok, evicted

    def copy(self):
        twin = Model()
        twin.r, twin.cache = self.r, list(self.cache)
        return twin


# ---------------------------------------------------------------- state rows

def state_of(callback_uuid):
    """(revision, state bytes) of the provider row behind a callback."""
    rows = lib.sql(f"""select s.revision, length(s.state_blob) from callback c
        join crypto_provider_binding b on b.id=c.crypto_provider_binding_id
        join crypto_provider_state s on s.provider_id=b.provider_id and s.namespace=b.namespace and s.state_id=b.state_id
        where c.agent_callback_id='{callback_uuid}'""")
    if len(rows) != 1:
        raise RuntimeError(f"callback {callback_uuid} has {len(rows)} provider state rows")
    return int(rows[0][0]), int(rows[0][1])


def binding_of(callback_uuid):
    rows = lib.sql(f"select crypto_provider_binding_id from callback where agent_callback_id='{callback_uuid}'")
    return rows[0][0]


def failures_on(route, since):
    """Event Feed provider failures for one route since a timestamp: [(count, message)]."""
    rows = lib.sql(f"""select count, message from operationeventlog where source like 'crypto_provider%:{route}'
        and timestamp >= '{since}' order by id""")
    return [(int(c), m) for c, m in rows]


def db_now():
    return lib.sql("select now()")[0][0]


# ---------------------------------------------------------------- a raw agent

class Frame:
    __slots__ = ("seq", "body", "wire")

    def __init__(self, seq, body, route):
        self.seq, self.body = seq, body
        self.wire = base64.b64encode(route.encode() + body)


class RawAgent:
    """A beacon that talks to Mythic's HTTP C2 listener directly.

    `up` models the provider's receive state for this agent's frames, `down`
    this agent's receive state for Mythic's replies. Sequences are counted from
    the check-in (1) on both sides.
    """

    def __init__(self, client, name, payload, pinned, port=lib.UPSTREAM_PORT):
        self.client, self.name, self.payload, self.port = client, name, payload, port
        self.pinned = pinned
        self.new_beacon()
        self.up, self.down = Model(), Model()
        self.sent = 0       # sequence of the last frame encrypted for the provider
        self.replies = 0    # sequence of the last new reply received
        self.frames = {}    # seq -> Frame
        self.kept = {}      # seq -> reply body Mythic returned for it
        self.held = {}      # reply seq -> body not yet opened
        self.stage = self.callback = None
        self.unit = None    # state revisions one accepted exchange commits
        self.trace = []

    def new_beacon(self):
        p = self.pinned
        reply = self.client.call("new", client=self.name, server_kid=p["server_kid"],
                                 server_public_key=p["server_public_key"], server_mldsa_public_key=p["server_mldsa_public_key"])
        if not reply["ok"]:
            raise RuntimeError("new beacon: " + reply["error"])

    def call(self, op, **fields):
        return self.client.call(op, client=self.name, **fields)

    def post(self, wire, timeout=60):
        status, reply = lib.direct_post(wire, self.port, timeout=timeout)
        return status, reply

    @staticmethod
    def unframe(reply, route):
        try:
            raw = base64.b64decode(reply, validate=True)
        except Exception:
            return None
        if len(raw) <= 36 or raw[:36] != route.encode():
            return None
        return raw[36:]

    # -- establishment

    def registration(self):
        """Return (wire frame, registration bytes) for a new registration; nothing is sent."""
        reply = self.call("registration")
        if not reply["ok"]:
            raise RuntimeError("registration: " + reply["error"])
        self.session_id = str(uuidlib.uuid4())
        body = json.dumps({"action": "staging", "session_id": self.session_id, "data": lib.b64(reply["data"])}).encode()
        return base64.b64encode(self.payload["uuid"].encode() + body), reply["data"]

    def staging_reply(self, wire):
        """Post a registration frame; return (status, raw reply, outer JSON or None, data bytes or None)."""
        status, reply = self.post(wire)
        body = self.unframe(reply, self.payload["uuid"]) if status == 200 else None
        outer = json.loads(body) if body else None
        data = base64.b64decode(outer["data"]) if outer and outer.get("data") else None
        return status, reply, outer, data

    def accept_staging(self, data):
        self.staging_data = data
        reply = self.call("process", data=data)
        if not reply["ok"]:
            return reply
        claims = json.loads(reply["data"])
        if claims.get("status") != "success" or claims.get("session_id") != self.session_id:
            raise RuntimeError(f"unexpected staging claims {claims}")
        self.stage = claims["uuid"]
        return reply

    def check_in(self):
        body = json.dumps({"action": "checkin", "uuid": self.payload["uuid"], "host": "fiend-raw", "user": self.name,
                           "pid": random.randint(100000, 999999), "os": "linux", "architecture": "amd64",
                           "ips": ["127.0.0.1"]}).encode()
        reply = self.call("encrypt", data=body)
        status, raw = self.post(base64.b64encode(self.stage.encode() + reply["data"]))
        sealed = self.unframe(raw, self.stage) if status == 200 else None
        if sealed is None:
            raise RuntimeError(f"check-in got HTTP {status}")
        opened = self.call("decrypt", data=sealed)
        claims = json.loads(opened["data"])
        if claims.get("status") != "success":
            raise RuntimeError(f"check-in refused: {claims}")
        self.callback = claims["id"]
        self.sent = self.replies = 1
        self.up.apply(1)
        self.down.apply(1)
        return self.callback

    def establish(self):
        wire, _ = self.registration()
        status, _, _, data = self.staging_reply(wire)
        if data is None:
            raise RuntimeError(f"registration got HTTP {status}")
        reply = self.accept_staging(data)
        if not reply["ok"]:
            raise RuntimeError("staging reply rejected: " + reply["error"])
        self.check_in()
        self.calibrate()
        return self

    # -- frames

    def seal(self, count=1, plaintext=GET_TASKING):
        reply = self.call("encrypt_many", data=plaintext, count=count)
        if not reply["ok"]:
            raise RuntimeError("encrypt: " + reply.get("error", ""))
        frames = []
        for body in reply["many"]:
            self.sent += 1
            frame = Frame(self.sent, body, self.callback)
            self.frames[self.sent] = frame
            frames.append(frame)
        return frames

    def revision(self):
        return state_of(self.callback)[0]

    def deliver(self, frame, hold_reply=False, revisions=True):
        """Post a frame and compare the outcome with the model.

        Returns a trace entry; entry['ok'] is False when Mythic, the provider or
        the reply disagree with the model.
        """
        wire = frame.wire if isinstance(frame, Frame) else frame
        seq = frame.seq if isinstance(frame, Frame) else None
        resend = seq in self.kept
        predicted, evicted = (True, []) if resend else self.up.predict(seq)
        before = self.revision() if revisions else 0
        started = time.monotonic()
        status, raw = self.post(wire)
        elapsed = time.monotonic() - started
        after = self.revision() if revisions else 0
        body = self.unframe(raw, self.callback) if status == 200 else None
        entry = {"seq": seq, "predicted": predicted, "status": status, "ms": round(elapsed * 1000), "resend": resend}
        if revisions:
            entry["revisions"] = after - before
        if evicted:
            entry["evicts"] = [evicted[0], evicted[-1], len(evicted)]
        accepted = body is not None
        good = accepted == predicted
        if revisions:
            good = good and after - before == (0 if resend or not accepted else self.unit)
        if accepted and resend:
            good = good and body == self.kept[seq]
        elif accepted:
            self.up.apply(seq)
            self.kept[seq] = body
            self.replies += 1
            entry["reply"] = self.replies
            if hold_reply:
                self.held[self.replies] = body
            else:
                opened = self.open_reply(self.replies, body)
                good = good and opened["ok"]
        entry["ok"] = good
        self.trace.append(entry)
        return entry

    def open_reply(self, rseq, body, expect_action="get_tasking"):
        """Open one of Mythic's replies and compare with the model of this agent's receive side. With expect_action
        None any JSON object is accepted and returned as "text"."""
        predicted, evicted = self.down.predict(rseq)
        reply = self.call("decrypt", data=body)
        ok = reply["ok"] == predicted and (reply["ok"] or reply.get("kind") == "ErrCrypto")
        text = None
        if reply["ok"]:
            self.down.apply(rseq)
            text = reply["data"]
            try:
                decoded = json.loads(text)
            except ValueError:
                decoded = None
            if expect_action is None:
                ok = ok and isinstance(decoded, dict)
            else:
                ok = ok and isinstance(decoded, dict) and decoded.get("action") == expect_action
        self.held.pop(rseq, None)
        return {"rseq": rseq, "predicted": predicted, "opened": reply["ok"], "kind": reply.get("kind"),
                "evicts": len(evicted), "ok": ok, "text": text.decode(errors="replace") if text else None}

    def calibrate(self):
        """Exchange once and record how many state revisions an accepted exchange commits (open and seal)."""
        frame = self.seal()[0]
        before = self.revision()
        status, raw = self.post(frame.wire)
        body = self.unframe(raw, self.callback) if status == 200 else None
        if body is None:
            raise RuntimeError(f"first exchange got HTTP {status}")
        self.unit = self.revision() - before
        self.up.apply(frame.seq)
        self.kept[frame.seq] = body
        self.replies += 1
        if not self.open_reply(self.replies, body)["ok"]:
            raise RuntimeError("first reply did not open")
        if self.unit < 1:
            raise RuntimeError(f"an exchange committed {self.unit} revisions")

    def fill(self, count):
        """Skip `count` frames and deliver the next, leaving `count` keys cached at the provider."""
        frames = self.seal(count + 1)
        entry = self.deliver(frames[-1])
        if not entry["ok"]:
            raise RuntimeError(f"fill({count}) disagreed with the model: {entry}")
        return frames[:-1]


def new_agent(client, payload, pinned, name=None):
    return RawAgent(client, name or "a" + uuidlib.uuid4().hex[:8], payload, pinned).establish()


# ---------------------------------------------------------------- provider request counts

def provider_requests(settle=True):
    """Cumulative requests Mythic has published to the provider's RPC queue (RabbitMQ management statistics).

    Statistics are emitted every few seconds, so a reading taken right after traffic waits for them to settle."""
    import subprocess

    def read():
        user, password = lib.ENV["RABBITMQ_USER"], lib.ENV["RABBITMQ_PASSWORD"]
        out = subprocess.run(["docker", "run", "--rm", "--network", "mythic_default", "alpine:3.22.1", "wget", "-qO-",
                              f"http://{user}:{password}@mythic_rabbitmq:15672/api/queues/mythic_vhost/beaconcrypt_crypto_provider_rpc"
                              "?columns=message_stats.publish"], capture_output=True, text=True, timeout=60)
        return json.loads(out.stdout)["message_stats"]["publish"]
    if not settle:
        return read()
    previous = read()
    for _ in range(10):  # statistics settle within one emission interval once traffic stops
        time.sleep(6)
        current = read()
        if current == previous:
            return current
        previous = current
    raise RuntimeError("provider request count never settled: other traffic is running; run this scenario alone")
