"""A programmable HTTP fault proxy between Poseidon and the HTTP C2 listener.

Each request is classified by the route UUID at the start of its base64 frame:
the payload UUID is registration, a staging UUID learned from a registration
reply is check-in, and anything else is a callback route. Rules see a context
and return an action dict; the first rule that returns one wins.
"""

import base64
import binascii
import http.client
import http.server
import json
import socket
import threading
import time

from lib import log, sha

BODY_KEEP = 1 << 20
BODY_BUDGET = 128 << 20


def frame_route(body):
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None, None
    if len(raw) < 36:
        return None, raw
    try:
        return raw[:36].decode("ascii"), raw
    except UnicodeDecodeError:
        return None, raw


class Context:
    def __init__(self, proxy, seq, path, body, headers):
        self.proxy, self.seq, self.path, self.body, self.headers = proxy, seq, path, body, headers
        self.route, self.raw = frame_route(body)
        if self.route is None:
            self.kind = "garbage"
        elif self.route == proxy.payload_uuid:
            self.kind = "register"
        elif self.route in proxy.staging:
            self.kind = "checkin"
        else:
            self.kind = "callback"
        proxy.kind_counts[self.kind] = proxy.kind_counts.get(self.kind, 0) + 1
        self.kind_index = proxy.kind_counts[self.kind]
        self.time = time.monotonic()


class FaultProxy:
    def __init__(self, port, payload_uuid, upstream_port=8088, journal=None):
        self.port, self.payload_uuid, self.upstream_port = port, payload_uuid, upstream_port
        self.rules = []
        self.lock = threading.Lock()
        self.seq = 0
        self.kind_counts = {}
        self.staging = set()
        self.sessions = []  # session_id values seen in registration replies
        self.entries = []  # journal entries (no bodies)
        self.bodies = {}  # seq -> (request body, reply body, status); bounded, see record()
        self.body_bytes = 0
        self.pinned = set()
        self.journal = open(journal, "a") if journal else None
        self.last_request_at = None
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), self._handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        if self.journal:
            self.journal.close()

    def set_rules(self, *rules):
        with self.lock:
            self.rules = list(rules)

    def requests(self, kind=None):
        return [e for e in self.entries if kind is None or e["kind"] == kind]

    def idle_for(self):
        return None if self.last_request_at is None else time.monotonic() - self.last_request_at

    # ---------------------------------------------------------------- internals

    def upstream(self, path, body, headers, timeout=200):
        connection = http.client.HTTPConnection("127.0.0.1", self.upstream_port, timeout=timeout)
        try:
            forwarded = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
            connection.request("POST", path, body=body, headers=forwarded)
            reply = connection.getresponse()
            return reply.status, reply.read()
        finally:
            connection.close()

    def learn(self, context, status, reply):
        if context.kind != "register" or status != 200:
            return
        route, raw = frame_route(reply)
        if raw is None or len(raw) <= 36:
            return
        try:
            outer = json.loads(raw[36:])
        except ValueError:
            return
        if isinstance(outer, dict) and outer.get("uuid"):
            with self.lock:
                self.staging.add(outer["uuid"])
                if outer.get("session_id") not in self.sessions:
                    self.sessions.append(outer.get("session_id"))

    def record(self, entry, body=None, reply=None):
        # Bodies are kept only up to BODY_KEEP each and BODY_BUDGET per proxy: retaining every
        # ~27 MB frame once exhausted the host's memory. The first few frames of each kind are
        # pinned (scenarios replay or inspect them); the oldest others are evicted first.
        keep = lambda b: b if b is not None and len(b) <= BODY_KEEP else None
        with self.lock:
            self.entries.append(entry)
            kept = (keep(body), keep(reply), entry.get("upstream_status"))
            self.bodies[entry["seq"]] = kept
            self.body_bytes += sum(len(b) for b in kept[:2] if b)
            if entry.get("kind_index", 99) <= 2:
                self.pinned.add(entry["seq"])
            while self.body_bytes > BODY_BUDGET:
                victim = next((seq for seq in self.bodies if seq not in self.pinned and seq != entry["seq"]), None)
                if victim is None:
                    break
                dropped = self.bodies.pop(victim)
                self.body_bytes -= sum(len(b) for b in dropped[:2] if b)
        if self.journal:
            self.journal.write(json.dumps(entry) + "\n")
            self.journal.flush()

    def _handler(self):
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                with proxy.lock:
                    proxy.seq += 1
                    seq = proxy.seq
                    context = Context(proxy, seq, self.path, body, dict(self.headers))
                    rules = list(proxy.rules)
                proxy.last_request_at = time.monotonic()
                action = {}
                for rule in rules:
                    chosen = rule(context)
                    if chosen:
                        action = chosen
                        break
                entry = {"seq": seq, "t": round(time.time(), 3), "kind": context.kind, "kind_index": context.kind_index,
                         "route": context.route, "req_len": len(body), "req_sha": sha(body),
                         "action": sorted(k for k in action if not k.startswith("_"))}
                try:
                    self.handle_action(context, action, body, entry)
                except (BrokenPipeError, ConnectionResetError, socket.timeout) as error:
                    entry["client_error"] = type(error).__name__
                    proxy.record(entry, body)

            def handle_action(self, context, action, body, entry):
                if action.get("pre_delay"):
                    time.sleep(action["pre_delay"])
                if action.get("drop_request"):
                    proxy.record(entry, body)
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                if "respond" in action:
                    status, reply = action["respond"]
                    entry.update(sent_status=status, reply_len=len(reply))
                    proxy.record(entry, body, reply)
                    self.reply(status, reply, action)
                    return
                sent = action["mutate_request"](body) if action.get("mutate_request") else body
                if sent != body:
                    entry["mutated_req_sha"] = sha(sent)
                copies = action.get("duplicate", 1)
                if copies > 1:
                    results = [None] * copies
                    threads = [threading.Thread(target=lambda i=i: results.__setitem__(i, self.safe_upstream(sent)))
                               for i in range(copies)]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join()
                    entry["duplicate_statuses"] = [r[0] for r in results]
                    entry["duplicate_reply_shas"] = [sha(r[1]) for r in results]
                    status, reply = results[0]
                else:
                    status, reply = self.safe_upstream(sent)
                entry.update(upstream_status=status, upstream_len=len(reply), upstream_sha=sha(reply))
                proxy.learn(context, status, reply)
                if action.get("post_delay"):
                    time.sleep(action["post_delay"])
                if action.get("drop_reply"):
                    proxy.record(entry, body, reply)
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                if action.get("mutate_reply"):
                    reply = action["mutate_reply"](reply)
                    entry["mutated_reply_sha"] = sha(reply)
                if action.get("status"):
                    status = action["status"]
                entry.update(sent_status=status, reply_len=len(reply))
                proxy.record(entry, body, reply)
                self.reply(status, reply, action)

            def safe_upstream(self, body):
                try:
                    return proxy.upstream(self.path, body, self.headers)
                except OSError as error:
                    return 599, str(error).encode()

            def reply(self, status, reply, action):
                self.send_response(status)
                self.send_header("Content-Length", str(len(reply)))
                for key, value in action.get("headers", {}).items():
                    self.send_header(key, value)
                self.end_headers()
                trickle = action.get("trickle")
                if trickle:
                    chunk, pause = trickle
                    for start in range(0, len(reply), chunk):
                        self.wfile.write(reply[start:start + chunk])
                        self.wfile.flush()
                        time.sleep(pause)
                else:
                    self.wfile.write(reply)

        return Handler


# ---------------------------------------------------------------- rule helpers

def when(kind=None, index=None, indices=None, after=None, predicate=None, **action):
    """Return a rule applying `action` to requests of `kind` (1-based kind_index filters)."""
    def rule(context):
        if kind is not None and context.kind != kind:
            return None
        if index is not None and context.kind_index != index:
            return None
        if indices is not None and context.kind_index not in indices:
            return None
        if after is not None and context.kind_index <= after:
            return None
        if predicate is not None and not predicate(context):
            return None
        return action
    return rule


def flip_byte(data, position_fraction=0.5, xor=0x01):
    if not data:
        return data
    position = min(len(data) - 1, int(len(data) * position_fraction))
    mutated = bytearray(data)
    mutated[position] ^= xor
    return bytes(mutated)


def flip_inside_frame(data, offset_fraction=0.5):
    """Flip one bit inside the decoded frame (after the route) and re-encode, keeping valid base64."""
    route, raw = frame_route(data)
    if raw is None or len(raw) <= 37:
        return flip_byte(data)
    position = 36 + int((len(raw) - 36) * offset_fraction)
    position = min(position, len(raw) - 1)
    mutated = bytearray(raw)
    mutated[position] ^= 0x01
    return base64.b64encode(bytes(mutated))


def reroute(data, new_route):
    route, raw = frame_route(data)
    return base64.b64encode(new_route.encode() + raw[36:])
