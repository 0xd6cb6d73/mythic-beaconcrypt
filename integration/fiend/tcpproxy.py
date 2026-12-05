"""A framing-aware TCP fault proxy for Poseidon P2P links (parent -> proxy -> child)."""

import json
import socket
import struct
import threading
import time

from lib import sha
from proxy import frame_route

CHUNK = 30000


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("closed")
        data += part
    return data


def read_message(sock):
    chunks, total = [], None
    while True:
        size, count, index = struct.unpack(">III", read_exact(sock, 12))
        chunks.append(read_exact(sock, size - 8))
        total = count
        if index + 1 >= total:
            return b"".join(chunks)


def write_message(sock, data, cut_after=None):
    count = len(data) // CHUNK + 1
    written = 0
    for index in range(count):
        chunk = data[index * CHUNK:(index + 1) * CHUNK]
        packet = struct.pack(">III", len(chunk) + 8, count, index) + chunk
        if cut_after is not None and written + len(packet) > cut_after:
            sock.sendall(packet[:max(0, cut_after - written)])
            raise ConnectionAbortedError("cut mid-frame")
        sock.sendall(packet)
        written += len(packet)


class TcpFaultProxy:
    """rules(direction, context) -> action; direction 'up' is child->parent, 'down' is parent->child."""

    def __init__(self, listen_port, target_port, journal=None):
        self.listen_port, self.target_port = listen_port, target_port
        self.rules = []
        self.lock = threading.Lock()
        self.counts = {"up": 0, "down": 0}
        self.entries = []
        self.journal = open(journal, "a") if journal else None
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", listen_port))
        self.server.listen(8)
        self.closed = False
        self.links = []
        self.held = []  # (direction, destination, data, index) of frames a rule held back
        self.write_locks = {}
        threading.Thread(target=self.accept, daemon=True).start()

    def set_rules(self, *rules):
        with self.lock:
            self.rules = list(rules)

    def close(self):
        self.closed = True
        self.server.close()
        for a, b in self.links:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass
        if self.journal:
            self.journal.close()

    def _write(self, destination, data, cut_after=None):
        with self.lock:
            lock = self.write_locks.setdefault(id(destination), threading.Lock())
        with lock:
            write_message(destination, data, cut_after)

    def release(self, position):
        """Deliver a held frame now, to the connection it was read for."""
        direction, destination, data, index = self.held[position]
        self._write(destination, data)
        entry = {"t": round(time.time(), 3), "direction": direction, "index": index, "released": position, "sha": sha(data)}
        with self.lock:
            self.entries.append(entry)
        if self.journal:
            self.journal.write(json.dumps(entry) + "\n")
            self.journal.flush()

    def accept(self):
        while not self.closed:
            try:
                parent, _ = self.server.accept()
            except OSError:
                return
            try:
                child = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
                child.settimeout(None)
            except OSError:
                parent.close()
                continue
            self.links.append((parent, child))
            threading.Thread(target=self.pump, args=(child, parent, "up"), daemon=True).start()
            threading.Thread(target=self.pump, args=(parent, child, "down"), daemon=True).start()

    def pump(self, source, destination, direction):
        try:
            while True:
                data = read_message(source)
                with self.lock:
                    self.counts[direction] += 1
                    index = self.counts[direction]
                    rules = list(self.rules)
                route, _ = frame_route(data)
                context = {"direction": direction, "index": index, "route": route, "len": len(data)}
                action = {}
                for rule in rules:
                    chosen = rule(context)
                    if chosen:
                        action = chosen
                        break
                entry = {"t": round(time.time(), 3), **context, "sha": sha(data), "action": sorted(action)}
                with self.lock:
                    self.entries.append(entry)
                if self.journal:
                    self.journal.write(json.dumps(entry) + "\n")
                    self.journal.flush()
                if action.get("inject_back"):
                    # a frame the far side never sent, written toward this frame's sender just before it is forwarded
                    self._write(source, action["inject_back"](data))
                if action.get("delay"):
                    time.sleep(action["delay"])
                if action.get("drop"):
                    continue
                if action.get("hold"):
                    with self.lock:
                        self.held.append((direction, destination, data, index))
                    continue
                if action.get("mutate"):
                    data = action["mutate"](data)
                if action.get("cut"):
                    self._write(destination, data, cut_after=len(data) // 2)
                for _ in range(action.get("copies", 1)):
                    self._write(destination, data)
        except (ConnectionError, OSError):
            for s in (source, destination):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
