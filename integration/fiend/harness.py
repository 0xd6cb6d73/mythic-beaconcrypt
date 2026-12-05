"""Scenario registry, result recording and evidence layout."""

import json
import re
import threading
import time
import traceback
from pathlib import Path

import lib

EVIDENCE = lib.EVIDENCE
RESULTS = EVIDENCE / "results.jsonl"
_lock = threading.Lock()
REGISTRY = {}


def scenario(group, name, expected):
    def wrap(fn):
        REGISTRY[name] = {"group": group, "fn": fn, "expected": expected}
        return fn
    return wrap


class Context:
    def __init__(self, mythic=None):
        self.mythic = mythic or lib.client()
        self.payloads = lib.PayloadCache(self.mythic, EVIDENCE / "payloads")


def record(name, status, expected, observed, /, **details):
    details = {("detail_" + k if k in ("scenario", "status", "expected", "observed", "time") else k): v for k, v in details.items()}
    entry = {"scenario": name, "status": status, "expected": expected, "observed": observed,
             "time": time.strftime("%Y-%m-%d %H:%M:%S"), **details}
    with _lock:
        with RESULTS.open("a") as handle:
            # a detail that is not JSON (bytes from a reply, say) must never lose the result or end the run
            handle.write(json.dumps(entry, default=lambda o: o.decode(errors="replace")
                                    if isinstance(o, (bytes, bytearray)) else repr(o)) + "\n")
    lib.log(f"{status:8} {name}: {observed[:300]}")
    return entry


def run(names, context=None):
    context = context or Context()
    for name in names:
        spec = REGISTRY[name]
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            outcome = spec["fn"](context, directory)
            status, observed, details = outcome[0], outcome[1], (outcome[2] if len(outcome) > 2 else {})
        except Exception as error:  # a crashed scenario is a result too
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-3000:]}
        details["seconds"] = round(time.monotonic() - started, 1)
        details["evidence"] = str(directory)
        record(name, status, spec["expected"], observed, group=spec["group"], **details)


def embedded_configs(binary_path):
    """Find base64 JSON initial configurations compiled into a Poseidon binary."""
    import base64
    data = Path(binary_path).read_bytes()
    found = []
    for match in re.finditer(rb"[A-Za-z0-9+/]{60,}={0,2}", data):
        try:
            decoded = base64.b64decode(match.group(0), validate=True)
        except Exception:
            continue
        if decoded.startswith(b"{") and (b"killdate" in decoded):
            try:
                found.append(json.loads(decoded))
            except ValueError:
                pass
    return found
