"""Group G: Beaconcrypt 0.7.6 end to end with raw agents.

Receive-key eviction and the pending registration, through the real library (raw
client, native or WASM backend), Mythic's HTTP C2 and server, and the provider.
Every delivery is compared with raw.Model; every provider state change is checked
against the row revision (an accepted exchange commits `unit` revisions: open and seal).

Usage: group_g.py <native|wasm> [scenario ...]
"""

import base64
import collections
import json
import random
import sys
import threading
import time
import uuid as uuidlib

import lib
import raw
from group_b import Lane, Session, db_counts, last_errors, wait_dead_or_callback
from group_c import cli, wait_mythic, wait_provider
from harness import Context, EVIDENCE, record
from proxy import frame_route, when

RAW_PAYLOAD_PORT = 18601  # the payload raw agents register against; no Poseidon runs on it


class Env:
    def __init__(self, context, backend):
        self.context, self.backend = context, backend
        self.payload = Lane(context, RAW_PAYLOAD_PORT, "native").payload
        self.pinned = raw.material(self.payload)
        self.client = raw.RawClient(backend, EVIDENCE / "logs" / f"rawclient-{backend}.stderr")

    def agent(self, name):
        return raw.new_agent(self.client, self.payload, self.pinned, f"{name}-{self.backend}")

    def unregistered(self, name):
        return raw.RawAgent(self.client, f"{name}-{self.backend}", self.payload, self.pinned)


def keep_trace(d, agent):
    with (d / f"{agent.name}.trace.jsonl").open("w") as handle:
        for entry in agent.trace:
            handle.write(json.dumps(entry) + "\n")


def flip(data, bit):
    mutated = bytearray(data)
    mutated[bit // 8] ^= 1 << (bit % 8)
    return bytes(mutated)


def median(values):
    values = sorted(values)
    return values[len(values) // 2] if values else None


# ---------------------------------------------------------------- eviction at the provider

def g01_boundary_grid(env, d):
    """Every cache fill c and gap g at and around the limits, on a fresh callback each."""
    cells = []
    for c in (0, 1, 49, 50):
        for g in (0, 1, 49, 50, 51):
            a = env.agent(f"g01-c{c}-g{g}")
            if c:
                a.fill(c)
            target = a.seal(g + 1)[-1]
            first = a.deliver(target)
            steps = [first]
            if first["status"] == 200 and first.get("evicts"):
                steps.append(a.deliver(a.frames[first["evicts"][1]]))  # newest evicted: refused, nothing committed
            if a.up.cache:
                steps.append(a.deliver(a.frames[a.up.cache[0]]))  # oldest survivor: still opens
            if first["status"] != 200:
                steps.append(a.deliver(a.seal()[0]))  # the next frame is further away still
            keep_trace(d, a)
            cells.append({"c": c, "g": g, "target": first["status"], "evicted": (first.get("evicts") or [0, 0, 0])[2],
                          "probes": [(s["seq"], s["status"]) for s in steps[1:]], "ok": all(s["ok"] for s in steps)})
    bad = [cell for cell in cells if not cell["ok"]]
    summary = " ".join(f"c{x['c']}/g{x['g']}={'acc' if x['target'] == 200 else 'rej'}"
                       f"{'-' + str(x['evicted']) if x['evicted'] else ''}{'' if x['ok'] else '(MISMATCH)'}" for x in cells)
    return ("PASS" if not bad else "FAIL", f"{len(cells) - len(bad)}/{len(cells)} cells match the model: {summary}", {"cells": cells})


def g02_sustained_upstream_loss(env, d, cycles=1000):
    """50 lost frames before every delivered one, 1000 times: 50,000 permanent losses."""
    a = env.agent("g02")
    samples, failure = [], None
    for cycle in range(1, cycles + 1):
        frames = a.seal(51)
        entry = a.deliver(frames[-1], revisions=False)
        if cycle > 2:  # only the last two cycles' frames can be probed
            for seq in range(frames[0].seq - 102, frames[0].seq - 51):
                a.frames.pop(seq, None)
        if not entry["ok"]:
            failure = {"cycle": cycle, **entry}
            break
        if cycle in (1, 2) or cycle % 100 == 0:
            revision, size = raw.state_of(a.callback)
            samples.append({"cycle": cycle, "revision": revision, "state_bytes": size, "ms": entry["ms"]})
    keep_trace(d, a)
    if failure:
        return "FAIL", f"cycle {failure['cycle']} disagreed with the model: {failure}", {"samples": samples}
    probes = [a.deliver(a.frames[a.up.cache[0] - 2]), a.deliver(a.frames[a.up.cache[0]])]  # previous cycle's last skip, this cycle's first
    latencies = [e["ms"] for e in a.trace[:cycles]]
    first, last = median(latencies[:100]), median(latencies[-100:])
    sizes = [s["state_bytes"] for s in samples[1:]]
    flat = max(sizes) - min(sizes) <= max(64, max(sizes) // 20)
    good = all(p["ok"] for p in probes) and flat and last <= 3 * max(first, 10)
    return ("PASS" if good else "FAIL",
            f"{cycles} cycles of 50 lost + 1 delivered all accepted; state {min(sizes)}..{max(sizes)} bytes from cycle 2 on; "
            f"median open {first} ms (first 100) vs {last} ms (last 100); probes {[(p['seq'], p['status']) for p in probes]}",
            {"samples": samples, "probes": probes})


def g02b_sustained_downstream_loss(env, d, cycles=20):
    """The agent's side: 50 of every 51 replies never opened, 20 times; evicted replies fail with exact ErrCrypto."""
    a = env.agent("g02b")
    failure = None
    for cycle in range(1, cycles + 1):
        for frame in a.seal(51):
            entry = a.deliver(frame, hold_reply=True, revisions=False)
            if not entry["ok"]:
                failure = {"cycle": cycle, **entry}
                break
        if failure:
            break
        newest = a.replies
        opened = a.open_reply(newest, a.held[newest])
        if not opened["ok"]:
            failure = {"cycle": cycle, **opened}
            break
    keep_trace(d, a)
    if failure:
        return "FAIL", f"cycle {failure['cycle']} disagreed with the model: {failure}", {}
    newest = a.replies
    evicted = a.open_reply(newest - 52, a.held[newest - 52])     # previous cycle's last unopened reply
    survivor = a.open_reply(newest - 50, a.held[newest - 50])    # this cycle's first unopened reply
    replay = a.open_reply(newest, a.kept[a.sent])                # the reply opened last, again
    good = evicted["ok"] and survivor["ok"] and replay["ok"]
    return ("PASS" if good else "FAIL",
            f"{cycles} cycles of 51 replies, 50 never opened, all newest opened; evicted reply -> {evicted['kind'] or 'opened'}, "
            f"surviving reply opened={survivor['opened']}, replayed reply -> {replay['kind'] or 'opened'}",
            {"probes": [evicted, survivor, replay]})


def g03_forgeries_at_the_limit(env, d):
    """Forged copies of a frame that would evict 50 keys must change nothing; then the genuine frame evicts exactly 50."""
    a, b = env.agent("g03"), env.agent("g03-other")
    a.fill(50)
    target = a.seal(51)[-1]
    other = b.seal()[0]
    parsed, other_parsed = raw.parse_frame(target.body), raw.parse_frame(other.body)
    route, body = a.callback.encode(), target.body
    wire = lambda data, r=route: base64.b64encode(r + data)
    forged = [(f"bit {i}", wire(flip(body, i))) for i in range(len(body) * 8)]
    for seq in (0, 1, a.up.r, a.up.r + 1, target.seq - 1, target.seq + 1, a.up.r + 52, a.up.r + 102, 1 << 32, (1 << 64) - 1):
        forged.append((f"seq {seq}", wire(raw.build_frame(1, 2, seq, parsed["kid"], parsed["cipher"]))))
    forged += [
        ("other callback's key ID", wire(raw.build_frame(1, 2, parsed["seq"], other_parsed["kid"], parsed["cipher"]))),
        ("other callback's route", wire(body, b.callback.encode())),
        ("version 2", wire(raw.build_frame(2, 2, parsed["seq"], parsed["kid"], parsed["cipher"]))),
        ("kind 3", wire(raw.build_frame(1, 3, parsed["seq"], parsed["kid"], parsed["cipher"]))),
        ("trailing byte", wire(body + b"\x00")),
        ("six elements", wire(b"\x86" + body[1:] + b"\x00")),
        ("commitment only", wire(raw.build_frame(1, 2, parsed["seq"], parsed["kid"], parsed["cipher"][-64:]))),
        ("empty cipherText", wire(raw.build_frame(1, 2, parsed["seq"], parsed["kid"], b""))),
    ] + [(f"truncated by {n}", wire(body[:-n])) for n in (1, 16, 64, 80, len(body) // 2)]
    since = raw.db_now()
    revisions = (a.revision(), b.revision())
    requests_before = raw.provider_requests()
    accepted, statuses, timing = [], collections.Counter(), collections.defaultdict(list)
    for label, frame in forged:
        started = time.monotonic()
        status, _ = lib.direct_post(frame)
        timing[label.split()[0]].append(round((time.monotonic() - started) * 1000))
        statuses[status] += 1
        if status == 200:
            accepted.append(label)
    unchanged = (a.revision(), b.revision()) == revisions
    reached = raw.provider_requests() - requests_before
    events = raw.failures_on(a.callback, since)
    genuine = a.deliver(target)
    probes = [a.deliver(a.frames[genuine["evicts"][1]]), a.deliver(a.frames[a.up.cache[0]])] if genuine.get("evicts") else []
    other_ok = b.deliver(other)
    keep_trace(d, a)
    good = not accepted and unchanged and reached >= len(forged) and genuine["ok"] and genuine.get("evicts", [0, 0, 0])[2] == 50 \
        and all(p["ok"] for p in probes) and other_ok["ok"]
    return ("PASS" if good else "FAIL",
            f"{len(forged)} forgeries ({len(body) * 8} single-bit flips, 10 sequence rewrites, key ID/route/version/kind/length "
            f"changes): provider requests {reached}; HTTP {dict(statuses)}, accepted {accepted[:5]}; revisions unchanged={unchanged}; Event Feed "
            f"{sum(c for c, _ in events)} failures in {len(events)} entries; then genuine evicted {genuine.get('evicts')}, "
            f"probes {[(p['seq'], p['status']) for p in probes]}, other callback ok={other_ok['ok']}; median ms "
            f"bit-flip {median(timing['bit'])}, seq rewrite {median(timing['seq'])}",
            {"events": [m[:200] for _, m in events[:8]], "timing": {k: median(v) for k, v in timing.items()}})


def g04_model_fuzz(env, d, seeds=(11, 12, 13), ops=2000):
    """Random seal/deliver/drop/forge/resend on the agent's frames and open/drop/reopen on Mythic's replies,
    every outcome checked against the model. Deliveries favour the edges of the receive window."""
    reports = []
    for seed in seeds:
        rng = random.Random(seed)
        a = env.agent(f"g04-s{seed}")
        pending, opened, counts, mismatch = [], [], collections.Counter(), None
        outcomes = collections.Counter()
        for step in range(ops):
            op = rng.choices(["seal", "deliver", "drop", "forge", "resend", "open", "drop_reply", "reopen"],
                             weights=[16, 32, 5, 7, 5, 22, 4, 3])[0]
            outcome = None
            if op == "seal":
                pending.extend(a.seal(rng.choice([1, 1, 1, 1, 1, 1, 2, 2, 3, 5, 10, 24, 49, 50, 51, 60])))
            elif op == "deliver" and pending:
                x, low, high = rng.random(), a.up.r - 55, a.up.r + 52
                window = [f for f in pending if low < f.seq <= high]
                frame = max(pending, key=lambda f: f.seq) if x < 0.3 else rng.choice(window) if x < 0.8 and window else rng.choice(pending)
                outcome = a.deliver(frame, hold_reply=True, revisions=step % 20 == 0)
                outcomes["accepted" if outcome["status"] == 200 else "refused"] += 1
                if outcome["status"] == 200:
                    pending.remove(frame)
                elif frame.seq <= a.up.r and frame.seq not in a.up.cache and rng.random() < 0.7:
                    pending.remove(frame)  # dead for good; sometimes kept to be replayed later
            elif op == "drop" and pending:
                pending.remove(rng.choice(pending))
            elif op == "forge" and (pending or a.kept):
                source = rng.choice(pending) if pending and rng.random() < 0.6 else a.frames[rng.choice(list(a.kept))]
                if rng.random() < 0.5:
                    forged = flip(source.body, rng.randrange(len(source.body) * 8))
                else:
                    parsed = raw.parse_frame(source.body)
                    forged = raw.build_frame(1, 2, max(0, a.up.r + rng.randint(-60, 60)), parsed["kid"], parsed["cipher"])
                status, _ = lib.direct_post(base64.b64encode(a.callback.encode() + forged))
                outcome = {"op": "forge", "seq": source.seq, "status": status, "ok": status != 200 or forged == source.body}
            elif op == "resend" and a.kept:
                outcome = a.deliver(a.frames[rng.choice(list(a.kept))], revisions=step % 10 == 0)
            elif op == "open" and a.held:
                rseq = max(a.held) if rng.random() < 0.4 else rng.choice(list(a.held))
                body = a.held[rseq]
                outcome = a.open_reply(rseq, body)
                outcomes["reply opened" if outcome["opened"] else "reply refused"] += 1
                if outcome["opened"]:
                    opened.append((rseq, body))
            elif op == "drop_reply" and a.held:
                a.held.pop(rng.choice(list(a.held)))
            elif op == "reopen" and opened:
                outcome = a.open_reply(*rng.choice(opened))
            if outcome is None:
                continue
            counts[op] += 1
            if not outcome["ok"]:
                mismatch = {"seed": seed, "step": step, "op": op, **outcome}
                break
        keep_trace(d, a)
        evictions = sum(e.get("evicts", [0, 0, 0])[2] for e in a.trace if e["status"] == 200)
        reports.append({"seed": seed, "counts": dict(counts), "outcomes": dict(outcomes), "evicted_keys": evictions,
                        "sent": a.sent, "replies": a.replies, "mismatch": mismatch})
        if mismatch:
            break
    bad = [r for r in reports if r["mismatch"]]
    summary = "; ".join(f"seed {r['seed']}: {sum(r['counts'].values())} checked ops {r['outcomes']}, {r['evicted_keys']} keys evicted"
                        for r in reports)
    return ("PASS" if not bad else "FAIL", (f"MISMATCH {bad[0]['mismatch']}; " if bad else "") + summary, {"reports": reports})


def g05_race(env, d, rounds=200):
    """A frame that evicts key s, posted at the same moment as the frame for s."""
    a = env.agent("g05")
    a.fill(50)
    outcomes, bad = collections.Counter(), []
    for n in range(rounds):
        oldest = a.frames[a.up.cache[0]]
        target = a.seal(2)[-1]  # skips one more key: evicts exactly `oldest`
        before = a.revision() if n % 20 == 0 else None
        barrier, result = threading.Barrier(2), {}

        def post(key, frame):
            barrier.wait()
            result[key] = a.post(frame.wire)
        threads = [threading.Thread(target=post, args=(k, f)) for k, f in (("target", target), ("oldest", oldest))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        bodies = {k: (a.unframe(v[1], a.callback) if v[0] == 200 else None) for k, v in result.items()}
        if bodies["target"] is None:
            bad.append({"round": n, "target": result["target"][0], "oldest": result["oldest"][0]})
            break
        if bodies["oldest"] is not None:
            outcomes["oldest first: both opened"] += 1
            a.up.apply(oldest.seq)
        else:
            outcomes["eviction first: oldest refused"] += 1
        a.up.apply(target.seq)
        for key in ("target", "oldest"):
            if bodies[key] is not None:
                a.kept[target.seq if key == "target" else oldest.seq] = bodies[key]
                a.replies += 1
        for body in [b for b in bodies.values() if b is not None]:  # opening order may differ from sealing order
            reply = a.call("decrypt", data=body)
            if not reply["ok"]:
                bad.append({"round": n, "reply": reply})
        for seq in range(a.down.r + 1, a.replies + 1):
            a.down.apply(seq)
        if before is not None:
            delta = a.revision() - before
            if delta != a.unit * sum(1 for b in bodies.values() if b is not None):
                bad.append({"round": n, "revisions": delta, "opened": [k for k, b in bodies.items() if b]})
        if bad:
            break
    probes = [a.deliver(a.frames[a.up.cache[0]])]
    good = not bad and all(p["ok"] for p in probes)
    return ("PASS" if good else "FAIL", f"{sum(outcomes.values())} races: {dict(outcomes)}; problems {bad[:2]}; "
                                        f"oldest survivor afterwards {probes[0]['status']}", {"outcomes": dict(outcomes)})


def g05b_burst(env, d, rounds=12):
    """Bursts of concurrent posts on one callback: the same evicting frame three times, cached frames, near and far
    future frames. Whatever the order, the evicting frame is opened once, nothing is opened twice and every reply opens."""
    problems, accepted_total, tally, first_pass = [], 0, collections.Counter(), {}
    rng = random.Random(5)
    for n in range(rounds):
        a = env.agent(f"g05b-{n}")
        a.fill(50)
        future = a.seal(60)
        evicting = future[49]                                   # gap 49 from a full cache
        frames = [evicting] * 3 + [a.frames[s] for s in rng.sample(a.up.cache, 10)] \
            + [future[i] for i in rng.sample(range(49), 6)] + [future[59]]  # future[59] opens only after a later frame
        rng.shuffle(frames)
        before = a.revision()
        barrier, results = threading.Barrier(len(frames)), [None] * len(frames)

        def post(i, frame):
            barrier.wait()
            results[i] = a.post(frame.wire)
        threads = [threading.Thread(target=post, args=(i, f)) for i, f in enumerate(frames)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(180)
        # The provider runs one request per operation and lets 8 more wait; it refuses the rest at once ("busy",
        # no effect) and Mythic answers 404. Retry every refused post in turn, as an agent resends its pending frame.
        first_pass[n] = collections.Counter(status for status, _ in results)
        for i, frame in enumerate(frames):
            if results[i][0] != 200:
                results[i] = a.post(frame.wire)
        bodies = collections.defaultdict(list)
        for frame, (status, reply) in zip(frames, results):
            body = a.unframe(reply, a.callback) if status == 200 else None
            tally[(frame is evicting, status)] += 1
            if body is not None:
                bodies[frame.seq].append(body)
        distinct = len(bodies)
        accepted_total += distinct
        evicting_bodies = bodies.get(evicting.seq, [])
        if len(evicting_bodies) != 3 or len(set(evicting_bodies)) != 1:
            problems.append({"round": n, "evicting_frame_replies": len(evicting_bodies), "distinct": len(set(evicting_bodies))})
        delta = a.revision() - before
        if delta != a.unit * distinct:
            problems.append({"round": n, "revisions": delta, "opened_frames": distinct})
        for seq, replies in bodies.items():
            opened = a.call("decrypt", data=replies[0])
            if not opened["ok"]:
                problems.append({"round": n, "reply_for": seq, "kind": opened.get("kind")})
        after = a.seal()[0]  # the next frame after the burst still opens
        status, reply = a.post(after.wire)
        if status != 200:
            problems.append({"round": n, "next_frame": status})
        if problems:
            break
    return ("PASS" if not problems else "FAIL",
            f"{len(first_pass)} of {rounds} bursts of 20 concurrent posts; served in the burst "
            f"{sorted(c[200] for c in first_pass.values())} (the rest refused busy, then retried one by one); "
            f"{accepted_total} distinct frames opened; evicting frame x3 statuses after retry "
            f"{ {k[1]: v for k, v in tally.items() if k[0]} }; others {dict((k[1], v) for k, v in tally.items() if not k[0])}; "
            f"problems {problems[:3]}", {"problems": problems})


def g07_refused_then_acceptable(env, d):
    """A frame refused for its gap becomes acceptable once earlier frames arrive: Mythic must not remember the refusal."""
    a = env.agent("g07")
    frames = a.seal(53)
    far = frames[52]
    steps = [a.deliver(far), a.deliver(frames[0]), a.deliver(far), a.deliver(frames[1]), a.deliver(far), a.deliver(far)]
    # far: gap 52 refused; gap 51 refused; gap 50 opened (evicting nothing: the cache was empty); then a resend
    keep_trace(d, a)
    good = all(s["ok"] for s in steps) and [s["status"] for s in steps] == [404, 200, 404, 200, 200, 200] and steps[-1]["resend"]
    return ("PASS" if good else "FAIL", f"far frame: {[(s['seq'], s['status'], s.get('resend')) for s in steps]}", {})


def g08_wrong_routes(env, d):
    """A genuine frame that would evict 50 keys, posted on routes it does not belong to. Mythic opens a staging-route
    message before checking its action, so a frame there could burn its key and evict 50 others."""
    a, b = env.agent("g08"), env.agent("g08-other")
    a.fill(50)
    target = a.seal(51)[-1]
    routes = [("payload UUID", env.payload["uuid"]), ("own staging UUID", a.stage), ("random UUID", str(uuidlib.uuid4())),
              ("other callback", b.callback), ("other staging UUID", b.stage)]
    before_counts = db_counts(env.payload["id"])
    revisions = (a.revision(), b.revision())
    requests_before = raw.provider_requests()
    outcomes = []
    for label, route in routes:
        status, reply = lib.direct_post(base64.b64encode(route.encode() + target.body))
        outcomes.append((label, status, len(reply)))
    requests = raw.provider_requests() - requests_before
    changed = (a.revision() - revisions[0], b.revision() - revisions[1])
    sessions = db_counts(env.payload["id"])["session_bindings"] - before_counts["session_bindings"]
    genuine = a.deliver(target)
    probes = [a.deliver(a.frames[genuine["evicts"][1]]), a.deliver(a.frames[a.up.cache[0]])] if genuine.get("evicts") else []
    keep_trace(d, a)
    good = changed == (0, 0) and sessions == 0 and genuine["ok"] and genuine.get("evicts", [0, 0, 0])[2] == 50 \
        and all(p["ok"] for p in probes) and all(o[1] != 200 for o in outcomes)
    return ("PASS" if good else "FAIL",
            f"evicting frame on wrong routes {outcomes}: provider requests {requests}, state revisions changed {changed}, "
            f"provider sessions created {sessions}; then on its own route: {genuine['status']} evicting {genuine.get('evicts')}; "
            f"probes {[(p['seq'], p['status']) for p in probes]}", {})


AUTHENTIC_NONSENSE = [
    ("not JSON", b"\x00\xffnot json at all"),
    ("JSON array", b"[1,2,3]"),
    ("empty object", b"{}"),
    ("unknown action", b'{"action":"fiend"}'),
    ("staging action", b'{"action":"staging","session_id":"00000000-0000-0000-0000-000000000000","data":"AAAA"}'),
    ("negative tasking_size", b'{"action":"get_tasking","tasking_size":-1}'),
    ("deep nesting", b'{"action":"get_tasking","x":' + b"[" * 5000 + b"]" * 5000 + b"}"),
    ("NUL padding", b'{"action":"get_tasking","tasking_size":1}' + b"\x00" * 64),
]


def g09_authentic_nonsense_at_the_limit(env, d):
    """Authentic frames at the eviction limit whose plaintext Mythic cannot use, and a second check-in on the callback
    route. The open is real (keys are evicted), so Mythic must answer consistently: an identical resend gets the same
    answer, no callback is created, and the session continues."""
    cases = list(AUTHENTIC_NONSENSE)
    cases.append(("second check-in", json.dumps({"action": "checkin", "uuid": env.payload["uuid"], "host": "fiend-second",
                                                  "user": "fiend", "pid": 4242, "os": "linux", "architecture": "amd64",
                                                  "ips": ["127.0.0.1"]}).encode()))
    rows, problems = [], []
    for i, (label, plaintext) in enumerate(cases):
        a = env.agent(f"g09-{i}")
        a.fill(50)
        a.seal(50)
        target = a.seal(1, plaintext=plaintext)[0]
        callbacks = db_counts(env.payload["id"])["callbacks"]
        before = a.revision()
        status, reply = a.post(target.wire)
        delta = a.revision() - before
        body = a.unframe(reply, a.callback) if status == 200 else None
        opened_ok, answer = True, None
        if delta:
            a.up.apply(target.seq)
        if body is not None:
            a.replies += 1
            opened = a.open_reply(a.replies, body, expect_action=None)
            opened_ok, answer = opened["ok"], opened["text"]
        resend_status, resend_reply = a.post(target.wire)
        same = resend_status == status and resend_reply == reply
        resend_body = a.unframe(resend_reply, a.callback) if resend_status == 200 else None
        if resend_body is not None and resend_body != body:  # a replacement answer is a new sealed reply
            a.replies += 1
            opened_ok = opened_ok and a.open_reply(a.replies, resend_body, expect_action=None)["ok"]
        new_callbacks = db_counts(env.payload["id"])["callbacks"] - callbacks
        nxt = a.deliver(a.seal()[0])
        rows.append({"case": label, "status": status, "revisions": delta, "reply": body is not None, "resend": resend_status,
                     "resend_same": same, "replies_open": opened_ok, "new_callbacks": new_callbacks, "next_ok": nxt["ok"],
                     "answer": answer[:200] if answer else None})
        if not (new_callbacks == 0 and nxt["ok"] and opened_ok):
            problems.append(rows[-1])
        keep_trace(d, a)
    text = "; ".join(f"{r['case']}: HTTP {r['status']}, +{r['revisions']} rev, reply={r['reply']}, resend HTTP {r['resend']} "
                     f"same={r['resend_same']}, callbacks +{r['new_callbacks']}, next ok={r['next_ok']}"
                     + (f", answer {r['answer'][:90]}" if r["answer"] else "") for r in rows)
    return ("PASS" if not problems else "FAIL", text, {"rows": rows, "problems": problems})


LIMIT = 33554432  # Beaconcrypt's inclusive limit for a complete encoded frame, and the provider's max_message_bytes


def g10_largest_frame_at_the_limit(env, d):
    """A frame of exactly 32 MiB that evicts 50 keys, after a forged frame one byte over the limit at the same place."""
    a = env.agent("g10")
    a.fill(50)
    a.seal(50)
    seq = a.sent + 1
    kid = raw.parse_frame(a.frames[a.sent].body)["kid"]
    header = len(raw.build_frame(1, 2, seq, kid, b"x" * (LIMIT - 200))) - (LIMIT - 200)
    prefix, suffix = b'{"action":"get_tasking","tasking_size":1,"pad":"', b'"}'
    plaintext = prefix + b"A" * (LIMIT - header - 80 - len(prefix) - len(suffix)) + suffix
    over = raw.build_frame(1, 2, seq, kid, b"\x5a" * (LIMIT - header + 1))
    before = a.revision()
    requests_before = raw.provider_requests()
    over_status, _ = lib.direct_post(base64.b64encode(a.callback.encode() + over), timeout=180)
    over_changed = a.revision() - before
    over_reached = raw.provider_requests() - requests_before
    target = a.seal(1, plaintext=plaintext)[0]
    size = len(target.body)
    entry = a.deliver(target)
    probes = [a.deliver(a.frames[entry["evicts"][1]]), a.deliver(a.frames[a.up.cache[0]])] if entry.get("evicts") else []
    a.frames.pop(target.seq, None)
    keep_trace(d, a)
    good = size == LIMIT and over_status != 200 and over_changed == 0 and entry["ok"] and entry.get("evicts", [0, 0, 0])[2] == 50 \
        and all(p["ok"] for p in probes)
    return ("PASS" if good else "FAIL",
            f"forged {len(over)}-byte frame at gap 50: HTTP {over_status}, reached provider {over_reached}, revisions +{over_changed}; "
            f"genuine {size}-byte frame at gap 50: HTTP {entry['status']} in {entry['ms']} ms, evicted {entry.get('evicts')}; "
            f"probes {[(p['seq'], p['status']) for p in probes]}", {})


def g11_event_feed_accuracy(env, d):
    """Operators see failures through one Event Feed entry per callback. Mythic raises an entry's count at most once a
    second across the whole server (upstream code, a global lastUpdateTime), so only failures spaced wider than that
    can be counted exactly; a burst is recorded, not judged. What the crypto-provider code decides is whether a
    different kind of failure on the same callback is visible: the source names the route, not the failure code."""
    a = env.agent("g11")
    frame = a.seal()[0]
    flipped = base64.b64encode(a.callback.encode() + flip(frame.body, len(frame.body) * 8 - 1))  # authentication fails
    parsed = raw.parse_frame(frame.body)
    wrong_kid = base64.b64encode(a.callback.encode() + raw.build_frame(1, 2, parsed["seq"], parsed["kid"] ^ 1, parsed["cipher"]))
    since = raw.db_now()
    phases = []
    for label, wire, count, pause in (("spaced authentication failures", flipped, 12, 1.5),
                                      ("burst of authentication failures", flipped, 400, 0),
                                      ("spaced route mismatches", wrong_kid, 12, 1.5)):
        before = sum(c for c, _ in raw.failures_on(a.callback, since))
        for _ in range(count):
            lib.direct_post(wire)
            time.sleep(pause)
        time.sleep(5)
        events = raw.failures_on(a.callback, since)
        total = sum(c for c, _ in events)
        phases.append({"phase": label, "sent": count, "entries": len(events), "counted": total - before, "count": total,
                       "messages": [m[-70:] for _, m in events]})
    genuine = a.deliver(frame)
    spaced_exact = phases[0]["counted"] == phases[0]["sent"] and phases[2]["counted"] == phases[2]["sent"]
    mismatch_visible = any("route_mismatch" in m for m in phases[2]["messages"])
    good = genuine["ok"] and spaced_exact and mismatch_visible
    return ("PASS" if good else "FAIL",
            f"{sum(p['sent'] for p in phases)} refused frames on one callback: "
            + "; ".join(f"{p['phase']} ({p['sent']}): counted {p['counted']}, {p['entries']} entries" for p in phases)
            + f"; route mismatch visible={mismatch_visible}; newest entry says ...{phases[-1]['messages'][-1] if phases[-1]['messages'] else None}"
            + f"; genuine frame afterwards ok={genuine['ok']}", {"phases": phases})


def concurrent_posts(agent, frames):
    """Post frames all at once; return [(status, reply)] in frame order."""
    barrier, results = threading.Barrier(len(frames)), [None] * len(frames)

    def post(i, frame):
        barrier.wait()
        results[i] = agent.post(frame.wire)
    threads = [threading.Thread(target=post, args=(i, f)) for i, f in enumerate(frames)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    return results


def g12_busy_masks_forgeries(env, d):
    """Load alone makes the provider refuse requests as busy, and Mythic files that as a failure of the callback.
    Entries collapse per callback and keep their first message, so forgeries that follow on that callback may read
    as load. An operator must still be able to tell that someone is sending forged frames."""
    a = env.agent("g12")
    since = raw.db_now()
    busy, refused = False, 0
    for _ in range(6):
        frames = a.seal(20)
        results = concurrent_posts(a, frames)
        for i, frame in enumerate(frames):  # refused posts again, one by one, as an agent resends
            if results[i][0] != 200:
                refused += 1
                results[i] = a.post(frame.wire)
        if any(status != 200 for status, _ in results):
            return "ERROR", f"genuine frames still refused after a retry: {[s for s, _ in results]}", {}
        for frame in frames:
            a.up.apply(frame.seq)
        a.replies += len(frames)
        time.sleep(2)
        if any("busy" in m for _, m in raw.failures_on(a.callback, since)):
            busy = True
            break
    if not busy:
        return "ERROR", f"no busy refusal reached the Event Feed ({refused} posts refused)", {}
    frame = a.seal()[0]
    forged = base64.b64encode(a.callback.encode() + flip(frame.body, len(frame.body) * 8 - 1))
    for _ in range(6):
        lib.direct_post(forged, a.port)
        time.sleep(1.5)
    time.sleep(5)
    events = raw.failures_on(a.callback, since)
    visible = any("authentication_failed" in m for _, m in events)
    genuine = a.deliver(frame)
    return ("PASS" if visible and genuine["ok"] else "FAIL",
            f"load: {refused} genuine posts refused busy and resent; then 6 forged frames spaced 1.5 s: Event Feed "
            f"{[(c, m[-75:]) for c, m in events]}; forgeries visible={visible}; genuine frame afterwards ok={genuine['ok']}",
            {"events": events})


def g13_forgery_flood(env, d, seconds=20, flooders=24):
    """Forged frames need no key, and Mythic sends each to the provider (G03), which serves one request per
    operation at a time. A victim callback exchanges one frame after another, resending a refused frame as Poseidon
    does, first alone and then while forgeries flood another callback's route of the same operation."""
    target, victim = env.agent("g13-target"), env.agent("g13-victim")
    template = target.seal()[0]
    forged = base64.b64encode(target.callback.encode() + flip(template.body, len(template.body) * 8 - 1))
    problems = []

    def exchanges(duration):
        done, refusals, latencies = 0, 0, []
        end = time.monotonic() + duration
        while time.monotonic() < end:
            frame = victim.seal()[0]
            started = time.monotonic()
            while True:
                try:
                    status, reply = victim.post(frame.wire, timeout=30)
                except Exception:
                    status, reply = None, None
                if status == 200:
                    break
                refusals += 1
                if time.monotonic() - started > 60:
                    problems.append({"stuck_seq": frame.seq})
                    return done, refusals, latencies
                time.sleep(0.05)
            latencies.append(time.monotonic() - started)
            victim.up.apply(frame.seq)
            victim.replies += 1
            if not victim.open_reply(victim.replies, victim.unframe(reply, victim.callback))["ok"]:
                problems.append({"reply_did_not_open": frame.seq})
            done += 1
        return done, refusals, latencies
    alone = exchanges(seconds)
    stop, lock, statuses = threading.Event(), threading.Lock(), collections.Counter()

    def flood():
        while not stop.is_set():
            try:
                status, _ = lib.direct_post(forged, target.port, timeout=30)
            except Exception as error:
                status = type(error).__name__
            with lock:
                statuses[status] += 1
    threads = [threading.Thread(target=flood, daemon=True) for _ in range(flooders)]
    for t in threads:
        t.start()
    time.sleep(1)
    try:
        flooded = exchanges(seconds)
    finally:
        stop.set()
        for t in threads:
            t.join(60)
    time.sleep(3)
    after = target.deliver(target.seal()[0])  # the flooded callback itself still works

    def describe(run):
        done, refusals, latencies = run
        ordered = sorted(latencies) or [0]
        return (f"{done} exchanges ({done / seconds:.1f}/s), {refusals} refusals resent, median "
                f"{ordered[len(ordered) // 2] * 1000:.0f} ms, worst {ordered[-1] * 1000:.0f} ms")
    ratio = flooded[0] / max(alone[0], 1)
    worst = max(flooded[2] or [0])
    good = not problems and after["ok"] and ratio >= 0.5 and worst <= 10
    return ("PASS" if good else "FAIL",
            f"victim alone: {describe(alone)}; victim during a flood of {sum(statuses.values())} forged posts "
            f"({sum(statuses.values()) / seconds:.0f}/s, HTTP {dict(statuses)}) from {flooders} senders on another "
            f"callback: {describe(flooded)}; throughput kept {ratio:.0%}; flooded callback works afterwards={after['ok']}; "
            f"problems {problems[:3]}", {"problems": problems})


def b15_abandoned_registrations(env, d, count=100):
    """A registration needs no secret beyond the operation's public server keys, which every payload binary carries,
    and the payload UUID, which every registration shows. Registrations that never check in: what does each leave
    behind, and does Mythic's retention job remove it once it is older than the provider's retention?"""
    stages, timings = [], []
    for i in range(count):
        a = raw.RawAgent(env.client, f"b15-{i}-{env.backend}", env.payload, env.pinned)
        wire, _ = a.registration()
        started = time.monotonic()
        status, _, _, data = a.staging_reply(wire)
        timings.append(time.monotonic() - started)
        if data and a.accept_staging(data).get("ok", True) is not False and getattr(a, "stage", None):
            stages.append(a.stage)
        a.call("close")
    if len(stages) != count:
        return "ERROR", f"only {len(stages)} of {count} registrations were answered", {}
    ids = ",".join(f"'{s}'" for s in stages)
    state_keys = (f"(provider_id, namespace, state_id) in (select provider_id, namespace, state_id from crypto_provider_binding "
                  f"where id in ({ids}))")

    def left():
        return {"bindings": int(lib.sql(f"select count(*) from crypto_provider_binding where id in ({ids})")[0][0]),
                "states": int(lib.sql(f"select count(*) from crypto_provider_state where {state_keys}")[0][0]),
                "state_bytes": int(lib.sql(f"select coalesce(sum(length(state_blob)),0) from crypto_provider_state where {state_keys}")[0][0]),
                "results": int(lib.sql(f"select count(*) from crypto_provider_result where {state_keys}")[0][0]),
                "exchanges": int(lib.sql(f"select count(*) from crypto_provider_exchange where session_binding_id in ({ids}) "
                                         f"or next_uuid in ({ids})")[0][0]),
                "staginginfo": int(lib.sql(f"select count(*) from staginginfo where staging_uuid in ({ids})")[0][0])}
    fresh = left()
    retention = int(lib.sql("select crypto_capabilities->>'result_retention_seconds' from consuming_container "
                            "where crypto_capabilities is not null limit 1")[0][0])
    # Age every row of these sessions past retention, then give the retention job (every minute) two runs.
    age = f"now() - make_interval(secs => {retention * 2})"
    lib.sql(f"""update crypto_provider_exchange set created_at={age} where session_binding_id in ({ids}) or next_uuid in ({ids});
        update crypto_provider_result set created_at={age} where {state_keys};
        update crypto_provider_binding set created_at={age}, updated_at={age} where id in ({ids});
        update crypto_provider_state set updated_at={age} where {state_keys};""")
    time.sleep(135)
    aged = left()
    ordered = sorted(timings)
    per = {k: round(v / count, 2) for k, v in fresh.items()}
    good = aged["bindings"] == 0 and aged["states"] == 0 and aged["staginginfo"] == 0
    return ("PASS" if good else "FAIL",
            f"{count} registrations that never check in (median {ordered[count // 2] * 1000:.0f} ms each): left behind "
            f"{fresh} (per registration {per}); after ageing them past retention ({retention} s) and two retention "
            f"runs: {aged}", {"fresh": fresh, "aged": aged})


def b14f_registration_through_another_payload(env, d):
    """Every payload of an operation pins the same provider server keys. A beacon built for payload A registers on
    payload B's UUID, which any observer of B's traffic sees in the clear; it then checks in naming B, or naming A."""
    other = Lane(env.context, 18604, "native").payload
    same_keys = raw.material(other) == env.pinned
    results = []

    def allow_a(value):
        return env.context.mythic.graphql(f'mutation{{updatePayload(payload_uuid:"{env.payload["uuid"]}",'
                                          f'callback_allowed:{"true" if value else "false"}){{status error}}}}')["updatePayload"]
    variants = (("check-in names B", other, True), ("check-in names A", env.payload, True),
                ("payload A blocked, check-in names A", env.payload, False), ("payload A blocked, check-in names B", other, False))
    try:
        for variant, checkin_payload, allowed in variants:
            if not allowed:
                allow_a(False)
            a = raw.RawAgent(env.client, f"b14f-{len(results)}-{env.backend}", other, env.pinned)
            wire, _ = a.registration()
            status, _, _, data = a.staging_reply(wire)
            staged = a.accept_staging(data) if data else {"ok": False, "kind": f"HTTP {status}"}
            landed = None
            if staged["ok"]:
                a.payload = checkin_payload
                try:
                    callback = a.check_in()
                    landed = lib.sql(f"select p.uuid from callback c join payload p on p.id=c.registered_payload_id "
                                     f"where c.agent_callback_id='{callback}'")[0][0]
                except Exception as error:
                    landed = f"refused: {str(error)[:80]}"
            if not allowed:
                allow_a(True)
            results.append({"variant": variant, "staging": staged["ok"] or staged.get("kind"),
                            "callback_payload": "B" if landed == other["uuid"] else "A" if landed == env.payload["uuid"] else landed})
    finally:
        allow_a(True)
    # A session established on payload B must not produce a callback for payload A, least of all a blocked one.
    status = "FAIL" if any(r["callback_payload"] == "A" for r in results) else "OBSERVE"
    return (status, f"payloads share server keys={same_keys}; a beacon built for payload A registering on payload B's UUID: "
                    + "; ".join(f"{r['variant']}: staging accepted={r['staging']}, callback under {r['callback_payload']}" for r in results),
            {"results": results})


def b14g_two_registrations_from_one_beacon(env, d):
    """GenerateRegistration twice on one beacon, both sent to Mythic: which reply can complete, and does the other
    leave it pending?"""
    a = env.unregistered("b14g")
    first, second = a.call("registration"), a.call("registration")
    text = f"first GenerateRegistration ok={first['ok']}, second ok={second['ok']} ({second.get('kind') or 'new bundle'})"
    if not (first["ok"] and second["ok"]):
        return ("PASS" if first["ok"] and not second["ok"] else "FAIL", text, {})
    replies = []
    for reply in (first, second):
        a.session_id = str(uuidlib.uuid4())
        body = json.dumps({"action": "staging", "session_id": a.session_id, "data": lib.b64(reply["data"])}).encode()
        status, _, outer, data = a.staging_reply(base64.b64encode(a.payload["uuid"].encode() + body))
        replies.append((a.session_id, data))
    old = a.call("process", data=replies[0][1])
    new = a.call("process", data=replies[1][1])
    text += f"; reply to the first registration -> {old.get('kind') or 'accepted'}, to the second -> {new.get('kind') or 'accepted'}"
    good = not old["ok"] and new["ok"]
    return ("PASS" if good else "OBSERVE", text, {})



def ledger_ready(a, timeout=180):
    """Wait until Mythic answers an identical resend from its ledger (no provider state is touched)."""
    seq = max(a.kept)
    lib.wait_for("Mythic answering resends", lambda: a.post(a.frames[seq].wire)[0] == 200, timeout, 3)


def g06_durable(env, d):
    """An eviction survives the provider container being recreated and Mythic's server restarting."""
    a = env.agent("g06")
    a.fill(50)
    eviction = a.deliver(a.seal(51)[-1])
    first, last, _ = eviction["evicts"]
    steps = [eviction]
    lib.docker("rm", "-f", "mythic_beaconcrypt", timeout=120)
    started = cli("start", "mythic_beaconcrypt")
    wait_provider(env.context.mythic, 300)
    ledger_ready(a)
    steps += [a.deliver(a.frames[last]), a.deliver(a.frames[a.up.cache[0]])]
    lib.docker("restart", "mythic_server", timeout=300)
    env.context.mythic = wait_mythic()
    lib.ensure_http_running(env.context.mythic)
    wait_provider(env.context.mythic, 300)
    ledger_ready(a)
    steps += [a.deliver(a.frames[first]), a.deliver(a.frames[a.up.cache[0]]), a.deliver(a.seal()[0])]
    keep_trace(d, a)
    good = all(s["ok"] for s in steps)
    return ("PASS" if good else "FAIL", f"evicted {eviction['evicts']}; after provider recreate (mythic-cli rc={started.returncode}) "
                                        f"and server restart: {[(s['seq'], s['status']) for s in steps[1:]]}", {})


# ---------------------------------------------------------------- pending registration

def forge_registration(data, other):
    yield "junk", b"not a response"
    yield "empty", b""
    yield "last byte flipped", flip(data, (len(data) - 1) * 8)
    yield "first byte flipped", flip(data, 0)
    yield "another registration's reply", other
    yield "trailing byte", data + b"\x00"
    yield "reply twice", data + data
    for n in range(1, len(data)):
        yield f"truncated to {n}", data[:n]
    for bit in range(len(data) * 8):
        yield f"bit {bit}", flip(data, bit)


def b14a_forged_then_genuine(env, d):
    """Tens of thousands of forged staging replies to one pending beacon, then Mythic's kept reply completes it."""
    before = db_counts(env.payload["id"])
    a, b = env.unregistered("b14a"), env.unregistered("b14a-other")
    wire, _ = a.registration()
    status, first_reply, _, data = a.staging_reply(wire)
    other_data = b.staging_reply(b.registration()[0])[3]
    kinds, accepted, total, batch = collections.Counter(), [], 0, []

    def flush():
        nonlocal total
        reply = a.call("process_many", items=[item for _, item in batch])
        for (label, _), outcome in zip(batch, reply["outcomes"]):
            total += 1
            kinds[outcome.get("kind") or "ok"] += 1
            if outcome["ok"]:
                accepted.append(label)
        batch.clear()
    started = time.monotonic()
    for label, item in forge_registration(data, other_data):
        batch.append((label, item))
        if len(batch) == 1000:
            flush()
    flush()
    seconds = round(time.monotonic() - started)
    still_pending = not a.call("encrypt", data=b"pending")["ok"]
    status2, second_reply, _, data2 = a.staging_reply(wire)  # the identical registration again
    completed = a.accept_staging(data2) if data2 else {"ok": False}
    callback = None
    if completed["ok"]:
        callback = a.check_in()
        a.calibrate()
    delta = {k: v - before[k] for k, v in db_counts(env.payload["id"]).items()}
    good = (not accepted and still_pending and second_reply == first_reply and completed["ok"] and callback
            and delta["session_bindings"] == 2)
    return ("PASS" if good else "FAIL",
            f"{total} forged replies to one pending beacon in {seconds}s ({len(data)}-byte reply: every truncation and bit flip, "
            f"another registration's reply, junk, trailing data): accepted {accepted[:5]}, errors {dict(kinds)}; still pending="
            f"{still_pending}; resent registration got the same reply={second_reply == first_reply}; completed={completed['ok']}, "
            f"callback={bool(callback)}; provider sessions created {delta['session_bindings']} (2 expected: this beacon and the other)",
            {"delta": delta})


def b14b_crossed_replies(env, d):
    """Two beacons of one payload each get the other's genuine reply first."""
    a, b = env.unregistered("b14b-a"), env.unregistered("b14b-b")
    data_a = a.staging_reply(a.registration()[0])[3]
    data_b = b.staging_reply(b.registration()[0])[3]
    crossed = [a.call("process", data=data_b), b.call("process", data=data_a)]
    own = [a.accept_staging(data_a), b.accept_staging(data_b)]
    callbacks = [x.check_in() if r["ok"] else None for x, r in zip((a, b), own)]
    for x in (a, b):
        if x.callback:
            x.calibrate()
    good = not any(c["ok"] for c in crossed) and all(r["ok"] for r in own) and all(callbacks) and callbacks[0] != callbacks[1]
    return ("PASS" if good else "FAIL", f"crossed replies -> {[c.get('kind') or 'ACCEPTED' for c in crossed]}; own replies "
                                        f"accepted={[r['ok'] for r in own]}; distinct callbacks={len(set(callbacks)) == 2}", {})


def b14c_genuine_reply_twice(env, d):
    """The genuine staging reply again, after registration completed."""
    a = env.agent("b14c")
    again = a.call("process", data=a.staging_data)
    after = a.deliver(a.seal()[0])
    good = not again["ok"] and after["ok"]
    return ("PASS" if good else "FAIL", f"second genuine reply -> {again.get('kind') or 'ACCEPTED'}; next exchange ok={after['ok']}", {})


def forge_staging_reply(reply):
    """Flip the last bit of the signature inside Mythic's staging reply, keeping the JSON and base64 valid."""
    route, rawreply = frame_route(reply)
    outer = json.loads(rawreply[36:])
    outer["data"] = lib.b64(flip(base64.b64decode(outer["data"]), (len(base64.b64decode(outer["data"])) - 1) * 8))
    return base64.b64encode(rawreply[:36] + json.dumps(outer).encode())


def b14e_poseidon_cost(env, d):
    """Poseidon over HTTP: provider sessions created when K staging replies are forged."""
    lane = Lane(env.context, 18602 if env.backend == "native" else 18603, env.backend)
    runs = []
    for k in (1, 10, 50):
        directory = d / f"k{k}"
        directory.mkdir(exist_ok=True)
        rule = when(kind="register", indices=set(range(1, k + 1)), mutate_reply=forge_staging_reply)
        with Session(lane, directory, [rule]) as s:
            agent = s.agent(f"k{k}")
            state, info = wait_dead_or_callback(s.mythic, s, agent, timeout=90 + 5 * k, quiet=60)
            regs = s.proxy.requests("register")
            runs.append({"forged": k, "outcome": state, "attempts": len(regs), "distinct_frames": len({e["req_sha"] for e in regs}),
                         "provider_sessions": s.delta()["session_bindings"], "errors": last_errors(agent)[-2:]})
    good = all(r["outcome"] == "callback" for r in runs)
    return ("OBSERVE" if good else "FAIL",
            "; ".join(f"{r['forged']} forged -> {r['outcome']} after {r['attempts']} registrations ({r['distinct_frames']} distinct), "
                      f"{r['provider_sessions']} provider sessions" for r in runs), {"runs": runs})


# ---------------------------------------------------------------- retries and restores

def c12_retried_eviction(pause):
    def scenario(env, d):
        a = env.agent(f"c12-{pause}s")
        a.fill(50)
        target = a.seal(51)[-1]
        predicted, evicted = a.up.predict(target.seq)
        since, before, result = raw.db_now(), a.revision(), {}
        lib.docker("pause", "mythic_beaconcrypt")
        try:
            thread = threading.Thread(target=lambda: result.update(first=a.post(target.wire, timeout=240)))
            thread.start()
            time.sleep(pause)
        finally:
            lib.docker("unpause", "mythic_beaconcrypt")
        thread.join(260)
        statuses = [result["first"][0]]
        body = a.unframe(result["first"][1], a.callback) if statuses[0] == 200 else None
        deadline = time.monotonic() + 420
        while body is None and time.monotonic() < deadline:  # the agent resends the identical frame
            time.sleep(15)
            status, reply = a.post(target.wire)
            statuses.append(status)
            body = a.unframe(reply, a.callback) if status == 200 else None
        delta = a.revision() - before
        opened = None
        if body is not None:
            a.up.apply(target.seq)
            a.kept[target.seq] = body
            a.replies += 1
            opened = a.open_reply(a.replies, body)
        probes = [a.deliver(a.frames[evicted[-1]]), a.deliver(a.frames[a.up.cache[0]])] if body is not None else []
        events = raw.failures_on(a.callback, since)
        keep_trace(d, a)
        once = body is not None and opened["ok"] and delta == a.unit and all(p["ok"] for p in probes)
        text = (f"provider paused {pause}s during an evicting open: HTTP {statuses}; state revisions +{delta} (one exchange = "
                f"+{a.unit}); reply opened={bool(opened and opened['ok'])}; probes {[(p['seq'], p['status']) for p in probes]}; "
                f"Event Feed {[m[:120] for _, m in events]}")
        # A pause longer than Mythic's wait makes the first post fail and raises an "unanswered" warning; the
        # agent's resend must get the one exchange, and the warning must resolve once the provider answers again.
        unresolved = int(lib.sql(f"select count(*) from operationeventlog where source='crypto_provider_unavailable:"
                                 f"{a.callback}' and resolved=false and timestamp >= '{since}'")[0][0])
        text += f"; unanswered warnings left unresolved {unresolved}"
        return ("PASS" if once and unresolved == 0 else "FAIL", text, {})
    return scenario


def x06_restore_resurrects_evicted_keys(env, d):
    """Provider rows restored to before an eviction: what the evicted and evicting frames do afterwards."""
    a = env.agent("x06")
    a.fill(50)
    binding = raw.binding_of(a.callback)
    keys = (f"(provider_id, namespace, state_id) in (select provider_id, namespace, state_id from crypto_provider_binding "
            f"where id='{binding}')")
    lib.sql(f"""drop table if exists fiend_g_state; create table fiend_g_state as select * from crypto_provider_state where {keys};
        drop table if exists fiend_g_result; create table fiend_g_result as select * from crypto_provider_result where {keys};
        drop table if exists fiend_g_exchange; create table fiend_g_exchange as select * from crypto_provider_exchange
          where session_binding_id='{binding}'""")
    try:
        target = a.seal(51)[-1]
        eviction = a.deliver(target)
        newest = a.frames[eviction["evicts"][1]]
        refused = a.deliver(newest)
        lib.sql(f"""begin;
            delete from crypto_provider_exchange where session_binding_id='{binding}';
            insert into crypto_provider_exchange select * from fiend_g_exchange;
            delete from crypto_provider_result where {keys};
            insert into crypto_provider_result select * from fiend_g_result;
            update crypto_provider_state s set state_blob=f.state_blob, provider_json=f.provider_json, revision=f.revision,
              updated_at=f.updated_at from fiend_g_state f
              where s.provider_id=f.provider_id and s.namespace=f.namespace and s.state_id=f.state_id;
            commit;""")
        after = []
        for label, frame in (("formerly evicted frame", newest.wire), ("evicting frame again", target.wire),
                             ("next new frame", a.seal()[0].wire)):
            status, reply = a.post(frame)
            body = a.unframe(reply, a.callback) if status == 200 else None
            opened = a.call("decrypt", data=body) if body else None
            after.append(f"{label}: HTTP {status}" + (f", reply opened={opened['ok']}" + ("" if opened["ok"] else f" ({opened['kind']})")
                                                      if opened else ""))
    finally:
        lib.sql("drop table if exists fiend_g_state; drop table if exists fiend_g_result; drop table if exists fiend_g_exchange")
    keep_trace(d, a)
    return ("OBSERVE", f"before restore: eviction {eviction['evicts']}, newest evicted -> HTTP {refused['status']}; after restoring "
                       f"the rows and ledger to before the eviction: " + "; ".join(after), {})


G_SCENARIOS = {
    "G01-eviction-boundary-grid": g01_boundary_grid,
    "G02-sustained-upstream-loss": g02_sustained_upstream_loss,
    "G02b-sustained-downstream-loss": g02b_sustained_downstream_loss,
    "G03-forgeries-at-the-eviction-limit": g03_forgeries_at_the_limit,
    "G04-model-fuzz": g04_model_fuzz,
    "G05-eviction-race": g05_race,
    "G05b-concurrent-bursts": g05b_burst,
    "G07-refused-frame-becomes-acceptable": g07_refused_then_acceptable,
    "G08-evicting-frame-on-wrong-routes": g08_wrong_routes,
    "G09-authentic-nonsense-at-the-limit": g09_authentic_nonsense_at_the_limit,
    "G10-largest-frame-at-the-eviction-limit": g10_largest_frame_at_the_limit,
    "G11-event-feed-accuracy": g11_event_feed_accuracy,
    "G12-busy-masks-forgeries": g12_busy_masks_forgeries,
    "G13-forgery-flood-starves-operation": g13_forgery_flood,
    "B15-abandoned-registrations": b15_abandoned_registrations,
    "G06-eviction-durable-across-restarts": g06_durable,
    "B14a-forged-staging-replies-then-genuine": b14a_forged_then_genuine,
    "B14b-crossed-staging-replies": b14b_crossed_replies,
    "B14c-genuine-staging-reply-twice": b14c_genuine_reply_twice,
    "B14e-poseidon-sessions-per-forged-reply": b14e_poseidon_cost,
    "B14f-registration-through-another-payload": b14f_registration_through_another_payload,
    "B14g-two-registrations-from-one-beacon": b14g_two_registrations_from_one_beacon,
    "C12a-evicting-open-retried-15s": c12_retried_eviction(15),
    "C12b-evicting-open-retried-45s": c12_retried_eviction(45),
    "X06-restore-resurrects-evicted-keys": x06_restore_resurrects_evicted_keys,
}
EXPECTED = "matches the v0.7.6 receive model end to end; forged input changes nothing; pending registration survives forgeries"


def main(argv):
    backend = argv[1]
    selected = argv[2:] or list(G_SCENARIOS)
    context = Context()
    lib.ensure_http_running(context.mythic)
    env = Env(context, backend)
    try:
        for name in selected:
            full = f"{name}[{backend}]"
            directory = EVIDENCE / "scenarios" / full
            directory.mkdir(parents=True, exist_ok=True)
            started = time.monotonic()
            try:
                status, observed, details = G_SCENARIOS[name](env, directory)
            except Exception as error:
                import traceback
                status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
            details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="G", backend=backend)
            record(full, status, EXPECTED, observed, **details)
    finally:
        env.client.close()


if __name__ == "__main__":
    main(sys.argv)
