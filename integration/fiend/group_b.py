"""Group B: wire-level abuse of the HTTP transport through the fault proxy."""

import base64
import concurrent.futures
import json
import os
import random
import sys
import time
import uuid as uuidlib

import lib
from group_a import LINUX_COMMANDS
from harness import Context, record, EVIDENCE
from proxy import FaultProxy, flip_inside_frame, frame_route, reroute, when


def db_counts(payload_id=None):
    if payload_id is None:
        rows = lib.sql("""select
            (select count(*) from crypto_provider_binding where session_ref is not null),
            (select count(*) from crypto_provider_binding where session_ref is null),
            (select count(*) from crypto_provider_state),
            (select count(*) from crypto_provider_exchange),
            (select count(*) from crypto_provider_result),
            (select count(*) from callback),
            (select count(*) from response)""")[0]
        return dict(zip(["session_bindings", "profile_bindings", "states", "exchanges", "results", "callbacks", "responses"], map(int, rows)))
    # Scoped to one payload, so concurrent lanes do not leak into the counts.
    rows = lib.sql(f"""with profile as (
            select distinct c.crypto_provider_binding_id id from c2profileparametersinstance c
            where c.payload_id={int(payload_id)} and c.crypto_provider_binding_id is not null),
          sessions as (select b.id, b.state_id, b.namespace, b.provider_id from crypto_provider_binding b where b.profile_id in (select id from profile))
        select
            (select count(*) from sessions),
            (select count(*) from profile),
            (select count(*) from crypto_provider_state s where (s.provider_id, s.namespace, s.state_id) in (select provider_id, namespace, state_id from sessions)),
            (select count(*) from crypto_provider_exchange e where e.binding_id in (select id from profile) or e.session_binding_id in (select id from sessions)),
            (select count(*) from crypto_provider_result r where (r.provider_id, r.namespace, r.state_id) in (select provider_id, namespace, state_id from sessions)),
            (select count(*) from callback where registered_payload_id={int(payload_id)}),
            (select count(*) from response r join task t on t.id=r.task_id join callback c on c.id=t.callback_id where c.registered_payload_id={int(payload_id)})""")[0]
    return dict(zip(["session_bindings", "profile_bindings", "states", "exchanges", "results", "callbacks", "responses"], map(int, rows)))


class Lane:
    def __init__(self, context, port, backend):
        self.context, self.port, self.backend = context, port, backend
        definition = lib.payload_definition(context.mythic, [lib.http_profile(port)], backend=backend,
                                            commands=LINUX_COMMANDS, name=f"fiend-{backend}-{port}")
        self.payload = context.payloads.get(f"http-{backend}-{port}", definition)

    def proxy(self, directory):
        return FaultProxy(self.port, self.payload["uuid"], journal=directory / "proxy.jsonl").start()


class Session:
    """One scenario's proxy and agents, always cleaned up."""

    def __init__(self, lane, directory, rules=()):
        self.lane, self.directory = lane, directory
        self.mythic = lane.context.mythic
        self.proxy = lane.proxy(directory)
        self.proxy.set_rules(*rules)
        self.agents = []
        self.before = db_counts(lane.payload['id'])

    def agent(self, name="agent"):
        agent = lib.Agent(self.lane.payload, self.directory / name)
        self.agents.append(agent)
        return agent

    def close(self):
        for agent in self.agents:
            agent.stop()
        self.proxy.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def delta(self):
        after = db_counts(self.lane.payload['id'])
        return {key: after[key] - self.before[key] for key in after}


def tamper_outer(reply, change):
    route, raw = frame_route(reply)
    outer = json.loads(raw[36:])
    change(outer)
    return base64.b64encode(raw[:36] + json.dumps(outer).encode())


def pwd_rounds(mythic, agent, rounds, timeout=180):
    """Run pwd tasks one after another; return (all_correct, details)."""
    results = []
    for _ in range(rounds):
        task_id, row, outputs, ok = lib.run_pwd(mythic, agent, timeout)
        results.append({"task": task_id, "responses": len(outputs), "ok": ok, "status": row["status"]})
    return all(r["ok"] for r in results), results


def wait_dead_or_callback(mythic, session, agent, timeout=150, quiet=25):
    """Return ('callback', row) or ('dead', reason) once the agent registers or stops all traffic."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = lib.find_callback(mythic, agent)
        if rows:
            return "callback", rows[0]
        idle = session.proxy.idle_for()
        if idle is not None and idle > quiet:
            return "dead", f"no traffic for {idle:.0f}s"
        time.sleep(1)
    return "timeout", f"no callback after {timeout}s"


def last_errors(agent, limit=6):
    lines = [line for line in agent.log_text().splitlines() if "provider" in line.lower() or "fail" in line.lower()]
    return lines[-limit:]


# ---------------------------------------------------------------- scenarios

def b_baseline(lane, d):
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        ok, rounds = pwd_rounds(s.mythic, agent, 3)
        lib.task(s.mythic, agent.callback, "exit")
        code = agent.process.wait(timeout=60)
        regs, checkins = len(s.proxy.requests("register")), len(s.proxy.requests("checkin"))
        good = ok and code == 0 and regs == 1 and checkins == 1
        return ("PASS" if good else "FAIL", f"pwd ok={ok}, exit={code}, registrations={regs}, check-ins={checkins}",
                {"rounds": rounds, "delta": s.delta()})


def b_reg_request_corrupt(lane, d):
    rules = [when(kind="register", indices={1, 2, 3}, mutate_request=lambda b: flip_inside_frame(b, 0.5))]
    with Session(lane, d, rules) as s:
        agent = s.agent()
        state, info = wait_dead_or_callback(s.mythic, s, agent)
        statuses = [e.get("upstream_status") for e in s.proxy.requests("register")]
        if state != "callback":
            return "FAIL", f"agent {state}: {info}; register statuses {statuses}", {"errors": last_errors(agent)}
        lib.wait_callback(s.mythic, agent)
        ok, rounds = pwd_rounds(s.mythic, agent, 2)
        return ("PASS" if ok and statuses[:3] == [404] * 3 else "FAIL",
                f"3 corrupted registrations -> statuses {statuses}; registered; pwd ok={ok}", {"delta": s.delta()})


def reg_reply_case(mutate=None, status=None, drop=False, indices=frozenset({1})):
    def scenario(lane, d):
        action = {}
        if mutate:
            action["mutate_reply"] = mutate
        if status:
            action["status"] = status
        if drop:
            action["drop_reply"] = True
        with Session(lane, d, [when(kind="register", indices=set(indices), **action)]) as s:
            agent = s.agent()
            state, info = wait_dead_or_callback(s.mythic, s, agent)
            regs = s.proxy.requests("register")
            shas = [e.get("upstream_sha") for e in regs]
            detail = {"register_upstream_statuses": [e.get("upstream_status") for e in regs],
                      "register_reply_shas": shas, "register_request_shas": [e["req_sha"] for e in regs],
                      "errors": last_errors(agent), "delta": s.delta()}
            if state != "callback":
                return "FAIL", f"agent never registered ({state}: {info}); last log: {detail['errors'][-1:] }", detail
            lib.wait_callback(s.mythic, agent)
            ok, _ = pwd_rounds(s.mythic, agent, 1)
            distinct_requests = len(set(detail["register_request_shas"]))
            return ("PASS" if ok else "FAIL",
                    f"registered after {len(regs)} attempts ({distinct_requests} distinct frames, "
                    f"{len(set(s for s in shas if s))} distinct upstream replies); pwd ok={ok}", detail)
    return scenario


def b_checkin_case(mutate=None, drop=False, corrupt_request=False, indices=frozenset({1, 2})):
    def scenario(lane, d):
        action = {}
        if mutate:
            action["mutate_reply"] = mutate
        if drop:
            action["drop_reply"] = True
        if corrupt_request:
            action["mutate_request"] = lambda b: flip_inside_frame(b, 0.5)
        with Session(lane, d, [when(kind="checkin", indices=set(indices), **action)]) as s:
            agent = s.agent()
            state, info = wait_dead_or_callback(s.mythic, s, agent, timeout=150, quiet=25)
            checkins = s.proxy.requests("checkin")
            detail = {"checkin_statuses": [e.get("upstream_status") for e in checkins],
                      "checkin_reply_shas": [e.get("upstream_sha") for e in checkins], "errors": last_errors(agent)}
            if state != "callback":
                return "FAIL", f"no callback ({state}: {info}); log: {detail['errors'][-1:]}", detail
            try:
                lib.wait_callback(s.mythic, agent, timeout=90)
            except Exception as error:
                return "FAIL", f"callback row exists but agent unusable: {error}; log: {last_errors(agent)[-2:]}", detail
            ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=90)
            callbacks = len(lib.find_callback(s.mythic, agent))
            checkins = s.proxy.requests("checkin")
            detail["checkin_statuses"] = [e.get("upstream_status") for e in checkins]
            detail["delta"] = s.delta()
            return ("PASS" if ok and callbacks == 1 else "FAIL",
                    f"{len(checkins)} check-in attempts, callbacks for pid={callbacks}, pwd ok={ok}", detail)
    return scenario


def exchange_case(rule_factory, rounds=5, describe=""):
    def scenario(lane, d):
        with Session(lane, d) as s:
            agent = s.agent()
            lib.wait_callback(s.mythic, agent)
            s.proxy.set_rules(*rule_factory(s))
            started = time.monotonic()
            try:
                ok, results = pwd_rounds(s.mythic, agent, rounds, timeout=240)
            except Exception as error:
                return "FAIL", f"{describe}: {type(error).__name__}: {error}; log: {last_errors(agent)[-3:]}", {}
            s.proxy.set_rules()
            alive_ok, _ = pwd_rounds(s.mythic, agent, 1)
            dup = [r for r in results if r["responses"] != 1]
            detail = {"rounds": results, "after_faults_ok": alive_ok, "seconds_under_fault": round(time.monotonic() - started),
                      "callback_requests": len(s.proxy.requests("callback")), "delta": s.delta(), "errors": last_errors(agent)}
            good = ok and alive_ok and not dup
            return ("PASS" if good else "FAIL",
                    f"{describe}: {rounds} pwd ok={ok}, duplicates/missing={len(dup)}, healthy after={alive_ok}", detail)
    return scenario


def every(n, **action):
    counter = {"i": 0}

    def rule(context):
        if context.kind != "callback":
            return None
        counter["i"] += 1
        return action if counter["i"] % n == 0 else None
    return rule


def b_status_fuzz(lane, d):
    sequence = [
        {"respond": (500, b"oops")},
        {"respond": (302, b""), "headers": {"Location": "http://127.0.0.1:9/elsewhere"}},
        {"status": 500},  # forwarded, Mythic processed it, agent sees 500
        {"mutate_reply": lambda r: b""},
        {"respond": (200, os.urandom(1 << 20))},
        {"respond": (200, b"A" * (50 << 20))},
        {"respond": (200, base64.b64encode(os.urandom(4096)))},
        {"respond": (404, b"")},
    ]
    state = {"i": 0}

    def rule(context):
        if context.kind != "callback" or state["i"] >= len(sequence) * 2:
            return None
        state["i"] += 1
        return sequence[(state["i"] - 1) // 2] if state["i"] % 2 == 1 else None
    return exchange_case(lambda s: [rule], rounds=4, describe="500/302/processed-500/empty/1MiB random/50MiB/random base64/404")(lane, d)


def b_slow_reply(lane, d):
    fired = {"done": False}

    def rule(context):
        if context.kind == "callback" and not fired["done"] and context.kind_index > 3:
            fired["done"] = True
            return {"post_delay": 100}
        return None
    return exchange_case(lambda s: [rule], rounds=2, describe="one reply delayed 100s (beyond the 90s header timeout)")(lane, d)


def b_replay(lane, d):
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        pwd_rounds(s.mythic, agent, 3)
        callback_entries = s.proxy.requests("callback")
        frames = {
            "registration": s.proxy.bodies[s.proxy.requests("register")[0]["seq"]][0],
            "checkin": s.proxy.bodies[s.proxy.requests("checkin")[0]["seq"]][0],
            "first-callback": s.proxy.bodies[callback_entries[0]["seq"]][0],
            "middle-callback": s.proxy.bodies[callback_entries[len(callback_entries) // 2]["seq"]][0],
        }
        expected_replies = {
            "registration": s.proxy.bodies[s.proxy.requests("register")[0]["seq"]][1],
            "checkin": s.proxy.bodies[s.proxy.requests("checkin")[0]["seq"]][1],
            "first-callback": s.proxy.bodies[callback_entries[0]["seq"]][1],
            "middle-callback": s.proxy.bodies[callback_entries[len(callback_entries) // 2]["seq"]][1],
        }
        before = db_counts(lane.payload['id'])
        outcomes = {}
        for name, frame in frames.items():
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                replies = list(pool.map(lambda _: lib.direct_post(frame), range(10)))
            outcomes[name] = {"statuses": sorted({r[0] for r in replies}),
                              "identical_to_original": sorted({r[1] == expected_replies[name] for r in replies})}
        time.sleep(3)
        after = db_counts(lane.payload['id'])
        ok, _ = pwd_rounds(s.mythic, agent, 2)
        callbacks = lib.sql(f"select count(*) from callback where registered_payload_id={lane.payload['id']} and pid={agent.pid}")[0][0]
        grew = {k: after[k] - before[k] for k in ("callbacks", "responses", "session_bindings")}
        good = ok and grew["callbacks"] == 0 and grew["responses"] == 0 and grew["session_bindings"] == 0
        return ("PASS" if good else "FAIL",
                f"10x concurrent replays each: {json.dumps(outcomes)}; new rows {grew}; agent ok={ok}; callbacks for pid={callbacks}",
                {"outcomes": outcomes, "growth": grew})


def b_splice(lane, d):
    with Session(lane, d) as s:
        a, b = s.agent("agent-a"), s.agent("agent-b")
        lib.wait_callback(s.mythic, a)
        lib.wait_callback(s.mythic, b)
        pwd_rounds(s.mythic, a, 1)
        pwd_rounds(s.mythic, b, 1)
        a_route, b_route = a.callback["agent_callback_id"], b.callback["agent_callback_id"]
        a_frames = [s.proxy.bodies[e["seq"]][0] for e in s.proxy.requests("callback") if e["route"] == a_route]
        staging = sorted(s.proxy.staging)
        targets = {"b-callback": b_route, "random": str(uuidlib.uuid4()), "payload": lane.payload["uuid"],
                   "a-staging": staging[0] if staging else str(uuidlib.uuid4())}
        outcomes = {}
        for name, route in targets.items():
            status, reply = lib.direct_post(reroute(a_frames[-1], route))
            outcomes[name] = status
        # The newest frame of A rerouted to B, many times, while both keep working.
        for _ in range(20):
            lib.direct_post(reroute(a_frames[-1], b_route))
        ok_a, _ = pwd_rounds(s.mythic, a, 2)
        ok_b, _ = pwd_rounds(s.mythic, b, 2)
        good = ok_a and ok_b and all(status != 200 for status in outcomes.values())
        return ("PASS" if good else "FAIL", f"rerouted statuses {outcomes}; A ok={ok_a}, B ok={ok_b}",
                {"delta": s.delta()})


def b_garbage_flood(lane, d):
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        before = db_counts(lane.payload['id'])
        payload = lane.payload["uuid"].encode()
        junk = [b"", b"====", os.urandom(64), base64.b64encode(payload), base64.b64encode(payload + b"x"),
                base64.b64encode(payload + os.urandom(1 << 20)), base64.b64encode(payload + os.urandom(32 << 20)),
                base64.b64encode(agent.callback["agent_callback_id"].encode() + os.urandom(4096)),
                base64.b64encode(b"\x00" * 36 + os.urandom(100)), b"%" * 4096,
                base64.b64encode(payload + b"{\"action\":\"staging\"}")]
        statuses = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for status, _ in pool.map(lambda frame: lib.direct_post(frame, timeout=120), junk * 3):
                statuses.append(status)
        ok, _ = pwd_rounds(s.mythic, agent, 2)
        time.sleep(2)
        after = db_counts(lane.payload['id'])
        grew = {k: after[k] - before[k] for k in after}
        good = ok and all(st != 200 for st in statuses) and grew["session_bindings"] == 0 and grew["callbacks"] == 0
        return ("PASS" if good else "FAIL",
                f"{len(statuses)} junk posts -> statuses {sorted(set(statuses))}; table growth {grew}; agent ok={ok}",
                {"growth": grew})


B_SCENARIOS = {
    "B00-baseline": b_baseline,
    "B01-reg-request-corrupt": b_reg_request_corrupt,
    "B02a-reg-reply-flip-data": reg_reply_case(mutate=lambda r: flip_inside_frame(r, 0.8)),
    "B02b-reg-reply-tamper-session-id": reg_reply_case(mutate=lambda r: tamper_outer(r, lambda o: o.update(session_id=str(uuidlib.uuid4())))),
    "B02c-reg-reply-tamper-staging-uuid": reg_reply_case(mutate=lambda r: tamper_outer(r, lambda o: o.update(uuid=str(uuidlib.uuid4())))),
    "B02d-reg-reply-truncated": reg_reply_case(mutate=lambda r: r[: len(r) // 2]),
    "B02e-reg-reply-empty": reg_reply_case(mutate=lambda r: b""),
    "B02f-reg-reply-garbage": reg_reply_case(mutate=lambda r: b"!!not base64!!"),
    "B02g-reg-reply-500-x3": reg_reply_case(status=500, indices=frozenset({1, 2, 3})),
    "B02h-reg-reply-wrong-route": reg_reply_case(mutate=lambda r: reroute(r, str(uuidlib.uuid4()))),
    "B03-reg-reply-lost-x3": reg_reply_case(drop=True, indices=frozenset({1, 2, 3})),
    "B04a-checkin-reply-lost-x2": b_checkin_case(drop=True),
    "B04b-checkin-request-corrupt-x2": b_checkin_case(corrupt_request=True),
    "B04c-checkin-reply-flip": b_checkin_case(mutate=lambda r: flip_inside_frame(r, 0.6), indices=frozenset({1})),
    "B04d-checkin-reply-truncated": b_checkin_case(mutate=lambda r: r[: len(r) // 2], indices=frozenset({1})),
    "B05-exchange-every-2nd-reply-lost": exchange_case(lambda s: [every(2, drop_reply=True)], describe="every 2nd reply lost"),
    "B06-exchange-requests-tripled": exchange_case(lambda s: [every(1, duplicate=3)], describe="every request sent 3x concurrently"),
    "B07-exchange-every-3rd-reply-flipped": exchange_case(lambda s: [every(3, mutate_reply=lambda r: flip_inside_frame(r, 0.5))], describe="every 3rd reply bit-flipped"),
    "B08-exchange-every-3rd-request-flipped": exchange_case(lambda s: [every(3, mutate_request=lambda b: flip_inside_frame(b, 0.5))], describe="every 3rd request bit-flipped"),
    "B09-status-fuzz": b_status_fuzz,
    "B10-slow-reply": b_slow_reply,
    "B11-replay": b_replay,
    "B12-splice": b_splice,
    "B13-garbage-flood": b_garbage_flood,
}


def main(argv):
    backend, port = argv[1], int(argv[2])
    selected = argv[3:] or list(B_SCENARIOS)
    context = Context()
    lib.ensure_http_running(context.mythic)
    lane = Lane(context, port, backend)
    for name in selected:
        full = f"{name}[{backend}]"
        directory = EVIDENCE / "scenarios" / full
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = B_SCENARIOS[name](lane, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="B", backend=backend)
        record(full, status, "agent keeps working; exactly-once delivery", observed, **details)


if __name__ == "__main__":
    main(sys.argv)
