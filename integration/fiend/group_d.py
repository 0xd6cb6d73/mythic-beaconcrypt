"""Group D: TCP P2P abuse."""

import contextlib
import json
import signal
import sys
import time

import lib
import raw
from group_a import LINUX_COMMANDS
from group_b import Lane, Session, db_counts, last_errors, pwd_rounds
from group_s import ascii_blob, joined, set_sleep
from harness import Context, EVIDENCE, record
from proxy import flip_inside_frame
from tcpproxy import TcpFaultProxy
from test_p2p import listening

AES = "aes256_hmac"


class P2P:
    def __init__(self, context):
        self.context = context
        self.parent = Lane(context, 18131, "native")
        self.aes_parent = self._http_lane(18132, AES, None)

    def _http_lane(self, port, crypto, backend):
        lane = Lane.__new__(Lane)
        lane.context, lane.port, lane.backend = self.context, port, backend
        definition = lib.payload_definition(self.context.mythic, [lib.http_profile(port, crypto=crypto)], backend=backend,
                                            commands=LINUX_COMMANDS, name=f"fiend-http-{crypto}-{port}")
        lane.payload = self.context.payloads.get(f"http-{crypto}-{port}", definition)
        return lane

    def child_payload(self, port, crypto=lib.SELECTION, backend="native"):
        definition = lib.payload_definition(self.context.mythic, [lib.tcp_profile(port, crypto=crypto)],
                                            backend=backend if crypto == lib.SELECTION else None,
                                            build={"egress_order": ["tcp"]}, commands=LINUX_COMMANDS, name=f"fiend-tcp-{port}")
        return self.context.payloads.get(f"tcp-{crypto.split(':')[-1]}-{backend}-{port}", definition)


def start_child(session, payload, port, name):
    agent = lib.Agent(payload, session.directory / name)
    session.agents.append(agent)
    lib.wait_for(f"{name} listening on {port}", lambda: listening(agent.process, port), 30, 0.2)
    return agent


def link(mythic, parent, port, timeout=600):
    task_id = lib.task(mythic, parent.callback, "link_tcp", json.dumps({"address": "127.0.0.1", "port": port}))
    row = lib.wait_task(mythic, task_id, timeout)
    return row["status"], b"".join(lib.responses_of(row))


def unlink(mythic, parent, child):
    task_id = lib.task(mythic, parent.callback, "unlink_tcp", child.callback["agent_callback_id"])
    try:
        row = lib.wait_task(mythic, task_id, 60)
        return row["status"], b"".join(lib.responses_of(row))[:200]
    except TimeoutError:
        return "timeout", b""


def child_ready(mythic, child, timeout=300):
    return lib.wait_callback(mythic, child, timeout=timeout)


def d_baseline(p, d):
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        payload = p.child_payload(18501)
        child = start_child(s, payload, 18501, "child")
        status, out = link(s.mythic, parent, 18501)
        child_ready(s.mythic, child)
        ok_child, _ = pwd_rounds(s.mythic, child, 3)
        ok_parent, _ = pwd_rounds(s.mythic, parent, 1)
        unlink_status = unlink(s.mythic, parent, child)
        time.sleep(3)
        status2, out2 = link(s.mythic, parent, 18501)
        ok_relink, _ = pwd_rounds(s.mythic, child, 2, timeout=120)
        callbacks = lib.find_callback(s.mythic, child)
        good = ok_child and ok_parent and ok_relink and len(callbacks) == 1
        return ("PASS" if good else "FAIL",
                f"link={out[:40]!r}; child pwd ok={ok_child}; parent ok={ok_parent}; unlink={unlink_status[0]}; relink={out2[:40]!r}; "
                f"child ok after relink={ok_relink}; child callbacks={len(callbacks)}", {"errors": last_errors(child)})


def d_parent_sleep(p, d):
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        set_sleep(s.mythic, parent, 75)
        payload = p.child_payload(18502)
        child = start_child(s, payload, 18502, "child")
        started = time.monotonic()
        task_id = lib.task(s.mythic, parent.callback, "link_tcp", json.dumps({"address": "127.0.0.1", "port": 18502}))
        try:
            child_ready(s.mythic, child, timeout=900)
        except Exception as error:
            return "FAIL", f"child never checked in behind a 75s-sleep parent: {error}; child log {last_errors(child)[-3:]}", {}
        registered = time.monotonic() - started
        ok, _ = pwd_rounds(s.mythic, child, 1, timeout=400)
        return ("PASS" if ok else "FAIL",
                f"child registered {registered:.0f}s after link behind a 75s parent; pwd ok={ok}", {"errors": last_errors(child)})


def d_chain(p, d, depth=5):
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        previous, chain = parent, []
        for level in range(1, depth + 1):
            port = 18510 + level
            child = start_child(s, p.child_payload(port), port, f"hop-{level}")
            status, out = link(s.mythic, previous, port)
            child_ready(s.mythic, child, timeout=300)
            chain.append(child)
            previous = child
        deepest = chain[-1]
        ok_small, _ = pwd_rounds(s.mythic, deepest, 2, timeout=180)
        results = {}
        for size in (1 << 20, 9 << 20):
            blob = ascii_blob(size, f"chain-{size}")
            (deepest.directory / f"blob-{size}").write_bytes(blob)
            task_id = lib.task(s.mythic, deepest.callback, "cat", str(deepest.directory / f"blob-{size}"))
            try:
                row = lib.wait_task(s.mythic, task_id, 300, settle=3)
                output = joined(row)
                results[size] = {"status": row["status"], "exact": output == blob, "len": len(output), "head": output[:160].decode(errors="replace") if output != blob else ""}
            except TimeoutError:
                results[size] = {"status": "timeout"}
        ok_after, _ = pwd_rounds(s.mythic, deepest, 1, timeout=180)
        events = s.mythic.graphql("""query{operationeventlog(order_by:{id:desc},limit:4){message level}}""")["operationeventlog"]
        good = ok_small and results[1 << 20].get("exact") and ok_after
        status = "PASS" if good else "FAIL"
        return (status, f"{depth}-hop chain: deepest pwd ok={ok_small}; 1 MiB cat {results[1 << 20]}; 9 MiB cat status "
                        f"{results[9 << 20].get('status')} exact={results[9 << 20].get('exact')}; ok after={ok_after}",
                {"results": {str(k): v for k, v in results.items()}, "events": events})


def d_reparent(p, d):
    with Session(p.parent, d) as s:
        p1 = s.agent("parent-1")
        lib.wait_callback(s.mythic, p1)
        child = start_child(s, p.child_payload(18503), 18503, "child")
        link(s.mythic, p1, 18503)
        child_ready(s.mythic, child)
        ok1, _ = pwd_rounds(s.mythic, child, 1)
        first_id = child.callback["agent_callback_id"]
        p1.signal(signal.SIGKILL)
        time.sleep(5)
        p2 = s.agent("parent-2")
        lib.wait_callback(s.mythic, p2)
        status, out = link(s.mythic, p2, 18503)
        time.sleep(5)
        ok2, rounds = pwd_rounds(s.mythic, child, 2, timeout=180)
        callbacks = lib.find_callback(s.mythic, child)
        good = ok1 and ok2 and len(callbacks) == 1 and callbacks[0]["agent_callback_id"] == first_id
        return ("PASS" if good else "FAIL", f"parent killed, new parent linked ({out[:40]!r}); child ok before={ok1}, after={ok2}; "
                                            f"child callbacks={len(callbacks)} same id={callbacks[0]['agent_callback_id'] == first_id if callbacks else None}",
                {"errors": last_errors(child)})


def d_double_link(p, d):
    with Session(p.parent, d) as s:
        p1, p2 = s.agent("parent-1"), s.agent("parent-2")
        lib.wait_callback(s.mythic, p1)
        lib.wait_callback(s.mythic, p2)
        child = start_child(s, p.child_payload(18504), 18504, "child")
        t1 = lib.task(s.mythic, p1.callback, "link_tcp", json.dumps({"address": "127.0.0.1", "port": 18504}))
        t2 = lib.task(s.mythic, p2.callback, "link_tcp", json.dumps({"address": "127.0.0.1", "port": 18504}))
        child_ready(s.mythic, child)
        rows = [lib.wait_task(s.mythic, t, 120) for t in (t1, t2)]
        ok, rounds = pwd_rounds(s.mythic, child, 4, timeout=180)
        ok_parents = pwd_rounds(s.mythic, p1, 1)[0] and pwd_rounds(s.mythic, p2, 1)[0]
        callbacks = lib.find_callback(s.mythic, child)
        good = ok and ok_parents and len(callbacks) == 1
        return ("PASS" if good else "FAIL", f"two parents linked one child at once: link outputs "
                                            f"{[b''.join(lib.responses_of(r))[:30] for r in rows]}; child pwd x4 ok={ok}; parents ok={ok_parents}; "
                                            f"child callbacks={len(callbacks)}", {"rounds": rounds, "errors": last_errors(child)})


def d_mixed(p, d):
    outcomes = {}
    with Session(p.parent, d) as s:
        parent = s.agent("bc-parent")
        lib.wait_callback(s.mythic, parent)
        aes_child = start_child(s, p.child_payload(18521, crypto=AES), 18521, "aes-child")
        link(s.mythic, parent, 18521)
        child_ready(s.mythic, aes_child)
        bc_grandchild = start_child(s, p.child_payload(18505), 18505, "bc-grandchild")
        link(s.mythic, aes_child, 18505)
        child_ready(s.mythic, bc_grandchild)
        outcomes["bc->aes"] = pwd_rounds(s.mythic, aes_child, 2)[0]
        outcomes["bc->aes->bc"] = pwd_rounds(s.mythic, bc_grandchild, 2)[0]
    (d / "aes-parent").mkdir(parents=True, exist_ok=True)
    with Session(p.aes_parent, d / "aes-parent") as s:
        parent = s.agent("aes-parent")
        lib.wait_callback(s.mythic, parent)
        wasm_child = start_child(s, p.child_payload(18506, backend="wasm"), 18506, "bc-wasm-child")
        link(s.mythic, parent, 18506)
        child_ready(s.mythic, wasm_child)
        outcomes["aes->bc(wasm)"] = pwd_rounds(s.mythic, wasm_child, 2)[0]
    good = all(outcomes.values())
    return ("PASS" if good else "FAIL", f"mixed chains: {outcomes}", {})


def d_nesting_growth(p, d, depth=5):
    """Large echoes from the deepest hop: every hop re-encodes the child's ciphertext, so the egress message grows ~4/3 per hop."""
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        previous, chain = parent, []
        for level in range(1, depth + 1):
            port = 18540 + level
            child = start_child(s, p.child_payload(port), port, f"hop-{level}")
            link(s.mythic, previous, port)
            child_ready(s.mythic, child, timeout=300)
            chain.append(child)
            previous = child
        deepest = chain[-1]
        results = {}
        for mib in (4, 9, 12):
            value = ascii_blob(mib << 20, f"nest-{mib}").decode()
            task_id = lib.task(s.mythic, deepest.callback, "setenv", f"FIEND {value}")
            try:
                row = lib.wait_task(s.mythic, task_id, 300, settle=3)
                output = joined(row)
                exact = output in (("Set FIEND=" + value).encode(), ("Set FIEND =" + value).encode())
                text = output[:200].decode(errors="replace")
                results[f"{mib}MiB"] = "exact echo" if exact else f"{row['status']}: {text[:150]!r}"
            except TimeoutError:
                row = lib.task_rows(s.mythic, [task_id])[0]
                results[f"{mib}MiB"] = f"never completed (status {row['status']!r})"
            results[f"{mib}MiB-chain-ok-after"] = pwd_rounds(s.mythic, deepest, 1, timeout=180)[0]
        parents_ok = all(pwd_rounds(s.mythic, a, 1, timeout=120)[0] for a in [parent] + chain[:-1])
        silent = [k for k, v in results.items() if isinstance(v, str) and v.startswith("never completed")]
        good = results["4MiB"] == "exact echo" and all(v for k, v in results.items() if k.endswith("ok-after")) and parents_ok and not silent
        return ("PASS" if good else "FAIL", f"{depth}-hop setenv echoes from the deepest child: {results}; every hop ok after={parents_ok}",
                {"errors": {f"hop-{i + 1}": last_errors(c)[-2:] for i, c in enumerate(chain)}})


def task_state(task_id):
    """Status and completion without fetching the task's (large) parameters."""
    status, completed = lib.sql(f"SELECT status, completed FROM task WHERE id={int(task_id)}")[0]
    return status, completed == "t"


def active_edge(a, b):
    ids = (int(a.callback["id"]), int(b.callback["id"]))
    return int(lib.sql(f"""SELECT count(*) FROM callbackgraphedge WHERE end_timestamp IS NULL AND
        ((source_id={ids[0]} AND destination_id={ids[1]}) OR (source_id={ids[1]} AND destination_id={ids[0]}))""")[0][0]) > 0


def d_relinked_hop_oversized_delegate(p, d, mib=20):
    """After a relink, hop-1 announces its route and fetches the task queued for hop-2, so the task rides in hop-1's
    own provider reply. That reply fits a frame; the parent's reply, which base64-encodes it, does not."""
    since = lib.sql("SELECT now()")[0][0]
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        hop1 = start_child(s, p.child_payload(18581), 18581, "hop-1")
        link(s.mythic, parent, 18581)
        child_ready(s.mythic, hop1)
        hop2 = start_child(s, p.child_payload(18582), 18582, "hop-2")
        link(s.mythic, hop1, 18582)
        child_ready(s.mythic, hop2)
        chain = [("parent", parent), ("hop-1", hop1), ("hop-2", hop2)]
        routes = {a.callback["agent_callback_id"]: name for name, a in chain}
        before = {name: pwd_rounds(s.mythic, a, 1, timeout=120)[0] for name, a in chain}
        unlinked = unlink(s.mythic, parent, hop1)
        lib.wait_for("parent-hop-1 edge removed", lambda: not active_edge(parent, hop1), 60, 1)
        value = ascii_blob(mib << 20, "relink").decode()
        task_id = lib.task(s.mythic, hop2.callback, "setenv", f"FIEND {value}")
        lib.wait_for("oversized task queued", lambda: task_state(task_id)[0] == "submitted", 180, 1)
        time.sleep(5)
        queued_without_route = task_state(task_id)[0] == "submitted"
        relinked = link(s.mythic, parent, 18581)[0]
        lib.log(f"relinked: {relinked}; waiting for task {task_id}")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not task_state(task_id)[1]:
            time.sleep(2)
        fate = task_state(task_id)

        def reachable(agent, timeout=60):
            try:
                return lib.run_pwd(s.mythic, agent, timeout)[3]
            except TimeoutError:
                return False
        after = {name: reachable(a) for name, a in chain}
        # unlink_tcp cannot help: the parent never learned hop-1's callback UUID on this connection.
        second = link(s.mythic, parent, 18581)[0]
        recovered = {name: reachable(a, 120) for name, a in chain}
        final = task_state(task_id)
        events = lib.sql(f"""SELECT source, count, left(message, 200) FROM operationeventlog
            WHERE timestamp >= '{since}' AND source LIKE 'crypto_provider%' ORDER BY id""")
        named = []
        for source, count, message in events:
            kind, _, route = source.partition(":")
            named.append(f"{kind.replace('crypto_provider_', '')}@{routes.get(route, route[:8])} x{count}: {message[:110]}")
        good = queued_without_route and all(before.values()) and all(after.values()) and final[1]
        observed = (f"task queued with no route={queued_without_route}; after relink ({relinked}) the {mib} MiB task for hop-2 "
                    f"is {final[0]!r} (completed={final[1]}); pwd after the refusal: {after}; "
                    f"after a second relink ({second}): {recovered}; events: {named}")
        return ("PASS" if good else "FAIL", observed,
                {"unlink": [unlinked[0], unlinked[1].decode(errors="replace")], "before": before, "after": after, "recovered": recovered,
                 "errors": {name: last_errors(a)[-3:] for name, a in chain}})


def d_lost_reply_after_relink_aes(p, d):
    """Built-in AES-HMAC throughout. After a relink the child checks in again through its parent, once; the parent's
    reply to the poll that carried that check-in is lost on the way back. Can the operator still reach the child?"""
    import collections
    with Session(p.aes_parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        child = start_child(s, p.child_payload(18591, crypto=AES), 18591, "child")
        link(s.mythic, parent, 18591)
        child_ready(s.mythic, child)
        before = {"parent": pwd_rounds(s.mythic, parent, 1)[0], "child": pwd_rounds(s.mythic, child, 1)[0]}
        unlinked = unlink(s.mythic, parent, child)
        lib.wait_for("parent-child edge removed", lambda: not active_edge(parent, child), 60, 1)
        time.sleep(4)
        idle = collections.Counter(e["req_len"] for e in s.proxy.requests("callback")[-8:]).most_common(1)[0][0]
        dropped = []

        def lose_checkin_reply(context):
            # Drop replies to polls larger than an idle one until one big enough to carry the child's
            # check-in (several hundred bytes, encrypted and encoded twice) has lost its reply.
            if context.kind != "callback" or len(context.body) <= idle + 64:
                return None
            if any(entry["len"] > idle + 700 for entry in dropped):
                return None
            dropped.append({"seq": context.seq, "len": len(context.body)})
            return {"drop_reply": True}
        s.proxy.set_rules(lose_checkin_reply)
        relinked = link(s.mythic, parent, 18591)[0]
        lib.wait_for("the check-in's reply dropped", lambda: any(e["len"] > idle + 700 for e in dropped), 120, 1)
        s.proxy.set_rules()
        edge_back = lib.wait_for("Mythic edge re-added", lambda: active_edge(parent, child), 60, 1)

        def reachable(agent, timeout=60):
            try:
                return lib.run_pwd(s.mythic, agent, timeout)[3]
            except TimeoutError:
                return False
        after = {"parent": reachable(parent), "child": reachable(child)}
        second = link(s.mythic, parent, 18591)[0]
        recovered = {"parent": reachable(parent, 120), "child": reachable(child, 120)}
        not_found = [line[20:140] for line in parent.log_text().splitlines() if "not found" in line]
        good = all(before.values()) and all(after.values())
        observed = (f"idle poll {idle} B; dropped replies to {[(e['len'] - idle) for e in dropped]} B-larger polls after relink "
                    f"({relinked}); Mythic edge back={bool(edge_back)}; pwd after the lost reply: {after}; "
                    f"after linking again ({second}): {recovered}; parent 'not found' lines: {len(not_found)}")
        return ("PASS" if good else "FAIL", observed,
                {"unlink": [unlinked[0], unlinked[1].decode(errors="replace")], "before": before, "dropped": dropped, "not_found": not_found[-4:],
                 "errors": {"parent": last_errors(parent)[-3:], "child": last_errors(child)[-3:]}})


def d_relinked_aes_child_under_provider_parent(p, d, mib=20, sleep=60):
    """A built-in AES TCP child is linked again to a Beaconcrypt HTTP parent, and the parent's reply that answers the
    child's check-in also carries a task too large for the parent's frame: a 20 MiB task for a2 at the end of a second
    AES chain parent -> a1 -> a2. Mythic replaces that reply. The documentation says the parent then never learns the
    child's callback, the child stays unreachable, and linking it again recovers it, whatever the child's crypto."""
    since = lib.sql("SELECT now()")[0][0]
    with Session(p.parent, d) as s:
        parent = s.agent("parent")
        lib.wait_callback(s.mythic, parent)
        a1 = start_child(s, p.child_payload(18611, crypto=AES), 18611, "a1")
        link(s.mythic, parent, 18611)
        child_ready(s.mythic, a1)
        a2 = start_child(s, p.child_payload(18612, crypto=AES), 18612, "a2")
        link(s.mythic, a1, 18612)
        child_ready(s.mythic, a2)
        b = start_child(s, p.child_payload(18613, crypto=AES), 18613, "b")
        link(s.mythic, parent, 18613)
        child_ready(s.mythic, b)
        chain = [("parent", parent), ("a1", a1), ("a2", a2), ("b", b)]
        before = {name: pwd_rounds(s.mythic, a, 1, timeout=120)[0] for name, a in chain}
        unlinked = unlink(s.mythic, parent, b)
        lib.wait_for("parent-b edge removed", lambda: not active_edge(parent, b), 60, 1)
        set_sleep(s.mythic, parent, sleep)
        # Queue the oversized task only after the parent has picked up link_tcp, so it rides in the reply to the
        # next poll: the one that forwards b's check-in.
        link_id = lib.task(s.mythic, parent.callback, "link_tcp", json.dumps({"address": "127.0.0.1", "port": 18613}))
        lib.wait_for("link_tcp picked up", lambda: task_state(link_id)[0] != "submitted", sleep * 3, 0.5)
        picked = time.monotonic()
        value = ascii_blob(mib << 20, "aes-relink").decode()
        big_id = lib.task(s.mythic, a2.callback, "setenv", f"FIEND {value}")
        lib.wait_for("oversized task queued", lambda: task_state(big_id)[0] in ("submitted", "agent processing") or task_state(big_id)[1], 180, 0.5)
        queued_after = round(time.monotonic() - picked, 1)
        deadline = time.monotonic() + sleep * 3
        while time.monotonic() < deadline and not task_state(big_id)[1]:
            time.sleep(2)
        fate = lib.sql(f"SELECT status, completed, status_timestamp_processing FROM task WHERE id={int(big_id)}")[0]
        edge = lib.sql(f"""SELECT start_timestamp FROM callbackgraphedge WHERE end_timestamp IS NULL AND
            source_id={int(parent.callback['id'])} AND destination_id={int(b.callback['id'])} ORDER BY id DESC LIMIT 1""")
        same_poll = None
        if edge and fate[2]:
            gap = lib.sql(f"SELECT abs(extract(epoch FROM timestamp '{edge[0][0]}' - timestamp '{fate[2]}'))")[0][0]
            same_poll = float(gap) < 5
        set_sleep(s.mythic, parent, 2)

        def reachable(agent, timeout=60):
            try:
                return lib.run_pwd(s.mythic, agent, timeout)[3]
            except TimeoutError:
                return False
        after = {name: reachable(a) for name, a in chain}
        # The documentation's claims for a cut-off child: unlink_tcp cannot find it, and a task sent to it before it
        # is linked again stays in "agent processing".
        stray_id = lib.task(s.mythic, b.callback, "pwd")
        time.sleep(10)
        cut_unlink = unlink(s.mythic, parent, b)
        edge_after_unlink = active_edge(parent, b)
        second = link(s.mythic, parent, 18613)[0]
        recovered = {name: reachable(a, 120) for name, a in chain}
        time.sleep(10)
        stray = task_state(stray_id)
        not_found = [line[20:140] for line in parent.log_text().splitlines() if "not found" in line]
        display = parent.callback.get("display_id")
        events = lib.sql(f"""SELECT source, count, left(message, 220) FROM operationeventlog
            WHERE timestamp >= '{since}' AND source LIKE 'crypto_provider%' ORDER BY id""")
        replaced = [m for src, _, m in events if src.startswith("crypto_provider_replaced_reply") or "replaced its reply" in m]
        names_parent = any(f"callback {display}" in m for m in replaced) if display is not None else None
        failed = fate[1] and fate[0] not in ("success", "completed")
        others_ok = all(after[n] and recovered[n] for n in ("parent", "a1", "a2"))
        documented = (cut_unlink[0] != "success" or edge_after_unlink) and stray == ("agent processing", False) and names_parent is not False
        if not all(before.values()) or not others_ok or not recovered["b"] or not failed:
            status = "FAIL"
        elif same_poll is False:
            status = "INVALID"
        elif after["b"]:
            status = "OBSERVE"   # no cut-off: the documentation overstates the effect
        elif not documented:
            status = "OBSERVE"   # cut off and recovered, but a detail differs from the documentation
        else:
            status = "PASS"      # cut off as documented, and linking again recovers it
        observed = (f"{mib} MiB task for a2 queued {queued_after}s after link_tcp was picked up; its fate {fate[0]!r} "
                    f"(completed={fate[1]}); same poll as b's check-in={same_poll}; pwd after the replaced reply: {after}; "
                    f"unlink_tcp while cut off: {cut_unlink[0]!r} {cut_unlink[1][:60]!r}, edge still active={edge_after_unlink}; "
                    f"after linking b again ({second}): {recovered}; pwd sent while cut off: {stray}; "
                    f"parent 'not found' lines: {len(not_found)}; "
                    f"replaced-reply warnings: {len(replaced)}, name the parent (display {display})={names_parent}")
        return (status, observed,
                {"unlink": [unlinked[0], unlinked[1].decode(errors="replace")], "before": before, "after": after,
                 "recovered": recovered, "not_found": not_found[-4:], "events": events[-8:],
                 "errors": {name: last_errors(a)[-3:] for name, a in chain}})


def d_redundant_link(p, d, trials=3):
    """link_tcp to a child that is still linked and reachable. The parent closes its old connection and reports that
    connection's edge removed; the child announces itself on the new one. Mythic handles the removal in a goroutine
    that races the check-in in the same message: if the check-in finds the old edge still active, Mythic adds none,
    and the removal then ends the only edge. The provider documentation tells operators to link a cut-off child
    again; this checks what that advice does to a child that was not cut off, with and without a provider."""
    outcomes = {}
    for variant, lane, crypto, port in (("aes", p.aes_parent, AES, 18621), ("beaconcrypt", p.parent, lib.SELECTION, 18622)):
        (d / variant).mkdir(parents=True, exist_ok=True)
        with Session(lane, d / variant) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            child = start_child(s, p.child_payload(port, crypto=crypto), port, "child")
            link(s.mythic, parent, port)
            child_ready(s.mythic, child)

            def reachable(timeout=60):
                try:
                    return lib.run_pwd(s.mythic, child, timeout)[3]
                except TimeoutError:
                    return False

            def settled_edge():
                time.sleep(5)
                return active_edge(parent, child)
            runs = []
            for _ in range(trials):
                run = {"before": reachable()}
                link(s.mythic, parent, port)
                run["redundant"] = {"edge": settled_edge(), "pwd": reachable()}
                if not run["redundant"]["pwd"]:
                    link(s.mythic, parent, port)
                    run["link_again"] = {"edge": settled_edge(), "pwd": reachable()}
                    if not run["link_again"]["pwd"]:
                        unlink(s.mythic, parent, child)
                        time.sleep(4)
                        link(s.mythic, parent, port)
                        run["unlink_link"] = {"edge": settled_edge(), "pwd": reachable(120)}
                runs.append(run)
                if not (run.get("unlink_link") or run.get("link_again") or run["redundant"])["pwd"]:
                    break
            callbacks = len(lib.find_callback(s.mythic, child))
            outcomes[variant] = {"runs": runs, "child_callbacks": callbacks, "errors": last_errors(child)[-3:]}
    broken = {v: sum(1 for r in o["runs"] if not r["redundant"]["pwd"]) for v, o in outcomes.items()}
    unrecovered = [v for v, o in outcomes.items() if not (o["runs"][-1].get("unlink_link") or o["runs"][-1].get("link_again") or o["runs"][-1]["redundant"])["pwd"]]
    healthy_first = all(o["runs"][0]["before"] for o in outcomes.values())
    if not healthy_first or unrecovered:
        status = "FAIL"
    elif any(broken.values()):
        status = "OBSERVE"
    else:
        status = "PASS"

    def brief(run):
        parts = [f"redundant edge={run['redundant']['edge']} pwd={run['redundant']['pwd']}"]
        for step in ("link_again", "unlink_link"):
            if step in run:
                parts.append(f"{step} edge={run[step]['edge']} pwd={run[step]['pwd']}")
        return ", ".join(parts)
    observed = "; ".join(f"{v}: child unreachable after {broken[v]}/{len(o['runs'])} redundant links [" +
                         " | ".join(brief(r) for r in o["runs"]) + f"], child callbacks={o['child_callbacks']}"
                         for v, o in outcomes.items())
    return status, observed, {"outcomes": outcomes}


def d_child_exit_edge(p, d, trials=5):
    """A linked child runs exit: it sends its last response through the parent, then its connection closes, and the
    parent reports the edge removed. Both reach Mythic in one poll, the reverse order of D12's redundant link. Mythic
    should end the edge; one that survives keeps routing tasks to a child that no longer exists."""
    outcomes = {}
    for variant, lane, crypto, base in (("aes", p.aes_parent, AES, 18650), ("beaconcrypt", p.parent, lib.SELECTION, 18660)):
        (d / variant).mkdir(parents=True, exist_ok=True)
        with Session(lane, d / variant) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            runs = []
            for trial in range(trials):
                # One payload per trial: children of one payload behind one parent hit D14's problem.
                port = base + trial
                child = start_child(s, p.child_payload(port, crypto=crypto), port, f"child-{trial}")
                link(s.mythic, parent, port)
                child_ready(s.mythic, child)
                ok = pwd_rounds(s.mythic, child, 1, timeout=120)[0]
                exit_id = lib.task(s.mythic, child.callback, "exit")
                try:
                    exit_status = lib.wait_task(s.mythic, exit_id, 20)["status"]
                except TimeoutError:
                    exit_status = "timeout"
                lib.wait_for("child process gone", lambda: child.process.poll() is not None, 30, 0.5)
                time.sleep(8)
                rows = lib.sql(f"""SELECT end_timestamp IS NULL FROM callbackgraphedge
                    WHERE destination_id={int(child.callback['id'])} ORDER BY id DESC LIMIT 1""")
                runs.append({"pwd": ok, "exit": exit_status, "edge_active": rows[0][0] == "t" if rows else None})
            outcomes[variant] = {"runs": runs, "parent_ok": pwd_rounds(s.mythic, parent, 1)[0]}
    stale = {v: sum(1 for r in o["runs"] if r["edge_active"]) for v, o in outcomes.items()}
    healthy = all(r["pwd"] for o in outcomes.values() for r in o["runs"]) and all(o["parent_ok"] for o in outcomes.values())
    status = "FAIL" if not healthy else ("OBSERVE" if any(stale.values()) else "PASS")
    observed = "; ".join(f"{v}: edge still active after exit in {stale[v]}/{len(o['runs'])} trials "
                         f"(exit statuses {sorted(set(r['exit'] for r in o['runs']))}), parent ok={o['parent_ok']}"
                         for v, o in outcomes.items())
    return status, observed, {"outcomes": outcomes}


def d_same_payload_children(p, d, children=3):
    """One parent links several children built from the same TCP payload, one after another (each killed before the
    next starts on the same port). The parent learns each connection's callback from mythic_uuid; Poseidon keeps those
    renames in one process-wide chain. A first message answered under the payload UUID (a provider's begin_session,
    or an encrypted key exchange) puts the shared payload UUID into that chain."""
    outcomes = {}
    variants = (("aes", p.aes_parent, AES, False, 18641), ("aes-eke", p.aes_parent, AES, True, 18642),
                ("beaconcrypt", p.parent, lib.SELECTION, False, 18643))
    for variant, lane, crypto, eke, port in variants:
        (d / variant).mkdir(parents=True, exist_ok=True)
        with Session(lane, d / variant) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            definition = lib.payload_definition(s.mythic, [lib.tcp_profile(port, crypto=crypto, extra={"encrypted_exchange_check": eke})],
                                                backend="native" if crypto == lib.SELECTION else None, build={"egress_order": ["tcp"]},
                                                commands=LINUX_COMMANDS, name=f"fiend-tcp-{variant}-{port}")
            payload = p.context.payloads.get(f"tcp-same-{variant}-{port}", definition)
            runs = []
            for index in range(children):
                child = start_child(s, payload, port, f"child-{index}")
                link(s.mythic, parent, port)
                try:
                    child_ready(s.mythic, child, timeout=90)
                    registered = True
                except Exception:
                    registered = False
                try:
                    ok = registered and lib.run_pwd(s.mythic, child, 60)[3]
                except TimeoutError:
                    ok = False
                runs.append({"registered": registered, "pwd": ok})
                child.signal(signal.SIGKILL)
                lib.wait_for("child gone", lambda: child.process.poll() is not None, 30, 0.5)
                time.sleep(5)
            not_found = [line[20:140] for line in parent.log_text().splitlines() if "not found" in line]
            outcomes[variant] = {"runs": runs, "parent_ok": pwd_rounds(s.mythic, parent, 1)[0], "not_found": not_found[-4:],
                                 "renames": [line[20:160] for line in parent.log_text().splitlines() if "updating ID:" in line][-8:]}
    good = {v: sum(1 for r in o["runs"] if r["registered"] and r["pwd"]) for v, o in outcomes.items()}
    status = "PASS" if all(good[v] == len(o["runs"]) and o["parent_ok"] for v, o in outcomes.items()) else "FAIL"
    observed = "; ".join(f"{v}: {good[v]}/{len(o['runs'])} children reachable {[(r['registered'], r['pwd']) for r in o['runs']]}, "
                         f"parent 'not found' lines {len(o['not_found'])}" for v, o in outcomes.items())
    return status, observed, {"outcomes": outcomes}


def d_child_dies_after_answer(p, d, trials=5, sleep=10):
    """A child answers a task and dies before its parent's next poll, so that poll carries both the answer and the
    parent's report that the connection closed. Mythic must end the edge: one that survives keeps routing tasks to a
    child that is gone. Each trial uses its own payload (see D14)."""
    outcomes = {}
    for variant, lane, crypto, base in (("aes", p.aes_parent, AES, 18670), ("beaconcrypt", p.parent, lib.SELECTION, 18680)):
        (d / variant).mkdir(parents=True, exist_ok=True)
        with Session(lane, d / variant) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            set_sleep(s.mythic, parent, sleep)
            runs = []
            for trial in range(trials):
                port = base + trial
                child = start_child(s, p.child_payload(port, crypto=crypto), port, f"child-{trial}")
                link(s.mythic, parent, port)
                child_ready(s.mythic, child, timeout=sleep * 12)
                sent_before = child.log_text().count(" sent ")
                task_id = lib.task(s.mythic, child.callback, "pwd")
                answered = lib.wait_for("child answered", lambda: child.log_text().count(" sent ") > sent_before, sleep * 4, 0.05)
                child.signal(signal.SIGKILL)
                killed = time.monotonic()
                try:
                    row = lib.wait_task(s.mythic, task_id, sleep * 4)
                    delivered = lib.responses_of(row) == [str(child.directory).encode()]
                except TimeoutError:
                    delivered = False
                lib.wait_for("parent polled after the kill", lambda: time.monotonic() - killed > sleep + 3, sleep * 2, 0.5)
                runs.append({"answer_delivered": delivered, "edge_active": active_edge(parent, child)})
            outcomes[variant] = {"runs": runs, "parent_ok": pwd_rounds(s.mythic, parent, 1, timeout=sleep * 4)[0]}
    stale = {v: sum(1 for r in o["runs"] if r["edge_active"]) for v, o in outcomes.items()}
    delivered = all(r["answer_delivered"] for o in outcomes.values() for r in o["runs"])
    status = "FAIL" if not delivered or any(stale.values()) or not all(o["parent_ok"] for o in outcomes.values()) else "PASS"
    observed = "; ".join(f"{v}: edge still active after the child died in {stale[v]}/{len(o['runs'])} trials; answers delivered="
                         f"{[r['answer_delivered'] for r in o['runs']]}; parent ok={o['parent_ok']}" for v, o in outcomes.items())
    return status, observed, {"outcomes": outcomes}


def tamper_case(direction, describe, action_factory, expect_task_ok, child_port, proxy_port, relink=False):
    def scenario(p, d):
        with Session(p.parent, d) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            child = start_child(s, p.child_payload(child_port), child_port, "child")
            tcp = TcpFaultProxy(proxy_port, child_port, journal=d / "tcp.jsonl")
            try:
                link(s.mythic, parent, proxy_port)
                child_ready(s.mythic, child)
                ok_before, _ = pwd_rounds(s.mythic, child, 1)
                armed = {"state": "armed"}

                def rule(context):
                    if context["direction"] == direction and armed["state"] == "armed":
                        armed["state"] = "fired"
                        return action_factory()
                    return None
                tcp.set_rules(rule)
                task_id = lib.task(s.mythic, child.callback, "pwd")
                try:
                    row = lib.wait_task(s.mythic, task_id, 90, settle=2)
                    task_outputs = lib.responses_of(row)
                except TimeoutError:
                    task_outputs, row = None, lib.task_rows(s.mythic, [task_id])[0]
                tcp.set_rules()
                relinked = None
                if relink:
                    # A cut link stays down until an operator links again; the child's session must survive that.
                    relinked = link(s.mythic, parent, proxy_port)[1]
                follow = []
                for _ in range(2):
                    try:
                        follow.append(pwd_rounds(s.mythic, child, 1, timeout=120)[0])
                    except Exception as error:
                        follow.append(f"{type(error).__name__}")
                task_ok = task_outputs == [str(child.directory).encode()]
                alive = all(x is True for x in follow)
                detail = {"fired": armed["state"], "task_status": row["status"], "task_responses": None if task_outputs is None else len(task_outputs),
                          "follow_up": follow, "child_log": last_errors(child), "tcp_entries": tcp.entries[-8:]}
                if expect_task_ok:
                    status = "PASS" if task_ok and alive else "FAIL"
                else:
                    status = "PASS" if alive else "FAIL"
                observed = (f"{describe}: rule {armed['state']}; that task delivered exactly once={task_ok} (status {row['status']}); "
                            + (f"relinked: {relinked!r}; " if relink else "") + f"next two child tasks {follow}")
                return status, observed, detail
            finally:
                tcp.close()
    return scenario

# ---------------------------------------------------------------- Beaconcrypt 0.7.6: losses on a P2P link

REJECTED = "TCP provider message rejected"


def child_rejections(child):
    return sum(1 for line in child.log_text().splitlines() if REJECTED in line)


def task_completed(mythic, task_id):
    return lib.task_rows(mythic, [task_id])[0]["completed"]


def scripted_loss(direction, script, backend, child_port, proxy_port, verdict):
    """Apply one action ('drop', 'pass' or 'hold') to each child-callback frame in `direction`, driving frames
    with pwd tasks, then release held frames in order and check what the child and the provider make of it.

    Downstream, a scripted task frame that passes brings the child's response and then Mythic's reply, which is
    the next scripted frame; a task frame that does not pass brings nothing more. Upstream, each task brings
    exactly one child frame, its response."""
    def scenario(p, d):
        with Session(p.parent, d) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            child = start_child(s, p.child_payload(child_port, backend=backend), child_port, "child")
            tcp = TcpFaultProxy(proxy_port, child_port, journal=d / "tcp.jsonl")
            try:
                link(s.mythic, parent, proxy_port)
                child_ready(s.mythic, child)
                route = child.callback["agent_callback_id"]
                if not pwd_rounds(s.mythic, child, 1)[0]:
                    return "ERROR", "child did not work before the script", {}
                set_sleep(s.mythic, parent, 0)
                position, applied = {"i": 0}, []

                def rule(context):
                    if context["direction"] != direction or context["route"] != route or position["i"] >= len(script):
                        return None
                    action = script[position["i"]]
                    position["i"] += 1
                    applied.append(action)
                    return {action: True}
                since = raw.db_now()
                rejected_before = child_rejections(child)
                tcp.set_rules(rule)
                tasks = []
                while position["i"] < len(script):
                    mark = position["i"]
                    tasks.append(lib.task(s.mythic, child.callback, "pwd"))
                    lib.wait_for(f"scripted frame {mark + 1}", lambda: position["i"] > mark, 90, 0.1)
                    if direction == "down" and applied[mark] == "pass" and position["i"] < len(script):
                        with contextlib.suppress(TimeoutError):
                            lib.wait_for("Mythic's reply to a passed task", lambda: position["i"] > mark + 1, 30, 0.1)
                tcp.set_rules()
                time.sleep(3)
                during = child_rejections(child) - rejected_before
                released = []
                for index in range(len(tcp.held)):
                    before = child_rejections(child)
                    tcp.release(index)
                    time.sleep(8)
                    released.append({"task": tasks[index], "completed": task_completed(s.mythic, tasks[index]),
                                     "child_rejections": child_rejections(child) - before})
                duplicates, echoed = [], []
                if verdict == "late":  # each held frame again: the evicted one and the one already opened
                    for index in range(len(tcp.held)):
                        before, seen = child_rejections(child), downstream_frames(d / "tcp.jsonl")
                        tcp.release(index)
                        time.sleep(8)
                        duplicates.append(child_rejections(child) - before)
                        # a frame Mythic sends after the duplicate that it had sent before: a ledger answer
                        known = {sha for _, sha in seen}
                        echoed.append(sum(1 for _, sha in downstream_frames(d / "tcp.jsonl")[len(seen):] if sha in known))
                responses_b = len(lib.task_rows(s.mythic, [tasks[1]])[0]["responses"]) if verdict == "late" else None
                failures = raw.failures_on(route, since)
                upstream_failures = sum(count for count, message in failures if "open" in message)
                try:
                    healthy = pwd_rounds(s.mythic, child, 2, timeout=90)[0]
                except Exception as error:
                    healthy = f"{type(error).__name__}"
                summary = (f"{backend} child, {direction} script of {len(script)} frames ({applied.count('drop')} dropped, "
                           f"{applied.count('pass')} passed, {applied.count('hold')} held) over {len(tasks)} tasks; child rejected "
                           f"{during} during the script; released {[(r['completed'], r['child_rejections']) for r in released]} "
                           f"(task completed, child rejections)"
                           + (f"; released again: child rejections {duplicates}, identical replies resent {echoed}, "
                              f"task B responses {responses_b}" if duplicates else "")
                           + f"; Event Feed open failures {upstream_failures}; "
                           f"child healthy afterwards={healthy}")
                detail = {"applied": collections_count(applied), "released": released, "events": [m[:200] for _, m in failures[:6]],
                          "child_log": last_errors(child)}
                if verdict == "survives":
                    good = healthy is True and during == 0 and upstream_failures == 0
                    return ("PASS" if good else "FAIL"), summary, detail
                if verdict == "late":
                    first, second = released
                    if direction == "down":
                        good = first["child_rejections"] == 1 and not first["completed"] and second["completed"] \
                            and second["child_rejections"] == 0 and duplicates == [1, 1]
                    else:
                        # The evicted frame again is refused and answers nothing. The opened frame again is a ledger
                        # retry: Mythic resends its stored reply byte for byte, which the child refuses as a replay.
                        good = not first["completed"] and second["completed"] and upstream_failures >= 1 \
                            and duplicates == [0, 1] and echoed == [0, 1]
                    good = good and responses_b == 1
                    good = good and healthy is True and during == 0
                    return ("PASS" if good else "FAIL"), summary, detail
                # "deaf": a gap past the limit; record what follows, including linking again
                with contextlib.suppress(Exception):
                    unlink(s.mythic, parent, child)
                time.sleep(3)
                relinked = link(s.mythic, parent, proxy_port)[0]
                try:
                    after_relink = pwd_rounds(s.mythic, child, 1, timeout=90)[0]
                except Exception as error:
                    after_relink = f"{type(error).__name__}"
                return "OBSERVE", summary + f"; unlink and link again ({relinked}): child works={after_relink}", detail
            finally:
                tcp.close()
    return scenario


def downstream_frames(path):
    """(time, sha) of each server-to-child frame the TCP proxy journaled, in order, releases excluded."""
    with open(path) as journal:
        rows = [json.loads(line) for line in journal if line.strip()]
    return [(row["t"], row["sha"]) for row in rows if row["direction"] == "down" and "released" not in row]


def collections_count(items):
    counts = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return counts


D16_CASES = [
    ("D16a-down-cumulative-loss", "down", (["drop"] * 50 + ["pass"]) * 3, "survives"),
    ("D16b-down-50-consecutive-lost", "down", ["drop"] * 50 + ["pass"], "survives"),
    ("D16c-down-51-consecutive-lost", "down", ["drop"] * 51 + ["pass"], "deaf"),
    ("D16d-up-cumulative-loss", "up", (["drop"] * 50 + ["pass"]) * 3, "survives"),
    ("D16e-up-51-consecutive-lost", "up", ["drop"] * 51 + ["pass"], "deaf"),
    ("D16f-down-late-evicted-frame", "down", ["hold", "hold"] + ["drop"] * 48 + ["pass", "drop", "pass"], "late"),
    ("D16g-up-late-evicted-frame", "up", ["hold", "hold"] + ["drop"] * 48 + ["pass", "drop", "pass"], "late"),
]
D16_SCENARIOS = {}
for _i, (_name, _direction, _script, _verdict) in enumerate(D16_CASES):
    for _j, _backend in enumerate(("native", "wasm")):
        _n = 2 * _i + _j
        D16_SCENARIOS[f"{_name}[{_backend}]"] = scripted_loss(_direction, _script, _backend, 18641 + _n, 18671 + _n, _verdict)


# ---------------------------------------------------------------- one injected frame during establishment

def forged_staging_reply(frame):
    """A staging reply for the child's own session ID whose data is noise: it passes Poseidon's outer checks and
    fails before the server signature verifies, the case Beaconcrypt 0.7.5+ keeps pending."""
    import base64
    import os
    import uuid as uuidlib
    from proxy import frame_route
    _, decoded = frame_route(frame)
    outer = json.loads(decoded[36:])
    fake = {"action": "staging", "session_id": outer["session_id"], "uuid": str(uuidlib.uuid4()), "data": lib.b64(os.urandom(4704))}
    return base64.b64encode(decoded[:36] + json.dumps(fake).encode())


def forged_frame_back(frame):
    import base64
    import os
    from proxy import frame_route
    _, decoded = frame_route(frame)
    return base64.b64encode(decoded[:36] + os.urandom(160))


def injection_case(phase, child_port, proxy_port, backend="native"):
    """An on-link attacker adds one forged frame toward the child just before the genuine reply to its registration
    (or check-in). Over HTTP a reply can only be replaced; over TCP one can be added."""
    def scenario(p, d):
        with Session(p.parent, d) as s:
            parent = s.agent("parent")
            lib.wait_callback(s.mythic, parent)
            payload = p.child_payload(child_port, backend=backend)
            child = start_child(s, payload, child_port, "child")
            tcp = TcpFaultProxy(proxy_port, child_port, journal=d / "tcp.jsonl")
            fired = {"n": 0}

            def rule(context):
                if context["direction"] != "up" or fired["n"]:
                    return None
                if phase == "registration" and context["route"] == payload["uuid"]:
                    fired["n"] += 1
                    return {"inject_back": forged_staging_reply}
                if phase == "check-in" and context["route"] not in (None, payload["uuid"]):
                    fired["n"] += 1
                    return {"inject_back": forged_frame_back}
                return None
            tcp.set_rules(rule)

            def attempt(timeout):
                """What linking gave: a child that answers a task, a callback that cannot be tasked, or nothing."""
                try:
                    lib.wait_callback(s.mythic, child, timeout=timeout, allow_multiple=True)
                except Exception as error:
                    return f"no callback ({str(error)[:50]})", None
                try:
                    answered = pwd_rounds(s.mythic, child, 1, timeout=60)[0]
                except Exception:
                    answered = False
                state = "works" if answered else "a callback that cannot be tasked"
                return state, child.callback["id"]
            try:
                started = time.monotonic()
                link(s.mythic, parent, proxy_port)
                first, first_id = attempt(150)
                story = f"after linking: {first} ({time.monotonic() - started:.0f}s)"
                second, second_id = None, None
                if first != "works":
                    link(s.mythic, parent, proxy_port)
                    if first_id is not None:  # give a fresh registration time to show up beside the old callback
                        with contextlib.suppress(TimeoutError):
                            lib.wait_for("a second child callback", lambda: any(
                                c["id"] != first_id for c in lib.find_callback(s.mythic, child)) or None, 45, 1)
                    second, second_id = attempt(150)
                    resumed = "" if first_id is None or second_id is None else \
                        (" on the same callback" if second_id == first_id else " on a new callback")
                    story += f"; linking again: {second}{resumed}"
                callbacks = lib.find_callback(s.mythic, child)
                registrations = sum(1 for e in tcp.entries if e.get("direction") == "up" and e.get("route") == payload["uuid"])
                text = (f"one forged frame injected before the genuine {phase} reply ({backend} child): {story}; "
                        f"child callbacks in Mythic {len(callbacks)}; TCP connections {len(tcp.links)}, "
                        f"registration frames {registrations}; child log {[l[-90:] for l in last_errors(child)[-2:]]}")
                good = first == "works" and len(callbacks) == 1
                return ("PASS" if good else "FAIL"), text, {"child_log": last_errors(child),
                                                            "callbacks": [(c["id"], c["active"]) for c in callbacks]}
            finally:
                tcp.close()
    return scenario


D_SCENARIOS = {
    "D01-baseline-link-unlink-relink": d_baseline,
    "D02-parent-sleeps-75s": d_parent_sleep,
    "D03-five-hop-chain": d_chain,
    "D04-reparent-after-parent-killed": d_reparent,
    "D05-two-parents-link-one-child": d_double_link,
    "D06-mixed-aes-beaconcrypt-chains": d_mixed,
    "D07a-child-frame-bitflip": tamper_case("up", "one child->parent frame bit-flipped", lambda: {"mutate": lambda b: flip_inside_frame(b, 0.5)}, False, 18531, 18561),
    "D07b-child-frame-dropped": tamper_case("up", "one child->parent frame dropped", lambda: {"drop": True}, False, 18532, 18562),
    "D07c-parent-frame-bitflip": tamper_case("down", "one parent->child frame bit-flipped", lambda: {"mutate": lambda b: flip_inside_frame(b, 0.5)}, False, 18533, 18563),
    "D07d-parent-frame-dropped": tamper_case("down", "one parent->child frame dropped", lambda: {"drop": True}, False, 18534, 18564),
    "D07e-child-frame-duplicated": tamper_case("up", "one child->parent frame sent twice", lambda: {"copies": 2}, True, 18535, 18565),
    "D08-five-hop-nesting-growth": d_nesting_growth,
    "D09-relinked-hop-oversized-delegate": d_relinked_hop_oversized_delegate,
    "D10-lost-reply-after-relink-aes": d_lost_reply_after_relink_aes,
    "D11-relinked-aes-child-under-provider-parent": d_relinked_aes_child_under_provider_parent,
    "D12-redundant-link-of-reachable-child": d_redundant_link,
    "D13-child-exit-edge": d_child_exit_edge,
    "D14-same-payload-children-one-parent": d_same_payload_children,
    "D15-child-dies-after-answer": d_child_dies_after_answer,
    "D07f-link-cut-mid-frame": tamper_case("up", "link cut halfway through a child frame", lambda: {"cut": True}, False, 18536, 18566, relink=True),
    **D16_SCENARIOS,
    "D17a-forged-staging-reply-injected[native]": injection_case("registration", 18661, 18691),
    "D17b-forged-checkin-reply-injected[native]": injection_case("check-in", 18662, 18692),
    "D17a-forged-staging-reply-injected[wasm]": injection_case("registration", 18663, 18693, "wasm"),
    "D17b-forged-checkin-reply-injected[wasm]": injection_case("check-in", 18664, 18694, "wasm"),
}


def main(argv):
    selected = argv[1:] or list(D_SCENARIOS)
    context = Context()
    p = P2P(context)
    for name in selected:
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = D_SCENARIOS[name](p, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="D")
        record(name, status, "P2P keeps working; exactly-once where the transport allows", observed, **details)


if __name__ == "__main__":
    main(sys.argv)
