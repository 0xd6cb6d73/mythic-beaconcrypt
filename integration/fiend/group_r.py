"""Group R: binaries whose embedded configuration was tampered with after the build, and odd runtime settings."""

import base64
import json
import re
import sys
import time

import lib
from group_a import LINUX_COMMANDS
from group_b import Lane, Session, last_errors, pwd_rounds
from harness import Context, EVIDENCE, record


def patch_provider_key(binary, field):
    """Flip one bit of a server key inside every embedded copy of the provider configuration, keeping all lengths."""
    data = binary.read_bytes()
    patched, copies = data, 0
    for match in set(re.findall(rb"[A-Za-z0-9+/]{60,}={0,2}", data)):
        try:
            outer = base64.b64decode(match, validate=True)
        except Exception:
            continue
        if not outer.startswith(b"{") or b"crypto_provider_config" not in outer:
            continue
        inner_b64 = json.loads(outer)["crypto_provider_config"].encode()
        inner = base64.b64decode(inner_b64)
        key_b64 = json.loads(inner)[field].encode()
        key = bytearray(base64.b64decode(key_b64))
        key[len(key) // 2] ^= 0x04
        new_key_b64 = base64.b64encode(bytes(key))
        assert len(new_key_b64) == len(key_b64)
        new_inner_b64 = base64.b64encode(inner.replace(key_b64, new_key_b64))
        new_outer = base64.b64encode(outer.replace(inner_b64, new_inner_b64))
        assert len(new_outer) == len(match)
        patched = patched.replace(match, new_outer)
        copies += 1
    return patched, copies


def tampered_case(field):
    def scenario(context, d):
        lane = Lane(context, 18171 if field == "server_public_key" else 18172, "native")
        original = lib.Path(lane.payload["binary"])
        patched, copies = patch_provider_key(original, field)
        tampered = d / "tampered.bin"
        tampered.write_bytes(patched)
        tampered.chmod(0o700)
        lane.payload = dict(lane.payload, binary=str(tampered))
        with Session(lane, d) as s:
            agent = s.agent()
            time.sleep(150)
            regs = s.proxy.requests("register")
            statuses = sorted({e.get("upstream_status") for e in regs})
            callbacks = lib.find_callback(s.mythic, agent)
            alive = agent.alive()
            idle = s.proxy.idle_for()
            errors = last_errors(agent)
        restarts = lib.docker("inspect", "-f", "{{.RestartCount}}", "mythic_server", "mythic_beaconcrypt").stdout.split()
        # Mythic cannot tell that the agent holds a wrong server key; what matters is that nothing is established.
        good = copies > 0 and not callbacks and restarts == ["0", "0"]
        return ("PASS" if good else "FAIL",
                f"{field} bit-flipped in {copies} embedded copies: {len(regs)} registration attempts in 150s "
                f"({len({e['req_sha'] for e in regs})} distinct), Mythic statuses {statuses}, callbacks {len(callbacks)}, "
                f"process alive={alive}, idle for {idle and round(idle)}s; server/provider restarts {restarts}; agent errors {errors[-2:]}",
                {"errors": errors})
    return scenario


def killdate_past(context, d):
    definition = lib.payload_definition(context.mythic, [lib.http_profile(18173, extra={"killdate": "2001-01-01"})], backend="native",
                                        commands=LINUX_COMMANDS, name="fiend-killdate")
    lane = Lane.__new__(Lane)
    lane.context, lane.port, lane.backend = context, 18173, "native"
    lane.payload = context.payloads.get("http-native-killdate-18173", definition)
    with Session(lane, d) as s:
        agent = s.agent()
        started = time.monotonic()
        while agent.alive() and time.monotonic() - started < 60:
            time.sleep(1)
        exited_after = time.monotonic() - started if not agent.alive() else None
        requests = len(s.proxy.requests())
    good = exited_after is not None and requests == 0
    return ("PASS" if good else "FAIL", f"killdate 2001-01-01: process exited after {exited_after and round(exited_after)}s, "
                                        f"{requests} requests sent", {})


def registration_flood(context, d, count=50):
    """Many short-lived agents: each registration leaves provider rows that storage can never delete."""
    lane = Lane(context, 18174, "native")
    pid = lane.payload["id"]

    def sizes():
        import group_x
        ids = group_x.in_list(group_x.session_ids(pid))
        bindings = lib.sql(f"select count(*), coalesce(sum(pg_column_size(b.*)),0) from crypto_provider_binding b where id in ({ids})")[0]
        states = lib.sql(f"""select count(*), coalesce(sum(pg_column_size(s.*)),0) from crypto_provider_state s where (provider_id,namespace,state_id) in
            (select provider_id,namespace,state_id from crypto_provider_binding where id in ({ids}))""")[0]
        exchanges = lib.sql(f"select count(*), coalesce(sum(pg_column_size(e.*)),0) from crypto_provider_exchange e where session_binding_id in ({ids})")[0]
        return {"bindings": [int(x) for x in bindings], "states": [int(x) for x in states], "exchanges": [int(x) for x in exchanges]}
    with Session(lane, d) as s:
        before = sizes()
        started = time.monotonic()
        for i in range(count):
            agent = s.agent(f"agent-{i}")
            target = i + 1
            lib.wait_for("registration answered", lambda: sum(1 for e in s.proxy.requests("register") if e.get("upstream_status") == 200) >= target, 60, 0.1)
            agent.stop()
        took = time.monotonic() - started
        after = sizes()
    grew = {k: [after[k][0] - before[k][0], after[k][1] - before[k][1]] for k in after}
    per = sum(v[1] for v in grew.values()) / count
    return ("OBSERVE", f"{count} registrations that never checked in, {count / took:.1f}/s from one host: rows/bytes added {grew} "
                       f"(~{per / 1024:.1f} KiB per registration, kept permanently)", {"grew": grew})


R_SCENARIOS = {
    "R01-embedded-x25519-key-flipped": tampered_case("server_public_key"),
    "R02-embedded-mldsa-key-flipped": tampered_case("server_mldsa_public_key"),
    "R03-killdate-in-the-past": killdate_past,
    "R04-registration-flood-rows": registration_flood,
}


def main(argv):
    import concurrent.futures
    selected = argv[1:] or list(R_SCENARIOS)
    context = Context()

    def one(name):
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = R_SCENARIOS[name](context, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="R")
        record(name, status, "tampered or odd binaries fail closed without harming the server", observed, **details)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(selected)) as pool:
        list(pool.map(one, selected))


if __name__ == "__main__":
    main(sys.argv)
