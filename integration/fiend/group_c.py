"""Group C: infrastructure failures under live agents. Run alone: these stop shared containers."""

import json
import subprocess
import sys
import time

import lib
from group_a import LINUX_COMMANDS
from group_b import Lane, Session, db_counts, last_errors, pwd_rounds
from group_s import ascii_blob, joined
from harness import Context, EVIDENCE, record


def container_running(name):
    return lib.docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "true"


def wait_provider(mythic, timeout=180):
    def ready():
        rows = mythic.graphql("""query{consuming_container(where:{name:{_eq:"beaconcrypt"}}){container_running}}""")["consuming_container"]
        return rows and rows[0]["container_running"] and container_running("mythic_beaconcrypt")
    lib.wait_for("provider registered again", ready, timeout, 2)


def wait_mythic(timeout=240):
    def ready():
        try:
            mythic = lib.client()
            mythic.graphql("query{operation(limit:1){id}}")
            return mythic
        except Exception:
            return None
    return lib.wait_for("Mythic API", ready, timeout, 3)


def two_agents(context, d, ports=(18141, 18142)):
    native, wasm = Lane(context, ports[0], "native"), Lane(context, ports[1], "wasm")
    for backend in ("native", "wasm"):
        (d / backend).mkdir(parents=True, exist_ok=True)
    sessions = [Session(native, d / "native"), Session(wasm, d / "wasm")]
    agents = []
    for s in sessions:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        agents.append(agent)
    return sessions, agents


def outage(context, d, container, seconds, action="stop"):
    sessions, agents = two_agents(context, d)
    try:
        regs_before = [len(s.proxy.requests("register")) for s in sessions]
        pending = [lib.task(context.mythic, a.callback, "pwd") for a in agents]
        time.sleep(1)
        lib.docker(action, container, timeout=300)
        if action == "stop":
            time.sleep(seconds)
            lib.docker("start", container)
        mythic = wait_mythic() if container in ("mythic_server", "mythic_postgres", "mythic_rabbitmq") else context.mythic
        context.mythic = mythic
        for s in sessions:
            s.mythic = mythic
        wait_provider(mythic, 300)
        rows = [lib.wait_task(mythic, t, 300, settle=3) for t in pending]
        pending_ok = [lib.responses_of(r) == [str(a.directory).encode()] for r, a in zip(rows, agents)]
        after = [pwd_rounds(mythic, a, 2, timeout=240)[0] for a in agents]
        regs_after = [len(s.proxy.requests("register")) for s in sessions]
        callbacks = [len(lib.find_callback(mythic, a)) for a in agents]
        good = all(pending_ok) and all(after) and regs_after == regs_before and callbacks == [1, 1]
        return ("PASS" if good else "FAIL",
                f"{container} {action}{f' {seconds}s' if action == 'stop' else ''}: task in flight delivered once (native, wasm)={pending_ok}; "
                f"later tasks ok={after}; re-registrations={[a - b for a, b in zip(regs_after, regs_before)]}; callbacks={callbacks}",
                {"errors": [last_errors(a) for a in agents]})
    finally:
        for s in sessions:
            s.close()


def c_provider_kill_mid_transfer(context, d):
    """SIGKILL the provider while a ~20 MB agent message (a 20 MiB setenv echo) is in flight."""
    import threading
    lane = Lane(context, 18143, "native")
    arrived = threading.Event()

    def spot(ctx):
        # Rules run as a request arrives, before it is forwarded: note the first large agent message.
        if len(ctx.body) > (10 << 20) and not arrived.is_set():
            arrived.set()
        return None
    with Session(lane, d, [spot]) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        value = ascii_blob(20 << 20, "kill-mid-transfer").decode()
        task_id = lib.task(s.mythic, agent.callback, "setenv", f"FIEND {value}")
        if not arrived.wait(180):
            raise TimeoutError("no large agent message")
        time.sleep(0.3)
        lib.docker("kill", "mythic_beaconcrypt")
        time.sleep(3)
        if not container_running("mythic_beaconcrypt"):
            lib.docker("start", "mythic_beaconcrypt")
        wait_provider(s.mythic)
        row = lib.wait_task(s.mythic, task_id, 300, settle=5)
        output = joined(row)
        exact = output in (("Set FIEND=" + value).encode(), ("Set FIEND =" + value).encode())
        ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=180)
        good = exact and ok
        return ("PASS" if good else "FAIL", f"provider SIGKILLed while a 20 MiB echo was in flight: exact={exact}, "
                                            f"responses={len(row['responses'])}, bytes={len(output)}, agent ok after={ok}", {"errors": last_errors(agent)})


def c_build_provider_down(context, d):
    lib.docker("stop", "mythic_beaconcrypt", timeout=120)
    try:
        time.sleep(5)
        definition = lib.payload_definition(context.mythic, [lib.http_profile(18144)], backend="native", commands=LINUX_COMMANDS, name="fiend-c-down")
        started = time.monotonic()
        reply = lib.submit_build(context.mythic, definition)
        if reply.get("status") == "success":
            row = lib.wait_build(context.mythic, reply["uuid"], 600)
            phase, message = row["build_phase"], (row["build_message"] + (row["build_stderr"] or ""))[-300:]
        else:
            phase, message = "rejected", json.dumps(reply)[:300]
        took = time.monotonic() - started
    finally:
        lib.docker("start", "mythic_beaconcrypt")
        wait_provider(context.mythic)
    reply2 = lib.submit_build(context.mythic, definition)
    row2 = lib.wait_build(context.mythic, reply2["uuid"], 600) if reply2.get("status") == "success" else {"build_phase": "rejected"}
    good = phase != "success" and row2["build_phase"] == "success"
    return ("PASS" if good else "FAIL", f"build with provider stopped: {phase} after {took:.0f}s ({message.strip()[-160:]}); "
                                        f"same build after restart: {row2['build_phase']}", {})


def c_registration_provider_down(context, d, seconds):
    lane = Lane(context, 18145 if seconds < 100 else 18146, "native")
    lib.docker("stop", "mythic_beaconcrypt", timeout=120)
    with Session(lane, d) as s:
        try:
            agent = s.agent()
            time.sleep(seconds)
        finally:
            lib.docker("start", "mythic_beaconcrypt")
        wait_provider(s.mythic)
        lib.wait_callback(s.mythic, agent, timeout=300)
        regs = s.proxy.requests("register")
        distinct = len({e["req_sha"] for e in regs})
        ok, _ = pwd_rounds(s.mythic, agent, 1)
        delta = s.delta()
        expect_renewal = seconds >= 130
        good = ok and (distinct >= 2 if expect_renewal else True) and len(lib.find_callback(s.mythic, agent)) == 1
        return ("PASS" if good else "FAIL", f"agent started with provider down for {seconds}s: {len(regs)} attempts, {distinct} distinct registrations, "
                                            f"pwd ok={ok}, session bindings +{delta['session_bindings']}", {"errors": last_errors(agent)})


def pg(*args, timeout=600):
    env = lib.ENV
    return lib.docker("exec", "-e", "PGPASSWORD=" + env["POSTGRES_PASSWORD"], "mythic_postgres", *args, timeout=timeout)


def aes_lane(context, port):
    definition = lib.payload_definition(context.mythic, [lib.http_profile(port, crypto="aes256_hmac")], backend=None,
                                        commands=LINUX_COMMANDS, name=f"fiend-aes-{port}")
    lane = Lane.__new__(Lane)
    lane.context, lane.port, lane.backend = context, port, "aes"
    lane.payload = context.payloads.get(f"http-aes-{port}", definition)
    return lane


def c_database_restore(context, d):
    """Restore the whole database from a dump taken a few exchanges earlier, with built-in AES as the control."""
    user = lib.ENV["POSTGRES_USER"]
    native, aes = Lane(context, 18147, "native"), aes_lane(context, 18148)
    (d / "native").mkdir(parents=True, exist_ok=True)
    (d / "aes").mkdir(parents=True, exist_ok=True)
    with Session(native, d / "native") as sn, Session(aes, d / "aes") as sa:
        a, control = sn.agent("agent-a"), sa.agent("agent-aes")
        lib.wait_callback(sn.mythic, a)
        lib.wait_callback(sa.mythic, control)
        pwd_rounds(sn.mythic, a, 1)
        pwd_rounds(sa.mythic, control, 1)
        dump = pg("pg_dump", "-h", "127.0.0.1", "-U", user, "-n", "public", "--format=tar", "-f", "/tmp/fiend.tar", "mythic_db")
        if dump.returncode != 0:
            return "ERROR", "pg_dump failed: " + dump.stderr[-300:], {}
        pwd_rounds(sn.mythic, a, 3)
        pwd_rounds(sa.mythic, control, 1)
        late = sn.agent("agent-late")
        lib.wait_callback(sn.mythic, late)
        pwd_rounds(sn.mythic, late, 1)
        lib.docker("stop", "mythic_server", timeout=120)
        restore = pg("pg_restore", "-h", "127.0.0.1", "-U", user, "-n", "public", "--clean", "--if-exists", "-d", "mythic_db", "/tmp/fiend.tar")
        lib.docker("start", "mythic_server")
        mythic = wait_mythic()
        context.mythic = mythic
        sn.mythic = sa.mythic = mythic
        a.callback = (lib.find_callback(mythic, a) or [None])[0]
        control.callback = (lib.find_callback(mythic, control) or [None])[0]
        outcomes = {}
        for name, agent in (("beaconcrypt-before-backup", a), ("aes-control", control)):
            if not agent.callback:
                outcomes[name] = "callback missing after restore"
                continue
            try:
                outcomes[name] = "ok" if pwd_rounds(mythic, agent, 1, timeout=180)[0] else "task not delivered correctly"
            except TimeoutError:
                outcomes[name] = "task never completed (180s)"
        try:
            lib.wait_callback(mythic, late, timeout=240)
            outcomes["beaconcrypt-registered-after-backup"] = "registered again: " + ("ok" if pwd_rounds(mythic, late, 1)[0] else "task failed")
        except (TimeoutError, RuntimeError) as error:
            outcomes["beaconcrypt-registered-after-backup"] = f"no callback within 4 min ({str(error)[:60]})"
        pg("rm", "-f", "/tmp/fiend.tar")
        errors = {"a": last_errors(a)[-3:], "late": last_errors(late)[-3:]}
        good = outcomes.get("aes-control") == "ok"
        return ("OBSERVE" if good else "FAIL",
                f"database restored from a dump taken before 3 more Beaconcrypt tasks (pg_restore rc={restore.returncode}): {outcomes}",
                {"outcomes": outcomes, "errors": errors})


def cli(*args, timeout=600):
    """Run mythic-cli with stdin closed and output to a file capped at 20 MiB.

    mythic-cli re-prompts forever when a prompt's read fails (EOF on stdin), and an
    unknown service name triggers such a prompt: capturing that output in memory once
    grew this harness to 26.7 GB and took the host down.
    """
    log = EVIDENCE / "mythic-cli.log"
    with log.open("ab") as handle:
        handle.write(("\n$ mythic-cli " + " ".join(args) + "\n").encode())
        handle.flush()
        start = handle.tell()
        out = subprocess.run(["bash", "-c", 'ulimit -f 20480; exec ./mythic-cli "$@"', "mythic-cli", *args],
                             cwd=lib.MYTHIC_DIR, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                             timeout=timeout)
    with log.open("rb") as handle:
        handle.seek(start)
        out.stdout = handle.read(1 << 20).decode(errors="replace")
    return out


def c_provider_recreated(context, d, how):
    sessions, agents = two_agents(context, d, ports=(18150, 18152))
    try:
        before = lib.sql("select id from consuming_container where name='beaconcrypt'")
        if how == "recreate":
            lib.docker("rm", "-f", "mythic_beaconcrypt", timeout=120)
            out = cli("start", "mythic_beaconcrypt")
        else:
            out = cli("remove", "mythic_beaconcrypt")
            time.sleep(20)
            down = [pwd_task_state(context.mythic, a) for a in agents]
            out2 = cli("add", "mythic_beaconcrypt")
            out = cli("start", "mythic_beaconcrypt")
        wait_provider(context.mythic, 300)
        after = lib.sql("select id from consuming_container where name='beaconcrypt'")
        ok = [pwd_rounds(context.mythic, a, 2, timeout=240)[0] for a in agents]
        detail = f"; while removed: {down}" if how != "recreate" else ""
        good = all(ok) and before == after
        return ("PASS" if good else "FAIL", f"provider {how}: mythic-cli rc={out.returncode}; consuming_container id {before} -> {after}; "
                                            f"agents ok (native, wasm)={ok}{detail}", {"errors": [last_errors(a) for a in agents], "stdout": out.stdout[-800:]})
    finally:
        for s in sessions:
            s.close()


def pwd_task_state(mythic, agent):
    task_id = lib.task(mythic, agent.callback, "pwd")
    try:
        row = lib.wait_task(mythic, task_id, 20)
        return row["status"]
    except TimeoutError:
        return "pending (not delivered)"


C_SCENARIOS = {
    "C01-provider-stopped-60s": lambda c, d: outage(c, d, "mythic_beaconcrypt", 60),
    "C02-provider-sigkill-mid-transfer": c_provider_kill_mid_transfer,
    "C03-mythic-server-restart": lambda c, d: outage(c, d, "mythic_server", 0, action="restart"),
    "C04-rabbitmq-restart": lambda c, d: outage(c, d, "mythic_rabbitmq", 0, action="restart"),
    "C05-postgres-restart": lambda c, d: outage(c, d, "mythic_postgres", 0, action="restart"),
    "C06-build-with-provider-down": c_build_provider_down,
    "C07-register-provider-down-30s": lambda c, d: c_registration_provider_down(c, d, 30),
    "C08-register-provider-down-150s": lambda c, d: c_registration_provider_down(c, d, 150),
    "C09-database-restored-from-dump": c_database_restore,
    "C10-provider-container-recreated": lambda c, d: c_provider_recreated(c, d, "recreate"),
    "C11-provider-removed-and-added": lambda c, d: c_provider_recreated(c, d, "remove-add"),
}


def main(argv):
    selected = argv[1:] or list(C_SCENARIOS)
    context = Context()
    for name in selected:
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = C_SCENARIOS[name](context, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
            for container in ("mythic_beaconcrypt", "mythic_server", "mythic_rabbitmq", "mythic_postgres"):
                if not container_running(container):
                    lib.docker("start", container)
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="C")
        record(name, status, "agents and builds recover; nothing lost or duplicated", observed, **details)
        try:
            context.mythic = wait_mythic()
            context.payloads.mythic = context.mythic
        except Exception:
            pass


if __name__ == "__main__":
    main(sys.argv)
