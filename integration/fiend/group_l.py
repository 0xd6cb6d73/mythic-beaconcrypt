"""Group L: long outages that cross the lease and the agent's renewal windows. Each runs on its own port."""

import concurrent.futures
import signal
import sys
import time

import lib
from group_b import Lane, Session, last_errors, pwd_rounds
from harness import Context, EVIDENCE, record
from proxy import when


class Window:
    """A rule active between two monotonic times set by the scenario."""

    def __init__(self, kind=None, **action):
        self.kind, self.action, self.until, self.first_hit = kind, action, None, None

    def rule(self, context):
        if self.until is None or time.monotonic() > self.until:
            return None
        if self.kind and context.kind != self.kind:
            return None
        if self.first_hit is None:
            self.first_hit = time.monotonic()
        return self.action


def l_lease_lost_reply(lane, d):
    """Lose the reply that carries a task, then black-hole the agent for 7 minutes (beyond the 5-minute lease)."""
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        armed = {"state": "idle"}
        blackhole = Window(drop_request=True)

        def lose_once(context):
            if context.kind == "callback" and armed["state"] == "armed":
                armed["state"] = "fired"
                blackhole.until = time.monotonic() + 420
                return {"drop_reply": True}
            return None
        s.proxy.set_rules(lose_once, blackhole.rule)
        armed["state"] = "armed"
        task_id = lib.task(s.mythic, agent.callback, "pwd")
        lib.wait_for("lost reply", lambda: armed["state"] == "fired", 60)
        lib.log(f"{d.name}: reply lost; black hole for 420s")
        time.sleep(425)
        row = lib.wait_task(s.mythic, task_id, 180, settle=3)
        outputs = lib.responses_of(row)
        after_ok, _ = pwd_rounds(s.mythic, agent, 1)
        dropped = sum(1 for e in s.proxy.requests() if "drop_request" in e["action"])
        good = outputs == [str(agent.directory).encode()] and after_ok
        return ("PASS" if good else "FAIL",
                f"task through a lost reply + 420s outage: {len(outputs)} responses, exact={outputs == [str(agent.directory).encode()]}, "
                f"{dropped} retries swallowed, agent ok after={after_ok}", {"errors": last_errors(agent)})


def l_registration_renewal(forward):
    def scenario(lane, d):
        window = Window(kind="register", **({"drop_reply": True} if forward else {"respond": (404, b"")}))
        window.until = time.monotonic() + 150
        with Session(lane, d, [window.rule]) as s:
            agent = s.agent()
            agent_started = time.monotonic()
            lib.wait_callback(s.mythic, agent, timeout=300)
            regs = s.proxy.requests("register")
            shas = []
            for e in regs:
                if not shas or shas[-1][0] != e["req_sha"]:
                    shas.append((e["req_sha"], e["t"]))
            changes = [round(shas[i][1] - shas[0][1]) for i in range(1, len(shas))]
            ok, _ = pwd_rounds(s.mythic, agent, 1)
            delta = s.delta()
            good = ok and len(shas) >= 2 and changes and changes[0] >= 120
            return ("PASS" if good else "FAIL",
                    f"{'replies lost' if forward else '404 without forwarding'} for 150s: {len(regs)} attempts, "
                    f"{len(shas)} distinct registrations, new registration after {changes}s; pwd ok={ok}; "
                    f"session bindings +{delta['session_bindings']}", {"delta": delta, "errors": last_errors(agent)})
    return scenario


def l_checkin_renewal(forward):
    def scenario(lane, d):
        window = Window(kind="checkin", **({"drop_reply": True} if forward else {"drop_request": True}))
        window.until = time.monotonic() + 1e9  # active until the agent registers again
        with Session(lane, d, [window.rule]) as s:
            agent = s.agent()
            started = time.monotonic()
            lib.wait_for("second registration", lambda: len(s.proxy.requests("register")) >= 2, 900, 5)
            renewed_after = time.monotonic() - started
            window.until = 0
            lib.wait_callback(s.mythic, agent, timeout=180, allow_multiple=forward)
            callbacks = lib.find_callback(s.mythic, agent)
            ok, _ = pwd_rounds(s.mythic, agent, 1)
            delta = s.delta()
            detail = {"callbacks": callbacks, "delta": delta, "errors": last_errors(agent)}
            if forward:
                # The first check-in was processed and only its reply was lost, so its callback is orphaned.
                status = "PASS" if ok and len(callbacks) == 2 else "FAIL"
            else:
                status = "PASS" if ok and len(callbacks) == 1 else "FAIL"
            return (status, f"check-in {'replies lost (Mythic processed it)' if forward else 'black-holed'}: agent registered again after "
                            f"{renewed_after:.0f}s; callbacks for this process={len(callbacks)}; pwd ok={ok}", detail)
    return scenario


def l_sigstop(lane, d):
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        task_id = lib.task(s.mythic, agent.callback, "pwd")
        time.sleep(0.3)
        agent.signal(signal.SIGSTOP)
        time.sleep(420)
        agent.signal(signal.SIGCONT)
        row = lib.wait_task(s.mythic, task_id, 180, settle=3)
        outputs = lib.responses_of(row)
        after_ok, _ = pwd_rounds(s.mythic, agent, 1)
        good = outputs == [str(agent.directory).encode()] and after_ok
        return ("PASS" if good else "FAIL", f"agent stopped 420s right after tasking: {len(outputs)} responses, agent ok after={after_ok}", {})


L_SCENARIOS = {
    "L01-lost-reply-then-420s-outage": (18111, l_lease_lost_reply),
    "L02-registration-404-150s": (18112, l_registration_renewal(False)),
    "L03-registration-replies-lost-150s": (18113, l_registration_renewal(True)),
    "L04-checkin-blackholed-until-renewal": (18114, l_checkin_renewal(False)),
    "L05-checkin-replies-lost-until-renewal": (18115, l_checkin_renewal(True)),
    "L06-sigstop-420s": (18116, l_sigstop),
}


def one(context, name):
    port, fn = L_SCENARIOS[name]
    lane = Lane(context, port, "native")
    directory = EVIDENCE / "scenarios" / name
    directory.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    try:
        status, observed, details = fn(lane, directory)
    except Exception as error:
        import traceback
        status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
    details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="L")
    record(name, status, "recovers without duplicates", observed, **details)


def main(argv):
    selected = argv[1:] or list(L_SCENARIOS)
    context = Context()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(selected)) as pool:
        list(pool.map(lambda n: one(context, n), selected))


if __name__ == "__main__":
    main(sys.argv)
