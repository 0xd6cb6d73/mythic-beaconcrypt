"""Group S: sizes and volume at and beyond the limits."""

import hashlib
import json
import signal
import sys
import time

import lib
from group_a import LINUX_COMMANDS
from group_b import Lane, Session, db_counts, every, flip_inside_frame, last_errors, pwd_rounds
from harness import Context, EVIDENCE, record

LIMIT = (32 << 20) - 106  # Beaconcrypt plaintext limit the agent enforces


def ascii_blob(size, seed):
    block = hashlib.shake_256(seed.encode()).hexdigest(4096).encode()
    return (block * (size // len(block) + 1))[:size]


def joined(row):
    return b"".join(lib.responses_of(row))


def sleep_task(mythic, agent, seconds, jitter=0):
    """Create a sleep task. Poseidon's sleep only parses its parameters as a dictionary (its command-line parser
    splits the input into single characters), so submit them the way the UI's modal does."""
    reply = mythic.request("/create_task_webhook", {"input": {
        "callback_display_id": agent.callback["display_id"], "command": "sleep",
        "params": json.dumps({"interval": seconds, "jitter": jitter}), "tasking_location": "modal"}})
    if reply.get("status") != "success" or not reply.get("id"):
        raise RuntimeError(f"sleep {seconds} not created: {reply.get('status')!r} {str(reply.get('error'))[:200]}")
    return reply["id"]


def set_sleep(mythic, agent, seconds):
    row = lib.wait_task(mythic, sleep_task(mythic, agent, seconds), 120)
    if row["status"] not in ("success", "completed"):
        raise RuntimeError(f"sleep {seconds} failed: {row['status']!r}")
    return row


def s_cat(size, expect_ok):
    def scenario(lane, d):
        with Session(lane, d) as s:
            agent = s.agent()
            lib.wait_callback(s.mythic, agent)
            blob = ascii_blob(size, f"cat-{size}")
            (agent.directory / "blob.txt").write_bytes(blob)
            task_id = lib.task(s.mythic, agent.callback, "cat", str(agent.directory / "blob.txt"))
            row = lib.wait_task(s.mythic, task_id, 300, settle=3)
            output = joined(row)
            exact = output == blob
            after_ok, _ = pwd_rounds(s.mythic, agent, 1)
            detail = {"size": size, "status": row["status"], "responses": len(row["responses"]), "output_len": len(output),
                      "exact": exact, "head": output[:200].decode(errors="replace") if not exact else "", "agent_ok_after": after_ok,
                      "errors": last_errors(agent)}
            if expect_ok:
                good = exact and after_ok
            else:
                # The refusal must be about size, not some unrelated failure.
                text = output.lower()
                about_size = any(word in text for word in (b"too large", b"limit", b"exceed", b"split"))
                good = (not exact) and after_ok and about_size and b"no such file" not in text
            return ("PASS" if good else "FAIL",
                    f"cat {size} bytes ({size - LIMIT:+d} vs limit): status={row['status']}, exact={exact}, "
                    f"{len(row['responses'])} responses, {len(output)} bytes back, agent ok after={after_ok}", detail)
    return scenario


def s_download(lane, d):
    size = 40 << 20
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        blob = ascii_blob(size, "download")
        (agent.directory / "big.bin").write_bytes(blob)
        task_id = lib.task(s.mythic, agent.callback, "download", str(agent.directory / "big.bin"))
        row = lib.wait_task(s.mythic, task_id, 600)
        files = s.mythic.graphql("""query($t:Int!){filemeta(where:{task_id:{_eq:$t}}){agent_file_id complete chunks_received total_chunks}}""",
                                 {"t": task_id})["filemeta"]
        content = s.mythic.request("/direct/download/" + files[0]["agent_file_id"], binary=True) if files else b""
        good = content == blob
        return ("PASS" if good else "FAIL",
                f"download 40 MiB: task {row['status']}, file meta {files}, bytes back {len(content)}, exact={good}", {})


def s_oversized_task(size, expect_delivery):
    def scenario(lane, d):
        with Session(lane, d) as s:
            agent = s.agent()
            lib.wait_callback(s.mythic, agent)
            value = ascii_blob(size, f"setenv-{size}").decode()
            task_id = lib.task(s.mythic, agent.callback, "setenv", f"FIEND {value}")
            try:
                row = lib.wait_task(s.mythic, task_id, 180)
                finished = True
            except TimeoutError:
                row, finished = lib.task_rows(s.mythic, [task_id])[0], False
            output = joined(row)
            after_ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=120)
            warnings = s.mythic.graphql("""query{operationeventlog(order_by:{id:desc},limit:5){message level}}""")["operationeventlog"]
            detail = {"task_status": row["status"], "completed": row["completed"], "output_head": output[:300].decode(errors="replace"),
                      "agent_ok_after": after_ok, "recent_events": warnings, "errors": last_errors(agent)}
            delivered = finished and row["status"] == "success" and value[:64].encode() in output
            if expect_delivery:
                status = "PASS" if delivered and after_ok else "FAIL"
            else:
                status = "PASS" if after_ok and not delivered else "FAIL"
            return (status, f"setenv with {size}-byte value ({size - LIMIT:+d} vs limit): task status={row['status']}, "
                            f"delivered={delivered}, agent ok after={after_ok}", detail)
    return scenario


def s_batched_tasks(lane, d):
    """Three tasks that each fit, queued together so one get_tasking reply would exceed the limit."""
    each = 12 << 20
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        # Freeze the agent so all three tasks are waiting when it next polls.
        agent.signal(signal.SIGSTOP)
        time.sleep(2)
        ids = [lib.task(s.mythic, agent.callback, "setenv", f"FIEND{i} " + ascii_blob(each, f"batch-{i}").decode()) for i in range(3)]
        lib.wait_for("all three tasks ready for the agent", lambda: all(r["status"] == "submitted" for r in lib.task_rows(s.mythic, ids)), 180, 2)
        mark = len(s.proxy.requests())
        agent.signal(signal.SIGCONT)
        deadline = time.monotonic() + 240
        rows = lib.task_rows(s.mythic, ids)
        while time.monotonic() < deadline and not all(r["completed"] for r in rows):
            time.sleep(3)
            rows = lib.task_rows(s.mythic, ids)
        set_sleep_ok = True
        try:
            set_sleep(s.mythic, agent, 1)
        except Exception:
            set_sleep_ok = False
        after_ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=150)
        delivered = [r["status"] == "success" for r in rows]
        events = s.mythic.graphql("""query{operationeventlog(order_by:{id:desc},limit:5){message level}}""")["operationeventlog"]
        reply_sizes = [e.get("upstream_len") for e in s.proxy.requests()[mark:mark + 6]]
        detail = {"statuses": [r["status"] for r in rows], "events": events, "agent_ok_after": after_ok, "reply_sizes_after_resume": reply_sizes}
        status = "PASS" if all(delivered) and after_ok else "FAIL"
        return (status, f"3 x 12 MiB tasks queued together: statuses {[r['status'] for r in rows]}; agent ok after={after_ok}", detail)


def s_many_tasks(lane, d):
    count = 200
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        set_sleep(s.mythic, agent, 20)
        time.sleep(2)
        ids = [lib.task(s.mythic, agent.callback, "pwd") for _ in range(count)]
        set_sleep_id = sleep_task(s.mythic, agent, 1)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            rows = lib.task_rows(s.mythic, ids)
            if all(r["completed"] for r in rows):
                break
            time.sleep(3)
        rows = lib.task_rows(s.mythic, ids)
        expected = str(agent.directory).encode()
        exact = sum(1 for r in rows if lib.responses_of(r) == [expected])
        return ("PASS" if exact == count else "FAIL", f"{count} queued pwd tasks: {exact} exactly-once correct", {})


def s_tight_loop(context, d):
    """An agent built with interval -5 and jitter 1000 polls without sleeping."""
    definition = lib.payload_definition(context.mythic, [lib.http_profile(18123, extra={"callback_interval": -5, "callback_jitter": 1000})],
                                        backend="native", commands=LINUX_COMMANDS, name="fiend-tight")
    lane = Lane.__new__(Lane)
    lane.context, lane.port, lane.backend = context, 18123, "native"
    lane.payload = context.payloads.get("http-native-tight-18123", definition)
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        before = db_counts(lane.payload["id"])
        size_before = int(lib.sql("select pg_total_relation_size('crypto_provider_exchange')")[0][0])
        start = len(s.proxy.requests())
        time.sleep(60)
        polls = len(s.proxy.requests()) - start
        ok, _ = pwd_rounds(s.mythic, agent, 3)
        after = db_counts(lane.payload["id"])
        size_after = int(lib.sql("select pg_total_relation_size('crypto_provider_exchange')")[0][0])
        restarts = {c: lib.docker("inspect", "-f", "{{.RestartCount}}", c).stdout.strip() for c in ("mythic_beaconcrypt", "mythic_server")}
        rows = after["exchanges"] - before["exchanges"]
        detail = {"polls_per_second": round(polls / 60, 1), "exchange_rows_added": rows, "exchange_table_growth_bytes": size_after - size_before,
                  "restart_counts": restarts}
        return ("PASS" if ok else "FAIL",
                f"interval -5: {polls / 60:.1f} polls/s for 60s; {rows} exchange rows kept (+{(size_after - size_before) >> 10} KiB); "
                f"pwd ok={ok}; restarts {restarts}", detail)


def s_setenv_near_limit(offset):
    """One task whose parameter and echoed output both sit `offset` bytes from the plaintext limit."""
    def scenario(lane, d):
        size = LIMIT + offset
        with Session(lane, d) as s:
            agent = s.agent()
            lib.wait_callback(s.mythic, agent)
            value = ascii_blob(size, f"near-{offset}").decode()
            task_id = lib.task(s.mythic, agent.callback, "setenv", f"FIEND {value}")
            try:
                row = lib.wait_task(s.mythic, task_id, 240, settle=3)
                finished = True
            except TimeoutError:
                row, finished = lib.task_rows(s.mythic, [task_id])[0], False
            output = joined(row)
            exact = output in (("Set FIEND=" + value).encode(), ("Set FIEND =" + value).encode())
            after_ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=120)
            text = output[:300].decode(errors="replace")
            detail = {"value_bytes": size, "task_status": row["status"], "completed": row["completed"], "output_bytes": len(output),
                      "output_head": text if not exact else "", "agent_ok_after": after_ok, "errors": last_errors(agent)}
            # Either the exact echo, or a clean, explained refusal; never a silent loss.
            explained = (not exact) and any(w in text.lower() for w in ("exceed", "too large", "limit"))
            good = after_ok and (exact or explained)
            outcome = "exact echo" if exact else (f"refused: {text[:140]}" if explained else
                                                  f"NOT DELIVERED/UNEXPLAINED (finished={finished}, status={row['status']!r}, {len(output)} bytes: {text[:100]!r})")
            return ("PASS" if good else "FAIL", f"setenv value {size} bytes (limit{offset:+d}): {outcome}; agent ok after={after_ok}", detail)
    return scenario


def s_exact_response_boundary(lane, d):
    """getenv returns one response whose size we steer with two variables, straddling the splitter's exact cut-off."""
    import re as _re
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)

        def run(command, params="", timeout=300):
            task_id = lib.task(s.mythic, agent.callback, command, params)
            row = lib.wait_task(s.mythic, task_id, timeout, settle=2)
            return row, joined(row)
        reserve = 4096
        a = ascii_blob(LIMIT - reserve - 20000, "boundary-a").decode()
        row, _ = run("setenv", f"FIENDA {a}")
        if row["status"] != "success":
            return "ERROR", f"could not set the large variable: {row['status']}", {}
        run("setenv", "FIENDB " + "b" * 30000)
        _, refused = run("getenv")
        match = _re.search(rb"its (\d+)-byte encoding exceeds the (\d+)-byte limit", refused)
        if not match:
            return "FAIL", f"calibration getenv was not refused with a size: {refused[:200]!r}", {}
        n1, limit = int(match.group(1)), int(match.group(2))
        target = limit - reserve
        outcomes = {}
        for delta in (-1, 0, 1):
            b = "b" * (30000 - (n1 - target) + delta)
            run("setenv", f"FIENDB {b}")
            row, output = run("getenv")
            whole = (f"FIENDA={a}".encode() in output) and (f"FIENDB={b}\n".encode() in output + b"\n")
            m = _re.search(rb"its (\d+)-byte encoding exceeds the (\d+)-byte limit", output)
            outcomes[f"item {target + delta} (cut-off{delta:+d})"] = ("delivered intact" if whole and row["status"] == "success" else
                                                                     f"refused at {m.group(1).decode()} bytes" if m else
                                                                     f"OTHER: {row['status']} {output[:80]!r}")
        ok_after = pwd_rounds(s.mythic, agent, 1)[0]
        values = list(outcomes.values())
        good = values[0] == "delivered intact" and values[1] == "delivered intact" and values[2].startswith("refused") and ok_after
        return ("PASS" if good else "FAIL", f"plaintext limit {limit}, splitter cut-off {target}: {outcomes}; agent ok after={ok_after}",
                {"calibration": n1})


def s_queued_tasks_under_faults(describe, rule_factory, count=20):
    """Tasks queued together, fetched one per request while the proxy damages replies: each runs exactly once."""
    def scenario(lane, d):
        with Session(lane, d) as s:
            agent = s.agent()
            lib.wait_callback(s.mythic, agent)
            agent.signal(signal.SIGSTOP)
            time.sleep(2)
            ids = [lib.task(s.mythic, agent.callback, "pwd") for _ in range(count)]
            lib.wait_for("tasks ready for the agent", lambda: all(r["status"] == "submitted" for r in lib.task_rows(s.mythic, ids)), 180, 2)
            mark = len(s.proxy.requests("callback"))
            s.proxy.set_rules(rule_factory())
            agent.signal(signal.SIGCONT)
            deadline = time.monotonic() + 300
            rows = lib.task_rows(s.mythic, ids)
            while time.monotonic() < deadline and not all(r["completed"] for r in rows):
                time.sleep(3)
                rows = lib.task_rows(s.mythic, ids)
            s.proxy.set_rules()
            expected = str(agent.directory).encode()
            exact = sum(1 for r in rows if lib.responses_of(r) == [expected])
            wrong = [{"id": r["id"], "status": r["status"], "responses": len(r["responses"])} for r in rows if lib.responses_of(r) != [expected]]
            requests = len(s.proxy.requests("callback")) - mark
            after_ok, _ = pwd_rounds(s.mythic, agent, 1, timeout=150)
            detail = {"wrong": wrong[:10], "callback_requests": requests, "agent_ok_after": after_ok, "errors": last_errors(agent)}
            status = "PASS" if exact == count and after_ok else "FAIL"
            return status, f"{count} queued pwd tasks, {describe}: {exact} exactly once in {requests} requests; agent ok after={after_ok}", detail
    return scenario


S_SCENARIOS = {
    "S01-cat-limit-minus-8KiB": s_cat((32 << 20) - 8192, True),
    "S02-cat-exactly-32MiB": s_cat(32 << 20, False),
    "S03-cat-20MiB": s_cat(20 << 20, True),
    "S04-download-40MiB": s_download,
    "S05-task-param-33MiB": s_oversized_task(33 << 20, False),
    "S06-task-param-20MiB": s_oversized_task(20 << 20, True),
    "S07-batched-3x12MiB-tasks": s_batched_tasks,
    "S08-200-queued-tasks": s_many_tasks,
    "S10-setenv-limit-minus-8KiB": s_setenv_near_limit(-8192),
    "S11-setenv-limit-minus-400": s_setenv_near_limit(-400),
    "S12-setenv-limit-minus-150": s_setenv_near_limit(-150),
    "S13-setenv-limit-plus-1": s_setenv_near_limit(1),
    "S14-exact-response-boundary": s_exact_response_boundary,
    "S15-queued-tasks-every-2nd-reply-lost": s_queued_tasks_under_faults("every 2nd reply lost", lambda: every(2, drop_reply=True)),
    "S16-queued-tasks-every-3rd-reply-flipped": s_queued_tasks_under_faults("every 3rd reply flipped", lambda: every(3, mutate_reply=lambda r: flip_inside_frame(r, 0.8))),
}


def main(argv):
    backend, port = argv[1], int(argv[2])
    selected = argv[3:] or list(S_SCENARIOS) + ["S09-tight-loop"]
    context = Context()
    lane = Lane(context, port, backend)
    for name in selected:
        full = f"{name}[{backend}]"
        directory = EVIDENCE / "scenarios" / full
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            if name == "S09-tight-loop":
                status, observed, details = s_tight_loop(context, directory)
            else:
                status, observed, details = S_SCENARIOS[name](lane, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="S", backend=backend)
        record(full, status, "exact data or clean refusal; agent keeps working", observed, **details)


if __name__ == "__main__":
    main(sys.argv)
