"""Group X: the ledger across time, restored state, configuration import and payload switches."""

import concurrent.futures
import copy
import json
import signal
import sys
import time
import uuid as uuidlib

import lib
from group_b import Lane, Session, db_counts, last_errors, pwd_rounds
from harness import Context, EVIDENCE, record
from proxy import reroute


def session_ids(payload_id):
    rows = lib.sql(f"""select b.id from crypto_provider_binding b where b.profile_id in (
        select distinct c.crypto_provider_binding_id from c2profileparametersinstance c
        where c.payload_id={int(payload_id)} and c.crypto_provider_binding_id is not null)""")
    return [r[0] for r in rows]


def in_list(ids):
    return ",".join(f"'{i}'" for i in ids) or "NULL"


def ledger(payload_id):
    ids = in_list(session_ids(payload_id))
    exchanges = lib.sql(f"""select e.route_uuid, count(*), bool_or(b.profile_id is null) from crypto_provider_exchange e
        join crypto_provider_binding b on b.id=e.binding_id where e.session_binding_id in ({ids}) group by 1""")
    results = lib.sql(f"""select count(*) from crypto_provider_result r where (r.provider_id, r.namespace, r.state_id) in
        (select provider_id, namespace, state_id from crypto_provider_binding where id in ({ids}))""")[0][0]
    return {"routes": {r[0]: {"rows": int(r[1]), "establishment": r[2] == "t"} for r in exchanges}, "results": int(results)}


def age(payload_id, interval="2 days"):
    ids = in_list(session_ids(payload_id))
    lib.sql(f"update crypto_provider_exchange set created_at = created_at - interval '{interval}' where session_binding_id in ({ids})")
    lib.sql(f"""update crypto_provider_result set created_at = created_at - interval '{interval}' where (provider_id, namespace, state_id) in
        (select provider_id, namespace, state_id from crypto_provider_binding where id in ({ids}))""")


def wait_pruned(payload_id, timeout=150):
    def pruned():
        state = ledger(payload_id)
        callback_rows = [v["rows"] for v in state["routes"].values() if not v["establishment"]]
        return state if state["results"] == 0 and all(n == 1 for n in callback_rows) else None
    return lib.wait_for("retention prune", pruned, timeout, 3)


def x_retention(context, d):
    """Age the whole ledger past retention while the agent's last reply is lost, then replay everything old."""
    lane = Lane(context, 18161, "native")
    lost = {"on": False, "hits": 0}

    def lose(ctx):
        if lost["on"] and ctx.kind == "callback":
            lost["hits"] += 1
            return {"drop_reply": True}
        return None
    with Session(lane, d, [lose]) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        pwd_rounds(s.mythic, agent, 3)
        old = [s.proxy.bodies[e["seq"]] for e in s.proxy.requests("callback")[:-3]]
        lost["on"] = True
        pending = lib.task(s.mythic, agent.callback, "pwd")
        lib.wait_for("reply lost twice", lambda: lost["hits"] >= 2, 60, 0.2)
        agent.signal(signal.SIGSTOP)
        last = s.proxy.requests("callback")[-1]
        last_request, last_reply = s.proxy.bodies[last["seq"]][:2]
        before = ledger(lane.payload["id"])
        age(lane.payload["id"])
        try:
            after = wait_pruned(lane.payload["id"])
        except TimeoutError:
            after = ledger(lane.payload["id"])
        # A task queued while the agent is away: a replayed old poll that Mythic dispatched would take it.
        queued = lib.task(s.mythic, agent.callback, "pwd")
        time.sleep(2)
        counts_before = db_counts(lane.payload["id"])
        replays = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for status, _ in pool.map(lambda pair: lib.direct_post(pair[0]), old[:40]):
                replays.append(status)
        newest_status, newest_reply = lib.direct_post(last_request)
        time.sleep(3)
        counts_after = db_counts(lane.payload["id"])
        lost["on"] = False
        agent.signal(signal.SIGCONT)
        row = lib.wait_task(s.mythic, pending, 180, settle=3)
        pending_ok = lib.responses_of(row) == [str(agent.directory).encode()]
        queued_row = lib.wait_task(s.mythic, queued, 180, settle=3)
        queued_ok = lib.responses_of(queued_row) == [str(agent.directory).encode()]
        ok, _ = pwd_rounds(s.mythic, agent, 2)
        dispatched_again = counts_after["responses"] - counts_before["responses"]
        good = (all(st != 200 for st in replays) and dispatched_again == 0 and newest_status == 200 and newest_reply == last_reply
                and pending_ok and queued_ok and ok)
        return ("PASS" if good else "FAIL",
                f"ledger aged 2 days and pruned (callback routes {[v['rows'] for v in before['routes'].values() if not v['establishment']]} -> "
                f"{[v['rows'] for v in after['routes'].values() if not v['establishment']]} rows, results {before['results']} -> {after['results']}); "
                f"{len(replays)} old packets replayed -> statuses {sorted(set(replays))}, responses added {dispatched_again}; "
                f"newest packet after pruning -> {newest_status}, identical reply={newest_reply == last_reply}; "
                f"task behind the lost reply delivered once={pending_ok}; task queued during the replays delivered={queued_ok}; agent ok after={ok}",
                {"before": before, "after": after, "errors": last_errors(agent)})


def x_restore(context, d, replay=True):
    """Restore this session's provider rows from a snapshot taken a few exchanges earlier, as a database restore would."""
    lane = Lane(context, 18162 if replay else 18165, "native")
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        pwd_rounds(s.mythic, agent, 1)
        agent.signal(signal.SIGSTOP)
        time.sleep(2)
        ids = in_list(session_ids(lane.payload["id"]))
        keys = f"(provider_id, namespace, state_id) in (select provider_id, namespace, state_id from crypto_provider_binding where id in ({ids}))"
        lib.sql(f"drop table if exists fiend_state; create table fiend_state as select * from crypto_provider_state where {keys}")
        lib.sql(f"drop table if exists fiend_result; create table fiend_result as select * from crypto_provider_result where {keys}")
        lib.sql(f"drop table if exists fiend_exchange; create table fiend_exchange as select * from crypto_provider_exchange where session_binding_id in ({ids})")
        snapshot_revisions = lib.sql("select revision from fiend_state")
        agent.signal(signal.SIGCONT)
        mark = len(s.proxy.requests("callback"))
        pwd_rounds(s.mythic, agent, 3)
        later = [s.proxy.bodies[e["seq"]][0] for e in s.proxy.requests("callback")[mark:]]
        agent.signal(signal.SIGSTOP)
        time.sleep(2)
        lib.sql(f"""begin;
            delete from crypto_provider_exchange where session_binding_id in ({ids});
            insert into crypto_provider_exchange select * from fiend_exchange;
            delete from crypto_provider_result where {keys};
            insert into crypto_provider_result select * from fiend_result;
            update crypto_provider_state s set state_blob=f.state_blob, provider_json=f.provider_json, revision=f.revision, updated_at=f.updated_at
              from fiend_state f where s.provider_id=f.provider_id and s.namespace=f.namespace and s.state_id=f.state_id;
            commit;""")
        restored = lib.sql(f"select revision from crypto_provider_state where {keys}")
        if sorted(restored) != sorted(snapshot_revisions):
            raise RuntimeError(f"restore did not apply: {restored} vs {snapshot_revisions}")
        counts_before = db_counts(lane.payload["id"])
        replay_statuses = [lib.direct_post(frame)[0] for frame in later] if replay else []
        counts_after = db_counts(lane.payload["id"])
        agent.signal(signal.SIGCONT)
        task_id = lib.task(s.mythic, agent.callback, "pwd")
        try:
            row = lib.wait_task(s.mythic, task_id, 240, settle=3)
            delivered = lib.responses_of(row) == [str(agent.directory).encode()]
        except TimeoutError:
            delivered = False
        lib.sql("drop table if exists fiend_state; drop table if exists fiend_result; drop table if exists fiend_exchange")
        if not replay:
            later_ok = pwd_rounds(s.mythic, agent, 2, timeout=120)[0] if delivered else False
        errors = last_errors(agent)
        if not replay:
            return ("OBSERVE", f"provider rows restored to revision {snapshot_revisions} after 3 more tasks, no replays: agent's next task delivered="
                               f"{delivered}, two more tasks ok={later_ok}; agent errors {errors[-2:] if errors else []}", {"errors": errors})
        return ("OBSERVE",
                f"provider rows restored to revision {snapshot_revisions} after 3 more tasks: replaying the {len(later)} packets sent since the "
                f"snapshot -> statuses {sorted(set(replay_statuses))}, responses dispatched again {counts_after['responses'] - counts_before['responses']}; "
                f"agent's next task delivered={delivered}; agent errors {errors[-2:] if errors else []}",
                {"errors": errors})


def import_variants(config):
    def provider_params(cfg):
        for section in ("callback_c2", "payload_c2"):
            for profile in cfg.get(section) or []:
                for name, value in (profile.get("c2_profile_parameters") or {}).items():
                    if isinstance(value, dict) and str(value.get("value", "")).strip().startswith("provider:"):
                        yield profile["c2_profile_parameters"], name, value

    def fresh(cfg):
        cfg["callback"]["agent_callback_id"] = str(uuidlib.uuid4())
        return cfg

    def drop_enc_key(cfg):
        for _, _, value in list(provider_params(cfg)):
            value.pop("enc_key", None)
            value.pop("dec_key", None)
        return fresh(cfg)

    def upper(cfg):
        for _, _, value in list(provider_params(cfg)):
            value["value"] = value["value"].replace("provider:", "PROVIDER:")
        return fresh(cfg)

    def zero_width(cfg):
        for _, _, value in list(provider_params(cfg)):
            value["value"] = "\u200b" + value["value"]
        return fresh(cfg)

    def plain_string(cfg):
        for params, name, value in list(provider_params(cfg)):
            params[name] = value["value"]
        return fresh(cfg)

    def builtin_params_provider_callback(cfg):
        for params, name, value in list(provider_params(cfg)):
            params[name] = {"value": "aes256_hmac", "enc_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "dec_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        return fresh(cfg)

    def no_c2(cfg):
        cfg["callback_c2"], cfg["payload_c2"] = [], []
        return fresh(cfg)

    def new_payload_no_enc_key(cfg):
        cfg = drop_enc_key(cfg)
        cfg["payload"]["uuid"] = str(uuidlib.uuid4())
        return cfg

    def same_callback_uuid_no_enc_key(cfg):
        for _, _, value in list(provider_params(cfg)):
            value.pop("enc_key", None)
            value.pop("dec_key", None)
        return cfg

    return {
        "as-exported": lambda cfg: cfg,
        "enc_key-removed": drop_enc_key,
        "upper-case-prefix": upper,
        "zero-width-prefix": zero_width,
        "parameter-as-plain-string": plain_string,
        "built-in-params-provider-callback": builtin_params_provider_callback,
        "no-c2-sections": no_c2,
        "new-payload-enc_key-removed": new_payload_no_enc_key,
        "live-callback-uuid-enc_key-removed": same_callback_uuid_no_enc_key,
    }


def server_health():
    restarts = lib.docker("inspect", "-f", "{{.RestartCount}} {{.State.StartedAt}}", "mythic_server").stdout.strip()
    logs = lib.docker("logs", "--since", "10m", "mythic_server").stdout + lib.docker("logs", "--since", "10m", "mythic_server").stderr
    return restarts, logs.count("panic")


def x_import(context, d):
    lane = Lane(context, 18163, "native")
    with Session(lane, d) as s:
        agent = s.agent()
        lib.wait_callback(s.mythic, agent)
        pwd_rounds(s.mythic, agent, 1)
        exported = s.mythic.graphql("query($d:Int!){exportCallbackConfig(callback_display_id:$d){status error config}}",
                                    {"d": agent.callback["display_id"]})["exportCallbackConfig"]
        config = json.loads(exported["config"])
        registration = s.proxy.bodies[s.proxy.requests("register")[0]["seq"]][0]
        live_frame = s.proxy.bodies[s.proxy.requests("callback")[-1]["seq"]][0]
        health_before = server_health()
        outcomes = {}
        for name, mutate in import_variants(config).items():
            cfg = mutate(copy.deepcopy(config))
            try:
                reply = s.mythic.graphql("mutation($c:jsonb!){importCallbackConfig(config:$c){status error}}", {"c": cfg})["importCallbackConfig"]
            except RuntimeError as error:
                reply = {"status": "webhook-crashed", "error": str(error)[:110]}
            outcome = {"import": reply["status"], "error": (reply.get("error") or "")[:110]}
            new_uuid = cfg["callback"]["agent_callback_id"]
            if reply["status"] != "success" and name != "as-exported" and not name.startswith("live-callback"):
                leftover = lib.sql(f"select id, crypto_type from callback where agent_callback_id='{new_uuid}'")
                if leftover:
                    outcome["left_behind_callback"] = leftover[0]
            if reply["status"] == "success":
                new_uuid = cfg["callback"]["agent_callback_id"]
                row = lib.sql(f"select id, crypto_type, crypto_provider_binding_id is not null from callback where agent_callback_id='{new_uuid}'")
                outcome["callback"] = row[0] if row else None
                outcome["posts_to_imported"] = sorted({lib.direct_post(reroute(f, new_uuid))[0] for f in (live_frame, registration, live_frame)})
                if name.startswith("new-payload"):
                    outcome["registration_to_imported_payload"] = lib.direct_post(reroute(registration, cfg["payload"]["uuid"]))[0]
                try:
                    task = s.mythic.request("/create_task_webhook", {"input": {"callback_display_id": int(lib.sql(
                        f"select display_id from callback where agent_callback_id='{new_uuid}'")[0][0]), "command": "pwd", "params": ""}})
                    outcome["task_imported"] = task.get("status")
                except Exception as error:
                    outcome["task_imported"] = f"refused: {str(error)[:60]}"
            outcome["live_agent_ok"] = pwd_rounds(s.mythic, agent, 1, timeout=90)[0]
            outcomes[name] = outcome
        health_after = server_health()
        imported = [n for n, o in outcomes.items() if o["import"] == "success"]
        good = all(o["live_agent_ok"] for o in outcomes.values()) and health_before[0] == health_after[0] and health_after[1] == health_before[1] \
            and all(o["import"] != "success" and "left_behind_callback" not in o for n, o in outcomes.items())
        (d / "outcomes.json").write_text(json.dumps(outcomes, indent=1))
        return ("PASS" if good else "FAIL",
                f"export: {exported['status']}; imports accepted: {imported or 'none'}; "
                + "; ".join(f"{n}: {o['import']}{' ' + json.dumps({k: v for k, v in o.items() if k not in ('import', 'error', 'live_agent_ok')}) if o['import'] == 'success' else ''}"
                            for n, o in outcomes.items())
                + f"; live agent ok throughout={all(o['live_agent_ok'] for o in outcomes.values())}; mythic_server restarts/panics {health_before} -> {health_after}",
                {"outcomes": outcomes})


def x_payload_switches(context, d):
    lane = Lane(context, 18164, "native")
    payload_uuid = lane.payload["uuid"]

    def update(**fields):
        args = ",".join(f"{k}:{json.dumps(v)}" for k, v in fields.items())
        return context.mythic.graphql(f'mutation{{updatePayload(payload_uuid:"{payload_uuid}",{args}){{status error}}}}')["updatePayload"]
    with Session(lane, d) as s:
        try:
            a = s.agent("agent-a")
            lib.wait_callback(s.mythic, a)
            update(callback_allowed=False)
            b = s.agent("agent-b")
            time.sleep(25)
            b_while_blocked = len(lib.find_callback(s.mythic, b))
            a_ok_blocked = pwd_rounds(s.mythic, a, 1)[0]
            update(callback_allowed=True)
            started = time.monotonic()
            try:
                lib.wait_callback(s.mythic, b, timeout=240)
                b_after = f"callback after {time.monotonic() - started:.0f}s"
            except (TimeoutError, RuntimeError) as error:
                b_after = f"no callback: {str(error)[:80]}"
            b_regs = len({e["req_sha"] for e in s.proxy.requests("register") if e.get("req_sha")})
            update(deleted=True)
            a_ok_deleted = pwd_rounds(s.mythic, a, 1, timeout=90)[0]
            c = s.agent("agent-c")
            time.sleep(25)
            c_callbacks = len(lib.find_callback(s.mythic, c))
        finally:
            update(deleted=False, callback_allowed=True)
        good = b_while_blocked == 0 and a_ok_blocked and b_after.startswith("callback") and a_ok_deleted
        return ("PASS" if good else "FAIL",
                f"callback_allowed=false: new agent callbacks {b_while_blocked}, existing agent ok={a_ok_blocked}; re-allowed: new agent {b_after} "
                f"({b_regs} distinct registrations in the lane); payload deleted: existing agent ok={a_ok_deleted}, brand-new agent callbacks={c_callbacks}",
                {"errors_b": last_errors(b)})


X_SCENARIOS = {
    "X01-ledger-aged-past-retention": x_retention,
    "X02-provider-rows-restored-from-snapshot": x_restore,
    "X03-callback-config-import-evasion": x_import,
    "X04-payload-allow-and-delete-switches": x_payload_switches,
    "X05-provider-rows-restored-no-replay": lambda c, d: x_restore(c, d, replay=False),
}


def main(argv):
    selected = argv[1:] or list(X_SCENARIOS)
    context = Context()

    def one(name):
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = X_SCENARIOS[name](context, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="X")
        record(name, status, "ledger, restore, import and payload switches behave safely", observed, **details)
    # One at a time: X02 and X05 share the fiend_* snapshot tables, X03 counts every mythic_server panic, and
    # X04 provokes some on purpose.
    for name in selected:
        one(name)


if __name__ == "__main__":
    main(sys.argv)
