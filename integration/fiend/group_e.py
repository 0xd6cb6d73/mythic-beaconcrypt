"""Group E: authorization around crypto-provider data. Run last: it creates an operation."""

import json
import secrets
import shlex
import subprocess
from pathlib import Path
import sys
import time

import lib
from harness import Context, EVIDENCE, record
from test_poseidon import Mythic

PROVIDER_TABLES = ["crypto_provider_state", "crypto_provider_result", "crypto_provider_binding", "crypto_provider_exchange"]


def graphql_errors(client, query):
    try:
        return None, client.graphql(query)
    except RuntimeError as error:
        return str(error)[:300], None


def e_provider_tables_hidden(context, d):
    admin = context.mythic
    outcomes = {}
    for table in PROVIDER_TABLES:
        error, data = graphql_errors(admin, f"query{{ {table}(limit:1){{ __typename }} }}")
        outcomes[table] = "hidden" if error else f"VISIBLE: {json.dumps(data)[:120]}"
    hidden_columns = {}
    for table, column in [("callback", "crypto_provider_binding_id"), ("c2profileparametersinstance", "crypto_provider_binding_id"),
                          ("payload", "crypto_provider_binding_id")]:
        error, data = graphql_errors(admin, f"query{{ {table}(limit:1){{ {column} }} }}")
        hidden_columns[f"{table}.{column}"] = "hidden" if error else "visible"
    good = all(v == "hidden" for v in outcomes.values())
    return ("PASS" if good else "FAIL", f"admin GraphQL: provider tables {outcomes}; binding columns {hidden_columns}", {})


def e_outsider(context, d):
    admin = context.mythic
    me = admin.graphql("query{operator(where:{username:{_eq:\"" + lib.ENV["MYTHIC_ADMIN_USER"] + "\"}}){id current_operation_id}}")["operator"][0]
    home_operation = me["current_operation_id"]
    password = secrets.token_urlsafe(18)
    username = "fiend-outsider-" + secrets.token_hex(3)
    created = admin.graphql("""mutation($u:String!,$p:String!){createOperator(input:{username:$u,password:$p}){id status error}}""",
                            {"u": username, "p": password})["createOperator"]
    operation = admin.graphql("""mutation($n:String!){createOperation(name:$n){operation_id status error}}""",
                              {"n": "fiend-other-" + secrets.token_hex(3)})["createOperation"]
    try:
        admin.graphql("""mutation($o:Int!,$u:[Int]){updateOperatorOperation(operation_id:$o,add_users:$u){status error}}""",
                      {"o": operation["operation_id"], "u": [created["id"]]})
        admin.graphql("""mutation($u:Int!,$o:Int!){updateCurrentOperation(user_id:$u,operation_id:$o){status error}}""",
                      {"u": created["id"], "o": operation["operation_id"]})
    finally:
        admin.graphql("""mutation($u:Int!,$o:Int!){updateCurrentOperation(user_id:$u,operation_id:$o){status error}}""",
                      {"u": me["id"], "o": home_operation})
    outsider = Mythic("https://127.0.0.1:7443", insecure=True)
    outsider.token = outsider.request("/auth", {"username": username, "password": password})["access_token"]
    seen = {}
    for name, query in {
        "callbacks": "query{callback{id crypto_type}}",
        "payloads": "query{payload{id uuid}}",
        "crypto_params": "query{c2profileparametersinstance{id value enc_key dec_key}}",
        "capabilities": "query{consuming_container{name crypto_capabilities}}",
    }.items():
        error, data = graphql_errors(outsider, query)
        seen[name] = error or {k: len(v) for k, v in data.items()}
    tables = {t: ("hidden" if graphql_errors(outsider, f"query{{ {t}(limit:1){{ __typename }} }}")[0] else "VISIBLE") for t in PROVIDER_TABLES}
    beacon_payload = admin.graphql("""query{payload(where:{c2profileparametersinstances:{value:{_eq:"provider:beaconcrypt:beaconcrypt"}}},limit:1){uuid}}""")["payload"]
    download = None
    if beacon_payload:
        try:
            outsider.request("/direct/download/" + beacon_payload[0]["uuid"], binary=True)
            download = "ALLOWED"
        except RuntimeError as error:
            download = f"refused ({str(error)[:60]})"
    admin_callbacks = admin.graphql("query{callback(where:{crypto_type:{_eq:\"beaconcrypt\"}},limit:1,order_by:{id:desc}){display_id}}")["callback"]
    tasking = None
    if admin_callbacks:
        try:
            reply = outsider.request("/create_task_webhook", {"input": {"callback_display_id": admin_callbacks[0]["display_id"], "command": "pwd", "params": ""}})
            tasking = reply.get("status") + ":" + str(reply.get("error", ""))[:80]
        except RuntimeError as error:
            tasking = f"refused ({str(error)[:60]})"
    leaked = (isinstance(seen["callbacks"], dict) and seen["callbacks"]["callback"] > 0) or \
             (isinstance(seen["payloads"], dict) and seen["payloads"]["payload"] > 0) or \
             (isinstance(seen["crypto_params"], dict) and seen["crypto_params"]["c2profileparametersinstance"] > 0) or \
             any(v != "hidden" for v in tables.values()) or download == "ALLOWED" or (tasking or "").startswith("success")
    return ("FAIL" if leaked else "PASS",
            f"operator in another operation sees {seen}; provider tables {tables}; Beaconcrypt payload download {download}; "
            f"tasking a Beaconcrypt callback by display id: {tasking}", {})


def e_mythic_authorization_test(context, d):
    images = lib.docker("images", "-q", "mythic_postgres:latest").stdout.strip()
    if not images:
        built = lib.docker("build", "-t", "mythic_postgres:latest", str(lib.MYTHIC_DIR / "postgres-docker"), timeout=900)
        if built.returncode != 0:
            return "ERROR", "could not build mythic_postgres:latest: " + built.stderr[-300:], {}
    # The test's fixture Hasura reaches the test's webhook through host.docker.internal. With Docker running
    # natively in WSL (NAT), that name resolves to the Windows host, so run a committed copy whose Hasura maps it
    # to the host gateway. The repository's test is never edited.
    import shutil, tempfile
    lib.EVIDENCE.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="e03-", dir=lib.EVIDENCE))
    try:
        archive = subprocess.run(f"git -C {shlex.quote(str(lib.MYTHIC_DIR))} archive HEAD mythic-docker/src hasura-docker | tar -x -C {work}",
                                 shell=True, capture_output=True, text=True, timeout=600)
        if archive.returncode != 0:
            return "ERROR", "git archive failed: " + archive.stderr[-300:], {}
        test = work / "mythic-docker/src/webserver/controllers/authorization_integration_test.go"
        text = test.read_text()
        anchor = 'run("run", "--detach", "--name", hasura, "--network", fixture,'
        if text.count(anchor) != 1:
            return "ERROR", "could not find the fixture Hasura docker run to patch", {}
        test.write_text(text.replace(anchor, anchor + ' "--add-host", "host.docker.internal:host-gateway",'))
        out = subprocess.run(["make", "test_authorization_integration"], cwd=str(work / "mythic-docker/src"),
                             capture_output=True, text=True, timeout=1800, env={**__import__("os").environ, "GOTOOLCHAIN": "auto", "GOFLAGS": "-buildvcs=false"})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    (d / "output.txt").write_text(out.stdout + out.stderr)
    tail = (out.stdout + out.stderr).strip().splitlines()[-6:]
    passed = out.returncode == 0 and any(line.startswith("ok") or "PASS" in line for line in tail)
    return ("PASS" if passed else "FAIL", "make test_authorization_integration: " + " | ".join(tail)[-400:], {})


def new_operator(admin, prefix):
    password = secrets.token_urlsafe(18)
    username = prefix + secrets.token_hex(3)
    created = admin.graphql("""mutation($u:String!,$p:String!){createOperator(input:{username:$u,password:$p}){id status error}}""",
                            {"u": username, "p": password})["createOperator"]
    if created.get("status") != "success":
        raise RuntimeError(f"createOperator: {created}")
    return created["id"], username, password


def login(username, password):
    client = Mythic("https://127.0.0.1:7443", insecure=True)
    client.token = client.request("/auth", {"username": username, "password": password})["access_token"]
    return client


def e_spectator(context, d):
    admin = context.mythic
    me = admin.graphql("query{operator(where:{username:{_eq:\"" + lib.ENV["MYTHIC_ADMIN_USER"] + "\"}}){id current_operation_id}}")["operator"][0]
    operation = me["current_operation_id"]
    user_id, username, password = new_operator(admin, "fiend-spectator-")
    admin.graphql("""mutation($o:Int!,$u:[Int]){updateOperatorOperation(operation_id:$o,add_users:$u){status error}}""", {"o": operation, "u": [user_id]})
    admin.graphql("""mutation($o:Int!,$u:[Int]){updateOperatorOperation(operation_id:$o,view_mode_spectators:$u){status error}}""", {"o": operation, "u": [user_id]})
    admin.graphql("""mutation($u:Int!,$o:Int!){updateCurrentOperation(user_id:$u,operation_id:$o){status error}}""", {"u": user_id, "o": operation})
    spectator = login(username, password)
    seen = {}
    for name, query in {"callbacks": "query{callback(where:{crypto_type:{_eq:\"beaconcrypt\"}}){id}}",
                        "crypto_params": "query{c2profileparametersinstance(where:{c2profileparameter:{crypto_type:{_eq:true}}}){id value}}"}.items():
        error, data = graphql_errors(spectator, query)
        seen[name] = error[:120] if error else {k: len(v) for k, v in data.items()}
    callback = admin.graphql("query{callback(where:{crypto_type:{_eq:\"beaconcrypt\"},active:{_eq:true}},limit:1,order_by:{id:desc}){display_id}}")["callback"]
    tasking = "no callback"
    if callback:
        try:
            reply = spectator.request("/create_task_webhook", {"input": {"callback_display_id": callback[0]["display_id"], "command": "pwd", "params": ""}})
            tasking = f"{reply.get('status')}: {str(reply.get('error', ''))[:80]}"
        except RuntimeError as error:
            tasking = f"refused ({str(error)[:80]})"
    definition = lib.payload_definition(admin, [lib.http_profile(18199)], backend="native", commands=["pwd", "exit"], name="fiend-spectator-build")
    try:
        reply = spectator.request("/createpayload_webhook", {"input": {"payloadDefinition": json.dumps(definition)}})
        build = f"{reply.get('status')}: {str(reply.get('error', ''))[:80]}"
    except RuntimeError as error:
        build = f"refused ({str(error)[:80]})"
    good = not tasking.startswith("success") and not build.startswith("success")
    return ("PASS" if good else "FAIL", f"spectator in the Beaconcrypt operation: reads {seen}; tasking: {tasking}; Beaconcrypt build: {build}", {})


E_SCENARIOS = {
    "E01-provider-tables-not-in-graphql": e_provider_tables_hidden,
    "E02-outsider-operator": e_outsider,
    "E03-mythic-hasura-authorization-test": e_mythic_authorization_test,
    "E04-spectator": e_spectator,
}


def main(argv):
    selected = argv[1:] or list(E_SCENARIOS)
    context = Context()
    for name in selected:
        directory = EVIDENCE / "scenarios" / name
        directory.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            status, observed, details = E_SCENARIOS[name](context, directory)
        except Exception as error:
            import traceback
            status, observed, details = "ERROR", f"{type(error).__name__}: {error}", {"traceback": traceback.format_exc()[-2500:]}
        details.update(seconds=round(time.monotonic() - started, 1), evidence=str(directory), group="E")
        record(name, status, "provider data and other operations stay out of reach", observed, **details)


if __name__ == "__main__":
    main(sys.argv)
