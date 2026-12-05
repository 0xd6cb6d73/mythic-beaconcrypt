"""Shared harness code for adversarial crypto-provider tests against the local Mythic stack."""

import base64
import contextlib
import datetime
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

# Paths: the installed-stack suite beside this directory; the Mythic checkout whose stack is under test; and where
# payloads, logs and results.jsonl go (kept out of the repository; payload binaries are large).
SUITE = Path(__file__).resolve().parent.parent / "poseidon" / "installed"
sys.path.insert(0, str(SUITE))
from test_poseidon import Mythic, read_env  # noqa: E402

MYTHIC_DIR = Path(os.environ.get("MYTHIC_DIR", Path.home() / "Mythic"))
EVIDENCE = Path(os.environ.get("FIEND_EVIDENCE", Path.home() / "mythic-provider-tests" / "evidence"))
ENV = read_env(MYTHIC_DIR / ".env")
SELECTION = "provider:beaconcrypt:beaconcrypt"
UPSTREAM_PORT = 8088  # the installed HTTP C2 listener


def log(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def wait_for(description, check, timeout=90, interval=0.5):
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError("timed out waiting for " + description)
        time.sleep(interval)


def client():
    mythic = Mythic("https://127.0.0.1:7443", insecure=True)
    reply = mythic.request("/auth", {"username": ENV["MYTHIC_ADMIN_USER"], "password": ENV["MYTHIC_ADMIN_PASSWORD"]})
    mythic.token = reply["access_token"]
    return mythic


def sql(query):
    """Run a read query in Mythic's database and return rows of strings."""
    out = subprocess.run(["docker", "exec", "-i", "-e", "PGPASSWORD=" + ENV["POSTGRES_PASSWORD"], "mythic_postgres",
                          "psql", "-h", "127.0.0.1", "-U", ENV["POSTGRES_USER"], "-d",
                          ENV.get("POSTGRES_DB", "mythic_db"), "-At", "-F", "\t", "-c", query],
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError("psql: " + out.stderr.strip())
    return [line.split("\t") for line in out.stdout.splitlines() if line]


def docker(*args, timeout=180):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def container_logs(name, since):
    return docker("logs", "--since", since, name).stdout + docker("logs", "--since", since, name).stderr


def sha(data):
    return hashlib.sha256(data).hexdigest()[:16]


def b64(data):
    return base64.b64encode(data).decode()


# ---------------------------------------------------------------- payloads

POSEIDON_COMMANDS = None


def poseidon_commands(mythic):
    global POSEIDON_COMMANDS
    if POSEIDON_COMMANDS is None:
        rows = mythic.graphql("""query { command(where:{payloadtype:{name:{_eq:"poseidon"}},deleted:{_eq:false}}) {cmd} }""")["command"]
        POSEIDON_COMMANDS = sorted(row["cmd"] for row in rows)
    return POSEIDON_COMMANDS


def http_profile(port, crypto=SELECTION, interval=1, jitter=0, extra=None):
    params = {
        "callback_host": "http://127.0.0.1", "callback_port": port, "callback_interval": interval,
        "callback_jitter": jitter, "killdate": (datetime.date.today() + datetime.timedelta(days=2)).isoformat(),
        "get_uri": "index", "post_uri": "data", "query_path_name": "q",
        "headers": {"User-Agent": "fiend"}, "proxy_host": "", "proxy_port": "", "proxy_user": "", "proxy_pass": "",
        "encrypted_exchange_check": False, "AESPSK": crypto}
    params.update(extra or {})
    return {"c2_profile": "http", "c2_profile_parameters": params}


def tcp_profile(port, crypto=SELECTION, extra=None):
    params = {"port": str(port), "killdate": (datetime.date.today() + datetime.timedelta(days=2)).isoformat(),
              "encrypted_exchange_check": False, "AESPSK": crypto}
    params.update(extra or {})
    return {"c2_profile": "tcp", "c2_profile_parameters": params}


def payload_definition(mythic, profiles, backend="native", os_name="Linux", build=None, commands=None, name="fiend"):
    parameters = {"architecture": "AMD_x64", "mode": "default", "garble": False, "debug": True, "static": False,
                  "proxy_bypass": True, "egress_order": [p["c2_profile"] for p in profiles if p["c2_profile"] != "tcp"] or ["tcp"],
                  "egress_failover": "failover", "failover_threshold": 10}
    parameters.update(build or {})
    selected = [{"name": key, "value": value} for key, value in parameters.items()]
    if backend is not None:
        selected.append({"name": "beaconcrypt_backend", "value": backend})
    return {"payload_type": "poseidon", "selected_os": os_name, "filename": name, "description": name,
            "commands": commands or poseidon_commands(mythic), "build_parameters": selected, "c2_profiles": profiles}


def submit_build(mythic, definition):
    reply = mythic.request("/createpayload_webhook", {"input": {"payloadDefinition": json.dumps(definition)}})
    return reply


def wait_build(mythic, uuid, timeout=900):
    def done():
        rows = mythic.graphql("""query($uuid:String!){payload(where:{uuid:{_eq:$uuid}}){id uuid build_phase build_message build_stderr}}""",
                              {"uuid": uuid})["payload"]
        if rows and rows[0]["build_phase"] in ("success", "error"):
            return rows[0]
        return None
    return wait_for("payload build " + uuid, done, timeout, 2)


class PayloadCache:
    """Builds each distinct payload definition once per run and keeps its ELF."""

    def __init__(self, mythic, directory):
        self.mythic, self.directory = mythic, Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.index_path = self.directory / "payloads.json"
        self.index = json.loads(self.index_path.read_text()) if self.index_path.exists() else {}

    def get(self, key, definition):
        with self.lock:
            if key in self.index and Path(self.index[key]["binary"]).exists():
                return self.index[key]
        reply = submit_build(self.mythic, definition)
        if reply.get("status") != "success":
            raise RuntimeError(f"build submission for {key} failed: {json.dumps(reply)[:500]}")
        row = wait_build(self.mythic, reply["uuid"])
        if row["build_phase"] != "success":
            raise RuntimeError(f"build {key} failed: {row['build_message']} {row['build_stderr'][:2000]}")
        artifact = self.mythic.request("/direct/download/" + reply["uuid"], binary=True)
        binary = self.directory / f"{key}.bin"
        binary.write_bytes(artifact)
        binary.chmod(0o700)
        entry = {"uuid": reply["uuid"], "id": row["id"], "binary": str(binary), "sha": sha(artifact), "size": len(artifact)}
        with self.lock:
            self.index[key] = entry
            self.index_path.write_text(json.dumps(self.index, indent=2))
        log(f"built payload {key} ({len(artifact)} bytes, {reply['uuid']})")
        return entry


# ---------------------------------------------------------------- agents

class Agent:
    def __init__(self, payload, directory, env=None):
        self.payload = payload
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.log_path = self.directory / "agent.log"
        self.log_file = self.log_path.open("ab")
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.directory), "LANG": "C"}
        environment.update(env or {})
        self.process = subprocess.Popen([payload["binary"]], cwd=self.directory, stdout=self.log_file,
                                        stderr=subprocess.STDOUT, start_new_session=True, env=environment)
        self.callback = None
        LIVE_AGENTS.add(self)

    @property
    def pid(self):
        return self.process.pid

    def alive(self):
        return self.process.poll() is None

    def log_text(self):
        return self.log_path.read_text(errors="replace")

    def signal(self, sig):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.process.pid, sig)

    def stop(self):
        if self.alive():
            self.signal(signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                self.process.wait(timeout=10)
        self.log_file.close()


def find_callback(mythic, agent):
    rows = mythic.graphql("""query($payload:Int!,$pid:Int!){callback(where:{registered_payload_id:{_eq:$payload},pid:{_eq:$pid}}){
        id display_id pid cwd agent_callback_id crypto_type active}}""", {"payload": agent.payload["id"], "pid": agent.pid})["callback"]
    return rows


def wait_callback(mythic, agent, timeout=120, commands=("pwd", "exit"), allow_multiple=False):
    def check():
        if not agent.alive():
            raise RuntimeError(f"agent {agent.pid} exited early; log {agent.log_path}")
        rows = find_callback(mythic, agent)
        if not rows:
            return None
        if len(rows) > 1 and not allow_multiple:
            raise RuntimeError(f"agent {agent.pid} has {len(rows)} callbacks")
        rows = sorted(rows, key=lambda row: row["id"], reverse=True)
        loaded = mythic.graphql("""query($id:Int!){loadedcommands(where:{callback_id:{_eq:$id}}){command{cmd}}}""",
                                {"id": rows[0]["id"]})["loadedcommands"]
        if not set(commands) <= {row["command"]["cmd"] for row in loaded}:
            return None
        return rows[0]
    agent.callback = wait_for(f"callback for agent {agent.pid}", check, timeout, 1)
    return agent.callback


def task(mythic, callback, command, params=""):
    return mythic.task(callback, command, params)


def task_rows(mythic, ids):
    return mythic.graphql("""query($ids:[Int!]!){task(where:{id:{_in:$ids}},order_by:{id:asc}){
        id callback_id command_name status completed params
        responses(order_by:{id:asc}){id response_text}}}""", {"ids": ids})["task"]


def responses_of(row):
    return [base64.b64decode(r["response_text"]) for r in row["responses"]]


def wait_task(mythic, task_id, timeout=120, settle=0):
    def check():
        rows = task_rows(mythic, [task_id])
        if rows and rows[0]["completed"]:
            return rows[0]
        if rows and rows[0]["status"].startswith("error"):
            return rows[0]
        return None
    row = wait_for(f"task {task_id}", check, timeout, 1)
    if settle:
        time.sleep(settle)
        row = task_rows(mythic, [task_id])[0]
    return row


def run_pwd(mythic, agent, timeout=120):
    task_id = task(mythic, agent.callback, "pwd")
    row = wait_task(mythic, task_id, timeout)
    outputs = responses_of(row)
    # Mythic marks a task completed a moment before it stores the response that completed it, so a read in
    # between sees a finished task with no output.
    deadline = time.monotonic() + 10
    while not outputs and row["completed"] and time.monotonic() < deadline:
        time.sleep(0.5)
        row = task_rows(mythic, [task_id])[0]
        outputs = responses_of(row)
    return task_id, row, outputs, outputs == [os.fsencode(str(agent.directory))]


def ensure_http_running(mythic):
    rows = mythic.graphql("""query{c2profile(where:{name:{_eq:"http"},deleted:{_eq:false}}){id running container_running}}""")["c2profile"]
    if rows and not rows[0]["running"]:
        mythic.request("/start_stop_profile_webhook", {"input": {"id": rows[0]["id"], "action": "start"}})
        wait_for("http C2 running", lambda: mythic.graphql("""query{c2profile(where:{name:{_eq:"http"}}){running}}""")["c2profile"][0]["running"], 60)


def direct_post(frame, port=UPSTREAM_PORT, path="/data", timeout=60):
    """Send raw bytes to the HTTP C2 listener as an agent would."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", frame, {"User-Agent": "fiend"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return reply.status, reply.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


# ------------------------------------------------------------------ memory guard
# A harness process once grew to 26.7 GB and the kernel's OOM killer took the whole
# WSL host down. This guard stops the run long before that: it kills every agent the
# harness started and exits if the harness itself, or the host, runs short.

LIVE_AGENTS = set()
GUARD_MAX_RSS = 3 << 30        # bytes this harness process may use
GUARD_MIN_AVAILABLE = 3 << 30  # bytes the host must keep available


def _meminfo(path, key):
    with open(path) as handle:
        for line in handle:
            if line.startswith(key + ":"):
                return int(line.split()[1]) * 1024
    return 0


def _memory_guard():
    while True:
        rss = _meminfo("/proc/self/status", "VmRSS")
        available = _meminfo("/proc/meminfo", "MemAvailable")
        if rss > GUARD_MAX_RSS or available < GUARD_MIN_AVAILABLE:
            message = f"MEMORY GUARD: rss={rss >> 20} MiB available={available >> 20} MiB; killing agents and exiting"
            with contextlib.suppress(Exception):
                sys.stderr.write(message + "\n")
                with open(EVIDENCE / "memory-guard.log", "a") as handle:
                    handle.write(time.strftime("%H:%M:%S ") + message + "\n")
            for agent in list(LIVE_AGENTS):
                with contextlib.suppress(Exception):
                    os.killpg(agent.process.pid, signal.SIGKILL)
            os._exit(97)
        time.sleep(1)


threading.Thread(target=_memory_guard, name="memory-guard", daemon=True).start()
