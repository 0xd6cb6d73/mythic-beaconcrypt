"""Group A: payload builds that should never produce a usable agent, or must produce a correct one."""

import concurrent.futures
import json
import time

import lib
from harness import EVIDENCE, embedded_configs, record

LINUX_COMMANDS = ["cat", "cd", "download", "exit", "getenv", "jobs", "link_tcp", "ls", "mkdir", "print_c2", "print_p2p",
                  "pwd", "rm", "setenv", "shell", "sleep", "unlink_tcp", "unsetenv", "upload", "listtasks"]
SEL = lib.SELECTION

# (name, AESPSK value, expect_success, build overrides, backend, extra definition changes)
VARIANTS = [
    ("upper-scheme", "provider:beaconcrypt:BEACONCRYPT", False, {}, "native", None),
    ("empty-scheme", "provider:beaconcrypt:", False, {}, "native", None),
    ("empty-service", "provider::beaconcrypt", False, {}, "native", None),
    ("extra-field", "provider:beaconcrypt:beaconcrypt:extra", False, {}, "native", None),
    ("leading-space", " provider:beaconcrypt:beaconcrypt", False, {}, "native", None),
    ("trailing-newline", "provider:beaconcrypt:beaconcrypt\n", False, {}, "native", None),
    ("nul-suffix", "provider:beaconcrypt:beaconcrypt\u0000", False, {}, "native", None),
    ("zero-width", "provider:beaconcrypt:beacon\u200bcrypt", False, {}, "native", None),
    ("unknown-service", "provider:nosuch:beaconcrypt", False, {}, "native", None),
    ("builtin-as-scheme", "provider:beaconcrypt:aes256_hmac", False, {}, "native", None),
    ("upper-prefix", "PROVIDER:beaconcrypt:beaconcrypt", False, {}, "native", None),
    ("huge-scheme", "provider:beaconcrypt:" + "a" * 10000, False, {}, "native", None),
    ("forged-provider-config", {"value": SEL, "provider_config": "QUFBQQ=="}, None, {}, "native", None),
    ("forged-enc-key", {"value": SEL, "enc_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "dec_key": "x"}, None, {}, "native", None),
    ("control-aes", "aes256_hmac", True, {}, None, None),
    ("control-none", "none", True, {}, None, None),
    ("control-beaconcrypt", SEL, True, {}, "native", None),
    ("backend-empty", SEL, False, {}, "", None),
    ("backend-upper", SEL, False, {}, "WASM", None),
    ("backend-trailing-space", SEL, False, {}, "native ", None),
    ("backend-omitted", SEL, True, {}, None, None),
    ("backend-wasm-with-aes", "aes256_hmac", True, {}, "wasm", None),
    ("mode-c-shared", SEL, False, {"mode": "c-shared"}, "native", None),
    ("static", SEL, False, {"static": True}, "native", None),
    ("garble", SEL, False, {"garble": True}, "native", None),
    ("linux-arm64", SEL, True, {"architecture": "ARM_x64"}, "native", None),
    ("linux-arm64-wasm", SEL, True, {"architecture": "ARM_x64"}, "wasm", None),
    ("macos-amd64", SEL, True, {}, "native", {"os": "macOS"}),
    ("macos-arm64-wasm", SEL, True, {"architecture": "ARM_x64"}, "wasm", {"os": "macOS"}),
    ("eke-requested", SEL, True, {}, "native", {"http_extra": {"encrypted_exchange_check": True}}),
    ("interval-negative", SEL, None, {}, "native", {"http_extra": {"callback_interval": -5, "callback_jitter": 1000}}),
    ("killdate-past", SEL, None, {}, "native", {"http_extra": {"killdate": "2001-01-01"}}),
    ("two-profiles-http-tcp", SEL, False, {}, "native", {"profiles": "http+tcp"}),
    ("http-beaconcrypt-tcp-aes", SEL, False, {}, "native", {"profiles": "http+tcp-aes"}),
]


def definition(mythic, aespsk, build, backend, extra, name):
    extra = extra or {}
    profiles = [lib.http_profile(18999, crypto=aespsk, extra=extra.get("http_extra"))]
    if extra.get("profiles") == "http+tcp":
        profiles.append(lib.tcp_profile(18998, crypto=aespsk))
    elif extra.get("profiles") == "http+tcp-aes":
        profiles.append(lib.tcp_profile(18998, crypto="aes256_hmac"))
    return lib.payload_definition(mythic, profiles, backend=backend, os_name=extra.get("os", "Linux"), build=build,
                                  commands=LINUX_COMMANDS, name=f"fiend-a-{name}")


def inspect(mythic, payload_id, binary_path):
    rows = mythic.graphql("""query($id:Int!){c2profileparametersinstance(where:{payload_id:{_eq:$id}}){
        value enc_key dec_key c2profileparameter{name crypto_type} c2profile{name}}}""", {"id": payload_id})["c2profileparametersinstance"]
    crypto = [{"profile": r["c2profile"]["name"], "value": r["value"][:80], "enc_key": bool(r["enc_key"]), "dec_key": bool(r["dec_key"])}
              for r in rows if r["c2profileparameter"]["crypto_type"]]
    configs = embedded_configs(binary_path) if binary_path else []
    summary = [{"AESPSK": c.get("AESPSK"), "crypto_provider": c.get("crypto_provider"),
                "provider_config_len": len(c.get("crypto_provider_config", "")),
                "eke": c.get("encrypted_exchange_check"), "interval": c.get("callback_interval"),
                "jitter": c.get("callback_jitter"), "killdate": c.get("killdate")} for c in configs]
    return crypto, summary


def one(mythic, variant):
    name, aespsk, expect_success, build, backend, extra = variant
    started = time.monotonic()
    try:
        reply = lib.submit_build(mythic, definition(mythic, aespsk, build, backend, extra, name))
    except RuntimeError as error:
        reply = {"status": "error", "error": str(error)[:400]}
    if reply.get("status") != "success":
        phase, message = "rejected-at-submission", json.dumps(reply)[:400]
        return name, expect_success, phase, message, None, None
    row = lib.wait_build(mythic, reply["uuid"], timeout=900)
    if row["build_phase"] != "success":
        return name, expect_success, "build-error", (row["build_message"] + " | " + (row["build_stderr"] or ""))[:600], None, None
    artifact = mythic.request("/direct/download/" + reply["uuid"], binary=True)
    path = EVIDENCE / "scenarios" / "A-builds" / f"{name}.bin"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(artifact)
    crypto, configs = inspect(mythic, row["id"], path)
    return name, expect_success, "built", f"{len(artifact)} bytes in {time.monotonic() - started:.0f}s", crypto, configs


def run_group(context):
    mythic = context.mythic
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda v: one(mythic, v), VARIANTS))
    for name, expect_success, phase, message, crypto, configs in results:
        built = phase == "built"
        details = {"phase": phase, "detail": message, "crypto_params": crypto, "embedded": configs, "group": "A"}
        provider_cfg = [c for c in (configs or []) if c["crypto_provider"]]
        leaked_key = any(c["AESPSK"] for c in provider_cfg)
        if expect_success is True:
            status = "PASS" if built else "FAIL"
        elif expect_success is False:
            status = "PASS" if not built else "FAIL"
        else:
            status = "OBSERVE"
        if built and leaked_key:
            status = "FAIL"
            message += " | AES key embedded alongside crypto provider"
        if built and isinstance(details["embedded"], list) and name.startswith("control-beaconcrypt") and not provider_cfg:
            status = "FAIL"
        record(f"A-build-{name}", status, "succeeds" if expect_success else ("fails" if expect_success is False else "characterize"),
               f"{phase}: {message}", **details)


if __name__ == "__main__":
    from harness import Context
    run_group(Context())
