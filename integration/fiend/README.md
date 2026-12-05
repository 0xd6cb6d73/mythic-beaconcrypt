# Adversarial end-to-end suite

These scenarios attack a running Mythic stack with the Beaconcrypt provider and
Poseidon installed. They use real agents, raw Beaconcrypt beacons, fault proxies,
container restarts and direct database changes, and judge what the server, the
provider and the agents do. Each scenario records PASS, FAIL, ERROR or OBSERVE.

The suite restarts, pauses and recreates containers, creates operators and an
operation, edits and restores provider rows, and floods the provider. Run it only
against a disposable stack.

## Requirements

- A Mythic checkout with its stack running and the provider and Poseidon installed,
  `mythic-cli` built, and the HTTP C2 profile listening on port 8088. The suite
  reads credentials from that checkout's `.env`.
- Docker access to the stack's containers, Python 3, and Go with cgo.
- A Poseidon checkout, used only to stage the Beaconcrypt WASM bundle for the raw
  client.

| Variable | Default | Use |
| --- | --- | --- |
| `MYTHIC_DIR` | `~/Mythic` | The Mythic checkout whose stack is under test |
| `FIEND_EVIDENCE` | `~/mythic-provider-tests/evidence` | Payload cache, logs, per-scenario evidence and `results.jsonl` |
| `POSEIDON_DIR` | `~/poseidon` | Source of `stage-wasm.py` for `rawclient/build.sh` |

Scenarios use local ports 18101–18999.

## Raw client

`rawclient/` is a small Go program that holds beacon state with the Beaconcrypt
version the provider pins and does no transport; `raw.py` drives it. Build both
backends (native and WASM) before running group G:

```sh
rawclient/build.sh
```

## Running

Run one group, optionally naming scenarios. Group G takes a backend (`native` or `wasm`); groups B and S take a
backend and a port, as `run.sh` shows:

```sh
python3 group_g.py native G01-eviction-boundary-grid G07-refused-frame-becomes-acceptable
python3 group_d.py "D16c-down-51-consecutive-lost[wasm]"
```

`run.sh` runs every group in stages, with logs in `$FIEND_EVIDENCE/logs`.
`summarize.py` prints the latest result of each scenario.

| Group | Scope |
| --- | --- |
| A | Payload builds that must fail, or must produce a correct agent |
| B | Wire-level abuse of the HTTP transport through a fault proxy; forged registration replies (B14) |
| C | Infrastructure failures under live agents; stops shared containers, so run it alone |
| D | TCP P2P abuse, including scripted frame loss (D16) and injected frames during establishment (D17) |
| E | Authorization around crypto-provider data; creates an operation |
| G | Beaconcrypt receive windows, eviction and forgeries end to end with raw agents |
| L | Outages longer than the exchange lease and the agent's renewal window |
| R | Binaries whose embedded configuration was changed after the build |
| S | Sizes and volume at and beyond the limits |
| X | The exchange ledger across time, restored state, configuration import and payload switches |

Group G counts provider requests, floods the provider and ages database rows, so
nothing else may use the stack while it runs. `G06`, `C12a`, `C12b` and `X06`
recreate, pause or restore the provider.
