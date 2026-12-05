#!/bin/bash
# Every group against the local stack, one stage at a time; groups within a stage run in parallel.
# Destructive: run only against a disposable stack (see README.md). Logs go to $FIEND_EVIDENCE/logs.
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$here" || exit 1
L=${FIEND_EVIDENCE:-$HOME/mythic-provider-tests/evidence}/logs; mkdir -p "$L"
S_LIST="S04-download-40MiB S05-task-param-33MiB S06-task-param-20MiB S07-batched-3x12MiB-tasks S08-200-queued-tasks
 S10-setenv-limit-minus-8KiB S11-setenv-limit-minus-400 S12-setenv-limit-minus-150 S13-setenv-limit-plus-1
 S15-queued-tasks-every-2nd-reply-lost S16-queued-tasks-every-3rd-reply-flipped"
# G scenarios count provider requests, flood the provider or age database rows: no other traffic may run.
G_QUIET="G01-eviction-boundary-grid G02-sustained-upstream-loss G02b-sustained-downstream-loss
 G03-forgeries-at-the-eviction-limit G04-model-fuzz G05-eviction-race G05b-concurrent-bursts
 G07-refused-frame-becomes-acceptable G08-evicting-frame-on-wrong-routes G09-authentic-nonsense-at-the-limit
 G10-largest-frame-at-the-eviction-limit G11-event-feed-accuracy G12-busy-masks-forgeries
 B14a-forged-staging-replies-then-genuine B14b-crossed-staging-replies B14c-genuine-staging-reply-twice
 B14e-poseidon-sessions-per-forged-reply B14f-registration-through-another-payload B14g-two-registrations-from-one-beacon"
G_SERVER="G13-forgery-flood-starves-operation B15-abandoned-registrations"
# These recreate, pause or restore the provider.
G_DISRUPTIVE="G06-eviction-durable-across-restarts C12a-evicting-open-retried-15s C12b-evicting-open-retried-45s
 X06-restore-resurrects-evicted-keys"
run() { local name=$1; shift; echo "[$(date +%T)] $name start"; python3 -u "$@" </dev/null >"$L/$name.log" 2>&1; echo "[$(date +%T)] $name rc=$?"; }
echo "[$(date +%T)] stage 1"; run A group_a.py
echo "[$(date +%T)] stage 2"; run B-native group_b.py native 18101 & run B-wasm group_b.py wasm 18102 & run L group_l.py & wait
echo "[$(date +%T)] stage 3"; run S-native group_s.py native 18121 $S_LIST S09-tight-loop & run S-wasm group_s.py wasm 18122 $S_LIST & run E group_e.py & wait
echo "[$(date +%T)] stage 4"; run D group_d.py
echo "[$(date +%T)] stage 5"; run R group_r.py
echo "[$(date +%T)] stage 6"; run X group_x.py
echo "[$(date +%T)] stage 7"; run G-native group_g.py native $G_QUIET $G_SERVER; run G-wasm group_g.py wasm $G_QUIET
echo "[$(date +%T)] stage 8"; run G-disruptive group_g.py native $G_DISRUPTIVE
echo "[$(date +%T)] stage 9"; run C group_c.py
echo "[$(date +%T)] done"
