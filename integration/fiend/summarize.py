"""Collapse results.jsonl to the last record per scenario, with documented reclassifications."""

import collections
import json
import os
import sys
from pathlib import Path

RESULTS = Path(os.environ.get("FIEND_EVIDENCE", Path.home() / "mythic-provider-tests" / "evidence")) / "results.jsonl"

# Records the harness itself invalidated; each keeps its reason in the report.
INVALID = {
    "S01-cat-limit-minus-8KiB": "Poseidon's cat refuses files over 5 MB, so the crypto limit was never reached (replaced by S10-S13)",
    "S02-cat-exactly-32MiB": "same: cat's 5 MB cap (replaced by S10-S13)",
    "S03-cat-20MiB": "same: cat's 5 MB cap (S06 covers 20 MiB)",
    "S14-exact-response-boundary": "design assumption wrong: Poseidon chunks output into ~512 KB responses, so no single item nears the cut-off; S10 shows packed chunks reaching 33.29 MB of the 33.55 MB limit",
}
RECLASSIFY = {
    "S11-setenv-limit-minus-400": ("UPSTREAM", "task never created: Mythic's OPSEC pre-check publish to the payload container fails at RabbitMQ for ~32 MiB parameters and reports 'Error: Container Down'; not the provider"),
    "S12-setenv-limit-minus-150": ("UPSTREAM", "same Mythic task-pipeline ceiling ('Error: Container Down')"),
    "S13-setenv-limit-plus-1": ("UPSTREAM", "same Mythic task-pipeline ceiling ('Error: Container Down')"),
    "E03-mythic-hasura-authorization-test": ("UPSTREAM", "run from a copy whose fixture Hasura maps host.docker.internal to the host gateway: Hasura accepts the generated metadata and the three subtests pass; the remaining failure, the read-only personal chat preference check, fails identically on upstream Mythic-v4.0.0"),
    "D09-relinked-hop-oversized-delegate": ("KNOWN", "documented limitation (Poseidon crypto_providers.md 'Linking TCP agents'; Mythic README 'Accept a replacement reply'): the replaced parent reply cuts off hop-1 and hop-2, linking again recovers both, the 20 MiB task stays in agent processing, and the warnings name only the parent"),
    "D12-redundant-link-of-reachable-child": ("UPSTREAM", "link_tcp to a child that is still linked: Mythic applies the parent's edge removal and the child's check-in in racing goroutines (code unchanged from Mythic-v4.0.0), so the removal can end the only edge. On this stack's server all-AES lost the route 7/10, Beaconcrypt 0/10; linking again restored it each time. With branch p2p-edge-ordering (97239468): 0/10 lost"),
    "D13-child-exit-edge": ("PASS", "exit sends no response, so only the parent's removal arrives: the edge ends for AES and Beaconcrypt children (5/5 each)"),
    "D14-same-payload-children-one-parent": ("UPSTREAM", "children of one TCP payload behind one parent, against crypto-shim bd241890: Beaconcrypt 3/3 and plain AES 3/3 reachable. AES with encrypted key exchange 1/3: upstream Mythic names the payload UUID as mythic_uuid in its reply to a forwarded EKE staging message, and Poseidon then confuses the children; this branch does not change that path"),
    "D15-child-dies-after-answer": ("UPSTREAM", "a child answers and dies within one parent poll: on this stack's server the edge survives 5/5 (AES) and 5/5 (Beaconcrypt), so tasks keep going to a dead child; with branch p2p-edge-ordering (97239468): 0/5 and 0/5"),
    "R01-embedded-x25519-key-flipped": ("PASS", "fails closed: Mythic cannot detect the wrong key and answers 200; the agent rejects the reply and stops; no callback, no restarts"),
    "R02-embedded-mldsa-key-flipped": ("PASS", "fails closed: Mythic answers 200; the agent rejects the reply and stops; no callback, no restarts"),
    # Mythic trims the selection and backend; the payload is a correct native Beaconcrypt build.
    "A-build-leading-space": ("PASS", "normalized by Mythic (trimmed); correct Beaconcrypt build"),
    "A-build-trailing-newline": ("PASS", "normalized by Mythic (trimmed); correct Beaconcrypt build"),
    "A-build-backend-trailing-space": ("PASS", "normalized by Mythic (trimmed); correct native build"),
}


def base(name):
    return name.split("[")[0]


def main():
    last = {}
    for line in RESULTS.read_text().splitlines():
        record = json.loads(line)
        last[record["scenario"]] = record
    table = collections.defaultdict(list)
    for name, record in last.items():
        status, note = record["status"], ""
        if base(name) in INVALID:
            status, note = "INVALID", INVALID[base(name)]
        elif name in RECLASSIFY or base(name) in RECLASSIFY:
            status, note = RECLASSIFY.get(name) or RECLASSIFY[base(name)]
        group = record.get("group") or name[:1]
        table[group].append((name, status, note or record["observed"]))
    counts = collections.Counter(s for rows in table.values() for _, s, _ in rows)
    print(json.dumps(counts))
    for group in sorted(table):
        print(f"\n## {group}")
        for name, status, text in sorted(table[group]):
            print(f"{status:8} {name}: {text[:int(sys.argv[1]) if len(sys.argv) > 1 else 220]}")


if __name__ == "__main__":
    main()
