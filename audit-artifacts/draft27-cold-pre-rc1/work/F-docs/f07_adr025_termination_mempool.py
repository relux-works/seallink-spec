#!/usr/bin/env python3
"""F-07: ADR-025 Decision 1 requires `contract.seal` to be "confirmed spent by `spend_txid`", but SPEC-05 §2.3
(D26-FIX-13) accepts `spend_txid` that is EITHER confirmed on the active chain OR a genuine mempool transaction.
ADR-025 was not updated for D26-FIX-13 (no D26/D27 or mempool mention in the file).

Usage: python3 -I f07_adr025_termination_mempool.py [REPO_ROOT]   -> RESULT: CONFIRMED if the contradiction is present.
"""
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
adr = "decisions/ADR-025-script-derived-termination-and-ward-assent-anchoring.md"


def find(rel, needle):
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        if needle in l:
            return i
    return None


a = find(adr, "is confirmed spent by `spend_txid` under Witness Profile W")
b = find("spec/SPEC-05-contracts-and-credentials.md", "OR a **genuine mempool transaction** (`in_mempool == true`")
t = (ROOT / adr).read_text("utf-8")
print(f"ADR Decision line: {adr}:{a}")
print(f"SPEC-05 normative line: spec/SPEC-05-contracts-and-credentials.md:{b}")
print(f"ADR mentions mempool / D26 / D27: {'mempool' in t} / {'D26' in t} / {'D27' in t}")
print("RESULT: CONFIRMED" if (a and b) else "RESULT: REFUTED")
