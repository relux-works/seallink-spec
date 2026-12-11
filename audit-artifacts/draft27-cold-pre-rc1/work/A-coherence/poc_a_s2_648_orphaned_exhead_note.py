#!/usr/bin/env python3
"""PoC (slice A, LOW): S2:648 `d19-mc5-utxo-exhead-alt-txid-refuse` claims in its note to exercise a
"Non-orphaned ex_head ... (rem == max_seq, tid != checkpoint_txid)" stop in the 0x14 UTXO walk, but its cached
log-head block_hash 13357874… is absent from chain.blocks (and no block exists at its height 749200), so the head is
orphaned per SPEC-05:184 and is never handed to the UTXO walk (verify_log_checkpoint only passes non-orphaned heads,
seallink_verifier.py:13626-13628).  Instrument Tier1Verifier._verify_0x14_utxo_chain and count calls that receive a
non-None ex_head, for the pinned row and for a coherent variant (blocks[13357874…] = 749200 added).
RESULT: CONFIRMED iff the pinned row never passes ex_head into the walk while the coherent variant does
(the row's stated target branch is unreachable from the pinned fixture; verdict is unchanged either way).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

calls: list = []
_orig = pc.sv.Tier1Verifier._verify_0x14_utxo_chain


def _spy(self, *a, **kw):
    calls.append(kw.get("ex_head") is not None)
    return _orig(self, *a, **kw)


pc.sv.Tier1Verifier._verify_0x14_utxo_chain = _spy


def run(case: dict) -> tuple:
    calls.clear()
    r = pc.run(case)
    return r, sum(calls), len(calls)


def main() -> int:
    line, case = pc.case_by_id("S2", "d19-mc5-utxo-exhead-alt-txid-refuse")
    lh = case["inputs"]["journal"]["initial_entries"][0]["body"]
    print(f"S2:{line} {case['id']} pinned={pc.expected(case)}")
    print(f"  note: {case['note']}")
    print(f"  cached head ({lh['confirmed_height']},{lh['block_hash'][:8]}) in blocks: {lh['block_hash'] in case['inputs']['chain']['blocks']}")
    r0 = run(case)
    var = copy.deepcopy(case)
    var["inputs"]["chain"]["blocks"][lh["block_hash"]] = lh["confirmed_height"]
    r1 = run(var)
    print(f"  pinned:   result={r0[0]} walk-calls-with-ex_head={r0[1]}/{r0[2]}")
    print(f"  coherent: result={r1[0]} walk-calls-with-ex_head={r1[1]}/{r1[2]}")
    print("RESULT: CONFIRMED" if (r0[1] == 0 and r1[1] > 0 and r0[0] == r1[0]) else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
