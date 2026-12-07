#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room) - residual of draft.22 slice-D D-06 (R22-5 M-12 part 2).

D23-FIX-04 added runner-level vectors for the SPEC-02:138 rules, but the direct-suite vector that contradicts them remains:
  spec/SPEC-02:138 (owner-authored): "alternative consensus drop forms matching (OP_DROP | OP_2DROP | OP_NOP)+ with minimal
      pushes and valid SegWit v0 <trailing_script_pubkey> remain valid"
  vectors/security-conformance.json d23-fix04-cnamescript-alt-drop-3x-admit: owner NAME_UPDATE with separator 75 75 75 -> ADMIT
  vectors/ledger-scripts-and-opreturn.json namecoin_prefix_scripts:
      consensus_raw_positive#cnamescript-noncanonical-drop-seq   bytes B -> PASS
      negative#nc-noncanonical-drop-drop                         bytes B -> REFUSE CHAIN_SCRIPT_UNSUPPORTED
      (B = NAME_UPDATE, minimal pushes, separator 75 75, P2WPKH tail: the class SPEC-02:138 calls valid)
  vectors/RUNNERS.md §5.2 (:306) names a "binary-safe CNameScript parser" only for consensus_raw_positive[]; it does not say
      which rule set negative[] applies (SPEC-02:127 SealLink-authoring rule vs SPEC-02:138 verification rule).
Exit 0 + CONFIRMED if identical bytes carry PASS and REFUSE expectations while §5.2 is silent on negative[]'s parse mode."""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P  # noqa: E402


def minimal(spk: bytes, n: int) -> bool:
    i = 1
    for _ in range(n):
        op = spk[i]
        if op == 0:
            L, h = 0, 1
        elif op <= 0x4B:
            L, h = op, 1
        elif op == 0x4C:
            L, h = spk[i + 1], 2
        elif op == 0x4D:
            L, h = int.from_bytes(spk[i + 1:i + 3], "little"), 3
        else:
            return False
        if not ((L == 0 and op == 0) or (1 <= L <= 75 and op == L) or (76 <= L <= 255 and op == 0x4C) or (256 <= L and op == 0x4D)):
            return False
        i += h + L
    return True


def main() -> int:
    s2 = pathlib.Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    a138 = "remain valid" in s2[137] and "alternative consensus drop forms" in s2[137]
    run = pathlib.Path("vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()
    l52 = next(l for l in run if l.startswith("- `namecoin_prefix_scripts`"))
    neg_mode_stated = "negative[]" in l52 and ("SealLink-authored" in l52 or "strict" in l52.split("negative[]")[1].split("consensus_raw_positive")[0])
    led = json.loads(pathlib.Path("vectors/ledger-scripts-and-opreturn.json").read_bytes())["namecoin_prefix_scripts"]
    pos = {x["script_hex"]: x["id"] for x in led["consensus_raw_positive"]}
    clash = [(pos[x["script_hex"]], x["id"], x["expected_refusal"], x["script_hex"]) for x in led["negative"] if x["script_hex"] in pos]
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    alt = next(c for c in sec["cases"] if c["id"] == "d23-fix04-cnamescript-alt-drop-3x-admit")
    alt_u = [u for u in alt["inputs"]["chain"]["names"]["id/d23-cn"]["updates"] if (P.parse_name_script(u["output_script_hex"]) or {}).get("sep") == b"\x75\x75\x75"]
    print(f"SPEC-02:138 'alternative drop forms ... remain valid' present: {a138}")
    print(f"RUNNERS.md §5.2 states the rule set for namecoin_prefix_scripts.negative[]: {neg_mode_stated}")
    for pid, nid, ref, h in clash:
        p = P.parse_name_script(h); b = bytes.fromhex(h)
        print(f"identical bytes: consensus_raw_positive#{pid} PASS vs negative#{nid} REFUSE {ref}")
        print(f"   op={p['op']} sep={p['sep'].hex()} minimal_pushes={minimal(b, 2)} tail={p['trailing'].hex()} (SegWit v0 P2WPKH={p['trailing'][:2] == bytes([0, 20])})")
    print(f"runner vector d23-fix04-cnamescript-alt-drop-3x-admit: expected {alt['expected_verdict']}; owner update with separator 757575: {len(alt_u)}")
    if a138 and clash and not neg_mode_stated and alt["expected_verdict"] == "ADMIT" and alt_u:
        print("RESULT: CONFIRMED the same alternative-drop-form bytes are PASS (consensus_raw_positive) and REFUSE CHAIN_SCRIPT_UNSUPPORTED "
              "(negative), a runner vector ADMITs that class per SPEC-02:138, and RUNNERS.md §5.2 never says which rule negative[] applies")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
