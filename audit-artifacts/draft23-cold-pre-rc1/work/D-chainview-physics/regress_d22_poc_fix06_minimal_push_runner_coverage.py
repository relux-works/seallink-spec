#!/usr/bin/env python3
# draft.23 regression re-run of the draft.22 slice-D PoC (copied unchanged except this line; imports this directory's draft.23 cvload/pc_prims/physical_checker).
"""PoC D-06 (slice D, clean-room): D22-FIX-06's owner-authored non-minimal-push rule (CHAIN_SCRIPT_UNSUPPORTED) and the
"alternative drop forms remain valid" rule have no runner-level vector, while the only vector carrying an alternative drop
form expects the opposite outcome (re-check of draft.21 E2-05 / M-10, CNameScript part).

Anchors:
  spec/SPEC-02-ledger-and-names.md:138  owner_authored == true: "`CHAIN_SCRIPT_UNSUPPORTED` on non-minimal pushes or pushes
      `> 1023` bytes; alternative consensus drop forms matching `(OP_DROP | OP_2DROP | OP_NOP)+` with minimal pushes and valid
      SegWit v0 `<trailing_script_pubkey>` remain valid"; non-owner-authored: "non-minimal data pushes ... strictly inert"
  CHANGELOG.md:21 (D22-FIX-06) "tracked `minimal_pushes` enforcing `CHAIN_SCRIPT_UNSUPPORTED` on owner-authored non-minimal updates"
  vectors/ledger-scripts-and-opreturn.json namecoin_prefix_scripts: the same bytes 5308..027b7d7575 0014.. are expected
      PASS (consensus_raw_positive#cnamescript-noncanonical-drop-seq) and REFUSE/CHAIN_SCRIPT_UNSUPPORTED
      (negative#nc-noncanonical-drop-drop); vectors/RUNNERS.md §5.2 does not say which parse each section applies.
Scans every runner-level name script: ChainView lineages (security, matrix, traces) and Tier-2 raw page transactions.
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload  # noqa: E402
import pc_prims as P  # noqa: E402

STD = {"NAME_NEW": "6d", "NAME_FIRSTUPDATE": "6d6d", "NAME_UPDATE": "6d75"}


def push_minimal(spk_hex: str) -> bool:
    s = bytes.fromhex(spk_hex)
    i, n = 1, {0x51: 1, 0x52: 3, 0x53: 2}[s[0]]
    for _ in range(n):
        op = s[i]
        if op == 0:
            L, h = 0, 1
        elif op <= 0x4B:
            L, h = op, 1
        elif op == 0x4C:
            L, h = s[i + 1], 2
        elif op == 0x4D:
            L, h = int.from_bytes(s[i + 1:i + 3], "little"), 3
        else:
            L, h = int.from_bytes(s[i + 1:i + 5], "little"), 5
        if not ((L == 0 and op == 0) or (1 <= L <= 75 and op == L) or (76 <= L <= 255 and op == 0x4C) or (256 <= L <= 65535 and op == 0x4D)):
            return False
        i += h + L
    return True


def _vi(b, i):
    x = b[i]
    if x < 0xFD:
        return x, i + 1
    k = {0xFD: 2, 0xFE: 4, 0xFF: 8}[x]
    return int.from_bytes(b[i + 1:i + 1 + k], "little"), i + 1 + k


def tx_outputs(h: str):
    b = bytes.fromhex(h)
    i = 4
    if b[i] == 0 and b[i + 1] == 1:
        i += 2
    n, i = _vi(b, i)
    for _ in range(n):
        i += 36
        l, i = _vi(b, i)
        i += l + 4
    n, i = _vi(b, i)
    outs = []
    for _ in range(n):
        i += 8
        l, i = _vi(b, i)
        outs.append(b[i:i + l].hex())
        i += l
    return outs


def main() -> int:
    s2 = pathlib.Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    a1 = "`CHAIN_SCRIPT_UNSUPPORTED` on non-minimal pushes or pushes `> 1023` bytes" in s2[137] and "remain valid" in s2[137]
    docs = cvload.load(pathlib.Path("."))
    scripts = []
    for snap in cvload.iter_snapshots(docs):
        if snap["kind"] == "schema_negative":
            continue
        for nm, rec in (snap["chain"].get("names") or {}).items():
            for u in rec.get("updates") or []:
                scripts.append((snap["id"], u.get("output_script_hex", "")))
    for c in docs["security-conformance.json"]["cases"]:
        if c["runner"] == "tier2_name_history":
            for u in (c["inputs"].get("page") or {}).get("updates") or []:
                for spk in tx_outputs(u["tx_hex"]):
                    scripts.append((c["id"], spk))
    nonmin, altdrop_segwit, names = set(), set(), 0
    for cid, spk in scripts:
        pn = P.parse_name_script(spk)
        if not pn:
            continue
        names += 1
        if not push_minimal(spk):
            nonmin.add(cid)
        tr = pn["trailing"].hex()
        if tr[:2] == "00" and P.is_std_witness_program(pn["trailing"]) and not spk.endswith(STD[pn["op"]] + tr):
            altdrop_segwit.add(cid)
    led = json.loads(pathlib.Path("vectors/ledger-scripts-and-opreturn.json").read_bytes())["namecoin_prefix_scripts"]
    pos = {x["script_hex"]: x["id"] for x in led["consensus_raw_positive"]}
    clash = [(pos[x["script_hex"]], x["id"], x["expected_refusal"]) for x in led["negative"] if x["script_hex"] in pos]
    print(f"anchor SPEC-02:138 present={a1}")
    print(f"runner-level name scripts scanned: {names}")
    print(f"  fixtures with a non-minimal name push: {len(nonmin)} {sorted(nonmin)[:5]}")
    print(f"  fixtures with an alternative drop form + SegWit v0 tail: {len(altdrop_segwit)} {sorted(altdrop_segwit)[:5]}")
    print(f"  direct-suite byte-identical scripts expected PASS and REFUSE: {clash}")
    if a1 and not nonmin and not altdrop_segwit and clash:
        print("RESULT: CONFIRMED no runner-level vector exercises SPEC-02:138 non-minimal-push CHAIN_SCRIPT_UNSUPPORTED or the "
              "alternative-drop-form 'remain valid' rule, while the only vector on such bytes expects CHAIN_SCRIPT_UNSUPPORTED")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
