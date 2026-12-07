#!/usr/bin/env python3
# draft.23 regression re-run of the draft.22 slice-D PoC (copied unchanged except this line; imports this directory's draft.23 cvload/pc_prims/physical_checker).
"""PoC D-05 (slice D, clean-room): the six D22-FIX-03 `0x13` regression vectors (all positive ADMIT_AUTONOMOUS) mostly do not
isolate the boundary they claim to pin, one asserts a rule absent from the text, and five rest on impossible name txs.

Text under test (spec/SPEC-04-origin-and-guardianship.md):
  :238 Step 1: T_offer is a confirmed W owner-authored (SIGHASH_ALL) `OP_NAME_UPDATE` (or self-funded FIRSTUPDATE)
       "(`nVersion = 0x7100`) on `B_2.registration` confirmed strictly at **`h_offer < h_13`** creating a non-name native
       SegWit `consent_utxo` ... locked strictly to `compile(B_2.owner_policy)`"
  :244 (iii) "`tx13` does **NOT** spend **EXACTLY ONE** qualifying non-name `consent_utxo` ... created by a confirmed Witness
       Profile `W` owner-authored `OP_NAME_UPDATE` (or self-funded `OP_NAME_FIRSTUPDATE`) on `b2_reg` confirmed strictly at
       **`h_offer < h_13`** ..." -> inert.
For every non-B_1 input of tx13 the PoC evaluates the textual qualifying conditions independently:
  A  creating tx is a name tx whose name output is ON b2_reg (spends b2_reg / a b2_reg-lineage output, or IS b2_reg)
  V  creating tx nVersion == 0x7100 (Step 1 parenthetical)
  B  h_offer < h_13
  C  consent output scriptPubKey == trailing scriptPubKey of the creating tx's name output (both compile(B_2.owner_policy))
A vector isolates its stated boundary only if the stated condition is the ONLY failing one on its consent candidate.
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P  # noqa: E402

STATED = {  # vector id -> the single condition its note says it pins
    "d22-fix03-unconsented-0x13-fee-utxo-truncated-b2-inert-admit": "A",   # plain wallet fee UTXO, no name output
    "d22-fix03-0x13-ptx-at-exact-h13-inert-admit": "B",
    "d22-fix03-0x13-ptx-diff-trailing-spk-inert-admit": "C",
    "d22-fix03-0x13-ptx-no-vout0-inert-admit": "vout0",                    # no such condition exists in SPEC-04
    "d22-fix03-0x13-uoffer-at-exact-h13-rejected-admit": "B",
    "d22-fix03-0x13-uoffer-non-name-version-rejected-admit": "V",
}


def main() -> int:
    s4 = pathlib.Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
    a1 = "confirmed strictly at **`h_offer < h_13`**" in s4 and "(`nVersion = 0x7100`) on `B_2.registration`" in s4
    a2 = "vout 0" not in s4.split("### 6.1")[1].split("### 6.2")[0] if "### 6.1" in s4 else True
    print(f"anchors SPEC-04:238/:244 present={a1}; SPEC-04 §6.1 mentions no `vout 0` rule for T_offer={a2}")
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    cases = {c["id"]: c for c in sec["cases"] if c["id"] in STATED}
    non_isolating, physical, nontextual = [], [], []
    for cid, stated in STATED.items():
        c = cases[cid]
        ch = c["inputs"]["chain"]
        txs = ch["txs"]
        t13 = next(t for t, tx in txs.items() for o in (tx.get("outputs") or {}).values()
                   if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b13"))
        tx13 = txs[t13]
        fr = next(o["script_pubkey_hex"] for o in tx13["outputs"].values() if o["script_pubkey_hex"].startswith("6a05534c4e4b13"))
        pl = bytes.fromhex(fr)[8:]
        b2 = (pl[33:65].hex(), int.from_bytes(pl[65:69], "little"))
        h13 = tx13["confirmed_height"]
        b2_lin = {(u["txid"], u["vout"]) for nm, rec in (ch.get("names") or {}).items()
                  if (rec["registration"]["txid"], rec["registration"]["vout"]) == b2 for u in rec["updates"]}
        b2_lin.add(b2)
        b1_prev = {(i["prev_txid"], i["prev_vout"]) for i in tx13["inputs"] if P.parse_name_script(i.get("prevout_script_pubkey_hex") or "")}
        print(f"- {cid}  expected={c['expected_verdict']}  stated boundary={stated}  h13={h13} b2_reg={b2[0][:12]}:{b2[1]}")
        cand_fail = []
        for inp in tx13["inputs"]:
            op = (inp["prev_txid"], inp["prev_vout"])
            if op in b1_prev:
                continue
            ptx = txs.get(inp["prev_txid"])
            if not isinstance(ptx, dict):
                print(f"    input {op[0][:12]}:{op[1]} creating tx not materialized")
                continue
            names = [(k, P.parse_name_script(o["script_pubkey_hex"])) for k, o in ptx["outputs"].items()]
            names = [(k, n) for k, n in names if n and n["op"] in ("NAME_UPDATE", "NAME_FIRSTUPDATE")]
            spends = {(i["prev_txid"], i["prev_vout"]) for i in ptx.get("inputs") or []}
            name_in = [i for i in ptx.get("inputs") or [] if P.parse_name_script(i.get("prevout_script_pubkey_hex") or "")]
            on_b2 = bool(names) and (bool(spends & b2_lin) or inp["prev_txid"] == b2[0])
            A = on_b2
            V = ptx.get("version") == P.NAMECOIN_TX_VERSION
            B = ptx.get("confirmed_height", 10 ** 9) < h13
            spk = ptx["outputs"].get(str(inp["prev_vout"]), {}).get("script_pubkey_hex")
            C = bool(names) and spk == names[0][1]["trailing"].hex()
            fails = [k for k, ok in (("A", A), ("V", V), ("B", B), ("C", C)) if not ok]
            nm = [(k, n["op"], n["pushes"][0].decode(errors="replace")) for k, n in names]
            print(f"    input {op[0][:12]}:{op[1]} ptx h={ptx.get('confirmed_height')} v={ptx.get('version')} name_outputs={nm} "
                  f"name_input={'yes' if name_in else 'NO'} -> failing textual conditions {fails}")
            if names and not name_in and not (ptx.get("inputs") is None):
                physical.append((cid, inp["prev_txid"][:12]))
            if not names:
                fails = ["A"]
            cand_fail.append(fails)
        if stated == "vout0":
            nontextual.append(cid)
        relevant = [f for f in cand_fail if stated in f or stated == "vout0"]
        if stated != "vout0" and not any(f == [stated] for f in relevant if f):
            non_isolating.append(cid)
        if stated == "vout0":
            non_isolating.append(cid)
    print(f"non-isolating (stated boundary is not the only failing textual condition): {non_isolating}")
    print(f"note asserts a rule absent from SPEC-04: {nontextual}")
    print(f"consent candidates created by a NAME_UPDATE/FIRSTUPDATE tx with no name input (consensus-invalid): {physical}")
    if a1 and len(non_isolating) >= 2:
        print(f"RESULT: CONFIRMED {len(non_isolating)}/6 D22-FIX-03 vectors are inert for a textual reason other than the boundary they "
              f"claim to pin ({sum(1 for x in nontextual)} pins a non-textual vout-0 rule)")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
