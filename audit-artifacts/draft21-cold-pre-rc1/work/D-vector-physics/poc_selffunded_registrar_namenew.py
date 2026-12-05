#!/usr/bin/env python3
"""PoC (slice D, claim 3): positive vectors flag `firstupdate_self_funded: true` on a FIRSTUPDATE whose own materialized
tx spends a *registrar* OP_NAME_NEW (different trailing script), and one positive verdict depends on that false flag.

Normative anchors:
  spec/SPEC-02-ledger-and-names.md:149  owner-authored FIRSTUPDATE iff "it spent a native SegWit OP_NAME_NEW output whose
      trailing scriptPubKey equals compile(owner_policy) with strict SIGHASH_ALL (firstupdate_self_funded == true). If
      OP_NAME_FIRSTUPDATE was funded by a distinct registrar/funding script (firstupdate_self_funded == false or omitted) ..."
  spec/SPEC-04-origin-and-guardianship.md:62  0x0c targets MUST be self-funded "(firstupdate_self_funded == true, spending a
      native SegWit OP_NAME_NEW with identical trailing script and strict SIGHASH_ALL)"
  profiles/PROFILE-artifact-v1.md:81  Tier-2: owner_authored only "if prev_output.trailing_script_pubkey == new_output.trailing_script_pubkey"
Claim: CHANGELOG.md:14 / README.md:88 "zero-waiver Physical-Consistency Gate [... OP_NAME_NEW self-funded inputs]" (D21-FIX-20).

Independent check: for every FIRSTUPDATE with firstupdate_self_funded == true whose tx is materialized, parse the spent
NAME_NEW prevout (CNameScript, SPEC-02 §3.2), compare its trailing script with the FIRSTUPDATE trailing script, and confirm
the spending witness key hashes to the NAME_NEW (registrar) script.  Then flip the flag to the value the tx data implies
(false) and re-run the reference oracle.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import copy
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pc_primitives import hash160, parse_name_script  # noqa: E402

POS = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN"}


def main() -> int:
    root = pathlib.Path.cwd()
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    import oracle
    found = []
    for c in sec["cases"]:
        ch = c["inputs"].get("chain")
        if not isinstance(ch, dict):
            continue
        for nm, lin in (ch.get("names") or {}).items():
            for ui, u in enumerate(lin.get("updates") or []):
                if u.get("op") != "NAME_FIRSTUPDATE" or u.get("firstupdate_self_funded") is not True:
                    continue
                tx = (ch.get("txs") or {}).get(u["txid"])
                if not isinstance(tx, dict):
                    continue
                fu = parse_name_script(u["output_script_hex"])
                for inp in tx.get("inputs") or []:
                    ps = inp.get("prevout_script_pubkey_hex")
                    if ps is None and inp.get("prev_txid") in ch["txs"]:
                        ps = ch["txs"][inp["prev_txid"]]["outputs"][str(inp["prev_vout"])]["script_pubkey_hex"]
                    nn = parse_name_script(ps) if ps else None
                    if nn and nn["op"] == "NAME_NEW" and fu and nn["trailing_hex"] != fu["trailing_hex"]:
                        wpk = bytes.fromhex(inp["witness"][-1]) if inp.get("witness") else b""
                        found.append({"case": c["id"], "expected": (c["expected_verdict"], c["expected_refusal"]), "name": nm, "upd": ui,
                                      "namenew_trailing": nn["trailing_hex"], "firstupdate_trailing": fu["trailing_hex"],
                                      "owner_policy": u.get("owner_policy"),
                                      "witness_key_hash160": hash160(wpk).hex(),
                                      "witness_signs_for": "NAME_NEW (registrar) script" if nn["trailing_hex"].endswith(hash160(wpk).hex()) else
                                      ("FIRSTUPDATE owner script" if fu["trailing_hex"].endswith(hash160(wpk).hex()) else "neither")})
    print(f"self_funded=true FIRSTUPDATEs spending a NAME_NEW with a DIFFERENT trailing script: {len(found)}")
    lb = []
    for f in found:
        case = next(c for c in sec["cases"] if c["id"] == f["case"])
        base = oracle.run_sec(case)
        c2 = copy.deepcopy(case)
        c2["inputs"]["chain"]["names"][f["name"]]["updates"][f["upd"]]["firstupdate_self_funded"] = False
        honest = oracle.run_sec(c2)
        f["baseline"], f["flag_false_as_tx_data_implies"] = base, honest
        f["positive"] = f["expected"][0] in POS
        f["load_bearing"] = honest != tuple(f["expected"])
        print(json.dumps(f, default=str))
        if f["positive"] and f["load_bearing"]:
            lb.append(f["case"])
    if found and all(f["witness_signs_for"] == "NAME_NEW (registrar) script" for f in found) and lb:
        print(f"RESULT: CONFIRMED {len(found)} positive self_funded=true FIRSTUPDATEs are registrar-funded per their own tx data; "
              f"load-bearing for {lb} (flag=false -> {found[[x['case'] for x in found].index(lb[0])]['flag_false_as_tx_data_implies']})")
        return 0
    print("RESULT: NOT-CONFIRMED no load-bearing registrar-funded self_funded=true FIRSTUPDATE in a positive vector")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
