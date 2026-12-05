#!/usr/bin/env python3
"""PoC E2-F12: SPEC-04 §6 0x0c maturity text contradicts itself for the common case of an UNSPENT target.
 :209 (D21-FIX-13) "An unspent self-funded SegWit OP_NAME_FIRSTUPDATE ... MUST NEVER be aborted as aborted_rec_invalid"
 :210 "If ANY purely on-chain target invariant fails (including 1-block-late h_firstupdate > h_rec, ... wrong link.origin ...)
       the automaton transitions deterministically to aborted_rec_invalid"
An unspent, self-funded, SegWit target with a late FIRSTUPDATE or a wrong/missing link.origin satisfies both premises.
The script inventories every 0x0c recovery target in the vectors: every abort-expected vector uses a target whose
FIRSTUPDATE output was already spent (lineage length > 1), so the conflicting zone is never exercised."""
import json, os, sys
from collections import Counter
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C


def main():
    spec = open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().splitlines()
    s209 = "MUST **NEVER** be aborted as `aborted_rec_invalid` (`D21-FIX-13`)" in spec[208]
    s210 = "If ANY purely on-chain target invariant fails (including 1-block-late `h_firstupdate > h_rec`, non-self-funded `FIRSTUPDATE`, wrong `link.origin`" in spec[209]
    print("SPEC-04:209 never-abort sentence present:", s209, "| SPEC-04:210 abort-on-any-invariant sentence present:", s210)
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    inv = Counter(); conflict = []; abort_vectors = []
    for c in doc["cases"]:
        if c.get("runner") != "origin_status":
            continue
        inp = c["inputs"]
        ch = inp.get("chain") if isinstance(inp.get("chain"), dict) else {}
        ob = inp.get("origin_bundle") if isinstance(inp.get("origin_bundle"), dict) else {}
        txs = ch.get("txs") or {}; names = ch.get("names") or {}
        oid = None
        for b in (ob.get("recovery_bindings") if isinstance(ob.get("recovery_bindings"), list) else []) + [ob.get("name_binding") if isinstance(ob.get("name_binding"), dict) else {}]:
            if isinstance(b, dict):
                oid = oid or b.get("origin_id")
        frames = []
        for txid, tx in txs.items():
            for o in (tx.get("outputs") or {}).values():
                s = o.get("script_pubkey_hex", "")
                if s.startswith("6a05534c4e4b0c"):
                    try:
                        frames.append((tx.get("confirmed_height") or 0, C.decode_slnk(bytes.fromhex(s))))
                    except C.Refuse:
                        pass
        frames.sort(key=lambda x: x[0])
        for h_rec, d in frames[1:]:
            tgt = (d["target_reg_txid"], d["target_reg_vout"])
            lin = next((l for l in names.values() if l.get("registration") and (l["registration"]["txid"], l["registration"]["vout"]) == tgt), None)
            if not lin:
                continue
            ups = lin.get("updates") or []
            fu = ups[0]
            p = C.parse_cnamescript(bytes.fromhex(fu["output_script_hex"]))
            try:
                val = json.loads(p["args"][2].decode() or "{}")
            except Exception:
                val = {}
            unspent = len(ups) == 1
            segwit = C.is_p2wpkh(p["trailing"]) or C.is_p2wsh(p["trailing"])
            invalid = (not isinstance(val, dict) or (val.get("link") or {}).get("origin") != oid) or fu["confirmed_height"] > h_rec
            sf = bool(fu.get("firstupdate_self_funded"))
            inv[(unspent, sf, segwit, invalid)] += 1
            if invalid and sf and segwit:
                abort_vectors.append((c["id"], "unspent" if unspent else "spent", c["expected_verdict"], c["expected_refusal"]))
            if unspent and sf and segwit and invalid:
                conflict.append(c["id"])
    print("recovery targets by (unspent FIRSTUPDATE, self-funded, SegWit, invariant-violating):")
    for k, v in sorted(inv.items(), key=str):
        print("  %4d %s" % (v, k))
    print("self-funded SegWit invariant-violating targets (should abort per :210):", sorted(set(abort_vectors)))
    print("vectors in the :209/:210 conflict zone (unspent + self-funded + SegWit + invalid):", conflict)
    if s209 and s210 and not conflict and all(a[1] == "spent" for a in abort_vectors):
        print("RESULT: CONFIRMED SPEC-04:209 and :210 prescribe opposite outcomes for an unspent self-funded SegWit target that fails link.origin/timing, and no vector exercises that case")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
