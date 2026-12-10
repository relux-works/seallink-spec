#!/usr/bin/env python3
"""D-05: realism residue of draft.24 L-18/D-08 in a NEW draft.25 positive: d25m-h-fraud-warm-exhead-cp23-admit (shard 02)
materializes a confirmed 0x14 transaction whose P2WPKH witness cannot spend its prevout (HASH160(pk) != program).
RUNNERS.md:138: Tier-1 snapshots "prove structural UTXO/script/ordering/active-block coherence" (only DER bytes are
placeholders); SPEC-02:203: Witness Profile W "with zero waivers on ALL ... anchoring transactions (... 0x14)" and for P2WPKH
"HASH160(pk) == prevout_spk[2:22]". Clean-room scan over every positive/UNCERTAIN snapshot of the 3 shards; the
reference is used only to show the row is ADMIT. Usage: <py> -P -s <this> [CHECKOUT]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402

hits = []
for sh, ln, c in C.iter_cases(root):
    v = c["expected_verdict"]
    if not (v in C.POSITIVE or v == "UNCERTAIN"):
        continue
    chains = [c["inputs"].get("chain")] + [s.get("chain") for s in c["inputs"].get("steps") or [] if isinstance(s, dict) and (s.get("want_verdict") or "ADMIT") != "REFUSE"]
    for ch in chains:
        if not isinstance(ch, dict):
            continue
        txs = ch.get("txs") or {}
        for t, tx in txs.items():
            if not isinstance(tx.get("confirmed_height"), int):
                continue
            acts = [P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))[0] for o in (tx.get("outputs") or {}).values()
                    if o.get("script_pubkey_hex", "").startswith("6a") and P.slnk_decode_outer(bytes.fromhex(o["script_pubkey_hex"]))]
            for i in tx.get("inputs") or []:
                w = i.get("witness") or []
                pt = txs.get(i.get("prev_txid"))
                spk = bytes.fromhex(pt["outputs"][str(i["prev_vout"])]["script_pubkey_hex"]) if pt and str(i.get("prev_vout")) in pt.get("outputs", {}) else None
                if spk is None or not P.is_p2wpkh(P.trailing_spk(spk)) or len(w) != 2:
                    continue
                tr = P.trailing_spk(spk)
                if P.hash160(bytes.fromhex(w[1])) != tr[2:22]:
                    hits.append((sh, ln, c["id"], v, t, tx["confirmed_height"], i["prev_txid"], i["prev_vout"], tr.hex(), P.hash160(bytes.fromhex(w[1])).hex(), ["0x%02x" % a for a in acts]))
for h in hits:
    print("%s:%d %s [%s]: confirmed tx %s.. (h=%d, SLNK %s) spends %s..:%d program %s but HASH160(witness pk)=%s.." % (
        h[0], h[1], h[2], h[3], h[4][:10], h[5], h[10], h[6][:10], h[7], h[8], h[9][:16]))
ids = sorted({h[2] for h in hits})
for cid in ids:
    print("  reference verdict for %s: %s" % (cid, B.execute_security_case(C.get_cases(root, [cid])[cid][2])))
C.result(bool(hits), "%d positive snapshot(s) materialize a confirmed tx whose P2WPKH witness is not bound to its prevout: %s" % (len(ids), ids))
