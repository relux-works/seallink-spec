#!/usr/bin/env python3
"""D-08: RUNNERS.md:134 (draft.24) says synthetic Tier-1 snapshots 'prove structural UTXO/script/ordering/active-block
coherence' (only the DER signature bytes are placeholders). Positive fixtures nevertheless hold confirmed inputs whose
witness cannot spend the prevout (HASH160(pubkey) != P2WPKH program, or SHA256(witnessScript) != P2WSH program), including
the 0x12 anchoring tx of d7-6a-branch-key-spec-native-p2wsh-2of3-admit (W applies with zero waivers, SPEC-02 §5.1; the
vacant_utxo really is compile(both_of_2(2-of-3, 2-of-3)) but the witnessScript is an unrelated 2-of-2)."""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def main():
    hits = []
    for c in security_cases():
        if c["expected_verdict"] not in ("ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN"): continue
        ch = c["inputs"].get("chain")
        if not isinstance(ch, dict): continue
        txs = ch.get("txs") or {}
        for txid, t in txs.items():
            if not isinstance(t.get("confirmed_height"), int): continue
            for i in t.get("inputs") or []:
                w = i.get("witness")
                if not w: continue
                pt = txs.get(i["prev_txid"]); spk = None
                if pt and str(i["prev_vout"]) in (pt.get("outputs") or {}): spk = pt["outputs"][str(i["prev_vout"])]["script_pubkey_hex"]
                elif i.get("prevout_script_pubkey_hex"): spk = i["prevout_script_pubkey_hex"]
                if not spk: continue
                tr = P.trailing_spk(bytes.fromhex(spk))
                bad = (P.is_p2wpkh(tr) and (len(w) != 2 or P.hash160(bytes.fromhex(w[-1])) != tr[2:22])) or (P.is_p2wsh(tr) and P.sha256(bytes.fromhex(w[-1])) != tr[2:34])
                if bad:
                    acts = ["0x%02x" % bytes.fromhex(o["script_pubkey_hex"])[6] for o in (t.get("outputs") or {}).values() if P.is_slnk(bytes.fromhex(o.get("script_pubkey_hex", "")))]
                    hits.append((c["id"], txid[:10], t["confirmed_height"], "P2WSH" if P.is_p2wsh(tr) else "P2WPKH", acts))
    for h in hits: print("  ", h)
    c = by_id(security_cases(), "d7-6a-branch-key-spec-native-p2wsh-2of3-admit")[0]
    gp = c["inputs"]["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    a, b = sorted([gp["disposer_pk"], gp["arbiter_pk"]], key=lambda x: jcs(x))
    vac = P.compile_policy({"kind": "branch", "template": "both_of_2", "keys": {"a": a, "b": b}}).hex()
    tx = c["inputs"]["chain"]["txs"]["90ba9f98630b2c83c509cd1b256d6fe4a1594f17d1d859a35c85a85f530ce856"]
    ws = tx["inputs"][0]["witness"][-1]
    print("d7-6a: compile(both_of_2(disposer 2-of-3, arbiter 2-of-3)) =", vac[:20], "| prevout =", tx["inputs"][0]["prevout_script_pubkey_hex"][:20],
          "| sha256(witnessScript) =", P.sha256(bytes.fromhex(ws)).hex()[:16], "| witnessScript keys:", [d.hex()[:10] for o, d in P.parse_ops(bytes.fromhex(ws)) if d])
    print("anchor RUNNERS.md:%s; SPEC-02:%s" % (line_of("vectors/RUNNERS.md", "structural UTXO/script/ordering/active-block coherence"),
                                                line_of("spec/SPEC-02-ledger-and-names.md", "Unified zero-waiver canonical-template prevout-bound witness verification")))
    cases = sorted(set(h[0] for h in hits))
    finish(len(cases) >= 1 and any(h[0].startswith("d7-6a") and "0x12" in h[4] for h in hits),
           "%d positive fixtures hold confirmed inputs whose witness cannot spend the prevout (incl. the 0x12 W-anchor of d7-6a): %s" % (len(cases), cases))

guard(main)
