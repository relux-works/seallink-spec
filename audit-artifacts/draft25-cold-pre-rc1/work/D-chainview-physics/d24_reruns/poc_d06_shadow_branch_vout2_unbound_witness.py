#!/usr/bin/env python3
"""D-06: d13-blk2-shadow-branch-via-vout2-refuse (expected CHAIN_FRAME_INVALID) is not isolated: the shadow-branch 0x14 tx
(the very hop under test, spending prev_cp:2) carries a P2WPKH witness whose HASH160(pubkey) != the spent prevout program,
i.e. it fails Witness Profile W (SPEC-02 §5.1: zero waivers on ALL 0x14 anchoring txs -> CHAIN_TX_CONSTRUCTION).
RUNNERS.md:180 orders '0x14 active-chain tx + Profile W + UTXO spine induction' while SPEC-05 §6 checks vout == 1 during the
walk; the intra-hop order is unspecified, so a conforming verifier that W-checks each walked 0x14 tx first returns
CHAIN_TX_CONSTRUCTION. The sibling d19-mc5-utxo-vout-not-1-refuse isolates the same defect with a bound witness."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def hop_report(c):
    ch = c["inputs"]["chain"]; txs = ch["txs"]; out = []
    for txid, t in txs.items():
        is14 = any((lambda d: d and d[0] == 0x14)(P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))) for o in (t.get("outputs") or {}).values())
        if not is14: continue
        for i in t.get("inputs") or []:
            pt = txs.get(i["prev_txid"]); spk = bytes.fromhex(pt["outputs"][str(i["prev_vout"])]["script_pubkey_hex"]) if pt else bytes.fromhex(i["prevout_script_pubkey_hex"])
            bound = P.is_p2wpkh(spk) and len(i["witness"]) == 2 and P.hash160(bytes.fromhex(i["witness"][1])) == spk[2:22]
            out.append((txid, t["confirmed_height"], i["prev_txid"], i["prev_vout"], bound))
    return out

def main():
    v, sib = by_id(security_cases(), "d13-blk2-shadow-branch-via-vout2-refuse", "d19-mc5-utxo-vout-not-1-refuse")
    rv = hop_report(v); rs = hop_report(sib)
    for name, c, r in (("vector", v, rv), ("sibling", sib, rs)):
        print("%s %s expected %s %s exempt=%s" % (name, c["id"], c["expected_verdict"], c["expected_refusal"], c.get("allow_malformed_chain", False)))
        for x in sorted(r, key=lambda x: x[1]): print("   0x14 tx %s h=%s spends %s:%d witness bound to prevout: %s" % (x[0][:10], x[1], x[2][:10], x[3], x[4]))
    shadow_v = [x for x in rv if x[3] == 2]; shadow_s = [x for x in rs if x[3] == 2]
    print("anchors: RUNNERS.md:%s ('+ Profile `W` + UTXO spine induction'), SPEC-05:%s (vout == 1 walk), SPEC-02:%s (W zero waivers on 0x14)" % (
        line_of("vectors/RUNNERS.md", "Profile `W` + UTXO spine induction"), line_of("spec/SPEC-05-contracts-and-credentials.md", "Iterative `log_seal` single-use-seal chain induction"),
        line_of("spec/SPEC-02-ledger-and-names.md", "Unified zero-waiver canonical-template prevout-bound witness verification")))
    finish(bool(shadow_v) and all(not x[4] for x in shadow_v) and bool(shadow_s) and all(x[4] for x in shadow_s) and not v.get("allow_malformed_chain"),
           "the tested vout-2 shadow spend in d13-blk2 fails Witness Profile W (unbound pubkey) while the isolated sibling's vout-2 spend is "
           "W-valid; with W-before-spine ordering (RUNNERS.md:180) a conforming verifier returns CHAIN_TX_CONSTRUCTION, not CHAIN_FRAME_INVALID")

guard(main)
