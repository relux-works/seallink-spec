#!/usr/bin/env python3
"""D-03: the D25-FIX-16 vector d25m-i-iss-anchor-bad-witness-w-refuse (shard 03) does not discriminate Witness Profile W.
Its 0x01 issuance anchor spends a P2A output (51024e73) with an empty witness instead of the grant's linkage output
(seal_txid, seal_vout + 1), so it ALSO violates the SPEC-02:204 linkage rule ("A MUST spend exact prevout
(seal_txid, seal_vout + 1)") that yields the same CHAIN_TX_CONSTRUCTION. Probes (reference = execution oracle only):
  * W-off mutant (Tier1Verifier._tx_satisfies_witness_w forced True, in-process) on every NEW W-named
    CHAIN_TX_CONSTRUCTION negative: the vector still refuses identically;
  * isolated twin built by ONE change - anchor input -> (seal_txid, 1) with an EMPTY witness: reference refuses
    CHAIN_TX_CONSTRUCTION, W-off mutant ADMITs (that is the discriminating shape the vector should have).
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402
import seallink_verifier as SV  # noqa: E402

orig = SV.Tier1Verifier._tx_satisfies_witness_w
def run(c, w_off=False):
    if w_off:
        SV.Tier1Verifier._tx_satisfies_witness_w = lambda self, tx, chain=None: True
    try:
        return B.execute_security_case(copy.deepcopy(c))
    finally:
        SV.Tier1Verifier._tx_satisfies_witness_w = orig

sel = []
for sh, ln, c in C.iter_cases(root):
    txt = (c["id"] + " " + (c.get("note") or "")).lower()
    if (c["id"].startswith("d25") or "d25-fix" in txt) and c["expected_verdict"] == "REFUSE" and c.get("expected_refusal") == "CHAIN_TX_CONSTRUCTION" \
            and ("witness" in txt or "witw" in txt or "profile w" in txt):
        sel.append((sh, ln, c))
nd = []
for sh, ln, c in sel:
    r0, r1 = run(c), run(c, True)
    print("%s:%d %-52s ref=%s  W-off=%s  %s" % (sh, ln, c["id"], r0, r1, "discriminates W" if r1 != r0 else "<-- does NOT discriminate W"))
    if r1 == r0:
        nd.append(c)

def anchor_txid(ch):
    for t, tx in ch["txs"].items():
        for o in tx.get("outputs", {}).values():
            d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
            if d and d[0] == 0x01:
                return t

CID = "d25m-i-iss-anchor-bad-witness-w-refuse"
c = C.get_cases(root, [CID])[CID][2]
ch = c["inputs"]["chain"]; a = anchor_txid(ch); inp = ch["txs"][a]["inputs"][0]
pt = ch["txs"].get(inp["prev_txid"])
spk = pt["outputs"][str(inp["prev_vout"])]["script_pubkey_hex"] if pt else inp.get("prevout_script_pubkey_hex")
print("%s: 0x01 anchor %s.. input spends %s..:%d (spk %s), witness=%s" % (CID, a[:10], inp["prev_txid"][:10], inp["prev_vout"], spk, inp.get("witness")))
link = next(t for t, tx in ch["txs"].items() if t.startswith("13ba8c1099"))
iso = copy.deepcopy(c)
iso["inputs"]["chain"]["txs"][a]["inputs"] = [{"prev_txid": link, "prev_vout": 1, "script_sig_hex": "", "witness": []}]
r_iso, r_iso_off = run(iso), run(iso, True)
print("isolated twin (anchor input -> linkage output %s..:1, empty witness): ref=%s  W-off=%s" % (link[:10], r_iso, r_iso_off))
ok = any(x["id"] == CID for x in nd) and r_iso == ("REFUSE", "CHAIN_TX_CONSTRUCTION") and r_iso_off[0] == "ADMIT"
C.result(ok, "%s refuses CHAIN_TX_CONSTRUCTION even with Witness Profile W disabled (anchor does not spend (seal_txid, seal_vout+1)); "
             "a one-change isolated twin discriminates W" % CID)
