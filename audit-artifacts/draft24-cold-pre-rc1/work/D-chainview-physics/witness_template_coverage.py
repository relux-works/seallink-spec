#!/usr/bin/env python3
"""Coverage of P2WSH witness-script templates (SPEC-02 §3.1) in bound inputs of positive vs negative snapshots."""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P
snaps, meta = L.load_all(os.getcwd())
def template(ws):
    ops = P.parse_ops(ws)
    codes = [o for o, d in ops]
    if P.OP_IF in codes:
        if P.OP_CSV in codes: return "guardian_slot_pending"
        if codes.count(P.OP_CHECKMULTISIG) + codes.count(P.OP_CHECKSIG) >= 2:
            # either_of_2 BranchKeySpec / arbiter_or_both / single_use
            if codes[1] == 0x52 and codes.count(P.OP_CHECKMULTISIG) >= 1 and ops[2][1] is not None and ops[3][1] is not None and codes[4] == 0x52:
                return "arbiter_or_both"
            if codes.count(P.OP_CHECKSIG) == 2 and P.OP_CHECKMULTISIG not in codes: return "single_use_1_of_2"
            return "either_of_2(BranchKeySpec)"
    if P.OP_CHECKMULTISIGVERIFY in codes or P.OP_CHECKSIGVERIFY in codes:
        return "both_of_2(BranchKeySpec)"
    if codes and codes[-1] == P.OP_CHECKMULTISIG:
        m = codes[0] - 0x50; n = codes[-2] - 0x50
        if n == 2 and m == 1: return "either_of_2/multisig 1-of-2"
        if n == 2 and m == 2: return "both_of_2/multisig 2-of-2"
        return "multisig %d-of-%d" % (m, n)
    if codes == [0x21, P.OP_CHECKSIG] or (len(codes) == 2 and codes[-1] == P.OP_CHECKSIG): return "pk_checksig"
    return "other"
cov = collections.Counter()
for s in snaps:
    if s.scope == "schema-negative": continue
    txs = s.chain.get("txs") or {}
    for txid, tx in txs.items():
        for inp in tx.get("inputs") or []:
            w = inp.get("witness")
            if not w: continue
            pt = txs.get(inp.get("prev_txid"))
            spk = None
            if pt:
                o = (pt.get("outputs") or {}).get(str(inp.get("prev_vout")))
                if o: spk = o.get("script_pubkey_hex")
            if spk is None: spk = inp.get("prevout_script_pubkey_hex")
            if not spk: continue
            tr = P.trailing_spk(bytes.fromhex(spk))
            if not P.is_p2wsh(tr): continue
            ws = bytes.fromhex(w[-1])
            try: t = template(ws)
            except Exception: t = "unparseable"
            bound = P.sha256(ws) == tr[2:34]
            scope = "exempt" if s.exempt else ("positive" if s.scope in ("positive", "uncertain") else "negative")
            cov[(t, scope, "bound" if bound else "UNBOUND")] += 1
for k, v in sorted(cov.items()): print("%6d  %-32s %-9s %s" % (v, *k))
