#!/usr/bin/env python3
"""D-02: d25m-f-pred-cold-tea-lrh-mismatch-refuse (shard 02) - the D25-FIX-05/C-02 vector for "cold predecessor_chain
whose root height disagrees with TEA.log_root_height" - is not isolated: it refuses because predecessor_chain carries a
trailing hop BEYOND the pinned TrustedEpochAnchor (SPEC-05:157 strict stop-at-TEA, "rejecting trailing unused hops"),
whatever TEA.log_root_height says. Single-field probes through the reference (execution oracle only):
  * TEA.log_root_height in {749001 (as shipped), 749000 (= proven L0 seq==1 height), 1, 749999}  -> always REFUSE
  * drop the trailing L0 hop predecessor_chain[1]                                       -> ADMIT for 749001 AND 749000
So no implementation needs any log_root_height cross-check to pass the vector, and with the trailing hop removed the
'wrong' TEA.log_root_height is admitted (consistent with :156 "whenever encountered directly", since stop-at-TEA never
encounters L0): the named condition is not reachable on this path.
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402

CID = "d25m-f-pred-cold-tea-lrh-mismatch-refuse"
sh, ln, c = C.get_cases(root, [CID])[CID]
inp = c["inputs"]; tea = inp["trusted_epoch_anchor"]; pc = inp["predecessor_chain"]
print("%s:%d %s expected %s/%s" % (sh, ln, CID, c["expected_verdict"], c["expected_refusal"]))
print("  note:", c["note"])
print("  TEA: log_id=%s.. seq=%s terminal=%s root_log_id=%s.. log_root_height=%s checkpoint_txid=%s.." % (
    tea["log_id"][:8], tea["seq"], tea["terminal"], tea["root_log_id"][:8], tea["log_root_height"], tea["checkpoint_txid"][:8]))
for i, h in enumerate(pc):
    p = h["checkpoint"]["payload"]; t = inp["chain"]["txs"].get(h["checkpoint_txid"], {})
    print("  predecessor_chain[%d]: log_id=%s.. seq=%s terminal=%s txid=%s.. confirmed_height=%s%s" % (
        i, p["log_id"][:8], p["seq"], p["terminal"], h["checkpoint_txid"][:8], t.get("confirmed_height"),
        "   <- matches TEA (stop here)" if h["checkpoint_txid"] == tea["checkpoint_txid"] else "   <- trailing hop past the TEA"))
rows = []
for drop in (None, 1):
    for v in (749001, 749000, 1, 749999):
        c2 = copy.deepcopy(c); c2["inputs"]["trusted_epoch_anchor"]["log_root_height"] = v
        if drop is not None:
            del c2["inputs"]["predecessor_chain"][drop]
        r = B.execute_security_case(c2); rows.append((drop, v, r))
        print("  predecessor_chain %-22s TEA.log_root_height=%-7d -> %s" % ("as shipped" if drop is None else "without [1] (L0 hop)", v, r))
shipped = [r for d, v, r in rows if d is None]
dropped = {v: r for d, v, r in rows if d == 1}
ok = all(r == ("REFUSE", "CHAIN_FRAME_INVALID") for r in shipped) and dropped[749001][0] == "ADMIT" and dropped[749000][0] == "ADMIT"
C.result(ok, "refusal is independent of TEA.log_root_height (4/4 values refuse) and disappears when the trailing post-TEA hop "
             "is removed (ADMIT with the mismatching 749001 too): the vector tests stop-at-TEA, not the named lrh cross-check")
