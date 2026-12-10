#!/usr/bin/env python3
"""Re-check of draft.24 D-03 (same-block 0x0b at h_intro) against the draft.25 regression pair
d25-d03-0x0b-same-block-at-h-intro-refuse / d25-d03-0x0b-prior-block-at-h-intro-minus1-admit (shard 02).
Single semantic probe through the reference (execution oracle only): move the issuer's 0x0b(notary) update by exactly one
block (confirmed_height + block_hash + block_time on both the lineage update and the materialized tx; the moved
same-block row also drops its expect_zero_closures harness assertion) and check that the
verdict flips, i.e. the pair is isolated on the `inclusion_height < h_intro` boundary (SPEC-05:218).
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402

def move_0x0b(case, new_h, donor):
    """donor = the sibling row, used for the active block hash / MTP at new_h when the row's sparse blocks map lacks it."""
    c = copy.deepcopy(case); ch = c["inputs"]["chain"]; dch = donor["inputs"]["chain"]
    cand = [k for k, h in ch["blocks"].items() if h == new_h] or [k for k, h in dch["blocks"].items() if h == new_h]
    bh = cand[0]
    ch["blocks"][bh] = new_h
    bt = (ch.get("block_times") or {}).get(str(new_h))
    if bt is None:
        bt = next((t.get("block_time") for t in dch["txs"].values() if t.get("confirmed_height") == new_h and "block_time" in t), None)
    for n, lin in ch["names"].items():
        for u in lin["updates"]:
            t = ch["txs"].get(u["txid"], {})
            spks = [o.get("script_pubkey_hex", "") for o in t.get("outputs", {}).values()]
            if any((lambda d: d and d[0] == 0x0b)(P.slnk_decode_outer(bytes.fromhex(s))) for s in spks if s.startswith("6a")):
                for obj in (u, t):
                    obj["confirmed_height"] = new_h; obj["block_hash"] = bh
                    if bt is not None and "block_time" in obj:
                        obj["block_time"] = bt
                return c, u["txid"]
    raise SystemExit("no 0x0b update")

N = "d25-d03-0x0b-same-block-at-h-intro-refuse"; A = "d25-d03-0x0b-prior-block-at-h-intro-minus1-admit"
cs = C.get_cases(root, [N, A])
n = cs[N][2]; a = cs[A][2]
r_n = B.execute_security_case(copy.deepcopy(n)); r_a = B.execute_security_case(copy.deepcopy(a))
n2, t1 = move_0x0b(n, 749997, a); a2, t2 = move_0x0b(a, 749998, n)
n2["inputs"].pop("expect_zero_closures", None)   # harness assertion of the same-block row (conviction expected after the move)
r_n2 = B.execute_security_case(n2); r_a2 = B.execute_security_case(a2)
print("%s (S2:%d): canonical %s/%s, reference %s; 0x0b %s moved 749998->749997 => %s" % (N, cs[N][1], n["expected_verdict"], n.get("expected_refusal"), r_n, t1[:10], r_n2))
print("%s (S2:%d): canonical %s, reference %s; 0x0b %s moved 749997->749998 => %s" % (A, cs[A][1], a["expected_verdict"], r_a, t2[:10], r_a2))
ok = r_n == ("REFUSE", "CHAIN_FRAME_INVALID") and r_n2[0] == "ADMIT" and r_a[0] == "ADMIT" and r_a2 == ("REFUSE", "CHAIN_FRAME_INVALID")
C.result(not ok, "D-03 still open: the pair does not flip on the one-block 0x0b move" if not ok else
         "D-03 fixed: one-block move of the 0x0b flips both rows (h_intro boundary isolated; '<=' would convict the same-block row)")
