#!/usr/bin/env python3
"""D-02: the D24-FIX-10 / F-05 regression vector d24-fix10-b05-tier2-forged-block-header-hex-refuse does not discriminate
the fix. PROFILE-artifact-v1 §3 (D24-FIX-10) now requires updates[i].block_header_hex == headers[H].header_hex and
reverse(SHA256d(block_header_hex)) == block_hash. The F-05 vulnerable verifier (R23-3 F-05: real PoW on headers[],
block_hash == headers[H] hash, Merkle inclusion checked against block_header_hex[36:68], NO header binding) must be
caught by the vector. This PoC shows: (1) in the vector the forged header's Merkle root does NOT commit to the presented
tx/coinbase branches, so the vulnerable predicate refuses it anyway (Merkle mismatch); (2) a forged header that keeps the
presented Merkle root (the F-05 shape) is ADMITTED by the vulnerable predicate and refused by the D24-FIX-10 text rule;
(3) none of the 128 tier2 negatives has that shape (block_header_hex unbound but Merkle-consistent)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def vulnerable(page):
    """F-05 vulnerable acceptance predicate (no block_header_hex binding)."""
    hdr = {h["height"]: bytes.fromhex(h["header_hex"]) for h in page["headers"]}
    for u in page["updates"]:
        H = u["block_height"]
        if H not in hdr or P.header_hash(hdr[H]) != u["block_hash"]: return False
        bh = bytes.fromhex(u["block_header_hex"]); root = bh[36:68][::-1].hex()
        tx = P.parse_tx(bytes.fromhex(u["tx_hex"])); cb = P.parse_tx(bytes.fromhex(u["coinbase_tx_hex"]))
        if P.merkle_fold(tx["txid"], u["txid_branch"], u["tx_index"]) != root: return False
        if P.merkle_fold(cb["txid"], u["coinbase_merkle_branch"], 0) != root: return False
    return True

def text_rule(page):
    hdr = {h["height"]: h["header_hex"] for h in page["headers"]}
    return all(u["block_header_hex"] == hdr.get(u["block_height"]) and P.header_hash(bytes.fromhex(u["block_header_hex"])) == u["block_hash"] for u in page["updates"])

def main():
    cases = security_cases()
    t2 = [c for c in cases if c["runner"] == "tier2_name_history"]
    v = next(c for c in t2 if c["id"] == "d24-fix10-b05-tier2-forged-block-header-hex-refuse")
    page = v["inputs"]["page"]; u = page["updates"][0]
    tx = P.parse_tx(bytes.fromhex(u["tx_hex"]))
    fold = P.merkle_fold(tx["txid"], u["txid_branch"], u["tx_index"])
    forged_root = bytes.fromhex(u["block_header_hex"])[36:68][::-1].hex()
    print("vector:", v["id"], v["expected_verdict"], v["expected_refusal"])
    print("  txid-branch fold =", fold[:16], " forged header merkle root =", forged_root[:16], " equal:", fold == forged_root)
    vul_vec = vulnerable(page); print("  F-05-vulnerable predicate on the vector -> %s" % ("ADMIT" if vul_vec else "REFUSE (Merkle mismatch)"))
    # F-05-shaped forgery of the same page: keep the presented merkle root, change nonce -> hash != block_hash
    real = bytes.fromhex([h for h in page["headers"] if h["height"] == u["block_height"]][0]["header_hex"])
    forged = real[:76] + (int.from_bytes(real[76:80], "little") ^ 0x5a5a5a5a).to_bytes(4, "little")
    p2 = json.loads(json.dumps(page)); p2["updates"][0]["block_header_hex"] = forged.hex()
    print("  F-05-shaped variant: vulnerable -> %s, D24-FIX-10 text rule -> %s" % ("ADMIT" if vulnerable(p2) else "REFUSE", "pass" if text_rule(p2) else "REFUSE"))
    # any negative in the suite with the F-05 shape?
    shaped = [c["id"] for c in t2 if c["expected_verdict"] == "REFUSE" and isinstance(c["inputs"].get("page"), dict)
              and c["inputs"]["page"].get("updates") and not text_rule(c["inputs"]["page"]) and vulnerable(c["inputs"]["page"])]
    print("  tier2 negatives with unbound-but-Merkle-consistent block_header_hex (would catch F-05):", shaped)
    print("  anchors: PROFILE-artifact-v1.md:%s" % line_of("profiles/PROFILE-artifact-v1.md", "updates[i].block_header_hex` MUST equal"))
    ok = (not vul_vec) and vulnerable(p2) and not text_rule(p2) and not shaped
    finish(ok, "d24-fix10-b05 is refused even by the F-05-vulnerable predicate (its forged header does not commit to the presented proof), "
               "while an F-05-shaped forgery is admitted by that predicate; 0 of %d tier2 negatives discriminate the D24-FIX-10 header binding"
               % sum(1 for c in t2 if c["expected_verdict"] == "REFUSE"))

guard(main)
