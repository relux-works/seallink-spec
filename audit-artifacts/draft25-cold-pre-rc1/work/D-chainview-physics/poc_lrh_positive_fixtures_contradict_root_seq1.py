#!/usr/bin/env python3
"""D-01: canonical POSITIVE log fixtures persist a log_root_height that contradicts the confirmed root L_0 seq==1 0x14
checkpoint transaction present in their own ChainView (draft.24 BLK-2 class, new instances not caught by D25-FIX-05).

Text: SPEC-05:105 log_root_height is "defined strictly and uniquely as h_cp1, the confirmed block height of the root log
L_0's seq == 1 0x14 checkpoint transaction"; SPEC-05:189 log-head log_root_height is "cross-checked against confirmed root
seq == 1, TrustedEpochAnchor.log_root_height, and lineage ancestors whenever prev_head is non-orphaned - failing closed
CHAIN_FRAME_INVALID on conflict (D25-FIX-05)"; SPEC-05:198 honest same-seq RBF "preserving ... log_root_height".
Physical h_cp1 is derived clean-room: the confirmed 0x14 tx that spends the log's genesis_seal_outpoint (taken from the
checkpoint payloads in the case) - by SPEC-05 the seq==1 checkpoint spends genesis_seal_outpoint.
The reference (tools/build_security_suite.execute_security_case) is used only as an execution oracle to show that it never
reads the persisted value on these paths (lrh = declared / physical / 1 give the same verdict).
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402

IDS = ["d19-dec1a-log-seq-4096-admit", "d19-mc5-pred-hop-seq4096-admit", "d19-mc5-fraud-m4b-seq4096-to-4097-admit",
       "d19-fix02-honest-same-seq-rbf-preserves-peaks-admit", "d16-h02-honest-rbf-same-checkpoint-state-id-admit",
       "d17-mut-log-reorg-same-state-id-admit"]


def is14(tx):
    for o in (tx.get("outputs") or {}).values():
        try:
            d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
        except ValueError:
            d = None
        if d and d[0] == 0x14:
            return True
    return False


def gso_of(case):
    out = {}
    def w(o):
        if isinstance(o, dict):
            pl = o.get("payload")
            if isinstance(pl, dict) and pl.get("type") == "seallink-log-checkpoint/1" and "predecessor_log_id" not in pl:
                g = pl["genesis_seal_outpoint"]; out[pl["log_id"]] = (g["txid"], g["vout"])
            for v in o.values():
                w(v)
        elif isinstance(o, list):
            for v in o:
                w(v)
    w(case["inputs"])
    return out


def heads(case):
    j = case["inputs"].get("journal") or {}
    for i, e in enumerate(j.get("initial_entries") or []):
        if e.get("kind") == "log-head":
            yield ("initial_entries[%d]" % i, e["body"], e["body"].get("log_id"))
    for lid, b in (j.get("log_heads") or {}).items():
        yield ("log_heads[%s..]" % lid[:8], b, lid)


cs = C.get_cases(root, IDS)
bad_nonorph = 0; bad = 0
for cid in IDS:
    sh, ln, c = cs[cid]
    ch = c["inputs"]["chain"]; txs = ch["txs"]; gso = gso_of(c)
    for where, body, lid in heads(c):
        g = gso.get(lid)
        if g is None:
            continue
        h_cp1 = sorted(t["confirmed_height"] for t in txs.values() if is14(t) and isinstance(t.get("confirmed_height"), int)
                       and any((i.get("prev_txid"), i.get("prev_vout")) == g for i in t.get("inputs") or []))
        lrh = body.get("log_root_height")
        orphan = body.get("checkpoint_txid") not in txs
        root_head_selfconf = body.get("max_seq") == 1 and not body.get("predecessor_log_id") and body.get("confirmed_height") != lrh
        if not h_cp1 or (lrh in h_cp1 and not root_head_selfconf):
            continue
        res = {}
        for v in (lrh, h_cp1[0], 1):
            c2 = copy.deepcopy(c)
            tgt = c2["inputs"]["journal"]["initial_entries"][int(where[16:-1])]["body"] if where.startswith("initial") else c2["inputs"]["journal"]["log_heads"][lid]
            tgt["log_root_height"] = v
            res[v] = B.execute_security_case(c2)
        bad += 1; bad_nonorph += (not orphan)
        print("%s:%d %s [%s] %s: persisted log_root_height=%s, max_seq=%s, head confirmed_height=%s, head tx %s; "
              "confirmed 0x14 spend of genesis seal %s:%d (root seq==1) at %s%s" % (
                  sh, ln, cid, c["expected_verdict"], where, lrh, body.get("max_seq"), body.get("confirmed_height"),
                  "ORPHANED/replaced" if orphan else "on active chain (non-orphaned)", g[0][:10], g[1], h_cp1,
                  "; root seq-1 head with confirmed_height != log_root_height" if root_head_selfconf else ""))
        print("      reference verdict with log_root_height = declared/physical/1: %s" % [res[k] for k in (lrh, h_cp1[0], 1)])
# (b) what the reference PERSISTS as the new head's log_root_height (SPEC-05:198 says honest RBF "preserv[es] ... log_root_height")
SV = B.sv
orig = SV.Tier1Verifier.verify_log_checkpoint
cap = {}
def wrapped(self, *a, **k):
    cap["j"] = k.get("journal")
    return orig(self, *a, **k)
SV.Tier1Verifier.verify_log_checkpoint = wrapped
try:
    for cid in IDS:
        sh, ln, c = cs[cid]
        if c["runner"] != "log_checkpoint":
            continue
        cap.clear()
        r = B.execute_security_case(copy.deepcopy(c))
        lid = c["inputs"]["checkpoint"]["payload"]["log_id"]
        before = next((b.get("log_root_height") for w, b, l in heads(c) if l == lid), None)
        h = ((cap.get("j").log_heads.get(lid) if cap.get("j") is not None else None) or {})
        print("  %-55s %s: persisted head log_root_height before=%s after=%s (head seq %s)" % (cid, r, before, h.get("log_root_height"), h.get("max_seq")))
finally:
    SV.Tier1Verifier.verify_log_checkpoint = orig
print("anchors: SPEC-05:105 (definition), :189 (cross-check 'whenever prev_head is non-orphaned'), :198 (RBF preserves lrh)")
C.result(bad_nonorph > 0, "%d positive log-head declarations contradict the confirmed root seq-1 tx in their own ChainView "
         "(%d on a non-orphaned head, where SPEC-05:189 mandates the cross-check); the reference ADMITs with any value" % (bad, bad_nonorph))
