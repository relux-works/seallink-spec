#!/usr/bin/env python3
"""PoC (sub-audit A, re-verified by the lead auditor): prev_checkpoint_id / C_i preimage. vectors/RUNNERS.md:172 ("`object_id(payload)` `prev_checkpoint_id`/`C_i`"),
RUNNERS.md:16,209 ("checkpoint_object_ids") and spec/SPEC-00-architecture.md:100 ("prev_checkpoint_id/C_i on
object_id(payload)") vs SPEC-05:158-160 (checkpoint_state_id = SHA256(JCS(payload minus "prev_log_outpoint"))).
Golden vectors follow SPEC-05 only; the RUNNERS/SPEC-00 formula flips ADMIT<->REFUSE. stdlib only."""
import hashlib, json, struct, sys
ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[2])
sha = lambda b: hashlib.sha256(b).digest()
def H(tag, m): t = sha(tag.encode()); return sha(t + t + m)
def jcs(v):
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    return json.dumps(v, ensure_ascii=False)
object_id = lambda p: sha(jcs(p).encode()).hex()                                          # RUNNERS.md / SPEC-00
state_id = lambda p: object_id({k: v for k, v in p.items() if k != "prev_log_outpoint"})  # SPEC-05 §6
C = lambda seq, idhex: H("seallink-log-ckpt-leaf/1", struct.pack(">Q", seq) + bytes.fromhex(idhex))
M = lambda l, r: H("seallink-log-ckpt-node/1", l + r)
def append(peaks, n, c):  # SPEC-05 append_rfc9162_leaf + fold_right
    peaks = list(peaks)
    while n & 1: c = M(peaks.pop(), c); n >>= 1
    acc = c
    for p in reversed(peaks): acc = M(p, acc)
    return acc.hex()
cases = {c["id"]: c for c in json.load(open(f"{ROOT}/vectors/security-conformance.json"))["cases"]}
# (1) log_checkpoint seq=2 ADMIT: prev_checkpoint_id and checkpoints_root (= C_0)
i = cases["d11-0x14-checkpoint-seq2-chained-admit"]["inputs"]; prev, cur = i["prev_checkpoint"]["payload"], i["checkpoint"]["payload"]
print("[ADMIT] vector prev_checkpoint_id =", cur["prev_checkpoint_id"])
print("        SPEC-05 state_id(prev)    =", state_id(prev))
print("        RUNNERS object_id(prev)   =", object_id(prev))
print("        vector checkpoints_root   =", cur["checkpoints_root"])
print("        SPEC-05 C_0 / RUNNERS C_0 =", C(1, state_id(prev)).hex(), "/", C(1, object_id(prev)).hex())
# (2) log_fraud Mode 4 honest seq=4 (expected REFUSE CHAIN_FRAME_INVALID = "not fraud")
c = cases["d11-fraud-mode4-seq4-honest-not-fraud-refuse"]; f = c["inputs"]["fraud"]
p, n = f["cp_prev"]["payload"], f["cp_next"]["payload"]; pk = [bytes.fromhex(x) for x in f["peaks"]]
for name, idf in (("SPEC-05", state_id), ("RUNNERS", object_id)):
    got = append(pk, n["seq"] - 2, C(n["seq"] - 1, idf(p)))
    print(f"[{c['expected_verdict']} {c['expected_refusal']}] {name} append(peaks,C_2) == cp_next.checkpoints_root ?",
          got == n["checkpoints_root"], "-> fraud" if got != n["checkpoints_root"] else "-> honest")

_vec_ok = cur["prev_checkpoint_id"] == state_id(prev) != object_id(prev)
_spec_honest = append(pk, n["seq"] - 2, C(n["seq"] - 1, state_id(p))) == n["checkpoints_root"]
_runners_honest = append(pk, n["seq"] - 2, C(n["seq"] - 1, object_id(p))) == n["checkpoints_root"]
if _vec_ok and _spec_honest and not _runners_honest:
    print("\nCONFIRMED: RUNNERS.md:172 / SPEC-00:100 formula contradicts SPEC-05 and the vectors; it turns an honest log into proven Mode-4 fraud.")
    sys.exit(1)
print("not reproduced")
