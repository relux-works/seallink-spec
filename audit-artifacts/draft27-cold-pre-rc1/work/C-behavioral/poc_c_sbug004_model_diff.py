"""C-SBUG004 (verification, expected REFUTED = no discrepancy): randomized differential test of the draft.27
statement-head rules as written in SPEC-03:102 against the reference verify_statement + FencedJournal.

Prose model (SPEC-03:102, D27-FIX-03 / SBUG-004), per (issuer, registration, scope_key):
  device: refuse MANIFEST_ROLLBACK iff seq < max(prev_dev, prev_role) or (seq == that max and latest_sid != sid)
  role:   if prev_role exists: refuse iff seq < prev_role.seq or (seq == prev_role.seq and latest_sid != sid)
  write-skip iff prev_own (same signer_class) == (seq, sid); otherwise write -> heads[class] = latest = (seq, sid)
Random sequences over {role, device} x seq {4,5,6} x body {a,b,c}, with interleaved replay-restarts.
Also checks journal-level append re-validation agrees (no unexpected JOURNAL_*/rollback on write) and that no
sequence ever lets a statement at seq < max committed seq of the OTHER class be admitted for device signers.
CONFIRMED iff any divergence between model and reference is found.
"""
import copy
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

row = C.load_case("d27-sbug004-role-then-device-same-seq-persists-device-head", 3)
st_role, st_dev = row["inputs"]["steps"][0], row["inputs"]["steps"][1]
chain_raw = st_role["chain"]
tmpl = copy.deepcopy(st_role["statement"]["payload"])
k_role = rm._base_invocation_fixture()["_keys"]["alice_gr"]
k_dev = rm._kp("d27-sbug004-dev")
assert st_role["statement"]["signatures"]["policy"]["pks"] == [k_role["xonly"]]
assert st_dev["statement"]["signatures"]["policy"]["pks"] == [k_dev["xonly"]]
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)


def mk(cls, seq, body):
    p = dict(copy.deepcopy(tmpl), seq=seq, body_sha256=sl.sha256(f"c-sbug004-{body}".encode()).hex())
    env = sl.sign_envelope(p, [(k_role if cls == "role" else k_dev)["sk"]])
    return env, sl.object_id(p)


envs = {(c, s, b): mk(c, s, b) for c in ("role", "device") for s in (4, 5, 6) for b in "abc"}


def ref_step(j, cls, seq, body):
    env, _ = envs[(cls, seq, body)]
    kw = {}
    if cls == "device":
        kw = dict(device_proof=st_dev["device_proof"], owner_manifest=st_dev["owner_manifest"], trust_root_pin=st_dev["trust_root_pin"])
    n_sh = sum(1 for e in j.entries if e["kind"] == "statement-head")
    r = v.verify_statement(env, sv.ChainView(copy.deepcopy(chain_raw)), journal=j, **kw)
    wrote = sum(1 for e in j.entries if e["kind"] == "statement-head") - n_sh
    return (r.verdict, r.refusal_code), wrote


def model_step(m, cls, seq, sid):
    pr, pd, lat = m.get("role"), m.get("device"), m.get("latest")
    lsid = lat[1] if lat else None
    if cls == "device":
        floor = max(pd[0] if pd else 0, pr[0] if pr else 0)
        if seq < floor or (seq == floor and lsid != sid):
            return ("REFUSE", "MANIFEST_ROLLBACK"), 0
    elif pr is not None and (seq < pr[0] or (seq == pr[0] and lsid != sid)):
        return ("REFUSE", "MANIFEST_ROLLBACK"), 0
    own = m.get(cls)
    if own is not None and own == (seq, sid):
        return ("ADMIT", None), 0
    m[cls] = (seq, sid)
    m["latest"] = (seq, sid)
    return ("ADMIT", None), 1


def replay(j):
    j2 = sv.FencedJournal.replay_persisted_entries(j.journal_id, copy.deepcopy(j.entries), chain_scope=j.chain_scope, receipt_store=copy.deepcopy(j.receipt_store), witness_pos=j.witness_pos, witness_commitment=j.witness_commitment, write_token_active=True)
    assert j2.check_continuity() is None, j2.check_continuity()
    return j2


rng = random.Random(int(os.environ.get("C_SEED", "27")))
N = int(os.environ.get("C_N", "120"))
div = []
steps = 0
for it in range(N):
    j = sv.FencedJournal(sl.sha256(f"c-sbug004-j{it}".encode()).hex(), chain_scope=("main", rm.GENESIS_MAIN))
    m: dict = {}
    seq_log = []
    for k in range(rng.randint(3, 7)):
        if k and rng.random() < 0.2:
            j = replay(j)
            seq_log.append("restart")
        cls, seq, body = rng.choice(("role", "device")), rng.choice((4, 5, 6)), rng.choice("abc")
        sid = envs[(cls, seq, body)][1]
        got = ref_step(j, cls, seq, body)
        exp = model_step(m, cls, seq, sid)
        steps += 1
        seq_log.append((cls, seq, body, got))
        if got != exp:
            div.append((it, seq_log, exp))
            break
print(f"sequences={N} steps={steps} divergences={len(div)}")
for d in div[:5]:
    print("DIVERGENCE", d)
C.result(bool(div), "model == reference on every step" if not div else "")
