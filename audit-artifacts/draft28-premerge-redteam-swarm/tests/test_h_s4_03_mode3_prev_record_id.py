"""H-S4-03 — Badge I, tier-2: Mode 3 convicts a non-adjacent (delta >= 2) state_seq+1 successor on prev_record_id.

Statement. SPEC-05 §6 Mode 3, included-slot branch (3c), states that a broken
`prev_record_id` is a `LOG_COMPROMISED` trigger only "at `delta == 1`", and that
"at `delta >= 2`" any `rec_a.state_seq + 1 <= rec_b.state_seq <= rec_a.state_seq + delta`
with a validly signed `rec_b` "is **valid**" (i.e. the fraud proof is not established
and `verify_log_fraud` refuses non-closing `CHAIN_FRAME_INVALID`). SPEC-05 §6(3)
(state records) separately says that whenever the immediate predecessor is
verified alongside the successor, `prev_record_id` MUST equal its content
address. For delta == 2 with `rec_b.state_seq == rec_a.state_seq + 1` and a
wrong `prev_record_id`, the two rules give different outcomes. The reference
follows the state-record rule (`_supersedes_log_record` checks `prev_record_id`
whenever `seq == prior_seq + 1`, independent of delta) and records a durable
`LOG_COMPROMISED` log closure (ADMIT of the fraud proof), an outcome (3c) says
must not occur. No published vector pins delta >= 2 with a broken
`prev_record_id` (the published 3c vector is adjacent, delta == 1).

Rulebook citations:
- spec/SPEC-05-contracts-and-credentials.md:237 — (3c) "at `delta == 1`: ... OR `rec_b.prev_record_id != content_addr(rec_a)`; at `delta >= 2`: ... is **valid**!"
- spec/SPEC-05-contracts-and-credentials.md:218 — "When the immediate predecessor is verified alongside the successor, the two identifiers MUST match"
Code citations:
- tools/seallink_verifier.py:14840-14843 (`_supersedes_log_record`: prev_record_id compared whenever seq == prior_seq + 1)
- tools/seallink_verifier.py:15687-15700 (Mode 3 included-slot: `broken_link` OR `over_jump_inc` -> conviction, no delta gate on broken_link)

Inputs: deep copy of the published lawful delta=2 vector
`d11-fraud-mode3-lawful-revoke1-reinstate2-revoke3-not-fraud-refuse` (cp_a = seq 3
with rev(1); cp_b = seq 5), with cp_b re-committed (same issuer role key,
deterministic builder label "d11:nlog1-role") to a state_seq-2 reinstatement:
DEMONSTRATION uses the published broken-prev reinstatement (from
`d11-fraud-mode3c-adjacent-broken-prev-record-id-admit`); CONTROL uses its honest
twin (prev_record_id = content_addr(rec_a), re-signed with the same key), which is
byte-identical to the vector's own reinstate(2) record.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC = "spec/SPEC-05-contracts-and-credentials.md"
h.assert_text(SPEC, 237, "at `delta == 1`: `rec_b.state_seq != rec_a.state_seq + 1` OR `rec_b.prev_record_id != content_addr(rec_a)`")
h.assert_text(SPEC, 237, "at `delta >= 2`: **`rec_b.state_seq > rec_a.state_seq + delta`** (while any `rec_a.state_seq + 1 <= rec_b.state_seq <= rec_a.state_seq + delta` with validly signed `rec_b` is **valid**!)")
h.assert_text(SPEC, 218, "When the immediate predecessor is verified alongside the successor, the two identifiers MUST match")

ROLE_SK = sl.deterministic_privkey("d11:nlog1-role")

base = h.find_case("d11-fraud-mode3-lawful-revoke1-reinstate2-revoke3-not-fraud-refuse")
bf = base["inputs"]["fraud"]
rec_a = bf["rec_a"]
dk = rec_a["payload"]["denial_key"]
cp_a_seq = bf["cp_a"]["payload"]["seq"]
cp_b_seq = bf["cp_b"]["payload"]["seq"]
h.check(base["expected_verdict"] == "REFUSE" and h.run_case(copy.deepcopy(base)) == ("REFUSE", "CHAIN_FRAME_INVALID"),
        "BASELINE", "published lawful delta=2 vector reproduces CHAIN_FRAME_INVALID")
h.check(bf["cp_a"]["payload"]["log_id"] == bf["cp_b"]["payload"]["log_id"] and cp_b_seq - cp_a_seq == 2,
        "SETUP", f"same epoch, delta = {cp_b_seq} - {cp_a_seq} = 2")
h.check(bf["cp_b"]["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(ROLE_SK)], "SETUP", "cp_b signer is d11:nlog1-role")

bad = h.find_case("d11-fraud-mode3c-adjacent-broken-prev-record-id-admit")["inputs"]["fraud"]["rec_b"]
# Honest twin: the same reinstatement with prev_record_id = content_addr(rec_a), re-signed by the same role key.
good = sl.sign_envelope(dict(bad["payload"], prev_record_id=sl.content_addr(rec_a)), [ROLE_SK])
h.check(sl.content_addr(good) == bf["rec_b"]["payload"]["prev_record_id"], "SETUP",
        "honest twin is byte-identical to the vector's own reinstate(2) (its content address is rev(3).prev_record_id)")
h.check(bad["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(ROLE_SK)], "SETUP", "published broken-prev rec_b is signed by the same role key")
for rec in (bad, good):
    p = rec["payload"]
    assert p["denial_key"] == dk and p["log_id"] == rec_a["payload"]["log_id"]
    assert p["type"] == "seallink-log-reinstatement/1" and p["state_seq"] == rec_a["payload"]["state_seq"] + 1
h.check(bad["payload"]["prev_record_id"] != sl.content_addr(rec_a), "SETUP", "bad rec_b: state_seq = rec_a+1, prev_record_id != content_addr(rec_a)")
h.check(good["payload"]["prev_record_id"] == sl.content_addr(rec_a), "SETUP", "good rec_b: state_seq = rec_a+1, prev_record_id == content_addr(rec_a)")


def with_rec_b(rec):
    case = copy.deepcopy(base)
    f = case["inputs"]["fraud"]
    ch = case["inputs"]["chain"]
    ca = sl.content_addr(rec)
    kv = {dk: ca}
    batch_root, _ = sl.build_log_batch_root([sl.log_entry_digest(0x03, ca)])
    cp_b_p = dict(f["cp_b"]["payload"], denials_root=sl.smt_root(kv), batch_root=batch_root)
    cp_b_env = sl.sign_envelope(cp_b_p, [ROLE_SK])
    # The published chain is normalized: the 0x14 frame lives in outputs["0"] (RUNNERS §2.3).
    ch["txs"][f["cp_b_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp_b_env)).hex()
    f["cp_b"] = cp_b_env
    f["rec_b"] = rec
    f["smt_proof_b"] = sl.smt_prove(kv, dk)
    return case


demo = h.run_case(with_rec_b(bad))
h.check(demo == ("ADMIT", None), "DEMONSTRATION",
        f"delta=2, rec_b.state_seq=rec_a+1 with wrong prev_record_id -> reference convicts LOG_COMPROMISED {demo}; "
        "SPEC-05:237 (3c) declares this rec_b valid at delta >= 2 (expected REFUSE CHAIN_FRAME_INVALID)")

ctrl = h.run_case(with_rec_b(good))
h.check(ctrl == ("REFUSE", "CHAIN_FRAME_INVALID"), "CONTROL",
        f"same delta=2 input with matching prev_record_id is lawful -> {ctrl}")

h.done("H-S4-03")
