#!/usr/bin/env python3
"""PoC (lead auditor, extends LOGS-02): a presenter-supplied `TrustedEpochAnchor` lets a log operator WIPE every
inherited revocation/denial through a dishonest handover, and bypasses both a durable `LOG_COMPROMISED` closure and a
verifier-pinned `expected_log_id` — and the published conformance suite forces implementations to honour such anchors.

Citations
  spec/SPEC-05-contracts-and-credentials.md:155   `TrustedEpochAnchor` is "an optional local policy input"
  spec/SPEC-05-contracts-and-credentials.md:158   verifiers "MUST pin expected_log_id (or TrustedEpochAnchor) in verifier policy"
  spec/SPEC-05-contracts-and-credentials.md:179   handover: `cp_1.denials_root == predecessor_terminal_denials_root` AND match the
                                                  verified terminal predecessor payload; "refusing LOG_COMPROMISED if any predecessor log_id is closed"
  tools/seallink_verifier.py:10072                `eff_anchor = trusted_epoch_anchor if ... else log_ctx.get("trusted_epoch_anchor")`  (presenter bundle)
  tools/seallink_verifier.py:8912-8913            anchor matches current log + no predecessor_chain -> `_authenticate_predecessor_chain` skipped,
                                                  `pred_term_dr` taken from the anchor itself
  schemas/runner-contract.schema.json  #/$defs/LogCtx ("proof context passed alongside log_tracked credentials, notary acts, and releases")
                                                  declares property `trusted_epoch_anchor`
  vectors/security-conformance.json    case `d19-mc5-sri-cross-handover-tea-admit` (runner notary_act, ADMIT) carries the anchor
                                                  inside `log_ctx`; removing it flips the reference to REFUSE CHAIN_FRAME_INVALID
  vectors/RUNNERS.md:185-187                      credential / notary_act / release runners have NO verifier-policy anchor input

Scenario B (new): notary log L1 ends with a non-empty SMT (one denial). The operator (or whoever holds its role + seal
keys) hands over to L2 whose signed seq-1 checkpoint declares `predecessor_terminal_denials_root = SMT_EMPTY_ROOT`.
A self-verifying cold verifier given `predecessor_chain` refuses. The same verifier ADMITs when the presenter instead
attaches a self-made anchor for L2 — stateless, with a journal, and even with `expected_log_id` pinned to L1.
Scenario A (LOGS-02 as reported): honest handover, verifier holds LOG_COMPROMISED on L1 -> presenter anchor ADMITs.
Exit 0 + CONFIRMED when A2/A3 and B1/B2/B3 admit while the self-verifying paths A1/B0 refuse, and the published
vector depends on the presenter anchor.
"""
import json
import sys, os, copy
def _find_repo():
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")
REPO = _find_repo()
if "--repo" in sys.argv:
    REPO = sys.argv[sys.argv.index("--repo") + 1]
sys.path.insert(0, os.path.join(REPO, "tools")); sys.dont_write_bytecode = True
import seallink_ref as sl, seallink_verifier as sv, build_refusal_matrix as rm, build_draft11_suite as d11
GEN = rm.GENESIS_MAIN; _h32 = d11._h32; _spk = d11._spk_hex

def build(drop_denials: bool):
    eco = d11._build_log_ecosystem("leadtea", role="notary", with_4_checkpoints=True)
    ho_term_p = copy.deepcopy(eco["cp3_env"]["payload"])
    ho_term_p["terminal"] = True
    ho_term_p.pop("next_log_policy", None); ho_term_p.pop("next_log_vout", None)
    ho_term_p["handover_next_policy"] = eco["seal_pol"]; ho_term_p["handover_next_vout"] = 1
    ho_term_env = sl.sign_envelope(ho_term_p, [eco["iss_role"]["sk"]]); ho_term_ca = sl.content_addr(ho_term_env)
    ch = copy.deepcopy(eco["chain_at_cp3"]); rm.sync_chain_tip(ch, height=750004)
    cp2_1_tx = _h32("leadtea-l2-cp1")
    ch["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, ho_term_ca).hex()
    ch["txs"][eco["cp3_tx"]]["outputs"] = {"1": {"script_pubkey_hex": _spk(eco["seal_pol"]), "spent_by_txid": cp2_1_tx}}
    gen2_op = {"txid": eco["cp3_tx"], "vout": 1}
    real_dr = ho_term_p["denials_root"]
    claimed_dr = sl.SMT_EMPTY_ROOT if drop_denials else real_dr
    l2 = sl.compute_log_id("main", GEN, "notary", eco["iss_name"], eco["iss_reg"], gen2_op,
                           predecessor_log_id=eco["log_id"], predecessor_terminal_denials_root=claimed_dr)
    art = {"digest": _h32("leadtea-art"), "scheme": "sha256"}; tid = sl.artifact_target_id(art)
    item_p = {"act_kind": "artifact-notarization", "attested_at": 1795219000,
              "details": {"artifact_identity": art, "claims": [{"claim_id": "seallink.org/x", "verdict": "pass"}], "kind": "artifact-notarization"},
              "genesis": GEN, "lifecycle": "log_tracked", "log_id": l2, "network": "main",
              "notary": eco["iss_role_pin"], "target_sha256": tid,
              "tip_hash": ch["tip_hash"], "tip_height": ch["tip_height"], "type": "seallink-notary/1"}
    item_env = sl.sign_envelope(item_p, [eco["iss_role"]["sk"]]); item_id = sl.object_id(item_p)
    dk = f"act:{item_id}|*"
    entry = sl.log_entry_digest(0x01, sl.content_addr(item_env))
    b_root, b_proofs = sl.build_log_batch_root([entry])
    cp2_1_p = {"batch_count": 1, "batch_root": b_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
               "cumulative_entries_count": 1, "denials_root": claimed_dr, "genesis": GEN,
               "genesis_seal_outpoint": gen2_op, "issuer": eco["iss_role_pin"], "log_id": l2, "network": "main",
               "next_log_policy": eco["seal_pol"], "next_log_vout": 1, "predecessor_log_id": eco["log_id"],
               "predecessor_terminal_denials_root": claimed_dr, "prev_log_outpoint": gen2_op,
               "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
    cp2_1_env = sl.sign_envelope(cp2_1_p, [eco["iss_role"]["sk"]]); cp2_1_ca = sl.content_addr(cp2_1_env)
    ch["txs"][cp2_1_tx] = {"block_hash": _h32("leadtea-blk-l2cp1"), "confirmed_height": 749999,
                           "inputs": [sv.make_segwit_input(eco["cp3_tx"], 1)],
                           "opreturn_hex": sl.encode_opreturn(0x14, cp2_1_ca).hex(),
                           "outputs": {"1": {"script_pubkey_hex": _spk(eco["seal_pol"])}}}
    pred_chain = [{"checkpoint": ho_term_env, "checkpoint_txid": eco["cp3_tx"]}]
    anchor = {"log_id": l2, "issuer_name": eco["iss_name"], "issuer_registration": eco["iss_reg"],
              "genesis_seal_outpoint": gen2_op, "checkpoint_state_id": sl.checkpoint_state_id(cp2_1_p),
              "checkpoint_txid": cp2_1_tx, "denials_root": claimed_dr,
              "predecessor_log_id": eco["log_id"], "predecessor_terminal_denials_root": claimed_dr}
    rm.normalize_chain_fixture(ch, wire_context={"checkpoint": cp2_1_env, "predecessor_chain": pred_chain,
                               "trusted_epoch_anchor": anchor, "notary": item_env, "head_checkpoint": ho_term_env},
                               upgrade_witness_w=True, strip_bare_opreturn=False)
    smt = sl.smt_prove({} if drop_denials else eco["kv3"], dk)
    return dict(eco=eco, ch=ch, item_env=item_env, cp=cp2_1_env, cp_tx=cp2_1_tx, bp=b_proofs[entry], smt=smt,
                pred_chain=pred_chain, anchor=anchor, l2=l2, real_dr=real_dr, claimed_dr=claimed_dr)

def J(eco, closed):
    ents = [{"kind": "closure", "body": {"cause": "LOG_COMPROMISED", "observed_at": 1795220000, "observed_height": 750000,
             "subject": {"log_id": eco["log_id"], "role": "notary", "subject_kind": "log"}}}] if closed else []
    return sv.FencedJournal.from_dict({"journal_id": _h32("leadtea-j"), "initial_entries": ents})

v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True)
def run(b, *, tea_in_ctx, pred, closed, expected_log_id=None, policy_tea=None, journal=True):
    lc = {"checkpoint": b["cp"], "checkpoint_txid": b["cp_tx"], "batch_proof": b["bp"], "smt_proof": b["smt"]}
    if pred: lc["predecessor_chain"] = copy.deepcopy(b["pred_chain"])
    if tea_in_ctx: lc["trusted_epoch_anchor"] = copy.deepcopy(b["anchor"])
    kw = {}
    if expected_log_id is not None: kw["expected_log_id"] = expected_log_id
    if policy_tea is not None: kw["trusted_epoch_anchor"] = policy_tea
    r = v.verify_notary_act(b["item_env"], None, sv.ChainView(b["ch"]), journal=(J(b["eco"], closed) if journal else None), log_ctx=lc, **kw)
    return (r.verdict, r.refusal_code)

R = {}
b = build(drop_denials=False)
print("kv3 entries in L1 terminal SMT:", len(b["eco"]["kv3"]), "| real terminal denials_root == EMPTY:", b["real_dr"] == sl.SMT_EMPTY_ROOT)
R["A0"] = run(b, tea_in_ctx=False, pred=True, closed=False); print("A0 honest handover, pred_chain, no closure            :", R["A0"])
R["A1"] = run(b, tea_in_ctx=False, pred=True, closed=True); print("A1 honest handover, pred_chain, L1 closed             :", R["A1"])
R["A2"] = run(b, tea_in_ctx=True, pred=False, closed=True); print("A2 honest handover, presenter TEA, L1 closed          :", R["A2"])
R["A3"] = run(b, tea_in_ctx=True, pred=False, closed=True, expected_log_id=b["eco"]["log_id"]); print("A3 as A2 + verifier pins expected_log_id = L1 (root)  :", R["A3"])
R["A4"] = run(b, tea_in_ctx=True, pred=False, closed=True, expected_log_id=b["l2"]); print("A4 as A2 + verifier pins expected_log_id = L2         :", R["A4"])
R["A5"] = run(b, tea_in_ctx=False, pred=False, closed=True); print("A5 no TEA, no pred_chain (nothing supplied), L1 closed:", R["A5"])
d = build(drop_denials=True)
print("--- dishonest handover: L2 claims predecessor_terminal_denials_root = EMPTY while L1 terminal root is non-empty:", d["real_dr"] != d["claimed_dr"])
R["B0"] = run(d, tea_in_ctx=False, pred=True, closed=False); print("B0 dishonest handover, pred_chain (self-verifying)    :", R["B0"])
R["B1"] = run(d, tea_in_ctx=True, pred=False, closed=False); print("B1 dishonest handover, presenter TEA, no journal state:", R["B1"])
R["B2"] = run(d, tea_in_ctx=True, pred=False, closed=False, journal=False); print("B2 dishonest handover, presenter TEA, stateless (no journal):", R["B2"])
R["B3"] = run(d, tea_in_ctx=True, pred=False, closed=False, expected_log_id=d["eco"]["log_id"]); print("B3 dishonest handover, presenter TEA, expected_log_id=L1:", R["B3"])

import build_security_suite as bss
sec = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json"), encoding="utf-8"))
vc = next(x for x in sec["cases"] if x["id"] == "d19-mc5-sri-cross-handover-tea-admit")
with_tea = bss.execute_security_case(vc)
vc2 = copy.deepcopy(vc); vc2["inputs"]["log_ctx"].pop("trusted_epoch_anchor")
without_tea = bss.execute_security_case(vc2)
print(f"published vector d19-mc5-sri-cross-handover-tea-admit: expected {vc['expected_verdict']}; as published -> {with_tea}; "
      f"with the presenter anchor removed from log_ctx -> {without_tea}")
ok = (R["A1"] == ("REFUSE", "LOG_COMPROMISED") and R["A2"][0] == "ADMIT" and R["A3"][0] == "ADMIT"
      and R["B0"][0] == "REFUSE" and R["B1"][0] == "ADMIT" and R["B2"][0] == "ADMIT" and R["B3"][0] == "ADMIT"
      and with_tea[0] == "ADMIT" and without_tea[0] == "REFUSE")
print()
if ok:
    print("CONFIRMED: an anchor carried in the presenter's log_ctx makes the verifier skip predecessor authentication — a handover that drops "
          "every inherited denial is ADMITted (stateless or stateful, even with expected_log_id pinned to the predecessor) and a durable "
          "LOG_COMPROMISED closure on the predecessor is bypassed; a published ADMIT vector requires honouring that presenter anchor")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
