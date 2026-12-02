#!/usr/bin/env python3
"""PoC (domain: 0x0b x 0x14 handover): a retroactive 0x0b break whose h_c precedes a log's
handover-terminal checkpoint makes the successor log (signed with the NEW, uncompromised key)
admissible for a stateful verifier (O(1) persisted terminal head) but permanently
CRED_ISSUER_CLOSED for every cold verifier -- same chain, same documents, opposite verdicts.

Normative basis:
  * SPEC-05 §6.1/§6.2: persisted terminal log-head authenticates the successor handover "in O(1)
    directly against that persisted terminal log-head" -- no re-check of the predecessor's role
    policy against later 0x0b frames; cold verifiers instead re-authenticate the predecessor
    terminal checkpoint via predecessor_chain.
  * SPEC-05 §4.1 item 4: 0x0b is retroactive ("anchors at h_anchor >= h_c durably refuse
    CRED_ISSUER_CLOSED") but the prose never states whether log CHECKPOINT signatures (as opposed
    to credentials/acts/releases/state records) are subject to the cutoff; the reference applies it.

Timeline (notary N, link.notary K1 -> K2):
  749150 genesis seal of log L1; 749400 L1 cp1 = terminal WITH handover (signed K1);
  749600 owner-authored OP_NAME_UPDATE: 0x0b(role=notary, policy=K1, h_c=749300) + link.notary := K2;
  749700 L2 cp1 (predecessor L1, signed K2) batching act A2 (signed K2, log_tracked in L2).
  Stateful verifier persisted L1's terminal head before 749600; cold verifier did not.
"""
from __future__ import annotations

import copy
import os
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def _spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def main() -> int:
    ok = True
    eco = bd11._build_log_ecosystem("poc-0b", role="notary")
    k1 = eco["iss_role"]
    k2_sk = sl.deterministic_privkey("poc-0b-k2")
    k2_x = sl.xonly_pubkey(k2_sk)
    name, reg, own_pol, seal_pol = eco["iss_name"], eco["iss_reg"], eco["iss_pol"], eco["seal_pol"]
    pin1 = eco["iss_role_pin"]
    pin2 = {**eco["iss_pin"], "role_policy": {"m": 1, "pks": [k2_x]}}
    upd1_txid = sl.sha256(f"seallink-upd1:{name}:{reg['txid']}".encode()).hex()
    brk = {"compromised_policy": {"m": 1, "pks": [k1["xonly"]]}, "genesis": GEN, "h_c": 749300,
           "issuer": {"name": name, "registration": reg}, "name_input": {"txid": upd1_txid, "vout": 0},
           "role": "notary", "type": "seallink-credential-break/1"}
    frame_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), 0x00, h_c=749300).hex()
    hist_pre = sv.make_name_history(name, reg, own_pol, {"link": {"notary": k1["xonly"]}}, first_height=749000, update_height=749100)
    hist_full = sv.make_name_history(name, reg, own_pol, {"link": {"notary": k1["xonly"]}}, first_height=749000, update_height=749100,
                                     extra_updates=[{"txid": _h32("poc-0b-upd2"), "confirmed_height": 749600,
                                                     "value": {"link": {"notary": k2_x}}, "opreturn_hex": frame_0b}])
    # L1: single terminal-with-handover checkpoint signed by K1 at 749400 (>= h_c)
    g1, t1, t2 = _h32("poc-0b-g1"), _h32("poc-0b-l1cp1"), _h32("poc-0b-l2cp1")
    g1_op = {"txid": g1, "vout": 0}
    lid1 = sl.compute_log_id("main", GEN, "notary", name, reg, g1_op)
    l1_p = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": g1_op,
            "handover_next_policy": seal_pol, "handover_next_vout": 1, "issuer": pin1, "log_id": lid1, "network": "main",
            "prev_log_outpoint": g1_op, "role": "notary", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1"}
    l1 = sl.sign_envelope(l1_p, [k1["sk"]])
    # L2: successor, signed by K2 at 749700, batching act A2 (signed by K2)
    g2_op = {"txid": t1, "vout": 1}
    lid2 = sl.compute_log_id("main", GEN, "notary", name, reg, g2_op, predecessor_log_id=lid1,
                             predecessor_terminal_denials_root=l1_p["denials_root"])
    art = {"digest": _h32("poc-0b-art"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art)
    a2_p = {"act_kind": "artifact-notarization", "attested_at": 1795219500,
            "details": {"artifact_identity": art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GEN, "lifecycle": "log_tracked", "log_id": lid2, "network": "main", "notary": pin2, "target_sha256": tid,
            "tip_hash": eco["chain"]["tip_hash"], "tip_height": eco["chain"]["tip_height"], "type": "seallink-notary/1"}
    a2 = sl.sign_envelope(a2_p, [k2_sk])
    e2 = sl.log_entry_digest(0x01, sl.content_addr(a2))
    b2_root, b2_proofs = sl.build_log_batch_root([e2])
    l2_p = {"batch_count": 1, "batch_root": b2_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1,
            "denials_root": l1_p["denials_root"], "genesis": GEN, "genesis_seal_outpoint": g2_op, "issuer": pin2, "log_id": lid2,
            "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "predecessor_log_id": lid1,
            "predecessor_terminal_denials_root": l1_p["denials_root"], "prev_log_outpoint": g2_op, "role": "notary", "seq": 1,
            "terminal": False, "type": "seallink-log-checkpoint/1"}
    l2 = sl.sign_envelope(l2_p, [k2_sk])

    def chain(full: bool) -> dict:
        ch = copy.deepcopy(eco["chain"])
        ch["names"][name] = copy.deepcopy(hist_full if full else hist_pre)
        ch["txs"][g1] = {"confirmed_height": 749150, "outputs": {"0": {"script_pubkey_hex": _spk(seal_pol), "spent_by_txid": t1}}}
        ch["txs"][t1] = {"block_hash": _h32("poc-0b-b1"), "confirmed_height": 749400, "inputs": [rm.make_policy_input(g1, 0, seal_pol)],
                         "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1)).hex(),
                         "outputs": {"1": {"script_pubkey_hex": _spk(seal_pol)}}}
        if full:
            ch["txs"][t1]["outputs"]["1"]["spent_by_txid"] = t2
            ch["txs"][t2] = {"block_hash": _h32("poc-0b-b2"), "confirmed_height": 749700, "inputs": [rm.make_policy_input(t1, 1, seal_pol)],
                             "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2)).hex(),
                             "outputs": {"1": {"script_pubkey_hex": _spk(seal_pol)}}}
        rm.normalize_chain_fixture(ch, extra_policies=[seal_pol, own_pol], upgrade_witness_w=True)
        return ch

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=False)
    ch_pre, ch_full = sv.ChainView(chain(False)), sv.ChainView(chain(True))
    j = sv.FencedJournal.from_dict({"journal_id": _h32("poc-0b-j"), "chain_scope": ["main", GEN]})
    r = v.verify_log_checkpoint(l1, t1, ch_pre, journal=j)
    print(f"[0] stateful verifier sees L1 terminal-handover head before the 0x0b exists -> {r.verdict} {r.refusal_code}; "
          f"persisted terminal={j.log_heads.get(lid1, {}).get('terminal')}")
    ok &= r.verdict == "ADMIT" and j.log_heads.get(lid1, {}).get("terminal") is True
    r = v.verify_issuer_role_at_height(pin1, l1, "notary", 749400, ch_full)
    print(f"[1] after 749600: L1 terminal checkpoint (K1 @749400, h_c=749300) under the 0x0b -> {r}")
    ok &= r == "CRED_ISSUER_CLOSED"
    ctx = {"batch_proof": b2_proofs[e2], "checkpoint": l2, "checkpoint_txid": t2, "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(a2_p)}|*")}
    r_st = v.verify_notary_act(a2, None, ch_full, journal=j, log_ctx=ctx)
    print(f"[2] STATEFUL verifier, act A2 in successor L2 (all K2-signed) -> {r_st.verdict} {r_st.refusal_code}")
    ctx_cold = dict(ctx, predecessor_chain=[{"checkpoint": l1, "checkpoint_txid": t1}])
    r_cold = v.verify_notary_act(a2, None, ch_full, journal=None, log_ctx=ctx_cold)
    print(f"[3] COLD verifier, same act/chain (+ the only possible predecessor_chain) -> {r_cold.verdict} {r_cold.refusal_code}")
    j_fresh = sv.FencedJournal.from_dict({"journal_id": _h32("poc-0b-j2"), "chain_scope": ["main", GEN]})
    r_cold2 = v.verify_notary_act(a2, None, ch_full, journal=j_fresh, log_ctx=ctx_cold)
    print(f"[4] fresh STATEFUL verifier (empty journal) -> {r_cold2.verdict} {r_cold2.refusal_code}; durable closures written={len(j_fresh.closures)}")
    ok &= r_st.verdict == "ADMIT" and r_cold.refusal_code == "CRED_ISSUER_CLOSED" and r_cold2.refusal_code == "CRED_ISSUER_CLOSED"
    spec = open(os.path.join(REPO, "spec/SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    lst = "(for eternal, revocable, and `log_tracked` credentials, notary acts, release records, AND both historical and live-tip ward `grant` approvals)"
    print(f"[spec] 0x0b scope list present and omits log checkpoints: {lst in spec}")
    ok &= lst in spec
    if ok:
        print("CONFIRMED: a retroactive 0x0b covering a handover-terminal checkpoint splits verifiers: stateful (persisted terminal head) "
              "ADMITs successor-log items while cold verifiers refuse CRED_ISSUER_CLOSED forever (successor genesis is bound to the closed terminal)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
