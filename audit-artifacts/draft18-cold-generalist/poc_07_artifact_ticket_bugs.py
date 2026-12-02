#!/usr/bin/env python3
"""
PoC 07: `verify_artifact_ticket` Gatekeeper Bugs (Class-2 vs Class-1 Stale-Tip
Deadlock, Swallowed `CHAIN_MISMATCH`, and Cross-Notary Provisional `act:` Veto).

Targets:
  - tools/seallink_verifier.py:9220,9139,7955,8958-8968,9352-9357,9475-9482,9530-9538
    (Outer Gatekeeper runs `check_chain_observation(risk_class=2)` [<= 5400s],
     while inner `verify_release` / `verify_log_checkpoint` / `verify_notary_act`
     run `risk_class=1` [<= 3600s] and the Gatekeeper swallows `CHAIN_TIP_STALE`
     and `CHAIN_MISMATCH` into `TICKET_PROOF_INVALID` — violating PROFILE-artifact-v1:40!)
  - tools/seallink_verifier.py:9243-9300
    (`trusted_present_act_ids` is NOT keyed by notary issuer: Trusted Notary B can
     issue a provisional `act:<Notary_A_act_id>|*` revocation that vetoes Notary A's
     act with `ARTIFACT_POLICY_DENIED`, AND provisional revocations ignore durable
     `LOG_COMPROMISED` closures on `prp["log_id"]`!)
  - tools/seallink_verifier.py:9227 (`bootstrap_expires_at` checks `chain.now`
    instead of closing-bracket `_decision_now(chain)`)
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import ALL_OPTIONAL_MODULES, ChainView, FencedJournal, Tier1Verifier, make_segwit_input

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
OTHER_GENESIS = "1111111111111111111111111111111111111111111111111111111111111111"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc07:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    p2wpkh_spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": owner_pol, "p2wpkh_spk": p2wpkh_spk}


def make_chain(tip_h: int = 750000, now: int = 1750000000, tip_age: int = 60) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - tip_age,
        "tip_median_time_past": now - tip_age - 60,
        "tip_first_sight": now - min(30, tip_age),
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}
        ],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> None:
    spk = sl.compile_script_policy(owner_pol)[0]
    val_b = sl.jcs_encode(val_obj)
    fu_script = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode("utf-8"), rand=b"\x33" * 20, value=val_b).hex()
    u_script = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=val_b).hex()
    u_txid = h32(f"{name}-upd-{upd_h}")
    rec = {
        "registration": reg,
        "history_truncated": False,
        "updates": [
            {
                "txid": reg["txid"], "vout": reg["vout"], "op": "NAME_FIRSTUPDATE",
                "confirmed_height": first_h, "block_hash": bh(first_h), "block_time": ch["block_times"][str(first_h)],
                "output_script_hex": fu_script, "owner_policy": owner_pol, "firstupdate_self_funded": True,
            },
            {
                "txid": u_txid, "vout": 0, "op": "NAME_UPDATE",
                "confirmed_height": upd_h, "block_hash": bh(upd_h), "block_time": ch["block_times"][str(upd_h)],
                "output_script_hex": u_script, "owner_policy": owner_pol,
                "prev_input": {"txid": reg["txid"], "vout": reg["vout"], "witness_policy": owner_pol, "sighash_bytes": [0x01]},
            },
        ],
    }
    ch["names"][name] = rec
    ch["name_registrations"][name] = [rec]


def w_input(prev_txid: str, prev_vout: int, key_info: dict[str, Any]) -> dict[str, Any]:
    return make_segwit_input(prev_txid, prev_vout, witness_extra=[key_info["pk33"]], prevout_script_pubkey_hex=key_info["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, height: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "txid": txid, "version": 2, "confirmed_height": height, "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)], "in_mempool": False,
        "inputs": inputs or [], "outputs": outs,
    }


def main() -> None:
    ch = make_chain(tip_age=60)
    ka_o, ka_n, ka_s = kp("notA-o"), kp("notA-n"), kp("notA-s")
    kb_o, kb_n, kb_s = kp("notB-o"), kp("notB-n"), kp("notB-s")
    kr_o, kr_r = kp("rel-o"), kp("rel-r")

    ra = {"txid": h32("notA-fu"), "vout": 0}
    rb = {"txid": h32("notB-fu"), "vout": 0}
    rr = {"txid": h32("rel-fu"), "vout": 0}
    pin_a_name = {"name": "id/notary-a", "owner_policy": ka_o["owner_pol"], "registration": ra}
    pin_b_name = {"name": "id/notary-b", "owner_policy": kb_o["owner_pol"], "registration": rb}
    pin_r_name = {"name": "id/rel-issuer", "owner_policy": kr_o["owner_pol"], "registration": rr}
    pin_a = {**pin_a_name, "role_policy": {"m": 1, "pks": [ka_n["xonly"]]}}
    pin_b = {**pin_b_name, "role_policy": {"m": 1, "pks": [kb_n["xonly"]]}}
    pin_r = {**pin_r_name, "role_policy": {"m": 1, "pks": [kr_r["xonly"]]}}

    add_name(ch, "id/notary-a", ra, ka_o["owner_pol"], {"link": {"notary": ka_n["xonly"]}}, first_h=748000, upd_h=748100)
    add_name(ch, "id/notary-b", rb, kb_o["owner_pol"], {"link": {"notary": kb_n["xonly"]}}, first_h=748000, upd_h=748100)
    add_name(ch, "id/rel-issuer", rr, kr_o["owner_pol"], {"link": {"release": kr_r["xonly"]}}, first_h=748000, upd_h=748100)

    art = {"scheme": "sha256", "digest": h32("good-binary")}
    tid = sl.artifact_target_id(art)
    t_key = f"target:{tid}|*"

    # Notary A log + passing act
    gen_a = {"txid": h32("gen-a"), "vout": 0}
    lid_a = sl.compute_log_id("main", GENESIS, "notary", "id/notary-a", ra, gen_a)
    act_a_p = {
        "act_kind": "artifact-notarization",
        "attested_at": ch["now"] - 50000,
        "details": {"artifact_identity": art, "claims": [{"claim_id": "repro/v1", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS, "lifecycle": "log_tracked",
        "log_id": lid_a, "network": "main", "notary": pin_a, "target_sha256": tid,
        "tip_hash": bh(749050), "tip_height": 749050, "type": "seallink-notary/1",
    }
    act_a_env = sl.sign_envelope(act_a_p, [ka_n["sk"]])
    act_a_id = sl.object_id(act_a_p)
    d_a = sl.log_entry_digest(0x01, sl.content_addr(act_a_env))
    ba_root, ba_proofs = sl.build_merkle_tree([d_a])
    cp_a_p = {
        "batch_count": 1, "batch_root": ba_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS, "genesis_seal_outpoint": gen_a, "issuer": pin_a,
        "log_id": lid_a, "network": "main", "next_log_policy": ka_s["owner_pol"], "next_log_vout": 1,
        "prev_log_outpoint": gen_a, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_a_env = sl.sign_envelope(cp_a_p, [ka_n["sk"]])
    tx_cp_a = h32("tx-cp-a")
    fund_a = h32("fund-a")
    add_tx(ch, fund_a, 748900, {"0": {"script_pubkey_hex": ka_s["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": gen_a["txid"]}})
    add_tx(ch, gen_a["txid"], 749000, {"0": {"script_pubkey_hex": ka_s["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_cp_a}}, inputs=[w_input(fund_a, 0, ka_s)])
    add_tx(ch, tx_cp_a, 749100, {"1": {"script_pubkey_hex": ka_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_input(gen_a["txid"], 0, ka_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_a_env)).hex())

    # Notary B log (empty, clean head checkpoint)
    gen_b = {"txid": h32("gen-b"), "vout": 0}
    lid_b = sl.compute_log_id("main", GENESIS, "notary", "id/notary-b", rb, gen_b)
    cp_b_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS, "genesis_seal_outpoint": gen_b, "issuer": pin_b,
        "log_id": lid_b, "network": "main", "next_log_policy": kb_s["owner_pol"], "next_log_vout": 1,
        "prev_log_outpoint": gen_b, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_b_env = sl.sign_envelope(cp_b_p, [kb_n["sk"]])
    tx_cp_b = h32("tx-cp-b")
    fund_b = h32("fund-b")
    add_tx(ch, fund_b, 748900, {"0": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": gen_b["txid"]}})
    add_tx(ch, gen_b["txid"], 749000, {"0": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_cp_b}}, inputs=[w_input(fund_b, 0, kb_s)])
    add_tx(ch, tx_cp_b, 749100, {"1": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_input(gen_b["txid"], 0, kb_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_b_env)).hex())

    smt_empty = lambda k: sl.smt_prove({}, k)
    policy_1of2 = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["repro/v1"],
        "trusted_notaries": [
            {"log_id": lid_a, "notary_pin": pin_a_name},
            {"log_id": lid_b, "notary_pin": pin_b_name},
        ],
        "trusted_release_issuers": [
            {"allowed_product_prefixes": ["acme/"], "issuer_pin": pin_r_name}
        ],
    }
    ticket = {
        "artifact_identity": art,
        "genesis": GENESIS,
        "network": "main",
        "notarizations": [
            {
                "act_smt_proof": smt_empty(f"act:{act_a_id}|*"),
                "batch_proof": ba_proofs[d_a],
                "checkpoint": cp_a_env,
                "checkpoint_txid": tx_cp_a,
                "notary_act": act_a_env,
                "target_smt_proof": smt_empty(t_key),
            }
        ],
        "target_sha256": tid,
        "type": "seallink-ticket/1",
    }

    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # Sanity baseline: tip_age=60 -> ADMIT
    r_ok = v.verify_artifact_ticket(ticket, policy_1of2, ChainView(ch))
    assert r_ok.verdict == "ADMIT", r_ok
    print(f"Baseline (tip_age=60s): {r_ok.verdict}")

    # ------------------------------------------------------------------
    # 1. Class-2 (<= 5400s) vs inner Class-1 (<= 3600s) deadlock!
    # ------------------------------------------------------------------
    print("\n=== 1. Class-2 (5400s) vs inner Class-1 (3600s) deadlock at tip_age=4000s ===")
    ch_4000 = copy.deepcopy(ch)
    ch_4000["tip_header_time"] = ch_4000["now"] - 4000
    assert v.check_chain_observation(ChainView(ch_4000), risk_class=2) is None
    assert v.check_chain_observation(ChainView(ch_4000), risk_class=1) == "CHAIN_TIP_STALE"
    r_4000 = v.verify_artifact_ticket(ticket, policy_1of2, ChainView(ch_4000))
    print(f"Outer risk_class=2 passes, yet verify_artifact_ticket(tip_age=4000s) -> verdict={r_4000.verdict}, refusal={r_4000.refusal_code}")
    assert (r_4000.verdict, r_4000.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_4000

    # ------------------------------------------------------------------
    # 2. Swallowed CHAIN_MISMATCH on release & absent_notary_proofs (violates PROFILE-artifact-v1:40)
    # ------------------------------------------------------------------
    print("\n=== 2. Swallowed CHAIN_MISMATCH on release & absent_notary_proofs ===")
    rel_wrong_chain_p = {
        "artifact_identity": art,
        "genesis": OTHER_GENESIS,  # WRONG GENESIS!
        "issuer": pin_r,
        "lifecycle": "eternal",
        "network": "main",
        "product_id": "acme/app",
        "release_seq": 1,
        "released_at": ch["now"] - 1000,
        "target_sha256": tid,
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }
    rel_wrong_env = sl.sign_envelope(rel_wrong_chain_p, [kr_r["sk"]])
    t_bad_rel = {**ticket, "release": rel_wrong_env, "release_anchor_txid": h32("dummy-anc")}
    r_bad_rel = v.verify_artifact_ticket(t_bad_rel, policy_1of2, ChainView(ch))
    print(f"2a. Ticket with wrong-genesis release: verdict={r_bad_rel.verdict}, refusal={r_bad_rel.refusal_code} (spec requires CHAIN_MISMATCH)")
    assert (r_bad_rel.verdict, r_bad_rel.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_bad_rel

    cp_b_wrong_p = {**cp_b_p, "genesis": OTHER_GENESIS}
    cp_b_wrong_env = sl.sign_envelope(cp_b_wrong_p, [kb_n["sk"]])
    t_bad_abs = {
        **ticket,
        "absent_notary_proofs": [
            {
                "head_checkpoint": cp_b_wrong_env,
                "head_checkpoint_txid": tx_cp_b,
                "log_id": lid_b,
                "target_smt_proof": smt_empty(t_key),
            }
        ],
    }
    r_bad_abs = v.verify_artifact_ticket(t_bad_abs, policy_1of2, ChainView(ch))
    print(f"2b. Ticket with wrong-genesis absent_notary_proof: verdict={r_bad_abs.verdict}, refusal={r_bad_abs.refusal_code} (spec requires CHAIN_MISMATCH)")
    assert (r_bad_abs.verdict, r_bad_abs.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_bad_abs

    # ------------------------------------------------------------------
    # 3. Cross-notary provisional act: revocation & LOG_COMPROMISED bypass
    # ------------------------------------------------------------------
    print("\n=== 3. Cross-notary provisional act: revocation & LOG_COMPROMISED bypass ===")
    # Notary B signs a provisional revocation targeting NOTARY A's act_id (using Notary B's log_id!)
    cross_prov_p = {
        "denial_key": f"act:{act_a_id}|*",
        "genesis": GENESIS,
        "issued_at": ch["now"] - 10,
        "issuer": pin_b,  # NOTARY B, NOT NOTARY A!
        "log_id": lid_b,  # Notary B's log_id!
        "network": "main",
        "reason_code": "compromised",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    cross_prov_env = sl.sign_envelope(cross_prov_p, [kb_n["sk"]])
    r_cross = v.verify_artifact_ticket(ticket, policy_1of2, ChainView(ch), provisional_revocations=[cross_prov_env])
    print(f"3a. Notary B provisionally revoking Notary A's act_id: verdict={r_cross.verdict}, refusal={r_cross.refusal_code}")
    assert (r_cross.verdict, r_cross.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), r_cross

    # Even when Notary B's log is CLOSED as LOG_COMPROMISED in FencedJournal, Notary B's provisional revocation STILL vetoes!
    j_comp = FencedJournal(h32("j-comp"), chain_scope=("main", GENESIS))
    j_comp.record_closure({"log_id": lid_b, "role": "notary", "subject_kind": "log"}, "LOG_COMPROMISED", observed_at=ch["now"], observed_height=750000)
    r_comp_prov = v.verify_artifact_ticket(ticket, policy_1of2, ChainView(ch), journal=j_comp, provisional_revocations=[cross_prov_env])
    print(f"3b. Same provisional revocation when Notary B's log_id is LOG_COMPROMISED in journal: verdict={r_comp_prov.verdict}, refusal={r_comp_prov.refusal_code}")
    assert (r_comp_prov.verdict, r_comp_prov.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), r_comp_prov

    # ------------------------------------------------------------------
    # 4. bootstrap_expires_at ignores rebracket_tip.now (_decision_now)
    # ------------------------------------------------------------------
    print("\n=== 4. bootstrap_expires_at uses chain.now instead of closing-bracket _decision_now ===")
    ch_rb = copy.deepcopy(ch)
    ch_rb["rebracket_tip"] = {
        "hash": ch_rb["tip_hash"],
        "height": ch_rb["tip_height"],
        "now": ch_rb["now"] + 50,
        "header_time": ch_rb["tip_header_time"],
        "first_sight": ch_rb["tip_first_sight"],
        "clock_watermark": ch_rb["clock_watermark"],
    }
    pol_boot = {**policy_1of2, "bootstrap_expires_at": ch_rb["now"] + 10}  # expired at rebracket_tip.now (+50), not chain.now!
    r_boot = v.verify_artifact_ticket(ticket, pol_boot, ChainView(ch_rb))
    print(f"bootstrap_expires_at={pol_boot['bootstrap_expires_at']} < rebracket_tip.now={ch_rb['rebracket_tip']['now']}: verdict={r_boot.verdict}")
    assert r_boot.verdict == "ADMIT", r_boot

    print("\nPOC 07 CONFIRMED: all 4 verify_artifact_ticket Gatekeeper bugs reproduced!")


if __name__ == "__main__":
    main()
