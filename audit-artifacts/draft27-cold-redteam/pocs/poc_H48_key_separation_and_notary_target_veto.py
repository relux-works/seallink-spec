#!/usr/bin/env python3
"""PoC for H-48 [MEDIUM] — Class I (Parts 1a, 1b, 2b Confirmed Spec + Impl) +
Class II (Part 2a Unpinned-Notary log_tracked Spec Omission) on unmodified bff37882:
  1a. D26-FORK-2 neutrality slice ignores named party's on-chain link.notary /
      link.cred / link.release -> Party A appoints its own cleartext link.notary
      key as moderator_key & arbiter_signing_policy -> ADMIT! (CLASS I)
  1b. D26-FORK-2 excludes contract.seal.script_policy.keys.arbiter -> Party A's
      owner_policy ECDSA key serves as seal.keys.arbiter AND moderator_key ==
      stripped x-coord of seal.keys.arbiter -> ADMIT! (CLASS I)
  2a. GatekeeperPolicy.trusted_notaries[0] omitting log_id refuses log_tracked
      notarization in tools/ (ARTIFACT_POLICY_DENIED), though PROFILE-artifact-v1
      §2 L33 omits this rule unlike L31 for release issuers (CLASS II).
  2b. Standalone verify_notary_act on log_tracked artifact-notarization ADMITS
      even when target:<target_id>|* is explicitly revoked in head_checkpoint.denials_root
      (while verify_artifact_ticket REFUSES ARTIFACT_POLICY_DENIED) (CLASS I).
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H48:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H48-h:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _w_input(
    ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, *, key_info: dict[str, Any] | None = None
) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"]
    )


def _add_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
    }


def _add_name(
    ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]
) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748100)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    ka_o, ka_g, ka_not = _kp("a-o"), _kp("a-g"), _kp("a-notary")
    kb_o, kb_g = _kp("b-o"), _kp("b-g")
    ks_a, ks_b, ks_arb = _kp("sa"), _kp("sb"), _kp("sarb")
    reg_a, reg_b = {"txid": _h32("reg-a"), "vout": 0}, {"txid": _h32("reg-b"), "vout": 0}

    _add_name(ch, "id/alice", reg_a, ka_o["owner_pol"], {"link": {"grant": ka_g["xonly"], "notary": ka_not["xonly"]}})
    _add_name(ch, "id/bob", reg_b, kb_o["owner_pol"], {"link": {"grant": kb_g["xonly"]}})

    # =========================================================================
    # PART 1a (CLASS I): Party A's own cleartext link.notary key accepted as
    # moderator_key & arbiter_signing_policy!
    # =========================================================================
    a_pk, b_pk = sorted([ks_a["pk33"], ks_b["pk33"]])
    seal_pol_a = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_pk, "b": b_pk, "arbiter": ks_arb["pk33"]}}
    seal_tx_a = _h32("seal-1a")
    _add_tx(ch, seal_tx_a, 749000, {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol_a)[0].hex(), "value_sat": 1000}})
    c_1a = {
        "arbiter_signing_policy": {"m": 1, "pks": [ka_not["xonly"]]},  # Party A's own link.notary!
        "clause_commitments": [_h32("cl-1a")],
        "contract_salt": _h32("cs-1a"),
        "genesis": GENESIS,
        "moderation": {"moderator_key": ka_not["xonly"], "moderator_kind": "person", "rules_sha256": _h32("r-1a")},
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a}, "party_id": "p1", "role": "issuer", "signing_policy": {"m": 1, "pks": [ka_g["xonly"]]}},
            {"name_pin": {"name": "id/bob", "owner_policy": kb_o["owner_pol"], "registration": reg_b}, "party_id": "p2", "role": "recipient", "signing_policy": {"m": 1, "pks": [kb_g["xonly"]]}},
        ],
        "profile": "seallink/service-v1",
        "seal": {"script_policy": seal_pol_a, "txid": seal_tx_a, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    verd_1a = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_1a), "genesis": GENESIS, "grant_id": _h32("g-1a"), "network": "main",
            "ordinal": 1, "request_salted_sha256": _h32("rq"), "response_salted_sha256": _h32("rs"),
            "rules_sha256": _h32("r-1a"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "r1",
        },
        [ka_not["sk"]],
    )
    assert v.verify_verdict(verd_1a, c_1a, _clean_ch(ch)).verdict == "ADMIT"
    # Negative control 1a: Using Party A's link.grant as moderator_key REFUSES WIRE_SIGNATURE!
    c_1a_nc = {**c_1a, "moderation": {**c_1a["moderation"], "moderator_key": ka_g["xonly"]}}
    verd_1a_nc = sl.sign_envelope({**verd_1a["payload"], "contract_id": sl.object_id(c_1a_nc)}, [ka_g["sk"]])
    assert v.verify_verdict(verd_1a_nc, c_1a_nc, _clean_ch(ch)).refusal_code == "WIRE_SIGNATURE"
    print("[PASS] H-48 Part 1a (CLASS I EXPLOIT + NEG CONTROL): Party A's own cleartext link.notary ADMITTED as neutral moderator_key (link.grant REFUSED WIRE_SIGNATURE)!")

    # =========================================================================
    # PART 1b (CLASS I): Party A's owner_policy ECDSA key placed in seal.keys.arbiter
    # AND moderator_key == stripped 32-byte x-coord of seal.keys.arbiter (violating SL-ARCH-006)!
    # =========================================================================
    seal_pol_1b_party = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_pk, "b": b_pk, "arbiter": ka_o["pk33"]}}
    seal_tx_1b1 = _h32("seal-1b-party")
    _add_tx(ch, seal_tx_1b1, 749000, {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol_1b_party)[0].hex(), "value_sat": 1000}})
    c_1b_party = {**c_1a, "arbiter_signing_policy": {"m": 1, "pks": [ks_arb["xonly"]]}, "moderation": {**c_1a["moderation"], "moderator_key": ks_arb["xonly"]}, "seal": {"script_policy": seal_pol_1b_party, "txid": seal_tx_1b1, "vout": 0}}
    verd_1b_party = sl.sign_envelope({**verd_1a["payload"], "contract_id": sl.object_id(c_1b_party)}, [ks_arb["sk"]])
    assert v.verify_verdict(verd_1b_party, c_1b_party, _clean_ch(ch)).verdict == "ADMIT"

    # Also test moderator_key == stripped x-coord of seal.keys.arbiter (ks_arb["xonly"])!
    c_1b_ecdsa = {**c_1a, "arbiter_signing_policy": {"m": 1, "pks": [ks_arb["xonly"]]}, "moderation": {**c_1a["moderation"], "moderator_key": ks_arb["xonly"]}}
    verd_1b_ecdsa = sl.sign_envelope({**verd_1a["payload"], "contract_id": sl.object_id(c_1b_ecdsa)}, [ks_arb["sk"]])
    assert v.verify_verdict(verd_1b_ecdsa, c_1b_ecdsa, _clean_ch(ch)).verdict == "ADMIT"
    # Negative control 1b: Setting moderator_key == stripped x-coord of seal.keys.a (ks_a["xonly"]) REFUSES WIRE_SIGNATURE!
    c_1b_nc = {**c_1a, "moderation": {**c_1a["moderation"], "moderator_key": ks_a["xonly"]}}
    verd_1b_nc = sl.sign_envelope({**verd_1a["payload"], "contract_id": sl.object_id(c_1b_nc)}, [ks_a["sk"]])
    assert v.verify_verdict(verd_1b_nc, c_1b_nc, _clean_ch(ch)).refusal_code == "WIRE_SIGNATURE"
    print("[PASS] H-48 Part 1b (CLASS I EXPLOIT + NEG CONTROL): Party A's owner ECDSA key accepted in seal.keys.arbiter AND moderator_key == xonly(seal.keys.arbiter) ADMITTED (xonly(seal.keys.a) REFUSED WIRE_SIGNATURE)!")

    # =========================================================================
    # PART 2a (CLASS II) & 2b (CLASS I): Unpinned-log_id notary in GatekeeperPolicy
    # AND standalone verify_notary_act omitting target:<id>|* revocation check!
    # =========================================================================
    k_seal = _kp("n-seal")
    gen_tx = _h32("n-gen-48")
    _add_tx(ch, gen_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GENESIS, "notary", "id/alice", reg_a, gen_op)

    art_id = {"digest": _h32("revoked-malware"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)
    n_pin = {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a, "role_policy": {"m": 1, "pks": [ka_not["xonly"]]}}
    n_act = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": ch["block_times"]["749000"],
            "details": {"artifact_identity": art_id, "claims": [{"claim_id": "seallink/clean", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS, "lifecycle": "log_tracked", "log_id": lid, "network": "main",
            "notary": n_pin, "target_sha256": tid, "tip_hash": _bh(749000), "tip_height": 749000, "type": "seallink-notary/1",
        },
        [ka_not["sk"]],
    )
    act_id = sl.object_id(n_act["payload"])
    act_leaf = sl.log_entry_digest(0x01, sl.content_addr(n_act))
    # Revoke target:<tid>|* inside denials_root (while act:<act_id>|* stays absent!)
    t_rev = sl.sign_envelope(
        {
            "denial_key": f"target:{tid}|*", "genesis": GENESIS, "issued_at": ch["block_times"]["749000"],
            "issuer": n_pin, "log_id": lid, "network": "main", "reason_code": "malware",
            "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
        },
        [ka_not["sk"]],
    )
    rev_leaf = sl.log_entry_digest(0x02, sl.content_addr(t_rev))
    broot, bpfs = sl.build_log_batch_root([act_leaf, rev_leaf])
    kv_rev = {f"target:{tid}|*": sl.content_addr(t_rev)}

    cp1_p = {
        "batch_count": 2, "batch_root": broot, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv_rev), "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": n_pin, "log_id": lid, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1 = sl.sign_envelope(cp1_p, [ka_not["sk"]])
    cp1_tx = _h32("cp1-48-tx")
    ch["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = cp1_tx
    _add_tx(
        ch, cp1_tx, 749000,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch, gen_tx, 0, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex(),
    )

    # Part 2b (CLASS I): Standalone verify_notary_act ADMITS even though target:<tid>|* is REVOKED in cp1.denials_root!
    r_standalone = v.verify_notary_act(
        n_act, None, _clean_ch(ch),
        log_ctx={"batch_proof": bpfs[act_leaf], "checkpoint": cp1, "checkpoint_txid": cp1_tx, "smt_proof": sl.smt_prove(kv_rev, f"act:{act_id}|*")},
    )
    assert r_standalone.verdict == "ADMIT", r_standalone

    # Negative control for 2b: verify_artifact_ticket checks target_smt_proof and REFUSES ARTIFACT_POLICY_DENIED!
    tkt = {
        "artifact_identity": art_id, "genesis": GENESIS, "network": "main",
        "notarizations": [
            {
                "act_smt_proof": sl.smt_prove(kv_rev, f"act:{act_id}|*"),
                "batch_proof": bpfs[act_leaf], "checkpoint": cp1, "checkpoint_txid": cp1_tx,
                "notary_act": n_act,
                "target_smt_proof": sl.smt_prove(kv_rev, f"target:{tid}|*"),
                "target_state_record": t_rev,
            }
        ],
        "target_sha256": tid, "type": "seallink-ticket/1",
    }
    pol_pinned = {
        "allow_reinstatement": True, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink/clean"],
        "trusted_notaries": [{"log_id": lid, "notary_pin": {"name": "id/alice", "registration": reg_a}}],
    }
    assert v.verify_artifact_ticket(tkt, pol_pinned, _clean_ch(ch)).refusal_code == "ARTIFACT_POLICY_DENIED"
    print("[PASS] H-48 Part 2b (CLASS I EXPLOIT + NEG CONTROL): Standalone verify_notary_act ADMITTED artifact-notarization whose target:<id>|* is REVOKED in denials_root (Gatekeeper REFUSED ARTIFACT_POLICY_DENIED)!")

    # Part 2a (CLASS II): Unpinned trusted_notaries[0] (NO log_id) refuses log_tracked notarization in tools/ (ARTIFACT_POLICY_DENIED)
    # even when target:<tid>|* is NOT revoked, whereas PROFILE-artifact-v1 §2 L33 omits this restriction!
    kv_clean: dict[str, str] = {}
    cp_clean_p = {**cp1_p, "batch_count": 1, "cumulative_entries_count": 1, "batch_root": sl.build_log_batch_root([act_leaf])[0], "denials_root": sl.SMT_EMPTY_ROOT}
    cp_clean = sl.sign_envelope(cp_clean_p, [ka_not["sk"]])
    ch_clean = copy.deepcopy(ch)
    cp_clean_tx = _h32("cp-clean-48")
    ch_clean["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = cp_clean_tx
    _add_tx(
        ch_clean, cp_clean_tx, 749000,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch_clean, gen_tx, 0, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_clean)).hex(),
    )
    tkt_clean = {
        "artifact_identity": art_id, "genesis": GENESIS, "network": "main",
        "notarizations": [
            {
                "act_smt_proof": sl.smt_prove(kv_clean, f"act:{act_id}|*"),
                "batch_proof": sl.build_log_batch_root([act_leaf])[1][act_leaf],
                "checkpoint": cp_clean, "checkpoint_txid": cp_clean_tx, "notary_act": n_act,
                "target_smt_proof": sl.smt_prove(kv_clean, f"target:{tid}|*"),
            }
        ],
        "target_sha256": tid, "type": "seallink-ticket/1",
    }
    pol_unpinned = {
        "allow_reinstatement": True, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink/clean"],
        "trusted_notaries": [{"notary_pin": {"name": "id/alice", "registration": reg_a}}],  # NO log_id!
    }
    assert v.verify_artifact_ticket(tkt_clean, pol_unpinned, _clean_ch(ch_clean)).refusal_code == "ARTIFACT_POLICY_DENIED"
    assert v.verify_artifact_ticket(tkt_clean, pol_pinned, _clean_ch(ch_clean)).verdict == "ADMIT"
    print("[PASS] H-48 Part 2a (CLASS II SPEC OMISSION): tools/ REFUSES log_tracked notarization when trusted_notaries[0] omits log_id (ARTIFACT_POLICY_DENIED), though PROFILE-artifact-v1 §2 L33 omits this rule!")
    print("ALL H-48 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()
