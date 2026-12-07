#!/usr/bin/env python3
"""PoC for F-26: Gatekeeper Handed-Over L1 Gossip Veto Drop, product_id Path Traversal,
and Duplicate trusted_release_issuers Downgrade/Order Flip (H4-08(1, 2, 3) Class I HIGH/MEDIUM).

Demonstrates:
  1. H4-08(1) [Class I HIGH] (PROFILE-artifact-v1:43; seallink_verifier.py:13040,13097,13416):
     Presenting terminal L0_term in absent_notary_proofs sets (p_lids | a_lids) = {L0},
     causing an emergency live-signed L1 gossip veto (target:<malware>|*) to be
     silently dropped (if g_lid not in (p_lids | a_lids): continue) -> ADMIT in
     BOTH standard AND hardened modes! Negative controls: L0 gossip with L0_term
     returns REFUSE ARTIFACT_POLICY_DENIED; omitted N1 in standard mode with L1
     gossip also returns REFUSE ARTIFACT_POLICY_DENIED.
  2. H4-08(2) [Class I HIGH] (log.schema.json:148; seallink_verifier.py:13001):
     product_id path traversal "org.example/sandbox/../kernel" escapes prefix
     delegation "org.example/sandbox/" AND bypasses release_floor["org.example/kernel"]=100
     with release_seq=1 -> ADMIT! Negative controls: direct "org.example/kernel"
     by sub-issuer returns REFUSE ARTIFACT_POLICY_DENIED, and direct
     "org.example/kernel" by root org with release_seq=1 < 100 also returns
     REFUSE ARTIFACT_POLICY_DENIED.
  3. H4-08(3) [Class I MEDIUM] (seallink_verifier.py:12855-12860,13010-13025):
     Duplicate trusted_release_issuers entries (a) downgrade a pinned log_id
     entry when paired with an unpinned eternal entry (ADMIT vs single pinned
     entry negative control REFUSE ARTIFACT_POLICY_DENIED); and (b) flip M08
     verdict based solely on config array order ([strict, loose] -> REFUSE
     ARTIFACT_POLICY_DENIED vs [loose, strict] -> ADMIT).
"""

from pathlib import Path
import copy
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "pk33": pk33,
        "pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def make_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 500, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 500, tip_h + 1)}
    fk = kp("f26-funder")
    ftx = h32("f26-fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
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
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 400),
                "block_time": btimes[str(tip_h - 400)],
                "confirmed_height": tip_h - 400,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, prev_txid: str = None, prev_vout: int = 0, key: dict = None, sighash: int = 0x01) -> dict:
    ptx = prev_txid or ch["_ftx"]
    ki = key or ch["_fk"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list = None, opreturn_hex: str = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def clean(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def add_name(ch: dict, name: str, reg: dict, owner_k: dict, val_obj: dict, first_h: int = 749600, upd_h: int = 749610) -> dict:
    rec = sv.make_name_history(name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    GEN = v.pinned_genesis
    ch_gk = make_chain(GEN)

    # ==================== PART 1: H4-08(1) Handed-over L1 gossip veto dropped ====================
    ko_g1, kn_g1, ks_g1_0, ks_g1_1 = kp("f26-o1"), kp("f26-n1"), kp("f26-s10"), kp("f26-s11")
    reg_g1 = {"txid": h32("f26-reg1"), "vout": 0}
    add_name(ch_gk, "id/not1", reg_g1, ko_g1, {"link": {"notary": kn_g1["xonly"]}})
    iss_g1 = {"name": "id/not1", "owner_policy": ko_g1["pol"], "registration": reg_g1, "role_policy": {"m": 1, "pks": [kn_g1["xonly"]]}}

    ko_g2, kn_g2, ks_g2 = kp("f26-o2"), kp("f26-n2"), kp("f26-s2")
    reg_g2 = {"txid": h32("f26-reg2"), "vout": 0}
    add_name(ch_gk, "id/not2", reg_g2, ko_g2, {"link": {"notary": kn_g2["xonly"]}})
    iss_g2 = {"name": "id/not2", "owner_policy": ko_g2["pol"], "registration": reg_g2, "role_policy": {"m": 1, "pks": [kn_g2["xonly"]]}}

    mal_art = {"digest": h32("f26-malware-bin"), "scheme": "sha256"}
    mal_tid = sl.artifact_target_id(mal_art)

    # Notary 1 terminates L0 with handover to L1 and issues emergency L1 gossip veto on mal_tid
    g_n1 = h32("f26-g-n1")
    add_tx(ch_gk, g_n1, 749650, {"0": {"script_pubkey_hex": ks_g1_0["spk"], "value_sat": 1000}})
    l0_n1 = sl.compute_log_id("main", GEN, "notary", "id/not1", reg_g1, {"txid": g_n1, "vout": 0})
    p_n1_l0 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": {"txid": g_n1, "vout": 0},
        "handover_next_policy": ks_g1_1["pol"],
        "handover_next_vout": 1,
        "issuer": iss_g1,
        "log_id": l0_n1,
        "network": "main",
        "prev_log_outpoint": {"txid": g_n1, "vout": 0},
        "role": "notary",
        "seq": 1,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_n1_l0 = sl.sign_envelope(p_n1_l0, [kn_g1["sk"]])
    t_n1_l0 = h32("f26-n1-l0")
    ch_gk["txs"][g_n1]["outputs"]["0"]["spent_by_txid"] = t_n1_l0
    add_tx(
        ch_gk,
        t_n1_l0,
        749660,
        {"1": {"script_pubkey_hex": ks_g1_1["spk"], "value_sat": 1000}},
        inputs=[winp(ch_gk, g_n1, 0, key=ks_g1_0)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_n1_l0)).hex(),
    )
    l1_n1 = sl.compute_log_id(
        "main",
        GEN,
        "notary",
        "id/not1",
        reg_g1,
        {"txid": t_n1_l0, "vout": 1},
        predecessor_log_id=l0_n1,
        predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    gossip_n1_l1 = sl.sign_envelope(
        {
            "denial_key": f"target:{mal_tid}|*",
            "genesis": GEN,
            "issued_at": ch_gk["now"],
            "issuer": iss_g1,
            "log_id": l1_n1,
            "network": "main",
            "reason_code": "malware-detected",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [kn_g1["sk"]],
    )

    # Notary 2 notarizes mal_art in L0_n2
    g_n2 = h32("f26-g-n2")
    add_tx(ch_gk, g_n2, 749650, {"0": {"script_pubkey_hex": ks_g2["spk"], "value_sat": 1000}})
    l0_n2 = sl.compute_log_id("main", GEN, "notary", "id/not2", reg_g2, {"txid": g_n2, "vout": 0})
    act_n2 = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": ch_gk["now"],
            "details": {
                "artifact_identity": mal_art,
                "claims": [{"claim_id": "sec/scan", "verdict": "pass"}],
                "kind": "artifact-notarization",
            },
            "genesis": GEN,
            "lifecycle": "log_tracked",
            "log_id": l0_n2,
            "network": "main",
            "notary": iss_g2,
            "target_sha256": mal_tid,
            "tip_hash": bh(749659),
            "tip_height": 749659,
            "type": "seallink-notary/1",
        },
        [kn_g2["sk"]],
    )
    act_n2_id = sl.object_id(act_n2["payload"])
    n2_leaf = sl.log_entry_digest(0x01, sl.content_addr(act_n2))
    n2_broot, n2_bpfs = sl.build_log_batch_root([n2_leaf])
    p_n2_l0 = {
        "batch_count": 1,
        "batch_root": n2_broot,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": {"txid": g_n2, "vout": 0},
        "issuer": iss_g2,
        "log_id": l0_n2,
        "network": "main",
        "next_log_policy": ks_g2["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": {"txid": g_n2, "vout": 0},
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_n2_l0 = sl.sign_envelope(p_n2_l0, [kn_g2["sk"]])
    t_n2_l0 = h32("f26-n2-l0")
    ch_gk["txs"][g_n2]["outputs"]["0"]["spent_by_txid"] = t_n2_l0
    add_tx(
        ch_gk,
        t_n2_l0,
        749660,
        {"1": {"script_pubkey_hex": ks_g2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_gk, g_n2, 0, key=ks_g2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_n2_l0)).hex(),
    )

    pol_std = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["sec/scan"],
        "trusted_notaries": [
            {"log_id": l0_n1, "notary_pin": {"name": "id/not1", "registration": reg_g1}},
            {"log_id": l0_n2, "notary_pin": {"name": "id/not2", "registration": reg_g2}},
        ],
    }
    pol_hard = {**pol_std, "mode": "hardened"}
    n2_entry = {
        "act_smt_proof": sl.smt_prove({}, f"act:{act_n2_id}|*"),
        "batch_proof": n2_bpfs[n2_leaf],
        "checkpoint": cp_n2_l0,
        "checkpoint_txid": t_n2_l0,
        "notary_act": act_n2,
        "target_smt_proof": sl.smt_prove({}, f"target:{mal_tid}|*"),
    }
    tkt_omit_n1 = {
        "artifact_identity": mal_art,
        "genesis": GEN,
        "network": "main",
        "notarizations": [n2_entry],
        "target_sha256": mal_tid,
        "type": "seallink-ticket/1",
    }
    tkt_with_l0_abs = {
        **tkt_omit_n1,
        "absent_notary_proofs": [
            {
                "head_checkpoint": cp_n1_l0,
                "head_checkpoint_txid": t_n1_l0,
                "log_id": l0_n1,
                "target_smt_proof": sl.smt_prove({}, f"target:{mal_tid}|*"),
            }
        ],
    }

    r_g_l0_std = v.verify_artifact_ticket(tkt_with_l0_abs, pol_std, clean(ch_gk), provisional_revocations=[gossip_n1_l1])
    r_g_l0_hard = v.verify_artifact_ticket(tkt_with_l0_abs, pol_hard, clean(ch_gk), provisional_revocations=[gossip_n1_l1])
    gossip_n1_l0 = sl.sign_envelope({**gossip_n1_l1["payload"], "log_id": l0_n1}, [kn_g1["sk"]])
    r_g_neg_l0 = v.verify_artifact_ticket(tkt_with_l0_abs, pol_hard, clean(ch_gk), provisional_revocations=[gossip_n1_l0])
    r_g_neg_omit = v.verify_artifact_ticket(tkt_omit_n1, pol_std, clean(ch_gk), provisional_revocations=[gossip_n1_l1])

    print(f"H4-08(1) standard L0_term + L1 gossip (VETO DROPPED):  {r_g_l0_std.verdict} {r_g_l0_std.refusal_code}")
    print(f"H4-08(1) hardened L0_term + L1 gossip (VETO DROPPED):  {r_g_l0_hard.verdict} {r_g_l0_hard.refusal_code}")
    print(f"H4-08(1) Neg ctrl hardened L0_term + L0 gossip:        {r_g_neg_l0.verdict} {r_g_neg_l0.refusal_code}")
    print(f"H4-08(1) Neg ctrl standard omitted N1 + L1 gossip:     {r_g_neg_omit.verdict} {r_g_neg_omit.refusal_code}")
    assert r_g_l0_std.verdict == "ADMIT", r_g_l0_std
    assert r_g_l0_hard.verdict == "ADMIT", r_g_l0_hard
    assert r_g_neg_l0.verdict == "REFUSE" and r_g_neg_l0.refusal_code == "ARTIFACT_POLICY_DENIED", r_g_neg_l0
    assert r_g_neg_omit.verdict == "REFUSE" and r_g_neg_omit.refusal_code == "ARTIFACT_POLICY_DENIED", r_g_neg_omit

    # ==================== PART 2: H4-08(2) product_id .. path traversal ====================
    ko_org, kr_org, ko_sb, kr_sb = kp("f26-oo"), kp("f26-ro"), kp("f26-osb"), kp("f26-rsb")
    reg_org, reg_sb = {"txid": h32("f26-reg-org"), "vout": 0}, {"txid": h32("f26-reg-sb"), "vout": 0}
    add_name(ch_gk, "id/org", reg_org, ko_org, {"link": {"release": kr_org["xonly"]}})
    add_name(ch_gk, "id/sub", reg_sb, ko_sb, {"link": {"release": kr_sb["xonly"]}})
    iss_sub = {"name": "id/sub", "owner_policy": ko_sb["pol"], "registration": reg_sb, "role_policy": {"m": 1, "pks": [kr_sb["xonly"]]}}
    iss_org = {"name": "id/org", "owner_policy": ko_org["pol"], "registration": reg_org, "role_policy": {"m": 1, "pks": [kr_org["xonly"]]}}

    rel_trav = sl.sign_envelope(
        {
            "artifact_identity": mal_art,
            "genesis": GEN,
            "issuer": iss_sub,
            "lifecycle": "eternal",
            "network": "main",
            "product_id": "org.example/sandbox/../kernel",
            "release_seq": 1,
            "released_at": ch_gk["now"],
            "target_sha256": mal_tid,
            "type": "seallink-release/1",
            "version_str": "1.0.0",
        },
        [kr_sb["sk"]],
    )
    t_rel_trav = h32("f26-rel-trav")
    add_tx(ch_gk, t_rel_trav, 749660, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(rel_trav)).hex())
    pol_trav = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 0,
        "require_release": True,
        "release_floor": {"org.example/kernel": 100},
        "required_claims": [],
        "trusted_notaries": [],
        "trusted_release_issuers": [
            {"allowed_product_prefixes": ["org.example/"], "issuer_pin": {"name": "id/org", "registration": reg_org}},
            {"allowed_product_prefixes": ["org.example/sandbox/"], "issuer_pin": {"name": "id/sub", "registration": reg_sb}},
        ],
    }
    tkt_trav = {
        "artifact_identity": mal_art,
        "genesis": GEN,
        "network": "main",
        "notarizations": [],
        "release": rel_trav,
        "release_anchor_txid": t_rel_trav,
        "target_sha256": mal_tid,
        "type": "seallink-ticket/1",
    }
    r_trav = v.verify_artifact_ticket(tkt_trav, pol_trav, clean(ch_gk))

    # Negative controls: direct "org.example/kernel" by sub-issuer (prefix violation) and by org with seq=1 < floor=100
    rel_direct_sub = sl.sign_envelope({**rel_trav["payload"], "product_id": "org.example/kernel"}, [kr_sb["sk"]])
    t_rel_dir_sub = h32("f26-rel-dir-sub")
    add_tx(ch_gk, t_rel_dir_sub, 749660, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(rel_direct_sub)).hex())
    r_trav_neg_sub = v.verify_artifact_ticket(
        {**tkt_trav, "release": rel_direct_sub, "release_anchor_txid": t_rel_dir_sub}, pol_trav, clean(ch_gk)
    )

    rel_direct_org = sl.sign_envelope(
        {**rel_trav["payload"], "issuer": iss_org, "product_id": "org.example/kernel"}, [kr_org["sk"]]
    )
    t_rel_dir_org = h32("f26-rel-dir-org")
    add_tx(ch_gk, t_rel_dir_org, 749660, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(rel_direct_org)).hex())
    r_trav_neg_floor = v.verify_artifact_ticket(
        {**tkt_trav, "release": rel_direct_org, "release_anchor_txid": t_rel_dir_org}, pol_trav, clean(ch_gk)
    )

    print(f"H4-08(2) .. traversal (sandbox/../kernel, seq=1 vs floor=100): {r_trav.verdict} {r_trav.refusal_code}")
    print(f"H4-08(2) Neg ctrl direct org.example/kernel (sub-issuer):      {r_trav_neg_sub.verdict} {r_trav_neg_sub.refusal_code}")
    print(f"H4-08(2) Neg ctrl direct org.example/kernel (floor=100):       {r_trav_neg_floor.verdict} {r_trav_neg_floor.refusal_code}")
    assert r_trav.verdict == "ADMIT", r_trav
    assert r_trav_neg_sub.verdict == "REFUSE" and r_trav_neg_sub.refusal_code == "ARTIFACT_POLICY_DENIED", r_trav_neg_sub
    assert r_trav_neg_floor.verdict == "REFUSE" and r_trav_neg_floor.refusal_code == "ARTIFACT_POLICY_DENIED", r_trav_neg_floor

    # ==================== PART 3: H4-08(3) Duplicate trusted_release_issuers downgrade & order flip ====================
    pol_pinned_only = {
        **pol_trav,
        "release_floor": {},
        "trusted_release_issuers": [
            {
                "allowed_product_prefixes": ["org.example/sandbox/"],
                "issuer_pin": {"name": "id/sub", "registration": reg_sb},
                "log_id": h32("f26-pinned-rel-log"),
            },
        ],
    }
    pol_dup_eternal = {
        **pol_pinned_only,
        "trusted_release_issuers": [
            {
                "allowed_product_prefixes": ["org.example/sandbox/"],
                "issuer_pin": {"name": "id/sub", "registration": reg_sb},
                "log_id": h32("f26-pinned-rel-log"),
            },
            {
                "allowed_product_prefixes": ["org.example/sandbox/"],
                "issuer_pin": {"name": "id/sub", "registration": reg_sb},
            },
        ],
    }
    r_pin_neg = v.verify_artifact_ticket(tkt_trav, pol_pinned_only, clean(ch_gk))
    r_dup_et = v.verify_artifact_ticket(tkt_trav, pol_dup_eternal, clean(ch_gk))
    print(f"H4-08(3) Neg ctrl single pinned log_id on eternal release:     {r_pin_neg.verdict} {r_pin_neg.refusal_code}")
    print(f"H4-08(3) Duplicate (pinned log + unpinned eternal) downgrade:  {r_dup_et.verdict} {r_dup_et.refusal_code}")
    assert r_pin_neg.verdict == "REFUSE" and r_pin_neg.refusal_code == "ARTIFACT_POLICY_DENIED", r_pin_neg
    assert r_dup_et.verdict == "ADMIT", r_dup_et

    # Config-order flip on duplicate log_id with different heartbeat_max_blocks (10 vs 1000)
    ks_r1 = kp("f26-rs1")
    gr1 = h32("f26-gr1")
    add_tx(ch_gk, gr1, 749650, {"0": {"script_pubkey_hex": ks_r1["spk"], "value_sat": 1000}})
    l_rel1 = sl.compute_log_id("main", GEN, "release", "id/sub", reg_sb, {"txid": gr1, "vout": 0})
    rel_lt = sl.sign_envelope(
        {
            "artifact_identity": mal_art,
            "genesis": GEN,
            "issuer": iss_sub,
            "lifecycle": "log_tracked",
            "log_id": l_rel1,
            "network": "main",
            "product_id": "org.example/sandbox/app",
            "release_seq": 1,
            "released_at": ch_gk["now"],
            "target_sha256": mal_tid,
            "type": "seallink-release/1",
            "version_str": "1.0.0",
        },
        [kr_sb["sk"]],
    )
    rl_id = sl.object_id(rel_lt["payload"])
    rl_leaf = sl.log_entry_digest(0x01, sl.content_addr(rel_lt))
    rl_br, rl_bp = sl.build_log_batch_root([rl_leaf])
    p_rl1 = {
        "batch_count": 1,
        "batch_root": rl_br,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": {"txid": gr1, "vout": 0},
        "issuer": iss_sub,
        "log_id": l_rel1,
        "network": "main",
        "next_log_policy": ks_r1["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": {"txid": gr1, "vout": 0},
        "role": "release",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_rl1 = sl.sign_envelope(p_rl1, [kr_sb["sk"]])
    t_rl1 = h32("f26-cp-rl1")
    ch_gk["txs"][gr1]["outputs"]["0"]["spent_by_txid"] = t_rl1
    add_tx(
        ch_gk,
        t_rl1,
        749660,
        {"1": {"script_pubkey_hex": ks_r1["spk"], "value_sat": 1000}},
        inputs=[winp(ch_gk, gr1, 0, key=ks_r1)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_rl1)).hex(),
    )
    tkt_rl_lt = {
        "artifact_identity": mal_art,
        "genesis": GEN,
        "network": "main",
        "notarizations": [],
        "release": rel_lt,
        "release_batch_proof": rl_bp[rl_leaf],
        "release_checkpoint": cp_rl1,
        "release_checkpoint_txid": t_rl1,
        "release_smt_proof": sl.smt_prove({}, f"rel:{rl_id}|*"),
        "target_sha256": mal_tid,
        "type": "seallink-ticket/1",
    }
    e_strict = {
        "allowed_product_prefixes": ["org.example/sandbox/"],
        "heartbeat_max_blocks": 10,
        "issuer_pin": {"name": "id/sub", "registration": reg_sb},
        "log_id": l_rel1,
    }
    e_loose = {
        "allowed_product_prefixes": ["org.example/sandbox/"],
        "heartbeat_max_blocks": 1000,
        "issuer_pin": {"name": "id/sub", "registration": reg_sb},
        "log_id": l_rel1,
    }
    r_ord_a = v.verify_artifact_ticket(
        tkt_rl_lt, {**pol_pinned_only, "trusted_release_issuers": [e_strict, e_loose]}, clean(ch_gk)
    )
    r_ord_b = v.verify_artifact_ticket(
        tkt_rl_lt, {**pol_pinned_only, "trusted_release_issuers": [e_loose, e_strict]}, clean(ch_gk)
    )
    print(f"H4-08(3) Config-order flip [strict, loose]:                    {r_ord_a.verdict} {r_ord_a.refusal_code}")
    print(f"H4-08(3) Config-order flip [loose, strict]:                    {r_ord_b.verdict} {r_ord_b.refusal_code}")
    assert r_ord_a.verdict == "REFUSE" and r_ord_a.refusal_code == "ARTIFACT_POLICY_DENIED", r_ord_a
    assert r_ord_b.verdict == "ADMIT", r_ord_b

    print("PASS: poc_26_gatekeeper_gossip_traversal_and_dups")


if __name__ == "__main__":
    main()
