#!/usr/bin/env python3
"""PoC for H-29 [HIGH — Class II Spec-Only / Clean-Room Divergence]:
SPEC-04 §3.5(2) (L157) permits `0x0f` `retain_active` to carry forward a `zero_authority`
guardian outpoint into Revision R+1, but NEVER explicitly mandates:
  (1) preserving the retained slot's state as `zero_authority` (rather than setting `active`), nor
  (2) verifying `sspec.guardian_id == prev_slot.guardian_id`!

Empirical verification on unmodified tools/seallink_verifier.py (L10318-10356):
  - Positive Class-II proof (1): When Slot 1 in Rev 1 enters `zero_authority` (missing
    incoming 0x01/0x02 assent anchor) and Rev 2 `0x0f` retains it via `retain_active`,
    tools/ L10356 preserves `state == "zero_authority"` via `copy.deepcopy(prev_s)`
    (refusing ward grants with GUARDIAN_INACTIVE). A clean-room impl following SPEC-04 §3.5(2)
    L157 that sets `state = "active"` upon `retain_active` launders an unassented guardian!
  - Positive Class-II proof (2): When Rev 2 `retain_active` cites a mismatched `guardian_id`,
    tools/ L10350 burns Slot 1 (`contested_burned`) — also unwritten in SPEC-04 §3.5(2).
  - Negative control: When Slot 1 in Rev 1 HAS a valid 0x01 incoming assent anchor (`active`),
    Rev 2 `retain_active` keeps `state == "active"` and ADMITS a Rev-2 ward grant approval!

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §3.4(4) (L130, L138, L144), §3.5(2) (L157)
Impl citations:
  - tools/seallink_verifier.py L10315-10357
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h29:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h29:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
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
                "block_hash": bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": ftx,
        "_fund_k": fk,
    }


def w_in(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_in(ch)],
        "outputs": outs,
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema must be enabled"
    ch = make_chain(tip_h=750000)
    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kw_o, kg1_o, kg1_gr, kg1_s = kp("ward-o"), kp("g1-o"), kp("g1-gr"), kp("g1-s")
    kd, ka, kc, k_bs, k_ss = kp("disp"), kp("arb"), kp("chal"), kp("bseal"), kp("sseal")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = h32("bseal"), h32("sseal"), h32("ros"), h32("vac"), h32("rseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    disc_salt = h32("g1-disc")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 10,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    w_bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(ch, w_bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    # Activate G_1 on Slot 1 at h=748700
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_id = sl.object_id(g1_rec_p)
    g1_as_p = {
        "expires_at": ch["block_times"]["748700"] + 3600,
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["748700"] - 60,
        "network": "main",
        "nonce": h32("g1-in-assent"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": g1_id,
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_as_env = sl.sign_envelope(g1_as_p, [kg1_gr["sk"]])
    act_tx = h32("g1-act-tx")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        ch, act_tx, 748700,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )
    ga_anc_tx = h32("g1-as-0x01")
    add_tx(ch, ga_anc_tx, 748700, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(g1_as_env)).hex())

    # Rev 2 (0x0f) retains Slot 1 via retain_active
    rev2_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 10,
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "network": "main",
        "next_roster_policy": vac_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": ros_tx, "vout": 0},
        "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "retain_active", "active_outpoint": {"txid": act_tx, "vout": 1}, "guardian_id": g1_id, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    rev2_env = sl.sign_envelope(rev2_p, [ki_cred["sk"]])
    rev2_tx = h32("ros-rev2")
    ch["txs"][ros_tx]["outputs"]["0"]["spent_by_txid"] = rev2_tx
    add_tx(
        ch, rev2_tx, 748800,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": ros_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(rev2_env)).hex(),
    )

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # Build a Rev-2 ward grant envelope signed by G_1 on Slot 1
    grant_p = {
        "capabilities": [{"action": "mail/list", "target": "mailbox:id/ward1:inbox"}],
        "executor": {"key": kp("exec")["xonly"], "name": "d/mail"},
        "genesis": GENESIS,
        "guardian_context": {"event_class": "routine_read", "origin_id": oid, "revision": 2, "ward_name": "id/ward1"},
        "issuer": {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg},
        "network": "main",
        "nonce": h32("g-nonce"),
        "not_after_height": 750010,
        "not_before_height": 749999,
        "recent_block": bh(749999),
        "recipient": {"key": kp("rcpt")["xonly"], "mode": "key"},
        "revocation": {"mode": "window_only"},
        "type": "seallink-grant/1",
    }
    grant_env = sl.sign_guardian_envelope(
        grant_p, [{"guardian_name": "id/g1", "revision": 2, "signers": [kg1_gr["sk"]], "slot": 1}]
    )

    # ------------------------------------------------------------------
    # POSITIVE CLASS-II PROOF (1): Missing incoming guardian_assent_anchors ->
    # Slot 1 enters zero_authority in Rev 1; tools/ L10356 preserves zero_authority
    # across 0x0f retain_active (refusing ward grant with GUARDIAN_INACTIVE),
    # whereas SPEC-04 §3.5(2) L157 fails to require preserving zero_authority!
    # ------------------------------------------------------------------
    ob_za = {
        "guardian_assent_anchors": {},
        "guardian_assents": [g1_as_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "roster_records": [rev2_env],
    }
    st_za, err_za = v.verify_origin_and_status(ob_za, clean_ch(ch))
    assert err_za is None and st_za is not None and st_za["roster"]["revision"] == 2, (st_za, err_za)
    assert st_za["slots"][1]["state"] == "zero_authority", st_za["slots"][1]
    ok_za, gerr_za, _ = v.verify_ward_approvals(grant_env, st_za, clean_ch(ch))
    assert not ok_za and gerr_za == "GUARDIAN_INACTIVE", (ok_za, gerr_za)
    print(f"PASS [Class-II proof-1]: tools/ L10356 preserves zero_authority across 0x0f retain_active (slot state=zero_authority, ward grant->{gerr_za}) — unwritten in SPEC-04 §3.5(2) L157!")

    # ------------------------------------------------------------------
    # POSITIVE CLASS-II PROOF (2): Mismatched guardian_id in 0x0f retain_active ->
    # tools/ L10350 burns Slot 1 (contested_burned) — also unwritten in SPEC-04 §3.5(2) L157!
    # ------------------------------------------------------------------
    ch_bad_gid = copy.deepcopy(ch)
    rev2_bad_p = {**rev2_p, "slots": [{"action": "retain_active", "active_outpoint": {"txid": act_tx, "vout": 1}, "guardian_id": h32("wrong-gid"), "slot": 1}]}
    rev2_bad_env = sl.sign_envelope(rev2_bad_p, [ki_cred["sk"]])
    ch_bad_gid["txs"][rev2_tx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x0f, sl.content_addr(rev2_bad_env)).hex()
    ob_bad_gid = {**ob_za, "guardian_assent_anchors": {g1_id: ga_anc_tx}, "roster_records": [rev2_bad_env]}
    st_bg, err_bg = v.verify_origin_and_status(ob_bad_gid, clean_ch(ch_bad_gid))
    assert err_bg is None and st_bg is not None and st_bg["slots"][1]["state"] == "contested_burned", (st_bg, err_bg)
    print("PASS [Class-II proof-2]: tools/ L10350 burns retain_active with mismatched guardian_id (state=contested_burned) — unwritten in SPEC-04 §3.5(2) L157!")

    # ------------------------------------------------------------------
    # NEGATIVE CONTROL: With valid 0x01 incoming assent anchor, Slot 1 stays active
    # across 0x0f retain_active and ADMITS the Rev-2 ward grant!
    # ------------------------------------------------------------------
    ob_ok = {**ob_za, "guardian_assent_anchors": {g1_id: ga_anc_tx}}
    st_ok, err_ok = v.verify_origin_and_status(ob_ok, clean_ch(ch))
    assert err_ok is None and st_ok is not None and st_ok["slots"][1]["state"] == "active", (st_ok, err_ok)
    ok_g, gerr_g, _ = v.verify_ward_approvals(grant_env, st_ok, clean_ch(ch))
    assert ok_g and gerr_g is None, (ok_g, gerr_g)
    print("PASS [negative-control]: Valid active slot retained via 0x0f stays active and ADMITS Rev-2 ward grant")


if __name__ == "__main__":
    main()
