#!/usr/bin/env python3
"""PoC for F-17 (NEW-S3-03, Class I HIGH):
Ward active binding skips _verify_active_binding_custody_and_owner and freezes
effective_binding at the original binding object (tools/seallink_verifier.py:7737-8497, 8490).

(A) Expired / custody-broken / hijacked ward still returns ADMIT:
    - Expired id/b1 (expires_at_height=749000 < tip=750000): verify_origin_and_status
      returns (None, capacity="ward").
    - Custody-broken (sighash=0x02) + hijacked owner (kb4) + alien link.origin="ff"*32:
      verify_origin_and_status returns (None, capacity="ward") AND verify_termination
      (which never calls resolve_name) returns ADMIT!
    - Negative control: autonomous origin with identical custody break + alien
      link.origin="ff"*32 returns ORIGIN_BINDING_INVALID.

(B) Clean 2-step childhood owner_policy rotation (kb1 -> kb_new + self-confirm)
    freezes effective_binding["owner_policy"] at kb1 and permanently bricks
    verify_statement under BOTH kb_new (REFUSE / ORIGIN_UNVERIFIED) and stale
    kb1 (REFUSE / NAME_OWNER_MISMATCH).
    - Negative control: unrotated ward under kb1 returns ADMIT.
"""
import copy
import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = sv.make_segwit_input("0" * 64, 0, sighash=0x01)["witness"][0]


def _h32(tag: str) -> str:
    return hashlib.sha256(f"f17:{tag}".encode()).hexdigest()


def _bh(h: int) -> str:
    return _h32(f"bh-{h}")


def _kp(tag: str) -> dict:
    sk = sl.deterministic_privkey(f"f17:{tag}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    p2wpkh_spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": xonly,
        "owner_pol": owner_pol,
        "p2wpkh_spk": p2wpkh_spk,
    }


def _make_chain(tip_h: int = 750000, now: int = 1800000000) -> dict:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("default-funder")
    fund_txid = _h32("default-fund-tx")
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
                "block_hash": _bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 100000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _clean_ch(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})


def _w_input(ch: dict, prev_txid=None, prev_vout: int = 0, key_info=None) -> dict:
    if prev_txid is None:
        prev_txid, key_info = ch["_fund_txid"], ch["_fund_k"]
    pout = ch["txs"][prev_txid]["outputs"][str(prev_vout)]
    return sv.make_segwit_input(
        prev_txid,
        prev_vout,
        witness_extra=[key_info["pk33"]],
        prevout_script_pubkey_hex=pout["script_pubkey_hex"],
    )


def _add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs=None, opreturn_hex=None, version: int = 2) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "confirmed_height": h,
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
        "version": version,
    }


def _add_name(ch: dict, name: str, reg: dict, owner_pol: dict, val_dict: dict, first_h: int = 748000, upd_h: int = 748100) -> dict:
    rec = sv.make_name_history(name, reg, owner_pol, val_dict, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"][name] = rec
    return rec


def main() -> None:
    ki_o, ki_cred = _kp("oi-o"), _kp("oi-cred")
    kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
    kg1_o, kg1_gr, kg1_s = _kp("g1-o"), _kp("g1-gr"), _kp("g1-s")
    kb1, kb4, kb_new = _kp("b1"), _kp("b4-hijack"), _kp("b-new")
    kcp_o, kcp_gr = _kp("cp-o"), _kp("cp-gr")
    k_bs, k_ss = _kp("bs"), _kp("ss")

    iss_reg = {"txid": _h32("oi-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {
        "name": "id/reg",
        "owner_policy": ki_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
    }
    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    cp_reg = {"txid": _h32("cp-fu"), "vout": 0}
    peer_pin = {"name": "id/cp", "owner_policy": kcp_o["owner_pol"], "registration": cp_reg}

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    vac_spk_h = vac_spk.hex()
    act1_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act1_spk, _ = sl.compile_script_policy(act1_pol)
    act1_spk_h = act1_spk.hex()

    v = sv.Tier1Verifier(
        operator_min_depth=6,
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    # Build clean ward base chain ch_ward
    ch_ward = _make_chain(tip_h=750000)
    _add_name(ch_ward, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    _add_name(ch_ward, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}})
    _add_name(ch_ward, "id/cp", cp_reg, kcp_o["owner_pol"], {"link": {"grant": kcp_gr["xonly"]}})

    bs4, ss4, ros4, vac4, rs4 = [_h32(x) for x in ("bs", "ss", "ros", "vac", "rs")]
    for txid_x, spk_x in [
        (bs4, k_bs["p2wpkh_spk"]),
        (ss4, k_ss["p2wpkh_spk"]),
        (ros4, vac_spk_h),
        (vac4, vac_spk_h),
        (rs4, vac_spk_h),
    ]:
        _add_tx(ch_ward, txid_x, 748200, {"0": {"script_pubkey_hex": spk_x, "value_sat": 1000}})

    disc4 = _h32("d1")
    q_one = {"den": 1, "min": 1, "num": 1}
    o4_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs4, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros4, "vout": 0},
            "slots": [
                {
                    "initial_guardian_commitment": sl.clause_commit(disc4, g1_pin),
                    "slot": 1,
                    "vacant_utxo": {"txid": vac4, "vout": 0},
                }
            ],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rs4, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss4, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    o4_env = sl.sign_envelope(o4_p, [ki_cred["sk"]])
    o4_id = sl.object_id(o4_p)
    o4_atx = _h32("atx")
    _add_tx(ch_ward, o4_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o4_env)).hex())

    b1_4 = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": o4_id,
        "owner_policy": kb1["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_4_tx = _h32("btx")
    ch_ward["txs"][bs4]["outputs"]["0"]["spent_by_txid"] = b1_4_tx
    _add_tx(
        ch_ward,
        b1_4_tx,
        748500,
        {},
        inputs=[_w_input(ch_ward, bs4, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(b1_4), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(),
    )
    _add_name(ch_ward, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": o4_id}}, first_h=748400, upd_h=748600)

    g4_rec_p = {
        "activation_mode": "initial",
        "active_policy": act1_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": o4_id,
        "prev_outpoint": {"txid": vac4, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g4_rec_env = sl.sign_envelope(g4_rec_p, [ki_cred["sk"]])
    act4_tx = _h32("act")
    ch_ward["txs"][vac4]["outputs"]["0"]["spent_by_txid"] = act4_tx
    _add_tx(
        ch_ward,
        act4_tx,
        748700,
        {"1": {"script_pubkey_hex": act1_spk_h, "value_sat": 1000}},
        inputs=[{"prev_txid": vac4, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g4_rec_env)).hex(),
    )
    ref_t = ch_ward["block_times"]["748700"]
    ga4_ok = sl.sign_envelope(
        {
            "expires_at": ref_t + 3600,
            "genesis": GENESIS,
            "issued_at": ref_t - 60,
            "network": "main",
            "nonce": _h32("ga"),
            "party_id": "g1",
            "party_name": "id/g1",
            "party_role": "guardian",
            "target_id": sl.object_id(g4_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [kg1_gr["sk"]],
    )
    ob_ward = {
        "guardian_assents": [ga4_ok],
        "guardian_records": [g4_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc4}},
        "name_binding": b1_4,
        "name_binding_txid": b1_4_tx,
        "origin": o4_env,
        "origin_anchor_txid": o4_atx,
    }

    # =========================================================================
    # Part (A): Expired / custody-broken / hijacked ward still returns ADMIT
    # =========================================================================
    # (A1) Expired ward name (expires_at_height=749000 < tip=750000) -> ADMIT
    ch_exp = copy.deepcopy(ch_ward)
    ch_exp["names"]["id/b1"]["expires_at_height"] = 749000
    st_exp, err_exp = v.verify_origin_and_status(ob_ward, _clean_ch(ch_exp))
    print(f"(A1) EXPLOIT expired ward verify_origin_and_status: err={err_exp}, cap={st_exp['capacity']}")
    assert err_exp is None and st_exp["capacity"] == "ward"

    # (A2) Custody-broken (sighash=0x02) + hijacked owner (kb4) + alien link.origin="ff"*32 -> ADMIT!
    alien_val = sl.jcs_encode({"link": {"origin": "ff" * 32}})
    ch_brk = copy.deepcopy(ch_ward)
    ch_brk["names"]["id/b1"]["updates"].append(
        {
            "block_hash": _bh(749100),
            "block_time": ch_brk["block_times"]["749100"],
            "confirmed_height": 749100,
            "op": "NAME_UPDATE",
            "owner_policy": kb4["owner_pol"],
            "prev_input": {
                "sighash_bytes": [2],  # SIGHASH_NONE custody break!
                "txid": ch_brk["names"]["id/b1"]["updates"][-1]["txid"],
                "vout": 0,
                "witness_policy": kb1["owner_pol"],
            },
            "txid": _h32("ward-hijack"),
            "vout": 0,
            "value": alien_val.decode(),
            "output_script_hex": sl.encode_name_output(
                "NAME_UPDATE", sl.compile_script_policy(kb4["owner_pol"])[0], name=b"id/b1", value=alien_val
            ).hex(),
        }
    )
    st_brk, err_brk = v.verify_origin_and_status(ob_ward, _clean_ch(ch_brk))
    print(f"(A2) EXPLOIT broken/hijacked ward verify_origin_and_status: err={err_brk}, cap={st_brk['capacity']}")
    assert err_brk is None and st_brk["capacity"] == "ward"

    c_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kb1["pk33"], kcp_o["pk33"])}
    c_spk, _ = sl.compile_script_policy(c_pol)
    c_tx = _h32("contract-seal")
    _add_tx(ch_brk, c_tx, 748950, {"0": {"script_pubkey_hex": c_spk.hex(), "value_sat": 1000}})
    contract = {
        "clause_commitments": [sl.clause_commit(_h32("cl"), {"text": "t", "title": "t"})],
        "contract_salt": _h32("csalt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/b1", "owner_policy": kb1["owner_pol"], "registration": b1_reg}, "party_id": "p1", "role": "client", "ward_origin_id": o4_id},
            {"name_pin": peer_pin, "party_id": "p2", "role": "provider", "signing_policy": {"m": 1, "pks": [kcp_gr["xonly"]]}},
        ],
        "profile": "seallink/service-v1",
        "seal": {"script_policy": c_pol, "txid": c_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 760000, "not_before_height": 748900},
    }
    term_p = {
        "contract_id": sl.object_id(contract),
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": o4_id, "revision": 1, "ward_name": "id/b1"},
        "issued_at": ch_brk["now"] - 60,
        "network": "main",
        "reason": "end",
        "termination_branch": "either_party",
        "type": "seallink-termination/1",
    }
    term_dig = sl.guardian_approval_digest(term_p, 1, "id/g1")
    term_env = {
        "guardian_approvals": [
            {
                "guardian_name": "id/g1",
                "revision": 1,
                "signatures": {
                    "policy": {"m": 1, "pks": [kg1_gr["xonly"]]},
                    "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(term_dig, kg1_gr["sk"])}],
                },
                "slot": 1,
            }
        ],
        "payload": term_p,
    }
    r_term_brk = v.verify_termination(term_env, contract, _clean_ch(ch_brk), origin_bundle=ob_ward)
    print(f"(A2) EXPLOIT broken/hijacked ward verify_termination: verdict={r_term_brk.verdict}, code={r_term_brk.refusal_code}")
    assert r_term_brk.verdict == "ADMIT" and r_term_brk.refusal_code is None

    # (A) NEGATIVE CONTROL: Autonomous origin with identical custody break + hijacked owner + alien link.origin="ff"*32
    ch_auto = _make_chain(tip_h=750000)
    _add_name(ch_auto, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    _add_tx(ch_auto, bs4, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch_auto, ss4, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch_auto, rs4, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
    o_auto_p = {k: val for k, val in o4_p.items() if k != "guardian_policy"}
    o_auto_p["origin_class"] = "person"
    o_auto_env = sl.sign_envelope(o_auto_p, [ki_cred["sk"]])
    o_auto_id = sl.object_id(o_auto_p)
    _add_tx(ch_auto, o4_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o_auto_env)).hex())
    b1_auto = {**b1_4, "origin_id": o_auto_id}
    ch_auto["txs"][bs4]["outputs"]["0"]["spent_by_txid"] = b1_4_tx
    _add_tx(
        ch_auto,
        b1_4_tx,
        748500,
        {},
        inputs=[_w_input(ch_auto, bs4, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(b1_auto), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(),
    )
    _add_name(ch_auto, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": o_auto_id}}, first_h=748400, upd_h=748600)
    ch_auto["names"]["id/b1"]["updates"].append(
        {
            "block_hash": _bh(749100),
            "block_time": ch_auto["block_times"]["749100"],
            "confirmed_height": 749100,
            "op": "NAME_UPDATE",
            "owner_policy": kb4["owner_pol"],
            "prev_input": {
                "sighash_bytes": [2],
                "txid": ch_auto["names"]["id/b1"]["updates"][-1]["txid"],
                "vout": 0,
                "witness_policy": kb1["owner_pol"],
            },
            "txid": _h32("auto-hijack"),
            "vout": 0,
            "value": alien_val.decode(),
            "output_script_hex": sl.encode_name_output(
                "NAME_UPDATE", sl.compile_script_policy(kb4["owner_pol"])[0], name=b"id/b1", value=alien_val
            ).hex(),
        }
    )
    ob_auto = {"name_binding": b1_auto, "name_binding_txid": b1_4_tx, "origin": o_auto_env, "origin_anchor_txid": o4_atx}
    st_auto_brk, err_auto_brk = v.verify_origin_and_status(ob_auto, _clean_ch(ch_auto))
    print(f"(A) NEG_CTRL autonomous origin with identical custody break + alien link.origin: err={err_auto_brk}, state={st_auto_brk}")
    assert err_auto_brk == "ORIGIN_BINDING_INVALID" and st_auto_brk is None

    # =========================================================================
    # Part (B): Clean 2-step childhood owner_policy rotation (kb1 -> kb_new)
    # freezes effective_binding at kb1 and bricks verify_statement under both keys
    # =========================================================================
    ch_rot = copy.deepcopy(ch_ward)
    rot1_tx = _h32("rot1")
    rot2_tx = _h32("rot2")
    val_orig_b = sl.jcs_encode({"link": {"origin": o4_id}})
    ch_rot["names"]["id/b1"]["updates"].extend(
        [
            {
                "block_hash": _bh(749100),
                "block_time": ch_rot["block_times"]["749100"],
                "confirmed_height": 749100,
                "op": "NAME_UPDATE",
                "owner_policy": kb_new["owner_pol"],
                "prev_input": {
                    "sighash_bytes": [1],
                    "txid": ch_rot["names"]["id/b1"]["updates"][-1]["txid"],
                    "vout": 0,
                    "witness_policy": kb1["owner_pol"],
                },
                "txid": rot1_tx,
                "vout": 0,
                "value": val_orig_b.decode(),
                "output_script_hex": sl.encode_name_output(
                    "NAME_UPDATE", sl.compile_script_policy(kb_new["owner_pol"])[0], name=b"id/b1", value=val_orig_b
                ).hex(),
            },
            {
                "block_hash": _bh(749101),
                "block_time": ch_rot["block_times"]["749101"],
                "confirmed_height": 749101,
                "op": "NAME_UPDATE",
                "owner_policy": kb_new["owner_pol"],
                "prev_input": {
                    "sighash_bytes": [1],
                    "txid": rot1_tx,
                    "vout": 0,
                    "witness_policy": kb_new["owner_pol"],
                },
                "txid": rot2_tx,
                "vout": 0,
                "value": val_orig_b.decode(),
                "output_script_hex": sl.encode_name_output(
                    "NAME_UPDATE", sl.compile_script_policy(kb_new["owner_pol"])[0], name=b"id/b1", value=val_orig_b
                ).hex(),
            },
        ]
    )

    # Confirm the 2-step rotation is clean under resolve_name
    nr_new, nerr_new = v.resolve_name(
        "id/b1", _clean_ch(ch_rot), expected_owner_policy=kb_new["owner_pol"], expected_registration=b1_reg
    )
    assert nerr_new is None and nr_new is not None

    st_rot, err_rot = v.verify_origin_and_status(ob_ward, _clean_ch(ch_rot))
    assert err_rot is None
    eff_frozen_at_old = st_rot["effective_binding"]["owner_policy"] == kb1["owner_pol"]
    assert eff_frozen_at_old

    def try_ward_stmt(ch_x: dict, op_pol: dict):
        sp = {
            "genesis": GENESIS,
            "guardian_context": {"event_class": "contract_assent", "origin_id": o4_id, "revision": 1, "ward_name": "id/b1"},
            "issuer": {"name": "id/b1", "owner_policy": op_pol, "registration": b1_reg},
            "network": "main",
            "not_after": ch_x["now"] + 3600,
            "not_before": ch_x["now"] - 60,
            "seq": 1,
            "statement_kind": "identity-link",
            "subject": {"peer": peer_pin, "relation": "contact"},
            "type": "seallink-statement/1",
        }
        d = sl.guardian_approval_digest(sp, 1, "id/g1")
        env = {
            "guardian_approvals": [
                {
                    "guardian_name": "id/g1",
                    "revision": 1,
                    "signatures": {
                        "policy": {"m": 1, "pks": [kg1_gr["xonly"]]},
                        "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(d, kg1_gr["sk"])}],
                    },
                    "slot": 1,
                }
            ],
            "payload": sp,
        }
        return v.verify_statement(env, _clean_ch(ch_x), origin_bundle=ob_ward)

    # (B) NEGATIVE CONTROL: unrotated ward under kb1 -> ADMIT
    r_ctrl = try_ward_stmt(ch_ward, kb1["owner_pol"])
    # (B) BUG: rotated ward bricked under BOTH kb_new (ORIGIN_UNVERIFIED) and kb1 (NAME_OWNER_MISMATCH)
    r_new = try_ward_stmt(ch_rot, kb_new["owner_pol"])
    r_old = try_ward_stmt(ch_rot, kb1["owner_pol"])
    print(
        f"(B) rotation bug: resolve_name_new={nerr_new} | eff_pol_frozen_at_kb1={eff_frozen_at_old} | "
        f"neg_ctrl_unrotated={r_ctrl.verdict} | rotated_kb_new=({r_new.verdict},{r_new.refusal_code}) | "
        f"rotated_kb1=({r_old.verdict},{r_old.refusal_code})"
    )
    assert r_ctrl.verdict == "ADMIT" and r_ctrl.refusal_code is None
    assert r_new.verdict == "REFUSE" and r_new.refusal_code == "ORIGIN_UNVERIFIED"
    assert r_old.verdict == "REFUSE" and r_old.refusal_code == "NAME_OWNER_MISMATCH"

    print("PASS: poc_17_ward_binding_custody_and_rotation_bug")


if __name__ == "__main__":
    main()
