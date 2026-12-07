#!/usr/bin/env python3
"""PoC for F-21 (H3-07 #3c, #1, #2, #3a, #4a, #4b): Emancipated Adult Contract
Lockout, Seal Schema Holes, Bogus b1_id Acceptance at seq=2, & Class II Gaps.

Covers:
  (a) H3-07 #3c (Class I HIGH — schemas/contract.schema.json:63-71;
      seallink_verifier.py:14203, 14251-14257, 14971):
      Ward party entries in contracts forbid signing_policy. After clean
      post-majority 0x0c emancipation to id/w2 (capacity='autonomous'):
        - Adult calling verify_termination with id/w2 link.grant -> REFUSE /
          WIRE_SIGNATURE.
        - Former guardian calling verify_termination -> REFUSE /
          GUARDIAN_QUORUM_UNMET.
        - _party_matches_actor(ward_party, adult_pin) -> False (vs True for
          obsolete id/w1).
        - Negative control: counterparty id/cp calling verify_termination ->
          ADMIT.
  (b) H3-07 #1 (Class I MEDIUM — schemas/origin.schema.json:24-27;
      schemas/guardian.schema.json:270; seallink_verifier.py:2346-2380):
      Origin.binding_seal (single_use_1_of_2), Origin.status_seal
      (guardian_slot_pending), and CapacityRecord.next_status_policy
      (guardian_slot_pending) all pass strict Draft 2020-12 schema validation
      and verify_origin_and_status. Negative control: an invalid template fails
      strict schema validation.
  (c) H3-07 #2 (Class I MEDIUM — seallink_verifier.py:5940-5975, 7632-7679):
      bind_tx 0x0c committing bogus_b1_id = 'aa'*32 != object_id(B_1) refuses
      ORIGIN_BINDING_INVALID at seq=1 (neg-control), then ADMITS id/w2 at seq=2
      under BOTH minimal bundle (omitting B_1) and full bundle (supplying B_1).
  (d) Class II divergences:
      #3a Anchored ward contract verified post-age-18 via historical at_time
          (seallink_verifier.py:6146 vs omission in SPEC-04:174-178): both
          PRE-18 and POST-18 return ADMIT.
      #4a Incoming guardian assent inverted window (expires_at < issued_at) and
          TTL > 72h (seallink_verifier.py:5245-5246 vs omission in SPEC-04:130):
          ctrl_ok -> active, inverted & ttl>72h -> zero_authority.
      #4b recovery_seal 257-hop off-by-one (seallink_verifier.py:6274):
          256 hops -> 256 events (no burn), 257 hops -> 258 events (burned at
          hop #258), 258 hops -> 258 events (burned), vs 256-hop cap on
          roster_seal:8328 and trace_slot:7908.
"""

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = sv.make_segwit_input("0" * 64, 0, sighash=0x01)["witness"][0]


def h32(tag: str) -> str:
    return sl.sha256(f"poc21:{tag}".encode()).hex()


def bh(height: int) -> str:
    return h32(f"bh-{height}")


def kp(tag: str) -> dict:
    sk = sl.deterministic_privkey(f"poc21:{tag}")
    pk33 = sl.compressed_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": owner_pol,
        "spk": sl.compile_script_policy(owner_pol)[0].hex(),
    }


def make_chain(tip_h: int = 750000, now: int = 1800000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = kp("default-funder")
    fund_txid = h32("default-fund-tx")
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
            fund_txid: {
                "block_hash": bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 100000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def to_cv(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def w_input(ch: dict, prev_txid: str | None = None, prev_vout: int = 0, key_info: dict | None = None) -> dict:
    if prev_txid is None:
        prev_txid, key_info = ch["_fund_txid"], ch["_fund_k"]
    pout = ch["txs"][prev_txid]["outputs"][str(prev_vout)]
    if key_info is not None:
        return sv.make_segwit_input(
            prev_txid,
            prev_vout,
            witness_extra=[key_info["pk33"]],
            prevout_script_pubkey_hex=pout["script_pubkey_hex"],
        )
    return sv.make_segwit_input(prev_txid, prev_vout, prevout_script_pubkey_hex=pout["script_pubkey_hex"])


def add_tx(
    ch: dict,
    txid: str,
    height: int | None,
    outputs: dict,
    inputs: list | None = None,
    opreturn_hex: str | None = None,
    version: int = 2,
) -> None:
    outs = dict(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx = {"inputs": inputs if inputs is not None else [w_input(ch)], "outputs": outs, "version": version}
    if height is not None:
        tx["confirmed_height"] = height
        tx["block_hash"] = bh(height)
        tx["block_time"] = ch["block_times"][str(height)]
    else:
        tx["in_mempool"] = True
    ch["txs"][txid] = tx


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_pol: dict,
    val_dict: dict,
    first_h: int = 748000,
    upd_h: int = 748100,
    extra_updates: list | None = None,
) -> dict:
    rec = sv.make_name_history(
        name,
        reg,
        owner_pol,
        val_dict,
        first_height=first_h,
        update_height=upd_h,
        extra_updates=extra_updates,
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    ki_o, ki_cred = kp("oi-o"), kp("oi-cred")
    kd, ka, kc = kp("disp"), kp("arb"), kp("chal")
    kg1_o, kg1_gr, kg1_s = kp("g1-o"), kp("g1-gr"), kp("g1-s")
    kw_o, kw2_o, kw2_gr = kp("w-o"), kp("w2-o"), kp("w2-gr")
    kcp_o, kcp_gr = kp("cp-o"), kp("cp-gr")
    k_bs, k_ss, k_extra = kp("bs"), kp("ss"), kp("ex")

    iss_reg = {"txid": h32("oi-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {
        "name": "id/reg",
        "owner_policy": ki_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
    }
    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    w_reg = {"txid": h32("w-fu"), "vout": 0}
    w2_reg = {"txid": h32("w2-fu"), "vout": 0}
    cp_reg = {"txid": h32("cp-fu"), "vout": 0}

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

    # ==================================================================
    # (a) & (d#3a) Anchored ward contract (PRE-18 & POST-18) + Emancipated Adult Lockout
    # ==================================================================
    def build_ward_contract_scenario(maj_unix_val: int) -> tuple:
        ch3 = make_chain(tip_h=750000, now=1800000000)
        maj_salt = h32("3-msalt")
        add_name(ch3, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
        add_name(ch3, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}})
        add_name(ch3, "id/cp", cp_reg, kcp_o["owner_pol"], {"link": {"grant": kcp_gr["xonly"]}})
        bs3, ss3, ros3, vac3, rs3 = [h32(f"3-{x}") for x in ("bs", "ss", "ros", "vac", "rs")]
        for txid_x, spk_x in [(bs3, k_bs["spk"]), (ss3, k_ss["spk"]), (ros3, vac_spk_h), (vac3, vac_spk_h), (rs3, vac_spk_h)]:
            add_tx(ch3, txid_x, 748200, {"0": {"script_pubkey_hex": spk_x, "value_sat": 1000}})
        disc3 = h32("3-d1")
        q_one = {"den": 1, "min": 1, "num": 1}
        o3_p = {
            "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs3, "vout": 0},
            "claims": {
                "intended_name": "id/w1",
                "intended_owner_policy": kw_o["owner_pol"],
                "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix_val}),
            },
            "genesis": GENESIS,
            "guardian_policy": {
                "appointment_delay_blocks": 144,
                "arbiter_pk": ka["pk33"],
                "challenger_pk": kc["pk33"],
                "disposer_pk": kd["pk33"],
                "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
                "revision": 1,
                "revision_size": 1,
                "roster_seal": {"script_policy": vac_pol, "txid": ros3, "vout": 0},
                "slots": [{"initial_guardian_commitment": sl.clause_commit(disc3, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac3, "vout": 0}}],
            },
            "issuer": iss_role_pin,
            "name_recovery": {
                "arbiter_pk": ka["pk33"],
                "delay_blocks": 144,
                "disposer_pk": kd["pk33"],
                "mode": "dual_party_delayed",
                "recovery_seal": {"script_policy": vac_pol, "txid": rs3, "vout": 0},
            },
            "network": "main",
            "origin_class": "person",
            "request_sha256": h32("3-req"),
            "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss3, "vout": 0},
            "subject_initial_key": kw_o["xonly"],
            "type": "seallink-origin/1",
        }
        o3_env = sl.sign_envelope(o3_p, [ki_cred["sk"]])
        o3_id = sl.object_id(o3_p)
        o3_atx = h32("3-atx")
        add_tx(ch3, o3_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o3_env)).hex())
        b1_3 = {
            "binding_mode": "initial",
            "genesis": GENESIS,
            "name": "id/w1",
            "network": "main",
            "origin_id": o3_id,
            "owner_policy": kw_o["owner_pol"],
            "registration": w_reg,
            "seq": 1,
            "type": "seallink-name-binding/1",
        }
        b1_3_tx = h32("3-btx")
        ch3["txs"][bs3]["outputs"]["0"]["spent_by_txid"] = b1_3_tx
        add_tx(
            ch3,
            b1_3_tx,
            748500,
            {},
            inputs=[w_input(ch3, bs3, 0, key_info=k_bs)],
            opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_3), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
        )
        add_name(ch3, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": o3_id}}, first_h=748400, upd_h=748600)
        g3_rec_p = {
            "activation_mode": "initial",
            "active_policy": act1_pol,
            "active_vout": 1,
            "genesis": GENESIS,
            "guardian": g1_pin,
            "issuer": iss_role_pin,
            "network": "main",
            "origin_id": o3_id,
            "prev_outpoint": {"txid": vac3, "vout": 0},
            "revision": 1,
            "slot": 1,
            "term": {"mode": "indefinite"},
            "type": "seallink-guardian/1",
        }
        g3_rec_env = sl.sign_envelope(g3_rec_p, [ki_cred["sk"]])
        g3_as_p = {
            "expires_at": ch3["block_times"]["748700"] + 3600,
            "genesis": GENESIS,
            "issued_at": ch3["block_times"]["748700"] - 60,
            "network": "main",
            "nonce": h32("3-ga"),
            "party_id": "g1",
            "party_name": "id/g1",
            "party_role": "guardian",
            "target_id": sl.object_id(g3_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        }
        g3_as_env = sl.sign_envelope(g3_as_p, [kg1_gr["sk"]])
        act3_tx = h32("3-act")
        ch3["txs"][vac3]["outputs"]["0"]["spent_by_txid"] = act3_tx
        add_tx(
            ch3,
            act3_tx,
            748700,
            {"1": {"script_pubkey_hex": act1_spk_h, "value_sat": 1000}},
            inputs=[{"prev_txid": vac3, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
            opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g3_rec_env)).hex(),
        )
        ob3 = {
            "guardian_assents": [g3_as_env],
            "guardian_records": [g3_rec_env],
            "initial_guardian_disclosures": {"1": {"salt_hex": disc3}},
            "majority_salt_hex": maj_salt,
            "name_binding": b1_3,
            "name_binding_txid": b1_3_tx,
            "opened_majority_unix": maj_unix_val,
            "origin": o3_env,
            "origin_anchor_txid": o3_atx,
        }
        c_seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kw_o["pk33"], kcp_o["pk33"])}
        c_seal_spk, _ = sl.compile_script_policy(c_seal_pol)
        c_seal_tx = h32("3-cseal")
        add_tx(ch3, c_seal_tx, 748950, {"0": {"script_pubkey_hex": c_seal_spk.hex(), "value_sat": 1000}})
        t_concl = ch3["block_times"]["749000"]
        w_c_p = {
            "clause_commitments": [sl.clause_commit(h32("cl-salt-0"), {"text": "Service terms", "title": "Main"})],
            "contract_salt": h32("3-csalt"),
            "genesis": GENESIS,
            "network": "main",
            "parties": [
                {"name_pin": {"name": "id/w1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}, "party_id": "p1", "role": "client", "ward_origin_id": o3_id},
                {"name_pin": {"name": "id/cp", "owner_policy": kcp_o["owner_pol"], "registration": cp_reg}, "party_id": "p2", "role": "provider", "signing_policy": {"m": 1, "pks": [kcp_gr["xonly"]]}},
            ],
            "profile": "seallink/service-v1",
            "seal": {"script_policy": c_seal_pol, "txid": c_seal_tx, "vout": 0},
            "type": "seallink-contract/1",
            "window": {"not_after_height": 760000, "not_before_height": 748900},
        }
        w_cid = sl.object_id(w_c_p)
        as_w_p = {
            "expires_at": t_concl + 3600,
            "genesis": GENESIS,
            "guardian_context": {"event_class": "contract_assent", "origin_id": o3_id, "revision": 1, "ward_name": "id/w1"},
            "issued_at": t_concl - 60,
            "network": "main",
            "nonce": h32("3-aw"),
            "party_id": "p1",
            "party_name": "id/w1",
            "party_role": "client",
            "target_id": w_cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        as_w_dig = sl.guardian_approval_digest(as_w_p, 1, "id/g1")
        as_w_env = {
            "guardian_approvals": [
                {
                    "guardian_name": "id/g1",
                    "revision": 1,
                    "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(as_w_dig, kg1_gr["sk"])}]},
                    "slot": 1,
                }
            ],
            "payload": as_w_p,
        }
        as_cp_p = {
            "expires_at": t_concl + 3600,
            "genesis": GENESIS,
            "issued_at": t_concl - 60,
            "network": "main",
            "nonce": h32("3-acp"),
            "party_id": "p2",
            "party_name": "id/cp",
            "party_role": "provider",
            "target_id": w_cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        as_cp_env = sl.sign_envelope(as_cp_p, [kcp_gr["sk"]])
        aw_tx, acp_tx, concl_tx = h32("3-awtx"), h32("3-acptx"), h32("3-concl")
        add_tx(ch3, aw_tx, 748999, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(as_w_env)).hex())
        add_tx(ch3, acp_tx, 748999, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(as_cp_env)).hex())
        add_tx(ch3, concl_tx, 749000, {}, opreturn_hex=sl.encode_opreturn(0x07, w_cid).hex())
        assent_anchors = {"p1": {"txid": aw_tx}, "p2": {"txid": acp_tx}}
        r_concl = v.verify_contract_assents(
            w_c_p,
            [as_w_env, as_cp_env],
            ob3,
            to_cv(ch3),
            contract_anchor_txid=concl_tx,
            assent_anchors=assent_anchors,
            origin_bundles_by_oid={o3_id: ob3},
        )
        return r_concl, ch3, ob3, o3_id, w_c_p, w_cid, b1_3, rs3

    # (d#3a) Class II HIGH: Anchored ward contract verified PRE-18 vs POST-18 (Python at_time L6146 vs SPEC-04:174-178 omission)
    r_pre, *_ = build_ward_contract_scenario(1800000000 + 86400)
    r_post, ch3, ob3, o3_id, w_c_p, w_cid, b1_3, rs3 = build_ward_contract_scenario(1800000000 - 3600)
    print(f"(d#3a) Anchored ward contract: PRE-18=({r_pre.verdict},{r_pre.refusal_code}) | POST-18=({r_post.verdict},{r_post.refusal_code})")
    assert r_pre.verdict == "ADMIT" and r_post.verdict == "ADMIT"

    # Confirm contract schema forbids signing_policy on ward party entry
    bad_ward_contract = copy.deepcopy(w_c_p)
    bad_ward_contract["parties"][0]["signing_policy"] = {"m": 1, "pks": [kw2_gr["xonly"]]}
    ok_bad_c, _ = v._verify_object_wire(bad_ward_contract, expected_type="seallink-contract/1")
    assert ok_bad_c is False, "contract.schema.json must forbid signing_policy on ward party entry"

    # (a) Emancipated adult (id/w2) permanently locked out of pre-emancipation ward contract
    ch_em = copy.deepcopy(ch3)
    b2_em = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/w2",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": o3_id,
        "owner_policy": kw2_o["owner_pol"],
        "registration": w2_reg,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(b1_3),
        "type": "seallink-name-binding/1",
    }
    rec_em_tx = h32("3-em-rtx")
    ch_em["txs"][rs3]["outputs"]["0"]["spent_by_txid"] = rec_em_tx
    add_tx(
        ch_em,
        rec_em_tx,
        749852,
        {"1": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}},
        inputs=[{"prev_txid": rs3, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b2_em), reg_txid_hex=w2_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch_em, "id/w2", w2_reg, kw2_o["owner_pol"], {"link": {"grant": kw2_gr["xonly"], "origin": o3_id}}, first_h=749800, upd_h=749997)
    ob_em = {**ob3, "recovery_bindings": [b2_em]}
    st_em, err_em = v.verify_origin_and_status(ob_em, to_cv(ch_em))
    assert err_em is None and st_em["capacity"] == "autonomous" and st_em["binding"]["name"] == "id/w2"

    term_p = {
        "contract_id": w_cid,
        "genesis": GENESIS,
        "issued_at": ch_em["now"] - 60,
        "network": "main",
        "reason": "adult-cancel",
        "termination_branch": "either_party",
        "type": "seallink-termination/1",
    }
    r_adult = v.verify_termination(sl.sign_envelope(term_p, [kw2_gr["sk"]]), w_c_p, to_cv(ch_em), origin_bundle=ob_em)

    term_g_p = {**term_p, "guardian_context": {"event_class": "contract_assent", "origin_id": o3_id, "revision": 1, "ward_name": "id/w1"}}
    tg_dig = sl.guardian_approval_digest(term_g_p, 1, "id/g1")
    term_g_env = {
        "guardian_approvals": [
            {
                "guardian_name": "id/g1",
                "revision": 1,
                "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(tg_dig, kg1_gr["sk"])}]},
                "slot": 1,
            }
        ],
        "payload": term_g_p,
    }
    r_guard = v.verify_termination(term_g_env, w_c_p, to_cv(ch_em), origin_bundle=ob_em)
    r_cp = v.verify_termination(sl.sign_envelope(term_p, [kcp_gr["sk"]]), w_c_p, to_cv(ch_em), origin_bundle=ob_em)

    adult_pin = {"name": "id/w2", "owner_policy": kw2_o["owner_pol"], "registration": w2_reg}
    old_ward_pin = {"name": "id/w1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}
    m_adult = sv.Tier1Verifier._party_matches_actor(w_c_p["parties"][0], adult_pin)
    m_old = sv.Tier1Verifier._party_matches_actor(w_c_p["parties"][0], old_ward_pin)
    print(
        f"(a) EXPLOIT Emancipated adult lockout: adult_term=({r_adult.verdict}/{r_adult.refusal_code}) | "
        f"former_guard=({r_guard.verdict}/{r_guard.refusal_code}) | "
        f"counterparty_negctrl=({r_cp.verdict}/{r_cp.refusal_code}) | "
        f"_party_matches_actor(adult={m_adult}, old_ward={m_old})"
    )
    assert r_adult.verdict == "REFUSE" and r_adult.refusal_code == "WIRE_SIGNATURE"
    assert r_guard.verdict == "REFUSE" and r_guard.refusal_code == "GUARDIAN_QUORUM_UNMET"
    assert r_cp.verdict == "ADMIT"
    assert m_adult is False and m_old is True

    # ==================================================================
    # (b) Seal schema holes (H3-07 #1)
    # ==================================================================
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": k_bs["pk33"], "grantee": k_extra["pk33"]}}
    gsp_pol = {
        "delay_blocks": 144,
        "keys": {"challenger": kc["pk33"], "disposer": kd["pk33"], "guardian": kg1_s["pk33"]},
        "kind": "branch",
        "template": "guardian_slot_pending",
    }
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    gsp_spk, _ = sl.compile_script_policy(gsp_pol)

    ch1 = make_chain(tip_h=750000)
    add_name(ch1, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    bs1_tx, ss1_tx = h32("1-bs"), h32("1-ss")
    add_tx(ch1, bs1_tx, 748200, {"0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 1000}})
    add_tx(ch1, ss1_tx, 748200, {"0": {"script_pubkey_hex": gsp_spk.hex(), "value_sat": 1000}})
    o1_p = {
        "binding_seal": {"script_policy": su_pol, "txid": bs1_tx, "vout": 0},
        "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("1-req"),
        "status_seal": {"script_policy": gsp_pol, "txid": ss1_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    o1_env = sl.sign_envelope(o1_p, [ki_cred["sk"]])
    o1_id = sl.object_id(o1_p)
    o1_atx = h32("1-atx")
    add_tx(ch1, o1_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o1_env)).hex())
    b1_1 = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/w1",
        "network": "main",
        "origin_id": o1_id,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_1_tx = h32("1-btx")
    ch1["txs"][bs1_tx]["outputs"]["0"]["spent_by_txid"] = b1_1_tx
    add_tx(
        ch1,
        b1_1_tx,
        748500,
        {},
        inputs=[{"prev_txid": bs1_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [SIG_HEX, "01", su_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_1), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch1, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": o1_id}}, first_h=748400, upd_h=748600)

    ok_orig_wire, _ = v._verify_object_wire(o1_env, expected_type="seallink-origin/1")
    st1, err1 = v.verify_origin_and_status(
        {"name_binding": b1_1, "name_binding_txid": b1_1_tx, "origin": o1_env, "origin_anchor_txid": o1_atx},
        to_cv(ch1),
    )
    cap_p = {
        "basis_sha256": h32("cap-basis"),
        "genesis": GENESIS,
        "issued_at": ch1["now"] - 60,
        "issuer": iss_role_pin,
        "network": "main",
        "next_status_policy": gsp_pol,
        "next_status_vout": 1,
        "origin_id": o1_id,
        "status_prev_outpoint": {"txid": ss1_tx, "vout": 0},
        "subject_new_owner_policy": kw2_o["owner_pol"],
        "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cap_p, [ki_cred["sk"]])
    ok_cap_wire, _ = v._verify_object_wire(cap_env, expected_type="seallink-capacity/1")

    # Negative control: unknown branch template rejected by Draft 2020-12 schema
    bad_orig_p = copy.deepcopy(o1_p)
    bad_orig_p["binding_seal"]["script_policy"] = {"kind": "branch", "template": "bogus_template", "keys": {"a": k_bs["pk33"]}}
    ok_bad_orig_wire, _ = v._verify_object_wire(sl.sign_envelope(bad_orig_p, [ki_cred["sk"]]), expected_type="seallink-origin/1")
    print(
        f"(b) EXPLOIT Seal schema holes: origin_wire={ok_orig_wire}, verify_origin=({err1},{st1['binding']['name'] if st1 else None}), "
        f"cap_wire_gsp={ok_cap_wire} | neg_ctrl_bogus_template={ok_bad_orig_wire}"
    )
    assert ok_orig_wire is True and err1 is None and st1["binding"]["name"] == "id/w1"
    assert ok_cap_wire is True and ok_bad_orig_wire is False

    # ==================================================================
    # (c) Bogus b1_id accepted at seq=2 (H3-07 #2)
    # ==================================================================
    ch2 = make_chain(tip_h=750000)
    add_name(ch2, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    bs2_tx, ss2_tx, rs2_tx = h32("2-bs"), h32("2-ss"), h32("2-rs")
    add_tx(ch2, bs2_tx, 748200, {"0": {"script_pubkey_hex": k_bs["spk"], "value_sat": 1000}})
    add_tx(ch2, ss2_tx, 748200, {"0": {"script_pubkey_hex": k_ss["spk"], "value_sat": 1000}})
    add_tx(ch2, rs2_tx, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
    o2_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs2_tx, "vout": 0},
        "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rs2_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("2-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss2_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    o2_env = sl.sign_envelope(o2_p, [ki_cred["sk"]])
    o2_id = sl.object_id(o2_p)
    o2_atx = h32("2-atx")
    add_tx(ch2, o2_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o2_env)).hex())
    b1_2 = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/w1",
        "network": "main",
        "origin_id": o2_id,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bogus_b1_id = "aa" * 32
    assert bogus_b1_id != sl.object_id(b1_2)
    b1_2_tx = h32("2-btx")
    ch2["txs"][bs2_tx]["outputs"]["0"]["spent_by_txid"] = b1_2_tx
    add_tx(
        ch2,
        b1_2_tx,
        748500,
        {},
        inputs=[w_input(ch2, bs2_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0c, bogus_b1_id, reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch2, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": o2_id}}, first_h=748400, upd_h=748600)

    # Neg-control at seq=1: refuses ORIGIN_BINDING_INVALID
    st2_seq1, err2_seq1 = v.verify_origin_and_status(
        {"name_binding": b1_2, "name_binding_txid": b1_2_tx, "origin": o2_env, "origin_anchor_txid": o2_atx},
        to_cv(ch2),
    )

    # Exploit at seq=2: recovery to id/w2 superseding bogus_b1_id ADMITS under both minimal and full bundle
    b2_2 = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/w2",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": o2_id,
        "owner_policy": kw2_o["owner_pol"],
        "registration": w2_reg,
        "seq": 2,
        "supersedes_binding_id": bogus_b1_id,
        "type": "seallink-name-binding/1",
    }
    rec2_tx = h32("2-rtx")
    ch2["txs"][rs2_tx]["outputs"]["0"]["spent_by_txid"] = rec2_tx
    add_tx(
        ch2,
        rec2_tx,
        749000,
        {"1": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}},
        inputs=[{"prev_txid": rs2_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b2_2), reg_txid_hex=w2_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch2, "id/w2", w2_reg, kw2_o["owner_pol"], {"link": {"origin": o2_id}}, first_h=748900, upd_h=749200)
    st2_min, err2_min = v.verify_origin_and_status(
        {"name_binding_txid": b1_2_tx, "origin": o2_env, "origin_anchor_txid": o2_atx, "recovery_bindings": [b2_2]},
        to_cv(ch2),
    )
    st2_full, err2_full = v.verify_origin_and_status(
        {"name_binding": b1_2, "name_binding_txid": b1_2_tx, "origin": o2_env, "origin_anchor_txid": o2_atx, "recovery_bindings": [b2_2]},
        to_cv(ch2),
    )
    print(
        f"(c) EXPLOIT Bogus b1_id: seq=1 neg_ctrl=({err2_seq1}) | "
        f"seq=2 minimal=({err2_min},{st2_min['binding']['name'] if st2_min else None}) | "
        f"seq=2 full=({err2_full},{st2_full['binding']['name'] if st2_full else None})"
    )
    assert st2_seq1 is None and err2_seq1 == "ORIGIN_BINDING_INVALID"
    assert err2_min is None and st2_min["binding"]["name"] == "id/w2"
    assert err2_full is None and st2_full["binding"]["name"] == "id/w2"

    # ==================================================================
    # (d#4a) Incoming guardian assent inverted window & TTL > 72h (L5245-5246 vs SPEC-04:130)
    # ==================================================================
    ch4 = make_chain(tip_h=750000)
    add_name(ch4, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    add_name(ch4, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}})
    bs4, ss4, ros4, vac4, rs4 = [h32(f"4a-{x}") for x in ("bs", "ss", "ros", "vac", "rs")]
    for txid_x, spk_x in [(bs4, k_bs["spk"]), (ss4, k_ss["spk"]), (ros4, vac_spk_h), (vac4, vac_spk_h), (rs4, vac_spk_h)]:
        add_tx(ch4, txid_x, 748200, {"0": {"script_pubkey_hex": spk_x, "value_sat": 1000}})
    disc4 = h32("4a-d1")
    q_one = {"den": 1, "min": 1, "num": 1}
    o4_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs4, "vout": 0},
        "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"]},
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
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc4, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac4, "vout": 0}}],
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
        "request_sha256": h32("4a-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss4, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    o4_env = sl.sign_envelope(o4_p, [ki_cred["sk"]])
    o4_id = sl.object_id(o4_p)
    o4_atx = h32("4a-atx")
    add_tx(ch4, o4_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(o4_env)).hex())
    b1_4 = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/w1",
        "network": "main",
        "origin_id": o4_id,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_4_tx = h32("4a-btx")
    ch4["txs"][bs4]["outputs"]["0"]["spent_by_txid"] = b1_4_tx
    add_tx(
        ch4,
        b1_4_tx,
        748500,
        {},
        inputs=[w_input(ch4, bs4, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_4), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch4, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": o4_id}}, first_h=748400, upd_h=748600)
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
    act4_tx = h32("4a-act")
    ch4["txs"][vac4]["outputs"]["0"]["spent_by_txid"] = act4_tx
    add_tx(
        ch4,
        act4_tx,
        748700,
        {"1": {"script_pubkey_hex": act1_spk_h, "value_sat": 1000}},
        inputs=[{"prev_txid": vac4, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g4_rec_env)).hex(),
    )
    ref_t = ch4["block_times"]["748700"]
    results_4a = {}
    for label, iat, exp in [
        ("ctrl_ok", ref_t + 50, ref_t + 100),
        ("inverted_exp_lt_iat", ref_t + 100, ref_t + 50),
        ("ttl_gt_72h", ref_t - 259201, ref_t + 100),
    ]:
        ga_p = {
            "expires_at": exp,
            "genesis": GENESIS,
            "issued_at": iat,
            "network": "main",
            "nonce": h32(f"4a-{label}"),
            "party_id": "g1",
            "party_name": "id/g1",
            "party_role": "guardian",
            "target_id": sl.object_id(g4_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        }
        ga_env = sl.sign_envelope(ga_p, [kg1_gr["sk"]])
        st_4a, err_4a = v.verify_origin_and_status(
            {
                "guardian_assents": [ga_env],
                "guardian_records": [g4_rec_env],
                "initial_guardian_disclosures": {"1": {"salt_hex": disc4}},
                "name_binding": b1_4,
                "name_binding_txid": b1_4_tx,
                "origin": o4_env,
                "origin_anchor_txid": o4_atx,
            },
            to_cv(ch4),
        )
        results_4a[label] = (err_4a, st_4a["slots"][1]["state"] if st_4a else None)
    print(f"(d#4a) Incoming assent checks (L5245-5246 vs SPEC-04:130): {results_4a}")
    assert results_4a["ctrl_ok"] == (None, "active")
    assert results_4a["inverted_exp_lt_iat"] == (None, "zero_authority")
    assert results_4a["ttl_gt_72h"] == (None, "zero_authority")

    # ==================================================================
    # (d#4b) recovery_seal 257-hop off-by-one (L6274 vs 256-hop roster/slot cap)
    # ==================================================================
    def run_rec_hops(n_hops: int) -> tuple[str | None, int, str]:
        ch_h = make_chain(tip_h=750000)
        add_name(ch_h, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
        bs_h, ss_h, rs0 = h32("rh-bs"), h32("rh-ss"), h32("rh-rs-0")
        add_tx(ch_h, bs_h, 748200, {"0": {"script_pubkey_hex": k_bs["spk"], "value_sat": 1000}})
        add_tx(ch_h, ss_h, 748200, {"0": {"script_pubkey_hex": k_ss["spk"], "value_sat": 1000}})
        add_tx(ch_h, rs0, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
        oh_p = {
            "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs_h, "vout": 0},
            "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"]},
            "genesis": GENESIS,
            "issuer": iss_role_pin,
            "name_recovery": {
                "arbiter_pk": ka["pk33"],
                "delay_blocks": 144,
                "disposer_pk": kd["pk33"],
                "mode": "dual_party_delayed",
                "recovery_seal": {"script_policy": vac_pol, "txid": rs0, "vout": 0},
            },
            "network": "main",
            "origin_class": "person",
            "request_sha256": h32("rh-req"),
            "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss_h, "vout": 0},
            "subject_initial_key": kw_o["xonly"],
            "type": "seallink-origin/1",
        }
        oh_env = sl.sign_envelope(oh_p, [ki_cred["sk"]])
        oh_id = sl.object_id(oh_p)
        oh_atx = h32("rh-atx")
        add_tx(ch_h, oh_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(oh_env)).hex())
        b1_h = {
            "binding_mode": "initial",
            "genesis": GENESIS,
            "name": "id/w1",
            "network": "main",
            "origin_id": oh_id,
            "owner_policy": kw_o["owner_pol"],
            "registration": w_reg,
            "seq": 1,
            "type": "seallink-name-binding/1",
        }
        b1_htx = h32("rh-btx")
        ch_h["txs"][bs_h]["outputs"]["0"]["spent_by_txid"] = b1_htx
        add_tx(
            ch_h,
            b1_htx,
            748500,
            {},
            inputs=[w_input(ch_h, bs_h, 0, key_info=k_bs)],
            opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_h), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
        )
        prev_tx, prev_vout = rs0, 0
        w_upds = []
        for i in range(1, n_hops + 1):
            h_rec = 748600 + i * 2
            rtx = h32(f"rh-r-{i}")
            cand_id = h32(f"rh-cand-{i}")
            ch_h["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = rtx
            add_tx(
                ch_h,
                rtx,
                h_rec,
                {"1": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}},
                inputs=[{"prev_txid": prev_tx, "prev_vout": prev_vout, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
                opreturn_hex=sl.encode_opreturn(0x0c, cand_id, reg_txid_hex=w2_reg["txid"], reg_vout=0).hex(),
            )
            w_upds.append({"txid": h32(f"rh-c-{i}"), "confirmed_height": h_rec + 1, "value": {"link": {"origin": oh_id}}, "opreturn_hex": sl.encode_opreturn(0x10, cand_id).hex()})
            prev_tx, prev_vout = rtx, 1
        add_name(ch_h, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": oh_id}}, first_h=748400, upd_h=748550, extra_updates=w_upds)
        add_name(ch_h, "id/w2", w2_reg, kw2_o["owner_pol"], {}, first_h=748400, upd_h=748550)
        st_h, err_h = v.verify_origin_and_status(
            {"name_binding": b1_h, "name_binding_txid": b1_htx, "origin": oh_env, "origin_anchor_txid": oh_atx},
            to_cv(ch_h),
        )
        evs = st_h.get("recovery_events", []) if st_h else []
        burned = any(e.get("outcome") == "recovery_burned" and e.get("reason") == "hop_cap_exhausted" for e in evs)
        return err_h, len(evs), burned

    hop_res = {n: run_rec_hops(n) for n in (256, 257, 258)}
    print(f"(d#4b) recovery_seal 257-hop off-by-one (L6274, err/events/burned): {hop_res}")
    assert hop_res[256] == (None, 256, False)
    assert hop_res[257] == (None, 258, True)
    assert hop_res[258] == (None, 258, True)

    print("PASS: poc_21_emancipated_adult_contract_lockout")


if __name__ == "__main__":
    main()
