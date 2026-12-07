#!/usr/bin/env python3
"""PoC C1-11 (F-12, HIGH, Class I): Ward-Guardian & Emancipated-Ward Key-Disjointness
Bypasses in verify_verdict and verify_termination (arbiter Branch).

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  Vector 1 (verify_verdict:14853-14860 ignores ward_origin_id parties completely):
    Contract C has a ward party (ward_origin_id, name_pin) and an autonomous
    counterparty. Setting C.moderation.moderator_key to the ward's active
    guardian's link.grant pubkey (or the emancipated ward's own link.grant
    pubkey) completely bypasses line 14853 (which collects only
    pt["signing_policy"].pks) and returns ADMIT!
    Negative Control 1: Setting moderator_key to the autonomous counterparty's
    signing_policy key cleanly refuses WIRE_SIGNATURE.
  Vector 2a (verify_termination:15129 misses hashed {"p": H} guardian link.grant):
    The ward's active guardian publishes a hashed link.grant policy
    {"p": SHA256(JCS({"m": 1, "pks": [g_pk]}))}. Because line 15129 calls
    resolve_role_policy(gnrec_wa, "grant", None) with presented_role_policy=None,
    resolve_role_policy returns (None, "WIRE_SIGNATURE") and all_party_pks omits
    g_pk! The ward's own guardian then signs seallink-termination/1 with
    termination_branch="arbiter" (via arbiter_signing_policy) and returns ADMIT!
  Vector 2b (verify_termination:15142 misses hashed {"p": H} emancipated ward):
    An emancipated (State-4) ward party publishes hashed link.grant {"p": H};
    line 15142 calls resolve_role_policy(wnrec_wa, "grant", None) -> misses the
    ward's own key -> the emancipated ward unilaterally terminates its own
    contract as independent "arbiter" -> ADMIT!
  Negative Control 2:
    When the guardian publishes unhashed bare link.grant = g_pk, line 15129
    resolves g_pk into all_party_pks and cleanly refuses WIRE_SIGNATURE!
"""
import copy
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _der_sig() -> str:
    return "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def _ensure_fund(cd: dict, label: str, cpk: str) -> str:
    ftx = _h(f"fund-{label}")
    if ftx not in cd["txs"]:
        spk = sl.compile_script_policy({"kind": "key", "pk": cpk})[0].hex()
        cd["txs"][ftx] = {
            "block_hash": _h("blk-1"),
            "block_time": cd["block_times"]["1"],
            "confirmed_height": 1,
            "inputs": [],
            "outputs": {"0": {"script_pubkey_hex": spk, "value_sat": 100000}},
        }
    return ftx


def _add_name(cd: dict, name: str, k_own: dict, val_obj: dict, height: int) -> dict:
    val_str = sl.jcs_encode(val_obj).decode()
    txid = _h(f"reg-{name}-{height}")
    fu_spk = _fu_script(name, val_str, k_own["pol"])
    cd["txs"][txid] = {
        "block_hash": _h(f"blk-{height}"),
        "block_time": cd["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": [{"prev_txid": _ensure_fund(cd, f"{name}-{height}", k_own["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": fu_spk, "value_sat": 10000}},
    }
    cd["names"][name] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": height,
        "owner_policy": k_own["pol"],
        "registration": {"txid": txid, "vout": 0},
        "updates": [
            {
                "block_hash": _h(f"blk-{height}"),
                "confirmed_height": height,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": fu_spk,
                "owner_authored": True,
                "owner_policy": k_own["pol"],
                "prev_owner_sighash_all": True,
                "txid": txid,
                "value": val_str,
                "vout": 0,
            }
        ],
        "value": val_str,
    }
    return {"name": name, "owner_policy": k_own["pol"], "registration": {"txid": txid, "vout": 0}}


def _hashed_grant(xpk: str) -> dict:
    return {"p": hashlib.sha256(sl.jcs_encode({"m": 1, "pks": [xpk]})).hexdigest()}


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"

    tip_h = 100
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]

    cd: dict = {
        "best_header_height": tip_h,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": tip_time,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
        "credible_utc_interval": [tip_time - 30, tip_time + 30],
        "genesis": GEN,
        "in_ibd": False,
        "names": {},
        "network": NET,
        "node_reachable": True,
        "now": tip_time,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_h},
            "start": {"hash": tip_hash, "height": tip_h},
        },
        "tip_first_sight": tip_time,
        "tip_hash": tip_hash,
        "tip_header_time": tip_time,
        "tip_height": tip_h,
        "tip_median_time_past": tip_time - 60,
        "txindex": True,
        "txs": {},
    }

    # Keys
    k_reg_own = _mk_key("c1-11-reg-own")
    k_reg_cred = _mk_key("c1-11-reg-cred")
    k_ward_init = _mk_key("c1-11-ward-init")
    k_ward_own = _mk_key("c1-11-ward-own")
    k_ward_grant = _mk_key("c1-11-ward-grant")
    k_guard_own = _mk_key("c1-11-guard-own")
    k_guard_grant = _mk_key("c1-11-guard-grant")
    k_guard_seal = _mk_key("c1-11-guard-seal")
    k_disp = _mk_key("c1-11-disp")
    k_arb = _mk_key("c1-11-arb")
    k_chal = _mk_key("c1-11-chal")
    k_bseal = _mk_key("c1-11-bseal")
    k_sseal = _mk_key("c1-11-sseal")
    k_other = _mk_key("c1-11-other-party")

    # 1. Origin issuer id/registry
    reg_pin = _add_name(cd, "id/registry", k_reg_own, {"link": {"cred": k_reg_cred["xpk"]}}, 2)
    iss_role_pin = {**reg_pin, "role_policy": {"m": 1, "pks": [k_reg_cred["xpk"]]}}

    # 2. Guardian id/guardian1 with HASHED link.grant {"p": H(g_pk)}!
    g1_pin = _add_name(cd, "id/guardian1", k_guard_own, {"link": {"grant": _hashed_grant(k_guard_grant["xpk"])}}, 3)

    # 3. Ward origin (minor person with guardian_policy, active slot 1 = id/guardian1)
    both_pol = {"keys": sl.canonical_branch_pair(k_disp["cpk"], k_arb["cpk"]), "kind": "branch", "template": "both_of_2"}
    both_spk, both_ws = sl.compile_script_policy(both_pol)
    assert both_ws is not None
    act_pol = {"keys": sl.canonical_branch_pair(k_guard_seal["cpk"], k_disp["cpk"]), "kind": "branch", "template": "either_of_2"}
    act_spk, _ = sl.compile_script_policy(act_pol)

    bseal_tx = _h("tx-bseal")
    sseal_tx = _h("tx-sseal")
    rseal_tx = _h("tx-rseal")
    ros_tx = _h("tx-roster-seal")
    vac_tx = _h("tx-vacant-1")
    bind_tx = _h("tx-bind-ward")
    act12_tx = _h("tx-0x12-slot1")

    for txid, spk_hex, spender in (
        (bseal_tx, k_bseal["spk"], bind_tx),
        (sseal_tx, k_sseal["spk"], None),
        (rseal_tx, both_spk.hex(), None),
        (ros_tx, both_spk.hex(), None),
        (vac_tx, both_spk.hex(), act12_tx),
    ):
        out0 = {"script_pubkey_hex": spk_hex, "value_sat": 5000}
        if spender is not None:
            out0["spent_by_txid"] = spender
        cd["txs"][txid] = {
            "block_hash": _h("blk-4"),
            "block_time": block_times["4"],
            "confirmed_height": 4,
            "inputs": [{"prev_txid": _ensure_fund(cd, txid, k_disp["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_disp["cpk"]]}],
            "outputs": {"0": out0},
        }

    g1_salt = _h("g1-slot-salt")
    maj_salt = _h("maj-salt")
    maj_obj = {"majority_unix": tip_time + 10_000_000}
    origin_p = {
        "binding_seal": {"script_policy": k_bseal["pol"], "txid": bseal_tx, "vout": 0},
        "claims": {
            "intended_name": "id/minor-ward",
            "intended_owner_policy": k_ward_own["pol"],
            "majority_commitment": sl.clause_commit(maj_salt, maj_obj),
        },
        "genesis": GEN,
        "guardian_policy": {
            "appointment_delay_blocks": 10,
            "arbiter_pk": k_arb["cpk"],
            "challenger_pk": k_chal["cpk"],
            "disposer_pk": k_disp["cpk"],
            "quorums": {
                "contract_assent": {"den": 1, "min": 1, "num": 1},
                "custody_change": {"den": 1, "min": 1, "num": 1},
                "effect_grant": {"den": 1, "min": 1, "num": 1},
                "routine_read": {"den": 1, "min": 1, "num": 1},
            },
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": both_pol, "txid": ros_tx, "vout": 0},
            "slots": [
                {
                    "initial_guardian_commitment": sl.clause_commit(g1_salt, g1_pin),
                    "slot": 1,
                    "vacant_utxo": {"txid": vac_tx, "vout": 0},
                }
            ],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": k_arb["cpk"],
            "delay_blocks": 144,
            "disposer_pk": k_disp["cpk"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": both_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": NET,
        "origin_class": "person",
        "request_sha256": _h("ward-req"),
        "status_seal": {"script_policy": k_sseal["pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": k_ward_init["xpk"],
        "type": "seallink-origin/1",
    }
    origin_env = sl.sign_envelope(origin_p, [k_reg_cred["sk"]])
    origin_id = sl.object_id(origin_p)
    origin_tx = _h("tx-0x09-ward")
    cd["txs"][origin_tx] = {
        "block_hash": _h("blk-6"),
        "block_time": block_times["6"],
        "confirmed_height": 6,
        "inputs": [{"prev_txid": _ensure_fund(cd, "org-ward", k_reg_own["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_reg_own["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex(), "value_sat": 0}},
    }

    # Ward name id/minor-ward registered at h=8 with link.origin == origin_id + hashed link.grant
    ward_pin = _add_name(
        cd,
        "id/minor-ward",
        k_ward_own,
        {"link": {"grant": _hashed_grant(k_ward_grant["xpk"]), "origin": origin_id}},
        8,
    )
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GEN,
        "name": "id/minor-ward",
        "network": NET,
        "origin_id": origin_id,
        "owner_policy": k_ward_own["pol"],
        "registration": ward_pin["registration"],
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    cd["txs"][bind_tx] = {
        "block_hash": _h("blk-9"),
        "block_time": block_times["9"],
        "confirmed_height": 9,
        "inputs": [{"prev_txid": bseal_tx, "prev_vout": 0, "witness": [_der_sig(), k_bseal["cpk"]]}],
        "outputs": {
            "0": {
                "script_pubkey_hex": sl.encode_opreturn(
                    0x0C, sl.object_id(b1_obj), reg_txid_hex=ward_pin["registration"]["txid"], reg_vout=0
                ).hex(),
                "value_sat": 0,
            }
        },
    }

    # Activate guardian slot 1 via 0x12 at h=12
    grec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GEN,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": NET,
        "origin_id": origin_id,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "calendar", "ceiling_height": 1000, "not_after_unix": tip_time + 10_000_000},
        "type": "seallink-guardian/1",
    }
    grec_env = sl.sign_envelope(grec_p, [k_reg_cred["sk"]])
    cd["txs"][act12_tx] = {
        "block_hash": _h("blk-12"),
        "block_time": block_times["12"],
        "confirmed_height": 12,
        "inputs": [{"prev_txid": vac_tx, "prev_vout": 0, "witness": ["", _der_sig(), _der_sig(), both_ws.hex()]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x12, sl.content_addr(grec_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": act_spk.hex(), "value_sat": 5000},
        },
    }

    g1_assent_env = sl.sign_envelope(
        {
            "expires_at": block_times["12"] + 3600,
            "genesis": GEN,
            "issued_at": block_times["12"] - 60,
            "network": NET,
            "nonce": _h("g1-assent-nonce"),
            "party_id": "guardian",
            "party_name": "id/guardian1",
            "party_role": "guardian",
            "target_id": sl.object_id(grec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [k_guard_grant["sk"]],
    )

    ward_bundle = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [grec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": g1_salt}},
        "majority_salt_hex": maj_salt,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "opened_majority_unix": maj_obj["majority_unix"],
        "origin": origin_env,
        "origin_anchor_txid": origin_tx,
    }

    # Build an autonomous origin (emancipated / autonomous person with hashed link.grant) for Vector 2b
    k_em_own = _mk_key("c1-11-em-own")
    k_em_grant = _mk_key("c1-11-em-grant")
    k_em_init = _mk_key("c1-11-em-init")
    em_bseal_tx = _h("tx-em-bseal")
    em_sseal_tx = _h("tx-em-sseal")
    em_bind_tx = _h("tx-em-bind")
    cd["txs"][em_bseal_tx] = {
        "block_hash": _h("blk-4"),
        "block_time": block_times["4"],
        "confirmed_height": 4,
        "inputs": [{"prev_txid": _ensure_fund(cd, "em-bs", k_bseal["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_bseal["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": k_bseal["spk"], "spent_by_txid": em_bind_tx, "value_sat": 5000}},
    }
    cd["txs"][em_sseal_tx] = {
        "block_hash": _h("blk-4"),
        "block_time": block_times["4"],
        "confirmed_height": 4,
        "inputs": [{"prev_txid": _ensure_fund(cd, "em-ss", k_sseal["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_sseal["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": k_sseal["spk"], "value_sat": 5000}},
    }
    em_orig_p = {
        "binding_seal": {"script_policy": k_bseal["pol"], "txid": em_bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/emanc-ward", "intended_owner_policy": k_em_own["pol"]},
        "genesis": GEN,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": NET,
        "origin_class": "person",
        "request_sha256": _h("em-req"),
        "status_seal": {"script_policy": k_sseal["pol"], "txid": em_sseal_tx, "vout": 0},
        "subject_initial_key": k_em_init["xpk"],
        "type": "seallink-origin/1",
    }
    em_orig_env = sl.sign_envelope(em_orig_p, [k_reg_cred["sk"]])
    em_oid = sl.object_id(em_orig_p)
    em_orig_tx = _h("tx-0x09-em")
    cd["txs"][em_orig_tx] = {
        "block_hash": _h("blk-6"),
        "block_time": block_times["6"],
        "confirmed_height": 6,
        "inputs": [{"prev_txid": _ensure_fund(cd, "org-em", k_reg_own["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_reg_own["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(em_orig_env)).hex(), "value_sat": 0}},
    }
    em_pin = _add_name(
        cd,
        "id/emanc-ward",
        k_em_own,
        {"link": {"grant": _hashed_grant(k_em_grant["xpk"]), "origin": em_oid}},
        8,
    )
    em_b1 = {
        "binding_mode": "initial",
        "genesis": GEN,
        "name": "id/emanc-ward",
        "network": NET,
        "origin_id": em_oid,
        "owner_policy": k_em_own["pol"],
        "registration": em_pin["registration"],
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    cd["txs"][em_bind_tx] = {
        "block_hash": _h("blk-9"),
        "block_time": block_times["9"],
        "confirmed_height": 9,
        "inputs": [{"prev_txid": em_bseal_tx, "prev_vout": 0, "witness": [_der_sig(), k_bseal["cpk"]]}],
        "outputs": {
            "0": {
                "script_pubkey_hex": sl.encode_opreturn(
                    0x0C, sl.object_id(em_b1), reg_txid_hex=em_pin["registration"]["txid"], reg_vout=0
                ).hex(),
                "value_sat": 0,
            }
        },
    }
    em_bundle = {
        "name_binding": em_b1,
        "name_binding_txid": em_bind_tx,
        "origin": em_orig_env,
        "origin_anchor_txid": em_orig_tx,
    }

    v = sv.Tier1Verifier(
        NET,
        GEN,
        enforce_schemas=True,
        require_jsonschema=True,
        trusted_origin_issuer_pins=[{"name": reg_pin["name"], "registration": reg_pin["registration"]}],
    )
    # Sanity check ward & emancipated origin bundles verify cleanly
    wst, werr = v.verify_origin_and_status(ward_bundle, sv.ChainView(cd))
    assert werr is None and wst is not None and wst["capacity"] == "ward", (wst, werr)
    est, eerr = v.verify_origin_and_status(em_bundle, sv.ChainView(cd))
    assert eerr is None and est is not None and est["capacity"] == "autonomous", (est, eerr)

    rules_h = _h("mod-rules")
    clause_c = sl.clause_commit(_h("c-salt"), {"title": "Base"})

    # --- VECTOR 1: verify_verdict ADMITs ward's active guardian as moderator_key! ---
    c_mod_guard = {
        "clause_commitments": [clause_c],
        "contract_salt": _h("c-mod-guard"),
        "genesis": GEN,
        "moderation": {"moderator_key": k_guard_grant["xpk"], "moderator_kind": "person", "rules_sha256": rules_h},
        "network": NET,
        "parties": [
            {"name_pin": ward_pin, "party_id": "ward", "role": "client", "ward_origin_id": origin_id},
            {"party_id": "provider", "role": "provider", "signing_policy": {"m": 1, "pks": [k_other["xpk"]]}},
        ],
        "profile": "mail-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 10},
    }
    vd_env = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_mod_guard),
            "genesis": GEN,
            "grant_id": _h("some-grant"),
            "network": NET,
            "ordinal": 1,
            "request_salted_sha256": _h("req"),
            "response_salted_sha256": _h("resp"),
            "rules_sha256": rules_h,
            "tip_height": tip_h,
            "type": "seallink-verdict/1",
            "violated_rule": "rule-1",
        },
        [k_guard_grant["sk"]],
    )
    res_v1 = v.verify_verdict(vd_env, c_mod_guard, sv.ChainView(cd))
    assert res_v1.verdict == "ADMIT", f"Vector 1 expected ADMIT, got {res_v1}"

    # Negative Control 1: Setting moderator_key to autonomous party's key refuses WIRE_SIGNATURE
    c_mod_nc = copy.deepcopy(c_mod_guard)
    c_mod_nc["moderation"]["moderator_key"] = k_other["xpk"]
    vd_nc = sl.sign_envelope({**vd_env["payload"], "contract_id": sl.object_id(c_mod_nc)}, [k_other["sk"]])
    res_v1_nc = v.verify_verdict(vd_nc, c_mod_nc, sv.ChainView(cd))
    assert res_v1_nc.verdict == "REFUSE" and res_v1_nc.refusal_code == "WIRE_SIGNATURE", f"NC1 got {res_v1_nc}"

    # --- VECTOR 2a: verify_termination(arbiter) ADMITs ward guardian with hashed link.grant {"p": H}! ---
    c_arb_guard = {
        "arbiter_signing_policy": {"m": 1, "pks": [k_guard_grant["xpk"]]},
        "clause_commitments": [clause_c],
        "contract_salt": _h("c-arb-guard"),
        "genesis": GEN,
        "network": NET,
        "parties": [
            {"name_pin": ward_pin, "party_id": "ward", "role": "client", "ward_origin_id": origin_id},
            {"party_id": "provider", "role": "provider", "signing_policy": {"m": 1, "pks": [k_other["xpk"]]}},
        ],
        "profile": "mail-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 10},
    }
    term_g = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_arb_guard),
            "genesis": GEN,
            "issued_at": tip_time - 60,
            "network": NET,
            "reason": "arbiter termination by ward guardian",
            "termination_branch": "arbiter",
            "type": "seallink-termination/1",
        },
        [k_guard_grant["sk"]],
    )
    res_v2a = v.verify_termination(term_g, c_arb_guard, sv.ChainView(cd), origin_bundle=ward_bundle)
    assert res_v2a.verdict == "ADMIT", f"Vector 2a expected ADMIT, got {res_v2a}"

    # --- VECTOR 2b: verify_termination(arbiter) ADMITs emancipated ward with hashed link.grant {"p": H}! ---
    c_arb_em = {
        "arbiter_signing_policy": {"m": 1, "pks": [k_em_grant["xpk"]]},
        "clause_commitments": [clause_c],
        "contract_salt": _h("c-arb-em"),
        "genesis": GEN,
        "network": NET,
        "parties": [
            {"name_pin": em_pin, "party_id": "ward", "role": "client", "ward_origin_id": em_oid},
            {"party_id": "provider", "role": "provider", "signing_policy": {"m": 1, "pks": [k_other["xpk"]]}},
        ],
        "profile": "mail-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 10},
    }
    term_em = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_arb_em),
            "genesis": GEN,
            "issued_at": tip_time - 60,
            "network": NET,
            "reason": "arbiter termination by emancipated ward",
            "termination_branch": "arbiter",
            "type": "seallink-termination/1",
        },
        [k_em_grant["sk"]],
    )
    res_v2b = v.verify_termination(term_em, c_arb_em, sv.ChainView(cd), origin_bundle=em_bundle)
    assert res_v2b.verdict == "ADMIT", f"Vector 2b expected ADMIT, got {res_v2b}"

    # Negative Control 2: Same guardian with UNHASHED bare link.grant = g_pk is caught -> REFUSE WIRE_SIGNATURE!
    cd_nc2 = copy.deepcopy(cd)
    unhashed_g1_val = sl.jcs_encode({"link": {"grant": k_guard_grant["xpk"]}}).decode()
    unhashed_g1_spk = _fu_script("id/guardian1", unhashed_g1_val, k_guard_own["pol"])
    cd_nc2["names"]["id/guardian1"]["value"] = unhashed_g1_val
    cd_nc2["names"]["id/guardian1"]["updates"][0]["value"] = unhashed_g1_val
    cd_nc2["names"]["id/guardian1"]["updates"][0]["output_script_hex"] = unhashed_g1_spk
    cd_nc2["txs"][g1_pin["registration"]["txid"]]["outputs"]["0"]["script_pubkey_hex"] = unhashed_g1_spk
    res_nc2 = v.verify_termination(term_g, c_arb_guard, sv.ChainView(cd_nc2), origin_bundle=ward_bundle)
    assert res_nc2.verdict == "REFUSE" and res_nc2.refusal_code == "WIRE_SIGNATURE", f"NC2 got {res_nc2}"

    print("[PASS] poc_c1_11_ward_arbiter_moderator_bypass:")
    print(f"  Vector 1  (verify_verdict ward guardian as moderator_key):        {res_v1.verdict} (NC autonomous party: {res_v1_nc.refusal_code})")
    print(f"  Vector 2a (verify_termination arbiter w/ hashed guardian grant):  {res_v2a.verdict} (NC unhashed guardian: {res_nc2.refusal_code})")
    print(f"  Vector 2b (verify_termination arbiter w/ hashed emancipated):     {res_v2b.verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
