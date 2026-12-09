#!/usr/bin/env python3
"""PoC for H-S4-05 (Class I — HIGH, incl. merged H-XM-01):
Ward Guardian Arbiter/Moderator Disjointness Bypass & Unilateral Permanent Verdict/Termination DoS.

Normative Citations & Code Locations:
  - spec/SPEC-05-contracts-and-credentials.md §2.3 (L71), §3 (L85)
  - tools/seallink_verifier.py:_check_neutral_policy_disjoint_from_parties (L15333-15439):
      - L15377-15385: resolves `link.grant` ONLY at live tip (`at_height=None`) and returns `None`
        (SKIPPING disjointness!) on ANY `resolve_name` error (`NAME_EXPIRED`, `NAME_OWNER_MISMATCH`)!
      - L15428: inspects ONLY current `wst_w["slots"]`, never historical `link.grant` updates!
      - L15344-15439: never checks `contract.seal.script_policy` ECDSA x-coordinates!
      - L15388 & L15405: accepts zero-PoP live `link.grant = K_mod` OR undisclosed `{"p": H_garbage}`
        from any breaching party or active guardian -> permanently refuses ALL honest verdicts/arbiter
        terminations with `WIRE_SIGNATURE`!

What this PoC proves empirically against unmodified tools/seallink_verifier.py (Draft 2020-12 ON):
  1. POSITIVE EXPLOIT A (Ward Guardian Disjointness Bypass via `link.grant` Rotation):
     - Ward `id/ward1` has sole active guardian `id/g1` whose `link.grant` at contract conclusion is `K_mod`.
       `K_mod` is ALSO set as `contract.moderation.moderator_key` AND `contract.arbiter_signing_policy`!
     - Guardian `id/g1` rotates `link.grant` from `K_mod -> K_decoy` (1 Namecoin update).
     - `verify_verdict` AND `verify_termination(branch="arbiter")` BOTH return **ADMIT** for `K_mod`
       (the ward's own guardian acting as "neutral" moderator/arbiter!).
  2. POSITIVE EXPLOIT B (Ward Guardian Disjointness Bypass via Name Expiry -> L15385 `return None`!):
     - Even WITHOUT rotating `link.grant` (still `K_mod`!), letting `id/g1` expire (`NAME_EXPIRED` at tip)
       causes L15384-15385 to return `None` -> `verify_verdict` returns **ADMIT** for `K_mod`!
  3. POSITIVE EXPLOIT C (`contract.seal.script_policy` ECDSA Key Reuse):
     - Party 2 uses key-only `signing_policy = [K_p2_schnorr]` while `contract.seal.script_policy` uses
       Party 2's ECDSA pubkey `02 || K_mod` -> `verify_verdict` returns **ADMIT**!
  4. POSITIVE EXPLOIT D (Unilateral Permanent DoS — Merged `H-XM-01`):
     - Honest contract with genuinely independent moderator `K_indep`.
     - Breaching Party `id/bob` publishes EITHER zero-PoP `link.grant = K_indep` OR undisclosed dormant
       `link.grant = {"p": "aa"*32}` -> BOTH honest `verify_verdict` AND honest `verify_termination(arbiter)`
       permanently refuse **`WIRE_SIGNATURE`**!
  5. NEGATIVE CONTROL:
     - While `id/g1` is live with `link.grant = K_mod` (before rotation/expiry), `verify_verdict` cleanly
       refuses `WIRE_SIGNATURE`; and for honest independent `K_indep` before `id/bob`'s DoS update,
       `verify_verdict` & `verify_termination(arbiter)` cleanly return **ADMIT**!
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = sl.DER_SIG_SIGHASH_ALL_DUMMY.hex() if hasattr(sl, "DER_SIG_SIGHASH_ALL_DUMMY") else (
    "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
)


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s4-05:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-05-h:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
    return {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now,
        "clock_watermark": now - 100, "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10], "best_header_height": tip_h,
        "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(tip_h - 2500), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
        "_fund_txid": ftx, "_fund_k": fk,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = ki or ch["_fund_k"]
    return make_segwit_input(ptx or ch["_fund_txid"], pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    o = copy.deepcopy(outs)
    if opreturn_hex is not None and "0" not in o:
        o["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)], "outputs": o,
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int = 748000, upd_h: int = 748100, extra_updates: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rec = make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates)
    for u in rec["updates"]:
        uh = u["confirmed_height"]
        if str(uh) not in ch["block_times"]:
            ch["blocks"][_bh(uh)] = uh
            ch["block_times"][str(uh)] = ch["now"] - (ch["tip_height"] - uh) * 600
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"

    ch = _make_chain()
    # Setup Ward id/ward1 with guardian id/g1 whose initial link.grant == k_mod!
    ki_o, ki_cred = _kp("reg-o"), _kp("reg-cred")
    kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kg1_o, k_mod, k_decoy, kg1_s, kw_o = _kp("g1-o"), _kp("mod-key"), _kp("decoy"), _kp("g1-s"), _kp("ward-o")
    kbob_o, kbob_gr = _kp("bob-o"), _kp("bob-gr")
    k_indep = _kp("indep-mod")
    k_seal_a = _kp("seal-a")

    iss_reg = {"txid": _h32("reg-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    _add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    _add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": k_mod["xonly"]}})

    bob_reg = {"txid": _h32("bob-fu"), "vout": 0}
    bob_pin = {"name": "id/bob", "owner_policy": kbob_o["owner_pol"], "registration": bob_reg}
    _add_name(ch, "id/bob", bob_reg, kbob_o["owner_pol"], {"link": {"grant": kbob_gr["xonly"]}})

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk = sl.compile_script_policy(vac_pol)[0].hex()
    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("ros"), _h32("vac"), _h32("rs")
    _add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    _add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    _add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    disc_salt = _h32("disc-salt")
    q1 = {"den": 1, "min": 1, "num": 1}
    w_orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1},
            "revision": 1, "revision_size": 1, "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0}},
        "network": "main", "origin_class": "agent", "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = _h32("w-orig-atx")
    _add_tx(ch, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())
    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward1", "network": "main", "origin_id": w_oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    w_bind_tx = _h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    _add_tx(ch, w_bind_tx, 748500, {}, inputs=[_w_in(ch, bseal_tx, 0, k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    _add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, first_h=748400, upd_h=748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial", "active_policy": act_pol, "active_vout": 1, "genesis": GENESIS,
        "guardian": g1_pin, "issuer": iss_role_pin, "network": "main", "origin_id": w_oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "revision": 1, "slot": 1,
        "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_assent_env = sl.sign_envelope({
        "expires_at": ch["block_times"]["748700"] + 3600, "genesis": GENESIS,
        "issued_at": ch["block_times"]["748700"] - 60, "network": "main", "nonce": _h32("g1-an"),
        "party_id": "g1", "party_name": "id/g1", "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }, [k_mod["sk"]])
    act_tx = _h32("g1-act")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    vac_ws = sl.compile_script_policy(vac_pol)[1]
    assert vac_ws is not None
    _add_tx(
        ch, act_tx, 748700, {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    ob_ward = {
        "guardian_assents": [g1_assent_env], "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd, "name_binding_txid": w_bind_tx, "origin": w_orig_env, "origin_anchor_txid": w_atx,
    }
    iss_trust_pin = {"name": iss_pin["name"], "registration": iss_pin["registration"]}
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, trusted_origin_issuer_pins=[iss_trust_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # Contract between id/bob and ward id/ward1 naming guardian's key k_mod as moderator & arbiter!
    rules_h = _h32("rules")
    c_seal_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": min(k_seal_a["pk33"], k_mod["pk33"]), "b": max(k_seal_a["pk33"], k_mod["pk33"]), "arbiter": ka["pk33"]}}
    c_ward = {
        "arbiter_signing_policy": {"m": 1, "pks": [k_mod["xonly"]]},
        "clause_commitments": [_h32("cl0")],
        "contract_salt": _h32("csalt"),
        "genesis": GENESIS,
        "moderation": {"moderator_key": k_mod["xonly"], "moderator_kind": "person", "rules_sha256": rules_h},
        "network": "main",
        "parties": [
            {"name_pin": bob_pin, "party_id": "p1", "role": "service", "signing_policy": {"m": 1, "pks": [kbob_gr["xonly"]]}},
            {"name_pin": {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}, "party_id": "p2", "role": "client", "ward_origin_id": w_oid},
        ],
        "profile": "seallink/service-v1",
        "seal": {"script_policy": c_seal_pol, "txid": _h32("cseal-tx"), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 748800},
    }
    assert validate_against_schema("schemas/contract.schema.json#/$defs/Contract", c_ward) is None
    cid_w = sl.object_id(c_ward)

    verdict_k_mod = sl.sign_envelope({
        "contract_id": cid_w, "genesis": GENESIS, "grant_id": _h32("gid"),
        "network": "main", "ordinal": 1, "request_salted_sha256": _h32("req"), "response_salted_sha256": _h32("resp"),
        "rules_sha256": rules_h, "tip_height": ch["tip_height"], "type": "seallink-verdict/1", "violated_rule": "R1",
    }, [k_mod["sk"]])
    term_k_mod = sl.sign_envelope({
        "contract_id": cid_w, "genesis": GENESIS, "issued_at": ch["now"] - 10, "network": "main",
        "reason": "arbiter ruling", "termination_branch": "arbiter", "type": "seallink-termination/1",
    }, [k_mod["sk"]])

    # NEGATIVE CONTROL #1: While id/g1's live link.grant == k_mod, BOTH verify_verdict & verify_termination REFUSE WIRE_SIGNATURE!
    r_ctrl_v = v.verify_verdict(verdict_k_mod, c_ward, _clean_ch(ch), origin_bundle=ob_ward)
    assert r_ctrl_v.verdict == "REFUSE" and r_ctrl_v.refusal_code == "WIRE_SIGNATURE", r_ctrl_v
    r_ctrl_t = v.verify_termination(term_k_mod, c_ward, _clean_ch(ch), origin_bundle=ob_ward)
    assert r_ctrl_t.verdict == "REFUSE" and r_ctrl_t.refusal_code == "WIRE_SIGNATURE", r_ctrl_t

    # POSITIVE EXPLOIT A: Guardian id/g1 rotates link.grant from k_mod -> k_decoy -> BOTH ADMIT!
    ch_rot = copy.deepcopy(ch)
    _add_name(
        ch_rot, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": k_mod["xonly"]}},
        first_h=748000, upd_h=748100,
        extra_updates=[{"txid": _h32("g1-rot-decoy"), "confirmed_height": 749000, "value": {"link": {"grant": k_decoy["xonly"]}}}],
    )
    assert v.verify_verdict(verdict_k_mod, c_ward, _clean_ch(ch_rot), origin_bundle=ob_ward).verdict == "ADMIT"
    assert v.verify_termination(term_k_mod, c_ward, _clean_ch(ch_rot), origin_bundle=ob_ward).verdict == "ADMIT"

    # POSITIVE EXPLOIT B1: Guardian id/g1 NEVER rotates link.grant (still k_mod!), simply changes owner_policy at h=749000
    # -> resolve_name at tip fails (NAME_OWNER_CHANGED) -> L15385 returns None (FAIL-OPEN!) -> ADMIT!
    ch_own_chg = copy.deepcopy(ch)
    _add_name(
        ch_own_chg, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": k_mod["xonly"]}},
        first_h=748000, upd_h=748100,
        extra_updates=[{"txid": _h32("g1-own-rot"), "confirmed_height": 749000, "owner_policy": k_decoy["owner_pol"], "value": {"link": {"grant": k_mod["xonly"]}}}],
    )
    assert v.verify_verdict(verdict_k_mod, c_ward, _clean_ch(ch_own_chg), origin_bundle=ob_ward).verdict == "ADMIT"
    assert v.verify_termination(term_k_mod, c_ward, _clean_ch(ch_own_chg), origin_bundle=ob_ward).verdict == "ADMIT"

    # POSITIVE EXPLOIT B2: Guardian id/g1 NEVER updates after h=748100 and lets id/g1 EXPIRE (>36000 blocks later)
    # -> resolve_name at tip fails (NAME_EXPIRED) -> L15385 returns None (FAIL-OPEN!) -> ADMIT!
    exp_tip = 748100 + 36001
    exp_now = ch["now"] + (exp_tip - 750000) * 600
    ch_exp = _make_chain(tip_h=exp_tip, now=exp_now)
    ch_exp["blocks"].update(ch["blocks"])
    ch_exp["block_times"].update(ch["block_times"])
    ch_exp["txs"].update(copy.deepcopy(ch["txs"]))
    ch_exp["names"] = copy.deepcopy(ch["names"])
    for rname, rreg, ropol, rval in [
        ("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}),
        ("id/bob", bob_reg, kbob_o["owner_pol"], {"link": {"grant": kbob_gr["xonly"]}}),
        ("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}),
    ]:
        _add_name(
            ch_exp, rname, rreg, ropol, rval,
            first_h=748000 if rname != "id/ward1" else 748400,
            upd_h=748100 if rname != "id/ward1" else 748600,
            extra_updates=[{"txid": _h32(f"renew-{rname}"), "confirmed_height": 784000, "value": rval}],
        )
    v_exp = sl.sign_envelope({**verdict_k_mod["payload"], "tip_height": exp_tip}, [k_mod["sk"]])
    t_exp = sl.sign_envelope({**term_k_mod["payload"], "issued_at": exp_now - 10}, [k_mod["sk"]])
    assert v.verify_verdict(v_exp, c_ward, _clean_ch(ch_exp), origin_bundle=ob_ward).verdict == "ADMIT"
    assert v.verify_termination(t_exp, c_ward, _clean_ch(ch_exp), origin_bundle=ob_ward).verdict == "ADMIT"

    # POSITIVE EXPLOIT C: contract.seal.script_policy ECDSA pubkey shares x-coordinate with moderator_key (k_mod)!
    c_ecdsa_reuse = {
        **c_ward,
        "parties": [
            {"name_pin": bob_pin, "party_id": "p1", "role": "service", "signing_policy": {"m": 1, "pks": [kbob_gr["xonly"]]}},
            {"party_id": "p2", "role": "client", "signing_policy": {"m": 1, "pks": [k_decoy["xonly"]]}},
        ],
    }
    v_ecdsa = sl.sign_envelope({**verdict_k_mod["payload"], "contract_id": sl.object_id(c_ecdsa_reuse)}, [k_mod["sk"]])
    assert v.verify_verdict(v_ecdsa, c_ecdsa_reuse, _clean_ch(ch)).verdict == "ADMIT"

    # POSITIVE EXPLOIT D (Merged H-XM-01): Unilateral permanent DoS of HONEST independent moderator/arbiter k_indep!
    c_honest = {
        **c_ecdsa_reuse,
        "arbiter_signing_policy": {"m": 1, "pks": [k_indep["xonly"]]},
        "moderation": {"moderator_key": k_indep["xonly"], "moderator_kind": "person", "rules_sha256": rules_h},
    }
    cid_h = sl.object_id(c_honest)
    v_honest = sl.sign_envelope({**verdict_k_mod["payload"], "contract_id": cid_h}, [k_indep["sk"]])
    t_honest = sl.sign_envelope({**term_k_mod["payload"], "contract_id": cid_h}, [k_indep["sk"]])

    # Negative Control #2: Honest independent moderator/arbiter ADMITS before bob's poisoning update!
    assert v.verify_verdict(v_honest, c_honest, _clean_ch(ch)).verdict == "ADMIT"
    assert v.verify_termination(t_honest, c_honest, _clean_ch(ch)).verdict == "ADMIT"

    # DoS D1: Breaching party id/bob publishes zero-PoP `link.grant = k_indep["xonly"]`!
    ch_dos1 = copy.deepcopy(ch)
    _add_name(ch_dos1, "id/bob", bob_reg, kbob_o["owner_pol"], {"link": {"grant": k_indep["xonly"]}})
    r_d1v = v.verify_verdict(v_honest, c_honest, _clean_ch(ch_dos1))
    r_d1t = v.verify_termination(t_honest, c_honest, _clean_ch(ch_dos1))
    assert r_d1v.verdict == "REFUSE" and r_d1v.refusal_code == "WIRE_SIGNATURE", r_d1v
    assert r_d1t.verdict == "REFUSE" and r_d1t.refusal_code == "WIRE_SIGNATURE", r_d1t

    # DoS D2: Breaching party id/bob publishes undisclosed dormant `link.grant = {"p": "aa"*32}`!
    ch_dos2 = copy.deepcopy(ch)
    _add_name(ch_dos2, "id/bob", bob_reg, kbob_o["owner_pol"], {"link": {"grant": {"p": "aa" * 32}}})
    r_d2v = v.verify_verdict(v_honest, c_honest, _clean_ch(ch_dos2))
    r_d2t = v.verify_termination(t_honest, c_honest, _clean_ch(ch_dos2))
    assert r_d2v.verdict == "REFUSE" and r_d2v.refusal_code == "WIRE_SIGNATURE", r_d2v
    assert r_d2t.verdict == "REFUSE" and r_d2t.refusal_code == "WIRE_SIGNATURE", r_d2t

    print("PASS H-S4-05 (Class I HIGH, incl. H-XM-01): Confirmed (A) ward guardian disjointness bypass via "
          "link.grant rotation, (B) bypass via guardian name expiry (L15385 return None), (C) contract.seal "
          "ECDSA key reuse, AND (D) unilateral permanent WIRE_SIGNATURE DoS of honest verdicts & arbiter "
          "terminations via zero-PoP link.grant=K_mod and undisclosed dormant {'p': H}; negative controls verified.")


if __name__ == "__main__":
    main()
