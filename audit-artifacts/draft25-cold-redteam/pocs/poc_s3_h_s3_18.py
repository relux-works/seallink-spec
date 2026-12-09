#!/usr/bin/env python3
"""PoC for H-S3-18 (Class II — MEDIUM Spec Ambiguity on Origin Nesting Graph):
Recursive Origin Nesting Limit (`<= 8` Distinct `origin_id`s) Ambiguity Between
Per-Branch Stack and Global Visited Set.

SPEC-04 §3.4(4) says "MUST allow at most 8 distinct origin_ids including the root,
refusing ORIGIN_UNVERIFIED on any cycle or nesting depth > 8", mixing global visited-set
cardinality with per-branch recursion stack depth.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON)
that L6273-6275 uses an immutable per-branch `frozenset`:
  1. Case A (Civil-Registry Diamond DAG): Origin-certified `O_reg` issues BOTH `O_child`
     AND `O_parent`, and `O_parent` is Guardian Slot 1 of `O_child` (`O_child -> O_reg` AND
     `O_child -> O_parent -> O_reg`). Tier1Verifier ADMITS cleanly (no false cycle rejection!).
  2. Case B (Valid 8-Guardian Origin-Certified Ward = 10 Distinct `origin_id`s at Depth 2):
     `O_ward` (depth 2: `O_ward -> {O_reg, O_g1..O_g8}`, 10 total distinct `origin_id`s > 8!)
     ADMITS cleanly in Tier1Verifier!
  3. Negative Control (Linear Depth-9 Chain): A linear chain of 9 origins (`O_1 -> O_2 -> ... -> O_9`)
     on a single branch fails closed `ORIGIN_UNVERIFIED` at L6273 (`len(_visited_oids) >= 8`)!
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
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-18:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-18:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund")

    ch: dict[str, Any] = {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(748000), "block_time": btimes["748000"], "confirmed_height": 748000, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1_000_000}}}},
    }

    def w_in(ptx: str = ftx, pv: int = 0, ki: dict[str, Any] = fk) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {"block_hash": _bh(h), "block_time": btimes[str(h)], "confirmed_height": h, "inputs": inputs if inputs is not None else [w_in()], "outputs": outs}

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> None:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec

    trusted_pins: list[dict[str, Any]] = []
    obs_by_oid: dict[str, dict[str, Any]] = {}

    def make_auto_origin(label: str, name: str, issuer_role_pin: dict[str, Any], issuer_cred_sk: str, h_base: int, *, extra_links: dict[str, Any] | None = None) -> dict[str, Any]:
        ko, kbs, kss = _kp(f"{label}-o"), _kp(f"{label}-bs"), _kp(f"{label}-ss")
        bs_tx, ss_tx = _h32(f"{label}-bs"), _h32(f"{label}-ss")
        add_tx(bs_tx, h_base, {"0": {"script_pubkey_hex": kbs["p2wpkh_spk"], "value_sat": 1000}})
        add_tx(ss_tx, h_base, {"0": {"script_pubkey_hex": kss["p2wpkh_spk"], "value_sat": 1000}})
        op = {
            "binding_seal": {"script_policy": kbs["owner_pol"], "txid": bs_tx, "vout": 0},
            "claims": {"intended_name": name, "intended_owner_policy": ko["owner_pol"]},
            "genesis": GENESIS, "issuer": issuer_role_pin, "name_recovery": {"mode": "none"},
            "network": "main", "origin_class": "organization", "request_sha256": _h32(f"{label}-req"),
            "status_seal": {"script_policy": kss["owner_pol"], "txid": ss_tx, "vout": 0},
            "subject_initial_key": ko["xonly"], "type": "seallink-origin/1",
        }
        oe = sl.sign_envelope(op, [issuer_cred_sk])
        oid = sl.object_id(op)
        oatx = _h32(f"{label}-atx")
        add_tx(oatx, h_base + 5, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(oe)).hex())
        reg = {"txid": _h32(f"{label}-fu"), "vout": 0}
        bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": name, "network": "main", "origin_id": oid, "owner_policy": ko["owner_pol"], "registration": reg, "seq": 1, "type": "seallink-name-binding/1"}
        btx = _h32(f"{label}-btx")
        ch["txs"][bs_tx]["outputs"]["0"]["spent_by_txid"] = btx
        add_tx(btx, h_base + 15, {}, inputs=[w_in(bs_tx, 0, kbs)], opret=sl.encode_opreturn(0x0c, sl.object_id(bnd), reg_txid_hex=reg["txid"], reg_vout=0).hex())
        lnk = {"origin": oid, **(extra_links or {})}
        add_name(name, reg, ko["owner_pol"], {"link": lnk}, h_base + 10, h_base + 16)
        ob = {"name_binding": bnd, "name_binding_txid": btx, "origin": oe, "origin_anchor_txid": oatx}
        obs_by_oid[oid] = ob
        return {"oid": oid, "ob": ob, "reg": reg, "ko": ko, "pin": {"name": name, "owner_policy": ko["owner_pol"], "registration": reg}}

    # Root uncertified issuer id/root -> certifies origin-certified civil registry O_reg (id/civreg)
    kr_o, kr_c = _kp("root-o"), _kp("root-c")
    root_reg = {"txid": _h32("root-fu"), "vout": 0}
    root_rpin = {"name": "id/root", "owner_policy": kr_o["owner_pol"], "registration": root_reg, "role_policy": {"m": 1, "pks": [kr_c["xonly"]]}}
    add_name("id/root", root_reg, kr_o["owner_pol"], {"link": {"cred": kr_c["xonly"]}}, 748000, 748010)
    trusted_pins.append({"name": "id/root", "registration": root_reg})

    k_civ_c = _kp("civ-cred")
    civ = make_auto_origin("civ", "id/civreg", root_rpin, kr_c["sk"], 748050, extra_links={"cred": k_civ_c["xonly"]})
    civ_rpin = {**civ["pin"], "role_policy": {"m": 1, "pks": [k_civ_c["xonly"]]}}
    trusted_pins.append({"name": "id/civreg", "registration": civ["reg"]})

    # 8 origin-certified guardians G1..G8, ALL issued by O_reg (diamond DAG + 10 total distinct origin_ids!)
    guardians = []
    for i in range(1, 9):
        kg_gr, kg_s = _kp(f"g{i}-gr"), _kp(f"g{i}-s")
        g_o = make_auto_origin(f"g{i}", f"id/g{i}", civ_rpin, k_civ_c["sk"], 748100, extra_links={"grant": kg_gr["xonly"]})
        guardians.append((i, g_o, kg_gr, kg_s))

    # Build 8-guardian ward O_ward issued by O_reg (depth 2: O_ward -> {O_reg, O_g1..O_g8} = 10 distinct origin_ids!)
    kd, ka, kc, kw_o, k_bs, k_ss = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward"), _kp("w-bs"), _kp("w-ss")
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()
    wbs, wss, wros, wrs = _h32("w-bs"), _h32("w-ss"), _h32("w-ros"), _h32("w-rs")
    add_tx(wbs, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(wss, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(wros, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(wrs, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    slots_spec, vtxs, dsalts = [], {}, {}
    for i, g_o, _, _ in guardians:
        vtx = _h32(f"w-vac-{i}")
        add_tx(vtx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
        ds = _h32(f"w-ds-{i}")
        vtxs[i], dsalts[i] = vtx, ds
        slots_spec.append({"initial_guardian_commitment": sl.clause_commit(ds, g_o["pin"]), "slot": i, "vacant_utxo": {"txid": vtx, "vout": 0}})
    q1 = {"den": 8, "min": 1, "num": 1}
    w_op = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": wbs, "vout": 0},
        "claims": {"intended_name": "id/ward8", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {"appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"], "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1}, "revision": 1, "revision_size": 8, "roster_seal": {"script_policy": vac_pol, "txid": wros, "vout": 0}, "slots": slots_spec},
        "issuer": civ_rpin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": wrs, "vout": 0}},
        "network": "main", "origin_class": "agent", "request_sha256": _h32("w-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": wss, "vout": 0}, "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    w_oe = sl.sign_envelope(w_op, [k_civ_c["sk"]])
    w_oid = sl.object_id(w_op)
    w_atx = _h32("w-atx")
    add_tx(w_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(w_oe)).hex())
    w_reg = {"txid": _h32("w8-fu"), "vout": 0}
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward8", "network": "main", "origin_id": w_oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    w_btx = _h32("w-btx")
    ch["txs"][wbs]["outputs"]["0"]["spent_by_txid"] = w_btx
    add_tx(w_btx, 748500, {}, inputs=[w_in(wbs, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward8", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, 748400, 748600)

    grecs, gassents = [], []
    for i, g_o, kg_gr, kg_s in guardians:
        apol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg_s["pk33"])}
        grec_p = {"activation_mode": "initial", "active_policy": apol, "active_vout": 1, "genesis": GENESIS, "guardian": g_o["pin"], "issuer": civ_rpin, "network": "main", "origin_id": w_oid, "prev_outpoint": {"txid": vtxs[i], "vout": 0}, "revision": 1, "slot": i, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1"}
        grec_e = sl.sign_envelope(grec_p, [k_civ_c["sk"]])
        ga_e = sl.sign_envelope({"expires_at": btimes["748700"] + 3600, "genesis": GENESIS, "issued_at": btimes["748700"] - 60, "network": "main", "nonce": _h32(f"ga8-{i}"), "party_id": f"g{i}", "party_name": g_o["pin"]["name"], "party_role": "guardian", "target_id": sl.object_id(grec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1"}, [kg_gr["sk"]])
        atx = _h32(f"act8-{i}")
        ch["txs"][vtxs[i]]["outputs"]["0"]["spent_by_txid"] = atx
        add_tx(atx, 748700, {"1": {"script_pubkey_hex": sl.compile_script_policy(apol)[0].hex(), "value_sat": 1000}}, inputs=[{"prev_txid": vtxs[i], "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opret=sl.encode_opreturn(0x12, sl.content_addr(grec_e)).hex())
        grecs.append(grec_e)
        gassents.append(ga_e)

    ob_ward8 = {
        "guardian_assents": gassents, "guardian_records": grecs,
        "initial_guardian_disclosures": {str(i): {"salt_hex": dsalts[i]} for i in range(1, 9)},
        "name_binding": w_bnd, "name_binding_txid": w_btx, "origin": w_oe, "origin_anchor_txid": w_atx,
    }
    obs_by_oid[w_oid] = ob_ward8

    # Also build linear depth-9 chain (O_L1 -> O_L2 -> ... -> O_L9) for negative control!
    prev_rpin, prev_sk = root_rpin, kr_c["sk"]
    chain_obs = []
    for d in range(1, 10):
        kc_d = _kp(f"lin-{d}-c")
        node = make_auto_origin(f"lin-{d}", f"id/lin{d}", prev_rpin, prev_sk, 748050 + d * 25, extra_links={"cred": kc_d["xonly"]})
        trusted_pins.append({"name": f"id/lin{d}", "registration": node["reg"]})
        prev_rpin = {**node["pin"], "role_policy": {"m": 1, "pks": [kc_d["xonly"]]}}
        prev_sk = kc_d["sk"]
        chain_obs.append(node["ob"])

    v = Tier1Verifier(trusted_origin_issuer_pins=trusted_pins, enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # 1. Diamond DAG + 8-guardian ward (10 total distinct origin_ids, shared O_reg across 9 branches!) ADMITS via L6273-6275 frozenset!
    st_w8, err_w8 = v.verify_origin_and_status(ob_ward8, ChainView(ch), origin_bundles_by_oid=obs_by_oid)
    assert err_w8 is None and st_w8 is not None and st_w8["capacity"] == "ward", (st_w8, err_w8)
    assert all(st_w8["slots"][i]["state"] == "active" for i in range(1, 9)), st_w8["slots"]
    print("[CLASS II CONFIRMED] Civil-registry diamond DAG + 8-guardian origin-certified ward (10 distinct origin_ids > 8!) ADMITS via L6273-6275 per-branch frozenset (contradicting global-visited-set reading of SPEC-04 §3.4(4))!")

    # 2. Negative Control: Depth-8 linear chain ADMITS, Depth-9 linear chain fails ORIGIN_UNVERIFIED!
    st_d8, err_d8 = v.verify_origin_and_status(chain_obs[7], ChainView(ch), origin_bundles_by_oid=obs_by_oid)
    assert err_d8 is None and st_d8 is not None, (st_d8, err_d8)
    st_d9, err_d9 = v.verify_origin_and_status(chain_obs[8], ChainView(ch), origin_bundles_by_oid=obs_by_oid)
    assert st_d9 is None and err_d9 == "ORIGIN_UNVERIFIED", (st_d9, err_d9)
    print("[PASS] Negative control: linear depth-8 chain ADMITS, linear depth-9 chain refuses ORIGIN_UNVERIFIED")
    print("ALL H-S3-18 ASSERTIONS PASSED (Class II — MEDIUM).")


if __name__ == "__main__":
    main()
