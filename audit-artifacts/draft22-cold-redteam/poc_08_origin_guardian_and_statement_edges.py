#!/usr/bin/env python3
"""
PoC 08 — Class I (MEDIUM / LOW): Origin, Guardianship, Statement & RFC 9162 Edge Bugs
         (F-08 / H3-05, F-09 / H3-01, F-10a / H3-03, F-10b / H5-06, F-10c / H4-01)

Demonstrates five confirmed Class I implementation bugs under strict Draft 2020-12 JSON Schema
validation against unmodified v1.0.0-draft.22 (`20750efe02d677e7ec7922bb781577bebe9f4c81`):

1. F-08 (MEDIUM, H3-05): Incoming guardian `seallink-assent/1` freshness bypass when `0x12`/`0x0d`
   tx omits `block_time` (and `block_times[h]` is absent) -> `seallink_verifier.py:5150-5153, 7828-7829`
   skips `issued_at <= ref_time + lag_slack and ref_time < expires_at`, ADMITTING a guardian whose
   assent expired years earlier as `"active"`!
   Control: When `block_time` is present, the exact same expired assent is marked `"zero_authority"`.

2. F-09 (MEDIUM, H3-01): `0x0f retain_active` + evicted post-`eff_h` mempool halt (`SEAL_SPENT`
   persisted in `FencedJournal`) falsely converts the retained slot from `"halted"` to
   `"contested_burned"` -> `seallink_verifier.py:7779-7781, 8094-8185, 8322` retroactively applies
   the post-`eff_h` durable `SEAL_SPENT` closure during Rev 1 snapshotting at `max_h = eff_h`,
   breaking stateful-vs-cold parity!
   Control: On a cold/fresh journal (same chain state where `A1` is `absent_from_utxo` or unspent
   after eviction), Rev 2 properly classifies the slot as `"active"` / `"halted"` (not `"contested_burned"`).

3. F-10a (MEDIUM, H3-03): `verify_origin_and_status` (`seallink_verifier.py:5979-6015`) accepts a
   `seallink-capacity/1` status-spine transition on a guardian-less `organization` origin (where
   `guardian_policy` is schema-forbidden!), advancing `cur_status_seal` via `next_status_policy`!
   Control: On an `organization` origin, `guardian_policy` is rejected by schema (`WIRE_MEMBER`) and
   no capacity transition should exist (`SPEC-04 §4` applies strictly to `origin_class == "person"`).

4. F-10b (MEDIUM, H5-06): `verify_statement` for `root-cancel` (`seallink_verifier.py:14489-14509`)
   omits checking `started_height <= chain.tip_height` and `pending_override.get("state", "pending") == "pending"`,
   ADMITTING cancellation of future-dated (`started_height > tip_height`) or already `"completed"` overrides!
   Control: An expired override (`tip_height >= started_height + 1008`) is properly refused `MANIFEST_MISMATCH`.

5. F-10c (MEDIUM, H4-01): BOTH `schemas/log.schema.json#/$defs/Rfc9162ConsistencyProof` (`first: Uint53`)
   AND `seallink_ref.rfc9162_verify_consistency(0, 5, EMPTY_CHECKPOINTS_ROOT, ANY_ROOT, [])` ADMIT
   `first == 0` (`seallink_ref.py:3907-3910`, `seallink_verifier.py:10777-10811`), directly contradicting
   `SPEC-05 §6:195(i)` ("`m == 0` in a presented `Rfc9162ConsistencyProof` is ALWAYS invalid (`false`)")!
   Control: Non-empty `hashes` for `m == 0` and `m > n` properly return `False`.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc08:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc08:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_base_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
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
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": _bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    fk = ki or ch["_fk"]
    return sv.make_segwit_input(
        ptx or ch["_ftx"], pv, sighash=0x01, witness_extra=[fk["pk33"]], prevout_script_pubkey_hex=fk["p2wpkh_spk"]
    )


def _add_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
    include_block_time: bool = True,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "block_hash": _bh(h),
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)],
        "outputs": outs,
    }
    if include_block_time:
        tx["block_time"] = ch["block_times"][str(h)]
    ch["txs"][txid] = tx


def _add_name(
    ch: dict[str, Any],
    name: str,
    reg: dict[str, Any],
    opol: dict[str, Any],
    val: dict[str, Any],
    *,
    first_h: int = 748000,
    upd_h: int = 748050,
    first_only: bool = False,
    firstupdate_self_funded: bool | None = None,
) -> None:
    rec = sv.make_name_history(
        name,
        reg,
        opol,
        val,
        first_height=first_h,
        update_height=upd_h,
        first_only=first_only,
        firstupdate_self_funded=firstupdate_self_funded,
    )
    for u in rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"][name] = rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def _build_ward_fixture(genesis: str) -> tuple[sv.Tier1Verifier, dict[str, Any], dict[str, Any], dict[str, Any]]:
    ch = _make_base_chain(genesis)
    ki_o, ki_cred = _kp("w-iss-o"), _kp("w-iss-cred")
    kw_o = _kp("w-ward-o")
    kd, ka, kc, kr_s, kb_s, ks_s = _kp("w-disp"), _kp("w-arb"), _kp("w-chal"), _kp("w-rec"), _kp("w-bind"), _kp("w-stat")
    kg1_o, kg1_gr, kg1_s = _kp("w-g1-o"), _kp("w-g1-gr"), _kp("w-g1-s")

    reg_iss = {"txid": _h32("w-reg-iss"), "vout": 0}
    reg_w = {"txid": _h32("w-reg-ward"), "vout": 0}
    reg_g1 = {"txid": _h32("w-reg-g1"), "vout": 0}
    iss_rpol = {"m": 1, "pks": [ki_cred["xonly"]]}
    iss_pin = {"name": "id/reg-auth", "owner_policy": ki_o["owner_pol"], "registration": reg_iss, "role_policy": iss_rpol}
    g1_pin = {"name": "id/guard1", "owner_policy": kg1_o["owner_pol"], "registration": reg_g1}

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk, act_ws = sl.compile_script_policy(act_pol)
    assert act_ws is not None
    sig_hex = sv.make_segwit_input("00" * 32, 0, sighash=0x01)["witness"][0]

    # Create binding, status, recovery, roster, vacant slot UTXOs at h=748100
    b_tx, s_tx, rec_tx, ros_tx, vac_tx = _h32("w-btx"), _h32("w-stx"), _h32("w-rectx"), _h32("w-rostx"), _h32("w-vactx")
    _add_tx(ch, b_tx, 748100, {"0": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, s_tx, 748100, {"0": {"script_pubkey_hex": ks_s["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, rec_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    _add_tx(ch, ros_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    _add_tx(ch, vac_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

    q_one = {"den": 1, "min": 1, "num": 1}
    g1_salt_hex = _h32("g1-init-salt")
    g1_comm = sl.clause_commit(g1_salt_hex, g1_pin)
    maj_salt_hex = _h32("maj-salt")
    maj_unix = ch["now"] + 86400 * 365 * 5  # 5 years in future (minor ward)
    maj_comm = sl.clause_commit(maj_salt_hex, {"majority_unix": maj_unix})
    orig_p = {
        "binding_seal": {"script_policy": kb_s["owner_pol"], "txid": b_tx, "vout": 0},
        "claims": {
            "intended_name": "id/ward1",
            "intended_owner_policy": kw_o["owner_pol"],
            "majority_commitment": maj_comm,
        },
        "genesis": genesis,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": g1_comm, "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rec_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("w-req"),
        "status_seal": {"script_policy": ks_s["owner_pol"], "txid": s_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_tx = _h32("w-orig-0x09")
    _add_tx(ch, orig_tx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    # Initial name binding (0x0c) at h=748300
    b1_p = {
        "binding_mode": "initial",
        "genesis": genesis,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": reg_w,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_tx = _h32("w-b1-0x0c")
    ch["txs"][b_tx]["outputs"]["0"]["spent_by_txid"] = b1_tx
    _add_tx(
        ch,
        b1_tx,
        748300,
        {"1": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_in(ch, b_tx, 0, kb_s)],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_p), reg_txid_hex=reg_w["txid"], reg_vout=0).hex(),
    )

    _add_name(ch, "id/reg-auth", reg_iss, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    _add_name(ch, "id/ward1", reg_w, kw_o["owner_pol"], {"link": {"origin": oid}}, first_h=748250, first_only=True, firstupdate_self_funded=True)
    _add_name(ch, "id/guard1", reg_g1, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}})

    # Initial guardian activation 0x12 at h=748400 spending vac_tx:0 -> active_outpoint (act_tx, 1)
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": genesis,
        "guardian": g1_pin,
        "issuer": iss_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    act_tx = _h32("w-g1-0x12")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    _add_tx(
        ch,
        act_tx,
        748400,
        {"1": {"script_pubkey_hex": act_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    bt_act = ch["block_times"]["748400"]
    g1_assent_ok = sl.sign_envelope({
        "expires_at": bt_act + 3600,
        "genesis": genesis,
        "issued_at": bt_act - 60,
        "network": "main",
        "nonce": _h32("w-g1-assent-ok"),
        "party_id": "guardian",
        "party_name": "id/guard1",
        "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }, [kg1_gr["sk"]])

    ob = {
        "guardian_assents": [g1_assent_ok],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"guardian": g1_pin, "salt_hex": g1_salt_hex}},
        "majority_salt_hex": maj_salt_hex,
        "name_binding": b1_p,
        "name_binding_txid": b1_tx,
        "opened_majority_unix": maj_unix,
        "origin": orig_env,
        "origin_anchor_txid": orig_tx,
    }
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=genesis,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        trusted_origin_issuer_pins=[{"name": "id/reg-auth", "registration": reg_iss}],
        enforce_schemas=True,
        require_jsonschema=True,
    )
    ctx = {
        "oid": oid, "ki_cred": ki_cred, "iss_pin": iss_pin, "kg1_gr": kg1_gr, "g1_rec_p": g1_rec_p,
        "act_tx": act_tx, "act_spk": act_spk, "act_ws": act_ws, "ros_tx": ros_tx, "vac_pol": vac_pol,
        "vac_spk": vac_spk, "vac_ws": vac_ws, "kd": kd, "ka": ka, "kc": kc, "q_one": q_one, "bt_act": bt_act,
        "sig_hex": sig_hex, "s_tx": s_tx, "ks_s": ks_s,
    }
    return v, ch, ob, ctx


def test_f08_guardian_assent_missing_block_time(genesis: str) -> None:
    v, ch, ob, ctx = _build_ward_fixture(genesis)
    # Build an incoming guardian assent that EXPIRED YEARS BEFORE 0x12 confirmation!
    expired_assent = sl.sign_envelope({
        "expires_at": 1000001000,
        "genesis": genesis,
        "issued_at": 1000000000,
        "network": "main",
        "nonce": _h32("f08-expired"),
        "party_id": "guardian",
        "party_name": "id/guard1",
        "party_role": "guardian",
        "target_id": sl.object_id(ctx["g1_rec_p"]),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }, [ctx["kg1_gr"]["sk"]])
    ob_exp = {**ob, "guardian_assents": [expired_assent]}

    # NEGATIVE CONTROL: With block_time present on 0x12 tx, expired assent is properly rejected ("zero_authority")!
    wst_ctrl, err_ctrl = v.verify_origin_and_status(ob_exp, _clean_ch(ch))
    assert err_ctrl is None and wst_ctrl is not None and wst_ctrl["slots"][1]["state"] == "zero_authority", (
        f"F-08 control failed: expected zero_authority, got {(wst_ctrl, err_ctrl)}"
    )

    # POSITIVE EXPLOIT: When 0x12 tx omits block_time (and block_times[748400] absent),
    # _verify_guardian_incoming_assent skips freshness check -> expired assent ADMITTED as "active"!
    ch_nobt = copy.deepcopy(ch)
    ch_nobt["txs"][ctx["act_tx"]].pop("block_time", None)
    ch_nobt["block_times"].pop("748400", None)
    wst_exp, err_exp = v.verify_origin_and_status(ob_exp, _clean_ch(ch_nobt))
    assert err_exp is None and wst_exp is not None and wst_exp["slots"][1]["state"] == "active", (
        f"F-08 exploit failed: expected active, got {(wst_exp, err_exp)}"
    )
    print("[PASS] F-08 (H3-05 — Class I MEDIUM): Expired incoming guardian assent ADMITTED as 'active'")
    print(f"       when 0x12 tx omits block_time! Exploit: state={wst_exp['slots'][1]['state']} | Control (with block_time): state={wst_ctrl['slots'][1]['state']}")


def test_f09_retain_active_evicted_mempool_halt_false_burn(genesis: str) -> None:
    v, ch, ob, ctx = _build_ward_fixture(genesis)
    # Confirm 0x0f Roster Rev 2 at h=749000 (eff_h = 749000 + 144 = 749144), retaining active Slot 1 (act_tx:1)
    r0f_p = {
        "arbiter_pk": ctx["ka"]["pk33"],
        "challenger_pk": ctx["kc"]["pk33"],
        "disposer_pk": ctx["kd"]["pk33"],
        "effective_delay_blocks": 144,
        "genesis": genesis,
        "issuer": ctx["iss_pin"],
        "network": "main",
        "next_roster_policy": ctx["vac_pol"],
        "next_roster_vout": 1,
        "origin_id": ctx["oid"],
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": ctx["ros_tx"], "vout": 0},
        "quorums": {"contract_assent": ctx["q_one"], "custody_change": ctx["q_one"], "effect_grant": ctx["q_one"], "routine_read": ctx["q_one"]},
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "retain_active", "active_outpoint": {"txid": ctx["act_tx"], "vout": 1}, "guardian_id": sl.object_id(ctx["g1_rec_p"]), "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    r0f_env = sl.sign_envelope(r0f_p, [ctx["ki_cred"]["sk"]])
    rtx = _h32("f09-0x0f-tx")
    ch["txs"][ctx["ros_tx"]]["outputs"]["0"]["spent_by_txid"] = rtx
    _add_tx(
        ch,
        rtx,
        749000,
        {"1": {"script_pubkey_hex": ctx["vac_spk"].hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": ctx["ros_tx"], "prev_vout": 0, "script_sig_hex": "", "witness": ["", ctx["sig_hex"], ctx["sig_hex"], ctx["vac_ws"].hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(r0f_env)).hex(),
    )
    ob_r2 = {**ob, "roster_records": [r0f_env]}

    # Step 1: At tip_height = 750000 (> eff_h = 749144), observe a mempool halt spending (act_tx, 1) -> persists SEAL_SPENT!
    ch_mem = copy.deepcopy(ch)
    halt_tx = _h32("f09-mempool-halt")
    ch_mem["txs"][ctx["act_tx"]]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_mem["txs"][halt_tx] = {
        "in_mempool": True,
        "inputs": [{"prev_txid": ctx["act_tx"], "prev_vout": 1, "script_sig_hex": "", "witness": ["", ctx["sig_hex"], ctx["act_ws"].hex()]}],
        "outputs": {"0": {"script_pubkey_hex": ctx["kd"]["p2wpkh_spk"], "value_sat": 500}},
    }
    j = sv.FencedJournal(_h32("f09-j"), chain_scope=("main", genesis))
    wst_mem, err_mem = v.verify_origin_and_status(ob_r2, _clean_ch(ch_mem), journal=j)
    assert err_mem is None and wst_mem is not None and wst_mem["slots"][1]["state"] == "halted", (
        f"Expected initial mempool halt -> 'halted', got {(wst_mem, err_mem)}"
    )

    # Step 2 (EXPLOIT): The mempool halt tx is subsequently evicted (chain returns to unspent `ch`).
    # Re-evaluating with the SAME stateful journal `j` retroactively applies the h=750000 durable SEAL_SPENT
    # closure inside Rev 1's snapshot at max_h = eff_h (749144), FALSELY flipping Slot 1 to "contested_burned"!
    wst_evict_stateful, err_ev_s = v.verify_origin_and_status(ob_r2, _clean_ch(ch), journal=j)
    assert err_ev_s is None and wst_evict_stateful is not None
    assert wst_evict_stateful["slots"][1]["state"] == "contested_burned", (
        f"Expected stateful post-eviction to flip to contested_burned, got {wst_evict_stateful['slots'][1]}"
    )

    # NEGATIVE CONTROL: On a fresh/cold journal (or when halt_tx is still visible in mempool), Slot 1 is NOT burned!
    j_cold = sv.FencedJournal(_h32("f09-j-cold"), chain_scope=("main", genesis))
    wst_cold, err_cold = v.verify_origin_and_status(ob_r2, _clean_ch(ch), journal=j_cold)
    assert err_cold is None and wst_cold is not None and wst_cold["slots"][1]["state"] == "active", (
        f"Expected cold journal control state='active', got {(wst_cold, err_cold)}"
    )

    print("[PASS] F-09 (H3-01 — Class I MEDIUM): 0x0f retain_active + evicted post-eff_h mempool halt")
    print(f"       falsely flipped Slot 1 to '{wst_evict_stateful['slots'][1]['state']}' (expected 'halted')!")
    print(f"       Before eviction: 'halted' | Stateful post-eviction: '{wst_evict_stateful['slots'][1]['state']}' | Cold control: '{wst_cold['slots'][1]['state']}'")


def test_f10a_capacity_on_guardianless_organization(genesis: str) -> None:
    ch = _make_base_chain(genesis)
    ki_o, ki_cred = _kp("org-iss-o"), _kp("org-iss-cred")
    k_org_o, k_new_o = _kp("org-o"), _kp("org-new-o")
    kb_s, ks_s, ks_s2, kr_s = _kp("org-b"), _kp("org-s"), _kp("org-s2"), _kp("org-r")
    reg_iss = {"txid": _h32("org-reg-iss"), "vout": 0}
    reg_org = {"txid": _h32("org-reg-org"), "vout": 0}
    iss_pin = {"name": "id/corp-reg", "owner_policy": ki_o["owner_pol"], "registration": reg_iss, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}

    b_tx, s_tx, rec_tx = _h32("org-btx"), _h32("org-stx"), _h32("org-rtx")
    _add_tx(ch, b_tx, 748100, {"0": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, s_tx, 748100, {"0": {"script_pubkey_hex": ks_s["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, rec_tx, 748100, {"0": {"script_pubkey_hex": kr_s["p2wpkh_spk"], "value_sat": 1000}})

    # Organization origin: guardian_policy is FORBIDDEN by origin.schema.json!
    org_p = {
        "binding_seal": {"script_policy": kb_s["owner_pol"], "txid": b_tx, "vout": 0},
        "claims": {"intended_name": "id/acme", "intended_owner_policy": k_org_o["owner_pol"]},
        "genesis": genesis,
        "issuer": iss_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "organization",
        "request_sha256": _h32("org-req"),
        "status_seal": {"script_policy": ks_s["owner_pol"], "txid": s_tx, "vout": 0},
        "subject_initial_key": k_org_o["xonly"],
        "type": "seallink-origin/1",
    }
    org_env = sl.sign_envelope(org_p, [ki_cred["sk"]])
    oid = sl.object_id(org_p)
    orig_tx = _h32("org-orig-0x09")
    _add_tx(ch, orig_tx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(org_env)).hex())

    b1_p = {
        "binding_mode": "initial", "genesis": genesis, "name": "id/acme", "network": "main", "origin_id": oid,
        "owner_policy": k_org_o["owner_pol"], "registration": reg_org, "seq": 1, "type": "seallink-name-binding/1",
    }
    b1_tx = _h32("org-b1-0x0c")
    ch["txs"][b_tx]["outputs"]["0"]["spent_by_txid"] = b1_tx
    _add_tx(
        ch, b1_tx, 748300,
        {"1": {"script_pubkey_hex": kb_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_in(ch, b_tx, 0, kb_s)],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_p), reg_txid_hex=reg_org["txid"], reg_vout=0).hex(),
    )
    _add_name(ch, "id/corp-reg", reg_iss, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
    _add_name(ch, "id/acme", reg_org, k_org_o["owner_pol"], {"link": {"origin": oid}}, first_h=748250, first_only=True, firstupdate_self_funded=True)

    # POSITIVE EXPLOIT: Spend organization's status_seal with seallink-capacity/1 -> ADMITTED & advances status_seal!
    cap_p = {
        "basis_sha256": _h32("org-cap-basis"),
        "genesis": genesis,
        "issued_at": ch["block_times"]["748400"],
        "issuer": iss_pin,
        "network": "main",
        "next_status_policy": ks_s2["owner_pol"],
        "next_status_vout": 1,
        "origin_id": oid,
        "status_prev_outpoint": {"txid": s_tx, "vout": 0},
        "subject_new_owner_policy": k_new_o["owner_pol"],
        "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cap_p, [ki_cred["sk"]])
    cap_tx = _h32("org-cap-0x09")
    ch["txs"][s_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
    _add_tx(
        ch, cap_tx, 748400,
        {"1": {"script_pubkey_hex": ks_s2["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_in(ch, s_tx, 0, ks_s)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
    )

    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=genesis,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        trusted_origin_issuer_pins=[{"name": "id/corp-reg", "registration": reg_iss}],
        enforce_schemas=True,
        require_jsonschema=True,
    )
    ob = {
        "capacity_record": cap_env,
        "name_binding": b1_p,
        "name_binding_txid": b1_tx,
        "origin": org_env,
        "origin_anchor_txid": orig_tx,
    }
    st, err = v.verify_origin_and_status(ob, _clean_ch(ch))
    assert err is None and st is not None and st["capacity"] == "autonomous", (
        f"F-10a exploit failed: expected organization origin with seallink-capacity/1 to ADMIT, got {(st, err)}"
    )
    # Also verify cur_status_seal actually moved to (cap_tx, 1): spending (cap_tx, 1) now fails ORIGIN_STATUS_INCOMPLETE!
    ch_sp2 = copy.deepcopy(ch)
    ch_sp2["txs"][cap_tx]["outputs"]["1"]["absent_from_utxo"] = True
    st_sp2, err_sp2 = v.verify_origin_and_status(ob, _clean_ch(ch_sp2))
    assert st_sp2 is None and err_sp2 == "ORIGIN_STATUS_INCOMPLETE", (
        f"Expected advanced status_seal (cap_tx, 1) to be live status seal, got {(st_sp2, err_sp2)}"
    )

    # NEGATIVE CONTROL: Omitting capacity_record while status_seal is spent refuses ORIGIN_STATUS_INCOMPLETE!
    st_ctrl, err_ctrl = v.verify_origin_and_status({k: val for k, val in ob.items() if k != "capacity_record"}, _clean_ch(ch))
    assert st_ctrl is None and err_ctrl == "ORIGIN_STATUS_INCOMPLETE", f"F-10a control failed: {(st_ctrl, err_ctrl)}"

    print("[PASS] F-10a (H3-03 — Class I MEDIUM): verify_origin_and_status ACCEPTED seallink-capacity/1 on a")
    print(f"       guardian-less 'organization' origin, advancing status_seal! Control (unmatched spend): REFUSE/{err_ctrl}")


def test_f10b_root_cancel_future_and_completed_override(genesis: str) -> None:
    ch = _make_base_chain(genesis, tip_h=750000, now=1770000000)
    k_o, k_g = _kp("rc-o"), _kp("rc-g")
    reg = {"txid": _h32("rc-reg"), "vout": 0}
    pin = {"name": "id/alice", "owner_policy": k_o["owner_pol"], "registration": reg}
    _add_name(ch, "id/alice", reg, k_o["owner_pol"], {"link": {"grant": k_g["xonly"]}})
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=genesis,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )
    ov_id = _h32("override-1")
    stmt_p = {
        "genesis": genesis,
        "issuer": pin,
        "network": "main",
        "not_after": ch["now"] + 3600,
        "not_before": ch["now"] - 60,
        "seq": 1,
        "statement_kind": "root-cancel",
        "subject": {"host_id": "id/host1", "override_id": ov_id},
        "type": "seallink-statement/1",
    }
    stmt_env = sl.sign_envelope(stmt_p, [k_g["sk"]])
    exp_pol = {"m": 1, "pks": [k_g["xonly"]]}

    # POSITIVE EXPLOIT 1: Future-dated override (started_height = 750500 > tip_height = 750000) is ADMITTED!
    r_future = v.verify_statement(
        stmt_env, _clean_ch(ch), expected_policy=exp_pol, local_host_id="id/host1",
        pending_override={"override_id": ov_id, "host_id": "id/host1", "started_height": 750500, "effective_height": 751508},
    )
    assert r_future.verdict == "ADMIT", f"F-10b future exploit failed: {r_future}"

    # POSITIVE EXPLOIT 2: Already-completed override (state="completed") is ADMITTED!
    r_completed = v.verify_statement(
        stmt_env, _clean_ch(ch), expected_policy=exp_pol, local_host_id="id/host1",
        pending_override={"override_id": ov_id, "host_id": "id/host1", "started_height": 749900, "effective_height": 750908, "state": "completed"},
    )
    assert r_completed.verdict == "ADMIT", f"F-10b completed-state exploit failed: {r_completed}"

    # NEGATIVE CONTROL: Override past its 1008-block delay window (started_height=748992 -> effective_height=750000 <= tip) is REFUSED!
    r_ctrl = v.verify_statement(
        stmt_env, _clean_ch(ch), expected_policy=exp_pol, local_host_id="id/host1",
        pending_override={"override_id": ov_id, "host_id": "id/host1", "started_height": 748992, "effective_height": 750000},
    )
    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "INVOKE_TIME_INVALID", f"F-10b control failed: {r_ctrl}"

    print("[PASS] F-10b (H5-06 — Class I MEDIUM): verify_statement('root-cancel') ADMITTED future-dated")
    print(f"       (started_height=750500 > tip=750000) AND state='completed' overrides! Control (expired): {r_ctrl.verdict}/{r_ctrl.refusal_code}")


def test_f10c_rfc9162_first_zero_helper() -> None:
    arbitrary_root = _h32("completely-arbitrary-root")
    # POSITIVE EXPLOIT: BOTH Draft 2020-12 schema AND sl.rfc9162_verify_consistency ADMIT first == 0,
    # directly contradicting SPEC-05 §6:195(i) ("m == 0 in a presented Rfc9162ConsistencyProof is ALWAYS invalid (false)")!
    err_schema = sv.validate_against_schema(
        "schemas/log.schema.json#/$defs/Rfc9162ConsistencyProof",
        {"first": 0, "hashes": [], "second": 5},
        require_jsonschema=True,
    )
    assert err_schema is None, f"Expected draft.22 schema (Uint53) to permit first=0, got {err_schema}"
    res_zero = sl.rfc9162_verify_consistency(0, 5, sl.EMPTY_CHECKPOINTS_ROOT, arbitrary_root, [])
    assert res_zero is True, f"Expected draft.22 helper to return True for m=0, got {res_zero}"

    # NEGATIVE CONTROL: Providing a non-empty proof hash list for m=0 returns False (and first > second returns False)
    res_ctrl_hashes = sl.rfc9162_verify_consistency(0, 5, sl.EMPTY_CHECKPOINTS_ROOT, arbitrary_root, [arbitrary_root])
    res_ctrl_gt = sl.rfc9162_verify_consistency(5, 3, sl.EMPTY_CHECKPOINTS_ROOT, arbitrary_root, [])
    assert res_ctrl_hashes is False and res_ctrl_gt is False
    print("[PASS] F-10c (H4-01 — Class I MEDIUM): BOTH Rfc9162ConsistencyProof schema (Uint53) AND")
    print("       sl.rfc9162_verify_consistency(0, 5, EMPTY, ANY, []) ADMIT m=0, contradicting SPEC-05 §6:195(i)!")
    print(f"       Exploit: schema_err={err_schema}, verify(m=0)={res_zero} | Control (non-empty hashes / m>n): {res_ctrl_hashes}/{res_ctrl_gt}")


def main() -> None:
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    test_f08_guardian_assent_missing_block_time(genesis)
    test_f09_retain_active_evicted_mempool_halt_false_burn(genesis)
    test_f10a_capacity_on_guardianless_organization(genesis)
    test_f10b_root_cancel_future_and_completed_override(genesis)
    test_f10c_rfc9162_first_zero_helper()


if __name__ == "__main__":
    main()
