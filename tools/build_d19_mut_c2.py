#!/usr/bin/env python3
"""Targeted mutation-killing conformance vectors for Cluster C2 (Draft 19).

Covers:
  - _is_bracket_consistent (L2259)
  - _parse_p2wsh_supported_template (L2461, L2469)
  - _tx_satisfies_witness_w (L2507..L2597)
  - _extract_single_use_branch (L2613..L2620)
  - evaluate_seal & evaluate_single_use_seal (L2650..L2753)
  - _owner_authorship_status (L2767)
  - resolve_name (L2999..L3111)
  - resolve_role_policy (L3209..L3287)
  - _first_role_change_height & _resolve_historical_role_policy (L3351..L3395)
  - _log_seal_freeze_cutoff (L3452)
  - _origin_bundle_references_reg & _verify_rebound_pin (L3493, L3544)
  - verify_issuer_role_at_height (L3597)
  - _verify_set_entry_proof_core & resolve_manifest (L3731..L4014)
  - verify_auth_challenge & verify_auth_upgrade (L4110..L4396)
  - verify_owner_command (L4519..L4550)
  - _verify_guardian_incoming_assent (L4689..L4699)
"""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
VALID_DER_SIG = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-mc2:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc2:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _p256_kp(label: str) -> tuple[bytes, str]:
    sk = sl.deterministic_p256_privkey(f"d19-mc2-p256:{label}")
    return sk, sl.p256_compressed_pubkey(sk)


def _mk_chain(label: str, tip_h: int = 750010, now: int = 1795220010) -> dict[str, Any]:
    tip_hash = _h32(f"{label}-tip-{tip_h}")
    return {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_median_time_past": now - 100,
        "tip_first_sight": now - 5,
        "now": now,
        "clock_watermark": now - 1000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h},
        "txs": {},
        "names": {},
    }


def _mk_upd(
    name: str,
    op: str,
    txid: str,
    vout: int,
    h: int,
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any] | None,
    *,
    block_hash: str | None = None,
    firstupdate_self_funded: bool | None = None,
    prev_input: dict[str, Any] | None = None,
    opreturns: list[dict[str, Any]] | None = None,
    trailing_spk: bytes | None = None,
) -> dict[str, Any]:
    if trailing_spk is not None:
        spk = trailing_spk
    elif owner_pol.get("kind") in ("key", "multisig", "branch"):
        spk = sl.compile_script_policy(owner_pol)[0]
    elif owner_pol.get("kind") == "unknown_unspent_spk":
        spk = bytes.fromhex(owner_pol["spk_hex"])
    else:
        spk = bytes.fromhex(owner_pol.get("spk_hex", "51"))
    val_b = b"" if val_obj is None else sl.jcs_encode(val_obj)
    if op == "NAME_FIRSTUPDATE":
        out_script = sl.encode_name_output(
            op, spk, name=name.encode("utf-8"), rand=sl.sha256(f"rand:{txid}".encode("utf-8"))[:20], value=val_b
        ).hex()
    else:
        out_script = sl.encode_name_output(op, spk, name=name.encode("utf-8"), value=val_b).hex()
    u: dict[str, Any] = {
        "op": op,
        "txid": txid,
        "vout": vout,
        "confirmed_height": h,
        "block_hash": block_hash or _h32(f"blk-{h}"),
        "output_script_hex": out_script,
        "owner_policy": owner_pol,
    }
    if firstupdate_self_funded is not None:
        u["firstupdate_self_funded"] = firstupdate_self_funded
    if prev_input is not None:
        u["prev_input"] = prev_input
    if opreturns is not None:
        u["opreturns"] = opreturns
    return u


def _mk_mempool_upd(
    name: str,
    txid: str,
    vout: int,
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any] | None,
    prev_input: dict[str, Any],
) -> dict[str, Any]:
    spk = sl.compile_script_policy(owner_pol)[0]
    val_b = b"" if val_obj is None else sl.jcs_encode(val_obj)
    return {
        "op": "NAME_UPDATE",
        "txid": txid,
        "vout": vout,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=val_b).hex(),
        "owner_policy": owner_pol,
        "prev_input": prev_input,
    }


def _add_seal_wit_case(
    add: Callable[..., None],
    cid: str,
    prev_spk_hex: str | None,
    wit: list[str],
    expected_verdict: str,
    expected_refusal: str | None,
    note: str,
    *,
    script_sig_hex: str = "",
    omit_prevout_tx: bool = False,
) -> None:
    seal_k = _kp(f"{cid}-seal")
    seal_pol = {"kind": "key", "pk": seal_k["comp"]}
    seal_txid = _h32(f"{cid}-seal-tx")
    prev_txid = _h32(f"{cid}-prev-tx")
    ch = _mk_chain(cid, tip_h=750010)
    inp_obj: dict[str, Any] = {
        "prev_txid": prev_txid,
        "prev_vout": 0,
        "script_sig_hex": script_sig_hex,
        "witness": wit,
    }
    if not omit_prevout_tx and prev_spk_hex is not None:
        ch["txs"][prev_txid] = {
            "confirmed_height": 749990,
            "block_hash": _h32(f"{cid}-blk-749990"),
            "outputs": {"0": {"script_pubkey_hex": prev_spk_hex, "spent_by_txid": seal_txid, "value_sat": 100000}},
        }
        inp_obj["prevout_script_pubkey_hex"] = prev_spk_hex
    ch["txs"][seal_txid] = {
        "confirmed_height": 750000,
        "block_hash": _h32(f"{cid}-blk-750000"),
        "inputs": [inp_obj],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 10000}},
    }
    inputs_d: dict[str, Any] = {
        "chain": ch,
        "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0},
        "required_depth": 1,
        "_preserve_bad_witness_txids": [seal_txid],
    }
    add(cid, ["SL-LDGR-008", "SL-LDGR-009"], "seal", inputs_d, expected_verdict, expected_refusal, note)


def add_cases(add: Callable[..., None]) -> None:
    """Register all Cluster C2 targeted mutation-killing conformance cases."""

    # =========================================================================
    # SECTION 1: _is_bracket_consistent (L2259 or->and)
    # =========================================================================
    ch_brk = _mk_chain("brk-hash", tip_h=750010)
    ch_brk["rebracket_tip"] = {"height": 750010, "hash": _h32("brk-wrong-hash")}
    add(
        "d19-mc2-bracket-rebracket-hash-mismatch",
        ["SL-LDGR-015"],
        "chain_obs",
        {"chain": ch_brk, "rebracket": False, "risk_class": 1},
        "REFUSE",
        "CHAIN_OBSERVATION_VOID",
        "rebracket_tip matching tip_height but mismatched hash MUST refuse CHAIN_OBSERVATION_VOID (SPEC-02 §2.2).",
        allow_malformed_chain=True,
    )

    # =========================================================================
    # SECTION 2: _parse_p2wsh_supported_template (L2461 x2, L2469 x2)
    # =========================================================================
    gsp_d, gsp_c, gsp_g = _kp("gsp-d"), _kp("gsp-c"), _kp("gsp-g")
    for delay_v, suf in ((1, "1"), (16, "16"), (65535, "65535")):
        gsp_pol = {
            "kind": "branch",
            "template": "guardian_slot_pending",
            "delay_blocks": delay_v,
            "keys": {"disposer": gsp_d["comp"], "challenger": gsp_c["comp"], "guardian": gsp_g["comp"]},
        }
        gsp_spk, gsp_ws = sl.compile_script_policy(gsp_pol)
        assert gsp_ws is not None
        _add_seal_wit_case(
            add,
            f"d19-mc2-gsp-delay-{suf}-admit",
            gsp_spk.hex(),
            [VALID_DER_SIG, "01", gsp_ws.hex()],
            "ADMIT",
            None,
            f"Valid guardian_slot_pending P2WSH spend with boundary delay_blocks={delay_v} MUST ADMIT.",
        )

    # =========================================================================
    # SECTION 3: _tx_satisfies_witness_w (L2507..L2597) & evaluate_seal (L2650, L2660)
    # =========================================================================
    wpk = _kp("wit-p2wpkh")
    wpk_spk = _spk_hex({"kind": "key", "pk": wpk["comp"]})

    # L2507: len(wit) < 2 -> False (+ kills evaluate_seal L2660 refusal-return & wrong-code!)
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-short-lt2",
        wpk_spk,
        [VALID_DER_SIG],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Witness stack with < 2 items MUST fail Profile W (kills L2507, L2660).",
    )
    # L2512: empty last_item
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-empty-last",
        wpk_spk,
        [VALID_DER_SIG, ""],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Witness stack with empty trailing item MUST fail Profile W (kills L2512).",
    )
    # L2523: missing prev_spk_hex (prevout tx absent & prevout_script_pubkey_hex omitted)
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-missing-prevspk",
        None,
        [VALID_DER_SIG, wpk["comp"]],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Missing prevout scriptPubKey MUST fail Profile W (kills L2523).",
        omit_prevout_tx=True,
    )
    # L2531 (1st or->and): P2WPKH len(wit) == 3 != 2, while last_b is valid 33B matching pubkey
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wpkh-len3",
        wpk_spk,
        [VALID_DER_SIG, VALID_DER_SIG, wpk["comp"]],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "P2WPKH input with 3 witness items MUST fail Profile W (kills L2531 1st or->and).",
    )
    # L2531 (2nd or->and): P2WPKH len(wit)==2, len(last_b)==33, hash160 matches, but invalid compressed pubkey prefix 0x04
    bad_pk_33 = b"\x04" + (b"\x11" * 32)
    bad_pk_spk = (b"\x00\x14" + sl.hash160(bad_pk_33)).hex()
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wpkh-bad-pk-33b",
        bad_pk_spk,
        [VALID_DER_SIG, bad_pk_33.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "P2WPKH input with 33-byte invalid compressed pubkey matching hash160 MUST fail Profile W (kills L2531 2nd or->and).",
    )
    # L2534: P2WPKH invalid DER sig
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wpkh-bad-sig",
        wpk_spk,
        ["deadbeef", wpk["comp"]],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "P2WPKH input with malformed DER signature MUST fail Profile W (kills L2534).",
    )
    # L2537: P2WSH sha256(last_b) != prev_spk[2:]
    sk_p2wsh_ws = bytes([33]) + bytes.fromhex(wpk["comp"]) + bytes([sl.OP_CHECKSIG])
    sk_p2wsh_spk = (b"\x00\x20" + sl.sha256(sk_p2wsh_ws)).hex()
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wsh-hash-mismatch",
        "0020" + ("00" * 32),
        [VALID_DER_SIG, sk_p2wsh_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "P2WSH witnessScript hash mismatch MUST fail Profile W (kills L2537).",
    )
    # L2545: single_key P2WSH bad DER sig
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wsh-single-key-bad-sig",
        sk_p2wsh_spk,
        ["deadbeef", sk_p2wsh_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Single-key P2WSH with malformed DER signature MUST fail Profile W (kills L2545).",
    )
    # L2555: single_use_1_of_2 bad selector
    su_iss, su_gr = _kp("wit-su-iss"), _kp("wit-su-gr")
    su_pol_w = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": su_iss["comp"], "grantee": su_gr["comp"]}}
    su_spk_w, su_ws_w = sl.compile_script_policy(su_pol_w)
    assert su_ws_w is not None
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2wsh-su-casttobool-02-admit",
        su_spk_w.hex(),
        [VALID_DER_SIG, "02", su_ws_w.hex()],
        "ADMIT",
        None,
        "D20-DEC-4: single_use_1_of_2 P2WSH with consensus CastToBool-truthy selector '02' MUST ADMIT.",
    )
    # L2557 (<-<=), L2558, L2561: either_of_2 (a=single key, b=2-of-2 multisig so it parses as branch/either_of_2!)
    e2_a, e2_b1, e2_b2 = _kp("e2-a"), _kp("e2-b1"), _kp("e2-b2")
    e2_pol = {
        "kind": "branch",
        "template": "either_of_2",
        "keys": {"a": e2_a["comp"], "b": {"m": 2, "pks": sorted([e2_b1["comp"], e2_b2["comp"]])}},
    }
    e2_spk, e2_ws = sl.compile_script_policy(e2_pol)
    assert e2_ws is not None
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-either2-len2-admit",
        e2_spk.hex(),
        [VALID_DER_SIG, "01", e2_ws.hex()],
        "ADMIT",
        None,
        "either_of_2 branch 'a' single-key spend with len(stack)==2 MUST ADMIT (kills L2557 <-<=).",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-either2-casttobool-02-admit",
        e2_spk.hex(),
        [VALID_DER_SIG, "02", e2_ws.hex()],
        "ADMIT",
        None,
        "D20-DEC-4: either_of_2 branch 'a' with consensus CastToBool-truthy selector '02' MUST ADMIT.",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-either2-bad-clause",
        e2_spk.hex(),
        ["deadbeef", "01", e2_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "either_of_2 with invalid branch signature MUST fail Profile W (kills L2561).",
    )
    # L2564, L2566 (and->or), L2567, L2569: arbiter_or_both
    aob_a, aob_b, aob_arb = _kp("aob-a"), _kp("aob-b"), _kp("aob-arb")
    aob_pol = {
        "kind": "branch",
        "template": "arbiter_or_both",
        "keys": {**sl.canonical_branch_pair(aob_a["comp"], aob_b["comp"]), "arbiter": aob_arb["comp"]},
    }
    aob_spk, aob_ws = sl.compile_script_policy(aob_pol)
    assert aob_ws is not None
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-arbiter-bad-sel",
        aob_spk.hex(),
        [VALID_DER_SIG, "02", aob_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D20-DEC-4: arbiter_or_both with CastToBool-truthy selector '02' selecting 'both' branch but supplying only 1 sig MUST fail Profile W.",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-arbiter-both-sig2-bad",
        aob_spk.hex(),
        ["", VALID_DER_SIG, "deadbeef", "01", aob_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "arbiter_or_both 'both' branch with valid sig1 and invalid sig2 MUST fail Profile W (kills L2566 and->or, L2567).",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-arbiter-branch-bad-sig",
        aob_spk.hex(),
        ["deadbeef", "", aob_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "arbiter_or_both 'arbiter' branch with invalid sig MUST fail Profile W (kills L2569).",
    )
    # L2574, L2575 (and->or), L2576: both_of_2 (a=single key, b=2-of-2 multisig -> branch/both_of_2)
    b2_a, b2_b1, b2_b2 = _kp("b2-a"), _kp("b2-b1"), _kp("b2-b2")
    b2_pol = {
        "kind": "branch",
        "template": "both_of_2",
        "keys": {"a": b2_a["comp"], "b": {"m": 2, "pks": sorted([b2_b1["comp"], b2_b2["comp"]])}},
    }
    b2_spk, b2_ws = sl.compile_script_policy(b2_pol)
    assert b2_ws is not None
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-both2-bad-len",
        b2_spk.hex(),
        [VALID_DER_SIG, b2_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "both_of_2 with wrong witness stack length MUST fail Profile W (kills L2574).",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-both2-a-bad-sig",
        b2_spk.hex(),
        ["", VALID_DER_SIG, VALID_DER_SIG, "deadbeef", b2_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "both_of_2 with valid clause 'b' and invalid clause 'a' MUST fail Profile W (kills L2575 and->or, L2576).",
    )
    # L2579, L2582, L2585, L2588, L2591: guardian_slot_pending bad witnesses
    gsp144_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": 144,
        "keys": {"disposer": gsp_d["comp"], "challenger": gsp_c["comp"], "guardian": gsp_g["comp"]},
    }
    gsp144_spk, gsp144_ws = sl.compile_script_policy(gsp144_pol)
    assert gsp144_ws is not None
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-gsp-casttobool-outer-02-admit",
        gsp144_spk.hex(),
        [VALID_DER_SIG, "02", gsp144_ws.hex()],
        "ADMIT",
        None,
        "D20-DEC-4: guardian_slot_pending disposer branch with consensus CastToBool-truthy outer selector '02' MUST ADMIT.",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-gsp-bad-disp-sig",
        gsp144_spk.hex(),
        ["deadbeef", "01", gsp144_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "guardian_slot_pending disposer branch with invalid sig MUST fail Profile W (kills L2582).",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-gsp-casttobool-inner-02-admit",
        gsp144_spk.hex(),
        [VALID_DER_SIG, "02", "", gsp144_ws.hex()],
        "ADMIT",
        None,
        "D20-DEC-4: guardian_slot_pending challenger branch with consensus CastToBool-truthy inner selector '02' MUST ADMIT.",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-gsp-bad-chal-sig",
        gsp144_spk.hex(),
        ["deadbeef", "01", "", gsp144_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "guardian_slot_pending challenger branch with invalid sig MUST fail Profile W (kills L2588).",
    )
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-gsp-bad-guard-sig",
        gsp144_spk.hex(),
        ["deadbeef", "", "", gsp144_ws.hex()],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "guardian_slot_pending guardian CSV branch with invalid sig MUST fail Profile W (kills L2591).",
    )
    # L2597: SegWit v1 (P2TR) prevout unsupported by Profile W
    _add_seal_wit_case(
        add,
        "d19-mc2-wit-p2tr-unsupported",
        "5120" + ("11" * 32),
        [VALID_DER_SIG, wpk["comp"]],
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "SegWit v1 (P2TR) prevout is unsupported by Witness Profile W (kills L2597).",
    )
    # L2650: evaluate_seal rejects non-revocable single_use_1_of_2 template
    ch_nr = _mk_chain("seal-nonrev", tip_h=750010)
    nr_txid = _h32("seal-nonrev-tx")
    nr_fund = _h32("seal-nonrev-fund")
    nr_fk = _kp("seal-nonrev-f")
    nr_fspk = _spk_hex({"kind": "key", "pk": nr_fk["comp"]})
    ch_nr["txs"][nr_fund] = {
        "confirmed_height": 749990,
        "block_hash": _h32("seal-nonrev-b990"),
        "outputs": {"0": {"script_pubkey_hex": nr_fspk, "spent_by_txid": nr_txid, "value_sat": 100000}},
    }
    ch_nr["txs"][nr_txid] = {
        "confirmed_height": 750000,
        "block_hash": _h32("seal-nonrev-b000"),
        "inputs": [{"prev_txid": nr_fund, "prev_vout": 0, "prevout_script_pubkey_hex": nr_fspk, "script_sig_hex": "", "witness": [VALID_DER_SIG, nr_fk["comp"]]}],
        "outputs": {"0": {"script_pubkey_hex": su_spk_w.hex(), "value_sat": 10000}},
    }
    add(
        "d19-mc2-seal-non-revocable-su",
        ["SL-LDGR-009"],
        "seal",
        {"chain": ch_nr, "seal": {"script_policy": su_pol_w, "txid": nr_txid, "vout": 0}, "required_depth": 1},
        "REFUSE",
        "CHAIN_SCRIPT_UNSUPPORTED",
        "evaluate_seal MUST refuse single_use_1_of_2 template with CHAIN_SCRIPT_UNSUPPORTED (kills L2650).",
    )

    # =========================================================================
    # SECTION 4: _extract_single_use_branch (L2613..L2620) & evaluate_single_use_seal (L2713..L2753)
    # =========================================================================
    def _mk_su_fixture(label: str) -> dict[str, Any]:
        iss_k, gr_k, fee_k = _kp(f"{label}-iss"), _kp(f"{label}-gr"), _kp(f"{label}-fee")
        su_p = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": iss_k["comp"], "grantee": gr_k["comp"]}}
        su_spk, su_ws = sl.compile_script_policy(su_p)
        assert su_ws is not None
        seal_txid = _h32(f"{label}-seal-tx")
        spend_txid = _h32(f"{label}-spend-tx")
        inv_ca = _h32(f"{label}-inv-ca")
        ch = _mk_chain(label, tip_h=750010)
        ch["txs"][seal_txid] = {
            "confirmed_height": 749995,
            "block_hash": _h32(f"{label}-b995"),
            "outputs": {"0": {"script_pubkey_hex": su_spk.hex(), "spent_by_txid": spend_txid, "value_sat": 10000}},
        }
        ch["txs"][spend_txid] = {
            "confirmed_height": 750002,
            "block_hash": _h32(f"{label}-b002"),
            "inputs": [{
                "prev_txid": seal_txid,
                "prev_vout": 0,
                "prevout_script_pubkey_hex": su_spk.hex(),
                "script_sig_hex": "",
                "witness": [VALID_DER_SIG, "", su_ws.hex()],
            }],
            "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x11, inv_ca).hex(), "value_sat": 0}},
        }
        return {
            "chain": ch,
            "seal": {"script_policy": su_p, "txid": seal_txid, "vout": 0},
            "seal_txid": seal_txid,
            "spend_txid": spend_txid,
            "inv_ca": inv_ca,
            "su_spk": su_spk,
            "su_ws": su_ws,
            "fee_k": fee_k,
        }

    # L2613 (and->or): inputs[0] has different prev_txid but SAME prev_vout=0; inputs[1] spends actual seal
    su1 = _mk_su_fixture("su-multi-inp")
    other_txid = _h32("su-multi-inp-other")
    other_spk = _spk_hex({"kind": "key", "pk": su1["fee_k"]["comp"]})
    su1["chain"]["txs"][other_txid] = {
        "confirmed_height": 749990,
        "block_hash": _h32("su-multi-inp-b990"),
        "outputs": {"0": {"script_pubkey_hex": other_spk, "spent_by_txid": su1["spend_txid"], "value_sat": 50000}},
    }
    su1["chain"]["txs"][su1["spend_txid"]]["inputs"].insert(
        0,
        {
            "prev_txid": other_txid,
            "prev_vout": 0,
            "prevout_script_pubkey_hex": other_spk,
            "script_sig_hex": "",
            "witness": [VALID_DER_SIG, su1["fee_k"]["comp"]],
        },
    )
    add(
        "d19-mc2-su-multi-input-same-vout-admit",
        ["SL-LDGR-009", "SL-LDGR-010"],
        "single_use_seal",
        {"chain": su1["chain"], "seal": su1["seal"], "use_txid": su1["spend_txid"], "invocation_content_addr": su1["inv_ca"], "required_depth": 1},
        "ADMIT",
        None,
        "Single-use spend tx with earlier fee input sharing vout=0 MUST still match seal input on (txid, vout) (kills L2613 and->or).",
    )

    # L2615 (pass): non-empty script_sig_hex on seal-spending input -> baseline SEAL_UNAVAILABLE vs mutant CHAIN_TX_CONSTRUCTION
    su2 = _mk_su_fixture("su-bad-scriptsig")
    su2["chain"]["txs"][su2["seal_txid"]]["inputs"] = [sv.make_segwit_input(_h32("su2-funding"), 0)]
    su2["chain"]["txs"][su2["spend_txid"]]["inputs"][0]["script_sig_hex"] = "00"
    add(
        "d19-mc2-su-branch-nonzero-scriptsig",
        ["SL-LDGR-008", "SL-LDGR-010"],
        "single_use_seal",
        {
            "chain": su2["chain"],
            "seal": su2["seal"],
            "use_txid": su2["spend_txid"],
            "invocation_content_addr": su2["inv_ca"],
            "required_depth": 1,
            "_preserve_bad_witness_txids": [su2["spend_txid"]],
        },
        "REFUSE",
        "SEAL_UNAVAILABLE",
        "Non-empty scriptSig on single-use seal spend makes branch unextractable (SEAL_UNAVAILABLE; kills L2615 pass -> CHAIN_TX_CONSTRUCTION).",
    )

    # L2620 (or->and): ws_hex matches exp_ws_hex, selector valid, sig_hex bad -> baseline SEAL_UNAVAILABLE vs mutant CHAIN_TX_CONSTRUCTION
    su3 = _mk_su_fixture("su-bad-sig-ws-match")
    su3["chain"]["txs"][su3["seal_txid"]]["inputs"] = [sv.make_segwit_input(_h32("su3-funding"), 0)]
    su3["chain"]["txs"][su3["spend_txid"]]["inputs"][0]["witness"][0] = "deadbeef"
    add(
        "d19-mc2-su-branch-bad-sig-matching-ws",
        ["SL-LDGR-008", "SL-LDGR-010"],
        "single_use_seal",
        {
            "chain": su3["chain"],
            "seal": su3["seal"],
            "use_txid": su3["spend_txid"],
            "invocation_content_addr": su3["inv_ca"],
            "required_depth": 1,
            "_preserve_bad_witness_txids": [su3["spend_txid"]],
        },
        "REFUSE",
        "SEAL_UNAVAILABLE",
        "Invalid DER sig with matching witnessScript makes single-use branch unextractable (SEAL_UNAVAILABLE; kills L2620 or->and).",
    )

    # L2713 (refusal-return & wrong-code): seal creation tx fails Witness Profile W
    su4 = _mk_su_fixture("su-cre-bad-wit")
    su4_f = _h32("su-cre-bad-wit-f")
    su4_fspk = _spk_hex({"kind": "key", "pk": su4["fee_k"]["comp"]})
    su4["chain"]["txs"][su4_f] = {
        "confirmed_height": 749990,
        "block_hash": _h32("su-cre-bad-wit-b990"),
        "outputs": {"0": {"script_pubkey_hex": su4_fspk, "spent_by_txid": su4["seal_txid"], "value_sat": 50000}},
    }
    su4["chain"]["txs"][su4["seal_txid"]]["inputs"] = [{
        "prev_txid": su4_f,
        "prev_vout": 0,
        "prevout_script_pubkey_hex": su4_fspk,
        "script_sig_hex": "00",
        "witness": [VALID_DER_SIG, su4["fee_k"]["comp"]],
    }]
    add(
        "d19-mc2-su-cre-bad-wit",
        ["SL-LDGR-008", "SL-LDGR-010"],
        "single_use_seal",
        {
            "chain": su4["chain"],
            "seal": su4["seal"],
            "use_txid": su4["spend_txid"],
            "invocation_content_addr": su4["inv_ca"],
            "required_depth": 1,
            "_preserve_bad_witness_txids": [su4["seal_txid"]],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Single-use seal creation tx violating Witness Profile W MUST refuse CHAIN_TX_CONSTRUCTION (kills L2713).",
    )

    # L2721 (and->or): branch==1 (issuer revocation) with valid 0x11 OP_RETURN matching inv_ca & absent_from_utxo=False
    su5 = _mk_su_fixture("su-branch1-0x11")
    su5["chain"]["txs"][su5["spend_txid"]]["inputs"][0]["witness"][1] = "01"
    add(
        "d19-mc2-su-branch1-with-0x11",
        ["SL-LDGR-010"],
        "single_use_seal",
        {"chain": su5["chain"], "seal": su5["seal"], "use_txid": su5["spend_txid"], "invocation_content_addr": su5["inv_ca"], "required_depth": 1},
        "REFUSE",
        "SEAL_SPENT",
        "Issuer revocation spend (branch 1) carrying 0x11 OP_RETURN MUST STILL refuse SEAL_SPENT (kills L2721 and->or).",
    )

    # L2745 (refusal-return & wrong-code): spend_tx has valid branch-0 input[0] + bad Witness Profile W input[1]
    su6 = _mk_su_fixture("su-spend-inp2-bad")
    su6_f1 = _h32("su-spend-inp2-f1")
    su6_f2 = _h32("su-spend-inp2-f2")
    su6_f1k = _kp("su-spend-inp2-f1k")
    su6_f1spk = _spk_hex({"kind": "key", "pk": su6_f1k["comp"]})
    su6_f2spk = _spk_hex({"kind": "key", "pk": su6["fee_k"]["comp"]})
    su6["chain"]["txs"][su6_f1] = {
        "confirmed_height": 749990,
        "block_hash": _h32("su-spend-inp2-b990a"),
        "outputs": {"0": {"script_pubkey_hex": su6_f1spk, "spent_by_txid": su6["seal_txid"], "value_sat": 50000}},
    }
    su6["chain"]["txs"][su6["seal_txid"]]["inputs"] = [{
        "prev_txid": su6_f1,
        "prev_vout": 0,
        "prevout_script_pubkey_hex": su6_f1spk,
        "script_sig_hex": "",
        "witness": [VALID_DER_SIG, su6_f1k["comp"]],
    }]
    su6["chain"]["txs"][su6_f2] = {
        "confirmed_height": 749991,
        "block_hash": _h32("su-spend-inp2-b991"),
        "outputs": {"0": {"script_pubkey_hex": su6_f2spk, "spent_by_txid": su6["spend_txid"], "value_sat": 50000}},
    }
    su6["chain"]["txs"][su6["spend_txid"]]["inputs"].append({
        "prev_txid": su6_f2,
        "prev_vout": 0,
        "prevout_script_pubkey_hex": su6_f2spk,
        "script_sig_hex": "00",
        "witness": [VALID_DER_SIG, su6["fee_k"]["comp"]],
    })
    add(
        "d19-mc2-su-spend-second-inp-bad-wit",
        ["SL-LDGR-008", "SL-LDGR-010"],
        "single_use_seal",
        {
            "chain": su6["chain"],
            "seal": su6["seal"],
            "use_txid": su6["spend_txid"],
            "invocation_content_addr": su6["inv_ca"],
            "required_depth": 1,
            "_preserve_bad_witness_txids": [su6["spend_txid"]],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Single-use spend tx with valid branch-0 seal input but non-W second input MUST refuse CHAIN_TX_CONSTRUCTION (kills L2745).",
    )

    # L2752 (<= -> <) & L2753 (refusal-return & wrong-code): single_use spend confirmed at == recovery_boundary_height
    fx_su = rm._base_invocation_fixture()
    su_pol_inv = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {"grantee": fx_su["_keys"]["agent_own"]["comp"], "issuer": fx_su["_keys"]["alice_seal"]["comp"]},
    }
    su_spk_inv, su_ws_inv = sl.compile_script_policy(su_pol_inv)
    assert su_ws_inv is not None
    su_inv_tx = _h32("su-rec-bound-seal")
    gp_su = copy.deepcopy(fx_su["bundle"]["grants"][0]["payload"])
    gp_su["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": su_pol_inv, "txid": su_inv_tx, "vout": 0}}
    rm._reanchor_grant(fx_su, gp_su)
    fx_su["chain"]["txs"][su_inv_tx] = {
        "confirmed_height": 749995,
        "inputs": [sv.make_segwit_input(_h32("su-rec-bound-f"), 0)],
        "outputs": {
            "0": {"script_pubkey_hex": su_spk_inv.hex(), "value_sat": 10000},
            "1": {"script_pubkey_hex": _spk_hex(fx_su["_alice_owner_pol"]), "value_sat": 10000},
        },
    }
    iss_tx_su = fx_su["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_su["chain"]["txs"][iss_tx_su]["inputs"] = [sv.make_segwit_input(su_inv_tx, 1)]
    su_use_tx = _h32("su-rec-bound-use")
    fx_su["chain"]["txs"][su_inv_tx]["outputs"]["0"]["spent_by_txid"] = su_use_tx
    fx_su["chain"]["txs"][su_use_tx] = {
        "confirmed_height": 750005,
        "inputs": [{
            "prev_txid": su_inv_tx,
            "prev_vout": 0,
            "prevout_script_pubkey_hex": su_spk_inv.hex(),
            "script_sig_hex": "",
            "witness": [VALID_DER_SIG, "", su_ws_inv.hex()],
        }],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x11, sl.content_addr(fx_su["invocation"])).hex(), "value_sat": 0}},
    }
    now_su = int(fx_su["chain"]["now"])
    inv_iat_su = int(fx_su["invocation"]["payload"]["iat"])
    fx_su["journal"] = {
        "journal_id": _h32("su-rec-bound-j"),
        "network": "main",
        "genesis": GENESIS_MAIN,
        "initial_entries": [{
            "kind": "recovery",
            "body": {
                "fenced_at": inv_iat_su - 8000,
                "prev_write_token": 1,
                "new_write_token": 2,
                "boundary_height": 750005,
                "boundary_header_time": inv_iat_su - 10,
            },
        }],
    }
    fx_su["use_txid"] = su_use_tx
    add(
        "d19-mc2-su-recovery-boundary-eq",
        ["SL-LDGR-010", "SL-GRNT-003"],
        "invocation",
        {
            "invocation": fx_su["invocation"],
            "bundle": fx_su["bundle"],
            "chain": fx_su["chain"],
            "journal": fx_su["journal"],
            "executor_cfg": fx_su["executor_cfg"],
            "use_txid": su_use_tx,
            "actual_message_meta": {"folder": "Invoices"},
        },
        "REFUSE",
        "SEAL_SPENT",
        "Single-use 0x11 spend confirmed at exact recovery_boundary_height MUST refuse SEAL_SPENT (kills L2752 <= -> <, L2753).",
    )

    # =========================================================================
    # SECTION 5: _owner_authorship_status (L2767) & resolve_name (L2999..L3111)
    # =========================================================================
    # L2767 (or->and): require_history=False, u1 prev_input has same txid as u0 but vout=1 != 0
    k_oa = _kp("oa-own")
    pol_oa = {"kind": "key", "pk": k_oa["comp"]}
    ch_oa = _mk_chain("oa-vout")
    oa_u0 = _h32("oa-u0")
    oa_u1 = _h32("oa-u1")
    ch_oa["names"]["id/oavout"] = {
        "registration": {"txid": oa_u0, "vout": 0},
        "updates": [
            _mk_upd("id/oavout", "NAME_FIRSTUPDATE", oa_u0, 0, 750000, pol_oa, {}, firstupdate_self_funded=True),
            _mk_upd(
                "id/oavout",
                "NAME_UPDATE",
                oa_u1,
                0,
                750002,
                pol_oa,
                {},
                prev_input={"txid": oa_u0, "vout": 1, "witness_policy": pol_oa, "sighash_bytes": [1]},
            ),
        ],
    }
    add(
        "d19-mc2-auth-prev-vout-mismatch",
        ["SL-LDGR-007"],
        "name_resolve",
        {"name": "id/oavout", "chain": ch_oa, "require_history": False, "require_writer": True},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "NAME_UPDATE whose prev_input matches txid but mismatches vout MUST fail closed NAME_HISTORY_UNAVAILABLE before custody classification (SPEC-02 §3.3, D25-FIX-11 B08; kills or->and).",
    )

    # L2999 (or->and): updates[0].op == "NAME_UPDATE" while reg matches txid/vout
    k_nf = _kp("nf-own")
    pol_nf = {"kind": "key", "pk": k_nf["comp"]}
    ch_nf = _mk_chain("nf-op")
    nf_u0 = _h32("nf-u0")
    ch_nf["names"]["id/nfop"] = {
        "registration": {"txid": nf_u0, "vout": 0},
        "updates": [_mk_upd("id/nfop", "NAME_UPDATE", nf_u0, 0, 750000, pol_nf, {}, firstupdate_self_funded=True)],
    }
    add(
        "d19-mc2-name-u0-not-firstupdate",
        ["SL-LDGR-007", "SL-IDEN-001"],
        "name_resolve",
        {"name": "id/nfop", "chain": ch_nf, "require_history": True, "require_writer": False},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "Name history whose updates[0].op != NAME_FIRSTUPDATE MUST refuse NAME_HISTORY_UNAVAILABLE (kills L2999 or->and).",
    )

    # L3013 (clear_code_none & wrong-code): confirmed update block_hash not in active chain blocks[]
    k_or = _kp("orph-own")
    pol_or = {"kind": "key", "pk": k_or["comp"]}
    ch_or = _mk_chain("orph-upd")
    or_u0 = _h32("orph-u0")
    ch_or["names"]["id/orphu"] = {
        "registration": {"txid": or_u0, "vout": 0},
        "updates": [_mk_upd("id/orphu", "NAME_FIRSTUPDATE", or_u0, 0, 750000, pol_or, {}, block_hash=_h32("orph-missing-blk"), firstupdate_self_funded=True)],
    }
    add(
        "d19-mc2-name-orphan-update-block",
        ["SL-LDGR-007", "SL-LDGR-015"],
        "name_resolve",
        {"name": "id/orphu", "chain": ch_or, "_preserve_orphan_txids": [or_u0]},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "Confirmed name update on orphan block_hash not in active blocks[] MUST refuse NAME_HISTORY_UNAVAILABLE (kills L3013).",
        allow_malformed_chain=True,
    )

    # L3068 (pass): u0 origin A, u1 unavailable authorship, u2 origin B, u3 valid target -> baseline NAME_HISTORY_UNAVAILABLE vs mutant ORIGIN_UNVERIFIED
    k_hu = _kp("hu-own")
    pol_hu = {"kind": "key", "pk": k_hu["comp"]}
    spk_hu = _spk_hex(pol_hu)
    ch_hu = _mk_chain("hist-unavail-dual-oid")
    hu_u0, hu_u1, hu_u2, hu_u3 = _h32("hu-u0"), _h32("hu-u1"), _h32("hu-u2"), _h32("hu-u3")
    ch_hu["names"]["id/hudual"] = {
        "registration": {"txid": hu_u0, "vout": 0},
        "updates": [
            _mk_upd("id/hudual", "NAME_FIRSTUPDATE", hu_u0, 0, 750000, pol_hu, {"link": {"origin": _h32("hu-oid-a")}}, firstupdate_self_funded=True),
            _mk_upd("id/hudual", "NAME_UPDATE", hu_u1, 0, 750002, pol_hu, {}, prev_input={"txid": hu_u0, "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_hu}, "sighash_bytes": [1]}),
            _mk_upd("id/hudual", "NAME_UPDATE", hu_u2, 0, 750004, pol_hu, {"link": {"origin": _h32("hu-oid-b")}}, prev_input={"txid": hu_u1, "vout": 0, "witness_policy": pol_hu, "sighash_bytes": [1]}),
            _mk_upd("id/hudual", "NAME_UPDATE", hu_u3, 0, 750006, pol_hu, {}, prev_input={"txid": hu_u2, "vout": 0, "witness_policy": pol_hu, "sighash_bytes": [1]}),
        ],
    }
    add(
        "d19-mc2-name-hist-unavail-vs-dual-origin",
        ["SL-LDGR-007", "SL-ORIG-001"],
        "name_resolve",
        {"name": "id/hudual", "chain": ch_hu},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "Unavailable authorship in history MUST refuse NAME_HISTORY_UNAVAILABLE before dual-origin check (kills L3068 pass -> ORIGIN_UNVERIFIED).",
    )

    # L3111 (or->and): non-owner-authored registrar FIRSTUPDATE carrying malformed SLNK OP_RETURN MUST be inert -> ADMIT
    k_ni = _kp("ni-own")
    pol_ni = {"kind": "key", "pk": k_ni["comp"]}
    ch_ni = _mk_chain("non-owner-slnk")
    ni_u0, ni_u1 = _h32("ni-u0"), _h32("ni-u1")
    ch_ni["names"]["id/niinert"] = {
        "registration": {"txid": ni_u0, "vout": 0},
        "updates": [
            _mk_upd(
                "id/niinert",
                "NAME_FIRSTUPDATE",
                ni_u0,
                0,
                750000,
                pol_ni,
                {},
                firstupdate_self_funded=False,
                opreturns=[{"script_pubkey_hex": "6a05534c4e4bff", "value_sat": 0}],
            ),
            _mk_upd(
                "id/niinert",
                "NAME_UPDATE",
                ni_u1,
                0,
                750002,
                pol_ni,
                {},
                prev_input={"txid": ni_u0, "vout": 0, "witness_policy": pol_ni, "sighash_bytes": [1]},
            ),
        ],
    }
    add(
        "d19-mc2-name-non-owner-slnk-inert",
        ["SL-LDGR-007"],
        "name_resolve",
        {"name": "id/niinert", "chain": ch_ni},
        "ADMIT",
        None,
        "Malformed SLNK frame on non-owner-authored registrar FIRSTUPDATE MUST be strictly inert (kills L3111 or->and).",
    )

    # =========================================================================
    # SECTION 6: resolve_role_policy (L3209, L3215, L3217 x2, L3234, L3238, L3287)
    # =========================================================================
    # L3209 (pass & wrong-code): at_height=750002 passes resolve_name; u2 at h=750005 has status=='unavailable' -> resolve_role_policy refuses NAME_HISTORY_UNAVAILABLE
    k_rfu, k_rfu_g = _kp("rfu-own"), _kp("rfu-gr")
    pol_rfu = {"kind": "key", "pk": k_rfu["comp"]}
    spk_rfu = _spk_hex(pol_rfu)
    ch_rfu = _mk_chain("role-fut-unavail")
    rfu_u0, rfu_u1, rfu_u2 = _h32("rfu-u0"), _h32("rfu-u1"), _h32("rfu-u2")
    ch_rfu["names"]["id/rfu"] = {
        "registration": {"txid": rfu_u0, "vout": 0},
        "updates": [
            _mk_upd("id/rfu", "NAME_FIRSTUPDATE", rfu_u0, 0, 750000, pol_rfu, {"link": {"grant": k_rfu_g["xonly"]}}, firstupdate_self_funded=True),
            _mk_upd("id/rfu", "NAME_UPDATE", rfu_u1, 0, 750002, pol_rfu, {"link": {"grant": k_rfu_g["xonly"]}}, prev_input={"txid": rfu_u0, "vout": 0, "witness_policy": pol_rfu, "sighash_bytes": [1]}),
            _mk_upd("id/rfu", "NAME_UPDATE", rfu_u2, 0, 750005, pol_rfu, {"link": {"grant": k_rfu_g["xonly"]}}, prev_input={"txid": rfu_u1, "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_rfu}, "sighash_bytes": [1]}),
        ],
    }
    add(
        "d19-mc2-role-future-unavail-at-height",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "name_resolve",
        {"name": "id/rfu", "chain": ch_rfu, "at_height": 750002, "check_role": "grant", "recent_block_height": 750001},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "resolve_role_policy hitting unavailable authorship update MUST refuse NAME_HISTORY_UNAVAILABLE (kills L3209 pass & wrong-code).",
    )

    # L3215 (> -> >=), L3217 (<= -> <), L3217 (or -> and): non-owner transfer pol_A -> pol_B at exact uh == recent_block_height (750002), then pol_B self-update at 750003
    k_rtA, k_rtB, k_rtG = _kp("rt-ownA"), _kp("rt-ownB"), _kp("rt-gr")
    pol_rtA = {"kind": "key", "pk": k_rtA["comp"]}
    pol_rtB = {"kind": "key", "pk": k_rtB["comp"]}
    ch_rt = _mk_chain("role-xfer-eq")
    rt_u0, rt_u1, rt_u1b, rt_u2 = _h32("rt-u0"), _h32("rt-u1"), _h32("rt-u1b"), _h32("rt-u2")
    ch_rt["names"]["id/rtxfer"] = {
        "registration": {"txid": rt_u0, "vout": 0},
        "updates": [
            _mk_upd("id/rtxfer", "NAME_FIRSTUPDATE", rt_u0, 0, 750000, pol_rtA, {"link": {"grant": k_rtG["xonly"]}}, firstupdate_self_funded=True),
            _mk_upd("id/rtxfer", "NAME_UPDATE", rt_u1, 0, 750002, pol_rtB, {}, prev_input={"txid": rt_u0, "vout": 0, "witness_policy": pol_rtA, "sighash_bytes": [1]}),
            _mk_upd("id/rtxfer", "NAME_UPDATE", rt_u1b, 0, 750002, pol_rtB, {"link": {"grant": k_rtG["xonly"]}}, prev_input={"txid": rt_u1, "vout": 0, "witness_policy": pol_rtB, "sighash_bytes": [1]}),
            _mk_upd("id/rtxfer", "NAME_UPDATE", rt_u2, 0, 750003, pol_rtB, {"link": {"grant": k_rtG["xonly"]}}, prev_input={"txid": rt_u1b, "vout": 0, "witness_policy": pol_rtB, "sighash_bytes": [1]}),
        ],
    }
    add(
        "d19-mc2-role-non-owner-transfer-at-recent-eq",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "name_resolve",
        {"name": "id/rtxfer", "chain": ch_rt, "check_role": "grant", "recent_block_height": 750002},
        "ADMIT",
        None,
        "Ownership transfer at exact recent_block_height updates baseline_owner_spk without owner_changed (kills L3215 >->=, L3217 <=->< & or->and).",
    )

    # L3234 (and->or): historical resolve_name (at_height=750002) ignores live mempool_updates
    k_rhm, k_rhm_g = _kp("rhm-own"), _kp("rhm-gr")
    pol_rhm = {"kind": "key", "pk": k_rhm["comp"]}
    ch_rhm = _mk_chain("role-hist-mempool")
    rhm_u0 = _h32("rhm-u0")
    ch_rhm["names"]["id/rhm"] = {
        "registration": {"txid": rhm_u0, "vout": 0},
        "updates": [_mk_upd("id/rhm", "NAME_FIRSTUPDATE", rhm_u0, 0, 750000, pol_rhm, {"link": {"grant": k_rhm_g["xonly"]}}, firstupdate_self_funded=True)],
        "mempool_updates": [{"unparseable": True}],
    }
    add(
        "d19-mc2-role-historical-ignores-mempool",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "name_resolve",
        {"name": "id/rhm", "chain": ch_rhm, "at_height": 750002, "check_role": "grant"},
        "ADMIT",
        None,
        "Historical role lookup MUST NOT inspect live mempool_updates (kills L3234 and->or).",
    )

    # L3238 (and->or): confirmed baseline already set (grant_1 at u0), u1 non-owner-authored has grant_2, mempool mu1 has grant_2 -> MUST NOT overwrite baseline!
    k_rmp, k_rmp_g1, k_rmp_g2 = _kp("rmp-own"), _kp("rmp-g1"), _kp("rmp-g2")
    pol_rmp = {"kind": "key", "pk": k_rmp["comp"]}
    ch_rmp = _mk_chain("role-mp-baseline")
    rmp_u0, rmp_u1, rmp_m1 = _h32("rmp-u0"), _h32("rmp-u1"), _h32("rmp-m1")
    ch_rmp["names"]["id/rmp"] = {
        "registration": {"txid": rmp_u0, "vout": 0},
        "updates": [
            _mk_upd("id/rmp", "NAME_FIRSTUPDATE", rmp_u0, 0, 750000, pol_rmp, {"link": {"grant": k_rmp_g1["xonly"]}}, firstupdate_self_funded=True),
            _mk_upd("id/rmp", "NAME_UPDATE", rmp_u1, 0, 750002, pol_rmp, {"link": {"grant": k_rmp_g2["xonly"]}}, prev_input={"txid": rmp_u0, "vout": 0, "witness_policy": pol_rmp, "sighash_bytes": [0x81]}),
        ],
        "mempool_updates": [
            _mk_mempool_upd("id/rmp", rmp_m1, 0, pol_rmp, {"link": {"grant": k_rmp_g2["xonly"]}}, {"txid": rmp_u1, "vout": 0, "witness_policy": pol_rmp, "sighash_bytes": [1]}),
        ],
    }
    add(
        "d19-mc2-role-mempool-preserves-confirmed-baseline",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "name_resolve",
        {"name": "id/rmp", "chain": ch_rmp, "require_writer": False, "check_role": "grant", "recent_block_height": 750000},
        "REFUSE",
        "NAME_ROLE_CHANGED",
        "Mempool accelerator MUST preserve existing confirmed baseline_entry when has_baseline is already True (kills L3238 and->or).",
    )

    # L3287 (and->or): no-op mempool update keeping identical link.grant key MUST ADMIT
    k_rmn, k_rmn_g = _kp("rmn-own"), _kp("rmn-g")
    pol_rmn = {"kind": "key", "pk": k_rmn["comp"]}
    ch_rmn = _mk_chain("role-mp-noop")
    rmn_u0, rmn_m1 = _h32("rmn-u0"), _h32("rmn-m1")
    ch_rmn["names"]["id/rmn"] = {
        "registration": {"txid": rmn_u0, "vout": 0},
        "updates": [
            _mk_upd("id/rmn", "NAME_FIRSTUPDATE", rmn_u0, 0, 750000, pol_rmn, {"link": {"grant": k_rmn_g["xonly"]}}, firstupdate_self_funded=True),
        ],
        "mempool_updates": [
            _mk_mempool_upd("id/rmn", rmn_m1, 0, pol_rmn, {"link": {"grant": k_rmn_g["xonly"]}}, {"txid": rmn_u0, "vout": 0, "witness_policy": pol_rmn, "sighash_bytes": [1]}),
        ],
    }
    add(
        "d19-mc2-role-mempool-noop-admit",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "name_resolve",
        {"name": "id/rmn", "chain": ch_rmn, "check_role": "grant"},
        "ADMIT",
        None,
        "Mempool update leaving link.grant unchanged MUST ADMIT (kills L3287 and->or).",
    )

    # =========================================================================
    # SECTION 7: _first_role_change_height (L3351, L3357) & _resolve_historical_role_policy (L3395)
    # =========================================================================
    def _mk_frc_step_pair(label: str, mode: str) -> dict[str, Any]:
        fx1 = rm._base_invocation_fixture()
        alice_pol = fx1["_alice_owner_pol"]
        alice_reg = fx1["bundle"]["grants"][0]["payload"]["issuer"]["registration"]
        alice_gr_a = fx1["_keys"]["alice_gr"]
        alice_gr_b = _kp(f"{label}-gr-b")
        alice_gr_x = _kp(f"{label}-gr-x")
        alice_man_h = next(
            sl.content_addr(m) for m in fx1["bundle"]["manifests"].values() if isinstance(m, dict) and m.get("owner") == "id/alice"
        )
        u0_id = alice_reg["txid"]
        u1_id, u2_id, m1_id = _h32(f"{label}-u1"), _h32(f"{label}-u2"), _h32(f"{label}-m1")
        blk_1 = _h32(f"{label}-blk-749991")
        blk_5 = _h32(f"{label}-blk-749995")

        ch1 = copy.deepcopy(fx1["chain"])
        ch1["blocks"][blk_1] = 749991
        ch1["blocks"][blk_5] = 749995
        if mode == "non_owner_inert":
            # u0(749990, A) -> u1(749992, non-owner-authored, B) -> u2(749994, owner-authored, A) + mempool mu(B)
            # Step 1 grant has recent_block = 749991 -> baseline rbh=tip+1=750011; mutant L3351 sees u1 -> rbh=749992!
            upds = [
                _mk_upd("id/alice", "NAME_FIRSTUPDATE", u0_id, 0, 749990, alice_pol, {"link": {"grant": alice_gr_a["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, firstupdate_self_funded=True),
                _mk_upd("id/alice", "NAME_UPDATE", u1_id, 0, 749992, alice_pol, {"link": {"grant": alice_gr_b["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, prev_input={"txid": u0_id, "vout": 0, "witness_policy": alice_pol, "sighash_bytes": [0x81]}),
                _mk_upd("id/alice", "NAME_UPDATE", u2_id, 0, 749994, alice_pol, {"link": {"grant": alice_gr_a["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, prev_input={"txid": u1_id, "vout": 0, "witness_policy": alice_pol, "sighash_bytes": [1]}),
            ]
            last_u = u2_id
            step1_rb = blk_1
        else:
            # mode == "baseline_update":
            # u0(749990, X) -> u1(749992, A) + mempool mu(B), Step 1 recent_block = 749993 (blk_3)
            # Baseline updates baseline at u1(749992<=749993) to A -> rbh=tip+1=750011; mutant L3357 (and) leaves baseline=X -> rbh=749992!
            blk_3 = _h32(f"{label}-blk-749993")
            ch1["blocks"][blk_3] = 749993
            upds = [
                _mk_upd("id/alice", "NAME_FIRSTUPDATE", u0_id, 0, 749990, alice_pol, {"link": {"grant": alice_gr_x["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, firstupdate_self_funded=True),
                _mk_upd("id/alice", "NAME_UPDATE", u1_id, 0, 749992, alice_pol, {"link": {"grant": alice_gr_a["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, prev_input={"txid": u0_id, "vout": 0, "witness_policy": alice_pol, "sighash_bytes": [1]}),
            ]
            last_u = u1_id
            step1_rb = blk_3

        ch1["names"]["id/alice"] = {
            "registration": alice_reg,
            "updates": upds,
            "mempool_updates": [
                _mk_mempool_upd("id/alice", m1_id, 0, alice_pol, {"link": {"grant": alice_gr_b["xonly"]}, "m": {"h": alice_man_h, "s": 1}}, {"txid": last_u, "vout": 0, "witness_policy": alice_pol, "sighash_bytes": [1]}),
            ],
        }
        fx1["chain"] = ch1
        gp1 = copy.deepcopy(fx1["bundle"]["grants"][0]["payload"])
        gp1["recent_block"] = step1_rb
        rm._reanchor_grant(fx1, gp1)

        # Step 2: mempool evicted (no mempool_updates), grant_2 signed by A with recent_block = 749995 (749992 < 749995 < 750011)
        fx2 = rm._base_invocation_fixture()
        ch2 = copy.deepcopy(ch1)
        ch2["names"]["id/alice"]["mempool_updates"] = []
        fx2["chain"] = ch2
        gp2 = copy.deepcopy(fx2["bundle"]["grants"][0]["payload"])
        gp2["recent_block"] = blk_5
        gp2["not_after_height"] = 760001
        rm._reanchor_grant(fx2, gp2)
        # Ensure unique nonce for step 2 invocation
        inv2_p = copy.deepcopy(fx2["invocation"]["payload"])
        inv2_p["nonce"] = _h32(f"{label}-inv2-nonce")
        fx2["invocation"] = sl.sign_envelope(inv2_p, [fx2["_keys"]["agent_req"]["sk"]])

        return {
            "journal": {"journal_id": _h32(f"{label}-j"), "network": "main", "genesis": GENESIS_MAIN},
            "steps": [
                {
                    "label": f"{label}-s1",
                    "kind": "invocation",
                    "chain": fx1["chain"],
                    "invocation": fx1["invocation"],
                    "bundle": fx1["bundle"],
                    "executor_cfg": fx1["executor_cfg"],
                    "actual_message_meta": {"folder": "Invoices"},
                    "want_verdict": "REFUSE",
                    "want_refusal": "NAME_ROLE_CHANGED",
                },
                {
                    "label": f"{label}-s2",
                    "kind": "invocation",
                    "chain": fx2["chain"],
                    "invocation": fx2["invocation"],
                    "bundle": fx2["bundle"],
                    "executor_cfg": fx2["executor_cfg"],
                    "actual_message_meta": {"folder": "Invoices"},
                    "want_verdict": "REFUSE",
                    "want_refusal": "NAME_ROLE_CHANGED",
                },
            ],
        }

    add(
        "d19-mc2-frc-non-owner-inert-2step",
        ["SL-LDGR-007", "SL-GRNT-003"],
        "multi_step_journal",
        _mk_frc_step_pair("frc-noa", "non_owner_inert"),
        "ADMIT",
        None,
        "_first_role_change_height MUST ignore non-owner-authored intermediate update when computing retired_before_height (kills L3351 or->and).",
    )
    add(
        "d19-mc2-frc-baseline-update-2step",
        ["SL-LDGR-007", "SL-GRNT-003"],
        "multi_step_journal",
        _mk_frc_step_pair("frc-bu", "baseline_update"),
        "ADMIT",
        None,
        "_first_role_change_height MUST advance baseline_entry for every owner-authored update <= recent_block_height (kills L3357 or->and).",
    )

    # L3395 (pass): _resolve_historical_role_policy hash pin mismatch -> baseline WIRE_SIGNATURE vs mutant NAME_ROLE_CHANGED
    fx_hp = rm._base_invocation_fixture()
    hp_own_pol = fx_hp["_alice_owner_pol"]
    hp_reg = fx_hp["bundle"]["grants"][0]["payload"]["issuer"]["registration"]
    hp_man_h = next(
        sl.content_addr(m) for m in fx_hp["bundle"]["manifests"].values() if isinstance(m, dict) and m.get("owner") == "id/alice"
    )
    hp_kA, hp_kB, hp_kW = _kp("hp-kA"), _kp("hp-kB"), _kp("hp-kW")
    hp_polA = {"m": 1, "pks": [hp_kA["xonly"]]}
    hp_polB = {"m": 1, "pks": [hp_kB["xonly"]]}
    hp_polW = {"m": 1, "pks": [hp_kW["xonly"]]}
    hp_pinA = {"p": sl.sha256(sl.jcs_encode(hp_polA)).hex()}
    hp_pinB = {"p": sl.sha256(sl.jcs_encode(hp_polB)).hex()}
    hp_u0 = hp_reg["txid"]
    hp_u1 = _h32("hp-u1")
    hp_blk1 = _h32("hp-blk-749991")
    fx_hp["chain"]["blocks"][hp_blk1] = 749991
    fx_hp["chain"]["names"]["id/alice"] = {
        "registration": hp_reg,
        "updates": [
            _mk_upd("id/alice", "NAME_FIRSTUPDATE", hp_u0, 0, 749990, hp_own_pol, {"link": {"grant": hp_pinA}, "m": {"h": hp_man_h, "s": 1}}, firstupdate_self_funded=True),
            _mk_upd("id/alice", "NAME_UPDATE", hp_u1, 0, 749994, hp_own_pol, {"link": {"grant": hp_pinB}, "m": {"h": hp_man_h, "s": 1}}, prev_input={"txid": hp_u0, "vout": 0, "witness_policy": hp_own_pol, "sighash_bytes": [1]}),
        ],
    }
    gp_hp = copy.deepcopy(fx_hp["bundle"]["grants"][0]["payload"])
    gp_hp["recent_block"] = hp_blk1
    gp_hp["issuer"]["role_policy"] = hp_polW
    rm._reanchor_grant(fx_hp, gp_hp, signer_sk=hp_kW["sk"])
    add(
        "d19-mc2-hist-role-policy-hash-mismatch",
        ["SL-IDEN-002", "SL-GRNT-003"],
        "invocation",
        {
            "invocation": fx_hp["invocation"],
            "bundle": fx_hp["bundle"],
            "chain": fx_hp["chain"],
            "journal": fx_hp["journal"],
            "executor_cfg": fx_hp["executor_cfg"],
            "actual_message_meta": {"folder": "Invoices"},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Historical role_policy hash mismatch after role rotation MUST refuse WIRE_SIGNATURE rather than NAME_ROLE_CHANGED (kills L3395 pass).",
    )

    # =========================================================================
    # SECTION 8: _log_seal_freeze_cutoff (L3452 < -> <= and > -> >=)
    # =========================================================================
    eco_lf = bd11._build_log_ecosystem("mc2-logfreeze", role="notary", with_4_checkpoints=False)
    ch_lf = copy.deepcopy(eco_lf["chain_at_cp1"])
    lf_name = eco_lf["iss_name"]
    lf_reg = eco_lf["iss_reg"]
    lf_u0 = ch_lf["names"][lf_name]["updates"][0]
    lf_u0["firstupdate_self_funded"] = True
    lf_reg_h = int(lf_u0["confirmed_height"])  # h_c == reg_h == inclusion_height!
    # D22-FIX-17 (SPEC-05:104-105): Insert a same-height owner-authored NAME_UPDATE spending lf_u0:0 carrying 0x0b(log_seal),
    # and chain any subsequent update's prev_input from lf_u1_tx (monotonic heights, linear name-coin chain)!
    lf_u1_tx = _h32("mc2-logfreeze-0b-u1")
    lf_break_obj = {
        "genesis": GENESIS_MAIN,
        "h_c": lf_reg_h,
        "issuer": {"name": lf_name, "registration": lf_reg},
        "name_input": {"txid": lf_u0["txid"], "vout": lf_u0["vout"]},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    lf_opret = sl.encode_opreturn(0x0B, sl.signing_digest(lf_break_obj).hex(), h_c=lf_reg_h).hex()
    _lf_parsed = sl.parse_name_output_raw(bytes.fromhex(lf_u0["output_script_hex"]))
    assert _lf_parsed is not None
    lf_u1_script = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(lf_u0["owner_policy"])), name=lf_name.encode("utf-8"), value=_lf_parsed["value_bytes"]
    ).hex()
    lf_u1_rec = {
        "confirmed_height": lf_reg_h,
        "op": "NAME_UPDATE",
        "opreturns": [{"script_pubkey_hex": lf_opret, "value_sat": 0}],
        "output_script_hex": lf_u1_script,
        "owner_policy": lf_u0["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": lf_u0["txid"], "vout": lf_u0["vout"], "witness_policy": lf_u0["owner_policy"]},
        "txid": lf_u1_tx,
        "vout": 0,
    }
    lf_us_tail = ch_lf["names"][lf_name]["updates"][1:]
    if lf_us_tail and isinstance(lf_us_tail[0].get("prev_input"), dict):
        lf_us_tail[0]["prev_input"]["txid"] = lf_u1_tx
        lf_us_tail[0]["prev_input"]["vout"] = 0
    ch_lf["names"][lf_name]["updates"] = [lf_u0, lf_u1_rec, *lf_us_tail]
    add(
        "d19-mc2-log-freeze-hc-eq-reg-and-incl",
        ["SL-ARTF-001", "SL-LDGR-007"],
        "log_checkpoint",
        {
            "chain": ch_lf,
            "checkpoint": eco_lf["cp1_env"],
            "checkpoint_txid": eco_lf["cp1_tx"],
            "genesis_seal": eco_lf["gen_seal"],
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "0x0b(role='log_seal') with h_c == reg_h == inclusion_height MUST freeze log checkpoints >= h_c (kills L3452 <-<= & >->=).",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 9: _origin_bundle_references_reg (L3493), _verify_rebound_pin (L3544),
    #            verify_issuer_role_at_height (L3597)
    # =========================================================================
    # L3493 (or->and): ward origin_bundle with ONLY name_binding (no recovery/rebind lists) and NO link.origin in name value
    fx_ob = rm._base_origin_fixture()
    ch_ob = copy.deepcopy(fx_ob["chain"])
    leo_gr = _kp("ob-leo-gr")
    leo_reg = fx_ob["origin_bundle"]["name_binding"]["registration"]
    leo_pol = fx_ob["origin_bundle"]["name_binding"]["owner_policy"]
    # Replace id/child-leo updates with NO link.origin, only link.grant
    leo_u1 = _h32("ob-leo-u1")
    ch_ob["names"]["id/child-leo"] = {
        "registration": leo_reg,
        "updates": [
            _mk_upd("id/child-leo", "NAME_FIRSTUPDATE", leo_reg["txid"], 0, 749005, leo_pol, {"link": {"grant": leo_gr["xonly"]}}, firstupdate_self_funded=True),
            _mk_upd("id/child-leo", "NAME_UPDATE", leo_u1, 0, 749015, leo_pol, {"link": {"grant": leo_gr["xonly"]}}, prev_input={"txid": leo_reg["txid"], "vout": 0, "witness_policy": leo_pol, "sighash_bytes": [1]}),
        ],
    }
    leo_stmt = sl.sign_envelope(
        {
            "body_sha256": _h32("ob-leo-body"),
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/child-leo", "owner_policy": leo_pol, "registration": leo_reg},
            "network": "main",
            "not_after": 1795221000,
            "not_before": 1795219000,
            "seq": 1,
            "statement_kind": "config-section",
            "subject": {"host_id": "h1", "section": "s1"},
            "type": "seallink-statement/1",
        },
        [leo_gr["sk"]],
    )
    add(
        "d19-mc2-ob-refs-reg-name-binding-only",
        ["SL-ORIG-001", "SL-ORIG-007"],
        "statement",
        {
            "chain": ch_ob,
            "local_host_id": "h1",
            "statement": leo_stmt,
            "origin_bundle": fx_ob["origin_bundle"],
            "trusted_origin_issuer_pins": fx_ob["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "_origin_bundle_references_reg MUST match name_binding even when recovery/voluntary_rebind lists are empty (kills L3493 or->and).",
    )

    # L3544 (return_none & wrong-code): _verify_rebound_pin hist_oid != wst["origin_id"]
    # id/rp-alice has link.origin = wrong_oid, while origin_bundle is valid ward origin for id/child-leo!
    fx_rp = rm._base_origin_fixture()
    ch_rp = copy.deepcopy(fx_rp["chain"])
    rp_own, rp_gr = _kp("rp-own"), _kp("rp-gr")
    rp_pol = {"kind": "key", "pk": rp_own["comp"]}
    rp_reg = {"txid": _h32("rp-alice-reg"), "vout": 0}
    rp_u1 = _h32("rp-alice-u1")
    ch_rp["names"]["id/rp-alice"] = {
        "registration": rp_reg,
        "updates": [
            _mk_upd("id/rp-alice", "NAME_FIRSTUPDATE", rp_reg["txid"], 0, 749005, rp_pol, {"link": {"grant": rp_gr["xonly"], "origin": _h32("rp-wrong-oid")}}, firstupdate_self_funded=True),
            _mk_upd("id/rp-alice", "NAME_UPDATE", rp_u1, 0, 749015, rp_pol, {"link": {"grant": rp_gr["xonly"], "origin": _h32("rp-wrong-oid")}}, prev_input={"txid": rp_reg["txid"], "vout": 0, "witness_policy": rp_pol, "sighash_bytes": [1]}),
        ],
    }
    rp_stmt = sl.sign_envelope(
        {
            "body_sha256": _h32("rp-alice-body"),
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/rp-alice", "owner_policy": rp_pol, "registration": rp_reg},
            "network": "main",
            "not_after": 1795221000,
            "not_before": 1795219000,
            "seq": 1,
            "statement_kind": "config-section",
            "subject": {"host_id": "h1", "section": "s1"},
            "type": "seallink-statement/1",
        },
        [rp_gr["sk"]],
    )
    add(
        "d19-mc2-rebound-pin-hist-oid-mismatch",
        ["SL-ORIG-001"],
        "statement",
        {
            "chain": ch_rp,
            "local_host_id": "h1",
            "statement": rp_stmt,
            "origin_bundle": fx_rp["origin_bundle"],
            "trusted_origin_issuer_pins": fx_rp["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "_verify_rebound_pin MUST refuse ORIGIN_UNVERIFIED when presented origin_bundle origin_id != ledger link.origin (kills L3544).",
    )

    # L3597 (return_none & wrong-code): verify_issuer_role_at_height(require_custody_chain=True) hits unavailable intermediate update
    k_cc, k_cc_r = _kp("cc-own"), _kp("cc-cred")
    pol_cc = {"kind": "key", "pk": k_cc["comp"]}
    spk_cc = _spk_hex(pol_cc)
    ch_cc = _mk_chain("issuer-custody-unavail")
    cc_u0, cc_u1, cc_u2 = _h32("cc-u0"), _h32("cc-u1"), _h32("cc-u2")
    cc_reg = {"txid": cc_u0, "vout": 0}
    ch_cc["names"]["id/ccunavail"] = {
        "registration": cc_reg,
        "updates": [
            _mk_upd("id/ccunavail", "NAME_FIRSTUPDATE", cc_u0, 0, 750000, pol_cc, {"link": {"cred": k_cc_r["xonly"]}}, firstupdate_self_funded=True),
            _mk_upd("id/ccunavail", "NAME_UPDATE", cc_u1, 0, 750002, pol_cc, {"link": {"cred": k_cc_r["xonly"]}}, prev_input={"txid": cc_u0, "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_cc}, "sighash_bytes": [1]}),
            _mk_upd("id/ccunavail", "NAME_UPDATE", cc_u2, 0, 750005, pol_cc, {"link": {"cred": k_cc_r["xonly"]}}, prev_input={"txid": cc_u1, "vout": 0, "witness_policy": pol_cc, "sighash_bytes": [1]}),
        ],
    }
    cc_stmt = sl.sign_envelope(
        {
            "claims": {"k": "v"},
            "credential_kind": "education/diploma",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "issuer": {"name": "id/ccunavail", "owner_policy": pol_cc, "registration": cc_reg, "role_policy": {"m": 1, "pks": [k_cc_r["xonly"]]}},
            "lifecycle": "eternal",
            "network": "main",
            "not_before_height": 749000,
            "subject": {"key": k_cc_r["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [k_cc_r["sk"]],
    )
    add(
        "d19-mc2-issuer-custody-unavail",
        ["SL-LDGR-007", "SL-IDEN-002"],
        "issuer_role",
        {
            "chain": ch_cc,
            "issuer_pin": {"name": "id/ccunavail", "owner_policy": pol_cc, "registration": cc_reg, "role_policy": {"m": 1, "pks": [k_cc_r["xonly"]]}},
            "envelope": cc_stmt,
            "role": "cred",
            "anchor_height": 750005,
            "resolve_at_tip": False,
            "require_custody_chain": True,
        },
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "verify_issuer_role_at_height(require_custody_chain=True) MUST refuse NAME_HISTORY_UNAVAILABLE on unavailable custody step (kills L3597).",
    )

    # =========================================================================
    # SECTION 10: _verify_set_entry_proof_core (L3731..L3745) & resolve_manifest (L4014)
    # =========================================================================
    def _mk_set_entry_fx(label: str) -> dict[str, Any]:
        own_k, auth_k, seal_k = _kp(f"{label}-own"), _kp(f"{label}-auth"), _kp(f"{label}-seal")
        own_pol = {"kind": "key", "pk": own_k["comp"]}
        seal_pol = {"kind": "key", "pk": seal_k["comp"]}
        seal_txid = _h32(f"{label}-seal-tx")
        reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
        owner = f"id/{label}"
        head, proofs = rm.make_salted_auth_set(
            owner,
            [{"key": auth_k["xonly"], "label": "k1", "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0}}],
            salt_prefix=label,
        )
        man = {
            "network": "main",
            "owner": owner,
            "seq": 1,
            "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(head)}},
            "type": "seallink-manifest/1",
        }
        ch = _mk_chain(label)
        ch["txs"][seal_txid] = {
            "confirmed_height": 750000,
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 10000}},
        }
        ch["names"][owner] = {
            "registration": reg,
            "updates": [_mk_upd(owner, "NAME_FIRSTUPDATE", reg["txid"], 0, 750000, own_pol, {"m": {"h": sl.content_addr(man), "s": 1}}, firstupdate_self_funded=True)],
        }
        return {"owner": owner, "own_pol": own_pol, "reg": reg, "chain": ch, "man": man, "head": head, "proof": proofs[0]}

    def _repin_man(fx_s: dict[str, Any]) -> None:
        m_ca = sl.content_addr(fx_s["man"])
        fx_s["chain"]["names"][fx_s["owner"]]["updates"][0] = _mk_upd(
            fx_s["owner"], "NAME_FIRSTUPDATE", fx_s["reg"]["txid"], 0, 750000, fx_s["own_pol"], {"m": {"h": m_ca, "s": 1}}, firstupdate_self_funded=True
        )

    # L3731 (or->and): content_addr(h_res) != set_pin["sha256"] only
    se1 = _mk_set_entry_fx("se-sha")
    se1["man"]["sets"]["auth"]["sha256"] = _h32("wrong-head-sha")
    _repin_man(se1)
    add(
        "d19-mc2-set-head-sha-mismatch",
        ["SL-IDEN-008"],
        "set_entry",
        {"chain": se1["chain"], "entry_proof": se1["proof"], "set_kind": "auth", "owner_name": se1["owner"], "owner_manifest": se1["man"]},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Set head sha256 mismatch alone MUST refuse MANIFEST_MISMATCH (kills L3731 or->and).",
    )

    # L3732 (or->and): h_res["seq"] != set_pin["seq"] only (pin exact sha256 of h_res, bump set_pin["seq"] to 2)
    se2 = _mk_set_entry_fx("se-seq")
    se2["man"]["sets"]["auth"]["seq"] = 2
    _repin_man(se2)
    add(
        "d19-mc2-set-head-seq-mismatch",
        ["SL-IDEN-008"],
        "set_entry",
        {"chain": se2["chain"], "entry_proof": se2["proof"], "set_kind": "auth", "owner_name": se2["owner"], "owner_manifest": se2["man"]},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Set head seq mismatch alone MUST refuse MANIFEST_MISMATCH (kills L3732 or->and).",
    )

    # L3733 (or->and): h_res["network"] != chain.network only (pin exact sha256 of network='regtest' head)
    se3 = _mk_set_entry_fx("se-net")
    se3["proof"]["head"]["network"] = "regtest"
    se3["man"]["sets"]["auth"]["sha256"] = sl.content_addr(se3["proof"]["head"])
    _repin_man(se3)
    add(
        "d19-mc2-set-head-net-mismatch",
        ["SL-IDEN-008"],
        "set_entry",
        {"chain": se3["chain"], "entry_proof": se3["proof"], "set_kind": "auth", "owner_name": se3["owner"], "owner_manifest": se3["man"]},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Set head network mismatch alone MUST refuse MANIFEST_MISMATCH (kills L3733 or->and).",
    )

    # L3744 (or->and): proof.leaf_digest != leaf_digest only (valid 16-step merkle proof for DIFFERENT entry, whose root == h_res.merkle_root!)
    se4 = _mk_set_entry_fx("se-leaf")
    other_entry = copy.deepcopy(se4["proof"]["entry"])
    other_entry["label"] = "other-entry-for-tree"
    root4, proofs4 = sl.build_salted_set_merkle([other_entry], depth=16, mask_seed=sl.sha256(b"se4-mask"))
    se4["proof"]["head"]["merkle_root"] = root4
    se4["proof"]["proof"] = proofs4[sl.signing_digest(other_entry).hex()]
    se4["man"]["sets"]["auth"]["sha256"] = sl.content_addr(se4["proof"]["head"])
    _repin_man(se4)
    add(
        "d19-mc2-set-proof-leaf-mismatch",
        ["SL-IDEN-008"],
        "set_entry",
        {"chain": se4["chain"], "entry_proof": se4["proof"], "set_kind": "auth", "owner_name": se4["owner"], "owner_manifest": se4["man"]},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Valid 16-step Merkle proof whose leaf_digest != entry digest MUST refuse MANIFEST_MISMATCH (kills L3744 or->and).",
    )

    # L3745 (or->and): proof.root != h_res["merkle_root"] only (valid 16-step proof for REAL entry under different mask_seed!)
    se5 = _mk_set_entry_fx("se-root")
    _, proofs5_other = sl.build_salted_set_merkle([se5["proof"]["entry"]], depth=16, mask_seed=sl.sha256(b"se5-other-mask"))
    se5["proof"]["proof"] = proofs5_other[sl.signing_digest(se5["proof"]["entry"]).hex()]
    add(
        "d19-mc2-set-proof-root-mismatch",
        ["SL-IDEN-008"],
        "set_entry",
        {"chain": se5["chain"], "entry_proof": se5["proof"], "set_kind": "auth", "owner_name": se5["owner"], "owner_manifest": se5["man"]},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Valid 16-step Merkle proof whose root != set head merkle_root MUST refuse MANIFEST_MISMATCH (kills L3745 or->and).",
    )

    # L4014 (or->and): resolve_manifest man["owner"] != name only (network & seq & sha256 all match!)
    k_mo = _kp("man-owner-mis")
    pol_mo = {"kind": "key", "pk": k_mo["comp"]}
    mo_reg = {"txid": _h32("mo-reg"), "vout": 0}
    mo_man = {"network": "main", "owner": "id/someone-else", "seq": 1, "type": "seallink-manifest/1"}
    mo_ca = sl.content_addr(mo_man)
    ch_mo = _mk_chain("man-owner-mis")
    ch_mo["names"]["id/mo-target"] = {
        "registration": mo_reg,
        "updates": [_mk_upd("id/mo-target", "NAME_FIRSTUPDATE", mo_reg["txid"], 0, 750000, pol_mo, {"m": {"h": mo_ca, "s": 1}}, firstupdate_self_funded=True)],
    }
    add(
        "d19-mc2-manifest-owner-mismatch",
        ["SL-IDEN-008"],
        "name_resolve",
        {"name": "id/mo-target", "chain": ch_mo, "check_manifest": True, "manifests": {mo_ca: mo_man}},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "Manifest with mismatched owner (same network, seq, and content hash) MUST refuse MANIFEST_MISMATCH (kills L4014 or->and).",
    )

    # =========================================================================
    # SECTION 11: verify_auth_challenge (L4110, L4154, L4191) & verify_auth_upgrade (L4313, L4396 x2)
    # =========================================================================
    now_ac = 1795220010
    ac_k = _kp("ac-prov")
    ch_ac = _mk_chain("ac-base", now=now_ac)

    # L4110 (or->and): provisional auth challenge with p["network"]="test" != pinned "main", valid genesis & chain
    n_ac_net = _h32("ac-net-n")
    ac_net_p = {
        "audience": "aud-1",
        "auth_alg": "bip340",
        "auth_pubkey": ac_k["xonly"],
        "channel_binding": _h32("ac-net-cb"),
        "expires_at": now_ac + 60,
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac,
        "network": "regtest",
        "nonce": n_ac_net,
        "service_id": "https://app.example.org",
        "type": "seallink-auth-challenge/1",
    }
    add(
        "d19-mc2-ac-network-mismatch",
        ["SL-IDEN-010"],
        "auth_challenge",
        {
            "challenge": sl.sign_envelope(ac_net_p, [ac_k["sk"]]),
            "chain": ch_ac,
            "journal": {
                "journal_id": _h32("ac-net-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_ac_net: {"purpose": "auth-challenge", "service_id": "https://app.example.org", "issued_at": now_ac, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("ac-net-cb")}},
            },
            "service_id": "https://app.example.org",
            "expected_audience": "aud-1",
            "expected_channel_binding": _h32("ac-net-cb"),
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Auth challenge with mismatched network (valid chain & genesis) MUST refuse CHAIN_MISMATCH (kills L4110 or->and).",
    )

    # L4154 (or->and): decision_now < p["issued_at"] while expires_at - issued_at <= 120 and decision_now < expires_at
    n_ac_early = _h32("ac-early-n")
    ac_early_p = {
        "audience": "aud-1",
        "auth_alg": "bip340",
        "auth_pubkey": ac_k["xonly"],
        "channel_binding": _h32("ac-early-cb"),
        "expires_at": now_ac + 60,
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac + 10,
        "network": "main",
        "nonce": n_ac_early,
        "service_id": "https://app.example.org",
        "type": "seallink-auth-challenge/1",
    }
    add(
        "d19-mc2-ac-early-now-lt-iat",
        ["SL-IDEN-010"],
        "auth_challenge",
        {
            "challenge": sl.sign_envelope(ac_early_p, [ac_k["sk"]]),
            "chain": ch_ac,
            "journal": {
                "journal_id": _h32("ac-early-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_ac_early: {"purpose": "auth-challenge", "service_id": "https://app.example.org", "issued_at": now_ac + 10, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("ac-early-cb")}},
            },
            "service_id": "https://app.example.org",
            "expected_audience": "aud-1",
            "expected_channel_binding": _h32("ac-early-cb"),
        },
        "REFUSE",
        "AUTH_CHALLENGE_EXPIRED",
        "Auth challenge with decision_now < issued_at MUST refuse AUTH_CHALLENGE_EXPIRED (kills L4154 or->and).",
    )

    # FIDO2 helper setup for L4191 (auth_challenge sub.localhost) and L4396 x2 (auth_upgrade sub.example.org & sub.localhost) + L4313 (auth_upgrade network mismatch)
    f2_sk, f2_pk = _p256_kp("f2-auth")

    def _mk_auth_named_fx(label: str, *, alg: str = "fido2-es256", pk: str | None = None, rp_id: str | None = None) -> dict[str, Any]:
        own_k, seal_k = _kp(f"{label}-own"), _kp(f"{label}-seal")
        own_pol = {"kind": "key", "pk": own_k["comp"]}
        seal_pol = {"kind": "key", "pk": seal_k["comp"]}
        seal_txid = _h32(f"{label}-seal-tx")
        reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
        owner = f"id/{label}"
        entry_spec: dict[str, Any] = {
            "alg": alg,
            "key": pk if pk is not None else f2_pk,
            "label": "f2-k",
            "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0},
        }
        if rp_id is not None:
            entry_spec["rp_id"] = rp_id
        head, proofs = rm.make_salted_auth_set(owner, [entry_spec], salt_prefix=label)
        man = {
            "network": "main",
            "owner": owner,
            "seq": 1,
            "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(head)}},
            "type": "seallink-manifest/1",
        }
        man_ca = sl.content_addr(man)
        ch = _mk_chain(label, now=now_ac)
        ch["txs"][seal_txid] = {
            "confirmed_height": 750000,
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 10000}},
        }
        ch["names"][owner] = {
            "registration": reg,
            "updates": [_mk_upd(owner, "NAME_FIRSTUPDATE", reg["txid"], 0, 750000, own_pol, {"m": {"h": man_ca, "s": 1}}, firstupdate_self_funded=True)],
        }
        return {"owner": owner, "reg": reg, "chain": ch, "manifests": {man_ca: man}, "auth_proof": proofs[0]}

    # Subdomains of localhost fail the origin check before domain authentication.
    ac_loc_fx = _mk_auth_named_fx("ac-loc", alg="fido2-es256", pk=f2_pk, rp_id="localhost")
    n_ac_loc = _h32("ac-loc-n")
    ac_loc_p = {
        "audience": "aud-1",
        "auth_alg": "fido2-es256",
        "auth_pubkey": f2_pk,
        "channel_binding": _h32("ac-loc-cb"),
        "expires_at": now_ac + 60,
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac,
        "name": ac_loc_fx["owner"],
        "network": "main",
        "nonce": n_ac_loc,
        "rp_id": "localhost",
        "service_id": "https://sub.localhost",
        "type": "seallink-auth-challenge/1",
    }
    add(
        "d19-mc2-ac-fido2-sub-localhost-refuse",
        ["SL-IDEN-010"],
        "auth_challenge",
        {
            "challenge": sl.sign_envelope(ac_loc_p, [f2_sk], alg="fido2-es256", rp_id="localhost", origin="https://localhost"),
            "chain": ac_loc_fx["chain"],
            "journal": {
                "journal_id": _h32("ac-loc-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_ac_loc: {"purpose": "auth-challenge", "service_id": "https://sub.localhost", "issued_at": now_ac, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("ac-loc-cb")}},
            },
            "service_id": "https://sub.localhost",
            "manifests": ac_loc_fx["manifests"],
            "auth_proof": ac_loc_fx["auth_proof"],
            "expected_audience": "aud-1",
            "expected_channel_binding": _h32("ac-loc-cb"),
            "expected_rp_id": "localhost",
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "D24-FIX-13 (F-08): FIDO2 auth challenge with incompatible service_id=https://sub.localhost & rp_id=localhost MUST fail closed WIRE_SIGNATURE without the local development flag.",
        module="webauthn-fido2",
    )

    # L4313 (or->and): auth_upgrade with p["network"]="test" != pinned "main", valid genesis & chain
    au_net_k = _kp("au-net-k")
    au_net_fx = _mk_auth_named_fx("au-net", alg="bip340", pk=au_net_k["xonly"])
    n_au_net = _h32("au-net-n")
    au_net_p = {
        "account_id": "acct-1",
        "audience": "aud-1",
        "auth_alg": "bip340",
        "auth_pubkey": au_net_k["xonly"],
        "channel_binding": _h32("au-net-cb"),
        "expires_at": now_ac + 60,
        "firstupdate_txid": au_net_fx["reg"]["txid"],
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac,
        "name": au_net_fx["owner"],
        "network": "regtest",
        "nonce": n_au_net,
        "service_id": "https://app.example.org",
        "type": "seallink-auth-upgrade/1",
    }
    add(
        "d19-mc2-au-network-mismatch",
        ["SL-IDEN-010"],
        "auth_upgrade",
        {
            "upgrade": sl.sign_envelope(au_net_p, [au_net_k["sk"]]),
            "expected_service_id": "https://app.example.org",
            "expected_provisional_auth_pubkey": au_net_k["xonly"],
            "expected_provisional_auth_alg": "bip340",
            "chain": au_net_fx["chain"],
            "journal": {
                "journal_id": _h32("au-net-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_au_net: {"purpose": "auth-upgrade", "service_id": "https://app.example.org", "issued_at": now_ac, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("au-net-cb")}},
            },
            "manifests": au_net_fx["manifests"],
            "auth_proof": au_net_fx["auth_proof"],
            "expected_audience": "aud-1",
            "expected_account_id": "acct-1",
            "expected_channel_binding": _h32("au-net-cb"),
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Auth upgrade with mismatched network (valid chain & genesis) MUST refuse CHAIN_MISMATCH (kills L4313 or->and).",
    )

    # L4396 (or->and): auth_upgrade with expected_service_id=https://sub.example.org, expected_rp_id=example.org, origin=https://sub.example.org -> ADMIT
    au_sub_fx = _mk_auth_named_fx("au-sub", alg="fido2-es256", pk=f2_pk, rp_id="example.org")
    n_au_sub = _h32("au-sub-n")
    au_sub_p = {
        "account_id": "acct-1",
        "audience": "aud-1",
        "auth_alg": "fido2-es256",
        "auth_pubkey": f2_pk,
        "channel_binding": _h32("au-sub-cb"),
        "expires_at": now_ac + 60,
        "firstupdate_txid": au_sub_fx["reg"]["txid"],
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac,
        "name": au_sub_fx["owner"],
        "network": "main",
        "nonce": n_au_sub,
        "rp_id": "example.org",
        "service_id": "https://sub.example.org",
        "type": "seallink-auth-upgrade/1",
    }
    add(
        "d19-mc2-au-fido2-sub-example-admit",
        ["SL-IDEN-010"],
        "auth_upgrade",
        {
            "upgrade": sl.sign_envelope(au_sub_p, [f2_sk], alg="fido2-es256", rp_id="example.org", origin="https://sub.example.org"),
            "expected_service_id": "https://sub.example.org",
            "expected_provisional_auth_pubkey": f2_pk,
            "expected_provisional_auth_alg": "fido2-es256",
            "chain": au_sub_fx["chain"],
            "journal": {
                "journal_id": _h32("au-sub-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_au_sub: {"purpose": "auth-upgrade", "service_id": "https://sub.example.org", "issued_at": now_ac, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("au-sub-cb")}},
            },
            "manifests": au_sub_fx["manifests"],
            "auth_proof": au_sub_fx["auth_proof"],
            "expected_audience": "aud-1",
            "expected_account_id": "acct-1",
            "expected_channel_binding": _h32("au-sub-cb"),
            "expected_provisional_rp_id": "example.org",
            "expected_rp_id": "example.org",
        },
        "ADMIT",
        None,
        "FIDO2 auth upgrade on subdomain https://sub.example.org with rp_id=example.org MUST bind expected_hosts to sub.example.org (kills L4396 or->and).",
        module="webauthn-fido2",
    )

    # Subdomains of localhost fail the origin check before domain authentication.
    au_loc_fx = _mk_auth_named_fx("au-loc", alg="fido2-es256", pk=f2_pk, rp_id="localhost")
    n_au_loc = _h32("au-loc-n")
    au_loc_p = {
        "account_id": "acct-1",
        "audience": "aud-1",
        "auth_alg": "fido2-es256",
        "auth_pubkey": f2_pk,
        "channel_binding": _h32("au-loc-cb"),
        "expires_at": now_ac + 60,
        "firstupdate_txid": au_loc_fx["reg"]["txid"],
        "genesis": GENESIS_MAIN,
        "issued_at": now_ac,
        "name": au_loc_fx["owner"],
        "network": "main",
        "nonce": n_au_loc,
        "rp_id": "localhost",
        "service_id": "https://sub.localhost",
        "type": "seallink-auth-upgrade/1",
    }
    add(
        "d19-mc2-au-fido2-sub-localhost-refuse",
        ["SL-IDEN-010"],
        "auth_upgrade",
        {
            "upgrade": sl.sign_envelope(au_loc_p, [f2_sk], alg="fido2-es256", rp_id="localhost", origin="https://localhost"),
            "expected_service_id": "https://sub.localhost",
            "expected_provisional_auth_pubkey": f2_pk,
            "expected_provisional_auth_alg": "fido2-es256",
            "chain": au_loc_fx["chain"],
            "journal": {
                "journal_id": _h32("au-loc-j"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {n_au_loc: {"purpose": "auth-upgrade", "service_id": "https://sub.localhost", "issued_at": now_ac, "expires_at": now_ac + 60, "audience": "aud-1", "channel_binding": _h32("au-loc-cb")}},
            },
            "manifests": au_loc_fx["manifests"],
            "auth_proof": au_loc_fx["auth_proof"],
            "expected_audience": "aud-1",
            "expected_account_id": "acct-1",
            "expected_channel_binding": _h32("au-loc-cb"),
            "expected_provisional_rp_id": "localhost",
            "expected_rp_id": "localhost",
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "D24-FIX-13 (F-08): FIDO2 auth upgrade on https://sub.localhost with rp_id=localhost MUST fail closed WIRE_SIGNATURE without the local development flag.",
        module="webauthn-fido2",
    )

    # =========================================================================
    # SECTION 12: verify_owner_command (L4519, L4535, L4536 x2, L4550)
    # =========================================================================
    def _mk_oc_fx(label: str) -> dict[str, Any]:
        own_k, dev_k, seal_k = _kp(f"{label}-own"), _kp(f"{label}-dev"), _kp(f"{label}-seal")
        own_pol = {"kind": "key", "pk": own_k["comp"]}
        seal_pol = {"kind": "key", "pk": seal_k["comp"]}
        seal_txid = _h32(f"{label}-dseal")
        reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
        owner = f"id/{label}"
        head, proofs = rm.make_salted_device_set(
            owner,
            [{"alg": "bip340", "ceiling": 2, "key": dev_k["xonly"], "label": "dev1", "presence": "declared", "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0}}],
            salt_prefix=label,
        )
        man = {
            "network": "main",
            "owner": owner,
            "seq": 1,
            "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(head)}},
            "type": "seallink-manifest/1",
        }
        ch = _mk_chain(label, now=now_ac)
        ch["txs"][seal_txid] = {
            "confirmed_height": 750000,
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 10000}},
        }
        ch["names"][owner] = {
            "registration": reg,
            "updates": [_mk_upd(owner, "NAME_FIRSTUPDATE", reg["txid"], 0, 750000, own_pol, {"m": {"h": sl.content_addr(man), "s": 1}}, firstupdate_self_funded=True)],
        }
        cmd_p = {
            "arguments": {"scope": "all"},
            "command": "keyholder-halt",
            "exp": now_ac + 300,
            "genesis": GENESIS_MAIN,
            "iat": now_ac - 10,
            "level": 2,
            "network": "main",
            "nonce": _h32(f"{label}-nonce"),
            "owner": owner,
            "target_executor": "id/station-a",
            "type": "seallink-owner-command/1",
        }
        return {
            "owner": owner,
            "dev_k": dev_k,
            "trust_root_pin": {"name": owner, "owner_policy": own_pol, "registration": reg},
            "chain": ch,
            "man": man,
            "dev_proof": proofs[0],
            "cmd_p": cmd_p,
            "journal": {"journal_id": _h32(f"{label}-j"), "network": "main", "genesis": GENESIS_MAIN},
        }

    # L4519 (or->and): p["network"] = "regtest" != pinned "main", valid genesis & chain
    oc1 = _mk_oc_fx("oc-net")
    oc1["cmd_p"]["network"] = "regtest"
    add(
        "d19-mc2-oc-network-mismatch",
        ["SL-IDEN-011"],
        "owner_command",
        {
            "command": sl.sign_envelope(oc1["cmd_p"], [oc1["dev_k"]["sk"]]),
            "device_proof": oc1["dev_proof"],
            "is_foreign_service": False,
            "chain": oc1["chain"],
            "trust_root_pin": oc1["trust_root_pin"],
            "owner_manifest": oc1["man"],
            "journal": oc1["journal"],
            "expected_target_executor": "id/station-a",
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Owner command with mismatched network (valid chain & genesis) MUST refuse CHAIN_MISMATCH (kills L4519 or->and).",
    )

    # L4536 (admit_vr & wrong-code): p["iat"] < journal.recovery_boundary_header_time -> REFUSE INVOKE_REPLAY
    oc2 = _mk_oc_fx("oc-rec-lt")
    bnd_t = now_ac - 500
    oc2["cmd_p"]["iat"] = bnd_t - 1
    oc2["journal"]["initial_entries"] = [{
        "kind": "recovery",
        "body": {"fenced_at": bnd_t - 8000, "prev_write_token": 1, "new_write_token": 2, "boundary_height": 750000, "boundary_header_time": bnd_t},
    }]
    add(
        "d19-mc2-oc-recovery-boundary-lt-refuse",
        ["SL-IDEN-011", "SL-GRNT-003"],
        "owner_command",
        {
            "command": sl.sign_envelope(oc2["cmd_p"], [oc2["dev_k"]["sk"]]),
            "device_proof": oc2["dev_proof"],
            "is_foreign_service": False,
            "chain": oc2["chain"],
            "trust_root_pin": oc2["trust_root_pin"],
            "owner_manifest": oc2["man"],
            "journal": oc2["journal"],
            "expected_target_executor": "id/station-a",
        },
        "REFUSE",
        "INVOKE_REPLAY",
        "Owner command with iat < recovery_boundary_header_time MUST refuse INVOKE_REPLAY (kills L4536 admit_vr & wrong-code).",
    )

    # L4535 (< -> <=): p["iat"] == journal.recovery_boundary_header_time -> ADMIT
    oc3 = _mk_oc_fx("oc-rec-eq")
    oc3["cmd_p"]["iat"] = bnd_t
    oc3["journal"]["initial_entries"] = [{
        "kind": "recovery",
        "body": {"fenced_at": bnd_t - 8000, "prev_write_token": 1, "new_write_token": 2, "boundary_height": 750000, "boundary_header_time": bnd_t},
    }]
    add(
        "d19-mc2-oc-recovery-boundary-eq-admit",
        ["SL-IDEN-011", "SL-GRNT-003"],
        "owner_command",
        {
            "command": sl.sign_envelope(oc3["cmd_p"], [oc3["dev_k"]["sk"]]),
            "device_proof": oc3["dev_proof"],
            "is_foreign_service": False,
            "chain": oc3["chain"],
            "trust_root_pin": oc3["trust_root_pin"],
            "owner_manifest": oc3["man"],
            "journal": oc3["journal"],
            "expected_target_executor": "id/station-a",
        },
        "ADMIT",
        None,
        "Owner command with exact iat == recovery_boundary_header_time MUST ADMIT (kills L4535 <-<=).",
    )

    # L4550 (or->and): 1-of-2 SignatureSet (m==1, len(pks)==2) where sig_pks[0] IS the pinned device key!
    oc4 = _mk_oc_fx("oc-m1of2")
    extra_dev = next(
        k for i in range(100) for k in (_kp(f"oc-m1of2-extra-{i}"),) if k["xonly"] > oc4["dev_k"]["xonly"]
    )
    oc4_env = sl.sign_envelope(
        oc4["cmd_p"],
        [oc4["dev_k"]["sk"]],
        policy_pks=[oc4["dev_k"]["xonly"], extra_dev["xonly"]],
        m=1,
    )
    add(
        "d19-mc2-oc-multisig-1of2-refuse",
        ["SL-IDEN-011"],
        "owner_command",
        {
            "command": oc4_env,
            "device_proof": oc4["dev_proof"],
            "is_foreign_service": False,
            "chain": oc4["chain"],
            "trust_root_pin": oc4["trust_root_pin"],
            "owner_manifest": oc4["man"],
            "journal": oc4["journal"],
            "expected_target_executor": "id/station-a",
        },
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "Owner command signed with 1-of-2 threshold policy (m=1, len(pks)=2) MUST refuse DEVICE_UNAUTHORIZED (kills L4550 or->and).",
    )

    # =========================================================================
    # SECTION 13: _verify_guardian_incoming_assent (L4689, L4692, L4699)
    # =========================================================================
    # L4699 (<= -> <): issued_at == ref_time + lag_slack (7200s on main) -> slot 1 active!
    fx_ga1 = rm._base_origin_fixture()
    rm.normalize_chain_fixture(fx_ga1["chain"], strip_bare_opreturn=True, materialize_opreturn=False)
    g1_init_tx = _h32("og1-init-0x12")  # Wait: use exact txid from fixture!
    # Retrieve exact g1_init_txid from chain txs (spent_by_txid of os1-vac)
    os1_tx = fx_ga1["origin_bundle"]["origin"]["payload"]["guardian_policy"]["slots"][0]["vacant_utxo"]["txid"]
    g1_init_tx = fx_ga1["chain"]["txs"][os1_tx]["outputs"]["0"]["spent_by_txid"]
    ref_t_ga = int(fx_ga1["chain"]["txs"][g1_init_tx]["block_time"])
    ga1_p = copy.deepcopy(fx_ga1["origin_bundle"]["guardian_assents"][0]["payload"])
    ga1_p["issued_at"] = ref_t_ga + 7200
    ga1_p["expires_at"] = ref_t_ga + 7260
    fx_ga1["origin_bundle"]["guardian_assents"] = [sl.sign_envelope(ga1_p, [fx_ga1["_keys"]["g1_gr"]["sk"]])]
    add(
        "d19-mc2-ga-iat-eq-ref-plus-slack",
        ["SL-ORIG-007"],
        "origin_status",
        {
            "chain": fx_ga1["chain"],
            "origin_bundle": fx_ga1["origin_bundle"],
            "trusted_origin_issuer_pins": fx_ga1["trusted_origin_issuer_pins"],
            "expect_slot_states": {"1": "active"},
        },
        "ADMIT_WARD",
        None,
        "Guardian incoming assent with exact issued_at == ref_time + 7200s lag slack MUST activate slot 1 (kills L4699 <=-><).",
    )

    # L4689 (or->and): target_type != "seallink-guardian/1" while target_id == gid -> slot 1 contested_burned!
    fx_ga2 = rm._base_origin_fixture()
    ga2_p = copy.deepcopy(fx_ga2["origin_bundle"]["guardian_assents"][0]["payload"])
    ga2_p["target_type"] = "seallink-contract/1"
    fx_ga2["origin_bundle"]["guardian_assents"] = [sl.sign_envelope(ga2_p, [fx_ga2["_keys"]["g1_gr"]["sk"]])]
    add(
        "d19-mc2-ga-bad-target-type",
        ["SL-ORIG-007"],
        "origin_status",
        {
            "chain": fx_ga2["chain"],
            "origin_bundle": fx_ga2["origin_bundle"],
            "trusted_origin_issuer_pins": fx_ga2["trusted_origin_issuer_pins"],
            "expect_slot_states": {"1": "zero_authority"},
        },
        "ADMIT_WARD",
        None,
        "D20-FIX-04: Guardian incoming assent with wrong target_type (matching target_id) MUST reject assent into zero_authority (kills L4689 or->and).",
    )

    # L4692 (or->and): genesis != gp_rec["genesis"] while network == "main" -> slot 1 zero_authority!
    fx_ga3 = rm._base_origin_fixture()
    ga3_p = copy.deepcopy(fx_ga3["origin_bundle"]["guardian_assents"][0]["payload"])
    ga3_p["genesis"] = _h32("wrong-ga-genesis")
    fx_ga3["origin_bundle"]["guardian_assents"] = [sl.sign_envelope(ga3_p, [fx_ga3["_keys"]["g1_gr"]["sk"]])]
    add(
        "d19-mc2-ga-bad-genesis",
        ["SL-ORIG-007"],
        "origin_status",
        {
            "chain": fx_ga3["chain"],
            "origin_bundle": fx_ga3["origin_bundle"],
            "trusted_origin_issuer_pins": fx_ga3["trusted_origin_issuer_pins"],
            "expect_slot_states": {"1": "zero_authority"},
        },
        "ADMIT_WARD",
        None,
        "D20-FIX-04: Guardian incoming assent with wrong genesis (matching network) MUST reject assent into zero_authority (kills L4692 or->and).",
    )

    # =========================================================================
    # Wave 6 Final Closure Additions (C2: L2380, L2588, L2890, L3078, L3181, L3389, L3847, L4089, L4292)
    # =========================================================================
    # L2890 (REAL BUG REGRESSION): nostr.relays dict[pubkey -> list[RelayUri]] with loopback SSRF relay -> NAME_VALUE_INVALID!
    k_nr_s = _kp("nostr-ssrf-o")
    k_nr_np = _kp("nostr-ssrf-np")
    pol_nr_s = {"kind": "key", "pk": k_nr_s["comp"]}
    ch_nr_s = _mk_chain("nostr-ssrf")
    tx_nr_s = _h32("nostr-ssrf-u0")
    ch_nr_s["names"]["id/nostr-ssrf"] = {
        "registration": {"txid": tx_nr_s, "vout": 0},
        "updates": [
            _mk_upd(
                "id/nostr-ssrf",
                "NAME_FIRSTUPDATE",
                tx_nr_s,
                0,
                750000,
                pol_nr_s,
                {"nostr": {"names": {"_": k_nr_np["xonly"]}, "relays": {k_nr_np["xonly"]: ["wss://127.0.0.1/relay"]}}},
                firstupdate_self_funded=True,
            )
        ],
    }
    add(
        "d19-mc2-nostr-relays-ssrf-dict-refuse",
        ["SL-IDEN-002", "SL-WIRE-005"],
        "name_resolve",
        {"chain": ch_nr_s, "name": "id/nostr-ssrf"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "nostr.relays dict entry carrying loopback SSRF RelayUri MUST refuse NAME_VALUE_INVALID (kills L2890).",
    )

    # L3078 (<= -> <): unavailable update at confirmed_height == at_height with NO SLNK OP_RETURN -> NAME_HISTORY_UNAVAILABLE!
    k_ua = _kp("unavail-ath")
    pol_ua = {"kind": "key", "pk": k_ua["comp"]}
    ch_ua = _mk_chain("unavail-ath")
    ua_u0, ua_u1 = _h32("ua-u0"), _h32("ua-u1")
    ch_ua["names"]["id/ua-ath"] = {
        "registration": {"txid": ua_u0, "vout": 0},
        "updates": [
            _mk_upd("id/ua-ath", "NAME_FIRSTUPDATE", ua_u0, 0, 750000, pol_ua, {}, firstupdate_self_funded=True),
            _mk_upd(
                "id/ua-ath",
                "NAME_UPDATE",
                ua_u1,
                0,
                750002,
                pol_ua,
                {},
                prev_input={"txid": ua_u0, "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(pol_ua)}, "sighash_bytes": [1]},
            ),
        ],
    }
    add(
        "d19-mc2-resolve-name-unavail-at-exact-height",
        ["SL-LDGR-007"],
        "name_resolve",
        {"at_height": 750002, "chain": ch_ua, "name": "id/ua-ath", "require_writer": False},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "Unavailable name update at exact confirmed_height == at_height MUST refuse NAME_HISTORY_UNAVAILABLE (kills L3078 <= -> <).",
    )

    # L3181 (refusal-return & wrong-code): resolve_role_policy with recent_block_height and future unsupported_script update -> CHAIN_SCRIPT_UNSUPPORTED!
    k_ru_o, k_ru_g = _kp("ru-o"), _kp("ru-g")
    pol_ru_o = {"kind": "key", "pk": k_ru_o["comp"]}
    ch_ru = _mk_chain("ru-unsup")
    ru_u0, ru_u1 = _h32("ru-u0"), _h32("ru-u1")
    ch_ru["names"]["id/ru-unsup"] = {
        "registration": {"txid": ru_u0, "vout": 0},
        "updates": [
            _mk_upd("id/ru-unsup", "NAME_FIRSTUPDATE", ru_u0, 0, 750000, pol_ru_o, {"link": {"grant": k_ru_g["xonly"]}}, firstupdate_self_funded=True),
            {
                "block_hash": _h32("ru-bh2"),
                "block_time": int(ch_ru["now"]),
                "confirmed_height": 750002,
                "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex("5120" + k_ru_o["xonly"]), name=b"id/ru-unsup", value=sl.jcs_encode({"link": {"grant": k_ru_g["xonly"]}})).hex(),
                "owner_policy": {"kind": "unsupported_script", "spk_hex": "5120" + k_ru_o["xonly"]},
                "prev_input": {"sighash_bytes": [1], "txid": ru_u0, "vout": 0, "witness_policy": pol_ru_o},
                "txid": ru_u1,
                "vout": 0,
            },
        ],
    }
    ch_ru["blocks"][_h32("ru-bh2")] = 750002
    add(
        "d19-mc2-resolve-role-future-unsup-script-refuse",
        ["SL-LDGR-005", "SL-IDEN-004"],
        "name_resolve",
        {"at_height": 750000, "chain": ch_ru, "check_role": "grant", "name": "id/ru-unsup", "recent_block_height": 750000},
        "REFUSE",
        "NAME_OWNER_MISMATCH",
        "D20-DEC-5 / D20-FIX-09: resolve_role_policy scanning future update transferred to an unsupported_script owner MUST treat it as owner change (NAME_OWNER_MISMATCH).",
    )

    # L3847 (and->or): set_entry set_kind="auth" with alg="ed25519" whose 32B pubkey hex collides with link.grant x-only pubkey -> ADMIT!
    dual_pk_hex: str | None = None
    for _di in range(64):
        _cand_sk = sl.deterministic_privkey(f"d19-mc2-dual-ed-xonly:{_di}")
        _cand_ed = sl.ed25519_pubkey(_cand_sk)
        if sl.is_valid_xonly_pubkey(_cand_ed):
            dual_pk_hex = _cand_ed
            break
    assert dual_pk_hex is not None
    k_se_o = _kp("se-ed-own")
    pol_se_o = {"kind": "key", "pk": k_se_o["comp"]}
    ch_se = _mk_chain("se-ed-ov")
    se_reg_tx = _h32("se-ed-reg")
    se_seal_tx = _h32("se-ed-seal")
    se_f_tx = _h32("se-ed-fund")
    ch_se["blocks"][_h32("se-ed-bh0")] = 749990
    ch_se["txs"][se_f_tx] = {"block_hash": _h32("se-ed-bh0"), "confirmed_height": 749990, "inputs": [rm.make_policy_input(_h32("se-ed-src"), 0, pol_se_o)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_se_o), "value_sat": 10000}}}
    ch_se["txs"][se_seal_tx] = {"block_hash": _h32("se-ed-bh0"), "confirmed_height": 749990, "inputs": [rm.make_policy_input(se_f_tx, 0, pol_se_o)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_se_o), "value_sat": 546}}}
    auth_ent_ed = {"alg": "ed25519", "key": dual_pk_hex, "label": "ed-dev", "seal": {"script_policy": pol_se_o, "txid": se_seal_tx, "vout": 0}}
    auth_head_ed, auth_proofs_ed = rm.make_salted_auth_set("id/se-ed", [auth_ent_ed], salt_prefix="se-ed")
    man_se_ed = rm.bind_sets_manifest(
        ch_se,
        "id/se-ed",
        pol_se_o,
        {"txid": se_reg_tx, "vout": 0},
        auth_head=auth_head_ed,
        extra_link={"grant": dual_pk_hex},
    )
    add(
        "d19-mc2-set-entry-auth-ed25519-overlap-admit",
        ["SL-IDEN-003"],
        "set_entry",
        {
            "chain": ch_se,
            "entry_proof": auth_proofs_ed[0],
            "owner_manifest": man_se_ed,
            "owner_name": "id/se-ed",
            "set_kind": "auth",
        },
        "ADMIT",
        None,
        "Auth set entry with alg='ed25519' is exempt from BIP-340 x-only link.grant overlap rejection and ADMITS (kills L3847 and->or).",
    )

    # L4089 & L4292 (journal=None -> JOURNAL_LOST in verify_auth_challenge & verify_auth_upgrade)
    add(
        "d19-mc2-auth-challenge-journal-none-refuse",
        ["SL-IDEN-010", "SL-GRNT-008"],
        "auth_challenge",
        {
            "chain": ch_ac,
            "challenge": sl.sign_envelope({**ac_net_p, "network": "main", "nonce": _h32("ac-jn-n")}, [ac_k["sk"]]),
            "expected_audience": "aud-1",
            "expected_channel_binding": _h32("ac-net-cb"),
            "journal": None,
            "service_id": "https://app.example.org",
        },
        "REFUSE",
        "JOURNAL_LOST",
        "verify_auth_challenge with journal=None MUST refuse JOURNAL_LOST (kills L4089 refusal-return & wrong-code).",
    )
    add(
        "d19-mc2-auth-upgrade-journal-none-refuse",
        ["SL-IDEN-010", "SL-GRNT-008"],
        "auth_upgrade",
        {
            "auth_proof": au_net_fx["auth_proof"],
            "chain": au_net_fx["chain"],
            "expected_provisional_auth_alg": "bip340",
            "expected_provisional_auth_pubkey": au_net_k["xonly"],
            "expected_service_id": "https://app.example.org",
            "journal": None,
            "manifests": au_net_fx["manifests"],
            "upgrade": sl.sign_envelope({**au_net_p, "network": "main", "nonce": _h32("au-jn-n")}, [au_net_k["sk"]]),
        },
        "REFUSE",
        "JOURNAL_LOST",
        "verify_auth_upgrade with journal=None MUST refuse JOURNAL_LOST (kills L4292 refusal-return & wrong-code).",
    )

    # L3389 (or->and): 0x0b break with h_c > inclusion_height (and h_c >= reg_h) MUST be ignored so valid credential ADMITS!
    k_hc_o, k_hc_cr, k_hc_s = _kp("hc-iss-o"), _kp("hc-iss-cr"), _kp("hc-sub")
    pol_hc_o = {"kind": "key", "pk": k_hc_o["comp"]}
    ch_hc = _mk_chain("hc-gt-inc", tip_h=750050, now=1795220050)
    hc_u0, hc_brk_tx, hc_anc_tx, hc_f_tx = _h32("hc-u0"), _h32("hc-brk-tx"), _h32("hc-anc-tx"), _h32("hc-f-tx")
    hc_bh0, hc_bh1, hc_bha = _h32("hc-bh0"), _h32("hc-bh1"), _h32("hc-bha")
    ch_hc["blocks"][hc_bh0] = 750000
    ch_hc["blocks"][hc_bh1] = 750010
    ch_hc["blocks"][hc_bha] = 750020
    hc_brk_c = sl.signing_digest(
        {
            "compromised_policy": {"m": 1, "pks": [k_hc_cr["xonly"]]},
            "genesis": GENESIS_MAIN,
            "h_c": 750015,
            "issuer": {"name": "id/hc-iss", "registration": {"txid": hc_u0, "vout": 0}},
            "name_input": {"txid": hc_u0, "vout": 0},
            "role": "cred",
            "type": "seallink-credential-break/1",
        }
    ).hex()
    ch_hc["names"]["id/hc-iss"] = {
        "registration": {"txid": hc_u0, "vout": 0},
        "updates": [
            _mk_upd("id/hc-iss", "NAME_FIRSTUPDATE", hc_u0, 0, 750000, pol_hc_o, {"link": {"cred": k_hc_cr["xonly"]}}, block_hash=hc_bh0, firstupdate_self_funded=True),
            {
                "block_hash": hc_bh1,
                "block_time": 1795220010,
                "confirmed_height": 750010,
                "op": "NAME_UPDATE",
                "opreturn_hex": sl.encode_opreturn(0x0B, hc_brk_c, h_c=750015).hex(),
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(pol_hc_o)[0], name=b"id/hc-iss", value=sl.jcs_encode({"link": {"cred": k_hc_cr["xonly"]}})).hex(),
                "owner_policy": pol_hc_o,
                "prev_input": {"sighash_bytes": [1], "txid": hc_u0, "vout": 0, "witness_policy": pol_hc_o},
                "txid": hc_brk_tx,
                "vout": 0,
            },
        ],
    }
    cred_hc = sl.sign_envelope(
        {
            "claims": {"degree": "BS"},
            "credential_kind": "education/diploma",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220005,
            "issuer": {"name": "id/hc-iss", "owner_policy": pol_hc_o, "registration": {"txid": hc_u0, "vout": 0}, "role_policy": {"m": 1, "pks": [k_hc_cr["xonly"]]}},
            "lifecycle": "eternal",
            "network": "main",
            "not_before_height": 750000,
            "subject": {"key": k_hc_s["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [k_hc_cr["sk"]],
    )
    ch_hc["txs"][hc_f_tx] = {"block_hash": hc_bh0, "confirmed_height": 750000, "inputs": [rm.make_policy_input(_h32("hc-src"), 0, pol_hc_o)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_hc_o), "value_sat": 10000}}}
    ch_hc["txs"][hc_anc_tx] = {
        "block_hash": hc_bha,
        "confirmed_height": 750020,
        "inputs": [rm.make_policy_input(hc_f_tx, 0, pol_hc_o)],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_hc)).hex(),
        "outputs": {},
    }
    add(
        "d19-mc2-policy-compromised-hc-gt-inc-refuse",
        ["SL-CONT-009"],
        "credential",
        {"anchor_txid": hc_anc_tx, "chain": ch_hc, "credential": cred_hc},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "0x0b break with h_c > inclusion_height (while h_c >= reg_h) MUST refuse CHAIN_FRAME_INVALID in resolve_name.",
    )

    # L2380 (_is_der_sighash_all non-even hex) & L2588 (_extract_single_use_branch bad witness len 2)
    k_su_g, k_su_i = _kp("su-w-g"), _kp("su-w-i")
    su_pol_w = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": k_su_g["comp"], "issuer": k_su_i["comp"]}}
    su_spk_w, su_ws_w = sl.compile_script_policy(su_pol_w)
    assert su_ws_w is not None
    for cid_sw, bad_wit, exp_c_sw, note_sw in [
        ("wit-len-2", [VALID_DER_SIG, su_ws_w.hex()], "SEAL_UNAVAILABLE", "2-element witness on single_use_1_of_2 spend fails _extract_single_use_branch (kills L2588)."),
    ]:
        ch_sw = _mk_chain(f"su-{cid_sw}")
        sw_stx, sw_utx, sw_ftx = _h32(f"sw-s-{cid_sw}"), _h32(f"sw-u-{cid_sw}"), _h32(f"sw-f-{cid_sw}")
        sw_bh = _h32(f"sw-bh-{cid_sw}")
        ch_sw["blocks"][sw_bh] = 750000
        ch_sw["txs"][sw_ftx] = {"block_hash": sw_bh, "confirmed_height": 750000, "inputs": [rm.make_policy_input(_h32(f"sw-src-{cid_sw}"), 0, {"kind": "key", "pk": k_su_i["comp"]})], "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_su_i["comp"]}), "value_sat": 10000}}}
        ch_sw["txs"][sw_stx] = {"block_hash": sw_bh, "confirmed_height": 750000, "inputs": [rm.make_policy_input(sw_ftx, 0, {"kind": "key", "pk": k_su_i["comp"]})], "outputs": {"0": {"script_pubkey_hex": su_spk_w.hex(), "spent_by_txid": sw_utx, "value_sat": 546}}}
        ch_sw["txs"][sw_utx] = {
            "block_hash": sw_bh,
            "confirmed_height": 750000,
            "inputs": [{"prev_txid": sw_stx, "prev_vout": 0, "prevout_script_pubkey_hex": su_spk_w.hex(), "script_sig_hex": "", "witness": bad_wit}],
            "opreturn_hex": sl.encode_opreturn(0x11, _h32(f"sw-inv-{cid_sw}")).hex(),
            "outputs": {},
        }
        add(
            f"d19-mc2-su-{cid_sw}",
            ["SL-LDGR-005", "SL-GRNT-003"],
            "single_use_seal",
            {
                "_preserve_bad_witness_txids": [sw_utx],
                "chain": ch_sw,
                "invocation_content_addr": _h32(f"sw-inv-{cid_sw}"),
                "required_depth": 1,
                "seal": {"script_policy": su_pol_w, "txid": sw_stx, "vout": 0},
                "use_txid": sw_utx,
            },
            "REFUSE",
            exp_c_sw,
            note_sw,
        )

    # L3076 (resolve_name boundary <= -> <): update with unavailable authorship & no SLNK at exact uh_conf == at_height (followed by clean u2 at same height) refuses NAME_HISTORY_UNAVAILABLE!
    ch_3076 = _mk_chain("l3076-exact")
    k_3076 = _kp("l3076-o")
    p_3076 = {"kind": "key", "pk": k_3076["comp"]}
    u0_3076, u1_3076, u2_3076 = _h32("l3076-u0"), _h32("l3076-u1"), _h32("l3076-u2")
    bh0_3076, bh1_3076 = _h32("l3076-bh0"), _h32("l3076-bh1")
    ch_3076["blocks"][bh0_3076] = 749050
    ch_3076["blocks"][bh1_3076] = 749060
    ch_3076["names"]["id/l3076"] = {
        "registration": {"txid": u0_3076, "vout": 0},
        "updates": [
            _mk_upd("id/l3076", "NAME_FIRSTUPDATE", u0_3076, 0, 749050, p_3076, {}, block_hash=bh0_3076, firstupdate_self_funded=True),
            {
                "block_hash": bh1_3076,
                "block_time": 1795220000,
                "confirmed_height": 749060,
                "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(p_3076)[0], name=b"id/l3076", value=b"{}").hex(),
                "owner_policy": p_3076,
                "prev_input": {"sighash_bytes": [1], "txid": u0_3076, "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": "0014" + "11" * 20}},
                "txid": u1_3076,
                "vout": 0,
            },
            {
                "block_hash": bh1_3076,
                "block_time": 1795220000,
                "confirmed_height": 749060,
                "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(p_3076)[0], name=b"id/l3076", value=b"{}").hex(),
                "owner_policy": p_3076,
                "prev_input": {"sighash_bytes": [1], "txid": u1_3076, "vout": 0, "witness_policy": p_3076},
                "txid": u2_3076,
                "vout": 0,
            },
        ],
    }
    add(
        "d19-mc2-resolve-name-unavail-at-exact-height-refuse",
        ["SL-LDGR-007"],
        "name_resolve",
        {
            "at_height": 749060,
            "chain": ch_3076,
            "name": "id/l3076",
            "require_history": True,
            "require_writer": False,
        },
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "Name update with unavailable authorship and no SLNK frame at exact uh_conf == at_height refuses NAME_HISTORY_UNAVAILABLE (kills L3076 <=-><).",
    )
