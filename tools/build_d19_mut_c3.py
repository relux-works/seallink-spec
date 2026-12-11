#!/usr/bin/env python3
"""Targeted conformance vectors killing surviving verifier mutation sites in cluster c3 (Section 08)."""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
DER_SIG_ALL = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-mc3:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc3:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _name_upd(
    name: str,
    pol: dict[str, Any],
    val_obj: dict[str, Any] | None,
    *,
    txid: str,
    height: int,
    prev_txid: str,
    prev_pol: dict[str, Any],
    prev_vout: int = 0,
    sighash: list[int] | None = None,
    opreturn_hex: str | None = None,
    vout: int = 0,
    version: int | None = None,
    block_time: int | None = None,
    op: str = "NAME_UPDATE",
) -> dict[str, Any]:
    raw_val = b"{}" if val_obj is None else sl.jcs_encode(val_obj)
    spk_b = bytes.fromhex(_spk_hex(pol))
    out_hex = sl.encode_name_output("NAME_UPDATE", spk_b, name=name.encode("utf-8"), value=raw_val).hex()
    rec: dict[str, Any] = {
        "confirmed_height": height,
        "op": op,
        "output_script_hex": out_hex,
        "owner_policy": copy.deepcopy(pol),
        "prev_input": {
            "sighash_bytes": [0x01] if sighash is None else list(sighash),
            "txid": prev_txid,
            "vout": prev_vout,
            "witness_policy": copy.deepcopy(prev_pol),
        },
        "txid": txid,
        "vout": vout,
    }
    if opreturn_hex is not None:
        rec["opreturn_hex"] = opreturn_hex
    if version is not None:
        rec["version"] = version
    if block_time is not None:
        rec["block_time"] = block_time
    return rec


def _fwd_0x15(tag: str) -> str:
    return (bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 0x22, 0x01]) + bytes.fromhex(_h32(f"fwd15-{tag}")) + bytes([0x00])).hex()


def _add_cap_to_ward(
    of: dict[str, Any],
    label: str,
    subj_pol: dict[str, Any],
    *,
    h_cap: int = 750002,
    omit_majority: bool = True,
) -> str:
    """Spend status_seal on base ward origin fixture with a valid seallink-capacity/1."""
    op_p = of["origin_bundle"]["origin"]["payload"]
    st_pol = op_p["status_seal"]["script_policy"]
    st_tx = op_p["status_seal"]["txid"]
    cap_env = sl.sign_envelope(
        {
            "basis_sha256": _h32(f"cap-basis-{label}"),
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "issuer": op_p["issuer"],
            "network": "main",
            "next_status_policy": st_pol,
            "next_status_vout": 0,
            "origin_id": of["_origin_id"],
            "status_prev_outpoint": {"txid": st_tx, "vout": 0},
            "subject_new_owner_policy": subj_pol,
            "type": "seallink-capacity/1",
        },
        [of["_keys"]["reg_cred"]["sk"]],
    )
    cap_tx = _h32(f"cap-tx-{label}")
    of["chain"]["txs"][st_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
    of["chain"]["txs"][cap_tx] = {
        "confirmed_height": h_cap,
        "inputs": [rm.make_policy_input(st_tx, 0, st_pol)],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(st_pol)}},
    }
    of["origin_bundle"]["capacity_record"] = cap_env
    if omit_majority:
        of["origin_bundle"].pop("opened_majority_unix", None)
        of["origin_bundle"].pop("majority_salt_hex", None)
        of["chain"].pop("credible_utc_interval", None)
    return cap_tx


def _attach_0x0c_recovery(
    of: dict[str, Any],
    label: str,
    *,
    rec_name: str,
    rec_pol: dict[str, Any],
    h_r: int,
    h_fu: int,
    h_self: int | None = None,
    self_sighash: list[int] | None = None,
    seq: int = 2,
    supersedes_id: str | None = None,
    prev_rec_tx: str | None = None,
    prev_rec_vout: int = 0,
    next_rec_vout: int = 0,
    create_name: bool = True,
    add_to_bundle: bool = True,
    rec_pol_override: dict[str, Any] | None = None,
    cand_overrides: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str, str]:
    """Attach a 0x0c recovery spend and optional candidate name history onto an origin fixture."""
    op_p = of["origin_bundle"]["origin"]["payload"]
    oid = of.get("_origin_id") or of.get("_oid")
    assert isinstance(oid, str)
    rseal_pol = of["_rec_pol"]
    rseal_tx = prev_rec_tx or op_p["name_recovery"]["recovery_seal"]["txid"]
    b1_id = supersedes_id or sl.object_id(of["origin_bundle"]["name_binding"])
    rec_reg = {"txid": _h32(f"rec-reg-{label}"), "vout": 0}
    cand: dict[str, Any] = {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": rec_name,
        "network": "main",
        "next_recovery_policy": rec_pol_override if rec_pol_override is not None else rseal_pol,
        "next_recovery_vout": next_rec_vout,
        "origin_id": oid,
        "owner_policy": rec_pol,
        "registration": rec_reg,
        "seq": seq,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    if cand_overrides:
        cand.update(cand_overrides)
    cand_id = sl.object_id(cand)
    tx_0c = _h32(f"rec-0c-tx-{label}")
    of["chain"]["txs"][rseal_tx]["outputs"][str(prev_rec_vout)]["spent_by_txid"] = tx_0c
    of["chain"]["txs"][tx_0c] = {
        "confirmed_height": h_r,
        "inputs": [rm.make_policy_input(rseal_tx, prev_rec_vout, rseal_pol)],
        "opreturn_hex": rm.encode_0c(cand).hex(),
        "outputs": {str(next_rec_vout): {"script_pubkey_hex": _spk_hex(rseal_pol)}},
    }
    if create_name:
        spk_b = bytes.fromhex(_spk_hex(rec_pol))
        val_b = sl.jcs_encode({"link": {"origin": oid}})
        upds: list[dict[str, Any]] = [
            {
                "confirmed_height": h_fu,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_b, name=rec_name.encode("utf-8"), rand=b"\x03" * 20, value=val_b).hex(),
                "owner_policy": rec_pol,
                "txid": rec_reg["txid"],
                "vout": 0,
            }
        ]
        if h_self is not None:
            upds.append(
                _name_upd(
                    rec_name,
                    rec_pol,
                    {"link": {"origin": oid}},
                    txid=_h32(f"rec-self-{label}"),
                    height=h_self,
                    prev_txid=rec_reg["txid"],
                    prev_pol=rec_pol,
                    sighash=self_sighash,
                )
            )
        of["chain"]["names"][rec_name] = {"registration": rec_reg, "updates": upds}
    if add_to_bundle:
        of["origin_bundle"].setdefault("recovery_bindings", []).append(cand)
    return cand, cand_id, tx_0c


def _build_0x0d_slot1_fixture(
    label: str,
    *,
    disposer_spec: Any | None = None,
    with_0x0e: bool = False,
    h_0d: int = 749020,
    h_0e: int = 749170,
    delay_blocks: int = 144,
    sequence_0e: int | None = 144,
    wit_0e: list[str] | None = None,
    extra_0e_inputs_before: list[dict[str, Any]] | None = None,
    omit_pop_in_0e: bool = False,
    action_0e_commitment: str | None = None,
) -> dict[str, Any]:
    """Build a clean ward origin fixture whose slot 1 uses Stage-1 0x0d appointment and optional Stage-2 0x0e."""
    of = rm._base_origin_fixture()
    op_p = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
    reg_cred_sk = of["_keys"]["reg_cred"]["sk"]
    disp_k = of["_keys"]["disp"]
    arb_k = of["_keys"]["arb"]
    g1_gr_sk = of["_keys"]["g1_gr"]["sk"]
    chal_k = _kp(f"0d-chal-{label}")
    g1_seal_k = _kp(f"0d-g1seal-{label}")
    disp_use = disposer_spec if disposer_spec is not None else disp_k["comp"]
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp_use, arb_k["comp"])}
    op_p["guardian_policy"]["disposer_pk"] = disp_use
    op_p["guardian_policy"]["challenger_pk"] = chal_k["comp"]
    op_p["guardian_policy"]["appointment_delay_blocks"] = delay_blocks
    op_p["guardian_policy"]["roster_seal"]["script_policy"] = vac_pol
    origin_env = sl.sign_envelope(op_p, [reg_cred_sk])
    oid = sl.object_id(op_p)

    # Re-anchor origin, initial binding, and ward name for updated oid
    b1 = copy.deepcopy(of["origin_bundle"]["name_binding"])
    b1["origin_id"] = oid
    b1_id = sl.object_id(b1)
    of["origin_bundle"]["origin"] = origin_env
    of["origin_bundle"]["name_binding"] = b1
    of["_origin_id"] = oid

    otx = of["origin_bundle"]["origin_anchor_txid"]
    btx = of["origin_bundle"]["name_binding_txid"]
    of["chain"]["txs"][otx]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex()
    of["chain"]["txs"][otx]["outputs"] = {}
    of["chain"]["txs"][btx]["opreturn_hex"] = rm.encode_0c(b1).hex()
    of["chain"]["txs"][btx]["outputs"] = {}
    of["chain"]["names"]["id/child-leo"] = sv.make_name_history(
        "id/child-leo", b1["registration"], b1["owner_policy"], {"link": {"origin": oid}},
        first_height=749005, update_height=749015, firstupdate_self_funded=True,
    )

    # Update roster_seal and vacant_utxos to vac_pol
    for tx_k in (rm._h32("oroster-tx"), rm._h32("os1-vac"), rm._h32("os2-vac")):
        of["chain"]["txs"][tx_k]["outputs"]["0"]["script_pubkey_hex"] = _spk_hex(vac_pol)

    g1_pin = of["origin_bundle"]["initial_guardian_disclosures"]["1"]["name_pin"]
    pend_pol = {
        "delay_blocks": delay_blocks,
        "keys": {"challenger": chal_k["comp"], "disposer": disp_use, "guardian": g1_seal_k["comp"]},
        "kind": "branch",
        "template": "guardian_slot_pending",
    }
    # The signed active policy always carries a single disposer key. An institutional
    # pending disposer cannot be carried into this policy, which invalidates the slot.
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp_k["comp"], g1_seal_k["comp"])}
    g0d_p = {
        "activation_mode": "appointed",
        "active_policy": act_pol,
        "effective_delay_blocks": delay_blocks,
        "genesis": GENESIS_MAIN,
        "guardian": g1_pin,
        "issuer": op_p["issuer"],
        "network": "main",
        "origin_id": oid,
        "pending_policy": pend_pol,
        "pending_vout": 1,
        "prev_outpoint": {"txid": rm._h32("os1-vac"), "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g0d_env = sl.sign_envelope(g0d_p, [reg_cred_sk])
    gid = sl.object_id(g0d_p)
    g0d_assent = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32(f"0d-as-n-{label}"),
            "party_id": "slot-1",
            "party_name": g1_pin["name"],
            "party_role": "guardian",
            "target_id": gid,
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g1_gr_sk],
    )
    tx_0d = _h32(f"tx-0d-{label}")
    # Remove old g1_init_txid from base fixture
    old_g1_tx = rm._h32("og1-init-0x12")
    of["chain"]["txs"].pop(old_g1_tx, None)
    of["chain"]["txs"][rm._h32("os1-vac")]["outputs"]["0"]["spent_by_txid"] = tx_0d
    of["chain"]["txs"][tx_0d] = {
        "confirmed_height": h_0d,
        "inputs": [rm.make_policy_input(rm._h32("os1-vac"), 0, vac_pol)],
        "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(g0d_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(pend_pol)}},
    }
    of["origin_bundle"]["guardian_records"] = [g0d_env]
    of["origin_bundle"]["guardian_assents"] = [g0d_assent]

    _, pend_ws = sl.compile_script_policy(pend_pol)
    assert pend_ws is not None
    tx_0e = _h32(f"tx-0e-{label}")
    if with_0x0e:
        of["chain"]["txs"][tx_0d]["outputs"]["1"]["spent_by_txid"] = tx_0e
        inps_0e: list[dict[str, Any]] = list(extra_0e_inputs_before or [])
        if not omit_pop_in_0e:
            pop_inp: dict[str, Any] = {
                "prev_txid": tx_0d,
                "prev_vout": 1,
                "script_sig_hex": "",
                "witness": wit_0e if wit_0e is not None else [DER_SIG_ALL, "", "", pend_ws.hex()],
            }
            if sequence_0e is not None:
                pop_inp["sequence"] = sequence_0e
            inps_0e.append(pop_inp)
        comm_0e = action_0e_commitment if action_0e_commitment is not None else gid
        of["chain"]["txs"][tx_0e] = {
            "confirmed_height": h_0e,
            "inputs": inps_0e,
            "opreturn_hex": sl.encode_opreturn(0x0E, comm_0e).hex(),
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_pol)}},
            "version": 2,
        }
    return {
        "of": of,
        "vac_pol": vac_pol,
        "pend_pol": pend_pol,
        "pend_ws": pend_ws,
        "act_pol": act_pol,
        "g0d_p": g0d_p,
        "g0d_env": g0d_env,
        "g0d_assent": g0d_assent,
        "gid": gid,
        "tx_0d": tx_0d,
        "tx_0e": tx_0e,
        "chal_k": chal_k,
        "g1_seal_k": g1_seal_k,
    }


def add_cases(add: Callable[..., None]) -> None:
    """Register all c3 mutation-killing conformance cases."""

    # =========================================================================
    # SECTION 1: _check_emancipation_handover (#22-28, #125-128)
    # =========================================================================
    # 1.1 #22 (L4850 and->or): Case 1 0x0c recovery with b_spk != init_spk but b_pks in forbidden_pks, then rotated to clean key
    of_22 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_22["chain"], height=750300)
    k_fresh_22 = {"kind": "key", "pk": _kp("em22-fresh")["comp"]}
    # Use a single key from ward's 2-of-3 init_pol (g1_own) so b_spk != init_spk AND b_pks subset of forbidden_pks!
    k_forb_22 = of_22["origin_bundle"]["initial_guardian_disclosures"]["1"]["name_pin"]["owner_policy"]
    _add_cap_to_ward(of_22, "em22", {"kind": "key", "pk": _kp("em22-unused")["comp"]}, h_cap=750002)
    _, _, _ = _attach_0x0c_recovery(of_22, "em22", rec_name="id/leo-rec-22", rec_pol=k_forb_22, h_r=750010, h_fu=750005, h_self=750008)
    # Rotate B_rec from k_forb_22 -> k_fresh_22 so latest_spk passes L4825 while b_pks fails L4850!
    u_r22_prev = of_22["chain"]["names"]["id/leo-rec-22"]["updates"][-1]
    of_22["chain"]["names"]["id/leo-rec-22"]["updates"].append(
        _name_upd("id/leo-rec-22", k_fresh_22, {"link": {"origin": of_22["_origin_id"]}}, txid=_h32("em22-rot"), height=750160, prev_txid=u_r22_prev["txid"], prev_pol=k_forb_22)
    )
    add(
        "d19-mc3-em-case1-forbidden-b-pks-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_22["chain"], "origin_bundle": of_22["origin_bundle"], "trusted_origin_issuer_pins": of_22["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 1 post-capacity 0x0c recovery reusing a pre-trigger pubkey in b_pks (despite b_spk != init_spk and later rotation) MUST NOT emancipate.",
    )

    # 1.2 #23 (L4853 or->and): Case 1 0x0c recovery with non-owner-authored self-update (sighash [0x02])
    of_23 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_23["chain"], height=750300)
    k_fresh_23 = {"kind": "key", "pk": _kp("em23-fresh")["comp"]}
    _add_cap_to_ward(of_23, "em23", {"kind": "key", "pk": _kp("em23-unused")["comp"]}, h_cap=750002)
    _attach_0x0c_recovery(of_23, "em23", rec_name="id/leo-rec-23", rec_pol=k_fresh_23, h_r=750010, h_fu=750005, h_self=750160, self_sighash=[0x02])
    add(
        "d19-mc3-em-case1-non-owner-self-update-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_23["chain"], "origin_bundle": of_23["origin_bundle"], "trusted_origin_issuer_pins": of_23["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 1 post-capacity 0x0c recovery whose only self-update is non-SIGHASH_ALL (status=ok, owner_authored=False) MUST NOT emancipate.",
    )

    # 1.3 #24 (L4863 or->and): Case 1 0x0c recovery with valid self-update followed at h_promo by broken-custody transfer
    of_24 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_24["chain"], height=750300)
    k_f24a = {"kind": "key", "pk": _kp("em24-a")["comp"]}
    k_f24b = {"kind": "key", "pk": _kp("em24-b")["comp"]}
    _add_cap_to_ward(of_24, "em24", {"kind": "key", "pk": _kp("em24-unused")["comp"]}, h_cap=750002)
    _attach_0x0c_recovery(of_24, "em24", rec_name="id/leo-rec-24", rec_pol=k_f24a, h_r=750010, h_fu=750005, h_self=750154)
    u_r24_prev = of_24["chain"]["names"]["id/leo-rec-24"]["updates"][-1]
    # Put broken-custody transfer at EXACT h_promo=750154 so automaton never sees [0,1] alone!
    of_24["chain"]["names"]["id/leo-rec-24"]["updates"].append(
        _name_upd("id/leo-rec-24", k_f24b, {"link": {"origin": of_24["_origin_id"]}}, txid=_h32("em24-brk"), height=750154, prev_txid=u_r24_prev["txid"], prev_pol=k_f24a, sighash=[0x02])
    )
    add(
        "d19-mc3-em-case1-tail-custody-broken-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_24["chain"], "origin_bundle": of_24["origin_bundle"], "trusted_origin_issuer_pins": of_24["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 1 post-capacity 0x0c recovery with custody_broken tail update at h_promo MUST NOT emancipate.",
    )

    # 1.4 #25 (L4874 and->or): Case 2 capacity/1 targeting a pre-trigger key (target_spk != init_spk, disjoint from prev, in forbidden_pks), then rotated to clean key
    of_25 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_25["chain"], height=750100)
    init_pol_25 = of_25["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_pre_25 = {"kind": "key", "pk": _kp("em25-pre")["comp"]}
    k_clean_25 = {"kind": "key", "pk": _kp("em25-clean")["comp"]}
    val_leo_25 = {"link": {"origin": of_25["_origin_id"]}}
    leo_u25 = of_25["chain"]["names"]["id/child-leo"]["updates"]
    # Pre-trigger rotation init -> k_pre -> init so k_pre enters pre_trigger_pks while updates[idx-1] is init_pol!
    leo_u25.append(_name_upd("id/child-leo", k_pre_25, val_leo_25, txid=_h32("em25-p1"), height=749100, prev_txid=leo_u25[-1]["txid"], prev_pol=init_pol_25))
    leo_u25.append(_name_upd("id/child-leo", init_pol_25, val_leo_25, txid=_h32("em25-p2"), height=749120, prev_txid=leo_u25[-1]["txid"], prev_pol=k_pre_25))
    _add_cap_to_ward(of_25, "em25", k_pre_25, h_cap=750002)
    leo_u25.append(_name_upd("id/child-leo", k_pre_25, val_leo_25, txid=_h32("em25-ho1"), height=750004, prev_txid=leo_u25[-1]["txid"], prev_pol=init_pol_25))
    leo_u25.append(_name_upd("id/child-leo", k_pre_25, val_leo_25, txid=_h32("em25-ho2"), height=750005, prev_txid=leo_u25[-1]["txid"], prev_pol=k_pre_25))
    leo_u25.append(_name_upd("id/child-leo", k_clean_25, val_leo_25, txid=_h32("em25-ho3"), height=750006, prev_txid=leo_u25[-1]["txid"], prev_pol=k_pre_25))
    leo_u25.append(_name_upd("id/child-leo", k_clean_25, val_leo_25, txid=_h32("em25-ho4"), height=750007, prev_txid=leo_u25[-1]["txid"], prev_pol=k_clean_25))
    add(
        "d19-mc3-em-case2-forbidden-target-pks-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_25["chain"], "origin_bundle": of_25["origin_bundle"], "trusted_origin_issuer_pins": of_25["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 2 capacity/1 whose subject_new_owner_policy reuses a pre-trigger key MUST NOT emancipate even after subsequent clean rotation.",
    )

    # 1.5 #26 (L4886 or->and): Case 2 handover transfer with non-SIGHASH_ALL [0x02]
    of_26 = rm._base_origin_fixture()
    init_pol_26 = of_26["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s26 = {"kind": "key", "pk": _kp("em26-s")["comp"]}
    val_leo_26 = {"link": {"origin": of_26["_origin_id"]}}
    _add_cap_to_ward(of_26, "em26", k_s26, h_cap=750002)
    leo_u26 = of_26["chain"]["names"]["id/child-leo"]["updates"]
    leo_u26.append(_name_upd("id/child-leo", k_s26, val_leo_26, txid=_h32("em26-x"), height=750004, prev_txid=leo_u26[-1]["txid"], prev_pol=init_pol_26, sighash=[0x02]))
    leo_u26.append(_name_upd("id/child-leo", k_s26, val_leo_26, txid=_h32("em26-s"), height=750005, prev_txid=leo_u26[-1]["txid"], prev_pol=k_s26))
    add(
        "d19-mc3-em-case2-xfer-non-sighash-all-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_26["chain"], "origin_bundle": of_26["origin_bundle"], "trusted_origin_issuer_pins": of_26["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 2 handover transfer signed without SIGHASH_ALL (status=ok, prev_owner_sighash_all=False) MUST NOT emancipate.",
    )

    # 1.6 #27 (L4892 or->and): Case 2 handover self-update with non-SIGHASH_ALL [0x02]
    of_27 = rm._base_origin_fixture()
    init_pol_27 = of_27["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s27 = {"kind": "key", "pk": _kp("em27-s")["comp"]}
    val_leo_27 = {"link": {"origin": of_27["_origin_id"]}}
    _add_cap_to_ward(of_27, "em27", k_s27, h_cap=750002)
    leo_u27 = of_27["chain"]["names"]["id/child-leo"]["updates"]
    leo_u27.append(_name_upd("id/child-leo", k_s27, val_leo_27, txid=_h32("em27-x"), height=750004, prev_txid=leo_u27[-1]["txid"], prev_pol=init_pol_27))
    leo_u27.append(_name_upd("id/child-leo", k_s27, val_leo_27, txid=_h32("em27-s"), height=750005, prev_txid=leo_u27[-1]["txid"], prev_pol=k_s27, sighash=[0x02]))
    add(
        "d19-mc3-em-case2-self-non-owner-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_27["chain"], "origin_bundle": of_27["origin_bundle"], "trusted_origin_issuer_pins": of_27["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 2 handover self-update signed without SIGHASH_ALL (status=ok, owner_authored=False) MUST NOT emancipate.",
    )

    # 1.7 #28 (L4902 or->and): Case 2 valid handover + custody_broken tail update at SAME height 750004
    of_28 = rm._base_origin_fixture()
    init_pol_28 = of_28["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s28a = {"kind": "key", "pk": _kp("em28-a")["comp"]}
    k_s28b = {"kind": "key", "pk": _kp("em28-b")["comp"]}
    val_leo_28 = {"link": {"origin": of_28["_origin_id"]}}
    _add_cap_to_ward(of_28, "em28", k_s28a, h_cap=750002)
    leo_u28 = of_28["chain"]["names"]["id/child-leo"]["updates"]
    leo_u28.append(_name_upd("id/child-leo", k_s28a, val_leo_28, txid=_h32("em28-x"), height=750004, prev_txid=leo_u28[-1]["txid"], prev_pol=init_pol_28))
    leo_u28.append(_name_upd("id/child-leo", k_s28a, val_leo_28, txid=_h32("em28-s"), height=750004, prev_txid=leo_u28[-1]["txid"], prev_pol=k_s28a))
    leo_u28.append(_name_upd("id/child-leo", k_s28b, val_leo_28, txid=_h32("em28-k"), height=750004, prev_txid=leo_u28[-1]["txid"], prev_pol=k_s28a, sighash=[0x02]))
    add(
        "d19-mc3-em-case2-tail-custody-broken-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_28["chain"], "origin_bundle": of_28["origin_bundle"], "trusted_origin_issuer_pins": of_28["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Case 2 handover with custody_broken tail update at the handover block MUST NOT emancipate.",
    )

    # 1.8 #125 (L4815 pass): Re-registered id/child-leo in chain.names (new_reg != old_reg) has handover while old_reg in name_registrations does not!
    of_125 = rm._base_origin_fixture()
    init_pol_125 = of_125["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s125 = {"kind": "key", "pk": _kp("em125-s")["comp"]}
    val_leo_125 = {"link": {"origin": of_125["_origin_id"]}}
    _add_cap_to_ward(of_125, "em125", k_s125, h_cap=750002, omit_majority=False)
    old_leo_125 = copy.deepcopy(of_125["chain"]["names"]["id/child-leo"])
    of_125["chain"].setdefault("name_registrations", {})["id/child-leo"] = [old_leo_125]
    new_reg_125 = {"txid": _h32("em125-rereg"), "vout": 0}
    new_leo_125 = sv.make_name_history("id/child-leo", new_reg_125, init_pol_125, val_leo_125, first_height=749005, update_height=749015, firstupdate_self_funded=True)
    new_leo_125["updates"].append(_name_upd("id/child-leo", k_s125, val_leo_125, txid=_h32("em125-x"), height=750004, prev_txid=new_leo_125["updates"][-1]["txid"], prev_pol=init_pol_125))
    new_leo_125["updates"].append(_name_upd("id/child-leo", k_s125, val_leo_125, txid=_h32("em125-s"), height=750005, prev_txid=new_leo_125["updates"][-1]["txid"], prev_pol=k_s125))
    of_125["chain"]["names"]["id/child-leo"] = new_leo_125
    add(
        "d19-mc3-em-reregistration-mismatch-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_125["chain"], "origin_bundle": of_125["origin_bundle"], "trusted_origin_issuer_pins": of_125["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "Tip-level handover on a different registration lineage of id/child-leo MUST be rejected by rec.registration != registration.",
    )

    # 1.9 #126 (L4818 return False,None -> True,None): State-3 0x10 cancel lockout at h_q == h_fu (so updates <= h_q - 1 is empty!)
    of_126 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_126["chain"], height=750300)
    init_pol_126 = of_126["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_r126 = {"kind": "key", "pk": _kp("em126-rec")["comp"]}
    _add_cap_to_ward(of_126, "em126", {"kind": "key", "pk": _kp("em126-cap")["comp"]}, h_cap=749010)
    _, cand126_id, _ = _attach_0x0c_recovery(of_126, "em126", rec_name="id/leo-rec-126", rec_pol=k_r126, h_r=749010, h_fu=749005, h_self=749160)
    # Set id/child-leo fu0 confirmed_height == 749010 == h_bind == h_cap == h_r, and same-block 0x10 at 749010!
    leo_126 = sv.make_name_history("id/child-leo", of_126["origin_bundle"]["name_binding"]["registration"], init_pol_126, {"link": {"origin": of_126["_origin_id"]}}, first_height=749010, update_height=749010, firstupdate_self_funded=True)
    leo_126["updates"][1]["opreturn_hex"] = sl.encode_opreturn(0x10, cand126_id).hex()
    of_126["chain"]["names"]["id/child-leo"] = leo_126
    of_126["origin_bundle"]["opened_majority_unix"] = of_126["_maj_unix"]
    of_126["origin_bundle"]["majority_salt_hex"] = rm._h32("salt-maj")
    add(
        "d19-mc3-em-state3-lockout-empty-updates-before-hq",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {"chain": of_126["chain"], "expect_active_name": "id/leo-rec-126", "origin_bundle": of_126["origin_bundle"], "trusted_origin_issuer_pins": of_126["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "State-3 0x10 cancel at h_q == h_fu has empty updates<=h_q-1 (L4818), locking out 0x10 so post-capacity 0x0c recovery promotes and emancipates.",
    )

    # 1.10 #127 (L4823 return False,None -> True,None): State-3 0x10 lockout where latest update <= h_q - 1 has unsupported_script
    of_127 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_127["chain"], height=750300)
    init_pol_127 = of_127["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_r127 = {"kind": "key", "pk": _kp("em127-rec")["comp"]}
    _add_cap_to_ward(of_127, "em127", {"kind": "key", "pk": _kp("em127-cap")["comp"]}, h_cap=749050)
    _, cand127_id, _ = _attach_0x0c_recovery(of_127, "em127", rec_name="id/leo-rec-127", rec_pol=k_r127, h_r=749060, h_fu=749055, h_self=749210)
    leo_u127 = of_127["chain"]["names"]["id/child-leo"]["updates"]
    leo_u127.append(
        _name_upd("id/child-leo", init_pol_127, {}, txid=_h32("em127-c10"), height=749100, prev_txid=leo_u127[-1]["txid"], prev_pol=init_pol_127, opreturn_hex=sl.encode_opreturn(0x10, cand127_id).hex())
    )
    # Out-of-order unsupported_script update at 749099 placed AFTER u_10 so u_10 authorship passes while updates<=749099 ends in unsupported_script (L4823)!
    leo_u127.append(
        {
            "confirmed_height": 749099,
            "op": "NAME_UPDATE",
            "output_script_hex": leo_u127[-1]["output_script_hex"],
            "owner_policy": {"kind": "unsupported_script"},
            "prev_input": {"txid": leo_u127[-1]["txid"], "vout": 0, "witness_policy": init_pol_127, "sighash_bytes": [1]},
            "txid": _h32("em127-unsup"),
            "vout": 0,
        }
    )
    of_127["origin_bundle"]["opened_majority_unix"] = of_127["_maj_unix"]
    of_127["origin_bundle"]["majority_salt_hex"] = rm._h32("salt-maj")
    add(
        "d19-mc3-em-state3-lockout-uncompilable-latest-owner",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {
            "assert_binding_id": sl.object_id(of_127["origin_bundle"]["name_binding"]),
            "chain": of_127["chain"],
            "origin_bundle": of_127["origin_bundle"],
            "trusted_origin_issuer_pins": of_127["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "State-3 0x10 lockout encountering uncompilable latest_owner at h_q-1 (SPEC-04 §3.5) MUST lock out 0x10 so 0x0c supersedes asserted B_1 -> ORIGIN_BINDING_INVALID.",
        allow_malformed_chain=True,
    )

    # 1.11 #128 (L4826 return False,None -> True,None): State-3 0x10 lockout where latest_spk == init_spk at h_q - 1
    of_128 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_128["chain"], height=750300)
    init_pol_128 = of_128["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_r128 = {"kind": "key", "pk": _kp("em128-rec")["comp"]}
    _add_cap_to_ward(of_128, "em128", {"kind": "key", "pk": _kp("em128-cap")["comp"]}, h_cap=749050)
    _, cand128_id, _ = _attach_0x0c_recovery(of_128, "em128", rec_name="id/leo-rec-128", rec_pol=k_r128, h_r=749060, h_fu=749055, h_self=749210)
    leo_u128 = of_128["chain"]["names"]["id/child-leo"]["updates"]
    leo_u128.append(
        _name_upd("id/child-leo", init_pol_128, {}, txid=_h32("em128-c10"), height=749100, prev_txid=leo_u128[-1]["txid"], prev_pol=init_pol_128, opreturn_hex=sl.encode_opreturn(0x10, cand128_id).hex())
    )
    of_128["origin_bundle"]["opened_majority_unix"] = of_128["_maj_unix"]
    of_128["origin_bundle"]["majority_salt_hex"] = rm._h32("salt-maj")
    add(
        "d19-mc3-em-state3-lockout-latest-is-init-spk",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {"chain": of_128["chain"], "expect_active_name": "id/leo-rec-128", "origin_bundle": of_128["origin_bundle"], "trusted_origin_issuer_pins": of_128["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "State-3 0x10 lockout when latest_spk == init_spk at h_q-1 (L4826) MUST lock out 0x10 so post-capacity 0x0c recovery promotes.",
    )

    # =========================================================================
    # SECTION 2: _is_0x0e_guardian_csv_branch (#29, #31-34, #132, #134-135, #137)
    # =========================================================================
    # 2.1 #29 (L4942 or->and): Extra valid Witness-W input sharing prev_txid (different prev_vout=2) BEFORE pending_outpoint (vout=1) -> ADMIT active!
    fee_k29 = _kp("0e29-fee")
    fee_pol29 = {"kind": "key", "pk": fee_k29["comp"]}
    fx_29 = _build_0x0d_slot1_fixture("csv29", with_0x0e=True)
    # Add vout 2 on tx_0d and spend it FIRST in tx_0e with valid Witness W!
    fx_29["of"]["chain"]["txs"][fx_29["tx_0d"]]["outputs"]["2"] = {"script_pubkey_hex": _spk_hex(fee_pol29), "spent_by_txid": fx_29["tx_0e"]}
    fx_29["of"]["chain"]["txs"][fx_29["tx_0e"]]["inputs"].insert(0, rm.make_policy_input(fx_29["tx_0d"], 2, fee_pol29))
    add(
        "d19-mc3-0x0e-same-txid-diff-vout-first-active",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": fx_29["of"]["chain"], "expect_slot_states": {"1": "active"}, "origin_bundle": fx_29["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_29["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "0x0e tx spending an extra output from tx_0d (same prev_txid, prev_vout=2) before pending_outpoint (prev_vout=1) skips vout=2 and activates slot 1.",
    )

    # 2.2 #132 (L4948), #31 (L4953 disable bit), #32 (L4953 type bit), #33 (L4953 seq<delay): sequence defects -> contested_burned!
    for lbl_s, seq_val in [
        ("missing-seq", None),
        ("disable-bit", (1 << 31) | 144),
        ("time-bit", (1 << 22) | 144),
        ("below-delay", 143),
    ]:
        fx_s = _build_0x0d_slot1_fixture(f"csv-{lbl_s}", with_0x0e=True, sequence_0e=seq_val)
        add(
            f"d19-mc3-0x0e-seq-{lbl_s}-burned",
            ["SL-ORIG-007"],
            "origin_status",
            {"chain": fx_s["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_s["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_s["of"]["trusted_origin_issuer_pins"]},
            "ADMIT_WARD",
            None,
            f"0x0e CSV branch with invalid nSequence ({lbl_s}) MUST burn slot 1 to contested_burned.",
        )

    # 2.3 #134 (L4958 len(wit)!=4): Valid Witness-W DISPOSER branch [sig, "01", ws] (len=3) on 0x0e -> contested_burned!
    fx_134 = _build_0x0d_slot1_fixture("csv134", with_0x0e=True)
    fx_134["of"]["chain"]["txs"][fx_134["tx_0e"]]["inputs"][0]["witness"] = [DER_SIG_ALL, "01", fx_134["pend_ws"].hex()]
    add(
        "d19-mc3-0x0e-disposer-branch-len3-burned",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": fx_134["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_134["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_134["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "0x0e spent via valid Witness-W disposer branch (len(wit)==3 != 4) MUST fail CSV branch check -> contested_burned.",
    )

    # The multisig disposer spend is valid on chain but cannot authorize guardian activation.
    disp_m1 = {"m": 1, "pks": sorted([_kp("0e135-d1")["comp"], _kp("0e135-d2")["comp"]])}
    fx_135 = _build_0x0d_slot1_fixture("csv135", disposer_spec=disp_m1, with_0x0e=True)
    fx_135["of"]["chain"]["txs"][fx_135["tx_0e"]]["inputs"][0]["witness"] = ["", DER_SIG_ALL, "01", fx_135["pend_ws"].hex()]
    add(
        "d19-mc3-0x0e-multisig-disposer-empty-wit0-burned",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": fx_135["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_135["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_135["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "The pending multisig disposer cannot map to the signed single-key active policy. A 0x0e disposer spend with an empty first item leaves the slot contested_burned.",
    )

    # 2.5 #34 (L4962 or->and): Valid Witness-W CHALLENGER branch [sig, "01", "", ws] (len==4, wit[-2]=="", wit[-3]=="01") -> contested_burned!
    fx_34 = _build_0x0d_slot1_fixture("csv34", with_0x0e=True)
    fx_34["of"]["chain"]["txs"][fx_34["tx_0e"]]["inputs"][0]["witness"] = [DER_SIG_ALL, "01", "", fx_34["pend_ws"].hex()]
    add(
        "d19-mc3-0x0e-challenger-branch-burned",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": fx_34["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_34["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_34["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "0x0e spent via valid Witness-W challenger branch [sig, '01', '', ws] MUST fail L4962 selector check -> contested_burned.",
    )

    # (2.6 #137 lying spent_by_txid moved to seallink_verifier.self_test() per D20-FIX-19 physical consistency)

    # =========================================================================
    # SECTION 3: _check_b2_onchain_invariant (#3-5, #35) & _check_b2_step3_activated_onchain (#36, #38-39, #139, #141)
    # =========================================================================
    # 3.1 #3 (L5025 if idx > 0 -> >=): u[0].h=749400, u[1]=T_offer(749450), u[2](h=749480, unavailable) -> baseline INCOMPLETE, mutant invalid (ADMIT B_1)!
    rb_3 = bd11._build_autonomous_origin_rebind_fixture("mc3-b2inv3", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    b2_u3 = rb_3["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u3.append(
        _name_upd(
            "id/alice-v2", rb_3["_b2_pol"], {}, txid=_h32("b2inv3-u2"), height=749480,
            prev_txid=b2_u3[-1]["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20},
        )
    )
    add(
        "d19-mc3-b2inv-idx0-expiry-guard-incomplete",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_3["chain"], "origin_bundle": rb_3["origin_bundle"], "trusted_origin_issuer_pins": rb_3["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "B_2 invariant check skips expiry check at idx==0 (L5025) and fails closed ORIGIN_STATUS_INCOMPLETE on unavailable update.",
    )

    # 3.2 #4 (L5032 if uh >= invariant_from_h -> >): u[0](h=h_offer, bad_pol) -> u[1](h=h_offer, b2_pol) -> u[2]=T_offer(h=h_offer, b2_pol)
    rb_4 = bd11._build_autonomous_origin_rebind_fixture("mc3-b2inv4", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    b2_bad_4 = {"kind": "key", "pk": _kp("b2inv4-bad")["comp"]}
    b2_reg4 = rb_4["_b2"]["registration"]
    t_off4 = rb_4["_t_offer_txid"]
    u_mid4 = _h32("b2inv4-mid")
    b2_u4 = [
        {
            "confirmed_height": 749450, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(b2_bad_4)), name=b"id/alice-v2", rand=b"\x07" * 20, value=b"{}").hex(),
            "owner_policy": b2_bad_4, "txid": b2_reg4["txid"], "vout": 0,
        },
        _name_upd("id/alice-v2", rb_4["_b2_pol"], {}, txid=u_mid4, height=749450, prev_txid=b2_reg4["txid"], prev_pol=b2_bad_4),
        _name_upd("id/alice-v2", rb_4["_b2_pol"], {}, txid=t_off4, height=749450, prev_txid=u_mid4, prev_pol=rb_4["_b2_pol"], version=0x7100),
        _name_upd("id/alice-v2", rb_4["_b2_pol"], {"link": {"origin": rb_4["_oid"]}}, txid=_h32("b2inv4-act"), height=749644, prev_txid=t_off4, prev_pol=rb_4["_b2_pol"]),
    ]
    rb_4["chain"]["names"]["id/alice-v2"]["updates"] = b2_u4
    add(
        "d19-mc3-b2inv-exact-h-offer-spk-mismatch-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_4["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_4["origin_bundle"], "trusted_origin_issuer_pins": rb_4["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "B_2 update at exact uh == invariant_from_h (h_offer) with mismatched SPK MUST be caught by uh >= invariant_from_h and reject 0x13.",
    )

    # 3.3 #5 (D25-FIX-11 / B08): Coherent legacy P2PKH (unsupported_script) FIRSTUPDATE -> u[1](b2_pol, valid prev_input) -> u[2]=T_offer(b2_pol):
    # B_2 invariant deterministically rejects pre-offer unsupported_script custody break as invalid (staying on B_1) instead of incomplete!
    rb_5 = bd11._build_autonomous_origin_rebind_fixture("mc3-b2inv5", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    b2_reg5 = rb_5["_b2"]["registration"]
    t_off5 = rb_5["_t_offer_txid"]
    u_mid5 = _h32("b2inv5-mid")
    pol_u5_0 = {"kind": "key", "pk": _kp("b2inv5-u0")["comp"]}
    spk_u5_0 = "76a914" + sl.hash160(bytes.fromhex(pol_u5_0["pk"])).hex() + "88ac"
    pol_u5_unsup = {"kind": "unsupported_script", "spk_hex": spk_u5_0}
    nn_u5_tx = _h32("b2inv5-nn")
    b2_u5_0_scr = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(spk_u5_0), name=b"id/alice-v2", rand=b"\x07" * 20, value=b"{}").hex()
    rb_5["chain"]["txs"][nn_u5_tx] = {
        "confirmed_height": 749380,
        "outputs": {"0": {"script_pubkey_hex": sl.encode_name_output("NAME_NEW", bytes.fromhex(spk_u5_0), hash20=sl.hash160(b"\x07" * 20 + b"id/alice-v2")).hex(), "spent_by_txid": b2_reg5["txid"]}},
    }
    rb_5["chain"]["txs"][b2_reg5["txid"]] = {
        "confirmed_height": 749400,
        "inputs": [{"prev_txid": nn_u5_tx, "prev_vout": 0, "script_sig_hex": "00", "witness": []}],
        "outputs": {"0": {"script_pubkey_hex": b2_u5_0_scr, "spent_by_txid": u_mid5, "value_sat": 1000000}},
        "version": 0x7100,
    }
    u_mid5_scr = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(rb_5["_b2_pol"])), name=b"id/alice-v2", value=b"{}").hex()
    rb_5["chain"]["txs"][u_mid5] = {
        "confirmed_height": 749420,
        "inputs": [{"prev_txid": b2_reg5["txid"], "prev_vout": 0, "prevout_script_pubkey_hex": b2_u5_0_scr, "script_sig_hex": "00", "witness": []}],
        "outputs": {"0": {"script_pubkey_hex": u_mid5_scr, "spent_by_txid": t_off5, "value_sat": 1000000}},
        "version": 0x7100,
    }
    rb_5["chain"]["txs"][t_off5]["inputs"] = [{**rm.make_policy_input(u_mid5, 0, rb_5["_b2_pol"]), "prevout_script_pubkey_hex": u_mid5_scr}]
    b2_u5 = [
        {
            "confirmed_height": 749400, "firstupdate_self_funded": False, "op": "NAME_FIRSTUPDATE",
            "output_script_hex": b2_u5_0_scr,
            "owner_policy": pol_u5_unsup, "txid": b2_reg5["txid"], "vout": 0,
        },
        {
            "confirmed_height": 749420, "op": "NAME_UPDATE",
            "output_script_hex": u_mid5_scr,
            "owner_policy": rb_5["_b2_pol"],
            "prev_input": {"sighash_bytes": [], "txid": b2_reg5["txid"], "vout": 0, "witness_policy": pol_u5_unsup},
            "txid": u_mid5, "vout": 0,
        },
        _name_upd("id/alice-v2", rb_5["_b2_pol"], {}, txid=t_off5, height=749450, prev_txid=u_mid5, prev_pol=rb_5["_b2_pol"], version=0x7100),
    ]
    rb_5["chain"]["names"]["id/alice-v2"]["updates"] = b2_u5
    add(
        "d19-mc3-b2inv-idx0-authorship-guard-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_5["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_5["origin_bundle"], "trusted_origin_issuer_pins": rb_5["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Coherent pre-offer legacy P2PKH (unsupported_script) FIRSTUPDATE on B_2 with valid prev_input deterministically rejects 0x13 as invalid (staying on B_1) instead of incomplete.",
    )

    # 3.4 #35 (L5040 or->and): Pre-offer broken-custody transfer on B_2 (status=ok, custody_broken=True) rejects 0x13!
    rb_35 = bd11._build_autonomous_origin_rebind_fixture("mc3-b2inv35", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    b2_bad_35 = {"kind": "key", "pk": _kp("b2inv35-bad")["comp"]}
    b2_reg35 = rb_35["_b2"]["registration"]
    t_off35 = rb_35["_t_offer_txid"]
    u_mid35 = _h32("b2inv35-mid")
    rb_35["chain"]["names"]["id/alice-v2"]["updates"] = [
        {
            "confirmed_height": 749400, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(b2_bad_35)), name=b"id/alice-v2", rand=b"\x07" * 20, value=b"{}").hex(),
            "owner_policy": b2_bad_35, "txid": b2_reg35["txid"], "vout": 0,
        },
        _name_upd("id/alice-v2", rb_35["_b2_pol"], {}, txid=u_mid35, height=749420, prev_txid=b2_reg35["txid"], prev_pol=b2_bad_35, sighash=[0x02]),
        _name_upd("id/alice-v2", rb_35["_b2_pol"], {}, txid=t_off35, height=749450, prev_txid=u_mid35, prev_pol=rb_35["_b2_pol"], version=0x7100),
        _name_upd("id/alice-v2", rb_35["_b2_pol"], {"link": {"origin": rb_35["_oid"]}}, txid=_h32("b2inv35-act"), height=749644, prev_txid=t_off35, prev_pol=rb_35["_b2_pol"]),
    ]
    add(
        "d19-mc3-b2inv-pre-offer-custody-broken-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_35["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_35["origin_bundle"], "trusted_origin_issuer_pins": rb_35["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Pre-offer broken-custody transfer on B_2 (status=ok, custody_broken=True) MUST fail L5040 and reject 0x13.",
    )

    # 3.5 #36 (L5096 or->and): Post-maturity broken-custody rotation on B_2 before Step-3 activation -> ORIGIN_BINDING_INVALID!
    rb_36 = bd11._build_autonomous_origin_rebind_fixture("mc3-s3-36", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    k_p3_36 = {"kind": "key", "pk": _kp("s3-36-p3")["comp"]}
    b2_u36 = rb_36["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u36.append(_name_upd("id/alice-v2", k_p3_36, {}, txid=_h32("s3-36-rot"), height=749660, prev_txid=b2_u36[-1]["txid"], prev_pol=rb_36["_b2_pol"], sighash=[0x02]))
    b2_u36.append(_name_upd("id/alice-v2", k_p3_36, {"link": {"origin": rb_36["_oid"]}}, txid=_h32("s3-36-act"), height=749670, prev_txid=b2_u36[-1]["txid"], prev_pol=k_p3_36))
    add(
        "d19-mc3-s3-post-mat-custody-broken-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_36["chain"], "origin_bundle": rb_36["origin_bundle"], "trusted_origin_issuer_pins": rb_36["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Post-maturity broken-custody rotation on B_2 (status=ok, custody_broken=True) MUST fail Step-3 activation (L5096).",
    )

    # 3.6 #38 & #39 (L5103 both and->or): Non-owner-authored Step-3 link.origin at uh == since_h + 10 followed at SAME height by clean renewal {}!
    rb_38 = bd11._build_autonomous_origin_rebind_fixture("mc3-s3-38", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b2_u38 = rb_38["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u38.append(_name_upd("id/alice-v2", rb_38["_b2_pol"], {"link": {"origin": rb_38["_oid"]}}, txid=_h32("s3-38-na"), height=749654, prev_txid=b2_u38[-1]["txid"], prev_pol=rb_38["_b2_pol"], sighash=[0x02]))
    b2_u38.append(_name_upd("id/alice-v2", rb_38["_b2_pol"], {}, txid=_h32("s3-38-ren"), height=749654, prev_txid=b2_u38[-1]["txid"], prev_pol=rb_38["_b2_pol"]))
    add(
        "d19-mc3-s3-non-owner-authored-activation-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_38["chain"], "origin_bundle": rb_38["origin_bundle"], "trusted_origin_issuer_pins": rb_38["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Non-SIGHASH_ALL Step-3 link.origin on B_2 followed by clean renewal MUST NOT activate B_2 (kills both L5103 and->or mutants).",
    )

    # 3.7 #139 (D22-FIX-17, SPEC-04:256,264): Post-maturity truncation on active B_2 at first_error_height=749650 == h_act with valid cand_fin MUST refuse ORIGIN_STATUS_INCOMPLETE!
    rb_139 = bd11._build_autonomous_origin_rebind_fixture("mc3-s3-139", h_offer=749450, h_13=749500, h_act=749650, tip_h=749800)
    rb_139["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    rb_139["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749650
    add(
        "d19-mc3-s3-truncated-at-act-height-step-budget",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_139["chain"], "max_automaton_steps": 2, "origin_bundle": rb_139["origin_bundle"], "trusted_origin_issuer_pins": rb_139["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D22-FIX-17 (SPEC-04:256,264): Truncated active B_2 at first_error_height==h_act MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )

    # 3.8 #141 (L5094 pass): Post-maturity Step-3 activation at exact expiry gap (prev_h + 36000) -> ORIGIN_BINDING_INVALID!
    rb_141 = bd11._build_autonomous_origin_rebind_fixture("mc3-s3-141", h_offer=749450, h_13=749500, h_act=749450 + 36000, tip_h=749450 + 36050)
    add(
        "d19-mc3-s3-post-mat-expired-gap-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_141["chain"], "origin_bundle": rb_141["origin_bundle"], "trusted_origin_issuer_pins": rb_141["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Step-3 activation at exact expiry boundary uh == prev_h + 36000 MUST fail L5094 -> ORIGIN_BINDING_INVALID.",
    )

    # =========================================================================
    # SECTION 4: verify_origin_and_status early / historical / initial binding (#40-44, #145, #163)
    # =========================================================================
    # 4.1 #145 & #163 (L5203 pass & wrong-code): origin_tx fails Witness Profile W -> CHAIN_TX_CONSTRUCTION!
    of_145 = rm._base_origin_fixture()
    otx_145 = of_145["origin_bundle"]["origin_anchor_txid"]
    of_145["chain"]["txs"][otx_145]["inputs"] = [{"prev_txid": _h32("bad-w-in"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    add(
        "d19-mc3-origin-anchor-bad-witness-w-refuse",
        ["SL-ORIG-001", "SL-LDGR-005"],
        "origin_status",
        {"_preserve_bad_witness_txids": [otx_145], "chain": of_145["chain"], "origin_bundle": of_145["origin_bundle"], "trusted_origin_issuer_pins": of_145["trusted_origin_issuer_pins"]},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Origin 0x09 anchor failing Witness Profile W MUST refuse CHAIN_TX_CONSTRUCTION (kills L5203 pass & wrong-code).",
    )

    # 4.3 #40 & #41 (L5272, L5273 or->and): historical_existence_only name_binding origin_id mismatch & seq != 1
    of_40 = rm._base_origin_fixture()
    of_40["origin_bundle"]["name_binding"] = {**of_40["origin_bundle"]["name_binding"], "origin_id": _h32("wrong-hist-oid")}
    add(
        "d19-mc3-hist-binding-wrong-origin-id-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": of_40["chain"], "historical_existence_only": True, "origin_bundle": of_40["origin_bundle"], "trusted_origin_issuer_pins": of_40["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Historical existence check with mismatched name_binding.origin_id MUST refuse ORIGIN_BINDING_INVALID (L5272).",
    )
    of_41 = rm._base_origin_fixture()
    b1_41 = of_41["origin_bundle"]["name_binding"]
    of_41["origin_bundle"]["name_binding"] = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": _h32("hist-co"), "vout": 0},
        "delay_blocks": 144,
        "genesis": GENESIS_MAIN,
        "name": b1_41["name"],
        "network": "main",
        "origin_id": b1_41["origin_id"],
        "owner_policy": b1_41["owner_policy"],
        "registration": b1_41["registration"],
        "seq": 2,
        "supersedes_binding_id": _h32("hist-sup"),
        "type": "seallink-name-binding/1",
    }
    add(
        "d19-mc3-hist-binding-seq2-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": of_41["chain"], "historical_existence_only": True, "origin_bundle": of_41["origin_bundle"], "trusted_origin_issuer_pins": of_41["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Historical existence check with seq==2 name_binding MUST refuse ORIGIN_BINDING_INVALID (L5273).",
    )

    # 4.4 #42 (L5305 or->and): initial binding owner_policy != intended_owner_policy (all else valid!)
    of_42 = rm._base_origin_fixture()
    alt_pol_42 = {"kind": "key", "pk": _kp("b1-alt-42")["comp"]}
    b1_42 = {**of_42["origin_bundle"]["name_binding"], "owner_policy": alt_pol_42}
    of_42["origin_bundle"]["name_binding"] = b1_42
    btx_42 = of_42["origin_bundle"]["name_binding_txid"]
    of_42["chain"]["txs"][btx_42]["opreturn_hex"] = rm.encode_0c(b1_42).hex()
    of_42["chain"]["txs"][btx_42]["outputs"] = {}
    of_42["chain"]["names"]["id/child-leo"] = sv.make_name_history(
        "id/child-leo", b1_42["registration"], alt_pol_42, {"link": {"origin": of_42["_origin_id"]}},
        first_height=749005, update_height=749015, firstupdate_self_funded=True,
    )
    add(
        "d19-mc3-init-binding-owner-policy-mismatch-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": of_42["chain"], "origin_bundle": of_42["origin_bundle"], "trusted_origin_issuer_pins": of_42["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Initial 0x0c name_binding.owner_policy mismatching origin.claims.intended_owner_policy MUST refuse ORIGIN_BINDING_INVALID (L5305).",
    )

    # 4.5 #43 (L5346 or->and): initial FIRSTUPDATE firstupdate_self_funded == False
    of_43 = rm._base_origin_fixture()
    of_43["chain"]["names"]["id/child-leo"]["updates"][0]["firstupdate_self_funded"] = False
    add(
        "d19-mc3-init-fu-not-self-funded-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": of_43["chain"], "origin_bundle": of_43["origin_bundle"], "trusted_origin_issuer_pins": of_43["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Initial binding NAME_FIRSTUPDATE with firstupdate_self_funded=False MUST refuse ORIGIN_BINDING_INVALID (L5346).",
    )

    # 4.6 #44 (L5347 or->and): initial FIRSTUPDATE owner_policy != binding.owner_policy
    of_44 = rm._base_origin_fixture()
    alt_pol_44 = {"kind": "key", "pk": _kp("fu0-alt-44")["comp"]}
    of_44["chain"]["names"]["id/child-leo"]["updates"][0]["owner_policy"] = alt_pol_44
    add(
        "d19-mc3-init-fu-spk-mismatch-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": of_44["chain"], "origin_bundle": of_44["origin_bundle"], "trusted_origin_issuer_pins": of_44["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "Initial binding NAME_FIRSTUPDATE owner_policy mismatching binding.owner_policy MUST refuse ORIGIN_BINDING_INVALID (L5347).",
    )

    # 4.7 #46 (L5646) is placed at the end of add_cases() for fast early-exit mutation runs.

    # =========================================================================
    # SECTION 5: _check_0x10_at_h (#47-50) & _promote_pending_rec (#51-57, #146, #164)
    # =========================================================================
    # 5.1 #47 (L5737 or->and): Broken-custody update k_c on B_1 before 0x10 cancel -> 0x10 ignored -> 0x0c promotes!
    rb_47 = bd11._build_autonomous_origin_rebind_fixture("mc3-c10-47", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_47["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_47["origin_bundle"]["voluntary_rebind_bindings"] = []
    k_r47 = {"kind": "key", "pk": _kp("c10-47-rec")["comp"]}
    k_b47 = {"kind": "key", "pk": _kp("c10-47-b1new")["comp"]}
    _, cid_47, _ = _attach_0x0c_recovery(rb_47, "c10-47", rec_name="id/alice-rec-47", rec_pol=k_r47, h_r=749600, h_fu=749580, h_self=749590)
    b1_u47 = rb_47["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u47.append(_name_upd("id/alice-v1", k_b47, {}, txid=_h32("c10-47-brk"), height=749610, prev_txid=b1_u47[-1]["txid"], prev_pol=rb_47["_b1_pol"], sighash=[0x02]))
    b1_u47.append(_name_upd("id/alice-v1", k_b47, {}, txid=_h32("c10-47-10"), height=749620, prev_txid=b1_u47[-1]["txid"], prev_pol=k_b47, opreturn_hex=sl.encode_opreturn(0x10, cid_47).hex()))
    add(
        "d19-mc3-0x10-broken-custody-chain-ignored-rec-promotes",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": rb_47["chain"], "expect_active_name": "id/alice-rec-47", "origin_bundle": rb_47["origin_bundle"], "trusted_origin_issuer_pins": rb_47["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "0x10 preceded by a broken-custody transfer on B_1 (status=ok, custody_broken=True) MUST be ignored (L5737), allowing 0x0c recovery to promote.",
    )

    # 5.2 #48 (L5745 or->and): Same-block non-SIGHASH_ALL 0x10 at H == h_r (Phase 4b) -> ignored -> 0x0c promotes!
    rb_48 = bd11._build_autonomous_origin_rebind_fixture("mc3-c10-48", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_48["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_48["origin_bundle"]["voluntary_rebind_bindings"] = []
    k_r48 = {"kind": "key", "pk": _kp("c10-48-rec")["comp"]}
    _, cid_48, _ = _attach_0x0c_recovery(rb_48, "c10-48", rec_name="id/alice-rec-48", rec_pol=k_r48, h_r=749600, h_fu=749580, h_self=749590)
    b1_u48 = rb_48["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u48.append(_name_upd("id/alice-v1", rb_48["_b1_pol"], {}, txid=_h32("c10-48-10"), height=749600, prev_txid=b1_u48[-1]["txid"], prev_pol=rb_48["_b1_pol"], sighash=[0x02], opreturn_hex=sl.encode_opreturn(0x10, cid_48).hex()))
    add(
        "d19-mc3-0x10-non-owner-authored-same-block-ignored",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": rb_48["chain"], "expect_active_name": "id/alice-rec-48", "origin_bundle": rb_48["origin_bundle"], "trusted_origin_issuer_pins": rb_48["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Same-block non-SIGHASH_ALL 0x10 at H==h_r (status=ok, owner_authored=False) MUST be ignored (L5745), allowing 0x0c recovery to promote.",
    )

    # 5.3 #49 (L5763 first and->or): Emancipated ward at h_em=750005 opens 0x13 AND cancels with 0x10 at EXACT SAME BLOCK 750005 (check_state3_lockout=False)!
    of_49 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_49["chain"], height=750300)
    init_pol_49 = of_49["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s49 = {"kind": "key", "pk": _kp("c10-49-subj")["comp"]}
    k_b2_49 = {"kind": "key", "pk": _kp("c10-49-b2")["comp"]}
    oid_49 = of_49["_origin_id"]
    _add_cap_to_ward(of_49, "c10-49", k_s49, h_cap=750002)
    b2_reg49 = {"txid": _h32("c10-49-b2reg"), "vout": 0}
    t_off49 = _h32("c10-49-offer")
    t_reb49 = _h32("c10-49-reb")
    b2_49 = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": t_off49, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS_MAIN, "name": "id/leo-v2-49", "network": "main", "origin_id": oid_49,
        "owner_policy": k_b2_49, "registration": b2_reg49, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_49["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    b2_49_id = sl.object_id(b2_49)
    op13_49 = sl.encode_opreturn(0x13, b2_49_id, b2_reg_txid_hex=b2_reg49["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    of_49["chain"]["names"]["id/leo-v2-49"] = {
        "registration": b2_reg49,
        "updates": [
            {"confirmed_height": 749990, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(k_b2_49)), name=b"id/leo-v2-49", rand=b"\x04" * 20, value=b"{}").hex(), "owner_policy": k_b2_49, "txid": b2_reg49["txid"], "vout": 0},
            _name_upd("id/leo-v2-49", k_b2_49, {}, txid=t_off49, height=750000, prev_txid=b2_reg49["txid"], prev_pol=k_b2_49, version=0x7100),
            _name_upd("id/leo-v2-49", k_b2_49, {"link": {"origin": oid_49}}, txid=_h32("c10-49-b2act"), height=750149, prev_txid=t_off49, prev_pol=k_b2_49),
        ],
    }
    leo_u49 = of_49["chain"]["names"]["id/child-leo"]["updates"]
    val_leo_49 = {"link": {"origin": oid_49}}
    leo_u49.append(_name_upd("id/child-leo", k_s49, val_leo_49, txid=_h32("c10-49-ho1"), height=750004, prev_txid=leo_u49[-1]["txid"], prev_pol=init_pol_49))
    u_em49 = _name_upd("id/child-leo", k_s49, val_leo_49, txid=_h32("c10-49-ho2"), height=750005, prev_txid=leo_u49[-1]["txid"], prev_pol=k_s49)
    leo_u49.append(u_em49)
    leo_u49.append(_name_upd("id/child-leo", k_s49, {}, txid=t_reb49, height=750005, prev_txid=u_em49["txid"], prev_pol=k_s49, opreturn_hex=op13_49, version=0x7100))
    leo_u49.append(_name_upd("id/child-leo", k_s49, {}, txid=_h32("c10-49-c10"), height=750005, prev_txid=t_reb49, prev_pol=k_s49, opreturn_hex=sl.encode_opreturn(0x10, b2_49_id).hex()))
    of_49["chain"]["txs"][t_off49] = {"confirmed_height": 750000, "version": 0x7100, "outputs": {"1": {"script_pubkey_hex": _spk_hex(k_b2_49), "spent_by_txid": t_reb49}}}
    of_49["chain"]["txs"][u_em49["txid"]] = {"confirmed_height": 750005, "outputs": {"0": {"script_pubkey_hex": _spk_hex(k_s49), "spent_by_txid": t_reb49}}}
    # Make u_em49 at 750004? No, funding_h < spend_h for ADMIT physical consistency! Put u_em49's funding output at 750004 via ho1, or omit u_em49 from tx13 inputs (only consent_outpoint needed)!
    of_49["chain"]["txs"].pop(u_em49["txid"], None)
    of_49["chain"]["txs"][t_reb49] = {"confirmed_height": 750005, "version": 0x7100, "inputs": [rm.make_policy_input(t_off49, 1, k_b2_49)], "opreturn_hex": op13_49, "outputs": {}}
    of_49["origin_bundle"]["voluntary_rebind_bindings"] = [b2_49]
    add(
        "d19-mc3-0x10-voluntary-rebind-same-block-as-emancipation-cancels",
        ["SL-ORIG-011", "SL-ORIG-017"],
        "origin_status",
        {"chain": of_49["chain"], "expect_active_name": "id/child-leo", "origin_bundle": of_49["origin_bundle"], "trusted_origin_issuer_pins": of_49["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Voluntary 0x13 rebind opened and cancelled by 0x10 in the exact emancipation block (check_state3_lockout=False) MUST NOT trigger State-3 lockout (L5763).",
    )

    # 5.4 #50 (L5763 second and->or): Emancipated ward (h_em=750005) rotates back to init_pol at 750006, then at 750015 (> h_em) cancels 0x0c with 0x10!
    of_50 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_50["chain"], height=750300)
    init_pol_50 = of_50["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s50 = {"kind": "key", "pk": _kp("c10-50-subj")["comp"]}
    k_r50 = {"kind": "key", "pk": _kp("c10-50-rec")["comp"]}
    val_leo_50 = {"link": {"origin": of_50["_origin_id"]}}
    _add_cap_to_ward(of_50, "c10-50", k_s50, h_cap=750002)
    _, cid_50, _ = _attach_0x0c_recovery(of_50, "c10-50", rec_name="id/leo-rec-50", rec_pol=k_r50, h_r=750010, h_fu=750005, h_self=750008)
    leo_u50 = of_50["chain"]["names"]["id/child-leo"]["updates"]
    leo_u50.append(_name_upd("id/child-leo", k_s50, val_leo_50, txid=_h32("c10-50-ho1"), height=750004, prev_txid=leo_u50[-1]["txid"], prev_pol=init_pol_50))
    leo_u50.append(_name_upd("id/child-leo", k_s50, val_leo_50, txid=_h32("c10-50-ho2"), height=750005, prev_txid=leo_u50[-1]["txid"], prev_pol=k_s50))
    leo_u50.append(_name_upd("id/child-leo", init_pol_50, val_leo_50, txid=_h32("c10-50-rot"), height=750006, prev_txid=leo_u50[-1]["txid"], prev_pol=k_s50))
    leo_u50.append(_name_upd("id/child-leo", init_pol_50, val_leo_50, txid=_h32("c10-50-c10"), height=750015, prev_txid=leo_u50[-1]["txid"], prev_pol=init_pol_50, opreturn_hex=sl.encode_opreturn(0x10, cid_50).hex()))
    add(
        "d19-mc3-0x10-post-emancipation-cancels-0x0c-despite-init-rotation",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {"chain": of_50["chain"], "expect_active_name": "id/child-leo", "origin_bundle": of_50["origin_bundle"], "trusted_origin_issuer_pins": of_50["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Sticky State-4 adult at h_q > h_emancipated cancels 0x0c recovery cleanly without re-entering State-3 lockout (L5763 second and->or).",
    )

    # 5.5 #51-#56 (L5806-5809, L5812-5813 or->and): Isolated single-field mutations on promoted 0x0c recovery_binding!
    k_alt_recpol = {"kind": "key", "pk": _kp("rec-wrong-nxt-pol")["comp"]}
    for lbl_pm, ov_pm, want_pm_rc in [
        ("origin-id", {"origin_id": _h32("wrong-rec-oid")}, "ORIGIN_BINDING_INVALID"),
        ("network", {"network": "regtest"}, "CHAIN_MISMATCH"),
        ("genesis", {"genesis": _h32("wrong-rec-gen")}, "CHAIN_MISMATCH"),
        ("supersedes", {"supersedes_binding_id": _h32("wrong-rec-sup")}, "ORIGIN_BINDING_INVALID"),
        ("next-vout", {"next_recovery_vout": 7}, "ORIGIN_BINDING_INVALID"),
        ("next-pol", {"next_recovery_policy": k_alt_recpol}, "ORIGIN_BINDING_INVALID"),
    ]:
        rb_pm = bd11._build_autonomous_origin_rebind_fixture(f"mc3-pm-{lbl_pm}", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
        rb_pm["chain"]["names"]["id/alice-v1"]["updates"].pop()
        rb_pm["origin_bundle"]["voluntary_rebind_bindings"] = []
        k_rpm = {"kind": "key", "pk": _kp(f"pm-{lbl_pm}-k")["comp"]}
        _attach_0x0c_recovery(rb_pm, f"pm-{lbl_pm}", rec_name=f"id/alice-pm-{lbl_pm}", rec_pol=k_rpm, h_r=749600, h_fu=749580, h_self=749590, cand_overrides=ov_pm)
        add(
            f"d19-mc3-promote-rec-bad-{lbl_pm}-refuse",
            ["SL-ORIG-014"],
            "origin_status",
            {"chain": rb_pm["chain"], "origin_bundle": rb_pm["origin_bundle"], "trusted_origin_issuer_pins": rb_pm["trusted_origin_issuer_pins"]},
            "REFUSE",
            want_pm_rc,
            f"D20-DEC-8: 0x0c recovery candidate with isolated {lbl_pm} mismatch MUST refuse {want_pm_rc} at maturity.",
        )

    # 5.6 #146 & #164 (L5818 return ORIGIN_STATUS_INCOMPLETE -> None / WIRE_JSON): 0x0c candidate name absent from chain!
    rb_146 = bd11._build_autonomous_origin_rebind_fixture("mc3-pm-miss", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_146["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_146["origin_bundle"]["voluntary_rebind_bindings"] = []
    _attach_0x0c_recovery(rb_146, "pm-miss", rec_name="id/alice-pm-miss", rec_pol={"kind": "key", "pk": _kp("pm-miss-k")["comp"]}, h_r=749600, h_fu=749580, create_name=False)
    add(
        "d19-mc3-promote-rec-missing-name-incomplete",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": rb_146["chain"], "origin_bundle": rb_146["origin_bundle"], "trusted_origin_issuer_pins": rb_146["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Promoted 0x0c candidate name omitted from ChainView MUST fail closed ORIGIN_STATUS_INCOMPLETE (kills L5818 return None & wrong-code).",
    )

    # 5.7 #57 (L5877 if not is_autonomous and "guardian_policy" in op): Already-autonomous ward promotes B_rec1 at 750154, same-block 2nd 0x0c cancelled by 0x10!
    of_57 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_57["chain"], height=750400)
    init_pol_57 = of_57["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s57 = {"kind": "key", "pk": _kp("pm57-subj")["comp"]}
    k_r57a = {"kind": "key", "pk": _kp("pm57-rec1")["comp"]}
    k_r57b = {"kind": "key", "pk": _kp("pm57-rec2")["comp"]}
    val_leo_57 = {"link": {"origin": of_57["_origin_id"]}}
    _add_cap_to_ward(of_57, "pm57", k_s57, h_cap=750002)
    leo_u57 = of_57["chain"]["names"]["id/child-leo"]["updates"]
    leo_u57.append(_name_upd("id/child-leo", k_s57, val_leo_57, txid=_h32("pm57-ho1"), height=750004, prev_txid=leo_u57[-1]["txid"], prev_pol=init_pol_57))
    leo_u57.append(_name_upd("id/child-leo", k_s57, val_leo_57, txid=_h32("pm57-ho2"), height=750005, prev_txid=leo_u57[-1]["txid"], prev_pol=k_s57))
    # 1st 0x0c at 750010 -> matures at 750154. B_rec1 has fu0 at 750008 and self-update at 750154 (so at 750153 already_s4==False, at 750154 hok==True!)
    _, cid_57a, tx0c_57a = _attach_0x0c_recovery(of_57, "pm57a", rec_name="id/leo-rec57a", rec_pol=k_r57a, h_r=750010, h_fu=750008, h_self=750154)
    # 2nd 0x0c at EXACT 750154 spending continuation tx0c_57a:0, cancelled at 750154 on B_rec1!
    _, cid_57b, _ = _attach_0x0c_recovery(of_57, "pm57b", rec_name="id/leo-rec57b", rec_pol=k_r57b, h_r=750154, h_fu=750150, h_self=750152, seq=3, supersedes_id=cid_57a, prev_rec_tx=tx0c_57a)
    rec1_u57 = of_57["chain"]["names"]["id/leo-rec57a"]["updates"]
    rec1_u57.append(_name_upd("id/leo-rec57a", k_r57a, val_leo_57, txid=_h32("pm57-c10"), height=750154, prev_txid=rec1_u57[-1]["txid"], prev_pol=k_r57a, opreturn_hex=sl.encode_opreturn(0x10, cid_57b).hex()))
    add(
        "d19-mc3-promote-rec-already-autonomous-no-hem-overwrite",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {"chain": of_57["chain"], "expect_active_name": "id/leo-rec57a", "origin_bundle": of_57["origin_bundle"], "trusted_origin_issuer_pins": of_57["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Already-autonomous State-4 ward promoting B_rec1 MUST NOT overwrite h_emancipated at L5877 (allowing same-block 0x10 cancel of B_rec2).",
    )

    # =========================================================================
    # SECTION 6: _get_indexed_events (#59-60), _collect_0x13_events (#61), _validate_0x13_onchain (#8-12, #62-63, #65-67)
    # =========================================================================
    # 6.1 #59 (L5943 or->and): Non-owner-authored update on final active B_1 carrying malformed SLNK frame -> inert -> ADMIT!
    rb_59 = bd11._build_autonomous_origin_rebind_fixture("mc3-idx59", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    rb_59["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_59["origin_bundle"]["voluntary_rebind_bindings"] = []
    b1_u59 = rb_59["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u59.append(_name_upd("id/alice-v1", rb_59["_b1_pol"], {}, txid=_h32("idx59-badslnk"), height=749500, prev_txid=b1_u59[-1]["txid"], prev_pol=rb_59["_b1_pol"], sighash=[0x02], opreturn_hex="6a05534c4e4b99"))
    b1_u59.append(_name_upd("id/alice-v1", rb_59["_b1_pol"], {"link": {"origin": rb_59["_oid"]}}, txid=_h32("idx59-rec"), height=749510, prev_txid=b1_u59[-1]["txid"], prev_pol=rb_59["_b1_pol"]))
    add(
        "d19-mc3-idx-non-owner-malformed-slnk-inert-admit",
        ["SL-LDGR-007", "SL-LDGR-010"],
        "origin_status",
        {"chain": rb_59["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_59["origin_bundle"], "trusted_origin_issuer_pins": rb_59["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Malformed SLNK frame on a non-SIGHASH_ALL (status=ok, owner_authored=False) update is inert and MUST NOT brick active binding (L5943).",
    )

    # 6.2 #60 (L5957 or->and), #85 (L6625 or->and), #157 & #172 (L6626): Forward-only 0x15 on idx>=1 of final active B_1 -> ORIGIN_STATUS_INCOMPLETE!
    rb_60 = bd11._build_autonomous_origin_rebind_fixture("mc3-idx60", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    rb_60["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_60["chain"]["txs"].pop(rb_60["_t_rebind_txid"], None)
    rb_60["origin_bundle"]["voluntary_rebind_bindings"] = []
    b1_u60 = rb_60["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u60.append(_name_upd("id/alice-v1", rb_60["_b1_pol"], {}, txid=_h32("idx60-fwd"), height=749500, prev_txid=b1_u60[-1]["txid"], prev_pol=rb_60["_b1_pol"], opreturn_hex=_fwd_0x15("idx60")))
    add(
        "d19-mc3-idx-active-fwd-0x15-incomplete",
        ["SL-LDGR-010"],
        "origin_status",
        {"chain": rb_60["chain"], "origin_bundle": rb_60["origin_bundle"], "trusted_origin_issuer_pins": rb_60["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Owner-authored forward-only 0x15 frame at idx>=1 of final active binding MUST fail closed ORIGIN_STATUS_INCOMPLETE (kills L5957, L6625, L6626).",
    )

    # 6.3 #61 (L5973 and->or): Pre-h_bind 0x13 update (h=749008 < h_bind=749010) referencing omitted b2_reg -> ignored -> ADMIT_AUTONOMOUS!
    rb_61 = bd11._build_autonomous_origin_rebind_fixture("mc3-c13-61", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    rb_61["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_61["origin_bundle"]["voluntary_rebind_bindings"] = []
    b1_u61 = rb_61["chain"]["names"]["id/alice-v1"]["updates"]
    op13_early = sl.encode_opreturn(0x13, _h32("early13-cid"), b2_reg_txid_hex=_h32("early13-miss"), b2_reg_vout=0, delay_blocks=144).hex()
    u_e61 = _name_upd("id/alice-v1", rb_61["_b1_pol"], {}, txid=_h32("early13-tx"), height=749008, prev_txid=b1_u61[0]["txid"], prev_pol=rb_61["_b1_pol"], opreturn_hex=op13_early)
    b1_u61.insert(1, u_e61)
    b1_u61[2]["prev_input"]["txid"] = u_e61["txid"]
    add(
        "d19-mc3-collect-0x13-pre-hbind-ignored-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_61["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_61["origin_bundle"], "trusted_origin_issuer_pins": rb_61["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "0x13 update confirmed strictly before h_bind (e[0] < min_h) MUST be ignored by _collect_0x13_events (L5973).",
    )

    # 6.4 #8 (L5988 >= -> >): 2-hop rebind B_1 -> B_2 -> B_3 with max_automaton_steps=2 (seen_binding_regs==2 rejects B_2->B_3!)
    rb_8 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-8", h_offer=749450, h_13=749500, h_act=749644, tip_h=749950)
    b3_k8 = _kp("v13-8-b3")
    b3_pol8 = {"kind": "key", "pk": b3_k8["comp"]}
    b3_reg8 = {"txid": _h32("v13-8-b3reg"), "vout": 0}
    b3_off8 = _h32("v13-8-b3off")
    b3_reb8 = _h32("v13-8-b3reb")
    b3_obj8 = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": b3_off8, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS_MAIN, "name": "id/alice-v3-8", "network": "main", "origin_id": rb_8["_oid"],
        "owner_policy": b3_pol8, "registration": b3_reg8, "seq": 3, "supersedes_binding_id": rb_8["_b2_id"],
        "type": "seallink-name-binding/1",
    }
    b3_id8 = sl.object_id(b3_obj8)
    op13_8 = sl.encode_opreturn(0x13, b3_id8, b2_reg_txid_hex=b3_reg8["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    rb_8["chain"]["names"]["id/alice-v3-8"] = {
        "registration": b3_reg8,
        "updates": [
            {"confirmed_height": 749650, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(b3_pol8)), name=b"id/alice-v3-8", rand=b"\x05" * 20, value=b"{}").hex(), "owner_policy": b3_pol8, "txid": b3_reg8["txid"], "vout": 0},
            _name_upd("id/alice-v3-8", b3_pol8, {}, txid=b3_off8, height=749660, prev_txid=b3_reg8["txid"], prev_pol=b3_pol8, version=0x7100),
            _name_upd("id/alice-v3-8", b3_pol8, {"link": {"origin": rb_8["_oid"]}}, txid=_h32("v13-8-b3act"), height=749850, prev_txid=b3_off8, prev_pol=b3_pol8),
        ],
    }
    u_b2l8 = rb_8["chain"]["names"]["id/alice-v2"]["updates"][-1]
    rb_8["chain"]["names"]["id/alice-v2"]["updates"].append(_name_upd("id/alice-v2", rb_8["_b2_pol"], {}, txid=b3_reb8, height=749700, prev_txid=u_b2l8["txid"], prev_pol=rb_8["_b2_pol"], opreturn_hex=op13_8, version=0x7100))
    rb_8["chain"]["txs"][b3_reg8["txid"]] = {
        "confirmed_height": 749650,
        "outputs": {"0": {"script_pubkey_hex": rb_8["chain"]["names"]["id/alice-v3-8"]["updates"][0]["output_script_hex"], "spent_by_txid": b3_off8}},
    }
    rb_8["chain"]["txs"][b3_off8] = {
        "confirmed_height": 749660, "version": 0x7100,
        "inputs": [rm.make_policy_input(b3_reg8["txid"], 0, b3_pol8)],
        "outputs": {
            "0": {"script_pubkey_hex": rb_8["chain"]["names"]["id/alice-v3-8"]["updates"][1]["output_script_hex"]},
            "1": {"script_pubkey_hex": _spk_hex(b3_pol8), "spent_by_txid": b3_reb8},
        },
    }
    rb_8["chain"]["txs"][u_b2l8["txid"]] = {
        "confirmed_height": u_b2l8["confirmed_height"],
        "outputs": {"0": {"script_pubkey_hex": u_b2l8["output_script_hex"], "spent_by_txid": b3_reb8}},
    }
    rb_8["chain"]["txs"][b3_reb8] = {
        "confirmed_height": 749700, "version": 0x7100,
        "inputs": [rm.make_policy_input(u_b2l8["txid"], 0, rb_8["_b2_pol"]), rm.make_policy_input(b3_off8, 1, b3_pol8)],
        "outputs": {
            "0": {"script_pubkey_hex": rb_8["chain"]["names"]["id/alice-v2"]["updates"][-1]["output_script_hex"]},
            "1": {"script_pubkey_hex": op13_8, "value_sat": 0},
        },
    }
    rb_8["origin_bundle"]["voluntary_rebind_bindings"].append(b3_obj8)
    add(
        "d19-mc3-v13-seen-binding-regs-exact-cap-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"at_height": 749750, "chain": rb_8["chain"], "max_automaton_steps": 2, "origin_bundle": rb_8["origin_bundle"], "trusted_origin_issuer_pins": rb_8["trusted_origin_issuer_pins"]},
        "REFUSE",
        "RECOVERY_FORBIDDEN",
        "D28-FIX-08: B_2 gets its own two-step budget on promotion. The second proposal is still pending.",
    )

    # 6.5 #9 (D22-FIX-17, L6903 h_b2tx >= h_13 -> >): Missing b2_nrec, but b2_reg tx confirmed at EXACT h_13 -> cannot have T_offer < h_13 -> inert (ADMIT_AUTONOMOUS on B_1)!
    rb_9 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-9", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    b2_reg_tx9 = rb_9["_b2"]["registration"]["txid"]
    fu_spk9 = rb_9["chain"]["names"]["id/alice-v2"]["updates"][0]["output_script_hex"]
    nn_9_tx = _h32("mc3-v13-9-nn")
    nn_9_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(_spk_hex(rb_9["_b2_pol"])), hash20=sl.hash160(b"\x07" * 20 + b"id/alice-v2")).hex()
    rb_9["chain"]["names"].pop("id/alice-v2")
    rb_9["chain"]["txs"].pop(rb_9["_t_offer_txid"], None)
    rb_9["chain"]["txs"][nn_9_tx] = {
        "confirmed_height": 749488, "version": 0x7100,
        "outputs": {"0": {"script_pubkey_hex": nn_9_spk, "spent_by_txid": b2_reg_tx9, "value_sat": 1000000}},
    }
    rb_9["chain"]["txs"][b2_reg_tx9] = {
        "confirmed_height": 749500, "version": 0x7100,
        "inputs": [{**rm.make_policy_input(nn_9_tx, 0, rb_9["_b2_pol"]), "prevout_script_pubkey_hex": nn_9_spk}],
        "outputs": {"0": {"script_pubkey_hex": fu_spk9, "value_sat": 1000000}},
    }
    # Point tx13's non-B_1 input to a plain fee UTXO instead of deleted _t_offer_txid
    rb_9["chain"]["txs"][rb_9["_t_rebind_txid"]]["inputs"] = [
        i for i in rb_9["chain"]["txs"][rb_9["_t_rebind_txid"]]["inputs"]
        if i.get("prev_txid") != rb_9["_t_offer_txid"]
    ]
    add(
        "d19-mc3-v13-missing-b2nrec-same-height-fu-incomplete",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_9["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_9["origin_bundle"], "trusted_origin_issuer_pins": rb_9["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D22-FIX-17 (SPEC-04:241,244): Missing b2_nrec with b2_reg NAME_FIRSTUPDATE confirmed at h_b2tx == h_13 cannot have any T_offer < h_13 and MUST be deterministically inert (kills L6903 >= -> >).",
    )

    # 6.6 #10 (L6020 <= h_13 -> <): u_1(749420, unavailable) -> u_2=T_offer(749450) -> u_3(h_13, bad_pol) -> baseline rejected at L6124 (ADMIT B_1), mutant hits L5038 INCOMPLETE!
    rb_10 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-10", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    b2_bad10 = {"kind": "key", "pk": _kp("v13-10-bad")["comp"]}
    b2_reg10 = rb_10["_b2"]["registration"]
    t_off10 = rb_10["_t_offer_txid"]
    u_un10 = _h32("v13-10-unavail")
    rb_10["chain"]["names"]["id/alice-v2"]["updates"] = [
        rb_10["chain"]["names"]["id/alice-v2"]["updates"][0],
        _name_upd("id/alice-v2", rb_10["_b2_pol"], {}, txid=u_un10, height=749420, prev_txid=b2_reg10["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}),
        _name_upd("id/alice-v2", rb_10["_b2_pol"], {}, txid=t_off10, height=749450, prev_txid=u_un10, prev_pol=rb_10["_b2_pol"], version=0x7100),
        _name_upd("id/alice-v2", b2_bad10, {}, txid=_h32("v13-10-h13chg"), height=749500, prev_txid=t_off10, prev_pol=rb_10["_b2_pol"]),
    ]
    add(
        "d19-mc3-v13-b2-spk-change-at-exact-h13-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_10["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_10["origin_bundle"], "trusted_origin_issuer_pins": rb_10["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "B_2 owner_policy change at exact h == h_13 MUST be included in b2_upds (L6020) and deterministically reject 0x13 before invariant check.",
    )

    # 6.7 #11 (D22-FIX-17): Monotonic b2_fu and T_offer both at exact h_13 -> T_offer not strictly < h_13 -> deterministically inert (ADMIT_AUTONOMOUS on B_1)!
    rb_11 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-11", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    rb_11["chain"]["names"]["id/alice-v2"]["updates"][0]["confirmed_height"] = 749500
    rb_11["chain"]["names"]["id/alice-v2"]["updates"][1]["confirmed_height"] = 749500
    rb_11["chain"]["txs"][rb_11["_t_offer_txid"]]["confirmed_height"] = 749500
    add(
        "d19-mc3-v13-b2-fu-exact-h13-incomplete",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_11["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_11["origin_bundle"], "trusted_origin_issuer_pins": rb_11["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D22-FIX-17: Monotonic b2_fu and T_offer confirmed at exact h_13 (no T_offer < h_13) MUST be deterministically inert, keeping B_1 active.",
    )

    # 6.8 #12 (L6088 pvout < 0 -> <=): Consent outpoint at vout == 0 on T_offer -> ADMIT id/alice-v2!
    rb_12 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-12", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    t_off12 = rb_12["_t_offer_txid"]
    t_reb12 = rb_12["_t_rebind_txid"]
    b2_12 = {**rb_12["_b2"], "consent_outpoint": {"txid": t_off12, "vout": 0}}
    b2_12_id = sl.object_id(b2_12)
    op13_12 = sl.encode_opreturn(0x13, b2_12_id, b2_reg_txid_hex=b2_12["registration"]["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    rb_12["chain"]["names"]["id/alice-v2"]["updates"][1]["vout"] = 1
    rb_12["chain"]["names"]["id/alice-v2"]["updates"][2]["prev_input"]["vout"] = 1
    rb_12["chain"]["txs"][t_off12]["outputs"] = {"0": {"script_pubkey_hex": _spk_hex(rb_12["_b2_pol"]), "spent_by_txid": t_reb12}}
    for inp_12 in rb_12["chain"]["txs"][t_reb12]["inputs"]:
        if inp_12.get("prev_txid") == t_off12:
            inp_12["prev_vout"] = 0
    rb_12["chain"]["names"]["id/alice-v1"]["updates"][-1]["opreturn_hex"] = op13_12
    rb_12["chain"]["txs"][t_reb12]["opreturn_hex"] = op13_12
    rb_12["origin_bundle"]["voluntary_rebind_bindings"] = [b2_12]
    add(
        "d19-mc3-v13-consent-outpoint-vout-zero-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_12["chain"], "expect_active_name": "id/alice-v2", "origin_bundle": rb_12["origin_bundle"], "trusted_origin_issuer_pins": rb_12["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "T_offer consent_outpoint at exact vout == 0 MUST pass pvout < 0 (L6088) and promote voluntary rebind.",
    )

    # 6.9 #62 (L6026), #65 (L6067), #66 (L6069), #67 (L6109): Isolated 0x13 on-chain validation rejects -> ADMIT staying on B_1!
    # D24-FIX-21 (M-15): Physically mineable version=2 non-name tx carrying 0x13 (zero consensus-impossible version=2 name txs!).
    rb_62 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-62", h_offer=749450, h_13=749500, h_act=None, tip_h=749700, t_rebind_version=2)
    add(
        "d19-mc3-v13-u13-version2-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_62["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_62["origin_bundle"], "trusted_origin_issuer_pins": rb_62["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D24-FIX-21 (M-15 / SPEC-04 §6.1): Physically valid non-name version=2 tx carrying 0x13 MUST remain inert while keeping B_1 active.",
    )

    rb_63 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-63", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700, rotate_b1_before_13=True)
    # Corrupt custody on b1_rot1 (index 2: b1_pol -> b1_pol2 with sighash [0x02] -> custody_broken=True!)
    rb_63["chain"]["names"]["id/alice-v1"]["updates"][2]["prev_input"]["sighash_bytes"] = [0x02]
    add(
        "d19-mc3-v13-b1-custody-broken-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_63["chain"], "origin_bundle": rb_63["origin_bundle"], "trusted_origin_issuer_pins": rb_63["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "D20-FIX-23 (R19-4 M-33): Broken-custody transfer on initial B_1 (status=ok, custody_broken=True) MUST reject 0x13 AND refuse ORIGIN_BINDING_INVALID identically to voluntary bindings.",
    )

    rb_65 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-65", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    rm.normalize_chain_fixture(rb_65["chain"], wire_context=rb_65, strip_bare_opreturn=True)
    rb_65["chain"]["txs"][rb_65["_t_rebind_txid"]].pop("confirmed_height", None)
    rb_65["chain"]["txs"][rb_65["_t_rebind_txid"]].pop("block_hash", None)
    rb_65["chain"]["txs"][rb_65["_t_rebind_txid"]].pop("block_time", None)
    add(
        "d19-mc3-v13-tx13-height-mismatch-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_65["chain"], "origin_bundle": rb_65["origin_bundle"], "trusted_origin_issuer_pins": rb_65["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D20-FIX-02(d): Confirmed 0x13 tx13 missing confirmed_height/block_hash MUST fail closed ORIGIN_STATUS_INCOMPLETE (zero silent drop).",
        normalize_chain=False,
        allow_malformed_chain=True,
    )

    rb_66 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-66", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    tx13_66 = rb_66["chain"]["txs"][rb_66["_t_rebind_txid"]]
    tx13_66["outputs"]["0"] = {"script_pubkey_hex": tx13_66.pop("opreturn_hex"), "value_sat": 0}
    tx13_66["outputs"]["1"] = {"script_pubkey_hex": rb_66["chain"]["names"]["id/alice-v1"]["updates"][2]["output_script_hex"], "value_sat": 1000000}
    tx13_66["inputs"][0]["witness"][0] = tx13_66["inputs"][0]["witness"][0][:-2] + "02"  # physically mineable SIGHASH_NONE (fails Witness Profile W!)
    u1_v1_66 = rb_66["chain"]["names"]["id/alice-v1"]["updates"][1]
    tx13_66["inputs"][2]["prevout_script_pubkey_hex"] = u1_v1_66["output_script_hex"]
    rb_66["chain"]["txs"].setdefault(u1_v1_66["txid"], {"confirmed_height": u1_v1_66["confirmed_height"], "outputs": {}})["outputs"]["0"] = {
        "script_pubkey_hex": u1_v1_66["output_script_hex"],
        "spent_by_txid": rb_66["_t_rebind_txid"],
        "value_sat": 1000000,
    }
    add(
        "d19-mc3-v13-tx13-bad-witness-w-rejected",
        ["SL-ORIG-017", "SL-LDGR-005"],
        "origin_status",
        {"_preserve_bad_witness_txids": [rb_66["_t_rebind_txid"]], "chain": rb_66["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_66["origin_bundle"], "trusted_origin_issuer_pins": rb_66["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "tx13 failing Witness Profile W MUST be rejected by L6069.",
    )

    rb_67 = bd11._build_autonomous_origin_rebind_fixture("mc3-v13-67", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    _u_off_67 = rb_67["chain"]["names"]["id/alice-v2"]["updates"][1]
    _u_off_67["prev_input"]["sighash_bytes"] = [0x02]
    # D24-FIX-15 (H-5 / D-01): Synchronize materialized tx witness sighash byte with prev_input.sighash_bytes!
    for _inp_67 in rb_67["chain"]["txs"][_u_off_67["txid"]].get("inputs", []):
        if _inp_67.get("prev_txid") == _u_off_67["prev_input"]["txid"] and _inp_67.get("prev_vout") == _u_off_67["prev_input"]["vout"]:
            _w_67 = _inp_67.get("witness")
            if isinstance(_w_67, list) and _w_67 and isinstance(_w_67[0], str) and len(_w_67[0]) >= 2:
                _w_67[0] = _w_67[0][:-2] + "02"
    add(
        "d19-mc3-v13-t-offer-non-owner-authored-rejected",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_67["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_67["origin_bundle"], "trusted_origin_issuer_pins": rb_67["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "T_offer signed without SIGHASH_ALL (status=ok, owner_authored=False) MUST be rejected by L6109.",
    )

    # =========================================================================
    # SECTION 7: _apply_0x10_cancel_rec & _apply_0x10_cancel_reb (#69, #147-150, #165-166)
    # =========================================================================
    # 7.1 #147 & #165 (L6166): Phase 4b _apply_0x10_cancel_rec returns INCOMPLETE via future unavailable update BEFORE u_10 at eval_h == h_r!
    rb_147 = bd11._build_autonomous_origin_rebind_fixture("mc3-ap147", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_147["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_147["chain"]["txs"].pop(rb_147["_t_rebind_txid"], None)
    rb_147["origin_bundle"]["voluntary_rebind_bindings"] = []
    _, cid_147, _ = _attach_0x0c_recovery(rb_147, "ap147", rec_name="id/alice-rec-147", rec_pol={"kind": "key", "pk": _kp("ap147-r")["comp"]}, h_r=749600, h_fu=749580, h_self=749590)
    b1_u147 = rb_147["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u147.append(_name_upd("id/alice-v1", rb_147["_b1_pol"], {}, txid=_h32("ap147-unav"), height=749600, prev_txid=b1_u147[-1]["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}))
    b1_u147.append(_name_upd("id/alice-v1", rb_147["_b1_pol"], {}, txid=_h32("ap147-c10"), height=749600, prev_txid=b1_u147[-1]["txid"], prev_pol=rb_147["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, cid_147).hex()))
    add(
        "d19-mc3-apply-0x10-rec-incomplete-refuse",
        ["SL-ORIG-014"],
        "origin_status",
        {"at_height": 749600, "chain": rb_147["chain"], "origin_bundle": rb_147["origin_bundle"], "trusted_origin_issuer_pins": rb_147["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Unavailable authorship during Phase 4b _apply_0x10_cancel_rec MUST refuse ORIGIN_STATUS_INCOMPLETE (kills L6166 pass & wrong-code).",
    )

    # 7.2 #148 (L6177 return False,None -> True,None): Non-cancelling event at 749650 during pending_rec under exact max_automaton_steps=2!
    rb_148 = bd11._build_autonomous_origin_rebind_fixture("mc3-ap148", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_148["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_148["origin_bundle"]["voluntary_rebind_bindings"] = []
    _attach_0x0c_recovery(rb_148, "ap148", rec_name="id/alice-rec-148", rec_pol={"kind": "key", "pk": _kp("ap148-r")["comp"]}, h_r=749600, h_fu=749580, h_self=749590)
    no_reg148 = _h32("ap148-noreg")
    rb_148["chain"]["absent_txids"] = [no_reg148]
    b1_u148 = rb_148["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u148.append(_name_upd("id/alice-v1", rb_148["_b1_pol"], {}, txid=_h32("ap148-noop"), height=749650, prev_txid=b1_u148[-1]["txid"], prev_pol=rb_148["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x13, _h32("ap148-badc"), b2_reg_txid_hex=no_reg148, b2_reg_vout=0, delay_blocks=144).hex()))
    add(
        "d19-mc3-apply-0x10-rec-no-cancel-zero-step-admit",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": rb_148["chain"], "expect_active_name": "id/alice-rec-148", "max_automaton_steps": 2, "origin_bundle": rb_148["origin_bundle"], "trusted_origin_issuer_pins": rb_148["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Non-cancelling event during pending_rec returns (False, None) at L6177 without consuming a state step under max_automaton_steps=2.",
    )

    # 7.3 #69 (L6201 or->and), #149 & #166 (L6202): Phase 4b _apply_0x10_cancel_reb with c_b1=="INCOMPLETE", c_b2=="NONE" at eval_h == h_13!
    rb_69 = bd11._build_autonomous_origin_rebind_fixture("mc3-ap69", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b1_u69 = rb_69["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u69.append(_name_upd("id/alice-v1", rb_69["_b1_pol"], {}, txid=_h32("ap69-unav"), height=749500, prev_txid=b1_u69[-1]["txid"], prev_vout=b1_u69[-1]["vout"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}))
    b1_u69.append(_name_upd("id/alice-v1", rb_69["_b1_pol"], {}, txid=_h32("ap69-c10"), height=749500, prev_txid=b1_u69[-1]["txid"], prev_pol=rb_69["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, rb_69["_b2_id"]).hex()))
    add(
        "d19-mc3-apply-0x10-reb-b1-incomplete-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"at_height": 749500, "chain": rb_69["chain"], "origin_bundle": rb_69["origin_bundle"], "trusted_origin_issuer_pins": rb_69["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Unavailable authorship on B_1 during Phase 4b _apply_0x10_cancel_reb (c_b1==INCOMPLETE, c_b2==NONE) MUST refuse ORIGIN_STATUS_INCOMPLETE (kills L6201, L6202).",
    )

    # 7.4 #150 (L6212 return False,None -> True,None): Non-cancelling event at 749550 during pending_reb under exact max_automaton_steps=2!
    rb_150 = bd11._build_autonomous_origin_rebind_fixture("mc3-ap150", h_offer=749450, h_13=749500, h_act=749644, tip_h=749800)
    no_reg150 = _h32("ap150-noreg")
    rb_150["chain"]["absent_txids"] = [no_reg150]
    b1_u150 = rb_150["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u150.append(_name_upd("id/alice-v1", rb_150["_b1_pol"], {}, txid=_h32("ap150-noop"), height=749550, prev_txid=b1_u150[-1]["txid"], prev_vout=b1_u150[-1]["vout"], prev_pol=rb_150["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x13, _h32("ap150-badc"), b2_reg_txid_hex=no_reg150, b2_reg_vout=0, delay_blocks=144).hex()))
    add(
        "d19-mc3-apply-0x10-reb-no-cancel-zero-step-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_150["chain"], "expect_active_name": "id/alice-v2", "max_automaton_steps": 2, "origin_bundle": rb_150["origin_bundle"], "trusted_origin_issuer_pins": rb_150["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Non-cancelling event during pending_reb returns (False, None) at L6212 without consuming a state step under max_automaton_steps=2.",
    )

    # =========================================================================
    # SECTION 8: Automaton & Post-Automaton (_add_cand: #14-19, #70-72, #75-86, #151-155, #158, #167-170, #173)
    # =========================================================================
    # 8.1 #70 (L6233 and->or): Emancipated ward with 9 harmless post-cap renewals under max_automaton_steps=1 (max_total_iters=8)!
    of_70 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_70["chain"], height=750100)
    init_pol_70 = of_70["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s70 = {"kind": "key", "pk": _kp("em70-s")["comp"]}
    val_leo_70 = {"link": {"origin": of_70["_origin_id"]}}
    _add_cap_to_ward(of_70, "em70", k_s70, h_cap=750002)
    leo_u70 = of_70["chain"]["names"]["id/child-leo"]["updates"]
    # Handover transfer + self-update in SAME block 750004 (1 state step), then 9 renewals at 750010..750018!
    leo_u70.append(_name_upd("id/child-leo", k_s70, val_leo_70, txid=_h32("em70-x"), height=750004, prev_txid=leo_u70[-1]["txid"], prev_pol=init_pol_70))
    leo_u70.append(_name_upd("id/child-leo", k_s70, val_leo_70, txid=_h32("em70-s"), height=750004, prev_txid=leo_u70[-1]["txid"], prev_pol=k_s70))
    for i_ren in range(9):
        leo_u70.append(_name_upd("id/child-leo", k_s70, val_leo_70, txid=_h32(f"em70-r-{i_ren}"), height=750010 + i_ren, prev_txid=leo_u70[-1]["txid"], prev_pol=k_s70))
    add(
        "d19-mc3-automaton-post-autonomous-skips-renewal-scheduling",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_70["chain"], "max_automaton_steps": 1, "origin_bundle": of_70["origin_bundle"], "trusted_origin_issuer_pins": of_70["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Once is_autonomous=True, L6233 MUST stop scheduling post-cap renewals so 9 renewals do not exhaust max_total_iters=8.",
    )

    # 8.2 #71 (L6249 is_policy_chg [or->and] is_post_cap or is_post_maj): Self-update at 750005 (is_policy_chg=False, is_post_cap=True, is_post_maj=False) followed by broken-custody at 750006!
    of_71 = rm._base_origin_fixture()
    init_pol_71 = of_71["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s71a = {"kind": "key", "pk": _kp("em71-a")["comp"]}
    k_s71b = {"kind": "key", "pk": _kp("em71-b")["comp"]}
    val_leo_71 = {"link": {"origin": of_71["_origin_id"]}}
    _add_cap_to_ward(of_71, "em71", k_s71a, h_cap=750002)
    leo_u71 = of_71["chain"]["names"]["id/child-leo"]["updates"]
    leo_u71.append(_name_upd("id/child-leo", k_s71a, val_leo_71, txid=_h32("em71-x"), height=750004, prev_txid=leo_u71[-1]["txid"], prev_pol=init_pol_71))
    leo_u71.append(_name_upd("id/child-leo", k_s71a, val_leo_71, txid=_h32("em71-s"), height=750005, prev_txid=leo_u71[-1]["txid"], prev_pol=k_s71a))
    leo_u71.append(_name_upd("id/child-leo", k_s71b, val_leo_71, txid=_h32("em71-rot"), height=750006, prev_txid=leo_u71[-1]["txid"], prev_pol=k_s71a))
    leo_u71.append(_name_upd("id/child-leo", k_s71b, val_leo_71, txid=_h32("em71-rot-ack"), height=750007, prev_txid=leo_u71[-1]["txid"], prev_pol=k_s71b))
    add(
        "d19-mc3-automaton-schedules-post-cap-self-update-sticky",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_71["chain"], "origin_bundle": of_71["origin_bundle"], "trusted_origin_issuer_pins": of_71["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Post-cap same-policy self-update (is_policy_chg=False, is_post_cap=True) MUST be scheduled so sticky State 4 latches at 750005 before clean rotation to k_s71b at 750006.",
    )

    # 8.3 #72 (L6309 and->or): Already-autonomous ward (h_em=750005) rotates to init_pol at 750008, then back to subj_p2 at 750015 where 0x0c + 0x10 cancel happens!
    of_72 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_72["chain"], height=750300)
    init_pol_72 = of_72["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_s72a = {"kind": "key", "pk": _kp("em72-a")["comp"]}
    k_s72b = {"kind": "key", "pk": _kp("em72-b")["comp"]}
    k_r72 = {"kind": "key", "pk": _kp("em72-rec")["comp"]}
    val_leo_72 = {"link": {"origin": of_72["_origin_id"]}}
    _add_cap_to_ward(of_72, "em72", k_s72a, h_cap=750002)
    _, cid_72, _ = _attach_0x0c_recovery(of_72, "em72", rec_name="id/leo-rec-72", rec_pol=k_r72, h_r=750015, h_fu=750010, h_self=750012)
    leo_u72 = of_72["chain"]["names"]["id/child-leo"]["updates"]
    leo_u72.append(_name_upd("id/child-leo", k_s72a, val_leo_72, txid=_h32("em72-x"), height=750004, prev_txid=leo_u72[-1]["txid"], prev_pol=init_pol_72))
    leo_u72.append(_name_upd("id/child-leo", k_s72a, val_leo_72, txid=_h32("em72-s"), height=750005, prev_txid=leo_u72[-1]["txid"], prev_pol=k_s72a))
    leo_u72.append(_name_upd("id/child-leo", init_pol_72, val_leo_72, txid=_h32("em72-back"), height=750008, prev_txid=leo_u72[-1]["txid"], prev_pol=k_s72a))
    leo_u72.append(_name_upd("id/child-leo", k_s72b, val_leo_72, txid=_h32("em72-p2"), height=750015, prev_txid=leo_u72[-1]["txid"], prev_pol=init_pol_72))
    leo_u72.append(_name_upd("id/child-leo", k_s72b, val_leo_72, txid=_h32("em72-c10"), height=750015, prev_txid=leo_u72[-1]["txid"], prev_pol=k_s72b, opreturn_hex=sl.encode_opreturn(0x10, cid_72).hex()))
    add(
        "d19-mc3-automaton-phase1-already-autonomous-no-hem-overwrite",
        ["SL-ORIG-011", "SL-ORIG-014"],
        "origin_status",
        {"chain": of_72["chain"], "expect_active_name": "id/child-leo", "origin_bundle": of_72["origin_bundle"], "trusted_origin_issuer_pins": of_72["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "Phase 1 MUST skip re-running emancipation once is_autonomous=True (L6309) so h_emancipated is not overwritten to 750015.",
    )

    # 8.4 #151 & #167 (L6268): Truncated B_1 at first_error_height=749743==win_end during pending_rec + earlier 0x10 cancel with assert_binding_id==cand_id!
    rb_151 = bd11._build_autonomous_origin_rebind_fixture("mc3-pr151", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_151["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_151["chain"]["txs"].pop(rb_151["_t_rebind_txid"], None)
    rb_151["origin_bundle"]["voluntary_rebind_bindings"] = []
    _, cid_151, _ = _attach_0x0c_recovery(rb_151, "pr151", rec_name="id/alice-rec-151", rec_pol={"kind": "key", "pk": _kp("pr151-r")["comp"]}, h_r=749600, h_fu=749580, h_self=749590)
    b1_u151 = rb_151["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u151.append(_name_upd("id/alice-v1", rb_151["_b1_pol"], {}, txid=_h32("pr151-c10"), height=749650, prev_txid=b1_u151[-1]["txid"], prev_pol=rb_151["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, cid_151).hex()))
    rb_151["chain"]["names"]["id/alice-v1"]["history_truncated"] = True
    rb_151["chain"]["names"]["id/alice-v1"]["first_error_height"] = 749743
    add(
        "d19-mc3-pending-rec-b1-truncated-at-win-end-incomplete",
        ["SL-ORIG-014"],
        "origin_status",
        {"assert_binding_id": cid_151, "chain": rb_151["chain"], "origin_bundle": rb_151["origin_bundle"], "trusted_origin_issuer_pins": rb_151["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Truncated B_1 at first_error_height==win_end during pending_rec MUST refuse ORIGIN_STATUS_INCOMPLETE at L6268 before 0x10 cancel -> RECOVERY_FORBIDDEN.",
    )

    # 8.5 #14 (L6270 uh <= win_end -> <): Unavailable update on B_1 at EXACT uh == win_end (749743) during pending_rec + 0x10 at 749650 + assert_binding_id==cand_id!
    rb_14 = bd11._build_autonomous_origin_rebind_fixture("mc3-pr14", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_14["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_14["chain"]["txs"].pop(rb_14["_t_rebind_txid"], None)
    rb_14["origin_bundle"]["voluntary_rebind_bindings"] = []
    _, cid_14, _ = _attach_0x0c_recovery(rb_14, "pr14", rec_name="id/alice-rec-14", rec_pol={"kind": "key", "pk": _kp("pr14-r")["comp"]}, h_r=749600, h_fu=749580, h_self=749590)
    b1_u14 = rb_14["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u14.append(_name_upd("id/alice-v1", rb_14["_b1_pol"], {}, txid=_h32("pr14-c10"), height=749650, prev_txid=b1_u14[-1]["txid"], prev_pol=rb_14["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, cid_14).hex()))
    b1_u14.append(_name_upd("id/alice-v1", rb_14["_b1_pol"], {}, txid=_h32("pr14-unav"), height=749743, prev_txid=b1_u14[-1]["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}))
    add(
        "d19-mc3-pending-rec-unavail-exact-win-end-incomplete",
        ["SL-ORIG-014"],
        "origin_status",
        {"assert_binding_id": cid_14, "chain": rb_14["chain"], "origin_bundle": rb_14["origin_bundle"], "trusted_origin_issuer_pins": rb_14["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Unavailable authorship on B_1 at exact uh == win_end during pending_rec MUST refuse ORIGIN_STATUS_INCOMPLETE at L6270 before 0x10 cancel.",
    )

    # 8.6 #152 & #168 (L6280): Truncated B_2 at first_error_height=749600 (<= win_end_r) during pending_reb + 0x10 cancel on B_1 at 749550!
    rb_152 = bd11._build_autonomous_origin_rebind_fixture("mc3-rb152", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    rb_152["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    rb_152["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749600
    b1_u152 = rb_152["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u152.append(_name_upd("id/alice-v1", rb_152["_b1_pol"], {}, txid=_h32("rb152-c10"), height=749550, prev_txid=b1_u152[-1]["txid"], prev_vout=b1_u152[-1]["vout"], prev_pol=rb_152["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, rb_152["_b2_id"]).hex()))
    add(
        "d19-mc3-pending-reb-b2-truncated-post-cancel-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_152["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_152["origin_bundle"], "trusted_origin_issuer_pins": rb_152["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D20-FIX-02(a): B_2 truncated strictly AFTER B_1's 0x10 cancel (749600 > 749550) MUST NOT brick B_1.",
    )

    # 8.7 #15: Unavailable B_2 at exact ih == 749643 strictly AFTER B_1's 0x10 cancel at 749550 MUST NOT brick B_1 (D20-FIX-02(a))!
    rb_15 = bd11._build_autonomous_origin_rebind_fixture("mc3-rb15", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b2_u15 = rb_15["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u15.append(_name_upd("id/alice-v2", rb_15["_b2_pol"], {}, txid=_h32("rb15-unav"), height=749643, prev_txid=b2_u15[-1]["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}))
    b1_u15 = rb_15["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u15.append(_name_upd("id/alice-v1", rb_15["_b1_pol"], {}, txid=_h32("rb15-c10"), height=749550, prev_txid=b1_u15[-1]["txid"], prev_vout=b1_u15[-1]["vout"], prev_pol=rb_15["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, rb_15["_b2_id"]).hex()))
    add(
        "d19-mc3-pending-reb-b2-unavail-post-cancel-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_15["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_15["origin_bundle"], "trusted_origin_issuer_pins": rb_15["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D20-FIX-02(a): Unavailable authorship on B_2 strictly AFTER B_1's 0x10 cancel (749643 > 749550) MUST NOT brick B_1.",
    )

    # 8.8 #16: Forward-only 0x15 on B_2 at exact ih == 749643 strictly AFTER B_1's 0x10 cancel at 749550 MUST NOT brick B_1 (D20-FIX-02(a))!
    rb_16 = bd11._build_autonomous_origin_rebind_fixture("mc3-rb16", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b2_u16 = rb_16["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u16.append(_name_upd("id/alice-v2", rb_16["_b2_pol"], {}, txid=_h32("rb16-fwd"), height=749643, prev_txid=b2_u16[-1]["txid"], prev_pol=rb_16["_b2_pol"], opreturn_hex=_fwd_0x15("rb16")))
    b1_u16 = rb_16["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u16.append(_name_upd("id/alice-v1", rb_16["_b1_pol"], {}, txid=_h32("rb16-c10"), height=749550, prev_txid=b1_u16[-1]["txid"], prev_vout=b1_u16[-1]["vout"], prev_pol=rb_16["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, rb_16["_b2_id"]).hex()))
    add(
        "d19-mc3-pending-reb-b2-fwd-0x15-post-cancel-admit",
        ["SL-ORIG-017", "SL-LDGR-010"],
        "origin_status",
        {"chain": rb_16["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_16["origin_bundle"], "trusted_origin_issuer_pins": rb_16["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D20-FIX-02(a): Forward-only 0x15 on B_2 strictly AFTER B_1's 0x10 cancel (749643 > 749550) MUST NOT brick B_1.",
    )

    # 8.9 #17, #18, #154, #170 (L7221 cur_h <= ih <= next_h_bound < deadline):
    # D22-FIX-17 (SPEC-04:259): Dummy rejected 0x13 at 749642 (advancing cur_h=749643) + dummy 0x13 at 749643 (setting next_h_bound=749643 < deadline 749644!) + unavailable B_1 at exact 749643!
    rb_17 = bd11._build_autonomous_origin_rebind_fixture("mc3-un17", h_offer=749450, h_13=749500, h_act=749644, tip_h=749800)
    no_reg17 = _h32("un17-noreg")
    rb_17["chain"]["absent_txids"] = [no_reg17]
    b1_u17 = rb_17["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u17.append(_name_upd("id/alice-v1", rb_17["_b1_pol"], {}, txid=_h32("un17-dum1"), height=749642, prev_txid=b1_u17[-1]["txid"], prev_vout=b1_u17[-1]["vout"], prev_pol=rb_17["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x13, _h32("un17-badc1"), b2_reg_txid_hex=no_reg17, b2_reg_vout=0, delay_blocks=144).hex()))
    b1_u17.append(_name_upd("id/alice-v1", rb_17["_b1_pol"], {}, txid=_h32("un17-dum2"), height=749643, prev_txid=b1_u17[-1]["txid"], prev_vout=b1_u17[-1]["vout"], prev_pol=rb_17["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x13, _h32("un17-badc2"), b2_reg_txid_hex=no_reg17, b2_reg_vout=0, delay_blocks=144).hex()))
    b1_u17.append(_name_upd("id/alice-v1", rb_17["_b1_pol"], {}, txid=_h32("un17-unav"), height=749643, prev_txid=b1_u17[-1]["txid"], prev_pol={"kind": "unknown_unspent_spk", "spk_hex": "0014" + "88" * 20}))
    add(
        "d19-mc3-loop-unavail-exact-curh-and-nexth-incomplete",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_17["chain"], "origin_bundle": rb_17["origin_bundle"], "trusted_origin_issuer_pins": rb_17["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D22-FIX-17: Unavailable authorship on B_1 at exact ih == cur_h == next_h_bound == 749643 (< deadline 749644) MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )

    # 8.10 #19 (L6525 ih <= H -> <): Forward-only 0x15 on B_1 at exact ih == h_13 == H blocks 0x13 -> ORIGIN_STATUS_INCOMPLETE (mutant promotes clean B_2 -> ADMIT)!
    rb_19 = bd11._build_autonomous_origin_rebind_fixture("mc3-fwd19", h_offer=749450, h_13=749500, h_act=749644, tip_h=749800)
    b1_u19 = rb_19["chain"]["names"]["id/alice-v1"]["updates"]
    b1_u19.append(_name_upd("id/alice-v1", rb_19["_b1_pol"], {}, txid=_h32("fwd19-15"), height=749500, prev_txid=b1_u19[-1]["txid"], prev_vout=b1_u19[-1]["vout"], prev_pol=rb_19["_b1_pol"], opreturn_hex=_fwd_0x15("fwd19")))
    add(
        "d19-mc3-0x13-blocked-by-same-height-fwd-0x15-incomplete",
        ["SL-ORIG-017", "SL-LDGR-010"],
        "origin_status",
        {"chain": rb_19["chain"], "origin_bundle": rb_19["origin_bundle"], "trusted_origin_issuer_pins": rb_19["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Forward-only 0x15 on B_1 at exact ih == H MUST block 0x13 precond_ok (L6525) so B_1 stays active and fails ORIGIN_STATUS_INCOMPLETE.",
    )

    # 8.11 #75-#84 & #155 (L6605-6616): Isolated single-field mutations on final voluntary cand_fin!
    for lbl_cf, mut_kind_cf in [
        ("origin-id", "origin_id"),
        ("network", "network"),
        ("genesis", "genesis"),
        ("supersedes", "supersedes"),
        ("seq", "seq"),
        ("name", "name"),
        ("registration", "registration"),
        ("delay", "delay"),
        ("consent", "consent"),
        ("owner-policy", "owner_policy"),
    ]:
        rb_cf = bd11._build_autonomous_origin_rebind_fixture(f"mc3-cf-{lbl_cf}", h_offer=749450, h_13=749500, h_act=749644, tip_h=749800)
        b2_cf = copy.deepcopy(rb_cf["_b2"])
        if mut_kind_cf == "origin_id":
            b2_cf["origin_id"] = _h32("cf-wrong-oid")
        elif mut_kind_cf == "network":
            b2_cf["network"] = "regtest"
        elif mut_kind_cf == "genesis":
            b2_cf["genesis"] = _h32("cf-wrong-gen")
        elif mut_kind_cf == "supersedes":
            b2_cf["supersedes_binding_id"] = _h32("cf-wrong-sup")
        elif mut_kind_cf == "seq":
            b2_cf["seq"] = 3
        elif mut_kind_cf == "name":
            # D22-FIX-17: Never add a physically impossible duplicate-outpoint alias in chain.names (L7625 uses active_name directly so L7602 is still killed cleanly!)
            b2_cf["name"] = "id/alice-v2-alias"
        elif mut_kind_cf == "registration":
            fake_reg_cf = {"txid": _h32("cf-wrong-reg"), "vout": 0}
            b2_cf["registration"] = fake_reg_cf
            rb_cf["chain"].setdefault("name_registrations", {})["id/alice-v2"] = [
                sv.make_name_history("id/alice-v2", fake_reg_cf, b2_cf["owner_policy"], {"link": {"origin": rb_cf["_oid"]}}, first_height=749400, update_height=749644, firstupdate_self_funded=True)
            ]
        elif mut_kind_cf == "delay":
            b2_cf["delay_blocks"] = 145
        elif mut_kind_cf == "consent":
            b2_cf["consent_outpoint"] = {"txid": _h32("cf-wrong-co"), "vout": 0}
        elif mut_kind_cf == "owner_policy":
            # Use self-funded FIRSTUPDATE (idx==0) as T_offer + post-maturity rotation to forged_pol so mutant passes L6634!
            forged_pol_cf = {"kind": "key", "pk": _kp("cf-forged-pol")["comp"]}
            b2_reg_cf = b2_cf["registration"]
            t_reb_cf = rb_cf["_t_rebind_txid"]
            b2_cf["owner_policy"] = forged_pol_cf
            b2_cf["consent_outpoint"] = {"txid": b2_reg_cf["txid"], "vout": 1}
            rb_cf["chain"]["names"]["id/alice-v2"]["updates"] = [
                {
                    "confirmed_height": 749450, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
                    "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(rb_cf["_b2_pol"])), name=b"id/alice-v2", rand=b"\x07" * 20, value=b"{}").hex(),
                    "owner_policy": rb_cf["_b2_pol"], "txid": b2_reg_cf["txid"], "vout": 0, "version": 0x7100,
                },
                _name_upd("id/alice-v2", forged_pol_cf, {}, txid=_h32("cf-pol-rot"), height=749660, prev_txid=b2_reg_cf["txid"], prev_pol=rb_cf["_b2_pol"]),
                _name_upd("id/alice-v2", forged_pol_cf, {"link": {"origin": rb_cf["_oid"]}}, txid=_h32("cf-pol-act"), height=749670, prev_txid=_h32("cf-pol-rot"), prev_pol=forged_pol_cf),
            ]
            rb_cf["chain"]["txs"][b2_reg_cf["txid"]] = {
                "confirmed_height": 749450,
                "version": 0x7100,
                "outputs": {
                    "0": {"script_pubkey_hex": rb_cf["chain"]["names"]["id/alice-v2"]["updates"][0]["output_script_hex"], "spent_by_txid": _h32("cf-pol-rot")},
                    "1": {"script_pubkey_hex": _spk_hex(rb_cf["_b2_pol"]), "spent_by_txid": t_reb_cf},
                },
            }
            rb_cf["chain"]["txs"].pop(rb_cf["_t_offer_txid"], None)
            _b1_inps_cf = [i for i in rb_cf["chain"]["txs"][t_reb_cf]["inputs"] if i.get("prev_txid") != rb_cf["_t_offer_txid"]]
            rb_cf["chain"]["txs"][t_reb_cf]["inputs"] = _b1_inps_cf + [rm.make_policy_input(b2_reg_cf["txid"], 1, rb_cf["_b2_pol"])]
        b2_cf_id = sl.object_id(b2_cf)
        op13_cf = sl.encode_opreturn(0x13, b2_cf_id, b2_reg_txid_hex=rb_cf["_b2"]["registration"]["txid"], b2_reg_vout=0, delay_blocks=144).hex()
        rb_cf["chain"]["names"]["id/alice-v1"]["updates"][-1]["opreturn_hex"] = op13_cf
        rb_cf["chain"]["txs"][rb_cf["_t_rebind_txid"]]["opreturn_hex"] = op13_cf
        rb_cf["origin_bundle"]["voluntary_rebind_bindings"] = [b2_cf]
        add(
            f"d19-mc3-cand-fin-bad-{lbl_cf}-refuse",
            ["SL-ORIG-017"],
            "origin_status",
            {"chain": rb_cf["chain"], "origin_bundle": rb_cf["origin_bundle"], "trusted_origin_issuer_pins": rb_cf["trusted_origin_issuer_pins"]},
            "REFUSE",
            "ORIGIN_BINDING_INVALID",
            f"Final active voluntary binding cand_fin with isolated {lbl_cf} mismatch MUST refuse ORIGIN_BINDING_INVALID.",
        )

    # 8.12 D23-FIX-12 (FORK #5d / SPEC-04 §6.1): Non-SIGHASH_ALL update carrying link.origin is INERT and does NOT activate B_2;
    # subsequent clean empty renewal leaves B_2 awaiting Step-3 activation -> ORIGIN_BINDING_INVALID!
    rb_86 = bd11._build_autonomous_origin_rebind_fixture("mc3-s3-86", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b2_u86 = rb_86["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u86.append(_name_upd("id/alice-v2", rb_86["_b2_pol"], {"link": {"origin": rb_86["_oid"]}}, txid=_h32("s3-86-act"), height=749645, prev_txid=b2_u86[-1]["txid"], prev_pol=rb_86["_b2_pol"], sighash=[0x02]))
    b2_u86.append(_name_upd("id/alice-v2", rb_86["_b2_pol"], {}, txid=_h32("s3-86-ren"), height=749650, prev_txid=b2_u86[-1]["txid"], prev_pol=rb_86["_b2_pol"]))
    add(
        "d19-mc3-awaiting-activation-unresolved-in-automaton-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_86["chain"], "origin_bundle": rb_86["origin_bundle"], "trusted_origin_issuer_pins": rb_86["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "D23-FIX-12 (FORK #5d): Non-SIGHASH_ALL link.origin update on B_2 is inert and leaves B_2 awaiting Step-3 activation despite subsequent clean {} renewal -> ORIGIN_BINDING_INVALID.",
    )

    # 8.13 #158 & #173 (L6650): State-1 ward with majority_commitment omitting opened_majority_unix & majority_salt_hex -> ORIGIN_STATUS_INCOMPLETE!
    of_158 = rm._base_origin_fixture()
    of_158["origin_bundle"].pop("opened_majority_unix", None)
    of_158["origin_bundle"].pop("majority_salt_hex", None)
    add(
        "d19-mc3-ward-missing-majority-opening-incomplete",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_158["chain"], "origin_bundle": of_158["origin_bundle"], "trusted_origin_issuer_pins": of_158["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Non-autonomous ward omitting opened_majority_unix & majority_salt_hex MUST refuse ORIGIN_STATUS_INCOMPLETE (kills L6650 pass & wrong-code).",
    )

    # =========================================================================
    # SECTION 9: trace_slot & 0x0f Roster Walk (#20, #87-116, #118-121)
    # =========================================================================
    # 9.1 #20 (L7095 depth >= operator_min_depth -> >): Active slot 1 cleanly spent to vacant at EXACT depth == 6 -> vacant!
    of_20 = rm._base_origin_fixture()
    gp_20 = of_20["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_20 = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp_20["disposer_pk"], gp_20["arbiter_pk"])}
    g1_tx_20 = rm._h32("og1-init-0x12")
    g1_act_pol_20 = of_20["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"]
    halt_tx_20 = _h32("slot-halt-d6")
    tip_20 = int(of_20["chain"]["tip_height"])
    of_20["chain"]["txs"][g1_tx_20]["outputs"]["0"]["spent_by_txid"] = halt_tx_20
    of_20["chain"]["txs"][halt_tx_20] = {
        "confirmed_height": tip_20 - 5,
        "inputs": [rm.make_policy_input(g1_tx_20, 0, g1_act_pol_20)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_20)}},
    }
    add(
        "d19-mc3-slot-active-to-vacant-exact-min-depth-admit",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": of_20["chain"], "expect_slot_states": {"1": "vacant"}, "operator_min_depth": 6, "origin_bundle": of_20["origin_bundle"], "trusted_origin_issuer_pins": of_20["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "Clean active->vacant spend at exact depth == operator_min_depth (6) MUST advance slot 1 to vacant (L7095).",
    )

    # 9.2 #87 (L6855 or->and): Slot 1 0x12 tx spends vac_utxo AND has an extra bad Witness-W input -> contested_burned!
    of_87 = rm._base_origin_fixture()
    g1_tx_87 = rm._h32("og1-init-0x12")
    tx_g1_87 = of_87["chain"]["txs"][g1_tx_87]
    if "opreturn_hex" in tx_g1_87:
        tx_g1_87["outputs"]["1"] = {"script_pubkey_hex": tx_g1_87.pop("opreturn_hex"), "value_sat": 0}
    tx_g1_87["inputs"].append({"prev_txid": _h32("g1-bad-w"), "prev_vout": 0, "script_sig_hex": "00", "witness": []})
    add(
        "d19-mc3-slot-0x12-bad-witness-w-burned",
        ["SL-ORIG-007", "SL-LDGR-005"],
        "origin_status",
        {"_preserve_bad_witness_txids": [g1_tx_87], "chain": of_87["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": of_87["origin_bundle"], "trusted_origin_issuer_pins": of_87["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "Slot 0x12 tx spending vac_utxo with an invalid Witness-W input MUST burn slot 1 to contested_burned (L6855).",
    )

    # 9.3 #88 (L6873 or->and) & #96 (L6946 or->and): Wrong activation_mode on 0x12 / 0x0d with 0x0b-compromised issuer -> expect_closures_delta==0!
    # Baseline returns contested_burned BEFORE verify_issuer_role_at_height (0 closures); mutant falls through, writes closure (delta=1) & returns BEFORE KeyError!
    fx_88 = _build_0x0d_slot1_fixture("actmode88", with_0x0e=False)
    of_88 = fx_88["of"]
    # Add 0x0b break on id/civil-registry cred role at h_c = 749015 (> h_origin=749000, <= h_stx=749020)
    reg_u88 = of_88["chain"]["names"]["id/civil-registry"]["updates"]
    reg_pin88 = of_88["origin_bundle"]["origin"]["payload"]["issuer"]
    brk_88 = {
        "compromised_policy": reg_pin88["role_policy"], "genesis": GENESIS_MAIN, "h_c": 749015,
        "issuer": {"name": "id/civil-registry", "registration": reg_pin88["registration"]},
        "name_input": {"txid": reg_u88[-1]["txid"], "vout": 0}, "role": "cred", "type": "seallink-credential-break/1",
    }
    reg_u88.append(_name_upd("id/civil-registry", reg_pin88["owner_policy"], {"link": {"cred": of_88["_keys"]["reg_cred"]["xonly"]}}, txid=_h32("brk88-0b"), height=749025, prev_txid=reg_u88[-1]["txid"], prev_pol=reg_pin88["owner_policy"], opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_88).hex(), h_c=749015).hex()))
    # Change tx_0d opreturn from 0x0d -> 0x12 while guardian_record has activation_mode=="appointed"!
    of_88["chain"]["txs"][fx_88["tx_0d"]]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(fx_88["g0d_env"])).hex()
    add(
        "d19-mc3-slot-0x12-appointed-mode-no-closure-burned",
        ["SL-ORIG-007"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("j-actmode88")},
            "trusted_origin_issuer_pins": of_88["trusted_origin_issuer_pins"],
            "steps": [{
                "chain": of_88["chain"], "expect_closures_delta": 0, "expect_slot_states": {"1": "contested_burned"},
                "kind": "origin_status", "label": "0x12-appointed-mode", "origin_bundle": of_88["origin_bundle"],
                "want_refusal": None, "want_verdict": "ADMIT_WARD",
            }],
        },
        "ADMIT",
        None,
        "0x12 carrying an activation_mode='appointed' guardian record MUST reject at L6873 before issuer verification (0 journal closures).",
    )

    of_96 = rm._base_origin_fixture()
    reg_u96 = of_96["chain"]["names"]["id/civil-registry"]["updates"]
    reg_pin96 = of_96["origin_bundle"]["origin"]["payload"]["issuer"]
    brk_96 = {
        "compromised_policy": reg_pin96["role_policy"], "genesis": GENESIS_MAIN, "h_c": 749015,
        "issuer": {"name": "id/civil-registry", "registration": reg_pin96["registration"]},
        "name_input": {"txid": reg_u96[-1]["txid"], "vout": 0}, "role": "cred", "type": "seallink-credential-break/1",
    }
    reg_u96.append(_name_upd("id/civil-registry", reg_pin96["owner_policy"], {"link": {"cred": of_96["_keys"]["reg_cred"]["xonly"]}}, txid=_h32("brk96-0b"), height=749025, prev_txid=reg_u96[-1]["txid"], prev_pol=reg_pin96["owner_policy"], opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_96).hex(), h_c=749015).hex()))
    # Change g1_init_txid opreturn from 0x12 -> 0x0d while guardian_record has activation_mode=="initial"!
    g1_tx_96 = rm._h32("og1-init-0x12")
    of_96["chain"]["txs"][g1_tx_96]["opreturn_hex"] = sl.encode_opreturn(0x0D, sl.content_addr(of_96["origin_bundle"]["guardian_records"][0])).hex()
    of_96["chain"]["txs"][g1_tx_96]["outputs"] = {"0": of_96["chain"]["txs"][g1_tx_96]["outputs"]["0"]}
    add(
        "d19-mc3-slot-0x0d-initial-mode-no-closure-burned",
        ["SL-ORIG-007"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("j-actmode96")},
            "trusted_origin_issuer_pins": of_96["trusted_origin_issuer_pins"],
            "steps": [{
                "chain": of_96["chain"], "expect_closures_delta": 0, "expect_slot_states": {"1": "contested_burned"},
                "kind": "origin_status", "label": "0x0d-initial-mode", "origin_bundle": of_96["origin_bundle"],
                "want_refusal": None, "want_verdict": "ADMIT_WARD",
            }],
        },
        "ADMIT",
        None,
        "0x0d carrying an activation_mode='initial' guardian record MUST reject at L6946 before issuer verification (0 journal closures).",
    )

    # 9.4 #89-#95 (L6880-6885, L6913): 0x12 isolated single-field mutations (note: slot=2 kills BOTH #89 and #90!)
    oth_iss_own = _kp("untr-iss-own")
    oth_iss_cred = _kp("untr-iss-cred")
    oth_iss_pol = {"kind": "key", "pk": oth_iss_own["comp"]}
    oth_iss_reg = {"txid": _h32("untr-iss-reg"), "vout": 0}
    oth_iss_pin = {"name": "id/other-auth", "owner_policy": oth_iss_pol, "registration": oth_iss_reg, "role_policy": {"m": 1, "pks": [oth_iss_cred["xonly"]]}}

    base_12 = rm._base_origin_fixture()
    g1_rec_base = copy.deepcopy(base_12["origin_bundle"]["guardian_records"][0]["payload"])
    g1_as_base = copy.deepcopy(base_12["origin_bundle"]["guardian_assents"][0]["payload"])
    g1_act_both = {**g1_rec_base["active_policy"], "template": "both_of_2"}
    for lbl_12, mut_12, signer_12 in [
        ("slot", {"slot": 2}, base_12["_keys"]["reg_cred"]["sk"]),
        ("network", {"network": "regtest"}, base_12["_keys"]["reg_cred"]["sk"]),
        ("genesis", {"genesis": _h32("g12-bad-gen")}, base_12["_keys"]["reg_cred"]["sk"]),
        ("prev-outpoint", {"prev_outpoint": {"txid": _h32("g12-bad-po"), "vout": 0}}, base_12["_keys"]["reg_cred"]["sk"]),
        ("issuer", {"issuer": oth_iss_pin}, oth_iss_cred["sk"]),
        ("active-template", {}, base_12["_keys"]["reg_cred"]["sk"]),
    ]:
        of_m12 = rm._base_origin_fixture()
        of_m12["chain"]["names"]["id/other-auth"] = sv.make_name_history("id/other-auth", oth_iss_reg, oth_iss_pol, {"link": {"cred": oth_iss_cred["xonly"]}}, first_height=748000, update_height=748500)
        gp_m12 = {**g1_rec_base, **mut_12}
        env_m12 = sl.sign_envelope(gp_m12, [signer_12])
        as_m12 = sl.sign_envelope({**g1_as_base, "genesis": gp_m12["genesis"], "network": gp_m12["network"], "target_id": sl.object_id(gp_m12)}, [of_m12["_keys"]["g1_gr"]["sk"]])
        g1_tx_m = rm._h32("og1-init-0x12")
        of_m12["chain"]["txs"][g1_tx_m]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(env_m12)).hex()
        # Keep the record wire-valid while the actual output uses the wrong script template.
        output_policy = g1_act_both if lbl_12 == "active-template" else gp_m12["active_policy"]
        of_m12["chain"]["txs"][g1_tx_m]["outputs"] = {"0": {"script_pubkey_hex": _spk_hex(output_policy)}}
        of_m12["origin_bundle"]["guardian_records"] = [env_m12]
        of_m12["origin_bundle"]["guardian_assents"] = [as_m12]
        add(
            f"d19-mc3-slot-0x12-bad-{lbl_12}-burned",
            ["SL-ORIG-007"],
            "origin_status",
            {"chain": of_m12["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": of_m12["origin_bundle"], "trusted_origin_issuer_pins": of_m12["trusted_origin_issuer_pins"]},
            "ADMIT_WARD",
            None,
            f"0x12 guardian record with isolated {lbl_12} mismatch MUST burn slot 1 to contested_burned.",
        )

    # 9.5 #97-#108 (L6953-6958, L6983-6988): 0x0d isolated single-field mutations!
    fx_0d_tpl = _build_0x0d_slot1_fixture("tpl0d", with_0x0e=False)
    alt_k0d = _kp("alt-k0d")["comp"]
    pp0d = fx_0d_tpl["pend_pol"]
    ap0d = fx_0d_tpl["act_pol"]
    disp0d = fx_0d_tpl["of"]["_keys"]["disp"]["comp"]
    reg_sk0d = fx_0d_tpl["of"]["_keys"]["reg_cred"]["sk"]
    g1_gr_sk0d = fx_0d_tpl["of"]["_keys"]["g1_gr"]["sk"]
    for lbl_0d, mut_0d, signer_0d in [
        ("slot", {"slot": 2}, reg_sk0d),
        ("revision", {"revision": 2}, reg_sk0d),
        ("network", {"network": "regtest"}, reg_sk0d),
        ("genesis", {"genesis": _h32("g0d-bad-gen")}, reg_sk0d),
        ("prev-outpoint", {"prev_outpoint": {"txid": _h32("g0d-bad-po"), "vout": 0}}, reg_sk0d),
        ("issuer", {"issuer": oth_iss_pin}, oth_iss_cred["sk"]),
        ("pp-disposer", {"pending_policy": {**pp0d, "keys": {**pp0d["keys"], "disposer": alt_k0d}}}, reg_sk0d),
        ("pp-challenger", {"pending_policy": {**pp0d, "keys": {**pp0d["keys"], "challenger": alt_k0d}}}, reg_sk0d),
        ("pp-delay", {"pending_policy": {**pp0d, "delay_blocks": 145}}, reg_sk0d),
        ("eff-delay-low", {"effective_delay_blocks": 143, "pending_policy": {**pp0d, "delay_blocks": 143}}, reg_sk0d),
        ("ap-mismatch", {"active_policy": {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp0d, alt_k0d)}}, reg_sk0d),
    ]:
        fx_m0d = _build_0x0d_slot1_fixture(f"m0d-{lbl_0d}", with_0x0e=False)
        of_m0d = fx_m0d["of"]
        of_m0d["chain"]["names"]["id/other-auth"] = sv.make_name_history("id/other-auth", oth_iss_reg, oth_iss_pol, {"link": {"cred": oth_iss_cred["xonly"]}}, first_height=748000, update_height=748500)
        # Re-build mutation referencing fx_m0d's own pending_policy/active_policy/origin_id!
        loc_pp = copy.deepcopy(fx_m0d["pend_pol"])
        loc_mut = copy.deepcopy(mut_0d)
        if lbl_0d == "pp-disposer":
            loc_mut = {"pending_policy": {**loc_pp, "keys": {**loc_pp["keys"], "disposer": alt_k0d}}}
        elif lbl_0d == "pp-challenger":
            loc_mut = {"pending_policy": {**loc_pp, "keys": {**loc_pp["keys"], "challenger": alt_k0d}}}
        elif lbl_0d == "pp-delay":
            loc_mut = {"pending_policy": {**loc_pp, "delay_blocks": 145}}
        elif lbl_0d == "eff-delay-low":
            loc_mut = {"effective_delay_blocks": 143, "pending_policy": {**loc_pp, "delay_blocks": 143}}
        gp_m0d = {**fx_m0d["g0d_p"], **loc_mut}
        env_m0d = sl.sign_envelope(gp_m0d, [signer_0d])
        as_m0d = sl.sign_envelope({**fx_m0d["g0d_assent"]["payload"], "genesis": gp_m0d["genesis"], "network": gp_m0d["network"], "target_id": sl.object_id(gp_m0d)}, [g1_gr_sk0d])
        of_m0d["chain"]["txs"][fx_m0d["tx_0d"]]["opreturn_hex"] = sl.encode_opreturn(0x0D, sl.content_addr(env_m0d)).hex()
        of_m0d["chain"]["txs"][fx_m0d["tx_0d"]]["outputs"] = {"1": {"script_pubkey_hex": _spk_hex(gp_m0d["pending_policy"])}}
        of_m0d["origin_bundle"]["guardian_records"] = [env_m0d]
        of_m0d["origin_bundle"]["guardian_assents"] = [as_m0d]
        add(
            f"d19-mc3-slot-0x0d-bad-{lbl_0d}-burned",
            ["SL-ORIG-007"],
            "origin_status",
            {"chain": of_m0d["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": of_m0d["origin_bundle"], "trusted_origin_issuer_pins": of_m0d["trusted_origin_issuer_pins"]},
            "ADMIT_WARD",
            None,
            f"0x0d appointment record with isolated {lbl_0d} mismatch MUST burn slot 1 to contested_burned.",
        )

    # 9.6 #109 (L7029 and->or): 0x0e with wrong commitment gid -> contested_burned!
    fx_109 = _build_0x0d_slot1_fixture("0e109-wgid", with_0x0e=True, action_0e_commitment=_h32("wrong-0e-gid"))
    add(
        "d19-mc3-slot-0x0e-wrong-gid-commitment-burned",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": fx_109["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_109["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_109["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "0x0e spend committing to wrong guardian_id MUST burn slot 1 to contested_burned (L7029).",
    )

    # (9.7 #110 lying spent_by_txid moved to seallink_verifier.self_test() per D20-FIX-19; keep #111 bad Witness W!)

    fx_111 = _build_0x0d_slot1_fixture("pvac111", with_0x0e=False)
    can_tx111 = _h32("pvac111-can")
    fx_111["of"]["chain"]["txs"][fx_111["tx_0d"]]["outputs"]["1"]["spent_by_txid"] = can_tx111
    fx_111["of"]["chain"]["txs"][can_tx111] = {
        "confirmed_height": 749050,
        "inputs": [
            {"prev_txid": fx_111["tx_0d"], "prev_vout": 1, "script_sig_hex": "", "witness": [DER_SIG_ALL, "01", fx_111["pend_ws"].hex()]},
            {"prev_txid": _h32("pvac111-badw"), "prev_vout": 0, "script_sig_hex": "00", "witness": []},
        ],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(fx_111["vac_pol"])}},
    }
    add(
        "d19-mc3-slot-pending-cancel-bad-witness-w-burned",
        ["SL-ORIG-007", "SL-LDGR-005"],
        "origin_status",
        {"_preserve_bad_witness_txids": [can_tx111], "chain": fx_111["of"]["chain"], "expect_slot_states": {"1": "contested_burned"}, "origin_bundle": fx_111["of"]["origin_bundle"], "trusted_origin_issuer_pins": fx_111["of"]["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "pending_delay -> vacant cancel tx failing Witness Profile W MUST burn slot 1 (L7061).",
    )

    # 9.8 #112 (L7159) is placed at the end of add_cases() for fast early-exit mutation runs.

    # 9.9 #113-#116 (L7194, L7195, L7198, L7199): Isolated single-field mutations on 0x0f roster record -> ORIGIN_STATUS_INCOMPLETE!
    for lbl_r0f, mut_r0f, signer_r0f in [
        ("network", {"network": "regtest"}, None),
        ("genesis", {"genesis": _h32("r0f-bad-gen")}, None),
        ("prev-outpoint", {"prev_roster_outpoint": {"txid": _h32("r0f-bad-po"), "vout": 0}}, None),
        ("issuer", {"issuer": oth_iss_pin}, oth_iss_cred["sk"]),
    ]:
        of_rf = rm._base_origin_fixture()
        of_rf["chain"]["names"]["id/other-auth"] = sv.make_name_history("id/other-auth", oth_iss_reg, oth_iss_pol, {"link": {"cred": oth_iss_cred["xonly"]}}, first_height=748000, update_height=748500)
        gp_rf = of_rf["origin_bundle"]["origin"]["payload"]["guardian_policy"]
        vac_pol_rf = gp_rf["roster_seal"]["script_policy"]
        rtx_rf = _h32(f"r0f-tx-{lbl_r0f}")
        rp_rf = {
            "arbiter_pk": gp_rf["arbiter_pk"], "challenger_pk": gp_rf["challenger_pk"], "disposer_pk": gp_rf["disposer_pk"],
            "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_rf["origin_bundle"]["origin"]["payload"]["issuer"],
            "network": "main", "next_roster_policy": vac_pol_rf, "next_roster_vout": 0, "origin_id": of_rf["_origin_id"],
            "prev_revision": 1, "prev_roster_outpoint": {"txid": rm._h32("oroster-tx"), "vout": 0},
            "quorums": gp_rf["quorums"], "revision": 2, "revision_size": 2,
            "slots": [
                {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": sl.object_id(of_rf["origin_bundle"]["guardian_records"][0]["payload"]), "slot": 1},
                {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 2},
            ],
            "type": "seallink-guardian-roster/1",
            **mut_r0f,
        }
        renv_rf = sl.sign_envelope(rp_rf, [signer_r0f if signer_r0f is not None else of_rf["_keys"]["reg_cred"]["sk"]])
        of_rf["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx_rf
        of_rf["chain"]["txs"][rtx_rf] = {
            "confirmed_height": 749100,
            "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol_rf)],
            "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_rf)).hex(),
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_rf)}},
        }
        of_rf["origin_bundle"]["roster_records"] = [renv_rf]
        add(
            f"d19-mc3-roster-0x0f-bad-{lbl_r0f}-incomplete",
            ["SL-ORIG-015"],
            "origin_status",
            {"chain": of_rf["chain"], "origin_bundle": of_rf["origin_bundle"], "trusted_origin_issuer_pins": of_rf["trusted_origin_issuer_pins"]},
            "REFUSE",
            "ORIGIN_STATUS_INCOMPLETE",
            f"0x0f roster record with isolated {lbl_r0f} mismatch MUST refuse ORIGIN_STATUS_INCOMPLETE.",
        )

    # 9.10 #118 (L7234 elif state in (vacant, initial_vacant) [and->or] vacant_outpoint in ps):
    # Slot 2 spent at h=749200 (< roster_eff_h=749244) by 0x0d with revision=2 -> burned under rev 1 (still has vacant_outpoint);
    # 0x0f rev 2 retains slot 2 vacant -> baseline stays contested_burned, mutant revives it and traces 0x0d under rev 2 -> pending_delay!
    of_118 = rm._base_origin_fixture()
    gp_118 = of_118["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_118 = gp_118["roster_seal"]["script_policy"]
    g2_pin_118 = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": rm._kp("o-g2-own")["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    of_118["chain"]["names"]["id/parent-b"] = sv.make_name_history("id/parent-b", g2_pin_118["registration"], g2_pin_118["owner_policy"], {"link": {"grant": of_118["_keys"]["g2_gr"]["xonly"]}}, first_height=748000, update_height=748600)
    g2_seal_118 = _kp("r118-g2seal")
    pend_pol_118 = {"delay_blocks": 144, "keys": {"challenger": gp_118["challenger_pk"], "disposer": gp_118["disposer_pk"], "guardian": g2_seal_118["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}
    act_pol_118 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(gp_118["disposer_pk"], g2_seal_118["comp"])}
    g2_rec_p118 = {
        "activation_mode": "appointed", "active_policy": act_pol_118, "effective_delay_blocks": 144, "genesis": GENESIS_MAIN,
        "guardian": g2_pin_118, "issuer": of_118["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "origin_id": of_118["_origin_id"], "pending_policy": pend_pol_118, "pending_vout": 1,
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 2, "slot": 2, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g2_rec_118 = sl.sign_envelope(g2_rec_p118, [of_118["_keys"]["reg_cred"]["sk"]])
    g2_as_118 = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795220000, "network": "main",
        "nonce": _h32("r118-g2as"), "party_id": "slot-2", "party_name": "id/parent-b", "party_role": "guardian",
        "target_id": sl.object_id(g2_rec_p118), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }, [of_118["_keys"]["g2_gr"]["sk"]])
    tx_s2_0d = _h32("r118-s2-0d")
    of_118["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = tx_s2_0d
    of_118["chain"]["txs"][tx_s2_0d] = {
        "confirmed_height": 749200, "inputs": [rm.make_policy_input(rm._h32("os2-vac"), 0, vac_pol_118)],
        "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(g2_rec_118)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(pend_pol_118)}},
    }
    rtx_118 = _h32("r118-0f")
    rp_118 = {
        "arbiter_pk": gp_118["arbiter_pk"], "challenger_pk": gp_118["challenger_pk"], "disposer_pk": gp_118["disposer_pk"],
        "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_118["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_pol_118, "next_roster_vout": 0, "origin_id": of_118["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": rm._h32("oroster-tx"), "vout": 0}, "quorums": gp_118["quorums"],
        "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": sl.object_id(of_118["origin_bundle"]["guardian_records"][0]["payload"]), "slot": 1},
            {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    renv_118 = sl.sign_envelope(rp_118, [of_118["_keys"]["reg_cred"]["sk"]])
    of_118["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx_118
    of_118["chain"]["txs"][rtx_118] = {
        "confirmed_height": 749100, "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol_118)],
        "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_118)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_118)}},
    }
    of_118["origin_bundle"]["guardian_records"].append(g2_rec_118)
    of_118["origin_bundle"]["guardian_assents"].append(g2_as_118)
    of_118["origin_bundle"]["roster_records"] = [renv_118]
    add(
        "d19-mc3-roster-retain-vacant-burned-rev1-slot-stays-burned",
        ["SL-ORIG-015"],
        "origin_status",
        {"chain": of_118["chain"], "expect_slot_states": {"1": "active", "2": "contested_burned"}, "origin_bundle": of_118["origin_bundle"], "trusted_origin_issuer_pins": of_118["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "Slot 2 burned under rev 1 by premature rev-2 0x0d MUST NOT be resurrected by rev-2 retain_vacant (L7234).",
    )

    # 9.11 #119 (L7262 or not prev_s), #120 (L7264 or not grec), #121 (L7273 opk in used_carried_ops or not prev_v):
    # #119: Duplicate retain_active of same active_outpoint in slots 1 & 2 -> slot 2 burned (zero AttributeError on mutant!)
    of_119 = rm._base_origin_fixture()
    gp_119 = of_119["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_119 = gp_119["roster_seal"]["script_policy"]
    g1_id_119 = sl.object_id(of_119["origin_bundle"]["guardian_records"][0]["payload"])
    rtx_119 = _h32("r119-0f")
    rp_119 = {
        "arbiter_pk": gp_119["arbiter_pk"], "challenger_pk": gp_119["challenger_pk"], "disposer_pk": gp_119["disposer_pk"],
        "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_119["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_pol_119, "next_roster_vout": 0, "origin_id": of_119["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": rm._h32("oroster-tx"), "vout": 0}, "quorums": gp_119["quorums"],
        "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": g1_id_119, "slot": 1},
            {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": g1_id_119, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    renv_119 = sl.sign_envelope(rp_119, [of_119["_keys"]["reg_cred"]["sk"]])
    of_119["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx_119
    of_119["chain"]["txs"][rtx_119] = {"confirmed_height": 749100, "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol_119)], "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_119)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_119)}}}
    of_119["origin_bundle"]["roster_records"] = [renv_119]
    add(
        "d19-mc3-roster-duplicate-retain-active-slot2-burned",
        ["SL-ORIG-015"],
        "origin_status",
        {"chain": of_119["chain"], "expect_slot_states": {"1": "active", "2": "contested_burned"}, "origin_bundle": of_119["origin_bundle"], "trusted_origin_issuer_pins": of_119["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "Duplicate retain_active referencing the same active_outpoint in slots 1 & 2 MUST burn slot 2 (L7262).",
    )

    # #120: retain_active referencing slot 1 active_outpoint with guardian_id of a DIFFERENT valid guardian record present in guardian_records[]!
    of_120 = rm._base_origin_fixture()
    gp_120 = of_120["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_120 = gp_120["roster_seal"]["script_policy"]
    g_other_120_p = {**of_120["origin_bundle"]["guardian_records"][0]["payload"], "slot": 2}
    g_other_120_env = sl.sign_envelope(g_other_120_p, [of_120["_keys"]["reg_cred"]["sk"]])
    of_120["origin_bundle"]["guardian_records"].append(g_other_120_env)
    rtx_120 = _h32("r120-0f")
    rp_120 = {
        "arbiter_pk": gp_120["arbiter_pk"], "challenger_pk": gp_120["challenger_pk"], "disposer_pk": gp_120["disposer_pk"],
        "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_120["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_pol_120, "next_roster_vout": 0, "origin_id": of_120["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": rm._h32("oroster-tx"), "vout": 0}, "quorums": gp_120["quorums"],
        "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": sl.object_id(g_other_120_p), "slot": 1},
            {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    renv_120 = sl.sign_envelope(rp_120, [of_120["_keys"]["reg_cred"]["sk"]])
    of_120["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx_120
    of_120["chain"]["txs"][rtx_120] = {"confirmed_height": 749100, "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol_120)], "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_120)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_120)}}}
    of_120["origin_bundle"]["roster_records"] = [renv_120]
    add(
        "d19-mc3-roster-retain-active-wrong-guardian-id-present-burned",
        ["SL-ORIG-015"],
        "origin_status",
        {"chain": of_120["chain"], "expect_slot_states": {"1": "contested_burned", "2": "vacant"}, "origin_bundle": of_120["origin_bundle"], "trusted_origin_issuer_pins": of_120["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "retain_active with mismatched guardian_id that exists in guardian_records[] MUST burn slot 1 (L7264).",
    )

    # #121: Duplicate retain_vacant of same vacant_outpoint in slots 1 & 2 -> slot 2 burned!
    of_121 = rm._base_origin_fixture()
    gp_121 = of_121["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_121 = gp_121["roster_seal"]["script_policy"]
    rtx_121 = _h32("r121-0f")
    rp_121 = {
        "arbiter_pk": gp_121["arbiter_pk"], "challenger_pk": gp_121["challenger_pk"], "disposer_pk": gp_121["disposer_pk"],
        "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_121["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_pol_121, "next_roster_vout": 0, "origin_id": of_121["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": rm._h32("oroster-tx"), "vout": 0}, "quorums": gp_121["quorums"],
        "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 1},
            {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    renv_121 = sl.sign_envelope(rp_121, [of_121["_keys"]["reg_cred"]["sk"]])
    of_121["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx_121
    of_121["chain"]["txs"][rtx_121] = {"confirmed_height": 749100, "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol_121)], "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_121)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_121)}}}
    of_121["origin_bundle"]["roster_records"] = [renv_121]
    add(
        "d19-mc3-roster-duplicate-retain-vacant-slot2-burned",
        ["SL-ORIG-015"],
        "origin_status",
        {"chain": of_121["chain"], "expect_slot_states": {"1": "vacant", "2": "contested_burned"}, "origin_bundle": of_121["origin_bundle"], "trusted_origin_issuer_pins": of_121["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "Duplicate retain_vacant referencing the same vacant_outpoint in slots 1 & 2 MUST burn slot 2 (L7273).",
    )

    # =========================================================================
    # SECTION 10: 257-hop Depth Cap Tests (#46 L5646 & #112 L7159) — placed last for fast mutation early-exit
    # =========================================================================
    # 11.1 #46 (L5646 or->and): O(N) 257 promoted 0x0c recovery_seal hops (each 1 NAME_FIRSTUPDATE, zero 0x10 O(N^2)!)
    rb_46 = bd11._build_autonomous_origin_rebind_fixture("mc3-rec257", h_offer=749450, h_13=749500, h_act=None, tip_h=790000)
    rb_46["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_46["origin_bundle"]["voluntary_rebind_bindings"] = []
    cur_rtx_46 = rb_46["_rec_seal_tx"]
    rpol_46 = rb_46["_rec_pol"]
    r_spk_46 = _spk_hex(rpol_46)
    rec_own_pol_46 = {"kind": "key", "pk": _kp("rec257-own")["comp"]}
    rec_own_spk_b46 = bytes.fromhex(_spk_hex(rec_own_pol_46))
    oid_46 = rb_46["_oid"]
    val_46 = sl.jcs_encode({"link": {"origin": oid_46}})
    prev_bid_46 = rb_46["_b1_id"]
    rec_bnds_46: list[dict[str, Any]] = []
    # D22-FIX-17 (SPEC-04:215,257): Cancel first 2 recovery hops via 0x10 on active B_1 so seen_binding_regs == 255 <= 256 while recovery_seal reaches hop #257 and burns cleanly!
    b1_us_46 = rb_46["chain"]["names"]["id/alice-v1"]["updates"]
    for i_rec in range(257):
        h_i = 749100 + 144 * i_rec
        nm_i = f"id/rec257-{i_rec}"
        reg_i = {"txid": _h32(f"rec257-reg-{i_rec}"), "vout": 0}
        cand_seq_i = 2 if i_rec < 2 else (i_rec)
        cand_i = {
            "binding_mode": "recovery",
            "genesis": GENESIS_MAIN,
            "name": nm_i,
            "network": "main",
            "next_recovery_policy": rpol_46,
            "next_recovery_vout": 0,
            "origin_id": oid_46,
            "owner_policy": rec_own_pol_46,
            "registration": reg_i,
            "seq": cand_seq_i,
            "supersedes_binding_id": prev_bid_46,
            "type": "seallink-name-binding/1",
        }
        cid_i = sl.object_id(cand_i)
        rec_bnds_46.append(cand_i)
        nxt_tx = _h32(f"rec257-tx-{i_rec}")
        rb_46["chain"]["txs"][cur_rtx_46]["outputs"]["0"]["spent_by_txid"] = nxt_tx
        rb_46["chain"]["txs"][nxt_tx] = {
            "confirmed_height": h_i,
            "inputs": [rm.make_policy_input(cur_rtx_46, 0, rpol_46)],
            "opreturn_hex": rm.encode_0c(cand_i).hex(),
            "outputs": {"0": {"script_pubkey_hex": r_spk_46}},
        }
        rb_46["chain"]["names"][nm_i] = {
            "registration": reg_i,
            "updates": [
                {
                    "confirmed_height": h_i,
                    "firstupdate_self_funded": True,
                    "op": "NAME_FIRSTUPDATE",
                    "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", rec_own_spk_b46, name=nm_i.encode("utf-8"), rand=b"\x09" * 20, value=val_46).hex(),
                    "owner_policy": rec_own_pol_46,
                    "txid": reg_i["txid"],
                    "vout": 0,
                }
            ],
        }
        cur_rtx_46 = nxt_tx
        if i_rec < 2:
            # Cancel hop 0 & hop 1 via 0x10 on B_1 strictly before h_i + 144 (keeps prev_bid_46 == B_1 and does not grow seen_binding_regs!)
            b1_us_46.append(
                _name_upd(
                    "id/alice-v1", rb_46["_b1_pol"], {}, txid=_h32(f"rec257-c10-{i_rec}"),
                    height=h_i + 10, prev_txid=b1_us_46[-1]["txid"], prev_vout=b1_us_46[-1]["vout"],
                    prev_pol=rb_46["_b1_pol"], opreturn_hex=sl.encode_opreturn(0x10, cid_i).hex(),
                )
            )
        else:
            prev_bid_46 = cid_i
    rb_46["origin_bundle"]["recovery_bindings"] = rec_bnds_46
    add(
        "d19-mc3-rec-seal-257-hops-burns-admit",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": rb_46["chain"], "expect_recovery_burned": True, "max_automaton_steps": 1024, "origin_bundle": rb_46["origin_bundle"], "trusted_origin_issuer_pins": rb_46["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D20-FIX-03: 257th 0x0c recovery_seal hop transitions cleanly to recovery_burned=True while preserving active B_k (zero split-brain / DoS).",
    )

    # 11.2 #112 (L7159 or->and): 257 chained 0x0f roster transitions (1-slot retain_vacant for speed!) -> ORIGIN_STATUS_INCOMPLETE!
    of_112 = rm._base_origin_fixture()
    gp_112 = of_112["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_112 = gp_112["roster_seal"]["script_policy"]
    vac_spk_112 = _spk_hex(vac_pol_112)
    cur_rtx_112 = gp_112["roster_seal"]["txid"]
    reg_sk_112 = of_112["_keys"]["reg_cred"]["sk"]
    iss_112 = of_112["origin_bundle"]["origin"]["payload"]["issuer"]
    q_one_112 = {"den": 1, "min": 1, "num": 1}
    quorums_112 = {"contract_assent": q_one_112, "custody_change": q_one_112, "effect_grant": q_one_112, "routine_read": q_one_112}
    r_recs_112: list[dict[str, Any]] = []
    for i_ros in range(257):
        rev_i = 2 + i_ros
        nxt_rtx = _h32(f"ros257-tx-{i_ros}")
        rp_i = {
            "arbiter_pk": gp_112["arbiter_pk"], "challenger_pk": gp_112["challenger_pk"], "disposer_pk": gp_112["disposer_pk"],
            "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": iss_112, "network": "main",
            "next_roster_policy": vac_pol_112, "next_roster_vout": 0, "origin_id": of_112["_origin_id"],
            "prev_revision": rev_i - 1, "prev_roster_outpoint": {"txid": cur_rtx_112, "vout": 0},
            "quorums": quorums_112, "revision": rev_i, "revision_size": 1,
            "slots": [{"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 1}],
            "type": "seallink-guardian-roster/1",
        }
        renv_i = sl.sign_envelope(rp_i, [reg_sk_112])
        r_recs_112.append(renv_i)
        of_112["chain"]["txs"][cur_rtx_112]["outputs"]["0"]["spent_by_txid"] = nxt_rtx
        of_112["chain"]["txs"][nxt_rtx] = {
            "confirmed_height": 749030 + i_ros,
            "inputs": [rm.make_policy_input(cur_rtx_112, 0, vac_pol_112)],
            "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv_i)).hex(),
            "outputs": {"0": {"script_pubkey_hex": vac_spk_112}},
        }
        cur_rtx_112 = nxt_rtx
    of_112["origin_bundle"]["roster_records"] = r_recs_112
    add(
        "d19-mc3-roster-257-hops-incomplete",
        ["SL-ORIG-015"],
        "origin_status",
        {"chain": of_112["chain"], "origin_bundle": of_112["origin_bundle"], "trusted_origin_issuer_pins": of_112["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "257 chained 0x0f roster transitions hit len(seen_roster_ops)==257 cap -> ORIGIN_STATUS_INCOMPLETE (L7159).",
    )

    # =========================================================================
    # Wave 6 Final Closure Additions (C3: L4789/4790, L4932, L5050/5053, L5768, L5850, L6279, L7393)
    # =========================================================================
    # L4789/L4790 (_check_emancipation_handover or->and): latest_spk != init_spk (2-of-2 with init_pk + fresh_pk) MUST NOT emancipate!
    of_eh = rm._base_origin_fixture()
    k_eh_f = {"kind": "key", "pk": _kp("eh-fresh")["comp"]}
    _add_cap_to_ward(of_eh, "eh-ms", k_eh_f, h_cap=750002, omit_majority=False)
    eh_init_pk = of_eh["origin_bundle"]["name_binding"]["owner_policy"]["pks"][0]
    eh_ms_pol = {"kind": "multisig", "m": 2, "pks": sorted([eh_init_pk, k_eh_f["pk"]])}
    eh_u = of_eh["chain"]["names"]["id/child-leo"]["updates"]
    eh_u.append(_name_upd("id/child-leo", eh_ms_pol, {}, txid=_h32("eh-ms-u"), height=750003, prev_txid=eh_u[-1]["txid"], prev_pol=of_eh["origin_bundle"]["name_binding"]["owner_policy"]))
    eh_u.append(_name_upd("id/child-leo", eh_ms_pol, {}, txid=_h32("eh-ms-self"), height=750004, prev_txid=_h32("eh-ms-u"), prev_pol=eh_ms_pol))
    rm.sync_chain_tip(of_eh["chain"], 750010)
    add(
        "d19-mc3-emanc-handover-latest-pks-overlap-stays-ward",
        ["SL-ORIG-008"],
        "origin_status",
        {"chain": of_eh["chain"], "origin_bundle": of_eh["origin_bundle"], "trusted_origin_issuer_pins": of_eh["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "Ward handover whose latest owner_policy is 2-of-2 containing initial key (latest_spk != init_spk, pks overlap) MUST NOT emancipate and refuses GUARDIAN_TRANSFER_PENDING (kills L4789, L4790).",
    )

    # L5050 (both <= -> <) & L5053: B_2 rotates owner_policy at exact lo_inv_h (h_offer) and at exact since_h (h_13 + delay) -> stays on B_1 (id/alice-v1)!
    for lbl_b3, rot_h_fn, note_b3 in [
        ("lo-bound", lambda h_off, h_mat: h_off, "B_2 owner_policy change at exact h_offer (lo_inv_h) MUST fail Step-3 invariant and stay on id/alice-v1 (kills L5050 first <= -> <, L5053)."),
        ("hi-bound", lambda h_off, h_mat: h_mat, "B_2 owner_policy change at exact since_h (h_13 + delay) MUST fail Step-3 invariant and stay on id/alice-v1 (kills L5050 second <= -> <)."),
    ]:
        rb_b3 = bd11._build_autonomous_origin_rebind_fixture(f"mc3-b3-{lbl_b3}", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
        k_alt_b3 = {"kind": "key", "pk": _kp(f"b3-alt-{lbl_b3}")["comp"]}
        b2_u_b3 = rb_b3["chain"]["names"]["id/alice-v2"]["updates"]
        rot_h_b3 = rot_h_fn(749450, 749644)
        b2_u_b3.append(_name_upd("id/alice-v2", k_alt_b3, {}, txid=_h32(f"b3-rot-{lbl_b3}"), height=rot_h_b3, prev_txid=b2_u_b3[-1]["txid"], prev_pol=rb_b3["_b2_pol"]))
        b2_u_b3.append(_name_upd("id/alice-v2", k_alt_b3, {"link": {"origin": rb_b3["_oid"]}}, txid=_h32(f"b3-act-{lbl_b3}"), height=749650, prev_txid=b2_u_b3[-1]["txid"], prev_pol=k_alt_b3))
        add(
            f"d19-mc3-s3-invariant-{lbl_b3}-refuse",
            ["SL-ORIG-017"],
            "origin_status",
            {"chain": rb_b3["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_b3["origin_bundle"], "trusted_origin_issuer_pins": rb_b3["trusted_origin_issuer_pins"]},
            "ADMIT_AUTONOMOUS",
            None,
            note_b3,
        )

    # L5768 (refusal-return & wrong-code): 0x0c recovery promoting B_rec whose history is incomplete -> ORIGIN_STATUS_INCOMPLETE!
    of_5768 = rm._base_origin_fixture()
    k_r5768 = {"kind": "key", "pk": _kp("r5768-rec")["comp"]}
    _attach_0x0c_recovery(of_5768, "r5768", rec_name="id/ward-r5768", rec_pol=k_r5768, h_r=750010, h_fu=750005)
    rm.sync_chain_tip(of_5768["chain"], 750200)
    of_5768["chain"]["names"]["id/ward-r5768"]["history_truncated"] = True
    add(
        "d19-mc3-0x0c-brec-incomplete-history-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_5768["chain"], "origin_bundle": of_5768["origin_bundle"], "trusted_origin_issuer_pins": of_5768["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "0x0c recovery promotion whose B_rec name history is incomplete MUST refuse ORIGIN_STATUS_INCOMPLETE (kills L5768).",
    )

    # L5850 (and->or): 0x0c recovery promotes with BOTH majority reached AND capacity reached -> emancipated_by_majority MUST be False!
    of_5850 = rm._base_origin_fixture()
    k_s5850 = {"kind": "key", "pk": _kp("s5850-subj")["comp"]}
    _add_cap_to_ward(of_5850, "em5850", k_s5850, h_cap=750002, omit_majority=False)
    of_5850["chain"]["credible_utc_interval"] = [2000000010, 2000000060]
    of_5850["chain"].setdefault("block_times", {})["750154"] = 2000000050
    _attach_0x0c_recovery(of_5850, "em5850", rec_name="id/ward-5850", rec_pol=k_s5850, h_r=750010, h_fu=750005, h_self=750154)
    rm.sync_chain_tip(of_5850["chain"], 750200)
    add(
        "d19-mc3-emanc-rec-both-maj-and-cap-not-by-maj",
        ["SL-ORIG-008"],
        "origin_status",
        {
            "chain": of_5850["chain"],
            "expect_emancipated_by_majority": False,
            "origin_bundle": of_5850["origin_bundle"],
            "trusted_origin_issuer_pins": of_5850["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "0x0c promotion with both capacity and majority reached sets emancipated_by_majority=False (kills L5850 and->or).",
    )

    # L6279 (and->or): Case-2 handover emancipates with BOTH majority reached AND capacity reached -> emancipated_by_majority MUST be False!
    of_6279 = rm._base_origin_fixture()
    k_s6279 = {"kind": "key", "pk": _kp("s6279-subj")["comp"]}
    _add_cap_to_ward(of_6279, "em6279", k_s6279, h_cap=750002, omit_majority=False)
    of_6279["chain"]["credible_utc_interval"] = [2000000010, 2000000060]
    of_6279["chain"].setdefault("block_times", {})["750004"] = 2000000050
    u_6279 = of_6279["chain"]["names"]["id/child-leo"]["updates"]
    u_6279.append(_name_upd("id/child-leo", k_s6279, {}, txid=_h32("ho-6279-x"), height=750003, prev_txid=u_6279[-1]["txid"], prev_pol=of_6279["origin_bundle"]["name_binding"]["owner_policy"]))
    u_6279.append(_name_upd("id/child-leo", k_s6279, {}, txid=_h32("ho-6279-s"), height=750004, prev_txid=_h32("ho-6279-x"), prev_pol=k_s6279))
    rm.sync_chain_tip(of_6279["chain"], 750010)
    add(
        "d19-mc3-emanc-handover-both-maj-and-cap-not-by-maj",
        ["SL-ORIG-008"],
        "origin_status",
        {
            "chain": of_6279["chain"],
            "expect_emancipated_by_majority": False,
            "origin_bundle": of_6279["origin_bundle"],
            "trusted_origin_issuer_pins": of_6279["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "Case-2 handover with both capacity and majority reached sets emancipated_by_majority=False (kills L6279 and->or).",
    )

    # L7393 (verify_ward_approvals bad guardian signature -> WIRE_SIGNATURE)
    of_wa = rm._base_origin_fixture()
    wa_c = of_wa["contract"]
    wa_cid = sl.object_id(wa_c)
    wa_now = int(of_wa["chain"]["now"])
    wa_ass_p = {
        "expires_at": wa_now + 3600,
        "genesis": GENESIS_MAIN,
        "guardian_context": {
            "event_class": "contract_assent",
            "origin_id": of_wa["_origin_id"],
            "revision": 1,
            "ward_name": "id/child-leo",
        },
        "issued_at": wa_now - 10,
        "network": "main",
        "nonce": _h32("wa-bs-nonce"),
        "party_id": wa_c["parties"][0]["party_id"],
        "party_name": "id/child-leo",
        "party_role": wa_c["parties"][0]["role"],
        "target_id": wa_cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    wa_env_bs = {
        "guardian_approvals": [
            {
                "guardian_name": "id/parent-a",
                "revision": 1,
                "signatures": {
                    "policy": {"m": 1, "pks": [of_wa["_keys"]["g1_gr"]["xonly"]]},
                    "sigs": [{"pk": of_wa["_keys"]["g1_gr"]["xonly"], "sig": sl.schnorr_sign(sl.sha256(b"wrong-ward-digest"), of_wa["_keys"]["g1_gr"]["sk"])}],
                },
                "slot": 1,
            }
        ],
        "payload": wa_ass_p,
    }
    add(
        "d19-mc3-ward-approval-bad-guardian-sig-refuse",
        ["SL-ORIG-006", "SL-WIRE-013"],
        "assent",
        {
            "assent": wa_env_bs,
            "chain": of_wa["chain"],
            "contract": wa_c,
            "origin_bundle": of_wa["origin_bundle"],
            "trusted_origin_issuer_pins": of_wa["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Ward guardian_approvals[] carrying invalid guardian signature MUST refuse WIRE_SIGNATURE (kills L7393).",
    )

    # L4781 (or->and) + L4782 (RR): handover to disjoint subject_new_owner_policy + same-block self-update + rotation to policy overlapping guardian pubkey refuses GUARDIAN_TRANSFER_PENDING!
    of_4781 = rm._base_origin_fixture()
    g_init_pol_4781 = of_4781["origin_bundle"]["name_binding"]["owner_policy"]
    g_init_comp_4781 = g_init_pol_4781["pks"][0]
    k_s4781 = _kp("s4781-subj")
    good_subj_pol_4781 = {"kind": "key", "pk": k_s4781["comp"]}
    bad_rot_pol_4781 = {"kind": "multisig", "m": 1, "pks": sorted([k_s4781["comp"], g_init_comp_4781])}
    _add_cap_to_ward(of_4781, "l4781", good_subj_pol_4781, h_cap=750002, omit_majority=False)
    of_4781["chain"]["credible_utc_interval"] = [1795220000, 1795220050]
    u_4781 = of_4781["chain"]["names"]["id/child-leo"]["updates"]
    u_4781.append(_name_upd("id/child-leo", good_subj_pol_4781, {}, txid=_h32("ho-4781-x"), height=750004, prev_txid=u_4781[-1]["txid"], prev_pol=g_init_pol_4781))
    u_4781.append(_name_upd("id/child-leo", good_subj_pol_4781, {}, txid=_h32("ho-4781-s"), height=750004, prev_txid=_h32("ho-4781-x"), prev_pol=good_subj_pol_4781))
    u_4781.append(_name_upd("id/child-leo", bad_rot_pol_4781, {}, txid=_h32("ho-4781-r"), height=750004, prev_txid=_h32("ho-4781-s"), prev_pol=good_subj_pol_4781))
    rm.sync_chain_tip(of_4781["chain"], 750010)
    add(
        "d19-mc3-emanc-handover-overlap-guardian-pk-refuse",
        ["SL-ORIG-008"],
        "origin_status",
        {
            "chain": of_4781["chain"],
            "origin_bundle": of_4781["origin_bundle"],
            "trusted_origin_issuer_pins": of_4781["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "Emancipation handover to policy with different SPK than init_spk but overlapping guardian pubkey MUST refuse GUARDIAN_TRANSFER_PENDING (kills L4781 or->and & L4782 RR).",
    )
