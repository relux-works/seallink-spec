#!/usr/bin/env python3
"""SealLink v1.0.0-draft.19 mutation-closure vectors for Cluster C5 (0x14 Logs, Predecessor Handovers, SMT, 3-Mode Fraud & Log-Tracked Items)."""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
P2A_SPK_HEX = "51024e73"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-mc5-{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc5:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _mk_cp_payload(
    *,
    role: str,
    issuer: dict[str, Any],
    log_id: str,
    gen_op: dict[str, Any],
    seq: int,
    prev_op: dict[str, Any],
    terminal: bool,
    batch_count: int,
    cumulative_entries_count: int,
    batch_root: str,
    denials_root: str,
    checkpoints_root: str,
    prev_checkpoint_id: str | None = None,
    next_log_policy: dict[str, Any] | None = None,
    handover_next_policy: dict[str, Any] | None = None,
    predecessor_log_id: str | None = None,
    predecessor_terminal_denials_root: str | None = None,
    network: str = "main",
    genesis: str = GENESIS_MAIN,
) -> dict[str, Any]:
    p: dict[str, Any] = {
        "batch_count": batch_count,
        "batch_root": batch_root,
        "checkpoints_root": checkpoints_root,
        "cumulative_entries_count": cumulative_entries_count,
        "denials_root": denials_root,
        "genesis": genesis,
        "genesis_seal_outpoint": copy.deepcopy(gen_op),
        "issuer": copy.deepcopy(issuer),
        "log_id": log_id,
        "network": network,
        "prev_log_outpoint": copy.deepcopy(prev_op),
        "role": role,
        "seq": seq,
        "terminal": terminal,
        "type": "seallink-log-checkpoint/1",
    }
    if prev_checkpoint_id is not None:
        p["prev_checkpoint_id"] = prev_checkpoint_id
    if predecessor_log_id is not None:
        p["predecessor_log_id"] = predecessor_log_id
    if predecessor_terminal_denials_root is not None:
        p["predecessor_terminal_denials_root"] = predecessor_terminal_denials_root
    if not terminal:
        assert next_log_policy is not None
        p["next_log_policy"] = copy.deepcopy(next_log_policy)
        p["next_log_vout"] = 1
    elif handover_next_policy is not None:
        p["handover_next_policy"] = copy.deepcopy(handover_next_policy)
        p["handover_next_vout"] = 1
    return p


def _mk_lh_body(
    cp_env: dict[str, Any],
    cp_txid: str,
    block_hash: str,
    confirmed_height: int,
    *,
    peaks: list[str] | None = None,
    root_log_id: str | None = None,
    log_root_height: int | None = None,
) -> dict[str, Any]:
    p = cp_env["payload"]
    body: dict[str, Any] = {
        "block_hash": block_hash,
        "checkpoint_id": sl.content_addr(cp_env),
        "checkpoint_object_id": sl.object_id(p),
        "checkpoint_state_id": sl.checkpoint_state_id(p),
        "checkpoint_txid": cp_txid,
        "checkpoints_peaks": list(peaks) if peaks is not None else [],
        "checkpoints_root": p["checkpoints_root"],
        "confirmed_height": confirmed_height,
        "cumulative_entries_count": p["cumulative_entries_count"],
        "denials_root": p["denials_root"],
        "issuer_name": p["issuer"]["name"],
        "issuer_registration": copy.deepcopy(p["issuer"]["registration"]),
        "log_id": p["log_id"],
        "log_root_height": log_root_height if log_root_height is not None else confirmed_height,
        "max_seq": p["seq"],
        "role": p["role"],
        "root_log_id": root_log_id if root_log_id is not None else p["log_id"],
        "terminal": p["terminal"],
    }
    if "predecessor_log_id" in p:
        body["predecessor_log_id"] = p["predecessor_log_id"]
    if not p["terminal"]:
        body["next_log_outpoint"] = {"txid": cp_txid, "vout": 1}
        body["next_log_policy"] = copy.deepcopy(p["next_log_policy"])
    elif "handover_next_policy" in p:
        body["handover_next_outpoint"] = {"txid": cp_txid, "vout": 1}
        body["handover_next_policy"] = copy.deepcopy(p["handover_next_policy"])
    return body


def _add_0x0b_log_seal(
    ch: dict[str, Any],
    iss_name: str,
    iss_reg: dict[str, Any],
    iss_pol: dict[str, Any],
    log_id: str,
    h_c: int,
    *,
    confirm_h: int = 749999,
    tag: str = "ls",
) -> None:
    u_prev = ch["names"][iss_name]["updates"][-1]
    brk = {
        "genesis": GENESIS_MAIN,
        "h_c": h_c,
        "issuer": {"name": iss_name, "registration": iss_reg},
        "log_id": log_id,
        "name_input": {"txid": u_prev["txid"], "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    tx_0b = _h32(f"0b-ls-{tag}")
    blk_0b = _h32(f"blk-0b-ls-{tag}")
    op_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()
    _up_0b = sl.parse_name_output_raw(bytes.fromhex(u_prev["output_script_hex"]))
    assert _up_0b is not None
    u_0b_script = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(iss_pol)), name=iss_name.encode("utf-8"), value=_up_0b["value_bytes"]
    ).hex()
    ch["names"][iss_name]["updates"].append({
        "block_hash": blk_0b,
        "confirmed_height": confirm_h,
        "op": "NAME_UPDATE",
        "opreturn_hex": op_0b,
        "output_script_hex": u_0b_script,
        "owner_policy": iss_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": u_prev["txid"], "vout": 0, "witness_policy": iss_pol},
        "txid": tx_0b,
        "vout": 0,
    })
    if u_prev["txid"] in ch.get("txs", {}) and isinstance(ch["txs"][u_prev["txid"]].get("outputs"), dict) and "0" in ch["txs"][u_prev["txid"]]["outputs"]:
        ch["txs"][u_prev["txid"]]["outputs"]["0"]["spent_by_txid"] = tx_0b
    ch["txs"][tx_0b] = {
        "block_hash": blk_0b,
        "confirmed_height": confirm_h,
        "inputs": [rm.make_policy_input(u_prev["txid"], 0, iss_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": u_0b_script},
            "1": {"script_pubkey_hex": op_0b, "value_sat": 0},
        },
    }


def _mk_notary_act(
    label: str,
    iss_role_pin: dict[str, Any],
    sign_sk: bytes,
    log_id: str,
    tip_hash: str,
    tip_height: int,
) -> tuple[dict[str, Any], str, str, str]:
    art = {"digest": _h32(f"art-{label}"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art)
    p = {
        "act_kind": "artifact-notarization",
        "attested_at": 1795219000,
        "details": {
            "artifact_identity": art,
            "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN,
        "lifecycle": "log_tracked",
        "log_id": log_id,
        "network": "main",
        "notary": copy.deepcopy(iss_role_pin),
        "target_sha256": tid,
        "tip_hash": tip_hash,
        "tip_height": tip_height,
        "type": "seallink-notary/1",
    }
    env = sl.sign_envelope(p, [sign_sk])
    aid = sl.object_id(p)
    return env, aid, f"act:{aid}|*", sl.log_entry_digest(0x01, sl.content_addr(env))


def _build_handover_fixture(
    label: str,
    *,
    role: str = "notary",
    l1_two_cps: bool = False,
    with_cred_role: bool = False,
    with_reinst_in_l1: bool = False,
) -> dict[str, Any]:
    """Build a verified 0x14 handover fixture L1 (terminal handover) -> L2 (seq=1 [-> seq=2])."""
    base_fx = rm._base_invocation_fixture()
    iss_own = _kp(f"{label}-own")
    iss_role = _kp(f"{label}-role")
    iss_cred = _kp(f"{label}-cred")
    seal_k = _kp(f"{label}-seal")
    iss_pol = {"kind": "key", "pk": iss_own["comp"]}
    seal_pol = {"kind": "key", "pk": seal_k["comp"]}
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    iss_name = f"id/mc5-{label}"
    iss_pin = {"name": iss_name, "owner_policy": iss_pol, "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [iss_role["xonly"]]}}
    iss_cred_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]}}

    gen1_tx = _h32(f"{label}-l1-gen")
    gen1_op = {"txid": gen1_tx, "vout": 0}
    l1_lid = sl.compute_log_id("main", GENESIS_MAIN, role, iss_name, iss_reg, gen1_op)

    item_env, item_id, dk, item_leaf = _mk_notary_act(
        f"{label}-item", iss_role_pin, iss_role["sk"], l1_lid, base_fx["chain"]["tip_hash"], base_fx["chain"]["tip_height"]
    )
    rev1_p = {
        "denial_key": dk,
        "genesis": GENESIS_MAIN,
        "issued_at": 1795219100,
        "issuer": iss_role_pin,
        "log_id": l1_lid,
        "network": "main",
        "reason_code": "recalled",
        "role": role,
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rev1_env = sl.sign_envelope(rev1_p, [iss_role["sk"]])
    rev1_ca = sl.content_addr(rev1_env)
    reinst2_p = {
        "denial_key": dk,
        "genesis": GENESIS_MAIN,
        "issued_at": 1795219200,
        "issuer": iss_role_pin,
        "log_id": l1_lid,
        "network": "main",
        "prev_record_id": rev1_ca,
        "reason_code": "cleared",
        "role": role,
        "state_seq": 2,
        "type": "seallink-log-reinstatement/1",
    }
    reinst2_env = sl.sign_envelope(reinst2_p, [iss_role["sk"]])
    reinst2_ca = sl.content_addr(reinst2_env)
    reinst2_leaf = sl.log_entry_digest(0x03, reinst2_ca)

    l1_leaves_batch = [item_leaf, reinst2_leaf] if with_reinst_in_l1 else [item_leaf]
    l1_b1_root, l1_b1_pfs = sl.build_log_batch_root(l1_leaves_batch)
    l1_kv = {dk: reinst2_ca} if with_reinst_in_l1 else {}
    l1_dr = sl.smt_root(l1_kv)

    l1_cp1_tx = _h32(f"{label}-l1-cp1-tx")
    l1_cp1_blk = _h32(f"{label}-l1-cp1-blk")

    ch = copy.deepcopy(base_fx["chain"])
    link_map: dict[str, Any] = {role: iss_role["xonly"]}
    if with_cred_role:
        link_map["cred"] = iss_cred["xonly"]
    ch["names"][iss_name] = sv.make_name_history(
        iss_name, iss_reg, iss_pol, {"link": link_map}, first_height=748000, update_height=749000
    )
    ch["txs"][gen1_tx] = {
        "confirmed_height": 749100,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": l1_cp1_tx}},
    }

    if l1_two_cps:
        l1_cp1_p = _mk_cp_payload(
            role=role, issuer=iss_role_pin, log_id=l1_lid, gen_op=gen1_op,
            seq=1, prev_op=gen1_op, terminal=False,
            batch_count=len(l1_leaves_batch), cumulative_entries_count=len(l1_leaves_batch),
            batch_root=l1_b1_root, denials_root=l1_dr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=seal_pol,
        )
        l1_cp1_env = sl.sign_envelope(l1_cp1_p, [iss_role["sk"]])
        l1_cp1_sid = sl.checkpoint_state_id(l1_cp1_p)
        l1_cp2_tx = _h32(f"{label}-l1-cp2-tx")
        l1_cp2_blk = _h32(f"{label}-l1-cp2-blk")
        l1_cp2_p = _mk_cp_payload(
            role=role, issuer=iss_role_pin, log_id=l1_lid, gen_op=gen1_op,
            seq=2, prev_op={"txid": l1_cp1_tx, "vout": 1}, terminal=True,
            batch_count=0, cumulative_entries_count=len(l1_leaves_batch),
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=l1_dr,
            checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, l1_cp1_sid)]).hex(),
            prev_checkpoint_id=l1_cp1_sid, handover_next_policy=seal_pol,
        )
        l1_cp2_env = sl.sign_envelope(l1_cp2_p, [iss_role["sk"]])
        l1_term_env, l1_term_tx, l1_term_blk, l1_term_h = l1_cp2_env, l1_cp2_tx, l1_cp2_blk, 749210
        l1_term_peaks = [sl.ckpt_leaf(1, l1_cp1_sid).hex()]
        ch["txs"][l1_cp1_tx] = {
            "block_hash": l1_cp1_blk, "confirmed_height": 749200,
            "inputs": [rm.make_policy_input(gen1_tx, 0, seal_pol)],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp1_env)).hex(),
            "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": l1_cp2_tx}},
        }
    else:
        l1_cp1_p = _mk_cp_payload(
            role=role, issuer=iss_role_pin, log_id=l1_lid, gen_op=gen1_op,
            seq=1, prev_op=gen1_op, terminal=True,
            batch_count=len(l1_leaves_batch), cumulative_entries_count=len(l1_leaves_batch),
            batch_root=l1_b1_root, denials_root=l1_dr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            handover_next_policy=seal_pol,
        )
        l1_cp1_env = sl.sign_envelope(l1_cp1_p, [iss_role["sk"]])
        l1_cp1_sid = sl.checkpoint_state_id(l1_cp1_p)
        l1_term_env, l1_term_tx, l1_term_blk, l1_term_h = l1_cp1_env, l1_cp1_tx, l1_cp1_blk, 749200
        l1_term_peaks = []

    l1_term_sid = sl.checkpoint_state_id(l1_term_env["payload"])
    l2_gen_op = {"txid": l1_term_tx, "vout": 1}
    l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, role, iss_name, iss_reg, l2_gen_op,
        predecessor_log_id=l1_lid, predecessor_terminal_denials_root=l1_dr,
    )
    l2_item_env, l2_item_id, l2_dk, l2_item_leaf = _mk_notary_act(
        f"{label}-l2-item", iss_role_pin, iss_role["sk"], l2_lid, base_fx["chain"]["tip_hash"], base_fx["chain"]["tip_height"]
    )
    l2_b1_root, l2_b1_pfs = sl.build_log_batch_root([l2_item_leaf])
    l2_cp1_tx = _h32(f"{label}-l2-cp1-tx")
    l2_cp1_blk = _h32(f"{label}-l2-cp1-blk")
    l2_cp1_p = _mk_cp_payload(
        role=role, issuer=iss_role_pin, log_id=l2_lid, gen_op=l2_gen_op,
        seq=1, prev_op=l2_gen_op, terminal=False,
        batch_count=1, cumulative_entries_count=1,
        batch_root=l2_b1_root, denials_root=l1_dr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
        next_log_policy=seal_pol, predecessor_log_id=l1_lid, predecessor_terminal_denials_root=l1_dr,
    )
    l2_cp1_env = sl.sign_envelope(l2_cp1_p, [iss_role["sk"]])
    l2_cp1_sid = sl.checkpoint_state_id(l2_cp1_p)

    if l1_two_cps:
        ch["txs"][l1_term_tx] = {
            "block_hash": l1_term_blk, "confirmed_height": l1_term_h,
            "inputs": [rm.make_policy_input(l1_cp1_tx, 1, seal_pol)],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_term_env)).hex(),
            "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": l2_cp1_tx}},
        }
    else:
        ch["txs"][l1_term_tx] = {
            "block_hash": l1_term_blk, "confirmed_height": l1_term_h,
            "inputs": [rm.make_policy_input(gen1_tx, 0, seal_pol)],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_term_env)).hex(),
            "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": l2_cp1_tx}},
        }
    ch["txs"][l2_cp1_tx] = {
        "block_hash": l2_cp1_blk, "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(l1_term_tx, 1, seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol)}},
    }

    tea_l1 = {
        "checkpoint_state_id": l1_term_sid,
        "checkpoint_txid": l1_term_tx,
        "checkpoints_root": l1_term_env["payload"]["checkpoints_root"],
        "denials_root": l1_dr,
        "genesis_seal_outpoint": gen1_op,
        "handover_next_policy": seal_pol,
        "handover_next_vout": 1,
        "issuer_name": iss_name,
        "issuer_registration": iss_reg,
        "log_id": l1_lid,
        "log_root_height": 749200,
        "root_log_id": l1_lid,
        "seq": int(l1_term_env["payload"]["seq"]),
        "terminal": True,
    }
    return {
        "ch": ch,
        "dk": dk,
        "gen1_op": gen1_op,
        "gen1_tx": gen1_tx,
        "iss_cred": iss_cred,
        "iss_cred_pin": iss_cred_pin,
        "iss_name": iss_name,
        "iss_own": iss_own,
        "iss_pin": iss_pin,
        "iss_pol": iss_pol,
        "iss_reg": iss_reg,
        "iss_role": iss_role,
        "iss_role_pin": iss_role_pin,
        "item_env": item_env,
        "item_id": item_id,
        "item_leaf": item_leaf,
        "l1_b1_pfs": l1_b1_pfs,
        "l1_cp1_blk": l1_cp1_blk,
        "l1_cp1_env": l1_cp1_env,
        "l1_cp1_sid": l1_cp1_sid,
        "l1_cp1_tx": l1_cp1_tx,
        "l1_dr": l1_dr,
        "l1_kv": l1_kv,
        "l1_lid": l1_lid,
        "l1_term_blk": l1_term_blk,
        "l1_term_env": l1_term_env,
        "l1_term_h": l1_term_h,
        "l1_term_peaks": l1_term_peaks,
        "l1_term_sid": l1_term_sid,
        "l1_term_tx": l1_term_tx,
        "l2_b1_pfs": l2_b1_pfs,
        "l2_cp1_blk": l2_cp1_blk,
        "l2_cp1_env": l2_cp1_env,
        "l2_cp1_sid": l2_cp1_sid,
        "l2_cp1_tx": l2_cp1_tx,
        "l2_dk": l2_dk,
        "l2_gen_op": l2_gen_op,
        "l2_item_env": l2_item_env,
        "l2_item_id": l2_item_id,
        "l2_item_leaf": l2_item_leaf,
        "l2_lid": l2_lid,
        "reinst2_ca": reinst2_ca,
        "reinst2_env": reinst2_env,
        "reinst2_leaf": reinst2_leaf,
        "rev1_ca": rev1_ca,
        "rev1_env": rev1_env,
        "seal_pol": seal_pol,
        "tea_l1": tea_l1,
    }


def add_cases(add: Callable[..., None]) -> None:
    """Append targeted draft.19 Cluster C5 mutation-closure vectors."""
    eco = bd11._build_log_ecosystem("mc5-base", role="notary", with_4_checkpoints=True)
    # Build a second valid on-chain notary actor for issuer-mismatch tests
    oth_own = _kp("oth-own")
    oth_role = _kp("oth-role")
    oth_pol = {"kind": "key", "pk": oth_own["comp"]}
    oth_reg = {"txid": _h32("oth-reg"), "vout": 0}
    oth_name = "id/mc5-other-notary"
    oth_pin = {"name": oth_name, "owner_policy": oth_pol, "registration": oth_reg, "role_policy": {"m": 1, "pks": [oth_role["xonly"]]}}

    # =========================================================================
    # SECTION 1: _authenticate_predecessor_chain (L8331-8337, L8371-8376)
    # =========================================================================
    ho1 = _build_handover_fixture("ho1", with_cred_role=True)
    # 1.1 TrustedEpochAnchor + predecessor_chain[idx] field mismatch isolation (L8331..L8337)
    base_pt_p = copy.deepcopy(ho1["l1_term_env"]["payload"])
    # (a) pt_txid_a != tea["checkpoint_txid"] (kills L8331, L8332)
    add(
        "d19-mc5-pred-tea-txid-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "predecessor_chain": [{"checkpoint": ho1["l1_term_env"], "checkpoint_txid": _h32("wrong-pt-txid")}],
            "trusted_epoch_anchor": ho1["tea_l1"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8331/8332: Predecessor entry checkpoint_txid mismatch against TrustedEpochAnchor refuses CHAIN_FRAME_INVALID.",
    )
    # (b..g) Isolate log_id, role, terminal, checkpoint_state_id, denials_root, issuer!
    # Adjusting tea["checkpoint_state_id"] to match the mutated pta_res isolates each field strictly!
    tea_field_muts: list[tuple[str, dict[str, Any], bool]] = [
        ("log-id", {**base_pt_p, "log_id": _h32("wrong-pta-lid")}, True),
        ("role", {**base_pt_p, "role": "cred"}, True),
        (
            "terminal",
            {
                **{k: v for k, v in base_pt_p.items() if k not in ("handover_next_policy", "handover_next_vout")},
                "next_log_policy": ho1["seal_pol"],
                "next_log_vout": 1,
                "terminal": False,
            },
            True,
        ),
        ("sid", base_pt_p, False),
        ("denials-root", {**base_pt_p, "denials_root": _h32("wrong-pta-dr")}, True),
        ("issuer", {**base_pt_p, "issuer": oth_pin}, True),
    ]
    for mtag, mut_p, match_sid in tea_field_muts:
        mut_env = sl.sign_envelope(mut_p, [ho1["iss_role"]["sk"]])
        tea_m = copy.deepcopy(ho1["tea_l1"])
        tea_m["checkpoint_state_id"] = sl.checkpoint_state_id(mut_p) if match_sid else _h32("wrong-tea-sid")
        add(
            f"d19-mc5-pred-tea-{mtag}-mismatch-refuse",
            ["SL-CONT-012"],
            "log_checkpoint",
            {
                "chain": ho1["ch"],
                "checkpoint": ho1["l2_cp1_env"],
                "checkpoint_txid": ho1["l2_cp1_tx"],
                "predecessor_chain": [{"checkpoint": mut_env, "checkpoint_txid": ho1["l1_term_tx"]}],
                "trusted_epoch_anchor": tea_m,
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L8332-8337: Isolated TrustedEpochAnchor predecessor field mismatch ({mtag}) refuses CHAIN_FRAME_INVALID.",
        )

    # 1.2 Predecessor hop exact seq == 4096 boundary ADMIT (kills L8371 > -> >=)
    cp4095_tx = _h32("pred4095-tx")
    cp4095_blk = _h32("pred4095-blk")
    cp4095_sid = _h32("pred4095-sid")
    cp4096_tx = _h32("pred4096-tx")
    cp4096_blk = _h32("pred4096-blk")
    l2_4096_tx = _h32("pred4096-l2-tx")
    l2_4096_blk = _h32("pred4096-l2-blk")
    pk4095 = [_h32(f"pk4095-{i}") for i in range(11)]  # popcount(4094) == 11
    cr4095 = sl.rfc9162_root_from_peaks(pk4095, 4094)
    assert cr4095 is not None
    cr4096 = sl.rfc9162_append_leaf_to_peaks(pk4095, 4094, sl.ckpt_leaf(4095, cp4095_sid))
    assert cr4096 is not None
    cp4096_term_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=4096, prev_op={"txid": cp4095_tx, "vout": 1}, terminal=True,
        batch_count=0, cumulative_entries_count=50, batch_root=sl.EMPTY_BATCH_ROOT,
        denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=cr4096,
        prev_checkpoint_id=cp4095_sid, handover_next_policy=eco["seal_pol"],
    )
    cp4096_term_env = sl.sign_envelope(cp4096_term_p, [eco["iss_role"]["sk"]])
    l2_4096_gen = {"txid": cp4096_tx, "vout": 1}
    l2_4096_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", eco["iss_name"], eco["iss_reg"], l2_4096_gen,
        predecessor_log_id=eco["log_id"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_4096_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=l2_4096_lid, gen_op=l2_4096_gen,
        seq=1, prev_op=l2_4096_gen, terminal=False, batch_count=0, cumulative_entries_count=0,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
        next_log_policy=eco["seal_pol"], predecessor_log_id=eco["log_id"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_4096_env = sl.sign_envelope(l2_4096_p, [eco["iss_role"]["sk"]])
    ch_4096_ho = copy.deepcopy(eco["chain_at_cp1"])
    ch_4096_ho["txs"][cp4095_tx] = {
        "block_hash": cp4095_blk, "confirmed_height": 749989,
        "opreturn_hex": sl.encode_opreturn(0x14, _h32("pred4095-ca")).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": cp4096_tx}},
    }
    ch_4096_ho["txs"][cp4096_tx] = {
        "block_hash": cp4096_blk, "confirmed_height": 749994,
        "inputs": [rm.make_policy_input(cp4095_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4096_term_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": l2_4096_tx}},
    }
    ch_4096_ho["txs"][l2_4096_tx] = {
        "block_hash": l2_4096_blk, "confirmed_height": 749997,
        "inputs": [rm.make_policy_input(cp4096_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_4096_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}},
    }
    lh_4095_eco = {
        "kind": "log-head",
        "body": {
            "block_hash": cp4095_blk, "checkpoint_id": _h32("pred4095-ca"), "checkpoint_object_id": _h32("pred4095-oid"),
            "checkpoint_state_id": cp4095_sid, "checkpoint_txid": cp4095_tx, "checkpoints_peaks": pk4095,
            "checkpoints_root": cr4095, "confirmed_height": 749989, "cumulative_entries_count": 50,
            "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco["iss_name"], "issuer_registration": eco["iss_reg"],
            "log_id": eco["log_id"], "log_root_height": 749985, "max_seq": 4095, "next_log_outpoint": {"txid": cp4095_tx, "vout": 1},
            "next_log_policy": eco["seal_pol"], "role": "notary", "terminal": False,
        },
    }
    add(
        "d19-mc5-pred-hop-seq4096-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_4096_ho,
            "checkpoint": l2_4096_env,
            "checkpoint_txid": l2_4096_tx,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_4095_eco], "journal_id": _h32("j-pred4096")},
            "predecessor_chain": [{"checkpoint": cp4096_term_env, "checkpoint_txid": cp4096_tx}],
        },
        "ADMIT",
        None,
        "C5 L8371: Handover predecessor terminal checkpoint at exact seq == 4096 admits cleanly via persisted seq=4095 journal head.",
    )

    # 1.3 Predecessor hop Pass-1 field isolation (L8372..L8376)
    # (a) pt_p["log_id"] != cur_pred_lid (Pass 2 admits valid pt_cp -> kills L8372, L8373)
    bogus_pred_lid = _h32("bogus-pred-lid")
    l2_blid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], ho1["l2_gen_op"],
        predecessor_log_id=bogus_pred_lid, predecessor_terminal_denials_root=ho1["l1_dr"],
    )
    l2_blid_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=l2_blid, gen_op=ho1["l2_gen_op"],
            seq=1, prev_op=ho1["l2_gen_op"], terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=ho1["l1_dr"], checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho1["seal_pol"], predecessor_log_id=bogus_pred_lid, predecessor_terminal_denials_root=ho1["l1_dr"],
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_ho_blid = copy.deepcopy(ho1["ch"])
    ch_ho_blid["txs"][ho1["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l2_blid_env)).hex()
    add(
        "d19-mc5-pred-hop-wrong-log-id-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_ho_blid,
            "checkpoint": l2_blid_env,
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "predecessor_chain": [{"checkpoint": ho1["l1_term_env"], "checkpoint_txid": ho1["l1_term_tx"]}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8372/8373: Valid predecessor terminal checkpoint whose log_id != child.predecessor_log_id refuses CHAIN_FRAME_INVALID.",
    )
    # (b) pt_p["role"] != role (valid "cred" predecessor terminal handover, child is "notary" -> kills L8373, L8374)
    cred_gen_tx = _h32("ho-cred-gen")
    cred_gen_op = {"txid": cred_gen_tx, "vout": 0}
    cred_lid = sl.compute_log_id("main", GENESIS_MAIN, "cred", ho1["iss_name"], ho1["iss_reg"], cred_gen_op)
    cred_term_tx = _h32("ho-cred-term-tx")
    cred_term_env = sl.sign_envelope(
        _mk_cp_payload(
            role="cred", issuer=ho1["iss_cred_pin"], log_id=cred_lid, gen_op=cred_gen_op,
            seq=1, prev_op=cred_gen_op, terminal=True, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            handover_next_policy=ho1["seal_pol"],
        ),
        [ho1["iss_cred"]["sk"]],
    )
    l2_xrole_gen = {"txid": cred_term_tx, "vout": 1}
    l2_xrole_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], l2_xrole_gen,
        predecessor_log_id=cred_lid, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_xrole_tx = _h32("ho-xrole-l2-tx")
    l2_xrole_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=l2_xrole_lid, gen_op=l2_xrole_gen,
            seq=1, prev_op=l2_xrole_gen, terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho1["seal_pol"], predecessor_log_id=cred_lid, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_xrole = copy.deepcopy(ho1["ch"])
    ch_xrole["txs"][cred_gen_tx] = {"confirmed_height": 749110, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": cred_term_tx}}}
    ch_xrole["txs"][cred_term_tx] = {
        "block_hash": _h32("blk-ho-cred"), "confirmed_height": 749210,
        "inputs": [rm.make_policy_input(cred_gen_tx, 0, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cred_term_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": l2_xrole_tx}},
    }
    ch_xrole["txs"][l2_xrole_tx] = {
        "block_hash": _h32("blk-ho-xrole"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(cred_term_tx, 1, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_xrole_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"])}},
    }
    add(
        "d19-mc5-pred-hop-wrong-role-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_xrole,
            "checkpoint": l2_xrole_env,
            "checkpoint_txid": l2_xrole_tx,
            "predecessor_chain": [{"checkpoint": cred_term_env, "checkpoint_txid": cred_term_tx}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8373/8374: Valid 'cred' terminal predecessor cannot hand over to a 'notary' successor log.",
    )
    # (c) "handover_next_policy" not in pt_p (EOL terminal with P2A vout 1 -> child at seq=2 -> kills L8375, L8376)
    eol_gen_tx = _h32("ho-eol-gen")
    eol_gen_op = {"txid": eol_gen_tx, "vout": 0}
    eol_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], eol_gen_op)
    eol_tx = _h32("ho-eol-tx")
    eol_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=eol_lid, gen_op=eol_gen_op,
            seq=1, prev_op=eol_gen_op, terminal=True, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
        ),
        [ho1["iss_role"]["sk"]],
    )
    l2_eol_gen = {"txid": eol_tx, "vout": 1}
    l2_eol_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], l2_eol_gen,
        predecessor_log_id=eol_lid, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_eol_cp1_tx = _h32("ho-eol-l2-cp1")
    l2_eol_cp2_tx = _h32("ho-eol-l2-cp2")
    l2_eol_dummy_fund = _h32("ho-eol-l2-dfund")
    l2_eol_cp1_sid = _h32("ho-eol-l2-cp1-sid")
    l2_eol_cp2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=l2_eol_lid, gen_op=l2_eol_gen,
            seq=2, prev_op={"txid": l2_eol_cp1_tx, "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT,
            checkpoints_root=sl.ckpt_leaf(1, l2_eol_cp1_sid).hex(),
            prev_checkpoint_id=l2_eol_cp1_sid, next_log_policy=ho1["seal_pol"], predecessor_log_id=eol_lid,
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_eol_ho = copy.deepcopy(ho1["ch"])
    ch_eol_ho["txs"][eol_gen_tx] = {"confirmed_height": 749110, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": eol_tx}}}
    ch_eol_ho["txs"][eol_tx] = {
        "block_hash": _h32("blk-eol-tx"), "confirmed_height": 749210,
        "inputs": [rm.make_policy_input(eol_gen_tx, 0, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(eol_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": P2A_SPK_HEX, "spent_by_txid": l2_eol_cp1_tx}},
    }
    ch_eol_ho["txs"][l2_eol_dummy_fund] = {"confirmed_height": 749215, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": l2_eol_cp1_tx}}}
    ch_eol_ho["txs"][l2_eol_cp1_tx] = {
        "block_hash": _h32("blk-eol-l2-1"), "confirmed_height": 749220,
        "inputs": [rm.make_policy_input(l2_eol_dummy_fund, 0, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, _h32("eol-l2-cp1-ca")).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": l2_eol_cp2_tx}},
    }
    ch_eol_ho["txs"][l2_eol_cp2_tx] = {
        "block_hash": _h32("blk-eol-l2-2"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(l2_eol_cp1_tx, 1, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_eol_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"])}},
    }
    add(
        "d19-mc5-pred-hop-eol-no-handover-pol-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_eol_ho,
            "checkpoint": l2_eol_cp2_env,
            "checkpoint_txid": l2_eol_cp2_tx,
            "predecessor_chain": [{"checkpoint": eol_env, "checkpoint_txid": eol_tx}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8375/8376: EOL terminal predecessor lacking handover_next_policy MUST refuse CHAIN_FRAME_INVALID even with P2A vout 1.",
    )
    # (d) cur_child_gen_op != {"txid": pt_txid, "vout": 1} (kills L8376)
    alt_gen_tx = _h32("ho-alt-gen-tx")
    alt_gen_op = {"txid": alt_gen_tx, "vout": 0}
    l2_altg_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], alt_gen_op,
        predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=ho1["l1_dr"],
    )
    l2_altg_tx = _h32("ho-altg-l2-tx")
    l2_altg_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=l2_altg_lid, gen_op=alt_gen_op,
            seq=1, prev_op=alt_gen_op, terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=ho1["l1_dr"], checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho1["seal_pol"], predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=ho1["l1_dr"],
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_altg = copy.deepcopy(ho1["ch"])
    ch_altg["txs"][ho1["l1_term_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_altg["txs"][alt_gen_tx] = {"confirmed_height": 749215, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"]), "spent_by_txid": l2_altg_tx}}}
    ch_altg["txs"][l2_altg_tx] = {
        "block_hash": _h32("blk-altg-l2"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(alt_gen_tx, 0, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_altg_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho1["seal_pol"])}},
    }
    add(
        "d19-mc5-pred-hop-child-gen-op-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_altg,
            "checkpoint": l2_altg_env,
            "checkpoint_txid": l2_altg_tx,
            "predecessor_chain": [{"checkpoint": ho1["l1_term_env"], "checkpoint_txid": ho1["l1_term_tx"]}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8376: Child genesis_seal_outpoint != (pt_txid, 1) MUST refuse CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 2: _verify_state_record_inclusion_height (L8576, L8582, L8599-8604)
    # =========================================================================
    ho_sri = _build_handover_fixture("sri", l1_two_cps=False, with_cred_role=True, with_reinst_in_l1=True)
    # 2.1 Cross-handover state_record_inclusion via _journal_head (kills L8576 or->and!)
    lh_sri_l1 = _mk_lh_body(ho_sri["l1_term_env"], ho_sri["l1_term_tx"], ho_sri["l1_term_blk"], ho_sri["l1_term_h"])
    add(
        "d19-mc5-sri-cross-handover-journal-head-admit",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ho_sri["ch"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_sri_l1}], "journal_id": _h32("j-sri-jh")},
            "log_ctx": {
                "batch_proof": ho_sri["l1_b1_pfs"][ho_sri["item_leaf"]],
                "checkpoint": ho_sri["l1_term_env"],
                "checkpoint_txid": ho_sri["l1_term_tx"],
                "head_checkpoint": ho_sri["l2_cp1_env"],
                "head_checkpoint_txid": ho_sri["l2_cp1_tx"],
                "smt_proof": sl.smt_prove(ho_sri["l1_kv"], ho_sri["dk"]),
                "state_record": ho_sri["reinst2_env"],
                "state_record_inclusion": {
                    "batch_proof": ho_sri["l1_b1_pfs"][ho_sri["reinst2_leaf"]],
                    "checkpoint": ho_sri["l1_term_env"],
                    "checkpoint_txid": ho_sri["l1_term_tx"],
                },
            },
            "notary": ho_sri["item_env"],
        },
        "ADMIT",
        None,
        "C5 L8576: Cross-handover StateRecordInclusion anchored via persisted predecessor _journal_head admits cleanly.",
    )
    # 2.2 Cross-handover state_record_inclusion via _epoch_anchor (also kills L8576 & L10313!)
    add(
        "d19-mc5-sri-cross-handover-tea-admit",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ho_sri["ch"],
            "log_ctx": {
                "batch_proof": ho_sri["l1_b1_pfs"][ho_sri["item_leaf"]],
                "checkpoint": ho_sri["l1_term_env"],
                "checkpoint_txid": ho_sri["l1_term_tx"],
                "head_checkpoint": ho_sri["l2_cp1_env"],
                "head_checkpoint_txid": ho_sri["l2_cp1_tx"],
                "smt_proof": sl.smt_prove(ho_sri["l1_kv"], ho_sri["dk"]),
                "state_record": ho_sri["reinst2_env"],
                "state_record_inclusion": {
                    "batch_proof": ho_sri["l1_b1_pfs"][ho_sri["reinst2_leaf"]],
                    "checkpoint": ho_sri["l1_term_env"],
                    "checkpoint_txid": ho_sri["l1_term_tx"],
                },
            },
            "notary": ho_sri["item_env"],
            "trusted_epoch_anchor": ho_sri["tea_l1"],
        },
        "ADMIT",
        None,
        "D20-DEC-2 / C5: Cross-handover StateRecordInclusion & item anchored via policy-level TrustedEpochAnchor admits cleanly.",
    )
    # 2.3 _epoch_anchor with icp_sid != pt_sid (L1 has cp1 -> cp2_term; TEA pinned to cp2_term, icp points to cp1 -> kills L8582 and->or!)
    ho_sri2 = _build_handover_fixture("sri2", l1_two_cps=True, with_reinst_in_l1=True)
    # Verify an item from L2_cp1 (so L10317 doesn't reject the item itself!) whose state_record_inclusion points to L1_cp1 (icp_sid != tea_l1.sid!)
    # Put reinst2 in L2_cp1's denials_root under l2_dk!
    reinst_l2_p = {
        "denial_key": ho_sri2["l2_dk"], "genesis": GENESIS_MAIN, "issued_at": 1795219250,
        "issuer": ho_sri2["iss_role_pin"], "log_id": ho_sri2["l1_lid"], "network": "main",
        "prev_record_id": _h32("sri2-prev"), "reason_code": "cleared", "role": "notary", "state_seq": 2,
        "type": "seallink-log-reinstatement/1",
    }
    reinst_l2_env = sl.sign_envelope(reinst_l2_p, [ho_sri2["iss_role"]["sk"]])
    reinst_l2_ca = sl.content_addr(reinst_l2_env)
    reinst_l2_leaf = sl.log_entry_digest(0x03, reinst_l2_ca)
    sri2_b1_r, sri2_b1_pfs = sl.build_log_batch_root([ho_sri2["item_leaf"], reinst_l2_leaf])
    sri2_kv = {ho_sri2["l2_dk"]: reinst_l2_ca}
    sri2_dr = sl.smt_root(sri2_kv)
    sri2_cp1_p = dict(ho_sri2["l1_cp1_env"]["payload"], batch_count=2, batch_root=sri2_b1_r, cumulative_entries_count=2, denials_root=sri2_dr)
    sri2_cp1_env = sl.sign_envelope(sri2_cp1_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp1_sid = sl.checkpoint_state_id(sri2_cp1_p)
    sri2_cp2_p = dict(
        ho_sri2["l1_term_env"]["payload"],
        checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, sri2_cp1_sid)]).hex(),
        cumulative_entries_count=2, denials_root=sri2_dr, prev_checkpoint_id=sri2_cp1_sid,
    )
    sri2_cp2_env = sl.sign_envelope(sri2_cp2_p, [ho_sri2["iss_role"]["sk"]])
    sri2_l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_sri2["iss_name"], ho_sri2["iss_reg"], ho_sri2["l2_gen_op"],
        predecessor_log_id=ho_sri2["l1_lid"], predecessor_terminal_denials_root=sri2_dr,
    )
    sri2_l2_item, _, sri2_l2_dk, sri2_l2_leaf = _mk_notary_act(
        "sri2-l2-act", ho_sri2["iss_role_pin"], ho_sri2["iss_role"]["sk"], sri2_l2_lid,
        ho_sri2["ch"]["tip_hash"], ho_sri2["ch"]["tip_height"],
    )
    # Re-create reinst_l2_env bound to sri2_l2_dk so denial_key matches sri2_l2_item!
    reinst_l2_p["denial_key"] = sri2_l2_dk
    reinst_l2_env = sl.sign_envelope(reinst_l2_p, [ho_sri2["iss_role"]["sk"]])
    reinst_l2_ca = sl.content_addr(reinst_l2_env)
    reinst_l2_leaf = sl.log_entry_digest(0x03, reinst_l2_ca)
    sri2_b1_r, sri2_b1_pfs = sl.build_log_batch_root([ho_sri2["item_leaf"], reinst_l2_leaf])
    sri2_kv = {sri2_l2_dk: reinst_l2_ca}
    sri2_dr = sl.smt_root(sri2_kv)
    sri2_cp1_p = dict(ho_sri2["l1_cp1_env"]["payload"], batch_count=2, batch_root=sri2_b1_r, cumulative_entries_count=2, denials_root=sri2_dr)
    sri2_cp1_env = sl.sign_envelope(sri2_cp1_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp1_sid = sl.checkpoint_state_id(sri2_cp1_p)
    sri2_cp2_p = dict(
        ho_sri2["l1_term_env"]["payload"],
        checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, sri2_cp1_sid)]).hex(),
        cumulative_entries_count=2, denials_root=sri2_dr, prev_checkpoint_id=sri2_cp1_sid,
    )
    sri2_cp2_env = sl.sign_envelope(sri2_cp2_p, [ho_sri2["iss_role"]["sk"]])
    sri2_l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_sri2["iss_name"], ho_sri2["iss_reg"], ho_sri2["l2_gen_op"],
        predecessor_log_id=ho_sri2["l1_lid"], predecessor_terminal_denials_root=sri2_dr,
    )
    # Now build sri2_l2_item for final sri2_l2_lid (wait: item_id depends on log_id, so compute in clean order!)
    # Instead, verify ho_sri2["item_env"] (log_id = l1_lid, dk = ho_sri2["dk"])? No, use target_item in L2_cp1!
    # Wait: even simpler! For sri2_l2_item, denial_key depends on sri2_l2_lid which depends on sri2_dr which depends on denial_key!
    # Avoid the circularity by putting sri2_l2_item in L2_cp2 (seq=2) and having L1_cp1 & L1_cp2 carry EMPTY denials_root!
    # No, state_record_inclusion needs state_record in L1_cp1.batch_root AND state_record in L2_head.denials_root!
    # L1_cp1's denials_root can be EMPTY, while L1_cp1's batch_root carries reinst_l2_env (L1_cp2's denials_root stays EMPTY so sri2_l2_lid is independent of reinst_l2_env!!)!
    # Genius! L2_cp1 has denials_root=EMPTY (matches L1_cp2's EMPTY denials_root!), and L2_cp2 has denials_root={sri2_l2_dk: reinst_l2_ca}!
    sri2_l2_lid = ho_sri2["l2_lid"]
    sri2_l2_item, sri2_l2_dk, sri2_l2_leaf = ho_sri2["l2_item_env"], ho_sri2["l2_dk"], ho_sri2["l2_item_leaf"]
    reinst_sri2 = sl.sign_envelope(
        {
            "denial_key": sri2_l2_dk, "genesis": GENESIS_MAIN, "issued_at": 1795219250,
            "issuer": ho_sri2["iss_role_pin"], "log_id": ho_sri2["l1_lid"], "network": "main",
            "prev_record_id": _h32("sri2-prev-rec"), "reason_code": "cleared", "role": "notary", "state_seq": 2,
            "type": "seallink-log-reinstatement/1",
        },
        [ho_sri2["iss_role"]["sk"]],
    )
    reinst_sri2_ca = sl.content_addr(reinst_sri2)
    reinst_sri2_leaf = sl.log_entry_digest(0x03, reinst_sri2_ca)
    sri2_b1_r, sri2_b1_pfs = sl.build_log_batch_root([ho_sri2["item_leaf"], reinst_sri2_leaf])
    sri2_cp1_p = dict(ho_sri2["l1_cp1_env"]["payload"], batch_count=2, batch_root=sri2_b1_r, cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT)
    sri2_cp1_env = sl.sign_envelope(sri2_cp1_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp1_sid = sl.checkpoint_state_id(sri2_cp1_p)
    sri2_cp2_p = dict(
        ho_sri2["l1_term_env"]["payload"],
        checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, sri2_cp1_sid)]).hex(),
        cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT, prev_checkpoint_id=sri2_cp1_sid,
    )
    sri2_cp2_env = sl.sign_envelope(sri2_cp2_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp2_sid = sl.checkpoint_state_id(sri2_cp2_p)
    # L2_cp1 (denials_root = EMPTY) -> L2_cp2 (denials_root = {sri2_l2_dk: reinst_sri2_ca})
    sri2_l2_cp1_p = dict(ho_sri2["l2_cp1_env"]["payload"], denials_root=sl.SMT_EMPTY_ROOT, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    sri2_l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_sri2["iss_name"], ho_sri2["iss_reg"], ho_sri2["l2_gen_op"],
        predecessor_log_id=ho_sri2["l1_lid"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    sri2_l2_item, _, sri2_l2_dk, sri2_l2_leaf = _mk_notary_act(
        "sri2-l2-act2", ho_sri2["iss_role_pin"], ho_sri2["iss_role"]["sk"], sri2_l2_lid,
        ho_sri2["ch"]["tip_hash"], ho_sri2["ch"]["tip_height"],
    )
    reinst_sri2 = sl.sign_envelope(
        {
            "denial_key": sri2_l2_dk, "genesis": GENESIS_MAIN, "issued_at": 1795219250,
            "issuer": ho_sri2["iss_role_pin"], "log_id": ho_sri2["l1_lid"], "network": "main",
            "prev_record_id": _h32("sri2-prev-rec2"), "reason_code": "cleared", "role": "notary", "state_seq": 2,
            "type": "seallink-log-reinstatement/1",
        },
        [ho_sri2["iss_role"]["sk"]],
    )
    reinst_sri2_ca = sl.content_addr(reinst_sri2)
    reinst_sri2_leaf = sl.log_entry_digest(0x03, reinst_sri2_ca)
    sri2_b1_r, sri2_b1_pfs = sl.build_log_batch_root([ho_sri2["item_leaf"], reinst_sri2_leaf])
    sri2_cp1_p = dict(ho_sri2["l1_cp1_env"]["payload"], batch_count=2, batch_root=sri2_b1_r, cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT)
    sri2_cp1_env = sl.sign_envelope(sri2_cp1_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp1_sid = sl.checkpoint_state_id(sri2_cp1_p)
    sri2_cp2_p = dict(
        ho_sri2["l1_term_env"]["payload"],
        checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, sri2_cp1_sid)]).hex(),
        cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT, prev_checkpoint_id=sri2_cp1_sid,
    )
    sri2_cp2_env = sl.sign_envelope(sri2_cp2_p, [ho_sri2["iss_role"]["sk"]])
    sri2_cp2_sid = sl.checkpoint_state_id(sri2_cp2_p)
    sri2_l2_b1_r, sri2_l2_b1_pfs = sl.build_log_batch_root([sri2_l2_leaf])
    sri2_l2_cp1_p = _mk_cp_payload(
        role="notary", issuer=ho_sri2["iss_role_pin"], log_id=sri2_l2_lid, gen_op=ho_sri2["l2_gen_op"],
        seq=1, prev_op=ho_sri2["l2_gen_op"], terminal=False, batch_count=1, cumulative_entries_count=1,
        batch_root=sri2_l2_b1_r, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
        next_log_policy=ho_sri2["seal_pol"], predecessor_log_id=ho_sri2["l1_lid"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    sri2_l2_cp1_env = sl.sign_envelope(sri2_l2_cp1_p, [ho_sri2["iss_role"]["sk"]])
    sri2_l2_cp1_sid = sl.checkpoint_state_id(sri2_l2_cp1_p)
    sri2_l2_kv = {sri2_l2_dk: reinst_sri2_ca}
    sri2_l2_cp2_tx = _h32("sri2-l2-cp2-tx")
    sri2_l2_cp2_p = _mk_cp_payload(
        role="notary", issuer=ho_sri2["iss_role_pin"], log_id=sri2_l2_lid, gen_op=ho_sri2["l2_gen_op"],
        seq=2, prev_op={"txid": ho_sri2["l2_cp1_tx"], "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=1,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.smt_root(sri2_l2_kv),
        checkpoints_root=sl.ckpt_leaf(1, sri2_l2_cp1_sid).hex(),
        prev_checkpoint_id=sri2_l2_cp1_sid, next_log_policy=ho_sri2["seal_pol"], predecessor_log_id=ho_sri2["l1_lid"],
    )
    sri2_l2_cp2_env = sl.sign_envelope(sri2_l2_cp2_p, [ho_sri2["iss_role"]["sk"]])
    ch_sri2 = copy.deepcopy(ho_sri2["ch"])
    ch_sri2["txs"][ho_sri2["l1_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(sri2_cp1_env)).hex()
    ch_sri2["txs"][ho_sri2["l1_term_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(sri2_cp2_env)).hex()
    ch_sri2["txs"][ho_sri2["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(sri2_l2_cp1_env)).hex()
    ch_sri2["txs"][ho_sri2["l2_cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = sri2_l2_cp2_tx
    ch_sri2["txs"][sri2_l2_cp2_tx] = {
        "block_hash": _h32("blk-sri2-l2-2"), "confirmed_height": 749994,
        "inputs": [rm.make_policy_input(ho_sri2["l2_cp1_tx"], 1, ho_sri2["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(sri2_l2_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho_sri2["seal_pol"])}},
    }
    tea_sri2 = {**ho_sri2["tea_l1"], "checkpoint_state_id": sri2_cp2_sid, "checkpoints_root": sri2_cp2_p["checkpoints_root"], "denials_root": sl.SMT_EMPTY_ROOT}
    add(
        "d19-mc5-sri-tea-sid-mismatch-refuse",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ch_sri2,
            "log_ctx": {
                "batch_proof": sri2_l2_b1_pfs[sri2_l2_leaf],
                "checkpoint": sri2_l2_cp1_env,
                "checkpoint_txid": ho_sri2["l2_cp1_tx"],
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sri2_l2_cp1_sid)], 0),
                "head_checkpoint": sri2_l2_cp2_env,
                "head_checkpoint_txid": sri2_l2_cp2_tx,
                "smt_proof": sl.smt_prove(sri2_l2_kv, sri2_l2_dk),
                "state_record": reinst_sri2,
                "state_record_inclusion": {
                    "batch_proof": sri2_b1_pfs[reinst_sri2_leaf],
                    "checkpoint": sri2_cp1_env,
                    "checkpoint_txid": ho_sri2["l1_cp1_tx"],
                },
            },
            "notary": sri2_l2_item,
            "trusted_epoch_anchor": tea_sri2,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-2 / C5: StateRecordInclusion pointing to L1_cp1 whose sid != policy-level TrustedEpochAnchor (L1_cp2) refuses CHAIN_FRAME_INVALID.",
    )

    # 2.4 StateRecordInclusion wrong role ONLY (journal root_log_id injection makes L_cred in valid_lids & anc_ok=True -> kills L8599 & L8600!)
    sri_cred_gen = _h32("sri-cred-gen")
    sri_cred_gen_op = {"txid": sri_cred_gen, "vout": 0}
    sri_cred_lid = sl.compute_log_id("main", GENESIS_MAIN, "cred", ho_sri["iss_name"], ho_sri["iss_reg"], sri_cred_gen_op)
    sri_cred_br, sri_cred_bpfs = sl.build_log_batch_root([ho_sri["reinst2_leaf"]])
    sri_cred_cp1_tx = _h32("sri-cred-cp1-tx")
    sri_cred_cp1_blk = _h32("sri-cred-cp1-blk")
    sri_cred_cp1_env = sl.sign_envelope(
        _mk_cp_payload(
            role="cred", issuer=ho_sri["iss_cred_pin"], log_id=sri_cred_lid, gen_op=sri_cred_gen_op,
            seq=1, prev_op=sri_cred_gen_op, terminal=False, batch_count=1, cumulative_entries_count=1,
            batch_root=sri_cred_br, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho_sri["seal_pol"],
        ),
        [ho_sri["iss_cred"]["sk"]],
    )
    ch_sri_xr = copy.deepcopy(ho_sri["ch"])
    ch_sri_xr["txs"][sri_cred_gen] = {"confirmed_height": 749110, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho_sri["seal_pol"]), "spent_by_txid": sri_cred_cp1_tx}}}
    ch_sri_xr["txs"][sri_cred_cp1_tx] = {
        "block_hash": sri_cred_cp1_blk, "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(sri_cred_gen, 0, ho_sri["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(sri_cred_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho_sri["seal_pol"])}},
    }
    lh_sri_l2_inj = _mk_lh_body(ho_sri["l2_cp1_env"], ho_sri["l2_cp1_tx"], ho_sri["l2_cp1_blk"], 749990, root_log_id=sri_cred_lid, log_root_height=749200)
    lh_sri_cred = _mk_lh_body(sri_cred_cp1_env, sri_cred_cp1_tx, sri_cred_cp1_blk, 749200)
    add(
        "d19-mc5-sri-wrong-role-isolated-refuse",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ch_sri_xr,
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "journal_id": _h32("j-sri-xr"),
                "log_heads": {
                    ho_sri["l1_lid"]: lh_sri_l1,
                    ho_sri["l2_lid"]: lh_sri_l2_inj,
                    sri_cred_lid: lh_sri_cred,
                },
            },
            "log_ctx": {
                "batch_proof": ho_sri["l1_b1_pfs"][ho_sri["item_leaf"]],
                "checkpoint": ho_sri["l1_term_env"],
                "checkpoint_txid": ho_sri["l1_term_tx"],
                "head_checkpoint": ho_sri["l2_cp1_env"],
                "head_checkpoint_txid": ho_sri["l2_cp1_tx"],
                "smt_proof": sl.smt_prove(ho_sri["l1_kv"], ho_sri["dk"]),
                "state_record": ho_sri["reinst2_env"],
                "state_record_inclusion": {
                    "batch_proof": sri_cred_bpfs[ho_sri["reinst2_leaf"]],
                    "checkpoint": sri_cred_cp1_env,
                    "checkpoint_txid": sri_cred_cp1_tx,
                },
            },
            "notary": ho_sri["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8599/8600: StateRecordInclusion checkpoint with wrong role ('cred' != 'notary') refuses CHAIN_FRAME_INVALID even if log_id is in valid_lids.",
    )

    # 2.5 Same-log StateRecordInclusion batch_proof & ancestry checks (L8601..L8604)
    # Build a 2-leaf cp4 batch [e_re2, dummy_leaf] so we can prove dummy_leaf (wrong leaf_digest, valid root & merkle!)
    e_re2 = sl.log_entry_digest(0x03, eco["reinst2_ca"])
    dum_leaf = _h32("sri-dummy-leaf")
    b4_2_root, b4_2_pfs = sl.build_log_batch_root([e_re2, dum_leaf])
    cp4_2l_env = sl.sign_envelope(dict(eco["cp4_env"]["payload"], batch_count=2, batch_root=b4_2_root, cumulative_entries_count=4), [eco["iss_role"]["sk"]])
    ch_sri_bp = copy.deepcopy(eco["chain"])
    ch_sri_bp["txs"][eco["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_2l_env)).hex()
    alt_r, alt_pfs = sl.build_log_batch_root([e_re2, _h32("sri-alt-leaf")])
    base_sri_ctx = {
        "batch_proof": eco["b1_proof"],
        "checkpoint": eco["cp1_env"],
        "checkpoint_txid": eco["cp1_tx"],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_3"], 0),
        "head_checkpoint": cp4_2l_env,
        "head_checkpoint_txid": eco["cp4_tx"],
        "smt_proof": sl.smt_prove(eco["kv4"], eco["denial_key"]),
        "state_record": eco["reinst2_env"],
    }
    for sri_tag, inc_bp_mut in (
        ("wrong-root", alt_pfs[e_re2]),
        ("wrong-leaf", b4_2_pfs[dum_leaf]),
        ("bad-merkle", {"leaf_digest": e_re2, "root": b4_2_root, "steps": [{"hash": _h32("bad-step"), "side": "R"}]}),
    ):
        add(
            f"d19-mc5-sri-bp-{sri_tag}-refuse",
            ["SL-CONT-012"],
            "notary_act",
            {
                "allow_reinstatement": True,
                "chain": ch_sri_bp,
                "log_ctx": {
                    **base_sri_ctx,
                    "state_record_inclusion": {
                        "batch_proof": inc_bp_mut,
                        "checkpoint": cp4_2l_env,
                        "checkpoint_txid": eco["cp4_tx"],
                    },
                },
                "notary": eco["item_env"],
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L8601-8604: StateRecordInclusion batch_proof fault ({sri_tag}) refuses CHAIN_FRAME_INVALID.",
        )
    # Missing checkpoints_proof on historical same-log StateRecordInclusion (icp=cp3 seq=3, head=cp4 seq=4 -> anc_ok=False, kills L8604!)
    b3_re2_r, b3_re2_pfs = sl.build_log_batch_root([e_re2])
    cp3_re2_p = dict(eco["cp3_env"]["payload"], batch_root=b3_re2_r)
    cp3_re2_env = sl.sign_envelope(cp3_re2_p, [eco["iss_role"]["sk"]])
    cp3_re2_sid = sl.checkpoint_state_id(cp3_re2_p)
    lvs3_re2 = eco["leaves_2"] + [sl.ckpt_leaf(3, cp3_re2_sid)]
    cp4_re2_env = sl.sign_envelope(
        dict(eco["cp4_env"]["payload"], checkpoints_root=sl.rfc9162_mth(lvs3_re2).hex(), prev_checkpoint_id=cp3_re2_sid),
        [eco["iss_role"]["sk"]],
    )
    ch_sri_anc = copy.deepcopy(eco["chain"])
    ch_sri_anc["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_re2_env)).hex()
    ch_sri_anc["txs"][eco["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_re2_env)).hex()
    add(
        "d19-mc5-sri-bad-ancestry-refuse",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ch_sri_anc,
            "log_ctx": {
                "batch_proof": eco["b1_proof"],
                "checkpoint": eco["cp1_env"],
                "checkpoint_txid": eco["cp1_tx"],
                "checkpoints_proof": sl.rfc9162_inclusion_proof(lvs3_re2, 0),
                "head_checkpoint": cp4_re2_env,
                "head_checkpoint_txid": eco["cp4_tx"],
                "smt_proof": sl.smt_prove(eco["kv4"], eco["denial_key"]),
                "state_record": eco["reinst2_env"],
                "state_record_inclusion": {
                    "batch_proof": b3_re2_pfs[e_re2],
                    "checkpoint": cp3_re2_env,
                    "checkpoint_txid": eco["cp3_tx"],
                },
            },
            "notary": eco["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8604: Historical same-log StateRecordInclusion omitting checkpoints_proof (anc_ok=False) refuses CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 3: _check_smt_denial (L8660-8666)
    # =========================================================================
    ch_smt_base = copy.deepcopy(eco["chain_at_cp2"])
    ch_smt_base["names"][oth_name] = sv.make_name_history(
        oth_name, oth_reg, oth_pol, {"link": {"notary": oth_role["xonly"]}}, first_height=748000, update_height=749000
    )
    reinst_base_p = copy.deepcopy(eco["reinst2_env"]["payload"])
    # (a) content_addr mismatch (smt_proof commits to reinst_a, state_record is reinst_b -> kills L8660, L8661)
    reinst_alt = sl.sign_envelope({**reinst_base_p, "reason_code": "alt-reason"}, [eco["iss_role"]["sk"]])
    kv_ra = {eco["denial_key"]: eco["reinst2_ca"]}
    cp2_ra = sl.sign_envelope(dict(eco["cp2_env"]["payload"], denials_root=sl.smt_root(kv_ra)), [eco["iss_role"]["sk"]])
    ch_smt_ca = copy.deepcopy(ch_smt_base)
    ch_smt_ca["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_ra)).hex()
    add(
        "d19-mc5-smt-state-rec-ca-mismatch-refuse",
        ["SL-CONT-012"],
        "notary_act",
        {
            "allow_reinstatement": True,
            "chain": ch_smt_ca,
            "log_ctx": {
                "batch_proof": eco["b1_proof"],
                "checkpoint": eco["cp1_env"],
                "checkpoint_txid": eco["cp1_tx"],
                "checkpoints_proof": eco["cp1_in_cp2_proof"],
                "head_checkpoint": cp2_ra,
                "head_checkpoint_txid": eco["cp2_tx"],
                "smt_proof": sl.smt_prove(kv_ra, eco["denial_key"]),
                "state_record": reinst_alt,
            },
            "notary": eco["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8660/8661: State record content_addr != smt_proof.value refuses CHAIN_FRAME_INVALID.",
    )
    # (b..f) network, genesis, log_id, denial_key, issuer isolation (kills L8661..L8666!)
    smt_field_muts: list[tuple[str, dict[str, Any], bytes]] = [
        ("network", {**reinst_base_p, "network": "regtest"}, eco["iss_role"]["sk"]),
        ("genesis", {**reinst_base_p, "genesis": _h32("wrong-sr-gen")}, eco["iss_role"]["sk"]),
        ("log-id", {**reinst_base_p, "log_id": _h32("wrong-sr-lid")}, eco["iss_role"]["sk"]),
        ("denial-key", {**reinst_base_p, "denial_key": f"act:{_h32('wrong-sr-dk')}|*"}, eco["iss_role"]["sk"]),
        ("issuer", {**reinst_base_p, "issuer": oth_pin}, oth_role["sk"]),
    ]
    for ftag, sr_mp, sr_sk in smt_field_muts:
        sr_env = sl.sign_envelope(sr_mp, [sr_sk])
        kv_m = {eco["denial_key"]: sl.content_addr(sr_env)}
        cp2_m = sl.sign_envelope(dict(eco["cp2_env"]["payload"], denials_root=sl.smt_root(kv_m)), [eco["iss_role"]["sk"]])
        ch_m = copy.deepcopy(ch_smt_base)
        ch_m["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_m)).hex()
        add(
            f"d19-mc5-smt-state-rec-{ftag}-mismatch-refuse",
            ["SL-CONT-012"],
            "notary_act",
            {
                "allow_reinstatement": True,
                "chain": ch_m,
                "log_ctx": {
                    "batch_proof": eco["b1_proof"],
                    "checkpoint": eco["cp1_env"],
                    "checkpoint_txid": eco["cp1_tx"],
                    "checkpoints_proof": eco["cp1_in_cp2_proof"],
                    "head_checkpoint": cp2_m,
                    "head_checkpoint_txid": eco["cp2_tx"],
                    "smt_proof": sl.smt_prove(kv_m, eco["denial_key"]),
                    "state_record": sr_env,
                },
                "notary": eco["item_env"],
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L8661-8666: LogStateRecord field mismatch ({ftag}) refuses CHAIN_FRAME_INVALID.",
        )

    # =========================================================================
    # SECTION 4: _advance_rfc9162_peaks (L8699 < -> <=, L8706 return None)
    # =========================================================================
    lh_cp1_eco = _mk_lh_body(eco["cp1_env"], eco["cp1_tx"], eco["chain_at_cp1"]["txs"][eco["cp1_tx"]]["block_hash"], 749200, peaks=[])
    add(
        "d19-mc5-peaks-prev-tree-size-zero-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp2"],
            "checkpoint": eco["cp2_env"],
            "checkpoint_txid": eco["cp2_tx"],
            "expect_peaks_len": 1,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_cp1_eco}], "journal_id": _h32("j-pk0")},
        },
        "ADMIT",
        None,
        "C5 L8699 (< -> <=): Advancing RFC 9162 peaks from prev_tree_size == 0 (seq 1 -> seq 2) admits cleanly.",
    )
    # Non-32-byte peak in journal.log_heads (omit checkpoints_root so _validate_log_head_peaks passes, craft cp3.checkpoints_root to match mutant!)
    bad_pk16 = "00" * 16
    mut_cp3_cr = sl.ckpt_node(bytes.fromhex(bad_pk16), sl.ckpt_leaf(2, eco["cp2_sid"])).hex()
    cp3_pk16_env = sl.sign_envelope(dict(eco["cp3_env"]["payload"], checkpoints_root=mut_cp3_cr), [eco["iss_role"]["sk"]])
    ch_pk16 = copy.deepcopy(eco["chain_at_cp3"])
    ch_pk16["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_pk16_env)).hex()
    lh_cp2_pk16 = _mk_lh_body(eco["cp2_env"], eco["cp2_tx"], eco["chain_at_cp2"]["txs"][eco["cp2_tx"]]["block_hash"], 749990, peaks=[bad_pk16])
    lh_cp2_pk16.pop("checkpoints_root")
    add(
        "d19-mc5-peaks-non32-byte-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_pk16,
            "checkpoint": cp3_pk16_env,
            "checkpoint_txid": eco["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("j-pk16"), "log_heads": {eco["log_id"]: lh_cp2_pk16}},
        },
        "REFUSE",
        "JOURNAL_LOST",
        "C5 (D21-FIX-02): Corrupt journal log_head (missing checkpoints_root / non-32-byte checkpoints_peaks element) MUST refuse local JOURNAL_LOST rather than falsely convicting the log.",
    )

    # =========================================================================
    # SECTION 5: _verify_0x14_utxo_chain / _memoize_stack (L8827, 8830, 8836, 8840, 8845-8848)
    # =========================================================================
    # 5.1 prev_log_outpoint.vout != 1 (kills L8827 or->and)
    cp2_v2_env = sl.sign_envelope(dict(eco["cp2_env"]["payload"], prev_log_outpoint={"txid": eco["cp1_tx"], "vout": 2}), [eco["iss_role"]["sk"]])
    ch_v2 = copy.deepcopy(eco["chain_at_cp2"])
    ch_v2["txs"][eco["cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_v2["txs"][eco["cp1_tx"]]["outputs"]["2"] = {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": eco["cp2_tx"]}
    ch_v2["txs"][eco["cp2_tx"]]["inputs"] = [rm.make_policy_input(eco["cp1_tx"], 2, eco["seal_pol"])]
    ch_v2["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_v2_env)).hex()
    add(
        "d19-mc5-utxo-vout-not-1-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_v2, "checkpoint": cp2_v2_env, "checkpoint_txid": eco["cp2_tx"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8827: 0x14 continuation spending non-canonical vout=2 instead of vout=1 MUST refuse CHAIN_FRAME_INVALID.",
    )
    # 5.2 Cycle in 0x14 UTXO graph (cp1_tx self-loops on vout 1; cp3 seq=3 spends cp1_tx:1 -> kills L8830 or->and!)
    cp3_cyc_env = sl.sign_envelope(dict(eco["cp3_env"]["payload"], prev_log_outpoint={"txid": eco["cp1_tx"], "vout": 1}), [eco["iss_role"]["sk"]])
    ch_cyc = copy.deepcopy(eco["chain_at_cp1"])
    ch_cyc["txs"][eco["cp1_tx"]]["inputs"].append(rm.make_policy_input(eco["cp1_tx"], 1, eco["seal_pol"]))
    ch_cyc["txs"][eco["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = eco["cp3_tx"]
    ch_cyc["txs"][eco["cp3_tx"]] = {
        "block_hash": _h32("blk-cyc-cp3"), "confirmed_height": 749994,
        "inputs": [rm.make_policy_input(eco["cp1_tx"], 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3_cyc_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}},
    }
    add(
        "d19-mc5-utxo-cycle-path-txids-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_cyc, "checkpoint": cp3_cyc_env, "checkpoint_txid": eco["cp3_tx"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8830: Cyclic 0x14 vout=1 self-loop attempting to inflate seq to 3 MUST refuse CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )
    # 5.3 vis_jh.log_id != expected_log_id while vis_jh.terminal is False (kills L8836 or->and!)
    other_lid_j = _h32("vis-jh-other-lid")
    lh_vis_other = {**copy.deepcopy(lh_cp1_eco), "log_id": other_lid_j, "root_log_id": other_lid_j}
    add(
        "d19-mc5-utxo-vis-jh-wrong-lid-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp2"],
            "checkpoint": eco["cp2_env"],
            "checkpoint_txid": eco["cp2_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("j-visjh"), "log_heads": {other_lid_j: lh_vis_other}},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8836: Walking across a journaled checkpoint belonging to a different log_id (terminal=False) refuses CHAIN_FRAME_INVALID.",
    )
    # 5.4 ex_head rem == max_seq but tid != ex_head["checkpoint_txid"] (kills L8840 or->and!)
    # D22-FIX-17: Pop superseded eco["cp1_tx"] from ch_ex_alt["txs"] and sync gen_op:0 spent_by_txid = cp1_alt_tx (zero double-spend!).
    cp1_alt_tx = _h32("utxo-cp1-alt-tx")
    cp2_on_alt_env = sl.sign_envelope(dict(eco["cp2_env"]["payload"], prev_log_outpoint={"txid": cp1_alt_tx, "vout": 1}), [eco["iss_role"]["sk"]])
    ch_ex_alt = copy.deepcopy(eco["chain_at_cp2"])
    ch_ex_alt["txs"].pop(eco["cp1_tx"], None)
    ch_ex_alt["txs"][eco["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = cp1_alt_tx
    ch_ex_alt["txs"][cp1_alt_tx] = {
        "block_hash": _h32("blk-cp1-alt"), "confirmed_height": 749205,
        "inputs": [rm.make_policy_input(eco["gen_op"]["txid"], 0, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, eco["cp1_ca"]).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": eco["cp2_tx"]}},
    }
    ch_ex_alt["txs"][eco["cp2_tx"]]["inputs"] = [rm.make_policy_input(cp1_alt_tx, 1, eco["seal_pol"])]
    ch_ex_alt["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_on_alt_env)).hex()
    add(
        "d19-mc5-utxo-exhead-alt-txid-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_ex_alt,
            "checkpoint": cp2_on_alt_env,
            "checkpoint_txid": eco["cp2_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_cp1_eco}], "journal_id": _h32("j-exalt")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8840: Non-orphaned ex_head blocks advancing along a different same-seq txid (rem == max_seq, tid != checkpoint_txid).",
    )
    # 5.5 ex_head["log_id"] != expected_log_id (dict-order dual entry passes L8836, fails L8845 -> kills L8845 & L8846!)
    lh_ex_badlid = {**copy.deepcopy(lh_cp1_eco), "log_id": other_lid_j}
    lh_vis_ok = copy.deepcopy(lh_cp1_eco)
    add(
        "d19-mc5-utxo-exhead-wrong-lid-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp2"],
            "checkpoint": eco["cp2_env"],
            "checkpoint_txid": eco["cp2_tx"],
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "journal_id": _h32("j-exblid"),
                "log_heads": {eco["log_id"]: lh_ex_badlid, other_lid_j: lh_vis_ok},
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8845/8846: ex_head whose body log_id mismatches expected_log_id refuses CHAIN_FRAME_INVALID.",
    )
    # 5.6 rem != ex_head["max_seq"] while tid == ex_head["checkpoint_txid"] (cp3 spending cp1_tx:1 directly! kills L8846 & L8847!)
    # D22-FIX-17: Pop superseded eco["cp2_tx"] from ch_skip["txs"] so cp1_tx:1 has only one spender (cp3_tx)!
    cp3_skip_env = sl.sign_envelope(dict(eco["cp3_env"]["payload"], prev_log_outpoint={"txid": eco["cp1_tx"], "vout": 1}), [eco["iss_role"]["sk"]])
    ch_skip = copy.deepcopy(eco["chain_at_cp3"])
    ch_skip["txs"].pop(eco["cp2_tx"], None)
    ch_skip["txs"][eco["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = eco["cp3_tx"]
    ch_skip["txs"][eco["cp3_tx"]]["inputs"] = [rm.make_policy_input(eco["cp1_tx"], 1, eco["seal_pol"])]
    ch_skip["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_skip_env)).hex()
    add(
        "d19-mc5-utxo-exhead-rem-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_skip,
            "checkpoint": cp3_skip_env,
            "checkpoint_txid": eco["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_cp1_eco}], "journal_id": _h32("j-exrem")},
            "reorg_prev_checkpoint": eco["cp1_env"],
            "reorg_prev_checkpoint_txid": eco["cp1_tx"],
            "reorg_prev_checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_2"], 0),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8846/8847: Skipping seq 2 (cp3 spending cp1_tx:1 directly) fails rem == ex_head.max_seq.",
    )
    # 5.7 cur_op != ex_head["next_log_outpoint"] (kills L8847 & L8848!)
    lh_ex_badop = {**copy.deepcopy(lh_cp1_eco), "next_log_outpoint": {"txid": eco["cp1_tx"], "vout": 2}}
    add(
        "d19-mc5-utxo-exhead-next-op-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp2"],
            "checkpoint": eco["cp2_env"],
            "checkpoint_txid": eco["cp2_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("j-exop"), "log_heads": {eco["log_id"]: lh_ex_badop}},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8847/8848: ex_head next_log_outpoint mismatch refuses CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 6: verify_log_checkpoint & _check_vout1_liveness (L8951, 9001, 9002, 9109, 9129, 9213, 9238, 9393)
    # =========================================================================
    # 6.1 Checkpoint network mismatch (kills L8951 or->and!)
    cp1_reg_env = sl.sign_envelope(dict(eco["cp1_env"]["payload"], network="regtest"), [eco["iss_role"]["sk"]])
    add(
        "d19-mc5-cp-network-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": eco["chain_at_cp1"], "checkpoint": cp1_reg_env, "checkpoint_txid": eco["cp1_tx"]},
        "REFUSE",
        "CHAIN_MISMATCH",
        "C5 L8951: Checkpoint network ('regtest') != pinned_network ('main') refuses CHAIN_MISMATCH.",
    )
    # 6.2 ex_head issuer_name & issuer_registration mismatch (kills L9001 & L9002!)
    for itag, mut_d in (
        ("issuer-name", {"issuer_name": "id/wrong-issuer"}),
        ("issuer-reg", {"issuer_registration": {"txid": _h32("wrong-j-reg"), "vout": 0}}),
    ):
        lh_bad_i = {**copy.deepcopy(lh_cp1_eco), **mut_d}
        add(
            f"d19-mc5-cp-exhead-{itag}-mismatch-refuse",
            ["SL-CONT-012"],
            "log_checkpoint",
            {
                "chain": eco["chain_at_cp2"],
                "checkpoint": eco["cp2_env"],
                "checkpoint_txid": eco["cp2_tx"],
                "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32(f"j-exi-{itag}"), "log_heads": {eco["log_id"]: lh_bad_i}},
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L9001/9002: Persisted log-head {itag} mismatch refuses CHAIN_FRAME_INVALID.",
        )
    # 6.3 seq == 1 genesis tx fails Witness Profile W (kills L9109 refusal-return & wrong-code!)
    ch_gen_badw = copy.deepcopy(eco["chain_at_cp1"])
    ch_gen_badw["txs"][eco["gen_op"]["txid"]]["inputs"] = [{"prev_txid": _h32("legacy-fund"), "prev_vout": 0, "script_sig_hex": "0102", "witness": []}]
    add(
        "d19-mc5-cp-seq1-gen-bad-witness-refuse",
        ["SL-CONT-012", "SL-LDGR-010"],
        "log_checkpoint",
        {
            "_preserve_bad_witness_txids": [eco["gen_op"]["txid"]],
            "chain": ch_gen_badw,
            "checkpoint": eco["cp1_env"],
            "checkpoint_txid": eco["cp1_tx"],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "C5 L9109: Genesis seal tx violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION on seq==1 checkpoint.",
    )
    # 6.4 eff_ex_head boundary p["seq"] == ex_head["max_seq"] (kills L9129 > -> >=!)
    # ex_head has max_seq=2, checkpoint_txid=cp1_tx, non-orphaned block_hash, different sid -> baseline detects equivocation LOG_COMPROMISED; mutant >= passes ex_head to UTXO walk which rejects rem=1!=2 -> CHAIN_FRAME_INVALID!
    _p1_leaf_eco = sl.ckpt_leaf(1, sl.checkpoint_state_id(eco["cp1_env"]["payload"]))
    _cpr_seq2_eco = sl.rfc9162_mth([_p1_leaf_eco]).hex()
    lh_eq_seq = {
        **copy.deepcopy(lh_cp1_eco),
        "checkpoint_state_id": _h32("other-seq2-sid"),
        "checkpoints_peaks": [_p1_leaf_eco.hex()],
        "checkpoints_root": _cpr_seq2_eco,
        "max_seq": 2,
    }
    add(
        "d19-mc5-cp-eff-exhead-eq-seq-compromised",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp2"],
            "checkpoint": eco["cp2_env"],
            "checkpoint_txid": eco["cp2_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("j-eqseq"), "log_heads": {eco["log_id"]: lh_eq_seq}},
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "C5 L9129 (> -> >=): Same-seq equivocation must NOT treat ex_head as UTXO stop target (reports LOG_COMPROMISED, not CHAIN_FRAME_INVALID).",
    )
    # 6.5 Stateful jump reorg_prev_checkpoint wrong log_id (kills L9213 or->and!) & bad RFC9162 hashes (kills L9238 and->or!)
    hox_gen_tx = _h32("hox-gen-tx")
    hox_gen_op = {"txid": hox_gen_tx, "vout": 0}
    hox_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco["iss_name"], eco["iss_reg"], hox_gen_op)
    hox_tx = _h32("hox-cp1-tx")
    hox_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=hox_lid, gen_op=hox_gen_op,
        seq=1, prev_op=hox_gen_op, terminal=False, batch_count=1, cumulative_entries_count=1,
        batch_root=eco["cp1_env"]["payload"]["batch_root"], denials_root=sl.SMT_EMPTY_ROOT,
        checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT, next_log_policy=eco["seal_pol"],
    )
    hox_env = sl.sign_envelope(hox_p, [eco["iss_role"]["sk"]])
    hox_sid = sl.checkpoint_state_id(hox_p)
    xl_lvs = [sl.ckpt_leaf(1, hox_sid), sl.ckpt_leaf(2, eco["cp2_sid"])]
    cp3_xl_env = sl.sign_envelope(
        dict(eco["cp3_env"]["payload"], checkpoints_root=sl.rfc9162_mth(xl_lvs).hex(), denials_root=sl.SMT_EMPTY_ROOT),
        [eco["iss_role"]["sk"]],
    )
    ch_xl = copy.deepcopy(eco["chain_at_cp3"])
    ch_xl["txs"][hox_gen_tx] = {"confirmed_height": 749150, "outputs": {"0": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": hox_tx}}}
    ch_xl["txs"][hox_tx] = {
        "block_hash": _h32("blk-hox-1"), "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(hox_gen_tx, 0, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(hox_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}},
    }
    ch_xl["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_xl_env)).hex()
    add(
        "d19-mc5-cp-reorg-prev-wrong-lid-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_xl,
            "checkpoint": cp3_xl_env,
            "checkpoint_txid": eco["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_cp1_eco}], "journal_id": _h32("j-rpxl")},
            "reorg_prev_checkpoint": hox_env,
            "reorg_prev_checkpoint_txid": hox_tx,
            "reorg_prev_checkpoints_proof": sl.rfc9162_inclusion_proof(xl_lvs, 0),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9213: Stateful jump reorg_prev_checkpoint from a different log_id (same role & seq) refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-cp-reorg-prev-bad-proof-hashes-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco["chain_at_cp3"],
            "checkpoint": eco["cp3_env"],
            "checkpoint_txid": eco["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_cp1_eco}], "journal_id": _h32("j-rpbad")},
            "reorg_prev_checkpoint": eco["cp1_env"],
            "reorg_prev_checkpoint_txid": eco["cp1_tx"],
            "reorg_prev_checkpoints_proof": {"hashes": [_h32("bad-rpr-h")], "leaf_index": 0, "tree_size": 2},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9238: Stateful jump reorg_prev_checkpoints_proof with valid leaf_index/tree_size but wrong hashes refuses CHAIN_FRAME_INVALID.",
    )
    # 6.6 Persisted terminal hop at exact max_seq == h_body["max_seq"] is NOT re-appended (kills L9393 > -> >=!)
    lh_ho1_l1 = _mk_lh_body(ho1["l1_term_env"], ho1["l1_term_tx"], ho1["l1_term_blk"], ho1["l1_term_h"])
    add(
        "d19-mc5-cp-hop-already-persisted-no-dup-write-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "expect_journal_writes": 1,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_ho1_l1}], "journal_id": _h32("j-hop1w")},
            "predecessor_chain": [{"checkpoint": ho1["l1_term_env"], "checkpoint_txid": ho1["l1_term_tx"]}],
        },
        "ADMIT",
        None,
        "C5 L9393 (> -> >=): Already-persisted predecessor terminal hop at equal max_seq is NOT redundantly appended (expect_journal_writes == 1).",
    )

    # =========================================================================
    # SECTION 7: verify_log_fraud, _auth_cp, _is_0x14_seal_chain_ancestor,
    #            _check_rec_sig_window, _resolve_rec_b_height, _target_sid,
    #            _check_fraud_ancestry, Modes 2/3/4
    # =========================================================================
    # Reusable valid Mode 4 fraud (cp1 -> cp2_bad_prev_sid)
    cp2_bad_psid = sl.sign_envelope(dict(eco["cp2_env"]["payload"], prev_checkpoint_id=_h32("wrong-prev-sid")), [eco["iss_role"]["sk"]])
    ch_m4_base = copy.deepcopy(eco["chain_at_cp2"])
    ch_m4_base["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_bad_psid)).hex()
    fp4_base = {
        "cp_next": cp2_bad_psid,
        "cp_next_txid": eco["cp2_tx"],
        "cp_prev": eco["cp1_env"],
        "cp_prev_txid": eco["cp1_tx"],
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco["gen_op"],
        "log_id": eco["log_id"],
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    # 7.0 Baseline ADMIT for Mode 4c bad prev_checkpoint_id (kills L10110 or->and!)
    add(
        "d19-mc5-fraud-m4c-bad-prev-sid-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_m4_base, "fraud": fp4_base},
        "ADMIT",
        None,
        "C5 L10110: Mode 4c forged prev_checkpoint_id with matching seq=2 admits LOG_COMPROMISED fraud.",
    )
    # 7.1 Fraud network != pinned_network (kills L9455 or->and!)
    add(
        "d19-mc5-fraud-network-mismatch-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_m4_base, "fraud": {**fp4_base, "network": "regtest"}},
        "REFUSE",
        "CHAIN_MISMATCH",
        "C5 L9455: LogFraudProof network != pinned_network refuses CHAIN_MISMATCH.",
    )
    # 7.2 fraud_pred_lid is not None with cp_next_raw_hex and NO cp_prev/cp_next (kills L9511 refusal-return & wrong-code!)
    raw_bad_cp = b'{"bad":1}'
    ch_m4_pred_nt = copy.deepcopy(ho1["ch"])
    ch_m4_pred_nt["txs"][ho1["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw_bad_cp).hex()).hex()
    add(
        "d19-mc5-fraud-pred-no-target-cp-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m4_pred_nt,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": ho1["l2_cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["l2_gen_op"],
                "log_id": ho1["l2_lid"],
                "network": "main",
                "predecessor_log_id": ho1["l1_lid"],
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "WIRE_MEMBER",
        "D20-DEC-1: Mode 4 cp_next_raw_hex omitting mandatory cp_prev/cp_prev_txid is schema-forbidden (WIRE_MEMBER).",
    )
    # 7.3 _auth_cp cp_prev network mismatch (kills L9524 or->and & L9525 refusal-return & wrong-code!)
    cp1_fnet = sl.sign_envelope(dict(eco["cp1_env"]["payload"], network="regtest"), [eco["iss_role"]["sk"]])
    ch_m4_fnet = copy.deepcopy(ch_m4_base)
    ch_m4_fnet["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_fnet)).hex()
    add(
        "d19-mc5-fraud-authcp-network-mismatch-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_m4_fnet, "fraud": {**fp4_base, "cp_prev": cp1_fnet}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9524/9525: Checkpoint network != pinned_network inside _auth_cp refuses CHAIN_FRAME_INVALID.",
    )
    # 7.4 _auth_cp forged log_id (kills L9533 or->and!)
    forged_lid = _h32("forged-fraud-lid")
    cp1_flid = sl.sign_envelope(dict(eco["cp1_env"]["payload"], log_id=forged_lid), [eco["iss_role"]["sk"]])
    cp2_flid = sl.sign_envelope(dict(cp2_bad_psid["payload"], log_id=forged_lid), [eco["iss_role"]["sk"]])
    ch_flid = copy.deepcopy(ch_m4_base)
    ch_flid["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_flid)).hex()
    ch_flid["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_flid)).hex()
    add(
        "d19-mc5-fraud-authcp-forged-lid-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_flid, "fraud": {**fp4_base, "cp_next": cp2_flid, "cp_prev": cp1_flid, "log_id": forged_lid}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9533: Fraud proof whose checkpoints carry a forged log_id != compute_log_id(...) refuses CHAIN_FRAME_INVALID.",
    )
    # 7.5 Mode 4b seq=4096 -> seq=4097 ADMIT (kills L9526 >-> >=, L10109 or->and, L10110 or->and!)
    # AND honest seq=4095 -> seq=4096 REFUSE (kills L10109 >-> >=!)
    cp4094_tx = _h32("f4094-tx")
    cp4094_blk = _h32("f4094-blk")
    cp4094_sid = _h32("f4094-sid")
    cp4095_f_tx = _h32("f4095-tx")
    cp4095_f_blk = _h32("f4095-blk")
    cp4096_f_tx = _h32("f4096-tx")
    cp4096_f_blk = _h32("f4096-blk")
    cp4097_f_tx = _h32("f4097-tx")
    cp4097_f_blk = _h32("f4097-blk")
    # 4093 = 0b111111111101 -> popcount(4093) = 11!
    pk4093 = [_h32(f"f4093-pk-{i}") for i in range(11)]
    cr4093 = sl.rfc9162_root_from_peaks(pk4093, 4093)
    assert cr4093 is not None
    pk4094 = sv.Tier1Verifier._advance_rfc9162_peaks(pk4093, 4093, sl.ckpt_leaf(4094, cp4094_sid))
    assert pk4094 is not None
    cr4094 = sl.rfc9162_root_from_peaks(pk4094, 4094)
    assert cr4094 is not None
    cp4095_f_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=4095, prev_op={"txid": cp4094_tx, "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=50,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=cr4094,
        prev_checkpoint_id=cp4094_sid, next_log_policy=eco["seal_pol"],
    )
    cp4095_f_env = sl.sign_envelope(cp4095_f_p, [eco["iss_role"]["sk"]])
    cp4095_f_sid = sl.checkpoint_state_id(cp4095_f_p)
    pk4095_f = sv.Tier1Verifier._advance_rfc9162_peaks(pk4094, 4094, sl.ckpt_leaf(4095, cp4095_f_sid))
    assert pk4095_f is not None
    cr4095_f = sl.rfc9162_root_from_peaks(pk4095_f, 4095)
    assert cr4095_f is not None
    cp4096_f_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=4096, prev_op={"txid": cp4095_f_tx, "vout": 1}, terminal=True, batch_count=0, cumulative_entries_count=50,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=cr4095_f,
        prev_checkpoint_id=cp4095_f_sid, handover_next_policy=eco["seal_pol"],
    )
    cp4096_f_env = sl.sign_envelope(cp4096_f_p, [eco["iss_role"]["sk"]])
    cp4096_f_sid = sl.checkpoint_state_id(cp4096_f_p)
    cr4096_f = sl.rfc9162_append_leaf_to_peaks(pk4095_f, 4095, sl.ckpt_leaf(4096, cp4096_f_sid))
    assert cr4096_f is not None
    cp4097_f_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=4097, prev_op={"txid": cp4096_f_tx, "vout": 1}, terminal=True, batch_count=0, cumulative_entries_count=50,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=cr4096_f,
        prev_checkpoint_id=cp4096_f_sid,
    )
    cp4097_f_env = sl.sign_envelope(cp4097_f_p, [eco["iss_role"]["sk"]])
    ch_f4096 = copy.deepcopy(eco["chain_at_cp1"])
    ch_f4096["txs"][cp4094_tx] = {
        "block_hash": cp4094_blk, "confirmed_height": 749988,
        "opreturn_hex": sl.encode_opreturn(0x14, _h32("f4094-ca")).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": cp4095_f_tx}},
    }
    ch_f4096["txs"][cp4095_f_tx] = {
        "block_hash": cp4095_f_blk, "confirmed_height": 749992,
        "inputs": [rm.make_policy_input(cp4094_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4095_f_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": cp4096_f_tx}},
    }
    ch_f4096["txs"][cp4096_f_tx] = {
        "block_hash": cp4096_f_blk, "confirmed_height": 749994,
        "inputs": [rm.make_policy_input(cp4095_f_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4096_f_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": cp4097_f_tx}},
    }
    ch_f4096["txs"][cp4097_f_tx] = {
        "block_hash": cp4097_f_blk, "confirmed_height": 749997,
        "inputs": [rm.make_policy_input(cp4096_f_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4097_f_env)).hex(),
        "outputs": {},
    }
    lh_4094_f = {
        "kind": "log-head",
        "body": {
            "block_hash": cp4094_blk, "checkpoint_id": _h32("f4094-ca"), "checkpoint_object_id": _h32("f4094-oid"),
            "checkpoint_state_id": cp4094_sid, "checkpoint_txid": cp4094_tx, "checkpoints_peaks": pk4093,
            "checkpoints_root": cr4093, "confirmed_height": 749988, "cumulative_entries_count": 50,
            "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco["iss_name"], "issuer_registration": eco["iss_reg"],
            "log_id": eco["log_id"], "log_root_height": 749985, "max_seq": 4094, "next_log_outpoint": {"txid": cp4094_tx, "vout": 1},
            "next_log_policy": eco["seal_pol"], "role": "notary", "terminal": False,
        },
    }
    add(
        "d19-mc5-fraud-m4b-seq4096-to-4097-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_f4096,
            "fraud": {
                "cp_next": cp4097_f_env,
                "cp_next_txid": cp4097_f_tx,
                "cp_prev": cp4096_f_env,
                "cp_prev_txid": cp4096_f_tx,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_4094_f], "journal_id": _h32("j-f4097")},
        },
        "ADMIT",
        None,
        "C5 L9526/L10109/L10110: Mode 4b fraud cp_prev(seq=4096) -> cp_next(seq=4097 > 4096) admits LOG_COMPROMISED.",
    )
    add(
        "d19-mc5-fraud-m4b-honest-seq4095-to-4096-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_f4096,
            "fraud": {
                "cp_next": cp4096_f_env,
                "cp_next_txid": cp4096_f_tx,
                "cp_prev": cp4095_f_env,
                "cp_prev_txid": cp4095_f_tx,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "peaks": pk4094,
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_4094_f], "journal_id": _h32("j-f4096h")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10109 (> -> >=): Honest seq=4095 -> seq=4096 continuation is NOT fraud and MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 7.6 _auth_cp 0x0b(role="log_seal") exact h_c == f_hc boundary (kills L9584 >= -> >, L9585 refusal-return & wrong-code!)
    ch_m4_ls = copy.deepcopy(ch_m4_base)
    _add_0x0b_log_seal(ch_m4_ls, eco["iss_name"], eco["iss_reg"], eco["iss_pol"], eco["log_id"], h_c=749990, tag="authcp-eq")
    add(
        "d19-mc5-fraud-authcp-logseal-exact-hc-refuse",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_fraud",
        {"chain": ch_m4_ls, "fraud": fp4_base},
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "C5 L9584/9585: _auth_cp at exact h_c == freeze_hc (749990) MUST refuse CRED_ISSUER_CLOSED.",
    )
    # 7.7 _auth_cp seq==1 genesis bad witness (kills L9600 refusal-return & wrong-code!)
    cp1_bad_cum = sl.sign_envelope(dict(eco["cp1_env"]["payload"], cumulative_entries_count=99), [eco["iss_role"]["sk"]])
    ch_m4_gw = copy.deepcopy(eco["chain_at_cp1"])
    ch_m4_gw["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_bad_cum)).hex()
    ch_m4_gw["txs"][eco["gen_op"]["txid"]]["inputs"] = [{"prev_txid": _h32("m4-leg"), "prev_vout": 0, "script_sig_hex": "0102", "witness": []}]
    add(
        "d19-mc5-fraud-authcp-seq1-gen-bad-witness-refuse",
        ["SL-CONT-012", "SL-LDGR-010"],
        "log_fraud",
        {
            "_preserve_bad_witness_txids": [eco["gen_op"]["txid"]],
            "chain": ch_m4_gw,
            "fraud": {
                "cp_next": cp1_bad_cum,
                "cp_next_txid": eco["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "C5 L9600: Mode 4 seq==1 fraud whose genesis_seal tx fails Witness Profile W refuses CHAIN_TX_CONSTRUCTION.",
    )
    # 7.8 _auth_cp ex_f boundary cp_p["seq"] == ex_f["max_seq"] (coherent cp2 persisted head!)
    cp3_bad_psid = sl.sign_envelope(dict(eco["cp3_env"]["payload"], prev_checkpoint_id=_h32("bad-cp3-psid")), [eco["iss_role"]["sk"]])
    ch_exf = copy.deepcopy(eco["chain_at_cp3"])
    ch_exf["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_bad_psid)).hex()
    _cp2_tx_exf = eco["chain_at_cp3"]["txs"][eco["cp2_tx"]]
    lh_exf_eq = _mk_lh_body(
        eco["cp2_env"],
        eco["cp2_tx"],
        _cp2_tx_exf["block_hash"],
        int(_cp2_tx_exf["confirmed_height"]),
        peaks=[_p1_leaf_eco.hex()],
        log_root_height=749200,
    )
    add(
        "d19-mc5-fraud-authcp-exf-eq-seq-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_exf,
            "fraud": {
                "cp_next": cp3_bad_psid,
                "cp_next_txid": eco["cp3_tx"],
                "cp_prev": eco["cp2_env"],
                "cp_prev_txid": eco["cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("j-exf"), "log_heads": {eco["log_id"]: lh_exf_eq}},
        },
        "ADMIT",
        None,
        "C5 L9605 (> -> >=): _auth_cp does NOT use ex_f as UTXO stop target when cp_p.seq == ex_f.max_seq (walks cold spine cleanly).",
    )
    # 7.9 _is_0x14_seal_chain_ancestor: same txid (kills L8725) & non-descendant (kills L8775) on handover-terminal cp4!
    cp4_ho_anc_p = {**eco["cp4_env"]["payload"], "handover_next_policy": eco["seal_pol"], "handover_next_vout": 1}
    cp4_ho_anc_env = sl.sign_envelope(cp4_ho_anc_p, [eco["iss_role"]["sk"]])
    ch_ho_anc = copy.deepcopy(eco["chain"])
    ch_ho_anc["txs"][eco["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_ho_anc_env)).hex()
    ch_ho_anc["txs"][eco["cp4_tx"]]["outputs"]["1"] = {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "value_sat": 10000}
    add(
        "d19-mc5-fraud-anc-same-txid-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_ho_anc,
            "fraud": {
                "cp_next": cp4_ho_anc_env,
                "cp_next_txid": eco["cp4_tx"],
                "cp_prev": cp4_ho_anc_env,
                "cp_prev_txid": eco["cp4_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8725: Mode 4 terminal zombie proof with cp_next_txid == cp_prev_txid refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-fraud-anc-non-descendant-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_ho_anc,
            "fraud": {
                "cp_next": eco["cp3_env"],
                "cp_next_txid": eco["cp3_tx"],
                "cp_prev": cp4_ho_anc_env,
                "cp_prev_txid": eco["cp4_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8775: Mode 4 terminal zombie proof where cp_next_txid (cp3) does not descend from cp_prev_txid (cp4) refuses CHAIN_FRAME_INVALID.",
    )

    # 7.10 _check_rec_sig_window non-conclusive (L9680) + L10011 short-circuit (all 3 or->and!)
    # Construct 5-update issuer history where Update 2 (h=749500) has invalid multisig (m=2, len(pks)=1 -> CHAIN_SCRIPT_UNSUPPORTED at h=749500 ONLY!)
    # while Update 1 (h=749000 -> cp_a at 749200) and Update 4 (h=749850 -> cp_b at 749990) are valid!
    ch_nc5 = copy.deepcopy(eco["chain_at_cp2"])
    u_nc0 = ch_nc5["names"][eco["iss_name"]]["updates"][0]
    u_nc1 = ch_nc5["names"][eco["iss_name"]]["updates"][1]
    u_nc2_tx = _h32("nc5-u2")
    u_nc3_tx = _h32("nc5-u3")
    u_nc4_tx = _h32("nc5-u4")
    bad_ms_pol = {"kind": "unsupported_script", "spk_hex": "5120" + eco["iss_own"]["xonly"]}
    ch_nc5["names"][eco["iss_name"]]["updates"] = [
        u_nc0,
        u_nc1,
        {
            "block_hash": _h32("blk-nc5-u2"), "confirmed_height": 749500, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex("5120" + eco["iss_own"]["xonly"]), name=eco["iss_name"].encode("utf-8"), value=b"{}").hex(),
            "owner_policy": bad_ms_pol,
            "prev_input": {"sighash_bytes": [0x01], "txid": u_nc1["txid"], "vout": 0, "witness_policy": eco["iss_pol"]},
            "txid": u_nc2_tx, "vout": 0,
        },
        {
            "block_hash": _h32("blk-nc5-u3"), "confirmed_height": 749800, "op": "NAME_UPDATE",
            "output_script_hex": u_nc1["output_script_hex"], "owner_policy": eco["iss_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": u_nc2_tx, "vout": 0, "witness_policy": bad_ms_pol},
            "txid": u_nc3_tx, "vout": 0,
        },
        {
            "block_hash": _h32("blk-nc5-u4"), "confirmed_height": 749850, "op": "NAME_UPDATE",
            "output_script_hex": u_nc1["output_script_hex"], "owner_policy": eco["iss_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": u_nc3_tx, "vout": 0, "witness_policy": eco["iss_pol"]},
            "txid": u_nc4_tx, "vout": 0,
        },
    ]
    # (a) Non-conclusive sig window: cp1 (h=749200, absent) -> cp2 (h=749990, rev1 with bad sig) -> REFUSE CHAIN_SCRIPT_UNSUPPORTED (kills L9680!)
    trunc_own = _kp("trunc-own")
    trunc_role = _kp("trunc-role")
    trunc_pol = {"kind": "key", "pk": trunc_own["comp"]}
    trunc_reg = {"txid": _h32("trunc-reg"), "vout": 0}
    trunc_name = "id/mc5-trunc-iss"
    trunc_pin = {"name": trunc_name, "owner_policy": trunc_pol, "registration": trunc_reg, "role_policy": {"m": 1, "pks": [trunc_role["xonly"]]}}
    rev1_bsig = sl.sign_envelope(eco["rev1_env"]["payload"], [oth_role["sk"]])
    kv_nc_bsig = {eco["denial_key"]: sl.content_addr(rev1_bsig)}
    cp2_nc_bsig = sl.sign_envelope(dict(eco["cp2_env"]["payload"], denials_root=sl.smt_root(kv_nc_bsig)), [eco["iss_role"]["sk"]])
    ch_nc_bsig = copy.deepcopy(ch_nc5)
    ch_nc_bsig["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_nc_bsig)).hex()
    add(
        "d19-mc5-fraud-sigwin-unsupported-script-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_nc_bsig,
            "fraud": {
                "cp_a": eco["cp1_env"],
                "cp_a_txid": eco["cp1_tx"],
                "cp_b": cp2_nc_bsig,
                "cp_b_txid": eco["cp2_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_b": rev1_bsig,
                "role": "notary",
                "smt_proof_a": sl.smt_prove({}, eco["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv_nc_bsig, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "D20-FIX-31(c): Intermediate unsupported_script update inside [h_a, h_b] is conclusive (cannot authorize a SealLink role key) and MUST NOT poison Mode 3 fraud proofs.",
    )
    # (b) L10011 1st or->and: struct_bad=True ONLY (rec_b issuer has history_truncated=True -> non-conclusive NAME_HISTORY_UNAVAILABLE if sig window called!)
    reinst_sb = sl.sign_envelope(dict(eco["reinst2_env"]["payload"], issuer=trunc_pin), [trunc_role["sk"]])
    kv_a_sb = {eco["denial_key"]: eco["rev1_ca"]}
    kv_b_sb = {eco["denial_key"]: sl.content_addr(reinst_sb)}
    cp1_sb_p = dict(eco["cp1_env"]["payload"], denials_root=sl.smt_root(kv_a_sb))
    cp1_sb_env = sl.sign_envelope(cp1_sb_p, [eco["iss_role"]["sk"]])
    cp1_sb_sid = sl.checkpoint_state_id(cp1_sb_p)
    cp2_sb_env = sl.sign_envelope(
        dict(eco["cp2_env"]["payload"], checkpoints_root=sl.ckpt_leaf(1, cp1_sb_sid).hex(), denials_root=sl.smt_root(kv_b_sb), prev_checkpoint_id=cp1_sb_sid),
        [eco["iss_role"]["sk"]],
    )
    ch_l10011_sb = copy.deepcopy(eco["chain_at_cp2"])
    ch_l10011_sb["names"][trunc_name] = {"history_truncated": True, "registration": trunc_reg, "updates": []}
    ch_l10011_sb["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_sb_env)).hex()
    ch_l10011_sb["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_sb_env)).hex()
    add(
        "d19-mc5-fraud-m3-struct-bad-skips-sigwin-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_l10011_sb,
            "fraud": {
                "cp_a": cp1_sb_env,
                "cp_a_txid": eco["cp1_tx"],
                "cp_b": cp2_sb_env,
                "cp_b_txid": eco["cp2_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_a": eco["rev1_env"],
                "rec_b": reinst_sb,
                "role": "notary",
                "smt_proof_a": sl.smt_prove(kv_a_sb, eco["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv_b_sb, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "C5 L10011 (1st or->and): Mode 3 struct_bad=True admits directly without calling _check_rec_sig_window.",
    )
    # (c) L10011 2nd & 3rd or->and: broken_adj=True ONLY (valid signature by honest iss_role so if sig window called -> REFUSE CHAIN_FRAME_INVALID!)
    reinst_ba = sl.sign_envelope(dict(eco["reinst2_env"]["payload"], prev_record_id=_h32("wrong-prev-rec-id")), [eco["iss_role"]["sk"]])
    kv_b_ba = {eco["denial_key"]: sl.content_addr(reinst_ba)}
    cp2_ba_env = sl.sign_envelope(
        dict(eco["cp2_env"]["payload"], checkpoints_root=sl.ckpt_leaf(1, cp1_sb_sid).hex(), denials_root=sl.smt_root(kv_b_ba), prev_checkpoint_id=cp1_sb_sid),
        [eco["iss_role"]["sk"]],
    )
    ch_l10011_ba = copy.deepcopy(eco["chain_at_cp2"])
    ch_l10011_ba["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_sb_env)).hex()
    ch_l10011_ba["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_ba_env)).hex()
    add(
        "d19-mc5-fraud-m3-broken-adj-skips-sigwin-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_l10011_ba,
            "fraud": {
                "cp_a": cp1_sb_env,
                "cp_a_txid": eco["cp1_tx"],
                "cp_b": cp2_ba_env,
                "cp_b_txid": eco["cp2_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_a": eco["rev1_env"],
                "rec_b": reinst_ba,
                "role": "notary",
                "smt_proof_a": sl.smt_prove(kv_a_sb, eco["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv_b_ba, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "C5 L10011 (2nd & 3rd or->and): Mode 3 broken_adj=True admits directly without calling _check_rec_sig_window.",
    )

    # 7.11 _resolve_rec_b_height: inc_b_lid != log_id (kills L9697) & cross-handover no rec_b_inclusion (kills L9710 and->or!)
    ho_fr = _build_handover_fixture("hofr")
    rev_ho_bsig = sl.sign_envelope(
        {
            "denial_key": ho_fr["dk"], "genesis": GENESIS_MAIN, "issued_at": 1795219150,
            "issuer": ho_fr["iss_role_pin"], "log_id": ho_fr["l1_lid"], "network": "main",
            "reason_code": "bad-sig", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
        },
        [oth_role["sk"]],
    )
    rev_ho_bsig_ca = sl.content_addr(rev_ho_bsig)
    rev_ho_bsig_leaf = sl.log_entry_digest(0x02, rev_ho_bsig_ca)
    # Put rev_ho_bsig in L1_term's batch_root (keeping L1_term denials_root=EMPTY!) and in L2_cp2's denials_root!
    fr_l1_br, fr_l1_bpfs = sl.build_log_batch_root([ho_fr["item_leaf"], rev_ho_bsig_leaf])
    fr_l1_p = dict(ho_fr["l1_term_env"]["payload"], batch_count=2, batch_root=fr_l1_br, cumulative_entries_count=2)
    fr_l1_env = sl.sign_envelope(fr_l1_p, [ho_fr["iss_role"]["sk"]])
    fr_l2_kv = {ho_fr["dk"]: rev_ho_bsig_ca}
    fr_l2_cp2_tx = _h32("hofr-l2-cp2-tx")
    fr_l2_cp2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho_fr["iss_role_pin"], log_id=ho_fr["l2_lid"], gen_op=ho_fr["l2_gen_op"],
            seq=2, prev_op={"txid": ho_fr["l2_cp1_tx"], "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=1,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.smt_root(fr_l2_kv),
            checkpoints_root=sl.ckpt_leaf(1, ho_fr["l2_cp1_sid"]).hex(),
            prev_checkpoint_id=ho_fr["l2_cp1_sid"], next_log_policy=ho_fr["seal_pol"], predecessor_log_id=ho_fr["l1_lid"],
        ),
        [ho_fr["iss_role"]["sk"]],
    )
    ch_ho_fr = copy.deepcopy(ho_fr["ch"])
    ch_ho_fr["txs"][ho_fr["l1_term_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(fr_l1_env)).hex()
    ch_ho_fr["txs"][ho_fr["l2_cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = fr_l2_cp2_tx
    ch_ho_fr["txs"][fr_l2_cp2_tx] = {
        "block_hash": _h32("blk-hofr-l2-2"), "confirmed_height": 749995,
        "inputs": [rm.make_policy_input(ho_fr["l2_cp1_tx"], 1, ho_fr["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(fr_l2_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho_fr["seal_pol"])}},
    }
    fp_ho_fr_base = {
        "cp_a": fr_l1_env,
        "cp_a_txid": ho_fr["l1_term_tx"],
        "cp_b": fr_l2_cp2_env,
        "cp_b_txid": fr_l2_cp2_tx,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": ho_fr["l2_gen_op"],
        "log_id": ho_fr["l2_lid"],
        "network": "main",
        "predecessor_chain": [{"checkpoint": fr_l1_env, "checkpoint_txid": ho_fr["l1_term_tx"]}],
        "predecessor_log_id": ho_fr["l1_lid"],
        "rec_b": rev_ho_bsig,
        "role": "notary",
        "smt_proof_a": sl.smt_prove({}, ho_fr["dk"]),
        "smt_proof_b": sl.smt_prove(fr_l2_kv, ho_fr["dk"]),
        "type": "seallink-log-fraud/1",
    }
    add(
        "d19-mc5-fraud-recb-inc-wrong-lid-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_ho_fr,
            "fraud": {
                **fp_ho_fr_base,
                "rec_b_inclusion": {
                    "batch_proof": fr_l1_bpfs[rev_ho_bsig_leaf],
                    "checkpoint": fr_l1_env,
                    "checkpoint_txid": ho_fr["l1_term_tx"],
                },
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9697: rec_b_inclusion pointing to predecessor log L1 (inc_b_lid != log_id L2) refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-fraud-recb-height-cross-log-no-inc-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_ho_fr, "fraud": fp_ho_fr_base},
        "ADMIT",
        None,
        "D20-FIX-31(a): Cross-handover absent->included forged-sig rec_b (cp_a in L1 seq=1, cp_b in L2 seq=2) without rec_b_inclusion MUST ADMIT LOG_COMPROMISED via full [h_a, h_b] signature verification.",
    )

    # 7.12 _target_sid (L9715) & _check_fraud_ancestry cross-handover (L9740, L9765 or->and & and->or)
    # Build 3-log chain L1 (rev1 in denials_root) -> L2 (in journal, no 0x14 link) -> L3_cp1 (illegally deletes rev1 -> empty denials_root!)
    ho_t3 = _build_handover_fixture("t3")
    t3_kv = {ho_t3["dk"]: ho_t3["rev1_ca"]}
    t3_dr = sl.smt_root(t3_kv)
    t3_l1_env = sl.sign_envelope(dict(ho_t3["l1_term_env"]["payload"], denials_root=t3_dr), [ho_t3["iss_role"]["sk"]])
    t3_l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_t3["iss_name"], ho_t3["iss_reg"], ho_t3["l2_gen_op"],
        predecessor_log_id=ho_t3["l1_lid"], predecessor_terminal_denials_root=t3_dr,
    )
    t3_l2_tx = _h32("t3-l2-term-tx")
    t3_l2_blk = _h32("t3-l2-term-blk")
    t3_l2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho_t3["iss_role_pin"], log_id=t3_l2_lid, gen_op=ho_t3["l2_gen_op"],
            seq=1, prev_op=ho_t3["l2_gen_op"], terminal=True, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=t3_dr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            handover_next_policy=ho_t3["seal_pol"], predecessor_log_id=ho_t3["l1_lid"], predecessor_terminal_denials_root=t3_dr,
        ),
        [ho_t3["iss_role"]["sk"]],
    )
    t3_l3_gen = {"txid": t3_l2_tx, "vout": 1}
    t3_l3_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_t3["iss_name"], ho_t3["iss_reg"], t3_l3_gen,
        predecessor_log_id=t3_l2_lid, predecessor_terminal_denials_root=t3_dr,
    )
    t3_l3_tx = _h32("t3-l3-cp1-tx")
    t3_l3_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho_t3["iss_role_pin"], log_id=t3_l3_lid, gen_op=t3_l3_gen,
            seq=1, prev_op=t3_l3_gen, terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho_t3["seal_pol"], predecessor_log_id=t3_l2_lid, predecessor_terminal_denials_root=t3_dr,
        ),
        [ho_t3["iss_role"]["sk"]],
    )
    ch_t3 = copy.deepcopy(ho_t3["ch"])
    ch_t3["txs"].pop(ho_t3["l2_cp1_tx"], None)
    ch_t3["txs"][ho_t3["l1_term_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(t3_l1_env)).hex()
    ch_t3["txs"][ho_t3["l1_term_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    # L2_tx is a confirmed non-0x14 tx on chain (already verified in journal!) so _is_0x14_seal_chain_ancestor(L1_tx, L3_tx) is False!
    t3_l2_fund = _h32("t3-l2-fund")
    ch_t3["txs"][t3_l2_fund] = {"confirmed_height": 749210, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho_t3["seal_pol"]), "spent_by_txid": t3_l2_tx}}}
    ch_t3["txs"][t3_l2_tx] = {
        "block_hash": t3_l2_blk, "confirmed_height": 749220,
        "inputs": [rm.make_policy_input(t3_l2_fund, 0, ho_t3["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(t3_l2_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk_hex(ho_t3["seal_pol"]), "spent_by_txid": t3_l3_tx},
        },
    }
    ch_t3["txs"][t3_l3_tx] = {
        "block_hash": _h32("blk-t3-l3"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(t3_l2_tx, 1, ho_t3["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(t3_l3_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho_t3["seal_pol"])}},
    }
    lh_t3_l1 = _mk_lh_body(t3_l1_env, ho_t3["l1_term_tx"], ho_t3["l1_term_blk"], ho_t3["l1_term_h"])
    lh_t3_l2 = _mk_lh_body(t3_l2_env, t3_l2_tx, t3_l2_blk, 749220, root_log_id=ho_t3["l1_lid"], log_root_height=ho_t3["l1_term_h"])
    add(
        "d19-mc5-fraud-target-sid-journal-head-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_t3,
            "fraud": {
                "cp_a": t3_l1_env,
                "cp_a_txid": ho_t3["l1_term_tx"],
                "cp_b": t3_l3_env,
                "cp_b_txid": t3_l3_tx,
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": t3_l3_gen,
                "log_id": t3_l3_lid,
                "network": "main",
                "predecessor_log_id": t3_l2_lid,
                "rec_a": ho_t3["rev1_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(t3_kv, ho_t3["dk"]),
                "smt_proof_b": sl.smt_prove({}, ho_t3["dk"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{"kind": "log-head", "body": lh_t3_l1}, {"kind": "log-head", "body": lh_t3_l2}],
                "journal_id": _h32("j-t3-jh"),
            },
        },
        "ADMIT",
        None,
        "C5 L9715/L9765 (or->and): Cross-handover fraud anchored against persisted _journal_head matches _checkpoint_state_id cleanly.",
    )
    # _epoch_anchor on L1_cp2 with cp_a = L1_cp1 (a_sid != tp_sid; L1_cp2_tx does not link to L1_cp1_tx on chain -> kills L9765 and->or & L9740!)
    ho_tea_fr = _build_handover_fixture("teafr", l1_two_cps=True)
    tea_fr_kv = {ho_tea_fr["dk"]: ho_tea_fr["rev1_ca"]}
    tea_fr_dr = sl.smt_root(tea_fr_kv)
    tea_fr_cp1_p = dict(ho_tea_fr["l1_cp1_env"]["payload"], denials_root=tea_fr_dr)
    tea_fr_cp1_env = sl.sign_envelope(tea_fr_cp1_p, [ho_tea_fr["iss_role"]["sk"]])
    tea_fr_cp1_sid = sl.checkpoint_state_id(tea_fr_cp1_p)
    tea_fr_cp2_p = dict(
        ho_tea_fr["l1_term_env"]["payload"],
        checkpoints_root=sl.ckpt_leaf(1, tea_fr_cp1_sid).hex(),
        denials_root=tea_fr_dr, prev_checkpoint_id=tea_fr_cp1_sid,
    )
    tea_fr_cp2_env = sl.sign_envelope(tea_fr_cp2_p, [ho_tea_fr["iss_role"]["sk"]])
    tea_fr_cp2_sid = sl.checkpoint_state_id(tea_fr_cp2_p)
    tea_fr_l2_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho_tea_fr["iss_name"], ho_tea_fr["iss_reg"], ho_tea_fr["l2_gen_op"],
        predecessor_log_id=ho_tea_fr["l1_lid"], predecessor_terminal_denials_root=tea_fr_dr,
    )
    tea_fr_l2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho_tea_fr["iss_role_pin"], log_id=tea_fr_l2_lid, gen_op=ho_tea_fr["l2_gen_op"],
            seq=1, prev_op=ho_tea_fr["l2_gen_op"], terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho_tea_fr["seal_pol"], predecessor_log_id=ho_tea_fr["l1_lid"], predecessor_terminal_denials_root=tea_fr_dr,
        ),
        [ho_tea_fr["iss_role"]["sk"]],
    )
    ch_tea_fr = copy.deepcopy(ho_tea_fr["ch"])
    ch_tea_fr["txs"][ho_tea_fr["l1_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(tea_fr_cp1_env)).hex()
    ch_tea_fr["txs"][ho_tea_fr["l1_cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    # Break seal-chain link between L1_cp1_tx and L1_cp2_tx (L1_cp2_tx is only checked for 0x14 + Witness W by TEA!)
    tea_dummy_f = _h32("tea-fr-dfund")
    ch_tea_fr["txs"][tea_dummy_f] = {"confirmed_height": 749205, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ho_tea_fr["seal_pol"]), "spent_by_txid": ho_tea_fr["l1_term_tx"]}}}
    ch_tea_fr["txs"][ho_tea_fr["l1_term_tx"]]["inputs"] = [rm.make_policy_input(tea_dummy_f, 0, ho_tea_fr["seal_pol"])]
    ch_tea_fr["txs"][ho_tea_fr["l1_term_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(tea_fr_cp2_env)).hex()
    ch_tea_fr["txs"][ho_tea_fr["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(tea_fr_l2_env)).hex()
    tea_fr_obj = {**ho_tea_fr["tea_l1"], "checkpoint_state_id": tea_fr_cp2_sid, "denials_root": tea_fr_dr}
    fp_tea_fr = {
        "cp_a": tea_fr_cp1_env,
        "cp_a_txid": ho_tea_fr["l1_cp1_tx"],
        "cp_b": tea_fr_l2_env,
        "cp_b_txid": ho_tea_fr["l2_cp1_tx"],
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": ho_tea_fr["l2_gen_op"],
        "log_id": tea_fr_l2_lid,
        "network": "main",
        "predecessor_log_id": ho_tea_fr["l1_lid"],
        "rec_a": ho_tea_fr["rev1_env"],
        "role": "notary",
        "smt_proof_a": sl.smt_prove(tea_fr_kv, ho_tea_fr["dk"]),
        "smt_proof_b": sl.smt_prove({}, ho_tea_fr["dk"]),
        "type": "seallink-log-fraud/1",
    }
    add(
        "d19-mc5-fraud-target-sid-tea-mismatch-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {"chain": ch_tea_fr, "fraud": fp_tea_fr, "trusted_epoch_anchor": tea_fr_obj},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9765 (and->or): Unlinked L1_cp1 against _epoch_anchor (L1_cp2) with a_sid != tp_sid refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-fraud-anc-cpr-on-epoch-anchor-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_tea_fr,
            "fraud": {**fp_tea_fr, "checkpoints_proof": {"hashes": [], "leaf_index": 0, "tree_size": 1}},
            "trusted_epoch_anchor": tea_fr_obj,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9740: Supplying checkpoints_proof against _epoch_anchor lacking seq/checkpoints_root refuses CHAIN_FRAME_INVALID.",
    )

    # 7.13 _check_fraud_ancestry same-log without checkpoints_proof (L9755 x2, L9757 < -> <= & and->or, L9759!)
    # (a) Mode 2 allow_same_seq=True, a_seq (3) > b_seq (2) -> kills L9755 1st and->or & L9759!
    add(
        "d19-mc5-fraud-anc-m2-seq-reversed-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": eco["chain_at_cp3"],
            "fraud": {
                "batch_proof": eco["b3_proof"],
                "cp_a": eco["cp3_env"],
                "cp_a_txid": eco["cp3_tx"],
                "cp_b": eco["cp2_env"],
                "cp_b_txid": eco["cp2_tx"],
                "fraud_mode": "revocation_omission",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "revocation": eco["rev1_env"],
                "role": "notary",
                "smt_proof": sl.smt_prove({}, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9755 (1st)/L9759: Mode 2 with cp_a.seq (3) > cp_b.seq (2) and no checkpoints_proof refuses CHAIN_FRAME_INVALID.",
    )
    # (b) Mode 2 allow_same_seq=True, a_seq == b_seq == 1, a_sid != b_sid -> kills L9755 2nd and->or!
    e_rev1 = sl.log_entry_digest(0x02, eco["rev1_ca"])
    b1_rev_r, b1_rev_pfs = sl.build_log_batch_root([e_rev1])
    cp1_rev_env = sl.sign_envelope(dict(eco["cp1_env"]["payload"], batch_root=b1_rev_r), [eco["iss_role"]["sk"]])
    cp1_rev_tx = _h32("m2-cp1-rev-tx")
    ch_m2_ss = copy.deepcopy(eco["chain_at_cp1"])
    ch_m2_ss["txs"][eco["gen_op"]["txid"]]["outputs"]["0"].pop("spent_by_txid", None)
    ch_m2_ss["txs"][cp1_rev_tx] = {
        "block_hash": _h32("blk-m2-cp1r"), "confirmed_height": 749201,
        "inputs": [rm.make_policy_input(eco["gen_op"]["txid"], 0, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_rev_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}},
    }
    add(
        "d19-mc5-fraud-anc-m2-same-seq-diff-sid-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m2_ss,
            "fraud": {
                "batch_proof": b1_rev_pfs[e_rev1],
                "cp_a": cp1_rev_env,
                "cp_a_txid": cp1_rev_tx,
                "cp_b": eco["cp1_env"],
                "cp_b_txid": eco["cp1_tx"],
                "fraud_mode": "revocation_omission",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "revocation": eco["rev1_env"],
                "role": "notary",
                "smt_proof": sl.smt_prove({}, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9755 (2nd): Mode 2 with same seq=1 but different checkpoint_state_id refuses CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )
    # (c) Mode 3 allow_same_seq=False, a_seq == b_seq == 2, cp_b_tx ALSO spends (cp_a_tx, 1) -> kills L9757 < -> <= AND and->or!
    kv_m3_ss = {eco["denial_key"]: eco["rev1_ca"]}
    cp2_a_ss = sl.sign_envelope(dict(eco["cp2_env"]["payload"], denials_root=sl.smt_root(kv_m3_ss)), [eco["iss_role"]["sk"]])
    cp2_b_ss = eco["cp2_env"]
    cp2_b_ss_tx = _h32("m3-cp2b-ss-tx")
    ch_m3_ss = copy.deepcopy(eco["chain_at_cp2"])
    ch_m3_ss["txs"][eco["cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_m3_ss["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_a_ss)).hex()
    ch_m3_ss["txs"][eco["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp2_b_ss_tx
    ch_m3_ss["txs"][cp2_b_ss_tx] = {
        "block_hash": _h32("blk-m3-cp2b-ss"), "confirmed_height": 749992,
        "inputs": [
            rm.make_policy_input(eco["cp1_tx"], 1, eco["seal_pol"]),
            rm.make_policy_input(eco["cp2_tx"], 1, eco["seal_pol"]),
        ],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_b_ss)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}},
    }
    add(
        "d19-mc5-fraud-anc-m3-same-seq-seal-desc-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3_ss,
            "fraud": {
                "cp_a": cp2_a_ss,
                "cp_a_txid": eco["cp2_tx"],
                "cp_b": cp2_b_ss,
                "cp_b_txid": cp2_b_ss_tx,
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_a": eco["rev1_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(kv_m3_ss, eco["denial_key"]),
                "smt_proof_b": sl.smt_prove({}, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9757 (< -> <= & and->or): Mode 3 with a_seq == b_seq == 2 even when cp_b_tx spends cp_a_tx:1 refuses CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )

    # 7.14 Genesis seq==1 Mode 3 (L9856..L9859, L10017) & h_0_g authorship (L9890, L9892 and->or)
    mal_raw = "deadbeef"
    mal_val = sl.sha256(bytes.fromhex(mal_raw)).hex()
    kv_mal = {eco["denial_key"]: mal_val}
    smt_mal_root = sl.smt_root(kv_mal)
    smt_mal_inc = sl.smt_prove(kv_mal, eco["denial_key"])
    # (a) cp_b has predecessor_log_id -> kills L9856 & L9857 & L10017!
    kv_ho_mal = {ho1["l2_dk"]: mal_val}
    ho_l2_mal_dr = sl.smt_root(kv_ho_mal)
    ho_l1_mal_env = sl.sign_envelope(dict(ho1["l1_term_env"]["payload"], denials_root=ho_l2_mal_dr), [ho1["iss_role"]["sk"]])
    ho_l2_mal_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], ho1["l2_gen_op"],
        predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=ho_l2_mal_dr,
    )
    ho_l2_mal_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=ho_l2_mal_lid, gen_op=ho1["l2_gen_op"],
            seq=1, prev_op=ho1["l2_gen_op"], terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=ho_l2_mal_dr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho1["seal_pol"], predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=ho_l2_mal_dr,
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_m3g_pred = copy.deepcopy(ho1["ch"])
    ch_m3g_pred["txs"][ho1["l1_term_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(ho_l1_mal_env)).hex()
    ch_m3g_pred["txs"][ho1["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(ho_l2_mal_env)).hex()
    add(
        "d19-mc5-fraud-m3g-has-predecessor-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3g_pred,
            "fraud": {
                "cp_b": ho_l2_mal_env,
                "cp_b_txid": ho1["l2_cp1_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["l2_gen_op"],
                "log_id": ho_l2_mal_lid,
                "network": "main",
                "predecessor_log_id": ho1["l1_lid"],
                "rec_b_raw_hex": mal_raw,
                "role": "notary",
                "smt_proof_b": sl.smt_prove(kv_ho_mal, ho1["l2_dk"]),
                "type": "seallink-log-fraud/1",
            },
            "trusted_epoch_anchor": {
                **ho1["tea_l1"],
                "checkpoint_state_id": sl.checkpoint_state_id(ho_l1_mal_env["payload"]),
                "denials_root": ho_l2_mal_dr,
            },
        },
        "REFUSE",
        "WIRE_MEMBER",
        "C5 / D26-FIX-08 (H-S4-12): Genesis-mode illegal_reversion (no cp_a) on handover successor with predecessor_log_id refuses WIRE_MEMBER at Step 8 schema check.",
    )
    # (b) spb["root"] != cp_b["denials_root"] -> kills L9857 & L9858!
    add(
        "d19-mc5-fraud-m3g-wrong-spb-root-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": eco["chain_at_cp1"],
            "fraud": {
                "cp_b": eco["cp1_env"],
                "cp_b_txid": eco["cp1_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_b_raw_hex": mal_raw,
                "role": "notary",
                "smt_proof_b": smt_mal_inc,
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9857/9858: Genesis Mode 3 where spb.root != cp_b.denials_root refuses CHAIN_FRAME_INVALID.",
    )
    # (c) sl.smt_verify_proof(spb) is False -> kills L9859!
    cp1_mal_env = sl.sign_envelope(dict(eco["cp1_env"]["payload"], denials_root=smt_mal_root), [eco["iss_role"]["sk"]])
    ch_cp1_mal = copy.deepcopy(eco["chain_at_cp1"])
    ch_cp1_mal["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_mal_env)).hex()
    smt_mal_bad_sib = {**smt_mal_inc, "bitmap_hex": "00" * 31 + "01", "siblings": [_h32("bad-smt-sib")]}
    add(
        "d19-mc5-fraud-m3g-bad-spb-verify-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_cp1_mal,
            "fraud": {
                "cp_b": cp1_mal_env,
                "cp_b_txid": eco["cp1_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_b_raw_hex": mal_raw,
                "role": "notary",
                "smt_proof_b": smt_mal_bad_sib,
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L9859: Genesis Mode 3 with invalid SMT sibling proof refuses CHAIN_FRAME_INVALID.",
    )
    # (d) Genesis Mode 3 h_0_g skips registrar-funded idx=0 (firstupdate_self_funded=False) and picks owner-authored idx=3!
    # Updates: idx=0 (748000, firstupdate_self_funded=False), idx=1 (748500, bad_ms_pol -> CHAIN_SCRIPT_UNSUPPORTED),
    #          idx=2 (748600, iss_pol), idx=3 (749000, owner-authored iss_pol, link.notary=iss_role).
    #   - Baseline skips idx=0..2, sets h_0_g=749000 -> cand_hs={749000, 749200} -> ADMIT!
    #   - Mutant L9890 (or->and) picks idx=0 (h_0_g=748000) -> cand_hs includes 748500 -> REFUSE CHAIN_SCRIPT_UNSUPPORTED!
    #   - Mutant L9892 (and->or) skips idx=3 (idx_g > 0) -> h_0_g=None -> REFUSE CHAIN_FRAME_INVALID!
    ch_m3g_h0 = copy.deepcopy(eco["chain_at_cp1"])
    u_h0_0 = copy.deepcopy(ch_m3g_h0["names"][eco["iss_name"]]["updates"][0])
    u_h0_0["confirmed_height"] = 748000
    u_h0_0["firstupdate_self_funded"] = False
    u_h0_1_tpl = copy.deepcopy(ch_m3g_h0["names"][eco["iss_name"]]["updates"][1])
    h0_u1_tx = _h32("m3g-h0-u1")
    h0_u2_tx = _h32("m3g-h0-u2")
    h0_u3_tx = _h32("m3g-h0-u3")
    ch_m3g_h0["names"][eco["iss_name"]]["updates"] = [
        u_h0_0,
        {
            "block_hash": _h32("blk-m3g-h0-1"), "confirmed_height": 748500, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(bad_ms_pol["spk_hex"]), name=eco["iss_name"].encode("utf-8"), value=b"{}").hex(),
            "owner_policy": bad_ms_pol,
            "prev_input": {"sighash_bytes": [0x01], "txid": u_h0_0["txid"], "vout": 0, "witness_policy": eco["iss_pol"]},
            "txid": h0_u1_tx, "vout": 0,
        },
        {
            "block_hash": _h32("blk-m3g-h0-2"), "confirmed_height": 748600, "op": "NAME_UPDATE",
            "output_script_hex": u_h0_1_tpl["output_script_hex"], "owner_policy": eco["iss_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": h0_u1_tx, "vout": 0, "witness_policy": bad_ms_pol},
            "txid": h0_u2_tx, "vout": 0,
        },
        {
            "block_hash": _h32("blk-m3g-h0-3"), "confirmed_height": 749000, "op": "NAME_UPDATE",
            "output_script_hex": u_h0_1_tpl["output_script_hex"], "owner_policy": eco["iss_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": h0_u2_tx, "vout": 0, "witness_policy": eco["iss_pol"]},
            "txid": h0_u3_tx, "vout": 0,
        },
    ]
    cp1_h0_env = sl.sign_envelope(dict(eco["cp1_env"]["payload"], denials_root=sl.smt_root(kv_nc_bsig)), [eco["iss_role"]["sk"]])
    ch_m3g_h0["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_h0_env)).hex()
    add(
        "d19-mc5-fraud-m3g-h0g-skips-registrar-firstupdate-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3g_h0,
            "fraud": {
                "cp_b": cp1_h0_env,
                "cp_b_txid": eco["cp1_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "rec_b": rev1_bsig,
                "role": "notary",
                "smt_proof_b": sl.smt_prove(kv_nc_bsig, eco["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "C5 L9890/L9892: Genesis Mode 3 derives h_0_g from the first owner-authored update (idx=3, h=749000), skipping registrar-funded idx=0 (h=748000).",
    )

    # 7.15 Absent->Included Mode 3 (6 isolated cases killing L9918..L9924!)
    cp2_mal_env = sl.sign_envelope(dict(eco["cp2_env"]["payload"], denials_root=smt_mal_root), [eco["iss_role"]["sk"]])
    ch_cp2_mal = copy.deepcopy(eco["chain_at_cp2"])
    ch_cp2_mal["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_mal_env)).hex()
    smt_abs_ok = sl.smt_prove({}, eco["denial_key"])
    other_dk = f"act:{_h32('other-dk-m3abs')}|*"
    smt_abs_diff_root = sl.smt_prove({other_dk: mal_val}, eco["denial_key"])
    smt_abs_bad_sib = {**smt_abs_ok, "bitmap_hex": "00" * 31 + "01", "siblings": [_h32("bad-abs-sib")]}
    smt_inc_diff_root = sl.smt_prove({eco["denial_key"]: mal_val, other_dk: mal_val}, eco["denial_key"])
    fp3_abs_base = {
        "checkpoints_proof": eco["cp1_in_cp2_proof"],
        "cp_a": eco["cp1_env"],
        "cp_a_txid": eco["cp1_tx"],
        "cp_b": cp2_mal_env,
        "cp_b_txid": eco["cp2_tx"],
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco["gen_op"],
        "log_id": eco["log_id"],
        "network": "main",
        "rec_b_raw_hex": mal_raw,
        "role": "notary",
        "smt_proof_a": smt_abs_ok,
        "smt_proof_b": smt_mal_inc,
        "type": "seallink-log-fraud/1",
    }
    for m3a_tag, m3a_ov in (
        ("bad-anc", {"checkpoints_proof": {"hashes": [_h32("bad-cpr")], "leaf_index": 0, "tree_size": 1}}),
        ("spa-root", {"smt_proof_a": smt_abs_diff_root}),
        ("spa-smt", {"smt_proof_a": smt_abs_bad_sib}),
        ("spb-root", {"smt_proof_b": smt_inc_diff_root}),
        ("spb-key", {"smt_proof_a": sl.smt_prove({}, other_dk)}),
        ("spb-smt", {"smt_proof_b": smt_mal_bad_sib}),
    ):
        add(
            f"d19-mc5-fraud-m3abs-{m3a_tag}-refuse",
            ["SL-CONT-012"],
            "log_fraud",
            {"chain": ch_cp2_mal, "fraud": {**fp3_abs_base, **m3a_ov}},
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L9918-9924: Mode 3 absent->included fault ({m3a_tag}) refuses CHAIN_FRAME_INVALID.",
        )

    # 7.16 Mode 4 cp_next_raw_hex (L10041 >= -> >, L10042 x2, L10052 x2, L10056 x2!)
    ch_m4raw_ls = copy.deepcopy(eco["chain_at_cp2"])
    ch_m4raw_ls["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw_bad_cp).hex()).hex()
    _add_0x0b_log_seal(ch_m4raw_ls, eco["iss_name"], eco["iss_reg"], eco["iss_pol"], eco["log_id"], h_c=749990, tag="m4raw-eq")
    add(
        "d19-mc5-fraud-m4raw-logseal-exact-hc-refuse",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m4raw_ls,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": eco["cp2_tx"],
                "cp_prev": eco["cp1_env"],
                "cp_prev_txid": eco["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "C5 L10041/10042: Mode 4 cp_next_raw_hex at exact h_nr == freeze_hc (749990) refuses CRED_ISSUER_CLOSED.",
    )
    # Unlinked cp_next_raw_hex (does NOT spend cp_prev_tx:1 -> kills L10052 refusal-return & wrong-code!)
    unlinked_tx = _h32("m4raw-unlinked-tx")
    unlinked_fund = _h32("m4raw-unlinked-fund")
    ch_m4raw_unl = copy.deepcopy(eco["chain_at_cp1"])
    ch_m4raw_unl["txs"][unlinked_fund] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": unlinked_tx}}}
    ch_m4raw_unl["txs"][unlinked_tx] = {
        "block_hash": _h32("blk-m4raw-unl"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(unlinked_fund, 0, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(raw_bad_cp).hex()).hex(),
        "outputs": {},
    }
    add(
        "d19-mc5-fraud-m4raw-unlinked-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m4raw_unl,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": unlinked_tx,
                "cp_prev": eco["cp1_env"],
                "cp_prev_txid": eco["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10052: Mode 4 cp_next_raw_hex not spending cp_prev:1 refuses CHAIN_FRAME_INVALID.",
    )
    # Genesis cp_next_raw_hex (no cp_prev) where gen_tx fails Witness Profile W (kills L10056 refusal-return & wrong-code!)
    ch_m4raw_gw = copy.deepcopy(eco["chain_at_cp1"])
    ch_m4raw_gw["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw_bad_cp).hex()).hex()
    ch_m4raw_gw["txs"][eco["gen_op"]["txid"]]["inputs"] = [{"prev_txid": _h32("m4raw-leg"), "prev_vout": 0, "script_sig_hex": "0102", "witness": []}]
    add(
        "d19-mc5-fraud-m4raw-gen-bad-witness-refuse",
        ["SL-CONT-012", "SL-LDGR-010"],
        "log_fraud",
        {
            "_preserve_bad_witness_txids": [eco["gen_op"]["txid"]],
            "chain": ch_m4raw_gw,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": eco["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "WIRE_MEMBER",
        "D20-DEC-1: Bare genesis cp_next_raw_hex without cp_prev/cp_prev_txid is schema-forbidden (WIRE_MEMBER).",
    )

    # =========================================================================
    # SECTION 8: _verify_log_tracked_item (L10174..L10330 via notary_act!)
    # =========================================================================
    # 8.1 Missing / incomplete log_ctx (kills L10174 & L10188!)
    add(
        "d19-mc5-lti-missing-logctx-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {"chain": eco["chain_at_cp1"], "notary": eco["item_env"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10174: log_tracked notary act omitting log_ctx refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-lti-incomplete-logctx-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {"chain": eco["chain_at_cp1"], "log_ctx": {"checkpoint": eco["cp1_env"]}, "notary": eco["item_env"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10188: log_tracked notary act with incomplete log_ctx refuses CHAIN_FRAME_INVALID.",
    )

    # Shared fixtures for is_cp_head=True and is_cp_head=False tests:
    # Build (1) 2-leaf cp1 [item_leaf, dum_leaf2] for batch_proof wrong-leaf tests,
    #       (2) cred log L_cred (2 cps) owned by same issuer containing item_env for wrong-role tests,
    #       (3) notary log L_oth (2 cps) owned by oth_pin containing item_env for wrong-issuer tests,
    #       (4) bad-sig notary_act included in cp1_bs -> cp2_bs for item sig tests!
    lti_fx = _build_handover_fixture("lti", with_cred_role=True)
    ch_lti = copy.deepcopy(lti_fx["ch"])
    ch_lti["names"][oth_name] = sv.make_name_history(
        oth_name, oth_reg, oth_pol, {"link": {"notary": oth_role["xonly"]}}, first_height=748000, update_height=749000
    )
    # Build clean 2-cp notary log L_main (2 leaves in cp1: [main_leaf, dum_leaf])
    lm_gen = _h32("lti-lm-gen")
    lm_gen_op = {"txid": lm_gen, "vout": 0}
    lm_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", lti_fx["iss_name"], lti_fx["iss_reg"], lm_gen_op)
    lm_act, lm_aid, lm_dk, lm_leaf = _mk_notary_act(
        "lti-lm-act", lti_fx["iss_role_pin"], lti_fx["iss_role"]["sk"], lm_lid, ch_lti["tip_hash"], ch_lti["tip_height"]
    )
    lm_dum_leaf = _h32("lti-lm-dum-leaf")
    lm_b1_r, lm_b1_pfs = sl.build_log_batch_root([lm_leaf, lm_dum_leaf])
    _, lm_alt_bpfs = sl.build_log_batch_root([lm_leaf, _h32("lti-lm-alt-dum")])
    lm_cp1_tx = _h32("lti-lm-cp1")
    lm_cp1_blk = _h32("lti-lm-blk1")
    lm_cp1_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=lti_fx["iss_role_pin"], log_id=lm_lid, gen_op=lm_gen_op,
            seq=1, prev_op=lm_gen_op, terminal=False, batch_count=2, cumulative_entries_count=2,
            batch_root=lm_b1_r, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=lti_fx["seal_pol"],
        ),
        [lti_fx["iss_role"]["sk"]],
    )
    lm_cp1_sid = sl.checkpoint_state_id(lm_cp1_env["payload"])
    lm_cp2_tx = _h32("lti-lm-cp2")
    lm_cp2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=lti_fx["iss_role_pin"], log_id=lm_lid, gen_op=lm_gen_op,
            seq=2, prev_op={"txid": lm_cp1_tx, "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=2,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT,
            checkpoints_root=sl.ckpt_leaf(1, lm_cp1_sid).hex(),
            prev_checkpoint_id=lm_cp1_sid, next_log_policy=lti_fx["seal_pol"],
        ),
        [lti_fx["iss_role"]["sk"]],
    )
    ch_lti_1 = copy.deepcopy(ch_lti)
    ch_lti_1["txs"][lm_gen] = {"confirmed_height": 749100, "outputs": {"0": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"]), "spent_by_txid": lm_cp1_tx}}}
    ch_lti_1["txs"][lm_cp1_tx] = {
        "block_hash": lm_cp1_blk, "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(lm_gen, 0, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lm_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    ch_lti_2 = copy.deepcopy(ch_lti_1)
    ch_lti_2["txs"][lm_cp1_tx]["outputs"]["1"]["spent_by_txid"] = lm_cp2_tx
    ch_lti_2["txs"][lm_cp2_tx] = {
        "block_hash": _h32("lti-lm-blk2"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(lm_cp1_tx, 1, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lm_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    lm_smt_abs = sl.smt_prove({}, lm_dk)
    lm_cpr_12 = sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, lm_cp1_sid)], 0)

    # Second notary log L_dup (same issuer, same role, includes lm_act!) for wrong-lid tests
    ld_gen = _h32("lti-ld-gen")
    ld_gen_op = {"txid": ld_gen, "vout": 0}
    ld_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", lti_fx["iss_name"], lti_fx["iss_reg"], ld_gen_op)
    ld_b1_r, ld_b1_pfs = sl.build_log_batch_root([lm_leaf])
    ld_cp1_tx = _h32("lti-ld-cp1")
    ld_cp1_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=lti_fx["iss_role_pin"], log_id=ld_lid, gen_op=ld_gen_op,
            seq=1, prev_op=ld_gen_op, terminal=False, batch_count=1, cumulative_entries_count=1,
            batch_root=ld_b1_r, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=lti_fx["seal_pol"],
        ),
        [lti_fx["iss_role"]["sk"]],
    )
    ch_lti_1["txs"][ld_gen] = {"confirmed_height": 749105, "outputs": {"0": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"]), "spent_by_txid": ld_cp1_tx}}}
    ch_lti_1["txs"][ld_cp1_tx] = {
        "block_hash": _h32("lti-ld-blk1"), "confirmed_height": 749205,
        "inputs": [rm.make_policy_input(ld_gen, 0, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(ld_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    # 8.2 is_cp_head=True: wrong log_id (L10222 1st, L10223)
    add(
        "d19-mc5-lti-head-wrong-lid-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lti_1,
            "log_ctx": {"batch_proof": ld_b1_pfs[lm_leaf], "checkpoint": ld_cp1_env, "checkpoint_txid": ld_cp1_tx, "smt_proof": lm_smt_abs},
            "notary": lm_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10222 (1st)/L10223: Head checkpoint log_id mismatch (same role & issuer) refuses CHAIN_FRAME_INVALID.",
    )
    # 8.3 is_cp_head=True & False: wrong role (cred log L_cr containing notary_act with log_id=L_cr -> kills L10222 1st/2nd, L10264 1st/2nd, L10265!)
    lcr_gen = _h32("lti-lcr-gen")
    lcr_gen_op = {"txid": lcr_gen, "vout": 0}
    lcr_lid = sl.compute_log_id("main", GENESIS_MAIN, "cred", lti_fx["iss_name"], lti_fx["iss_reg"], lcr_gen_op)
    lcr_act, _, lcr_dk, lcr_leaf = _mk_notary_act(
        "lti-lcr-act", lti_fx["iss_role_pin"], lti_fx["iss_role"]["sk"], lcr_lid, ch_lti["tip_hash"], ch_lti["tip_height"]
    )
    lcr_b1_r, lcr_b1_pfs = sl.build_log_batch_root([lcr_leaf])
    lcr_cp1_tx = _h32("lti-lcr-cp1")
    lcr_cp2_tx = _h32("lti-lcr-cp2")
    lcr_cp1_env = sl.sign_envelope(
        _mk_cp_payload(
            role="cred", issuer=lti_fx["iss_cred_pin"], log_id=lcr_lid, gen_op=lcr_gen_op,
            seq=1, prev_op=lcr_gen_op, terminal=False, batch_count=1, cumulative_entries_count=1,
            batch_root=lcr_b1_r, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=lti_fx["seal_pol"],
        ),
        [lti_fx["iss_cred"]["sk"]],
    )
    lcr_cp1_sid = sl.checkpoint_state_id(lcr_cp1_env["payload"])
    lcr_cp2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="cred", issuer=lti_fx["iss_cred_pin"], log_id=lcr_lid, gen_op=lcr_gen_op,
            seq=2, prev_op={"txid": lcr_cp1_tx, "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=1,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT,
            checkpoints_root=sl.ckpt_leaf(1, lcr_cp1_sid).hex(),
            prev_checkpoint_id=lcr_cp1_sid, next_log_policy=lti_fx["seal_pol"],
        ),
        [lti_fx["iss_cred"]["sk"]],
    )
    ch_lcr_1 = copy.deepcopy(ch_lti)
    ch_lcr_1["txs"][lcr_gen] = {"confirmed_height": 749100, "outputs": {"0": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"]), "spent_by_txid": lcr_cp1_tx}}}
    ch_lcr_1["txs"][lcr_cp1_tx] = {
        "block_hash": _h32("lti-lcr-blk1"), "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(lcr_gen, 0, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lcr_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    ch_lcr_2 = copy.deepcopy(ch_lcr_1)
    ch_lcr_2["txs"][lcr_cp1_tx]["outputs"]["1"]["spent_by_txid"] = lcr_cp2_tx
    ch_lcr_2["txs"][lcr_cp2_tx] = {
        "block_hash": _h32("lti-lcr-blk2"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(lcr_cp1_tx, 1, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lcr_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    add(
        "d19-mc5-lti-head-wrong-role-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lcr_1,
            "log_ctx": {"batch_proof": lcr_b1_pfs[lcr_leaf], "checkpoint": lcr_cp1_env, "checkpoint_txid": lcr_cp1_tx, "smt_proof": sl.smt_prove({}, lcr_dk)},
            "notary": lcr_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10222 (1st & 2nd): Head checkpoint role ('cred') != item role ('notary') refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-lti-nonhead-wrong-role-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lcr_2,
            "log_ctx": {
                "batch_proof": lcr_b1_pfs[lcr_leaf],
                "checkpoint": lcr_cp1_env,
                "checkpoint_txid": lcr_cp1_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, lcr_cp1_sid)], 0),
                "head_checkpoint": lcr_cp2_env,
                "head_checkpoint_txid": lcr_cp2_tx,
                "smt_proof": sl.smt_prove({}, lcr_dk),
            },
            "notary": lcr_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10264 (1st & 2nd)/L10265: Non-head path head_checkpoint role ('cred') != item role ('notary') refuses CHAIN_FRAME_INVALID.",
    )
    # 8.4 is_cp_head=True & False: wrong issuer (other notary's log L_oth containing item signed by lti_fx["iss_role"] -> kills L10222 2nd & L10264 2nd!)
    lo_gen = _h32("lti-lo-gen")
    lo_gen_op = {"txid": lo_gen, "vout": 0}
    lo_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", oth_name, oth_reg, lo_gen_op)
    lo_act, _, lo_dk, lo_leaf = _mk_notary_act(
        "lti-lo-act", lti_fx["iss_role_pin"], lti_fx["iss_role"]["sk"], lo_lid, ch_lti["tip_hash"], ch_lti["tip_height"]
    )
    lo_b1_r, lo_b1_pfs = sl.build_log_batch_root([lo_leaf])
    lo_cp1_tx = _h32("lti-lo-cp1")
    lo_cp2_tx = _h32("lti-lo-cp2")
    lo_cp1_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=oth_pin, log_id=lo_lid, gen_op=lo_gen_op,
            seq=1, prev_op=lo_gen_op, terminal=False, batch_count=1, cumulative_entries_count=1,
            batch_root=lo_b1_r, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=lti_fx["seal_pol"],
        ),
        [oth_role["sk"]],
    )
    lo_cp1_sid = sl.checkpoint_state_id(lo_cp1_env["payload"])
    lo_cp2_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=oth_pin, log_id=lo_lid, gen_op=lo_gen_op,
            seq=2, prev_op={"txid": lo_cp1_tx, "vout": 1}, terminal=False, batch_count=0, cumulative_entries_count=1,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT,
            checkpoints_root=sl.ckpt_leaf(1, lo_cp1_sid).hex(),
            prev_checkpoint_id=lo_cp1_sid, next_log_policy=lti_fx["seal_pol"],
        ),
        [oth_role["sk"]],
    )
    ch_lo_1 = copy.deepcopy(ch_lti)
    ch_lo_1["txs"][lo_gen] = {"confirmed_height": 749100, "outputs": {"0": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"]), "spent_by_txid": lo_cp1_tx}}}
    ch_lo_1["txs"][lo_cp1_tx] = {
        "block_hash": _h32("lti-lo-blk1"), "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(lo_gen, 0, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lo_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    ch_lo_2 = copy.deepcopy(ch_lo_1)
    ch_lo_2["txs"][lo_cp1_tx]["outputs"]["1"]["spent_by_txid"] = lo_cp2_tx
    ch_lo_2["txs"][lo_cp2_tx] = {
        "block_hash": _h32("lti-lo-blk2"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(lo_cp1_tx, 1, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lo_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    add(
        "d19-mc5-lti-head-wrong-issuer-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lo_1,
            "log_ctx": {"batch_proof": lo_b1_pfs[lo_leaf], "checkpoint": lo_cp1_env, "checkpoint_txid": lo_cp1_tx, "smt_proof": sl.smt_prove({}, lo_dk)},
            "notary": lo_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10222 (2nd): Head checkpoint issuer mismatch refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d19-mc5-lti-nonhead-wrong-issuer-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lo_2,
            "log_ctx": {
                "batch_proof": lo_b1_pfs[lo_leaf],
                "checkpoint": lo_cp1_env,
                "checkpoint_txid": lo_cp1_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, lo_cp1_sid)], 0),
                "head_checkpoint": lo_cp2_env,
                "head_checkpoint_txid": lo_cp2_tx,
                "smt_proof": sl.smt_prove({}, lo_dk),
            },
            "notary": lo_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10264 (2nd): Non-head path head_checkpoint issuer mismatch refuses CHAIN_FRAME_INVALID.",
    )
    # 8.5 is_cp_head=False: log_id not in valid_lids (with journal holding L_main -> kills L10264 1st & L10265!)
    lh_lm_cp1 = _mk_lh_body(lm_cp1_env, lm_cp1_tx, lm_cp1_blk, 749200)
    add(
        "d19-mc5-lti-nonhead-wrong-lid-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lti_1,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_lm_cp1}], "journal_id": _h32("j-lti-xl")},
            "log_ctx": {
                "batch_proof": lm_b1_pfs[lm_leaf],
                "checkpoint": lm_cp1_env,
                "checkpoint_txid": lm_cp1_tx,
                "head_checkpoint": ld_cp1_env,
                "head_checkpoint_txid": ld_cp1_tx,
                "smt_proof": lm_smt_abs,
            },
            "notary": lm_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10264 (1st)/L10265: Non-head path where item log_id is not in head_checkpoint valid_log_ids refuses CHAIN_FRAME_INVALID.",
    )
    # 8.6 Batch proof faults for BOTH is_cp_head=True (L10225 x2) and is_cp_head=False (L10290 x2, L10291)!
    for btag, bad_bp in (
        ("root", lm_alt_bpfs[lm_leaf]),
        ("leaf", lm_b1_pfs[lm_dum_leaf]),
        ("merkle", {"leaf_digest": lm_leaf, "root": lm_b1_r, "steps": [{"hash": _h32("bad-bp-s"), "side": "R"}]}),
    ):
        add(
            f"d19-mc5-lti-head-bp-{btag}-refuse",
            ["SL-CONT-011", "SL-CONT-012"],
            "notary_act",
            {
                "chain": ch_lti_1,
                "log_ctx": {"batch_proof": bad_bp, "checkpoint": lm_cp1_env, "checkpoint_txid": lm_cp1_tx, "smt_proof": lm_smt_abs},
                "notary": lm_act,
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L10225: Head-path batch_proof fault ({btag}) refuses CHAIN_FRAME_INVALID.",
        )
        add(
            f"d19-mc5-lti-nonhead-bp-{btag}-refuse",
            ["SL-CONT-011", "SL-CONT-012"],
            "notary_act",
            {
                "chain": ch_lti_2,
                "log_ctx": {
                    "batch_proof": bad_bp,
                    "checkpoint": lm_cp1_env,
                    "checkpoint_txid": lm_cp1_tx,
                    "checkpoints_proof": lm_cpr_12,
                    "head_checkpoint": lm_cp2_env,
                    "head_checkpoint_txid": lm_cp2_tx,
                    "smt_proof": lm_smt_abs,
                },
                "notary": lm_act,
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            f"C5 L10290/L10291: Non-head-path batch_proof fault ({btag}) refuses CHAIN_FRAME_INVALID.",
        )
    # 8.7 Item bad signature for BOTH is_cp_head=True (L10230) and is_cp_head=False (L10295)!
    bs_act, _, bs_dk, bs_leaf = _mk_notary_act(
        "lti-bsig-act", lti_fx["iss_role_pin"], oth_role["sk"], lm_lid, ch_lti["tip_hash"], ch_lti["tip_height"]
    )
    bs_b1_r, bs_b1_pfs = sl.build_log_batch_root([bs_leaf])
    bs_cp1_p = dict(lm_cp1_env["payload"], batch_count=1, batch_root=bs_b1_r, cumulative_entries_count=1)
    bs_cp1_env = sl.sign_envelope(bs_cp1_p, [lti_fx["iss_role"]["sk"]])
    bs_cp1_sid = sl.checkpoint_state_id(bs_cp1_p)
    bs_cp2_env = sl.sign_envelope(
        dict(lm_cp2_env["payload"], checkpoints_root=sl.ckpt_leaf(1, bs_cp1_sid).hex(), cumulative_entries_count=1, prev_checkpoint_id=bs_cp1_sid),
        [lti_fx["iss_role"]["sk"]],
    )
    ch_bs_1 = copy.deepcopy(ch_lti_1)
    ch_bs_1["txs"][lm_cp1_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(bs_cp1_env)).hex()
    ch_bs_2 = copy.deepcopy(ch_lti_2)
    ch_bs_2["txs"][lm_cp1_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(bs_cp1_env)).hex()
    ch_bs_2["txs"][lm_cp2_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(bs_cp2_env)).hex()
    add(
        "d19-mc5-lti-head-item-badsig-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_bs_1,
            "log_ctx": {"batch_proof": bs_b1_pfs[bs_leaf], "checkpoint": bs_cp1_env, "checkpoint_txid": lm_cp1_tx, "smt_proof": sl.smt_prove({}, bs_dk)},
            "notary": bs_act,
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "C5 L10230: Head-path log_tracked item with invalid signature refuses WIRE_SIGNATURE.",
    )
    add(
        "d19-mc5-lti-nonhead-item-badsig-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_bs_2,
            "log_ctx": {
                "batch_proof": bs_b1_pfs[bs_leaf],
                "checkpoint": bs_cp1_env,
                "checkpoint_txid": lm_cp1_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, bs_cp1_sid)], 0),
                "head_checkpoint": bs_cp2_env,
                "head_checkpoint_txid": lm_cp2_tx,
                "smt_proof": sl.smt_prove({}, bs_dk),
            },
            "notary": bs_act,
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "C5 L10295: Non-head-path log_tracked item with invalid signature refuses WIRE_SIGNATURE.",
    )
    # 8.8 is_cp_head=False missing cp_txid (head=cp3 so prev_hint_env=None -> kills L10285!)
    add(
        "d19-mc5-lti-nonhead-missing-cp-txid-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": eco["chain_at_cp3"],
            "log_ctx": {
                "batch_proof": eco["b1_proof"],
                "checkpoint": eco["cp1_env"],
                "checkpoint_txid": _h32("missing-cp1-tx"),
                "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_2"], 0),
                "head_checkpoint": eco["cp3_env"],
                "head_checkpoint_txid": eco["cp3_tx"],
                "smt_proof": sl.smt_prove(eco["kv3"], eco["denial_key"]),
            },
            "notary": eco["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10285: Non-head-path missing checkpoint_txid (non-adjacent head=cp3 so prev_hint_env=None) refuses CHAIN_FRAME_INVALID.",
    )
    # 8.9 is_cp_head=False cross-log checkpoint confusion (cp=hox_env, head=cp3_xl_env -> kills L10288!)
    add(
        "d19-mc5-lti-nonhead-cross-log-cp-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_xl,
            "log_ctx": {
                "batch_proof": eco["b1_proof"],
                "checkpoint": hox_env,
                "checkpoint_txid": hox_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof(xl_lvs, 0),
                "head_checkpoint": cp3_xl_env,
                "head_checkpoint_txid": eco["cp3_tx"],
                "smt_proof": sl.smt_prove({}, eco["denial_key"]),
            },
            "notary": eco["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10288: Non-head-path checkpoint belonging to a different log_id (even when committed in head.checkpoints_root) refuses CHAIN_FRAME_INVALID.",
    )
    # 8.10 is_cp_head=False: journal_head atp["seq"] != cp["seq"] with atp_sid == cp_sid (NO checkpoints_proof -> kills L10317 and->or!)
    # D22-FIX-17: Populate consistent seq=2 checkpoints_peaks (1 leaf) matching checkpoints_root!
    _p1_lti = sl.ckpt_leaf(1, sl.checkpoint_state_id(lti_fx["l1_term_env"]["payload"]))
    lh_lti_seq2_same_sid = {
        **_mk_lh_body(lti_fx["l1_term_env"], lti_fx["l1_term_tx"], lti_fx["l1_term_blk"], lti_fx["l1_term_h"]),
        "checkpoints_peaks": [_p1_lti.hex()],
        "checkpoints_root": sl.rfc9162_mth([_p1_lti]).hex(),
        "max_seq": 2,
    }
    add(
        "d19-mc5-lti-nonhead-jh-seq-mismatch-same-sid-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": lti_fx["ch"],
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "journal_id": _h32("j-lti-10317"),
                "log_heads": {lti_fx["l1_lid"]: lh_lti_seq2_same_sid},
            },
            "log_ctx": {
                "batch_proof": lti_fx["l1_b1_pfs"][lti_fx["item_leaf"]],
                "checkpoint": lti_fx["l1_term_env"],
                "checkpoint_txid": lti_fx["l1_term_tx"],
                "head_checkpoint": lti_fx["l2_cp1_env"],
                "head_checkpoint_txid": lti_fx["l2_cp1_tx"],
                "smt_proof": sl.smt_prove({}, lti_fx["dk"]),
            },
            "notary": lti_fx["item_env"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10317 (and->or): Non-_epoch_anchor journal_head with atp.seq (2) != cp.seq (1) and matching sid still requires checkpoints_proof.",
    )
    # 8.11 is_cp_head=False: same seq=1, different sid (deliberate malformed double-spending ChainView defense-in-depth; kills L12393!)
    lm_cp1_alt_tx = _h32("lti-lm-cp1-alt")
    lm_cp1_alt_env = sl.sign_envelope(
        dict(lm_cp1_env["payload"], batch_count=0, batch_root=sl.EMPTY_BATCH_ROOT, cumulative_entries_count=0),
        [lti_fx["iss_role"]["sk"]],
    )
    ch_lti_alt1 = copy.deepcopy(ch_lti_1)
    ch_lti_alt1["txs"][lm_gen]["outputs"]["0"].pop("spent_by_txid", None)
    ch_lti_alt1["txs"][lm_cp1_alt_tx] = {
        "block_hash": _h32("lti-lm-blk1a"), "confirmed_height": 749201,
        "inputs": [rm.make_policy_input(lm_gen, 0, lti_fx["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(lm_cp1_alt_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(lti_fx["seal_pol"])}},
    }
    add(
        "d19-mc5-lti-nonhead-same-seq-diff-sid-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lti_alt1,
            "log_ctx": {
                "batch_proof": lm_b1_pfs[lm_leaf],
                "checkpoint": lm_cp1_env,
                "checkpoint_txid": lm_cp1_tx,
                "head_checkpoint": lm_cp1_alt_env,
                "head_checkpoint_txid": lm_cp1_alt_tx,
                "smt_proof": lm_smt_abs,
            },
            "notary": lm_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10319: Non-head path with head_checkpoint at same seq=1 but different checkpoint_state_id refuses CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )
    # 8.12 is_cp_head=False: invalid checkpoints_proof (kills L10330!)
    add(
        "d19-mc5-lti-nonhead-bad-cpr-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_lti_2,
            "log_ctx": {
                "batch_proof": lm_b1_pfs[lm_leaf],
                "checkpoint": lm_cp1_env,
                "checkpoint_txid": lm_cp1_tx,
                "checkpoints_proof": {"hashes": [_h32("bad-lti-cpr")], "leaf_index": 0, "tree_size": 1},
                "head_checkpoint": lm_cp2_env,
                "head_checkpoint_txid": lm_cp2_tx,
                "smt_proof": lm_smt_abs,
            },
            "notary": lm_act,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L10330: Non-head path with invalid checkpoints_proof refuses CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 8B: Refactored _verify_0x14_tx_layout_and_spend & _authenticate_predecessor_chain
    #             & Mode-4 raw layout guards (L8253, L8260, L8262, L8314, L8320, L8323, L8487, L10038)
    # =========================================================================
    # L8249: SLNK 0x14 OP_RETURN placed at outputs["2"] (str(_vk0) != "0") while opreturn_hex holds the 0x14 frame
    ch_lay_v2 = copy.deepcopy(eco["chain_at_cp1"])
    ch_lay_v2["txs"][eco["cp1_tx"]]["outputs"]["2"] = {
        "script_pubkey_hex": sl.encode_opreturn(0x14, eco["cp1_ca"]).hex(),
        "value_sat": 0,
    }
    add(
        "d19-mc5-lay-slnk-non-vout0-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_lay_v2, "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8249: 0x14 tx carrying an SLNK OP_RETURN at outputs['2'] (vout != 0) refuses CHAIN_FRAME_INVALID.",
    )
    # L8253: vout 0 in outputs is non-OP_RETURN (does not start with 6a) while opreturn_hex holds 0x14
    ch_lay_v0 = copy.deepcopy(eco["chain_at_cp1"])
    ch_lay_v0["txs"][eco["cp1_tx"]]["outputs"]["0"] = {"script_pubkey_hex": _spk_hex(eco["seal_pol"])}
    add(
        "d19-mc5-lay-vout0-non-opret-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_lay_v0, "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8253: 0x14 tx whose outputs['0'] is non-OP_RETURN refuses CHAIN_FRAME_INVALID.",
    )
    # L8262: cp_tx itself fails Witness Profile W -> CHAIN_TX_CONSTRUCTION
    ch_lay_bw = copy.deepcopy(eco["chain_at_cp1"])
    ch_lay_bw["txs"][eco["cp1_tx"]]["inputs"] = [{"prev_txid": eco["gen_op"]["txid"], "prev_vout": 0, "script_sig_hex": "0102", "witness": []}]
    add(
        "d19-mc5-lay-cp-bad-witness-refuse",
        ["SL-CONT-012", "SL-LDGR-010"],
        "log_checkpoint",
        {
            "_preserve_bad_witness_txids": [eco["cp1_tx"]],
            "chain": ch_lay_bw,
            "checkpoint": eco["cp1_env"],
            "checkpoint_txid": eco["cp1_tx"],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "C5 L8262: Confirmed 0x14 checkpoint tx violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION.",
    )
    # L8314: predecessor_chain self-cycle (cur_pred_lid in seen_lids) -> CHAIN_FRAME_INVALID
    cyc_pred_env = sl.sign_envelope(
        dict(ho1["l1_term_env"]["payload"], predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=ho1["l1_dr"]),
        [ho1["iss_role"]["sk"]],
    )
    add(
        "d19-mc5-pred-cycle-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "predecessor_chain": [
                {"checkpoint": cyc_pred_env, "checkpoint_txid": ho1["l1_term_tx"]},
                {"checkpoint": cyc_pred_env, "checkpoint_txid": ho1["l1_term_tx"]},
            ],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8314: Cyclic predecessor_chain (duplicate cur_pred_lid in seen_lids) refuses CHAIN_FRAME_INVALID.",
    )
    # L8320: TEA matches cur_pred_lid but cur_child_gen_op != (tea.checkpoint_txid, 1) -> CHAIN_FRAME_INVALID
    add(
        "d19-mc5-pred-tea-child-gen-op-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_altg,
            "checkpoint": l2_altg_env,
            "checkpoint_txid": l2_altg_tx,
            "trusted_epoch_anchor": ho1["tea_l1"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8320: Handover child genesis_seal_outpoint != (TrustedEpochAnchor.checkpoint_txid, 1) refuses CHAIN_FRAME_INVALID.",
    )
    # L8323: TEA anc_tx missing 0x14 on chain -> CHAIN_FRAME_INVALID
    ch_tea_no14 = copy.deepcopy(ho1["ch"])
    ch_tea_no14["txs"][ho1["l1_term_tx"]].pop("opreturn_hex", None)
    add(
        "d19-mc5-pred-tea-anc-tx-no-0x14-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_tea_no14,
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "trusted_epoch_anchor": ho1["tea_l1"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8323: TrustedEpochAnchor tx missing 0x14 OP_RETURN on chain refuses CHAIN_FRAME_INVALID.",
    )
    # L8487: expected_first_denials_root mismatch (L2 seq=1 declares wrong predecessor_terminal_denials_root) -> CHAIN_FRAME_INVALID
    wrong_pdr = _h32("wrong-first-pdr")
    l2_wpdr_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", ho1["iss_name"], ho1["iss_reg"], ho1["l2_gen_op"],
        predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=wrong_pdr,
    )
    l2_wpdr_env = sl.sign_envelope(
        _mk_cp_payload(
            role="notary", issuer=ho1["iss_role_pin"], log_id=l2_wpdr_lid, gen_op=ho1["l2_gen_op"],
            seq=1, prev_op=ho1["l2_gen_op"], terminal=False, batch_count=0, cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT, denials_root=wrong_pdr, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
            next_log_policy=ho1["seal_pol"], predecessor_log_id=ho1["l1_lid"], predecessor_terminal_denials_root=wrong_pdr,
        ),
        [ho1["iss_role"]["sk"]],
    )
    ch_wpdr = copy.deepcopy(ho1["ch"])
    ch_wpdr["txs"][ho1["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l2_wpdr_env)).hex()
    add(
        "d19-mc5-pred-first-denials-root-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_wpdr,
            "checkpoint": l2_wpdr_env,
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "predecessor_chain": [{"checkpoint": ho1["l1_term_env"], "checkpoint_txid": ho1["l1_term_tx"]}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8487: Handover seq==1 predecessor_terminal_denials_root mismatching verified predecessor denials_root refuses CHAIN_FRAME_INVALID.",
    )
    # =========================================================================
    # SECTION 9 (LAST): _is_0x14_seal_chain_ancestor exact budget == 0 boundary
    #                   (kills L8733 <= -> < AND L8734 return False!)
    # =========================================================================
    # Compact fan-6 burner DAG (K=84 nodes, each spending up to 6 prior burner nodes) + linear spine (S=96 -> rem=95..1)
    # consumes EXACTLY 16,384 steps inside _auth_cp(cp_prev), leaving budget=[0] right at _is_0x14_seal_chain_ancestor!
    s_b, k_b, fan_b = 96, 84, 6
    ch_bud = copy.deepcopy(eco["chain_at_cp1"])
    ch_bud["txs"].pop(eco["cp1_tx"], None)
    seal_spk_b = _spk_hex(eco["seal_pol"])
    opret_dummy_0x14 = sl.encode_opreturn(0x14, _h32("bud-dummy-ca")).hex()
    # Non-0x14 funding tx for burner base b_0 and for cp_next's alternate prev_log_outpoint
    b_fund_tx = _h32("bud-bfund")
    nxt_alt_prev_tx = _h32("bud-nxt-alt-prev")
    ch_bud["txs"][b_fund_tx] = {"confirmed_height": 749050, "outputs": {"0": {"script_pubkey_hex": seal_spk_b}}}
    ch_bud["txs"][nxt_alt_prev_tx] = {"confirmed_height": 749051, "outputs": {"1": {"script_pubkey_hex": seal_spk_b}}}
    # Burner nodes b_0 .. b_{K-1} (each confirmed 0x14 with valid Profile-W inputs & vout 1 != P2A)
    b_tids = [_h32(f"bud-b-{i}") for i in range(k_b)]
    for i in range(k_b):
        if i == 0:
            b_inps = [rm.make_policy_input(b_fund_tx, 0, eco["seal_pol"])]
        else:
            b_inps = [
                rm.make_policy_input(b_tids[i - d], 1, eco["seal_pol"])
                for d in range(1, min(fan_b, i) + 1)
            ]
        ch_bud["txs"][b_tids[i]] = {
            "block_hash": _h32(f"bud-bblk-{i}"), "confirmed_height": 749160,
            "inputs": b_inps, "opreturn_hex": opret_dummy_0x14,
            "outputs": {"1": {"script_pubkey_hex": seal_spk_b}},
        }
    # Real spine r_0 (spends gen_op) -> r_1 -> ... -> r_{S-2} (spends [b_{K-1}:1, r_{S-3}:1] so burner runs FIRST!)
    r_tids = [_h32(f"bud-r-{i}") for i in range(s_b - 1)]
    ch_bud["txs"][eco["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = r_tids[0]
    for i in range(s_b - 1):
        if i == 0:
            r_inps = [rm.make_policy_input(eco["gen_op"]["txid"], 0, eco["seal_pol"])]
        elif i == s_b - 2:
            r_inps = [
                rm.make_policy_input(b_tids[k_b - 1], 1, eco["seal_pol"]),
                rm.make_policy_input(r_tids[i - 1], 1, eco["seal_pol"]),
            ]
        else:
            r_inps = [rm.make_policy_input(r_tids[i - 1], 1, eco["seal_pol"])]
        ch_bud["txs"][r_tids[i]] = {
            "block_hash": _h32(f"bud-rblk-{i}"), "confirmed_height": 749170,
            "inputs": r_inps, "opreturn_hex": opret_dummy_0x14,
            "outputs": {"1": {"script_pubkey_hex": seal_spk_b}},
        }
    # cp_prev (seq=S, terminal=True, handover_next_policy=seal_pol) spends r_{S-2}:1!
    bud_prev_tx = _h32("bud-cp-prev")
    bud_next_tx = _h32("bud-cp-next")
    bud_prev_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=s_b, prev_op={"txid": r_tids[s_b - 2], "vout": 1}, terminal=True, batch_count=0, cumulative_entries_count=0,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=_h32("bud-cr-prev"),
        prev_checkpoint_id=_h32("bud-psid-prev"), handover_next_policy=eco["seal_pol"],
    )
    bud_prev_env = sl.sign_envelope(bud_prev_p, [eco["iss_role"]["sk"]])
    # cp_next (seq=S+1) has prev_log_outpoint=(nxt_alt_prev_tx, 1) so direct_link is False,
    # while bud_next_tx spends BOTH (nxt_alt_prev_tx, 1) AND (bud_prev_tx, 1) so _is_0x14_seal_chain_ancestor succeeds in 1 step if budget allows!
    bud_next_p = _mk_cp_payload(
        role="notary", issuer=eco["iss_role_pin"], log_id=eco["log_id"], gen_op=eco["gen_op"],
        seq=s_b + 1, prev_op={"txid": nxt_alt_prev_tx, "vout": 1}, terminal=True, batch_count=0, cumulative_entries_count=0,
        batch_root=sl.EMPTY_BATCH_ROOT, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=_h32("bud-cr-next"),
        prev_checkpoint_id=sl.checkpoint_state_id(bud_prev_p),
    )
    bud_next_env = sl.sign_envelope(bud_next_p, [eco["iss_role"]["sk"]])
    ch_bud["txs"][r_tids[s_b - 2]]["outputs"]["1"]["spent_by_txid"] = bud_prev_tx
    ch_bud["txs"][bud_prev_tx] = {
        "block_hash": _h32("bud-blk-prev"), "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(r_tids[s_b - 2], 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(bud_prev_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": seal_spk_b, "spent_by_txid": bud_next_tx}},
    }
    ch_bud["txs"][nxt_alt_prev_tx]["outputs"]["1"]["spent_by_txid"] = bud_next_tx
    ch_bud["txs"][bud_next_tx] = {
        "block_hash": _h32("bud-blk-next"), "confirmed_height": 749995,
        "inputs": [
            rm.make_policy_input(nxt_alt_prev_tx, 1, eco["seal_pol"]),
            rm.make_policy_input(bud_prev_tx, 1, eco["seal_pol"]),
        ],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(bud_next_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-mc5-fraud-anc-exact-budget-zero-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_bud,
            "fraud": {
                "cp_next": bud_next_env,
                "cp_next_txid": bud_next_tx,
                "cp_prev": bud_prev_env,
                "cp_prev_txid": bud_prev_tx,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco["gen_op"],
                "log_id": eco["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "C5 L8733/8734: Exact 0x14 step budget exhaustion (budget == 0 on entry to _is_0x14_seal_chain_ancestor) refuses CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )

    # =========================================================================
    # Wave 6 Final Closure Additions (C5: L9435, L9455, L9616, L9966)
    # (L8173 nonhex output spk ABI negative moved to negative_chainview_schema_fixtures per D20-FIX-19)
    # =========================================================================

    # L9435 (refusal-return & wrong-code): _auth_cp seq > _MAX_0X14_SEQ (4097) in illegal_reversion fraud -> CHAIN_FRAME_INVALID!
    ho_9435 = _build_handover_fixture("w6-l9435")
    ch_9435 = copy.deepcopy(ho_9435["ch"])
    over_seq = 4097
    cp_ov_b = sl.sign_envelope(
        _mk_cp_payload(
            role="notary",
            issuer=ho_9435["iss_role_pin"],
            log_id=ho_9435["l1_lid"],
            gen_op=ho_9435["gen1_op"],
            seq=over_seq,
            prev_op=ho_9435["gen1_op"],
            terminal=False,
            batch_count=0,
            cumulative_entries_count=0,
            batch_root=sl.EMPTY_BATCH_ROOT,
            denials_root=sl.SMT_EMPTY_ROOT,
            checkpoints_root=_h32("ov-cr-b"),
            prev_checkpoint_id=_h32("ov-prev"),
            next_log_policy=ho_9435["seal_pol"],
        ),
        [ho_9435["iss_role"]["sk"]],
    )
    add(
        "d19-mc5-fraud-cp-seq-gt-max-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_9435,
            "fraud": {
                "cp_a": ho_9435["l1_cp1_env"],
                "cp_a_txid": ho_9435["l1_cp1_tx"],
                "cp_b": cp_ov_b,
                "cp_b_txid": ho_9435["l1_cp1_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho_9435["gen1_op"],
                "log_id": ho_9435["l1_lid"],
                "network": "main",
                "rec_b": ho_9435["rev1_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove({}, ho_9435["dk"]),
                "smt_proof_b": sl.smt_prove({ho_9435["dk"]: ho_9435["rev1_ca"]}, ho_9435["dk"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Fraud checkpoint with seq > _MAX_0X14_SEQ (4097) refuses CHAIN_FRAME_INVALID (kills L9435 RR + WC).",
    )

    # L9455 (and->or): invalid_checkpoint_chain on handover log l2 with predecessor_chain=[l1_term] and cp_prev=l1_cp1 (allow_predecessor=False, cp_p.log_id in pred_cps_by_lid)!
    ho_9455 = _build_handover_fixture("w6-l9455")
    add(
        "d19-mc5-fraud-inv-chain-pred-cp-prev-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ho_9455["ch"],
            "fraud": {
                "cp_next": ho_9455["l2_cp1_env"],
                "cp_next_txid": ho_9455["l2_cp1_tx"],
                "cp_prev": ho_9455["l1_cp1_env"],
                "cp_prev_txid": ho_9455["l1_cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho_9455["l2_gen_op"],
                "log_id": ho_9455["l2_lid"],
                "network": "main",
                "predecessor_chain": [{"checkpoint": ho_9455["l1_term_env"], "checkpoint_txid": ho_9455["l1_term_tx"]}],
                "predecessor_log_id": ho_9455["l1_lid"],
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "invalid_checkpoint_chain passing predecessor log checkpoint as cp_prev (allow_predecessor=False) refuses CHAIN_FRAME_INVALID (kills L9455 and->or).",
    )

    # L9616 (_resolve_rec_b_height): illegal_reversion with rec_b_inclusion at seq_ib == seq_a (lo_ok False when allow_eq_seq_a=False) -> CHAIN_FRAME_INVALID!
    ho_9616 = _build_handover_fixture("w6-l9616")
    ch_9616 = copy.deepcopy(ho_9616["ch"])
    # Create cp3 on l1 (seq=3) reverting rev1_env to a bogus empty SMT? No: keep seq=1 (cp1 has rev1_env at seq_ib=1 == seq_a=1!), cp_a=l1_cp1 (seq=1), cp_b=l1_term (seq=2), rec_b_inclusion points to l1_cp1 (seq_ib=1 <= seq_a=1 -> lo_ok=False)!
    #Wait: in ho_9616, l1_cp1 has item_env (batch 0) and l1_term has rev1_env (denials_root). Let's build a 2-cp l1 where cp1 contains rev_rec in its batch AND SMT has rev_rec, and cp2 drops it (or has rev_rec), so rec_b_inclusion proves rec_b in cp1 (seq_ib == seq_a == 1)!
    rev_9616_p = {
        "denial_key": ho_9616["dk"],
        "genesis": GENESIS_MAIN,
        "issued_at": int(ch_9616["now"]) - 40,
        "issuer": ho_9616["iss_role_pin"],
        "log_id": ho_9616["l1_lid"],
        "network": "main",
        "reason_code": "compromised",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rev_9616_env = sl.sign_envelope(rev_9616_p, [ho_9616["iss_role"]["sk"]])
    rev_9616_ca = sl.content_addr(rev_9616_env)
    rev_9616_leaf = sl.log_entry_digest(0x02, rev_9616_ca)
    reinst_9616_p = {
        "denial_key": ho_9616["dk"],
        "genesis": GENESIS_MAIN,
        "issued_at": int(ch_9616["now"]) - 30,
        "issuer": ho_9616["iss_role_pin"],
        "log_id": ho_9616["l1_lid"],
        "network": "main",
        "prev_record_id": rev_9616_ca,
        "reason_code": "reinstated",
        "role": "notary",
        "state_seq": 2,
        "type": "seallink-log-reinstatement/1",
    }
    reinst_9616_env = sl.sign_envelope(reinst_9616_p, [ho_9616["iss_role"]["sk"]])
    reinst_9616_ca = sl.content_addr(reinst_9616_env)
    reinst_9616_leaf = sl.log_entry_digest(0x03, reinst_9616_ca)
    broot_1_9616, bpfs_1_9616 = sl.build_log_batch_root([rev_9616_leaf, reinst_9616_leaf])
    smt_1_9616 = {ho_9616["dk"]: reinst_9616_ca}
    smt_3_9616 = {ho_9616["dk"]: rev_9616_ca}
    cp1_9616_p = _mk_cp_payload(
        role="notary",
        issuer=ho_9616["iss_role_pin"],
        log_id=ho_9616["l1_lid"],
        gen_op=ho_9616["gen1_op"],
        seq=1,
        prev_op=ho_9616["gen1_op"],
        terminal=False,
        batch_count=2,
        cumulative_entries_count=2,
        batch_root=broot_1_9616,
        denials_root=sl.smt_root(smt_1_9616),
        checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT,
        next_log_policy=ho_9616["seal_pol"],
    )
    cp1_9616_env = sl.sign_envelope(cp1_9616_p, [ho_9616["iss_role"]["sk"]])
    cp1_9616_sid = sl.checkpoint_state_id(cp1_9616_p)
    cp1_9616_tx = _h32("l9616-cp1")
    cp2_9616_tx = _h32("l9616-cp2")
    cp3_9616_tx = _h32("l9616-cp3")
    cpr_2_9616 = sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_9616_sid)]).hex()
    cp2_9616_p = _mk_cp_payload(
        role="notary",
        issuer=ho_9616["iss_role_pin"],
        log_id=ho_9616["l1_lid"],
        gen_op=ho_9616["gen1_op"],
        seq=2,
        prev_op={"txid": cp1_9616_tx, "vout": 1},
        terminal=False,
        batch_count=0,
        cumulative_entries_count=2,
        batch_root=sl.EMPTY_BATCH_ROOT,
        denials_root=sl.smt_root(smt_1_9616),
        checkpoints_root=cpr_2_9616,
        prev_checkpoint_id=cp1_9616_sid,
        next_log_policy=ho_9616["seal_pol"],
    )
    cp2_9616_env = sl.sign_envelope(cp2_9616_p, [ho_9616["iss_role"]["sk"]])
    cp2_9616_sid = sl.checkpoint_state_id(cp2_9616_p)
    leaves_c3_9616 = [sl.ckpt_leaf(1, cp1_9616_sid), sl.ckpt_leaf(2, cp2_9616_sid)]
    cpr_3_9616 = sl.rfc9162_mth(leaves_c3_9616).hex()
    cpr_pf0_9616 = sl.rfc9162_inclusion_proof(leaves_c3_9616, 0)
    cp3_9616_p = _mk_cp_payload(
        role="notary",
        issuer=ho_9616["iss_role_pin"],
        log_id=ho_9616["l1_lid"],
        gen_op=ho_9616["gen1_op"],
        seq=3,
        prev_op={"txid": cp2_9616_tx, "vout": 1},
        terminal=False,
        batch_count=0,
        cumulative_entries_count=2,
        batch_root=sl.EMPTY_BATCH_ROOT,
        denials_root=sl.smt_root(smt_3_9616),
        checkpoints_root=cpr_3_9616,
        prev_checkpoint_id=cp2_9616_sid,
        next_log_policy=ho_9616["seal_pol"],
    )
    cp3_9616_env = sl.sign_envelope(cp3_9616_p, [ho_9616["iss_role"]["sk"]])
    spk_9616 = _spk_hex(ho_9616["seal_pol"])
    # D22-FIX-17: Pop superseded l1_term_tx & l2_cp1_tx from ch_9616["txs"] so gen1_tx:0 has only one spender (cp1_9616_tx)!
    ch_9616["txs"].pop(ho_9616["l1_term_tx"], None)
    ch_9616["txs"].pop(ho_9616["l2_cp1_tx"], None)
    ch_9616["txs"][ho_9616["gen1_tx"]]["outputs"]["0"]["spent_by_txid"] = cp1_9616_tx
    for tx_k, h_k, prev_tx_k, prev_v_k, nxt_tx_k, env_k in [
        (cp1_9616_tx, 749110, ho_9616["gen1_tx"], 0, cp2_9616_tx, cp1_9616_env),
        (cp2_9616_tx, 749120, cp1_9616_tx, 1, cp3_9616_tx, cp2_9616_env),
        (cp3_9616_tx, 749130, cp2_9616_tx, 1, None, cp3_9616_env),
    ]:
        bh_k = _h32(f"bh-9616-{h_k}")
        ch_9616["blocks"][bh_k] = h_k
        out1: dict[str, Any] = {"script_pubkey_hex": spk_9616}
        if nxt_tx_k is not None:
            out1["spent_by_txid"] = nxt_tx_k
        ch_9616["txs"][tx_k] = {
            "block_hash": bh_k,
            "confirmed_height": h_k,
            "inputs": [rm.make_policy_input(prev_tx_k, prev_v_k, ho_9616["seal_pol"])],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env_k)).hex(),
            "outputs": {"1": out1},
        }
    add(
        "d19-mc5-fraud-rec-b-inclusion-seq-eq-seq-a-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_9616,
            "fraud": {
                "checkpoints_proof": cpr_pf0_9616,
                "cp_a": cp1_9616_env,
                "cp_a_txid": cp1_9616_tx,
                "cp_b": cp3_9616_env,
                "cp_b_txid": cp3_9616_tx,
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho_9616["gen1_op"],
                "log_id": ho_9616["l1_lid"],
                "network": "main",
                "rec_a": reinst_9616_env,
                "rec_b": rev_9616_env,
                "rec_b_inclusion": {
                    "batch_proof": bpfs_1_9616[rev_9616_leaf],
                    "checkpoint": cp1_9616_env,
                    "checkpoint_txid": cp1_9616_tx,
                    "checkpoints_proof": cpr_pf0_9616,
                },
                "role": "notary",
                "smt_proof_a": sl.smt_prove(smt_1_9616, ho_9616["dk"]),
                "smt_proof_b": sl.smt_prove(smt_3_9616, ho_9616["dk"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "illegal_reversion rec_b_inclusion at seq_ib == seq_a (not strictly > seq_a) refuses CHAIN_FRAME_INVALID (kills L9612).",
    )

    # L9966 (refusal-return & wrong-code): invalid_checkpoint_chain with cp_next_raw_hex containing a VALID checkpoint -> CHAIN_FRAME_INVALID!
    ho_9966 = _build_handover_fixture("w6-l9966", l1_two_cps=True)
    add(
        "d19-mc5-fraud-inv-chain-raw-hex-valid-cp-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ho_9966["ch"],
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(ho_9966["l1_term_env"]).hex(),
                "cp_next_txid": ho_9966["l1_term_tx"],
                "cp_prev": ho_9966["l1_cp1_env"],
                "cp_prev_txid": ho_9966["l1_cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho_9966["gen1_op"],
                "log_id": ho_9966["l1_lid"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-1: invalid_checkpoint_chain with cp_prev + cp_next_raw_hex decoding to a valid checkpoint refuses CHAIN_FRAME_INVALID (kills L9966 RR + WC).",
    )
