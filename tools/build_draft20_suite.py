#!/usr/bin/env python3
"""
SealLink v1.0.0-draft.20 Conformance, Coverage-Hole & Security Regression Suite Builder.

Covers:
  - D20-DEC-1: 0x14 Mode 4 cp_next_raw_hex bare-genesis ban & L1_terminal -> L2 strict attribution
  - D20-DEC-2: Policy-only closed TrustedEpochAnchor (seq/terminal/root_log_id, no log_ctx smuggling, handover walks)
  - D20-DEC-3..8: Anchored autonomous contract assents, CastToBool selectors (00/80/02), unsupported_script
    non-truncation, zero_authority incoming guardian tenure, spent-seal 0x0b isolation, 78B 0x0c +
    aborted_rec_invalid + minimal {origin/1, active B_k} backup (B_3 without B_1 JSON)
  - D20-DEC-9 & D20-FIX-01..39: 32-of-32 16 KB end/log-revocation/log-reinstatement, 4-site Gatekeeper
    skip-catchup, ActorRegistrationPin cold-rotation survival, Tier-2 LegacyFirstUpdateProof (with & without
    coinbase witness commitment), statement-head signer_class partitioning, per-label migration anti-replay,
    0x05 withdrawal_doc, session extend opener_auth_seal immutability & framework_contract.config_sha256,
    single_use unsettled reservation INVOKE_REPLAY, durable halted guardian across 0x0f slot renumbering,
    0x0b(log_seal) handover propagation & post-expiry survival, same-lineage strict-> gossip supersession &
    pinned log_id anti-downgrade, own-host policy-apply/root-rotate/root-cancel/session-terminate, mail/send &
    agent/brief & window_only positives, Risk Class 1 vs 2 tip-age band, and R19-9/R19-10 exploit regressions
  - D20-FIX-20 (R19-4 H-18): All 5 seallink_ref.py sabotage pins (S1..S5), all 15 unpinned forbid_ward=True
    ward-gate call sites, and guardianship quorum max(min, ceil(num * revision_size / den)) pins
"""

from __future__ import annotations

import copy
import hashlib
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft18_suite as bd18
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = bd18.GENESIS_REGTEST


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d20-{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d20:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _iss_digest(g_env: dict[str, Any]) -> str:
    gp = g_env["payload"]
    obj: dict[str, Any] = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(g_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        obj["contract_id"] = gp["contract_id"]
    return sl.signing_digest(obj).hex()


def _encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def _push_data(b: bytes) -> bytes:
    n = len(b)
    if n < 0x4C:
        return bytes([n]) + b
    if n <= 0xFF:
        return bytes([0x4C, n]) + b
    return b"\x4d" + struct.pack("<H", n) + b


def _build_raw_legacy_tx(
    inputs: list[tuple[bytes, int, bytes, int]],
    outputs: list[tuple[int, bytes]],
    *,
    version: int = 0x00010004,
) -> bytes:
    out = bytearray()
    out += struct.pack("<I", version)
    out += _encode_varint(len(inputs))
    for prev_txid_le, prev_vout, scriptsig, seq in inputs:
        out += prev_txid_le + struct.pack("<I", prev_vout) + _encode_varint(len(scriptsig)) + scriptsig + struct.pack("<I", seq)
    out += _encode_varint(len(outputs))
    for val, spk in outputs:
        out += struct.pack("<Q", val) + _encode_varint(len(spk)) + spk
    out += struct.pack("<I", 0)
    return bytes(out)


def _build_ward_name_state(ch: dict[str, Any], tag: str, *, distinct: bool = False) -> dict[str, Any]:
    """Attach a cryptographically valid live ward identity (with matching origin bundle + link.origin) to `ch`.

    When `distinct=False`, reuses the canonical ward `id/child-leo` from `rm._base_origin_fixture()` with
    its authentic origin/1 + name-binding/1, adding role keys & manifest.
    When `distinct=True`, mints a second independent ward `id/ward-<tag>` under the same civil registry
    so ward-as-guardian tests (`Site 6`, `Site 7`) have two distinct ward origins without cycling.
    """
    of = rm._base_origin_fixture()
    ch.setdefault("credible_utc_interval", copy.deepcopy(of["chain"]["credible_utc_interval"]))
    for k_n, v_n in of["chain"]["names"].items():
        ch["names"].setdefault(k_n, copy.deepcopy(v_n))
    for k_t, v_t in of["chain"]["txs"].items():
        ch["txs"].setdefault(k_t, copy.deepcopy(v_t))

    w_gr = _kp(f"w-{tag}-gr")
    w_cr = _kp(f"w-{tag}-cr")
    w_not = _kp(f"w-{tag}-not")
    w_rcpt = _kp(f"w-{tag}-rcpt")

    if not distinct:
        nb = of["origin_bundle"]["name_binding"]
        w_name = nb["name"]
        w_pol = nb["owner_policy"]
        w_reg = nb["registration"]
        oid = of["_origin_id"]
        w_man = {
            "network": "main",
            "owner": w_name,
            "seq": 1,
            "type": "seallink-manifest/1",
        }
        w_man_h = sl.content_addr(w_man)
        w_val = {
            "link": {"cred": w_cr["xonly"], "grant": w_gr["xonly"], "notary": w_not["xonly"], "origin": oid},
            "m": {"h": w_man_h, "s": 1},
            "receipt_key": w_rcpt["xonly"],
        }
        ch.setdefault("manifests", {})[w_man_h] = w_man
        # Append a genuine NAME_UPDATE onto id/child-leo's authentic history (preserving initial registration + origin binding!)
        prev_u = ch["names"][w_name]["updates"][-1]
        upd_h = max(int(prev_u["confirmed_height"]) + 10, 749030)
        ch["names"][w_name]["updates"].append({
            "confirmed_height": upd_h,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(w_pol)), name=w_name.encode("utf-8"), value=sl.jcs_encode(w_val)).hex(),
            "owner_policy": w_pol,
            "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": prev_u["vout"], "witness_policy": w_pol},
            "txid": _h32(f"w-{tag}-upd-roles"),
            "vout": 0,
        })
        return {
            "name": w_name,
            "own": None,
            "gr": w_gr,
            "cr": w_cr,
            "not": w_not,
            "rcpt": w_rcpt,
            "pol": w_pol,
            "reg": w_reg,
            "oid": oid,
            "man": w_man,
            "man_h": w_man_h,
            "of": of,
        }

    # Build a distinct independent ward origin `id/ward-<tag>` issued by the same id/civil-registry!
    w_name = f"id/ward-{tag}"
    w_own = _kp(f"w-{tag}-own")
    w_pol = {"kind": "key", "pk": w_own["comp"]}
    w_reg = {"txid": _h32(f"w-{tag}-reg"), "vout": 0}
    orig_p_base = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
    bind_s_k = _kp(f"w-{tag}-bind-s")
    bind_s_pol = {"kind": "key", "pk": bind_s_k["comp"]}
    bind_s_tx = _h32(f"w-{tag}-bind-stx")
    stat_s_tx = _h32(f"w-{tag}-stat-stx")
    rec_s_tx = _h32(f"w-{tag}-rec-stx")
    rost_s_tx = _h32(f"w-{tag}-rost-stx")
    s1_vac_tx = _h32(f"w-{tag}-s1-vac")
    s2_vac_tx = _h32(f"w-{tag}-s2-vac")
    orig_p2 = copy.deepcopy(orig_p_base)
    orig_p2["binding_seal"] = {"script_policy": bind_s_pol, "txid": bind_s_tx, "vout": 0}
    orig_p2["status_seal"]["txid"] = stat_s_tx
    orig_p2["name_recovery"]["recovery_seal"]["txid"] = rec_s_tx
    orig_p2["guardian_policy"]["roster_seal"]["txid"] = rost_s_tx
    orig_p2["guardian_policy"]["slots"][0]["vacant_utxo"] = {"txid": s1_vac_tx, "vout": 0}
    orig_p2["guardian_policy"]["slots"][1]["vacant_utxo"] = {"txid": s2_vac_tx, "vout": 0}
    orig_p2["claims"]["intended_name"] = w_name
    orig_p2["claims"]["intended_owner_policy"] = w_pol
    orig_p2["request_sha256"] = _h32(f"w-{tag}-req")
    orig_env2 = sl.sign_envelope(orig_p2, [of["_keys"]["reg_cred"]["sk"]])
    oid2 = sl.object_id(orig_p2)
    nb2 = {
        "binding_mode": "initial",
        "genesis": GENESIS_MAIN,
        "name": w_name,
        "network": "main",
        "origin_id": oid2,
        "owner_policy": w_pol,
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    orig_anc2 = _h32(f"w-{tag}-orig-anc")
    nb_tx2 = _h32(f"w-{tag}-nb-tx")
    ch["txs"][bind_s_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(bind_s_pol), "spent_by_txid": nb_tx2}}}
    ch["txs"][stat_s_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(orig_p2["status_seal"]["script_policy"])}}}
    ch["txs"][rec_s_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(orig_p2["name_recovery"]["recovery_seal"]["script_policy"])}}}
    ch["txs"][rost_s_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(orig_p2["guardian_policy"]["roster_seal"]["script_policy"])}}}
    vac_spk2 = _spk_hex(orig_p2["guardian_policy"]["roster_seal"]["script_policy"])
    ch["txs"][s1_vac_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": vac_spk2}}}
    ch["txs"][s2_vac_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": vac_spk2}}}
    ch["txs"][orig_anc2] = {"confirmed_height": 749005, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env2)).hex(), "outputs": {}}
    ch["txs"][nb_tx2] = {
        "confirmed_height": 749010,
        "inputs": [rm.make_policy_input(bind_s_tx, 0, bind_s_pol)],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(nb2)).hex(),
        "outputs": {},
    }
    w_man = {
        "network": "main",
        "owner": w_name,
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    w_man_h = sl.content_addr(w_man)
    w_val = {
        "link": {"cred": w_cr["xonly"], "grant": w_gr["xonly"], "notary": w_not["xonly"], "origin": oid2},
        "m": {"h": w_man_h, "s": 1},
        "receipt_key": w_rcpt["xonly"],
    }
    ch["names"][w_name] = sv.make_name_history(w_name, w_reg, w_pol, w_val, first_height=748000, update_height=749015)
    ch.setdefault("manifests", {})[w_man_h] = w_man
    ob2 = {
        "guardian_assents": [],
        "guardian_records": [],
        "initial_guardian_disclosures": copy.deepcopy(of["origin_bundle"]["initial_guardian_disclosures"]),
        "majority_salt_hex": of["origin_bundle"]["majority_salt_hex"],
        "name_binding": nb2,
        "name_binding_txid": nb_tx2,
        "opened_majority_unix": of["origin_bundle"]["opened_majority_unix"],
        "origin": orig_env2,
        "origin_anchor_txid": orig_anc2,
        "roster_records": [],
    }
    of2 = {**of, "_origin_id": oid2, "origin_bundle": ob2}
    return {
        "name": w_name,
        "own": w_own,
        "gr": w_gr,
        "cr": w_cr,
        "not": w_not,
        "rcpt": w_rcpt,
        "pol": w_pol,
        "reg": w_reg,
        "oid": oid2,
        "man": w_man,
        "man_h": w_man_h,
        "of": of2,
    }


def _build_l1_l2_handover_eco(tag: str, *, role: str = "notary") -> dict[str, Any]:
    """Build a physically valid L1 (cp1, cp2 terminal handover) -> L2 (cp1, cp2) 0x14 handover ecosystem."""
    eco = bd11._build_log_ecosystem(tag, role=role)
    iss_role = eco["iss_role"]
    seal_pol = eco["seal_pol"]
    spk_seal = _spk_hex(seal_pol)
    l1_id = eco["log_id"]
    l1_cp1_p = eco["cp1_env"]["payload"]
    l1_cp1_sid = sl.checkpoint_state_id(l1_cp1_p)
    l1_cp2_tx = _h32(f"{tag}-l1-cp2-tx")
    l1_cp2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l1_cp1_sid)]).hex(),
        "cumulative_entries_count": l1_cp1_p["cumulative_entries_count"],
        "denials_root": l1_cp1_p["denials_root"],
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco["gen_op"],
        "handover_next_policy": seal_pol,
        "handover_next_vout": 1,
        "issuer": eco["iss_role_pin"],
        "log_id": l1_id,
        "network": "main",
        "prev_checkpoint_id": l1_cp1_sid,
        "prev_log_outpoint": {"txid": eco["cp1_tx"], "vout": 1},
        "role": role,
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    l1_cp2_env = sl.sign_envelope(l1_cp2_p, [iss_role["sk"]])
    l1_cp2_sid = sl.checkpoint_state_id(l1_cp2_p)

    l2_gen_op = {"txid": l1_cp2_tx, "vout": 1}
    l2_id = sl.compute_log_id(
        "main",
        GENESIS_MAIN,
        role,
        eco["iss_name"],
        eco["iss_reg"],
        l2_gen_op,
        predecessor_log_id=l1_id,
        predecessor_terminal_denials_root=l1_cp2_p["denials_root"],
    )
    l2_cp1_tx = _h32(f"{tag}-l2-cp1-tx")
    l2_cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": l1_cp2_p["denials_root"],
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l2_gen_op,
        "issuer": eco["iss_role_pin"],
        "log_id": l2_id,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "predecessor_log_id": l1_id,
        "predecessor_terminal_denials_root": l1_cp2_p["denials_root"],
        "prev_log_outpoint": l2_gen_op,
        "role": role,
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l2_cp1_env = sl.sign_envelope(l2_cp1_p, [iss_role["sk"]])
    l2_cp1_sid = sl.checkpoint_state_id(l2_cp1_p)

    ch = copy.deepcopy(eco["chain_at_cp1"])
    ch["txs"][eco["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = l1_cp2_tx
    ch["txs"][l1_cp2_tx] = {
        "confirmed_height": 749970,
        "inputs": [rm.make_policy_input(eco["cp1_tx"], 1, seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": spk_seal, "spent_by_txid": l2_cp1_tx}},
    }
    ch["txs"][l2_cp1_tx] = {
        "confirmed_height": 749980,
        "inputs": [rm.make_policy_input(l1_cp2_tx, 1, seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": spk_seal}},
    }
    return {
        "eco": eco,
        "ch": ch,
        "l1_id": l1_id,
        "l1_cp1_env": eco["cp1_env"],
        "l1_cp1_tx": eco["cp1_tx"],
        "l1_cp1_sid": l1_cp1_sid,
        "l1_cp2_env": l1_cp2_env,
        "l1_cp2_tx": l1_cp2_tx,
        "l1_cp2_sid": l1_cp2_sid,
        "l2_gen_op": l2_gen_op,
        "l2_id": l2_id,
        "l2_cp1_env": l2_cp1_env,
        "l2_cp1_tx": l2_cp1_tx,
        "l2_cp1_sid": l2_cp1_sid,
        "seal_pol": seal_pol,
        "spk_seal": spk_seal,
    }


def add_draft20_conformance_cases(add: Callable[..., None]) -> None:
    """Append all v1.0.0-draft.20 conformance, sabotage-pin, ward-gate, and regression vectors."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # =========================================================================
    # SECTION 1: D20-DEC-1 (0x14 Mode 4 cp_next_raw_hex Attribution & L1 Protection)
    # =========================================================================
    ho1 = _build_l1_l2_handover_eco("d20-dec1")
    raw_bad_cp = b'{"a":1,"a":2}'  # WIRE_DUPLICATE invalid checkpoint preimage
    raw_bad_h = sl.sha256(raw_bad_cp).hex()

    # 1.1 Bare genesis cp_next_raw_hex without cp_prev/cp_prev_txid -> WIRE_MEMBER
    ch_d1_bare = copy.deepcopy(ho1["eco"]["chain_at_cp1"])
    # D22-FIX-17: Pop superseded l1_cp1_tx so gen_op has a single confirmed spender (bad_gen_tx)!
    ch_d1_bare["txs"].pop(ho1["l1_cp1_tx"], None)
    bad_gen_tx = _h32("d20-dec1-bad-gen")
    ch_d1_bare["txs"][ho1["eco"]["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = bad_gen_tx
    ch_d1_bare["txs"][bad_gen_tx] = {
        "confirmed_height": 749960,
        "inputs": [rm.make_policy_input(ho1["eco"]["gen_op"]["txid"], 0, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, raw_bad_h).hex(),
        "outputs": {"1": {"script_pubkey_hex": ho1["spk_seal"]}},
    }
    add(
        "d20-dec1-mode4-bare-genesis-cp-next-raw-hex-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_d1_bare,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": bad_gen_tx,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["eco"]["gen_op"],
                "log_id": ho1["l1_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "WIRE_MEMBER",
        "D20-DEC-1: Mode 4 cp_next_raw_hex without authenticated cp_prev + cp_prev_txid is forbidden by schema (WIRE_MEMBER).",
    )

    # 1.2 Non-terminal cp_prev + malformed cp_next_raw_hex closes L1 -> ADMIT (LOG_COMPROMISED)
    ch_d1_nt = copy.deepcopy(ho1["eco"]["chain_at_cp1"])
    bad_nt_tx = _h32("d20-dec1-bad-nt")
    ch_d1_nt["txs"][ho1["l1_cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = bad_nt_tx
    ch_d1_nt["txs"][bad_nt_tx] = {
        "confirmed_height": 749975,
        "inputs": [rm.make_policy_input(ho1["l1_cp1_tx"], 1, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, raw_bad_h).hex(),
        "outputs": {"1": {"script_pubkey_hex": ho1["spk_seal"]}},
    }
    add(
        "d20-dec1-mode4-nonterminal-cp-prev-raw-hex-closes-l1-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_d1_nt,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": bad_nt_tx,
                "cp_prev": ho1["l1_cp1_env"],
                "cp_prev_txid": ho1["l1_cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["eco"]["gen_op"],
                "log_id": ho1["l1_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d20-dec1-j-nt")},
        },
        "ADMIT",
        None,
        "D20-DEC-1: Authenticated non-terminal cp_prev followed by malformed 0x14 cp_next_raw_hex closes L1 (LOG_COMPROMISED).",
    )

    # 1.3 Terminal handover cp_prev (L1) + malformed spend of handover_next_vout targeting honest L1 -> REFUSE CHAIN_FRAME_INVALID!
    ch_d1_ho = copy.deepcopy(ho1["ch"])
    bad_l2_tx = _h32("d20-dec1-bad-l2")
    ch_d1_ho["txs"].pop(ho1["l2_cp1_tx"], None)
    ch_d1_ho["txs"][ho1["l1_cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = bad_l2_tx
    ch_d1_ho["txs"][bad_l2_tx] = {
        "confirmed_height": 749985,
        "inputs": [rm.make_policy_input(ho1["l1_cp2_tx"], 1, ho1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, raw_bad_h).hex(),
        "outputs": {"1": {"script_pubkey_hex": ho1["spk_seal"]}},
    }
    add(
        "d20-dec1-mode4-terminal-handover-raw-hex-cannot-close-l1-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_d1_ho,
            "expect_zero_closures": True,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": bad_l2_tx,
                "cp_prev": ho1["l1_cp2_env"],
                "cp_prev_txid": ho1["l1_cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["eco"]["gen_op"],
                "log_id": ho1["l1_id"],  # Attacker targets honest terminated L1!
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d20-dec1-j-prot")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-1: Malformed raw spend of terminal handover_next_vout MUST NEVER close honest terminated L1 (CHAIN_FRAME_INVALID).",
    )

    # 1.4 Same terminal handover raw malformed spend targeting successor L2 -> ADMIT (closes L2)!
    add(
        "d20-dec1-mode4-terminal-handover-raw-hex-closes-l2-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_d1_ho,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": bad_l2_tx,
                "cp_prev": ho1["l1_cp2_env"],
                "cp_prev_txid": ho1["l1_cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["l2_gen_op"],
                "log_id": ho1["l2_id"],
                "network": "main",
                "predecessor_log_id": ho1["l1_id"],
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d20-dec1-j-l2")},
        },
        "ADMIT",
        None,
        "D20-DEC-1: Malformed raw spend of terminal handover_next_vout attributed to deterministic successor L2 closes L2 (LOG_COMPROMISED).",
    )

    # =========================================================================
    # SECTION 2: D20-DEC-2 (Policy-Only Closed TrustedEpochAnchor & Handover Walks)
    # =========================================================================
    tea_l1_nt = {
        "checkpoint_state_id": ho1["l1_cp1_sid"],
        "checkpoint_txid": ho1["l1_cp1_tx"],
        "checkpoints_root": ho1["l1_cp1_env"]["payload"]["checkpoints_root"],
        "denials_root": ho1["l1_cp1_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ho1["eco"]["gen_op"],
        "issuer_name": ho1["eco"]["iss_name"],
        "issuer_registration": ho1["eco"]["iss_reg"],
        "log_id": ho1["l1_id"],
        "log_root_height": int(ho1["ch"]["txs"][ho1["l1_cp1_tx"]]["confirmed_height"]),
        "next_log_policy": ho1["seal_pol"],
        "next_log_vout": 1,
        "root_log_id": ho1["l1_id"],
        "seq": 1,
        "terminal": False,
    }
    tea_l1_term = {
        "checkpoint_state_id": ho1["l1_cp2_sid"],
        "checkpoint_txid": ho1["l1_cp2_tx"],
        "checkpoints_root": ho1["l1_cp2_env"]["payload"]["checkpoints_root"],
        "denials_root": ho1["l1_cp2_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ho1["eco"]["gen_op"],
        "handover_next_policy": ho1["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": ho1["eco"]["iss_name"],
        "issuer_registration": ho1["eco"]["iss_reg"],
        "log_id": ho1["l1_id"],
        "log_root_height": int(ho1["ch"]["txs"][ho1["l1_cp1_tx"]]["confirmed_height"]),
        "root_log_id": ho1["l1_id"],
        "seq": 2,
        "terminal": True,
    }
    # 2.1 Non-terminal TEA(L1, seq=1) -> L1(seq=2, terminal) -> L2(seq=1) propagates root_log_id=L1!
    add(
        "d20-dec2-tea-nonterminal-handover-l1-to-l2-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "expect_root_log_id": ho1["l1_id"],
            "predecessor_chain": [{"checkpoint": ho1["l1_cp2_env"], "checkpoint_txid": ho1["l1_cp2_tx"]}],
            "trusted_epoch_anchor": tea_l1_nt,
        },
        "ADMIT",
        None,
        "D20-DEC-2: Policy-pinned non-terminal TrustedEpochAnchor(L1, seq=1) verifies L1(seq=2, terminal) -> L2(seq=1) and propagates root_log_id=L1.",
    )
    # 2.2 Terminal TEA(L1, seq=2, handover_next_*) -> L2(seq=1) directly without predecessor_chain!
    add(
        "d20-dec2-tea-terminal-handover-direct-l2-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],
            "expect_root_log_id": ho1["l1_id"],
            "trusted_epoch_anchor": tea_l1_term,
        },
        "ADMIT",
        None,
        "D20-DEC-2: Policy-pinned terminal handover TrustedEpochAnchor(L1, seq=2) authorizes L2(seq=1) directly and preserves root_log_id=L1.",
    )
    # 2.3 TEA exact seq alignment: claiming seq=5 in 1 hop from anchor seq=1 MUST refuse CHAIN_FRAME_INVALID!
    tea_bad_seq = {**tea_l1_nt, "seq": 5}
    add(
        "d20-dec2-tea-seq-alignment-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho1["ch"],
            "checkpoint": ho1["l1_cp2_env"],
            "checkpoint_txid": ho1["l1_cp2_tx"],
            "trusted_epoch_anchor": tea_bad_seq,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-2: TrustedEpochAnchor with seq=5 MUST reject same-log cp(seq=2 <= anchor.seq) with CHAIN_FRAME_INVALID.",
    )
    # 2.4 TEA unrelated lineage pin MUST NOT silently fall back to cold genesis walk -> REFUSE CHAIN_FRAME_INVALID!
    eco_other = bd11._build_log_ecosystem("d20-dec2-other", role="notary")
    add(
        "d20-dec2-tea-unrelated-lineage-no-fallback-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco_other["chain_at_cp1"],
            "checkpoint": eco_other["cp1_env"],
            "checkpoint_txid": eco_other["cp1_tx"],
            "trusted_epoch_anchor": tea_l1_nt,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-2: When policy pins TrustedEpochAnchor(L1), an unrelated log L_other MUST refuse CHAIN_FRAME_INVALID (no silent fallback).",
    )
    # 2.5 Permanent EOL TEA (terminal=true, no handover_next_*) exact match ADMITS!
    cp_peol_tx = _h32("d20-peol-tx")
    cp_peol_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_other["gen_op"], "issuer": eco_other["iss_role_pin"], "log_id": eco_other["log_id"],
        "network": "main", "prev_log_outpoint": eco_other["gen_op"], "role": "notary", "seq": 1, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_peol_env = sl.sign_envelope(cp_peol_p, [eco_other["iss_role"]["sk"]])
    cp_peol_sid = sl.checkpoint_state_id(cp_peol_p)
    ch_peol = copy.deepcopy(eco_other["chain_at_cp1"])
    ch_peol["txs"].pop(eco_other["cp1_tx"], None)
    ch_peol["txs"][eco_other["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = cp_peol_tx
    ch_peol["txs"][cp_peol_tx] = {
        "confirmed_height": 749960,
        "inputs": [rm.make_policy_input(eco_other["gen_op"]["txid"], 0, eco_other["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_peol_env)).hex(),
        "outputs": {},
    }
    tea_peol = {
        "checkpoint_state_id": cp_peol_sid, "checkpoint_txid": cp_peol_tx,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": eco_other["gen_op"], "issuer_name": eco_other["iss_name"], "issuer_registration": eco_other["iss_reg"],
        "log_id": eco_other["log_id"], "log_root_height": int(ch_peol["txs"][cp_peol_tx]["confirmed_height"]),
        "root_log_id": eco_other["log_id"], "seq": 1, "terminal": True,
    }
    add(
        "d20-dec2-tea-permanent-eol-exact-match-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_peol, "checkpoint": cp_peol_env, "checkpoint_txid": cp_peol_tx, "expect_root_log_id": eco_other["log_id"], "trusted_epoch_anchor": tea_peol},
        "ADMIT",
        None,
        "D20-DEC-2: Permanent EOL TrustedEpochAnchor (terminal=true, no handover_next_*) admits exact matching terminal checkpoint.",
    )

    # =========================================================================
    # SECTION 3: D20-DEC-3..8 (Assent Anchoring, CastToBool, unsupported_script, zero_authority, 0x0b Isolation, 78B 0x0c)
    # =========================================================================
    # 3.1 D20-DEC-3: Unanchored autonomous contract assent -> CONTRACT_ASSENT_INVALID
    cfx_unanc = rm._contract_fx()
    cfx_unanc["bundle"]["assent_anchors"] = {}  # remove confirmed 0x01 assent anchors
    add(
        "d20-dec3-contract-unanchored-autonomous-assent-refuse",
        ["SL-CONT-004"],
        "invocation",
        cfx_unanc,
        "REFUSE",
        "CONTRACT_ASSENT_INVALID",
        "D20-DEC-3: Autonomous contract assent lacking confirmed 0x01 anchor txid at h <= h_contract MUST refuse CONTRACT_ASSENT_INVALID.",
    )

    # 3.2 D20-DEC-4: CastToBool '00' and '80' falsy selectors on single_use_1_of_2 branch-0 -> ADMIT!
    k_su_g, k_su_i = _kp("d20-su-g"), _kp("d20-su-i")
    su_pol_cb = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": k_su_g["comp"], "issuer": k_su_i["comp"]}}
    su_spk_cb, su_ws_cb = sl.compile_script_policy(su_pol_cb)
    assert su_ws_cb is not None
    der_sig_ok = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    for sel_lbl, sel_hex in [("zero-00", "00"), ("negzero-80", "80")]:
        ch_cb = copy.deepcopy(fx0["chain"])
        stx_cb = _h32(f"d20-su-stx-{sel_lbl}")
        utx_cb = _h32(f"d20-su-utx-{sel_lbl}")
        inv_ca_cb = _h32(f"d20-su-invca-{sel_lbl}")
        ch_cb["txs"][stx_cb] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": su_spk_cb.hex(), "spent_by_txid": utx_cb}}}
        ch_cb["txs"][utx_cb] = {
            "confirmed_height": 750002,
            "inputs": [{"prev_txid": stx_cb, "prev_vout": 0, "script_sig_hex": "", "witness": [der_sig_ok, sel_hex, su_ws_cb.hex()]}],
            "opreturn_hex": sl.encode_opreturn(0x11, inv_ca_cb).hex(),
            "outputs": {},
        }
        add(
            f"d20-dec4-cast-to-bool-{sel_lbl}-single-use-admit",
            ["SL-LDGR-004", "SL-LDGR-012"],
            "single_use_seal",
            {"chain": ch_cb, "invocation_content_addr": inv_ca_cb, "seal": {"script_policy": su_pol_cb, "txid": stx_cb, "vout": 0}, "use_txid": utx_cb},
            "ADMIT",
            None,
            f"D20-DEC-4: Consensus CastToBool falsy selector '{sel_hex}' selects branch 0 cleanly on single_use_1_of_2.",
        )

    # 3.3 D20-DEC-4: CastToBool '02' truthy selector on 0x0e guardian_slot_pending CSV witness -> ADMIT_WARD!
    of_cb0e = rm._base_origin_fixture()
    gp_cb0e = of_cb0e["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_cb0e = gp_cb0e["roster_seal"]["script_policy"]
    dly_cb0e = gp_cb0e["appointment_delay_blocks"]
    g_cb0e_s = _kp("d20-cb0e-gs")
    pend_cb0e = {"delay_blocks": dly_cb0e, "keys": {"challenger": gp_cb0e["challenger_pk"], "disposer": gp_cb0e["disposer_pk"], "guardian": g_cb0e_s["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}
    act_cb0e = {"keys": sl.canonical_branch_pair(gp_cb0e["disposer_pk"], g_cb0e_s["comp"]), "kind": "branch", "template": "either_of_2"}
    pend_cb0e_spk, pend_cb0e_ws = sl.compile_script_policy(pend_cb0e)
    assert pend_cb0e_ws is not None
    halt_cb0e = _h32("d20-cb0e-halt")
    tx0d_cb0e = _h32("d20-cb0e-0d")
    tx0e_cb0e = _h32("d20-cb0e-0e")
    g_cb0e_p = {
        "activation_mode": "appointed", "active_policy": act_cb0e, "effective_delay_blocks": dly_cb0e,
        "genesis": GENESIS_MAIN, "guardian": of_cb0e["origin_bundle"]["guardian_records"][0]["payload"]["guardian"],
        "issuer": of_cb0e["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "origin_id": of_cb0e["_origin_id"], "pending_policy": pend_cb0e, "pending_vout": 0,
        "prev_outpoint": {"txid": halt_cb0e, "vout": 0}, "revision": 1, "slot": 1, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g_cb0e = sl.sign_envelope(g_cb0e_p, [of_cb0e["_keys"]["reg_cred"]["sk"]])
    g_cb0e_ass = sl.sign_envelope(
        {"expires_at": of_cb0e["chain"]["now"] + 100000, "genesis": GENESIS_MAIN, "issued_at": of_cb0e["chain"]["now"] - 100, "network": "main", "nonce": _h32("d20-cb0e-ga"), "party_id": "g-cb0e", "party_name": "id/parent-a", "party_role": "guardian", "target_id": sl.object_id(g_cb0e_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1"},
        [of_cb0e["_keys"]["g1_gr"]["sk"]],
    )
    of_cb0e["origin_bundle"]["guardian_records"].append(g_cb0e)
    of_cb0e["origin_bundle"]["guardian_assents"].append(g_cb0e_ass)
    of_cb0e["chain"]["txs"][rm._h32("og1-init-0x12")]["outputs"]["0"]["spent_by_txid"] = halt_cb0e
    of_cb0e["chain"]["txs"][halt_cb0e] = {"confirmed_height": 749100, "inputs": [rm.make_policy_input(rm._h32("og1-init-0x12"), 0, of_cb0e["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"])], "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_cb0e), "spent_by_txid": tx0d_cb0e}}}
    of_cb0e["chain"]["txs"][tx0d_cb0e] = {"confirmed_height": 749110, "inputs": [rm.make_policy_input(halt_cb0e, 0, vac_cb0e)], "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(g_cb0e)).hex(), "outputs": {"0": {"script_pubkey_hex": pend_cb0e_spk.hex(), "spent_by_txid": tx0e_cb0e}}}
    of_cb0e["chain"]["txs"][tx0e_cb0e] = {
        "confirmed_height": 749110 + dly_cb0e, "version": 2,
        "inputs": [{"prev_txid": tx0d_cb0e, "prev_vout": 0, "prevout_script_pubkey_hex": pend_cb0e_spk.hex(), "script_sig_hex": "", "sequence": dly_cb0e, "witness": [der_sig_ok, "00", "80", pend_cb0e_ws.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x0E, sl.object_id(g_cb0e_p)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_cb0e)}},
    }
    add(
        "d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit",
        ["SL-LDGR-004", "SL-ORIG-007"],
        "origin_status",
        {"chain": of_cb0e["chain"], "expect_slot_states": {"1": "active"}, "origin_bundle": of_cb0e["origin_bundle"], "trusted_origin_issuer_pins": of_cb0e["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-4: Consensus CastToBool non-minimal falsy selectors '00' and '80' activate guardian_slot_pending 0x0e CSV branch cleanly.",
    )

    # 3.4 D20-DEC-6: Failed incoming guardian assent -> zero_authority (NOT contested_burned!)
    of_za = copy.deepcopy(of_cb0e)
    of_za["origin_bundle"]["guardian_assents"].pop()  # remove incoming guardian assent
    add(
        "d20-dec6-missing-incoming-guardian-assent-zero-authority-admit",
        ["SL-ORIG-007"],
        "origin_status",
        {"chain": of_za["chain"], "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": of_za["origin_bundle"], "trusted_origin_issuer_pins": of_za["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-6: Missing incoming guardian assent yields zero_authority (NOT contested_burned), leaving the slot cleanly replaceable via disposer halt.",
    )

    # 3.5 D20-DEC-8: 78-byte 0x0c decode + aborted_rec_invalid preserves B_1 + B_3 without B_1 JSON minimal backup!
    op_0c_78 = sl.encode_opreturn(0x0C, _h32("d20-0c-bid"), reg_txid_hex=_h32("d20-0c-reg"), reg_vout=0)
    assert len(op_0c_78) == 78
    add(
        "d20-dec8-78b-0x0c-frame-valid-decode-admit",
        ["SL-LDGR-010", "SL-ORIG-013"],
        "opreturn_decode",
        {"script_pubkey_hex": op_0c_78.hex()},
        "ADMIT",
        None,
        "D20-DEC-8: 78-byte self-describing 0x0c OP_RETURN (70B payload carrying target_reg_txid+vout) decodes cleanly.",
    )

    # 3.6 D20-DEC-8: On-chain invalid 0x0c (FIRSTUPDATE > h_rec) aborts (aborted_rec_invalid) keeping B_1 alive, then 2nd valid 0x0c promotes!
    of_ab0c = rm._base_origin_fixture()
    rec_s_ab = of_ab0c["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2_late_reg = {"txid": _h32("d20-ab0c-late-reg"), "vout": 0}
    b2_late_pol = {"kind": "key", "pk": _kp("d20-ab0c-late")["comp"]}
    b2_late = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-late", "network": "main",
        "next_recovery_policy": rec_s_ab["script_policy"], "next_recovery_vout": 0, "origin_id": of_ab0c["_origin_id"],
        "owner_policy": b2_late_pol, "registration": b2_late_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_ab0c["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    b2_ok_reg = {"txid": _h32("d20-ab0c-ok-reg"), "vout": 0}
    b2_ok_pol = {"kind": "key", "pk": _kp("d20-ab0c-ok")["comp"]}
    b2_ok = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-ok2", "network": "main",
        "next_recovery_policy": rec_s_ab["script_policy"], "next_recovery_vout": 0, "origin_id": of_ab0c["_origin_id"],
        "owner_policy": b2_ok_pol, "registration": b2_ok_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_ab0c["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    t_rec1_ab = _h32("d20-ab0c-rec1")
    t_rec2_ab = _h32("d20-ab0c-rec2")
    of_ab0c["chain"]["names"]["id/child-leo-late"] = sv.make_name_history("id/child-leo-late", b2_late_reg, b2_late_pol, {"link": {"origin": of_ab0c["_origin_id"]}}, first_height=749201, update_height=749205)  # cfu 749201 > h_rec 749200!
    of_ab0c["chain"]["names"]["id/child-leo-ok2"] = sv.make_name_history("id/child-leo-ok2", b2_ok_reg, b2_ok_pol, {"link": {"origin": of_ab0c["_origin_id"]}}, first_height=749450, update_height=749460)
    of_ab0c["chain"]["txs"][rec_s_ab["txid"]]["outputs"]["0"]["spent_by_txid"] = t_rec1_ab
    of_ab0c["chain"]["txs"][t_rec1_ab] = {
        "confirmed_height": 749200, "inputs": [rm.make_policy_input(rec_s_ab["txid"], 0, rec_s_ab["script_policy"])],
        "opreturn_hex": rm.encode_0c(b2_late).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_s_ab["script_policy"]), "spent_by_txid": t_rec2_ab}},
    }
    of_ab0c["chain"]["txs"][t_rec2_ab] = {
        "confirmed_height": 749500, "inputs": [rm.make_policy_input(t_rec1_ab, 0, rec_s_ab["script_policy"])],
        "opreturn_hex": rm.encode_0c(b2_ok).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_s_ab["script_policy"])}},
    }
    of_ab0c["origin_bundle"]["recovery_bindings"] = [b2_ok]
    add(
        "d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_ab0c["chain"], "expect_active_name": "id/child-leo-ok2", "origin_bundle": of_ab0c["origin_bundle"], "trusted_origin_issuer_pins": of_ab0c["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-8: On-chain invalid 0x0c (FIRSTUPDATE at 749201 > h_rec 749200) aborts (aborted_rec_invalid) preserving B_1, allowing subsequent valid 0x0c to promote B_2.",
    )

    # 3.7 D20-DEC-8: Minimal lifetime backup {origin/1, active B_2} omitting B_1 JSON (name_binding) at active_seq > 1 -> ADMIT_WARD!
    of_minb = copy.deepcopy(of_ab0c)
    of_minb["origin_bundle"].pop("name_binding", None)
    add(
        "d20-dec8-minimal-backup-active-b2-without-b1-json-admit",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_minb["chain"], "expect_active_name": "id/child-leo-ok2", "origin_bundle": of_minb["origin_bundle"], "trusted_origin_issuer_pins": of_minb["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-8 (R19-5 H1): Minimal backup {origin/1, active B_k} omitting historical B_1 JSON (name_binding) at active_seq=2 verifies strictly from 78B 0x0c on chain.",
    )

    # =========================================================================
    # SECTION 4: D20-DEC-9 & D20-FIX-01..39 Targeted Security Regressions
    # =========================================================================
    # 4.1 D20-DEC-9: seq == 4096 with terminal=False -> CHAIN_FRAME_INVALID
    cp_4096_nt_tx = _h32("d20-cp4096-nt-tx")
    cp_4096_nt = {**ho1["l1_cp1_env"]["payload"], "seq": 4096, "terminal": False, "prev_checkpoint_id": _h32("p4095"), "prev_log_outpoint": {"txid": _h32("t4095"), "vout": 1}}
    cp_4096_nt_env = sl.sign_envelope(cp_4096_nt, [ho1["eco"]["iss_role"]["sk"]])
    ch_4096_nt = copy.deepcopy(ho1["eco"]["chain_at_cp1"])
    ch_4096_nt["txs"][cp_4096_nt_tx] = {"confirmed_height": 749990, "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_4096_nt_env)).hex(), "outputs": {"1": {"script_pubkey_hex": ho1["spk_seal"]}}}
    add(
        "d20-dec9-log-seq-4096-nonterminal-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_4096_nt, "checkpoint": cp_4096_nt_env, "checkpoint_txid": cp_4096_nt_tx},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-DEC-9: seallink-log-checkpoint/1 with seq == 4096 and terminal == false MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 4.2 D20-DEC-9: 32-of-32 (> 8192 B, <= 16384 B) seallink-end/1, log-revocation/1, log-reinstatement/1 -> ADMIT!
    pairs_32 = sorted(((sl.xonly_pubkey(sk), sk) for sk in (sl.deterministic_privkey(f"d20-32of32-{i}") for i in range(32))), key=lambda x: x[0])
    pks_32 = [p for p, _ in pairs_32]
    sks_32 = [s for _, s in pairs_32]
    of_32end = rm._base_origin_fixture()
    iss_32_p = {**of_32end["origin_bundle"]["origin"]["payload"]["issuer"], "role_policy": {"m": 32, "pks": pks_32}}
    # Make seallink-end/1 signed by 32 keys (~11.8 KB > 8192 B, <= 16384 B)
    end32_p = {
        "basis_sha256": _h32("d20-end32-b"), "genesis": GENESIS_MAIN, "issued_at": now0 - 100,
        "issuer": iss_32_p, "network": "main", "origin_id": of_32end["_origin_id"], "reason": "death",
        "status_prev_outpoint": {"txid": of_32end["origin_bundle"]["origin"]["payload"]["status_seal"]["txid"], "vout": 0},
        "type": "seallink-end/1",
    }
    end32_env = sl.sign_envelope(end32_p, sks_32)
    assert 8192 < len(sl.jcs_encode(end32_env)) <= 16384
    add(
        "d20-dec9-32of32-16kb-end-wire-admit",
        ["SL-WIRE-005", "SL-ORIG-005"],
        "raw_wire",
        {"object": end32_env},
        "ADMIT",
        None,
        "D20-DEC-9 (R19-5 B1): 32-of-32 seallink-end/1 (> 8192 B, <= 16384 B) passes wire/schema verification cleanly.",
    )
    rev32_p = {
        "denial_key": f"act:{_h32('d20-rev32-act')}|*", "genesis": GENESIS_MAIN, "issued_at": now0 - 100,
        "issuer": iss_32_p, "log_id": ho1["l1_id"], "network": "main", "reason_code": "compromised",
        "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }
    rev32_env = sl.sign_envelope(rev32_p, sks_32)
    assert 8192 < len(sl.jcs_encode(rev32_env)) <= 16384
    add(
        "d20-dec9-32of32-16kb-log-revocation-wire-admit",
        ["SL-WIRE-005", "SL-CONT-012"],
        "raw_wire",
        {"object": rev32_env},
        "ADMIT",
        None,
        "D20-DEC-9 (R19-5 B1): 32-of-32 seallink-log-revocation/1 (> 8192 B, <= 16384 B) passes wire/schema verification cleanly.",
    )
    reinst32_p = {
        "denial_key": f"act:{_h32('d20-rev32-act')}|*", "genesis": GENESIS_MAIN, "issued_at": now0 - 50,
        "issuer": iss_32_p, "log_id": ho1["l1_id"], "network": "main", "prev_record_id": sl.object_id(rev32_p),
        "reason_code": "cleared", "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }
    reinst32_env = sl.sign_envelope(reinst32_p, sks_32)
    assert 8192 < len(sl.jcs_encode(reinst32_env)) <= 16384
    add(
        "d20-dec9-32of32-16kb-log-reinstatement-wire-admit",
        ["SL-WIRE-005", "SL-CONT-012"],
        "raw_wire",
        {"object": reinst32_env},
        "ADMIT",
        None,
        "D20-DEC-9 (R19-5 B1): 32-of-32 seallink-log-reinstatement/1 (> 8192 B, <= 16384 B) passes wire/schema verification cleanly.",
    )

    # 4.3 D20-DEC-9: Grant stop_txid in notary_mode="none" -> WIRE_MEMBER
    g_stop_none = copy.deepcopy(fx0["bundle"]["grants"][0]["payload"])
    g_stop_none["delegate"] = {
        "max_depth": 1,
        "template": {
            "notary_mode": "none",
            "stop_first": 0,
            "stop_script_policy": fx0["_alice_owner_pol"],
            "stop_txid": _h32("d20-bad-stop-none"),
        },
    }
    add(
        "d20-dec9-grant-stop-coin-in-notary-mode-none-refuse",
        ["SL-GRNT-004"],
        "raw_wire",
        {"object": sl.sign_envelope(g_stop_none, [fx0["_keys"]["alice_gr"]["sk"]])},
        "REFUSE",
        "WIRE_MEMBER",
        "D20-DEC-9 (R19-2 H12): Grant declaring stop_txid/stop_first/stop_script_policy under notary_mode='none' refuses WIRE_MEMBER.",
    )

    # 4.4 D20-DEC-9: Statement-head signer_class partitioning (device seq=2^53-1 cannot DoS owner link.grant seq=1!)
    fx_sc = rm._base_invocation_fixture()
    k_sc_dev = _kp("d20-sc-dev")
    k_sc_dseal = _kp("d20-sc-dseal")
    sc_dseal_pol = {"kind": "key", "pk": k_sc_dseal["comp"]}
    sc_dseal_tx = _h32("d20-sc-dseal-tx")
    fx_sc["chain"]["txs"][sc_dseal_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(sc_dseal_pol)}}}
    sc_dhead, sc_dproofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": k_sc_dev["xonly"], "label": "hw-l2", "presence": True, "seal": {"script_policy": sc_dseal_pol, "txid": sc_dseal_tx, "vout": 0}}],
    )
    sc_man = copy.deepcopy(fx_sc["_alice_man"])
    sc_man["sets"] = {"devices": {"seq": 1, "sha256": sl.content_addr(sc_dhead)}}
    sc_man_h = sl.content_addr(sc_man)
    fx_sc["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_sc["_alice_reg"], fx_sc["_alice_owner_pol"],
        {"link": {"grant": fx_sc["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sc_man_h, "s": 1}},
        first_height=748000, update_height=749000,
    )
    fx_sc["chain"]["manifests"][sc_man_h] = sc_man
    st_dev_max = sl.sign_envelope(
        {
            "body_sha256": _h32("d20-sc-dev-body"), "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_sc["_alice_owner_pol"], "registration": fx_sc["_alice_reg"]},
            "network": "main", "not_after": now0 + 3600, "not_before": now0 - 100, "seq": (1 << 53) - 1,
            "statement_kind": "config-section", "subject": {"host_id": "id/station-a", "section": "bio"}, "type": "seallink-statement/1",
        },
        [k_sc_dev["sk"]],
    )
    st_role_1 = sl.sign_envelope(
        {
            "body_sha256": _h32("d20-sc-role-body"), "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_sc["_alice_owner_pol"], "registration": fx_sc["_alice_reg"]},
            "network": "main", "not_after": now0 + 3600, "not_before": now0 - 99, "seq": 1,
            "statement_kind": "config-section", "subject": {"host_id": "id/station-a", "section": "bio"}, "type": "seallink-statement/1",
        },
        [fx_sc["_keys"]["alice_gr"]["sk"]],
    )
    add(
        "d20-dec9-statement-head-signer-class-device-cannot-dos-role-admit",
        ["SL-IDEN-009"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d20-sc-j")},
            "steps": [
                {"chain": fx_sc["chain"], "device_proof": sc_dproofs[0], "kind": "statement", "label": "dev-max-seq", "local_host_id": "id/station-a", "owner_manifest": sc_man, "statement": st_dev_max, "trust_root_pin": {"name": "id/alice", "owner_policy": fx_sc["_alice_owner_pol"], "registration": fx_sc["_alice_reg"]}, "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": fx_sc["chain"], "kind": "statement", "label": "role-seq-1-succeeds", "local_host_id": "id/station-a", "owner_manifest": sc_man, "statement": st_role_1, "want_refusal": None, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT",
        None,
        "D20-DEC-9 (R19-4 M-21): Statement-head high-water is partitioned by signer_class ('device' vs 'role') so an L1 device publishing seq=2^53-1 cannot DoS owner link.grant seq=1.",
    )

    # 4.5 D20-FIX-11: 0x0b(role="log_seal", log_id=L1) propagates across handover L1 -> L2 AND survives NAME_EXPIRED!
    ch_0b_ho = copy.deepcopy(ho1["ch"])
    iss_u_ho = ch_0b_ho["names"][ho1["eco"]["iss_name"]]["updates"]
    iss_prev_u = iss_u_ho[-1]
    brk_ho_ls = {
        "genesis": GENESIS_MAIN, "h_c": 749975,
        "issuer": {"name": ho1["eco"]["iss_name"], "registration": ho1["eco"]["iss_reg"]},
        "log_id": ho1["l1_id"], "name_input": {"txid": iss_prev_u["txid"], "vout": iss_prev_u["vout"]},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    op_0b_ls = sl.encode_opreturn(0x0B, sl.signing_digest(brk_ho_ls).hex(), h_c=749975).hex()
    iss_0b_tx = _h32("d20-0b-ls-ho-tx")
    iss_u_ho.append({
        "confirmed_height": 749990, "op": "NAME_UPDATE", "opreturn_hex": op_0b_ls,
        "output_script_hex": iss_prev_u["output_script_hex"], "owner_policy": iss_prev_u["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": iss_prev_u["txid"], "vout": iss_prev_u["vout"], "witness_policy": iss_prev_u["owner_policy"]},
        "txid": iss_0b_tx, "vout": 0,
    })
    add(
        "d20-fix11-0x0b-log-seal-propagates-across-handover-l1-to-l2-refuse",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_0b_ho,
            "checkpoint": ho1["l2_cp1_env"],
            "checkpoint_txid": ho1["l2_cp1_tx"],  # h=749980 >= h_c=749975!
            "predecessor_chain": [{"checkpoint": ho1["l1_cp2_env"], "checkpoint_txid": ho1["l1_cp2_tx"]}],
            "trusted_epoch_anchor": tea_l1_nt,
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "D20-FIX-11 (R19-10 H-01): Scoped 0x0b(role='log_seal', log_id=L1, h_c=749975) propagates across handover L1->L2 and refuses L2 checkpoint at h=749980 with CRED_ISSUER_CLOSED.",
    )
    ch_0b_exp = copy.deepcopy(ch_d1_ho)
    ch_0b_exp["names"][ho1["eco"]["iss_name"]] = copy.deepcopy(ch_0b_ho["names"][ho1["eco"]["iss_name"]])
    ch_0b_exp["names"][ho1["eco"]["iss_name"]]["expired"] = True
    ch_0b_exp["txs"][iss_0b_tx] = {
        "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(iss_prev_u["txid"], iss_prev_u["vout"], iss_prev_u["owner_policy"])],
        "outputs": {
            "0": {"script_pubkey_hex": iss_prev_u["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_0b_ls, "value_sat": 0},
        },
        "version": 0x7100,
    }
    rm.sync_chain_tip(ch_0b_exp, 786000, _h32("d20-0b-exp-tip"))
    add(
        "d20-fix11-0x0b-log-seal-survives-name-expired-refuse",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_0b_exp,
            "fraud": {
                "cp_next_raw_hex": raw_bad_cp.hex(),
                "cp_next_txid": bad_l2_tx,
                "cp_prev": ho1["l1_cp2_env"],
                "cp_prev_txid": ho1["l1_cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho1["l2_gen_op"],
                "log_id": ho1["l2_id"],
                "network": "main",
                "predecessor_log_id": ho1["l1_id"],
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "D20-FIX-11 (R19-9 B-06): 0x0b(role='log_seal') freeze scan survives NAME_EXPIRED on the issuer's name, blocking post-freeze Mode 4 fraud.",
    )

    # 4.6 D20-FIX-16: Notary 0x05 withdrawal_doc verification (valid -> CRED_REVOKED_FOR_CAUSE; mismatch -> CHAIN_FRAME_INVALID)
    not_iss_own, not_iss_role, not_seal_k = _kp("d20-n05-own"), _kp("d20-n05-role"), _kp("d20-n05-seal")
    not_iss_pol, not_seal_pol = {"kind": "key", "pk": not_iss_own["comp"]}, {"kind": "key", "pk": not_seal_k["comp"]}
    not_iss_reg = {"txid": _h32("d20-n05-reg"), "vout": 0}
    not_seal_tx, not_anc_tx, not_w_tx = _h32("d20-n05-seal-tx"), _h32("d20-n05-anc-tx"), _h32("d20-n05-w-tx")
    not_act_p = {
        "act_kind": "child-within-parent", "attested_at": now0 - 200,
        "details": {"child_grant_id": _h32("d20-n05-cg"), "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": _h32("d20-n05-pg")},
        "genesis": GENESIS_MAIN, "lifecycle": "revocable", "network": "main",
        "notary": {"name": "id/d20-notary-w", "owner_policy": not_iss_pol, "registration": not_iss_reg, "role_policy": {"m": 1, "pks": [not_iss_role["xonly"]]}},
        "notary_seal": {"script_policy": not_seal_pol, "txid": not_seal_tx, "vout": 0},
        "target_sha256": _h32("d20-n05-cg"), "tip_hash": fx0["chain"]["tip_hash"], "tip_height": fx0["chain"]["tip_height"],
        "type": "seallink-notary/1",
    }
    not_act_env = sl.sign_envelope(not_act_p, [not_iss_role["sk"]])
    not_act_id = sl.object_id(not_act_p)
    w_doc_p = {
        "cause_sha256": _h32("d20-n05-cause"), "credential_id": not_act_id,
        "genesis": GENESIS_MAIN, "type": "seallink-credential-withdrawal/1",
    }
    w_doc_bad = {**w_doc_p, "cause_sha256": _h32("d20-n05-wrong-cause")}
    ch_n05 = copy.deepcopy(fx0["chain"])
    ch_n05["names"]["id/d20-notary-w"] = sv.make_name_history("id/d20-notary-w", not_iss_reg, not_iss_pol, {"link": {"notary": not_iss_role["xonly"]}}, first_height=748000, update_height=749000)
    ch_n05["txs"][not_seal_tx] = {"confirmed_height": 749500, "outputs": {"0": {"script_pubkey_hex": _spk_hex(not_seal_pol), "spent_by_txid": not_w_tx}}}
    ch_n05["txs"][not_anc_tx] = {"confirmed_height": 749510, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(not_act_env)).hex(), "outputs": {}}
    ch_n05["txs"][not_w_tx] = {
        "confirmed_height": 749600, "inputs": [rm.make_policy_input(not_seal_tx, 0, not_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x05, sl.signing_digest(w_doc_p).hex()).hex(), "outputs": {},
    }
    add(
        "d20-fix16-notary-0x05-withdrawal-doc-valid-revoked-for-cause",
        ["SL-CONT-008"],
        "notary_act",
        {"anchor_txid": not_anc_tx, "chain": ch_n05, "journal": {"journal_id": _h32("d20-n05-j1")}, "notary": not_act_env, "withdrawal_doc": w_doc_p},
        "REFUSE",
        "CRED_REVOKED_FOR_CAUSE",
        "D20-FIX-16: Revocable notary act spent with 0x05 and matching withdrawal_doc MUST refuse CRED_REVOKED_FOR_CAUSE.",
    )
    add(
        "d20-fix16-notary-0x05-withdrawal-doc-mismatch-frame-invalid",
        ["SL-CONT-008"],
        "notary_act",
        {"anchor_txid": not_anc_tx, "chain": ch_n05, "journal": {"journal_id": _h32("d20-n05-j2")}, "notary": not_act_env, "withdrawal_doc": w_doc_bad},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D20-FIX-16: Revocable notary act spent with 0x05 and mismatched withdrawal_doc digest MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 4.7 D20-FIX-04: 0x10 cancel during pending_rec on origin with majority_commitment omitting opened_majority_unix -> ORIGIN_STATUS_INCOMPLETE!
    of_f04 = rm._base_origin_fixture()
    rec_s_f04 = of_f04["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2_f04_reg = {"txid": _h32("d20-f04-b2-reg"), "vout": 0}
    b2_f04_pol = {"kind": "key", "pk": _kp("d20-f04-b2")["comp"]}
    b2_f04 = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-f04", "network": "main",
        "next_recovery_policy": rec_s_f04["script_policy"], "next_recovery_vout": 0, "origin_id": of_f04["_origin_id"],
        "owner_policy": b2_f04_pol, "registration": b2_f04_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_f04["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    b2_f04_id = sl.object_id(b2_f04)
    t_rec_f04 = _h32("d20-f04-rec-tx")
    of_f04["chain"]["names"]["id/child-leo-f04"] = sv.make_name_history("id/child-leo-f04", b2_f04_reg, b2_f04_pol, {"link": {"origin": of_f04["_origin_id"]}}, first_height=749080, update_height=749090)
    of_f04["chain"]["txs"][rec_s_f04["txid"]]["outputs"]["0"]["spent_by_txid"] = t_rec_f04
    of_f04["chain"]["txs"][t_rec_f04] = {
        "confirmed_height": 749100, "inputs": [rm.make_policy_input(rec_s_f04["txid"], 0, rec_s_f04["script_policy"])],
        "opreturn_hex": rm.encode_0c(b2_f04).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_s_f04["script_policy"])}},
    }
    u_b1_f04 = of_f04["chain"]["names"]["id/child-leo"]["updates"]
    p_b1_f04 = u_b1_f04[-1]
    u_b1_f04.append({
        "confirmed_height": 749110, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, b2_f04_id).hex(),
        "output_script_hex": p_b1_f04["output_script_hex"], "owner_policy": p_b1_f04["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": p_b1_f04["txid"], "vout": 0, "witness_policy": p_b1_f04["owner_policy"]},
        "txid": _h32("d20-f04-0x10"), "vout": 0,
    })
    of_f04["origin_bundle"]["recovery_bindings"] = [b2_f04]
    of_f04["origin_bundle"].pop("opened_majority_unix", None)
    of_f04["origin_bundle"].pop("majority_salt_hex", None)
    add(
        "d20-fix04-0x10-during-pending-rec-omitted-majority-refuse",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_f04["chain"], "origin_bundle": of_f04["origin_bundle"], "trusted_origin_issuer_pins": of_f04["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D20-FIX-04: Omitting opened_majority_unix when a 0x10 occurred during pending_rec on an origin with majority_commitment MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )

    # 4.8 D20-FIX-05: 0x10 cancellation on B_2 while awaiting_activation is DENIED (ignored), keeping B_2 awaiting activation!
    rb_f05 = bd11._build_autonomous_origin_rebind_fixture("d20-f05", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    u_b2_f05 = rb_f05["chain"]["names"]["id/alice-v2"]["updates"]
    p_b2_f05 = u_b2_f05[-1]
    u_b2_f05.append({
        "confirmed_height": 749650, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, rb_f05["_b2_id"]).hex(),
        "output_script_hex": p_b2_f05["output_script_hex"], "owner_policy": p_b2_f05["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": p_b2_f05["txid"], "vout": 0, "witness_policy": p_b2_f05["owner_policy"]},
        "txid": _h32("d20-f05-b2-0x10"), "vout": 0,
    })
    add(
        "d20-fix05-0x10-denied-while-awaiting-activation-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_f05["chain"], "origin_bundle": rb_f05["origin_bundle"], "trusted_origin_issuer_pins": rb_f05["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "D20-FIX-05: 0x10 on B_2 while awaiting_activation is ignored (B_2 remains promoted and awaiting Step-3 activation -> ORIGIN_BINDING_INVALID).",
    )

    # 4.9 D20-FIX-06: Durable halted guardian keyed by immutable (origin_id, outpoint) survives 0x0f slot renumbering (slot 1 -> slot 2)!
    of_f06 = rm._base_origin_fixture()
    gp_f06 = of_f06["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_f06 = gp_f06["roster_seal"]["script_policy"]
    g1_id_f06 = sl.object_id(of_f06["origin_bundle"]["guardian_records"][0]["payload"])
    g1_op_f06 = {"txid": rm._h32("og1-init-0x12"), "vout": 0}
    rost_f06_p = {
        "arbiter_pk": gp_f06["arbiter_pk"], "challenger_pk": gp_f06["challenger_pk"], "disposer_pk": gp_f06["disposer_pk"],
        "effective_delay_blocks": 144, "genesis": GENESIS_MAIN, "issuer": of_f06["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_f06, "next_roster_vout": 0, "origin_id": of_f06["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": gp_f06["roster_seal"]["txid"], "vout": 0},
        "quorums": {k: {"den": 2, "min": 1, "num": 1} for k in gp_f06["quorums"]}, "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "new_vacant", "new_vacant_policy": vac_f06, "new_vacant_vout": 1, "slot": 1},
            {"action": "retain_active", "active_outpoint": g1_op_f06, "guardian_id": g1_id_f06, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    rost_f06 = sl.sign_envelope(rost_f06_p, [of_f06["_keys"]["reg_cred"]["sk"]])
    rtx_f06 = _h32("d20-f06-rtx")
    of_f06["chain"]["txs"][gp_f06["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_f06
    of_f06["chain"]["txs"][rtx_f06] = {
        "confirmed_height": 749600, "inputs": [rm.make_policy_input(gp_f06["roster_seal"]["txid"], 0, vac_f06)],
        "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost_f06)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_f06)}, "1": {"script_pubkey_hex": _spk_hex(vac_f06)}},
    }
    of_f06["origin_bundle"]["roster_records"] = [rost_f06]
    # Persisted closure recorded under slot=1 on immutable (origin_id, g1_op_f06) BEFORE 0x0f renumbered g1 to slot=2!
    j_f06 = sv.FencedJournal(_h32("d20-f06-j"), chain_scope=("main", GENESIS_MAIN))
    j_f06.record_closure({"origin_id": of_f06["_origin_id"], "outpoint": g1_op_f06, "subject_kind": "guardian_slot"}, "SEAL_SPENT", observed_at=now0 - 50, observed_height=749700)
    wa_f06 = sl.sign_guardian_envelope(
        {"expires_at": now0 + 5000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_f06["_origin_id"], "revision": 2, "ward_name": "id/child-leo"}, "issued_at": now0 - 50, "network": "main", "nonce": _h32("d20-f06-wa"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(of_f06["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
        [{"guardian_name": "id/parent-a", "revision": 2, "signers": [of_f06["_keys"]["g1_gr"]["sk"]], "slot": 2}],
    )
    add(
        "d20-fix06-durable-halted-guardian-survives-0x0f-slot-renumbering-refuse",
        ["SL-ORIG-006", "SL-ORIG-014"],
        "assent",
        {"assent": wa_f06, "chain": of_f06["chain"], "contract": of_f06["contract"], "journal": {"closures": j_f06.closures, "journal_id": j_f06.journal_id}, "origin_bundle": of_f06["origin_bundle"], "trusted_origin_issuer_pins": of_f06["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D20-FIX-06 (R19-10 B-03): Persisted guardian_slot closure keyed by immutable (origin_id, outpoint) survives 0x0f retain_active slot renumbering (1 -> 2), refusing GUARDIAN_INACTIVE.",
    )

    # 4.10 D20-FIX-13: Single-use grant with unsettled reservation under a DIFFERENT invocation_id -> INVOKE_REPLAY!
    fx_su_ur = rm._base_invocation_fixture()
    su_pol_ur = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": k_su_g["comp"], "issuer": k_su_i["comp"]}}
    su_spk_ur, su_ws_ur = sl.compile_script_policy(su_pol_ur)
    assert su_ws_ur is not None
    su_tx_ur = _h32("d20-su-ur-seal")
    gp_ur = copy.deepcopy(fx_su_ur["bundle"]["grants"][0]["payload"])
    gp_ur["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": su_pol_ur, "txid": su_tx_ur, "vout": 0}}
    rm._reanchor_grant(fx_su_ur, gp_ur)
    gid_ur = sl.object_id(gp_ur)
    fx_su_ur["chain"]["txs"][su_tx_ur] = {"confirmed_height": 749995, "outputs": {"0": {"script_pubkey_hex": su_spk_ur.hex()}, "1": {"script_pubkey_hex": _spk_hex(fx_su_ur["_alice_owner_pol"])}}}
    iss_tx_ur = fx_su_ur["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_su_ur["chain"]["txs"][iss_tx_ur]["inputs"] = [sv.make_segwit_input(su_tx_ur, 1, witness_extra=[fx_su_ur["_keys"]["alice_own"]["comp"]])]
    fx_su_ur["chain"]["txs"][rm._h32("alice-seal-tx")]["outputs"]["1"].pop("spent_by_txid", None)
    use_tx_ur = _h32("d20-su-ur-use")
    fx_su_ur["chain"]["txs"][su_tx_ur]["outputs"]["0"]["spent_by_txid"] = use_tx_ur
    fx_su_ur["chain"]["txs"][use_tx_ur] = {
        "confirmed_height": 750002,
        "inputs": [{"prev_txid": su_tx_ur, "prev_vout": 0, "script_sig_hex": "", "witness": [der_sig_ok, "", su_ws_ur.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(fx_su_ur["invocation"])).hex(),
        "outputs": {},
    }
    fx_su_ur["use_txid"] = use_tx_ur
    fx_su_ur["journal"]["initial_entries"] = [{
        "kind": "reservation",
        "body": {
            "action": "mail/read", "expires_at": now0 + 300, "grant_id": gid_ur,
            "invocation_id": _h32("d20-other-inv"), "nonce": _h32("d20-other-nonce"),
            "recorded_at": now0, "reservations": [],
            "single_use": True, "use_txid": use_tx_ur,
        },
    }]
    add(
        "d20-fix13-single-use-unsettled-reservation-diff-inv-refuse",
        ["SL-GRNT-006", "SL-GRNT-007"],
        "invocation",
        fx_su_ur,
        "REFUSE",
        "INVOKE_REPLAY",
        "D20-FIX-13: Single-use grant with an unsettled reservation under a different invocation_id MUST refuse INVOKE_REPLAY.",
    )

    # 4.11 D20-FIX-13: session-open(op="extend") MUST check existing opener_auth_seal AND never overwrite it!
    fx_ext = rm._base_invocation_fixture()
    k_dev_a, k_dev_b = _kp("d20-ext-deva"), _kp("d20-ext-devb")
    k_sa, k_sb = _kp("d20-ext-sa"), _kp("d20-ext-sb")
    pol_sa, pol_sb = {"kind": "key", "pk": k_sa["comp"]}, {"kind": "key", "pk": k_sb["comp"]}
    tx_sa, tx_sb = _h32("d20-ext-tx-sa"), _h32("d20-ext-tx-sb")
    fx_ext["chain"]["txs"][tx_sa] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_sa)}}}
    fx_ext["chain"]["txs"][tx_sb] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_sb)}}}
    ext_ahead, ext_aproofs = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [
            {"alg": "bip340", "key": k_dev_a["xonly"], "label": "dev-a", "seal": {"script_policy": pol_sa, "txid": tx_sa, "vout": 0}},
            {"alg": "bip340", "key": k_dev_b["xonly"], "label": "dev-b", "seal": {"script_policy": pol_sb, "txid": tx_sb, "vout": 0}},
        ],
    )
    ag_man_ext = copy.deepcopy(fx_ext["bundle"]["recipient_manifest"])
    ag_man_ext["sets"] = {"auth": {"seq": 1, "sha256": sl.content_addr(ext_ahead)}}
    ag_man_ext_h = sl.content_addr(ag_man_ext)
    fx_ext["chain"]["names"]["id/alice-acct-agent"] = sv.make_name_history(
        "id/alice-acct-agent", fx_ext["chain"]["names"]["id/alice-acct-agent"]["registration"],
        fx_ext["chain"]["names"]["id/alice-acct-agent"]["updates"][0]["owner_policy"],
        {"m": {"h": ag_man_ext_h, "s": 1}}, first_height=748000, update_height=749000,
    )
    fx_ext["chain"]["manifests"][ag_man_ext_h] = ag_man_ext
    gp_ext = copy.deepcopy(fx_ext["bundle"]["grants"][0]["payload"])
    gp_ext["recipient"] = {
        "mode": "name",
        "name": "id/alice-acct-agent",
        "owner_policy": fx_ext["chain"]["names"]["id/alice-acct-agent"]["updates"][0]["owner_policy"],
        "registration": fx_ext["chain"]["names"]["id/alice-acct-agent"]["registration"],
    }
    rm._reanchor_grant(fx_ext, gp_ext)
    iss_ext = fx_ext["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    gid_ext = sl.object_id(gp_ext)
    so_open_a = sl.sign_envelope(
        {"executor": gp_ext["executor"], "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "network": "main", "nonce": _h32("d20-ext-n1"), "op": "open", "proof_path": [{"grant_id": gid_ext, "issuance_txid": iss_ext}], "quotas": [], "slot_binding": "slot:ext", "type": "seallink-session-open/1"},
        [k_dev_a["sk"]],
    )
    sess_id_ext = sl.object_id(so_open_a["payload"])
    so_ext_b = sl.sign_envelope(
        {"executor": gp_ext["executor"], "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0, "network": "main", "nonce": _h32("d20-ext-n2"), "op": "extend", "proof_path": [{"grant_id": gid_ext, "issuance_txid": iss_ext}], "quotas": [], "session_id": sess_id_ext, "slot_binding": "slot:ext", "type": "seallink-session-open/1"},
        [k_dev_b["sk"]],
    )
    ch_ext_rev_a = copy.deepcopy(fx_ext["chain"])
    sp_sa = _h32("d20-ext-sp-sa")
    ch_ext_rev_a["txs"][tx_sa]["outputs"]["0"]["spent_by_txid"] = sp_sa
    ch_ext_rev_a["txs"][sp_sa] = {"confirmed_height": 750005, "inputs": [rm.make_policy_input(tx_sa, 0, pol_sa)], "outputs": {}}
    b_ext_a = {**fx_ext["bundle"], "manifests": {**fx_ext["bundle"]["manifests"], ag_man_ext_h: ag_man_ext}, "recipient_auth_proof": ext_aproofs[0], "recipient_manifest": ag_man_ext}
    b_ext_b = {**fx_ext["bundle"], "manifests": {**fx_ext["bundle"]["manifests"], ag_man_ext_h: ag_man_ext}, "recipient_auth_proof": ext_aproofs[1], "recipient_manifest": ag_man_ext}
    add(
        "d20-fix13-session-extend-revoked-opener-auth-seal-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": fx_ext["executor_cfg"],
            "journal": {"journal_id": _h32("d20-ext-j")},
            "steps": [
                {"bundle": b_ext_a, "chain": fx_ext["chain"], "kind": "session_open", "label": "open-dev-a", "session_open": so_open_a, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bundle": b_ext_b, "chain": ch_ext_rev_a, "kind": "session_open", "label": "extend-dev-b-after-a-spent-refuse", "session_open": so_ext_b, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "D20-FIX-13 (R19-10 H-08): session-open(op='extend') signed by Device B after opener Device A's auth seal is spent MUST refuse SESSION_INVALID (cannot launder opener_auth_seal).",
        module="bearer-sessions",
    )

    # 4.12 D20-FIX-23: mail/send raw_body_hex positive ADMIT & mismatch REFUSE + agent/brief positive ADMIT + window_only positive ADMIT!
    fx_ms = rm._base_invocation_fixture()
    body_bytes = b"Subject: Invoice\r\n\r\nHello Alice."
    body_sha = sl.sha256(body_bytes).hex()
    gp_ms = copy.deepcopy(fx_ms["bundle"]["grants"][0]["payload"])
    gp_ms["capabilities"] = [{
        "action": "mail/send",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}],
        "target": "mailbox:id/alice:work",
        "where": {"to": {"suffix": "@example.org"}},
    }]
    rm._reanchor_grant(fx_ms, gp_ms)
    inv_ms_p = copy.deepcopy(fx_ms["invocation"]["payload"])
    inv_ms_p["action"] = "mail/send"
    inv_ms_p["arguments"] = {"body_sha256": body_sha, "size_bytes": str(len(body_bytes)), "subject": "Invoice", "to": "bob@example.org"}
    fx_ms["invocation"] = sl.sign_envelope(inv_ms_p, [fx_ms["_keys"]["agent_req"]["sk"]])
    fx_ms["actual_message_meta"] = {}
    fx_ms["raw_body_hex"] = body_bytes.hex()
    add(
        "d20-fix23-mail-send-raw-body-hex-match-admit",
        ["SL-GRNT-006"],
        "invocation",
        fx_ms,
        "ADMIT",
        None,
        "D20-FIX-23 (R19-4 M-26): mail/send invocation with raw_body_hex matching arguments.body_sha256 admits cleanly.",
    )
    fx_ms_bad = copy.deepcopy(fx_ms)
    fx_ms_bad["raw_body_hex"] = b"Tampered body!".hex()
    add(
        "d20-fix23-mail-send-raw-body-hex-mismatch-refuse",
        ["SL-GRNT-006"],
        "invocation",
        fx_ms_bad,
        "REFUSE",
        "INVOKE_CONSTRAINT_FAILED",
        "D20-FIX-23 (R19-4 M-26): mail/send invocation whose raw_body_hex does not match arguments.body_sha256 MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )

    # Positive agent/brief with raw_brief_hex match & mismatch!
    fx_ab = rm._base_invocation_fixture()
    brief_bytes = b"Daily summary: 3 invoices approved."
    brief_sha = sl.sha256(brief_bytes).hex()
    gp_ab = copy.deepcopy(fx_ab["bundle"]["grants"][0]["payload"])
    gp_ab["capabilities"] = [{
        "action": "agent/brief",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/mail-host-a:slot1", "unit": "starts", "window": "term"}],
        "target": "station:id/mail-host-a:slot1",
        "where": {"artifact_channel": {"eq": "daily"}},
    }]
    rm._reanchor_grant(fx_ab, gp_ab)
    inv_ab_p = copy.deepcopy(fx_ab["invocation"]["payload"])
    inv_ab_p["action"] = "agent/brief"
    inv_ab_p["target"] = "station:id/mail-host-a:slot1"
    inv_ab_p["arguments"] = {"artifact_channel": "daily", "brief_sha256": brief_sha, "max_duration_sec": "300", "task_id": "task-1"}
    fx_ab["invocation"] = sl.sign_envelope(inv_ab_p, [fx_ab["_keys"]["agent_req"]["sk"]])
    fx_ab["executor_cfg"]["station_slot_bindings"] = {"station:id/mail-host-a:slot1": [fx_ab["executor_cfg"]["mailbox_bindings"]["mailbox:id/alice:work"]]}
    fx_ab["actual_message_meta"] = {"artifact_channel": "daily"}
    fx_ab["raw_brief_hex"] = brief_bytes.hex()
    add(
        "d20-fix23-agent-brief-raw-brief-hex-match-admit",
        ["SL-GRNT-006"],
        "invocation",
        fx_ab,
        "ADMIT",
        None,
        "D20-FIX-23 / R19-4 M-20: Positive agent/brief invocation with raw_brief_hex matching arguments.brief_sha256 admits cleanly.",
    )
    fx_ab_bad = copy.deepcopy(fx_ab)
    fx_ab_bad["raw_brief_hex"] = b"tampered brief".hex()
    add(
        "d20-fix23-agent-brief-raw-brief-hex-mismatch-refuse",
        ["SL-GRNT-006"],
        "invocation",
        fx_ab_bad,
        "REFUSE",
        "INVOKE_CONSTRAINT_FAILED",
        "D20-FIX-23: agent/brief invocation with mismatched raw_brief_hex MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )

    # Positive window_only grant (allow_window_only=True, require_seal=False action agent/brief, not_after - not_before <= 12)!
    fx_wo = copy.deepcopy(fx_ab)
    gp_wo = copy.deepcopy(fx_wo["bundle"]["grants"][0]["payload"])
    gp_wo["not_before_height"] = 750005
    gp_wo["not_after_height"] = 750017
    gp_wo["revocation"] = {"mode": "window_only"}
    g_wo_env = sl.sign_envelope(gp_wo, [fx_wo["_keys"]["alice_gr"]["sk"]])
    gid_wo = sl.object_id(gp_wo)
    fx_wo["bundle"]["grants"] = [g_wo_env]
    inv_wo_p = copy.deepcopy(fx_wo["invocation"]["payload"])
    inv_wo_p["proof_path"] = [{"grant_id": gid_wo}]
    fx_wo["invocation"] = sl.sign_envelope(inv_wo_p, [fx_wo["_keys"]["agent_req"]["sk"]])
    fx_wo["allow_window_only"] = True
    add(
        "d20-fix20-window-only-positive-admit",
        ["SL-GRNT-003"],
        "invocation",
        fx_wo,
        "ADMIT",
        None,
        "D20-FIX-20 (R19-4 M-20): Positive window_only grant (<= 12 blocks, agent/brief require_seal=false) with allow_window_only=True admits cleanly.",
    )

    # 4.13 D20-FIX-23: Upgraded account refuses nameless auth-challenge (AUTH_CHALLENGE_INVALID)!
    fx_up = rm._base_invocation_fixture()
    k_up_auth = _kp("d20-up-auth")
    up_n = _h32("d20-up-nonce")
    ac_nameless = sl.sign_envelope(
        {"auth_alg": "bip340", "auth_pubkey": k_up_auth["xonly"], "expires_at": now0 + 120, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "nonce": up_n, "service_id": "https://sso.example.org", "type": "seallink-auth-challenge/1"},
        [k_up_auth["sk"]],
    )
    add(
        "d20-fix23-account-upgraded-nameless-challenge-refuse",
        ["SL-IDEN-010"],
        "auth_challenge",
        {
            "account_upgraded": True,
            "chain": fx_up["chain"],
            "challenge": ac_nameless,
            "journal": {"auth_nonces": {up_n: {"expires_at": now0 + 120, "issued_at": now0, "purpose": "auth-challenge", "service_id": "https://sso.example.org", "used": False}}, "journal_id": _h32("d20-up-j")},
            "service_id": "https://sso.example.org",
        },
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "D20-FIX-23 (R19-4 M-22): Once an account cell has upgraded (account_upgraded=True), nameless provisional auth-challenges MUST refuse AUTH_CHALLENGE_INVALID.",
    )

    # 4.14 D20-FIX-34: seal_tx funding height ph_t == h_t (< a_h) MUST refuse CHAIN_TX_CONSTRUCTION!
    fx_f34 = rm._base_invocation_fixture()
    # D22-FIX-17: Materialize indexed outputs[] (zero bare opreturn_hex!) BEFORE mutating fund_tx_f34 to same-block height!
    rm.normalize_chain_fixture(fx_f34["chain"], wire_context=fx_f34, materialize_opreturn=True, strip_bare_opreturn=True)
    stx_f34 = fx_f34["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    fund_tx_f34 = fx_f34["chain"]["txs"][stx_f34]["inputs"][0]["prev_txid"]
    h_stx_f34 = fx_f34["chain"]["txs"][stx_f34]["confirmed_height"]
    fx_f34["chain"]["txs"][fund_tx_f34]["confirmed_height"] = h_stx_f34  # ph_t == h_T (< a_h)!
    fx_f34["chain"]["txs"][fund_tx_f34]["block_hash"] = fx_f34["chain"]["txs"][stx_f34]["block_hash"]
    fx_f34["chain"]["txs"][fund_tx_f34]["block_time"] = fx_f34["chain"]["txs"][stx_f34]["block_time"]
    add(
        "d20-fix34-seal-tx-same-block-funding-refuse",
        ["SL-GRNT-003", "SL-LDGR-008"],
        "invocation",
        fx_f34,
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D20-FIX-34 (R19-9 H-12): seal_tx funding prevout at same height ph_t == h_T (< a_h) MUST refuse CHAIN_TX_CONSTRUCTION.",
        normalize_chain=False,
    )

    # 4.15 D20-FIX-32: Missing blocks[block_hash] on status_seal spend MUST refuse ORIGIN_STATUS_INCOMPLETE (never fail open!)
    of_f32 = rm._base_origin_fixture()
    end_f32_tx = _h32("d20-f32-end-tx")
    of_f32["chain"]["txs"][of_f32["origin_bundle"]["origin"]["payload"]["status_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = end_f32_tx
    of_f32["chain"]["txs"][end_f32_tx] = {"block_hash": _h32("d20-f32-orphan-bh"), "confirmed_height": 749900, "outputs": {}}
    add(
        "d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse",
        ["SL-ORIG-005"],
        "origin_status",
        {"_preserve_orphan_txids": [end_f32_tx], "chain": of_f32["chain"], "origin_bundle": of_f32["origin_bundle"], "trusted_origin_issuer_pins": of_f32["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D20-FIX-32 (R19-9 H-07): Confirmed status_seal spend whose block_hash is absent from chain.blocks MUST fail closed ORIGIN_STATUS_INCOMPLETE.",
        allow_malformed_chain=True,
    )

    # 4.16 D20-FIX-22: Own-host control-plane commands (policy-apply, root-rotate, root-cancel, session-terminate) positive + negative!
    fx_oh = rm._base_invocation_fixture()
    k_oh_dev, k_oh_dseal = _kp("d20-oh-dev"), _kp("d20-oh-dseal")
    oh_dseal_pol = {"kind": "key", "pk": k_oh_dseal["comp"]}
    oh_dseal_tx = _h32("d20-oh-dseal-tx")
    fx_oh["chain"]["txs"][oh_dseal_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(oh_dseal_pol)}}}
    oh_dhead, oh_dproofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": k_oh_dev["xonly"], "label": "hw-l2", "presence": True, "seal": {"script_policy": oh_dseal_pol, "txid": oh_dseal_tx, "vout": 0}}],
    )
    oh_man = copy.deepcopy(fx_oh["_alice_man"])
    oh_man["sets"] = {"devices": {"seq": 1, "sha256": sl.content_addr(oh_dhead)}}
    oh_man_h = sl.content_addr(oh_man)
    fx_oh["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_oh["_alice_reg"], fx_oh["_alice_owner_pol"],
        {"link": {"grant": fx_oh["_keys"]["alice_gr"]["xonly"]}, "m": {"h": oh_man_h, "s": 1}},
        first_height=748000, update_height=749000,
    )
    fx_oh["chain"]["manifests"][oh_man_h] = oh_man
    oh_pin = {"name": "id/alice", "owner_policy": fx_oh["_alice_owner_pol"], "registration": fx_oh["_alice_reg"]}
    cfg_st = sl.sign_envelope(
        {
            "body_sha256": _h32("d20-oh-cfg-body"), "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_oh["_alice_owner_pol"], "registration": fx_oh["_alice_reg"]},
            "network": "main", "not_after": now0 + 3600, "not_before": now0 - 100, "seq": 1,
            "statement_kind": "config-section", "subject": {"host_id": "id/station-a", "section": "policy"}, "type": "seallink-statement/1",
        },
        [fx_oh["_keys"]["alice_gr"]["sk"]],
    )
    oc_pa_ok = sl.sign_envelope(
        {
            "arguments": {"config_sha256": _h32("d20-oh-cfg-body"), "statement_id": sl.object_id(cfg_st["payload"])},
            "command": "policy-apply", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main",
            "nonce": _h32("d20-oc-pa-ok"), "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_oh_dev["sk"]],
    )
    add(
        "d20-fix22-own-host-policy-apply-admit",
        ["SL-IDEN-011"],
        "owner_command",
        {"chain": fx_oh["chain"], "command": oc_pa_ok, "device_proof": oh_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d20-oh-j1")}, "owner_manifest": oh_man, "paired_statement": cfg_st, "trust_root_pin": oh_pin},
        "ADMIT",
        None,
        "D20-FIX-22: Own-host policy-apply command matching paired config-section statement (statement_id, config_sha256, host_id) admits cleanly.",
    )
    oc_pa_bad = sl.sign_envelope(
        {
            "arguments": {"config_sha256": _h32("wrong-cfg-sha"), "statement_id": sl.object_id(cfg_st["payload"])},
            "command": "policy-apply", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main",
            "nonce": _h32("d20-oc-pa-bad"), "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_oh_dev["sk"]],
    )
    add(
        "d20-fix22-own-host-policy-apply-ca-mismatch-refuse",
        ["SL-IDEN-011"],
        "owner_command",
        {"chain": fx_oh["chain"], "command": oc_pa_bad, "device_proof": oh_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d20-oh-j2")}, "owner_manifest": oh_man, "paired_statement": cfg_st, "trust_root_pin": oh_pin},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "D20-FIX-22: Own-host policy-apply with mismatched config_sha256 MUST refuse MANIFEST_MISMATCH.",
    )
    oc_sterm = sl.sign_envelope(
        {
            "arguments": {"reason": "owner_requested", "session_id": _h32("d20-sess-1")}, "command": "session-terminate", "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main", "nonce": _h32("d20-oc-sterm"),
            "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_oh_dev["sk"]],
    )
    _sterm_gid = sl.object_id(fx_oh["bundle"]["grants"][0]["payload"])
    _sterm_itx = fx_oh["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    _sterm_j = {
        "initial_entries": [{
            "body": {
                "expires_at": now0 + 600, "grant_id": _sterm_gid, "nonce": _h32("d20-sterm-open-n"),
                "op": "open", "proof_path": [{"grant_id": _sterm_gid, "issuance_txid": _sterm_itx}],
                "quotas": [], "recorded_at": now0 - 10, "request_id": _h32("d20-sess-1"),
                "root_recent_height": 749990, "session_id": _h32("d20-sess-1"), "slot_binding": "slot:d20-oh",
                "token_sha256": _h32("d20-sterm-tok"),
            },
            "kind": "session-state",
        }],
        "journal_id": _h32("d20-oh-j3"),
    }
    add(
        "d20-fix22-own-host-session-terminate-admit",
        ["SL-IDEN-011"],
        "owner_command",
        {"chain": fx_oh["chain"], "command": oc_sterm, "device_proof": oh_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": _sterm_j, "owner_manifest": oh_man, "trust_root_pin": oh_pin},
        "ADMIT",
        None,
        "D20-FIX-22: Own-host session-terminate command with valid L2 device proof and seeded active session admits cleanly.",
        module="bearer-sessions",
    )
    oc_khalt = sl.sign_envelope(
        {
            "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main", "nonce": _h32("d20-oc-khalt"),
            "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_oh_dev["sk"]],
    )
    add(
        "d20-fix22-own-host-keyholder-halt-admit",
        ["SL-IDEN-011"],
        "owner_command",
        {"chain": fx_oh["chain"], "command": oc_khalt, "device_proof": oh_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d20-oh-j4")}, "owner_manifest": oh_man, "trust_root_pin": oh_pin},
        "ADMIT",
        None,
        "D20-FIX-22: Own-host keyholder-halt command with valid L2 device proof admits cleanly.",
    )

    # 4.17 D20-DEC-9: Tier-2 LegacyFirstUpdateProof (witnessless legacy NAME_FIRSTUPDATE in all-legacy block without coinbase witness commitment!)
    k_leg = _kp("d20-leg-own")
    leg_pol = {"kind": "key", "pk": k_leg["comp"]}
    leg_spk = sl.compile_script_policy(leg_pol)[0]
    hdr_l0 = struct.pack(
        "<I32s32sIII", 1, b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1296688602, 0x207FFFFF, 2,
    )
    # Build NameNew tx (parent, legacy P2PKH trailing script) and witnessless legacy NAME_FIRSTUPDATE tx (version 0x7100) in an all-legacy block (no BIP-141 witness commitment!)
    rand_leg = b"\x22" * 20
    name_leg = b"id/d20-legacy-reg"
    commit_leg = sl.hash160(rand_leg + name_leg)
    legacy_p2pkh_spk = b"\x76\xa9\x14" + (b"\x11" * 20) + b"\x88\xac"
    nn_spk_leg = bytes([0x51]) + _push_data(commit_leg) + bytes([0x6D]) + legacy_p2pkh_spk
    nn_tx_bytes = _build_raw_legacy_tx(
        [(bytes.fromhex(_h32("d20-leg-fund"))[::-1], 0, b"\x01\x01", 0xFFFFFFFF)],
        [(100000, nn_spk_leg)],
        version=0x7100,
    )
    nn_txid_le = sl.dsha256(nn_tx_bytes)
    fu_spk_leg = sl.encode_name_output("NAME_FIRSTUPDATE", leg_spk, name=name_leg, rand=rand_leg, value=b"{}")
    fu_tx_bytes = _build_raw_legacy_tx(
        [(nn_txid_le, 0, b"\x01\x02", 0xFFFFFFFF)],
        [(10000, fu_spk_leg)],
        version=0x7100,
    )
    fu_txid_le = sl.dsha256(fu_tx_bytes)
    fu_txid_hex = fu_txid_le[::-1].hex()
    # All-legacy coinbase (no 0xaa21a9ed witness commitment output!)
    cb_leg_bytes = _build_raw_legacy_tx(
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01\x00\x00", 0xFFFFFFFF)],
        [(5000000000, leg_spk)],
        version=1,
    )
    cb_leg_txid_le = sl.dsha256(cb_leg_bytes)
    mr_leg = sl.dsha256(cb_leg_txid_le + fu_txid_le)
    hdr_l1 = bd18._mine_rt_hdr(sl.dsha256(hdr_l0), mr_leg, 1795220000)
    leg_proof = {
        "block_hash": sl.dsha256(hdr_l1)[::-1].hex(),
        "block_header_hex": hdr_l1.hex(),
        "block_height": 1,
        "coinbase_merkle_branch": [fu_txid_le[::-1].hex()],
        "coinbase_tx_hex": cb_leg_bytes.hex(),
        "prevout_tx_hex": nn_tx_bytes.hex(),
        "proof_kind": "legacy_firstupdate",
        "tx_hex": fu_tx_bytes.hex(),
        "tx_index": 1,
        "txid_branch": [cb_leg_txid_le[::-1].hex()],
    }
    page_leg = {
        **bd13._mk_t2_page(
            "id/d20-legacy-reg", [leg_proof],
            registration={"txid": fu_txid_hex, "vout": 0},
            headers=[{"header_hex": hdr_l0.hex(), "height": 0}, {"header_hex": hdr_l1.hex(), "height": 1}],
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d20-dec9-tier2-legacy-firstupdate-no-witness-commit-admit",
        ["SL-ARTF-005", "SL-ARTF-006"],
        "tier2_name_history",
        {"expect_entries_seen": 1, "expect_writer_verified": False, "expected_owner_policy": leg_pol, "page": page_leg, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D20-DEC-9 (R19-5 B3): Tier-2 LegacyFirstUpdateProof for witnessless legacy NAME_FIRSTUPDATE in an all-legacy block admits cleanly with writer_verified=False.",
        module="artifact-notarization",
    )

    # 4.18 D20-FIX-15: Gatekeeper same-lineage strict-> gossip supersession (ADMIT when head.seq > gossip.seq; REFUSE when == or different log_id) & pinned log_id anti-downgrade!
    eco_gk = bd11._build_log_ecosystem("d20-gk", role="notary", with_4_checkpoints=False)
    art_gk = {"digest": _h32("d20-gk-art"), "scheme": "sha256"}
    art_tid_gk = sl.artifact_target_id(art_gk)
    rel_iss_own, rel_iss_k = _kp("d20-gk-rel-own"), _kp("d20-gk-rel-k")
    rel_iss_pol = {"kind": "key", "pk": rel_iss_own["comp"]}
    rel_iss_reg = {"txid": _h32("d20-gk-rel-reg"), "vout": 0}
    rel_p = {
        "artifact_identity": art_gk, "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/d20-gk-rel", "owner_policy": rel_iss_pol, "registration": rel_iss_reg, "role_policy": {"m": 1, "pks": [rel_iss_k["xonly"]]}},
        "lifecycle": "eternal", "network": "main", "product_id": "pkg/d20", "release_seq": 1,
        "released_at": now0 - 120, "target_sha256": art_tid_gk, "type": "seallink-release/1", "version_str": "1.0.0",
    }
    rel_env = sl.sign_envelope(rel_p, [rel_iss_k["sk"]])
    rel_anc_tx = _h32("d20-gk-rel-anc")
    act_gk_p = {
        "act_kind": "artifact-notarization", "attested_at": now0 - 120,
        "details": {"artifact_identity": art_gk, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": eco_gk["log_id"], "network": "main",
        "notary": eco_gk["iss_role_pin"], "target_sha256": art_tid_gk,
        "tip_hash": eco_gk["chain_at_cp1"]["tip_hash"], "tip_height": eco_gk["chain_at_cp1"]["tip_height"],
        "type": "seallink-notary/1",
    }
    act_gk_env = sl.sign_envelope(act_gk_p, [eco_gk["iss_role"]["sk"]])
    act_gk_id = sl.object_id(act_gk_p)
    act_gk_leaf = sl.log_entry_digest(0x01, sl.content_addr(act_gk_env))
    dkey_act_gk = f"act:{act_gk_id}|*"
    dkey_tgt_gk = f"target:{art_tid_gk}|*"
    # Rebuild cp1 containing act_gk_env, then cp2 (revoked state_seq=1 on dkey_act_gk), then cp3 (reinstated state_seq=2)!
    ch_gk = copy.deepcopy(eco_gk["chain_at_cp1"])
    ch_gk["names"]["id/d20-gk-rel"] = sv.make_name_history("id/d20-gk-rel", rel_iss_reg, rel_iss_pol, {"link": {"release": rel_iss_k["xonly"]}}, first_height=748000, update_height=749000)
    ch_gk["txs"][rel_anc_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rel_env)).hex(), "outputs": {}}
    gk_broot1, gk_bpfs1 = sl.build_merkle_tree([act_gk_leaf])
    gk_cp1_p = {**eco_gk["cp1_env"]["payload"], "batch_count": 1, "batch_root": gk_broot1, "cumulative_entries_count": 1}
    gk_cp1_env = sl.sign_envelope(gk_cp1_p, [eco_gk["iss_role"]["sk"]])
    gk_cp1_sid = sl.checkpoint_state_id(gk_cp1_p)
    ch_gk["txs"][eco_gk["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(gk_cp1_env)).hex()
    gk_rev1 = sl.sign_envelope(
        {"denial_key": dkey_act_gk, "genesis": GENESIS_MAIN, "issued_at": now0 - 90, "issuer": eco_gk["iss_role_pin"], "log_id": eco_gk["log_id"], "network": "main", "reason_code": "temp", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"},
        [eco_gk["iss_role"]["sk"]],
    )
    gk_reinst2 = sl.sign_envelope(
        {"denial_key": dkey_act_gk, "genesis": GENESIS_MAIN, "issued_at": now0 - 50, "issuer": eco_gk["iss_role_pin"], "log_id": eco_gk["log_id"], "network": "main", "prev_record_id": sl.object_id(gk_rev1["payload"]), "reason_code": "fixed", "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1"},
        [eco_gk["iss_role"]["sk"]],
    )
    gk_rev1_leaf = sl.log_entry_digest(0x02, sl.content_addr(gk_rev1))
    gk_reinst2_leaf = sl.log_entry_digest(0x03, sl.content_addr(gk_reinst2))
    gk_broot2, _ = sl.build_merkle_tree([gk_rev1_leaf])
    gk_broot3, gk_bpfs3 = sl.build_merkle_tree([gk_reinst2_leaf])
    gk_kv2 = {dkey_act_gk: sl.content_addr(gk_rev1)}
    gk_kv3 = {dkey_act_gk: sl.content_addr(gk_reinst2)}
    gk_cp2_tx, gk_cp3_tx = _h32("d20-gk-cp2"), _h32("d20-gk-cp3")
    gk_cp2_p = {
        "batch_count": 1, "batch_root": gk_broot2,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, gk_cp1_sid)]).hex(), "cumulative_entries_count": 2,
        "denials_root": sl.smt_root(gk_kv2), "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_gk["gen_op"],
        "issuer": eco_gk["iss_role_pin"], "log_id": eco_gk["log_id"], "network": "main",
        "next_log_policy": eco_gk["seal_pol"], "next_log_vout": 1, "prev_checkpoint_id": gk_cp1_sid,
        "prev_log_outpoint": {"txid": eco_gk["cp1_tx"], "vout": 1}, "role": "notary", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    gk_cp2_env = sl.sign_envelope(gk_cp2_p, [eco_gk["iss_role"]["sk"]])
    gk_cp2_sid = sl.checkpoint_state_id(gk_cp2_p)
    gk_cp3_leaves = [sl.ckpt_leaf(1, gk_cp1_sid), sl.ckpt_leaf(2, gk_cp2_sid)]
    gk_cp3_p = {
        "batch_count": 1, "batch_root": gk_broot3,
        "checkpoints_root": sl.rfc9162_mth(gk_cp3_leaves).hex(), "cumulative_entries_count": 3,
        "denials_root": sl.smt_root(gk_kv3), "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_gk["gen_op"],
        "issuer": eco_gk["iss_role_pin"], "log_id": eco_gk["log_id"], "network": "main",
        "next_log_policy": eco_gk["seal_pol"], "next_log_vout": 1, "prev_checkpoint_id": gk_cp2_sid,
        "prev_log_outpoint": {"txid": gk_cp2_tx, "vout": 1}, "role": "notary", "seq": 3, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    gk_cp3_env = sl.sign_envelope(gk_cp3_p, [eco_gk["iss_role"]["sk"]])
    ch_gk["txs"][eco_gk["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = gk_cp2_tx
    ch_gk["txs"][gk_cp2_tx] = {
        "confirmed_height": 749970, "inputs": [rm.make_policy_input(eco_gk["cp1_tx"], 1, eco_gk["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(gk_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_gk["seal_pol"]), "spent_by_txid": gk_cp3_tx}},
    }
    ch_gk["txs"][gk_cp3_tx] = {
        "confirmed_height": 749980, "inputs": [rm.make_policy_input(gk_cp2_tx, 1, eco_gk["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(gk_cp3_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_gk["seal_pol"])}},
    }
    gk_inc_cp1 = sl.rfc9162_inclusion_proof(gk_cp3_leaves, 0)
    gk_tkt = {
        "artifact_identity": art_gk, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove(gk_kv3, dkey_act_gk),
            "act_state_inclusion": {"batch_proof": gk_bpfs3[gk_reinst2_leaf], "checkpoint": gk_cp3_env, "checkpoint_txid": gk_cp3_tx},
            "act_state_record": gk_reinst2,
            "batch_proof": gk_bpfs1[act_gk_leaf],
            "checkpoint": gk_cp1_env,
            "checkpoint_txid": eco_gk["cp1_tx"],
            "checkpoints_proof": gk_inc_cp1,
            "head_checkpoint": gk_cp3_env,
            "head_checkpoint_txid": gk_cp3_tx,
            "head_inclusion_proof": gk_inc_cp1,
            "notary_act": act_gk_env,
            "target_smt_proof": sl.smt_prove(gk_kv3, dkey_tgt_gk),
        }],
        "release": rel_env, "release_anchor_txid": rel_anc_tx, "target_sha256": art_tid_gk,
        "type": "seallink-ticket/1",
    }
    gk_pol = {
        "allow_reinstatement": True, "mode": "standard", "quorum_m": 1,
        "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": eco_gk["log_id"], "notary_pin": {"name": eco_gk["iss_name"], "registration": eco_gk["iss_reg"]}}],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["pkg/"], "issuer_pin": {"name": "id/d20-gk-rel", "registration": rel_iss_reg}}],
    }
    # 4.18a Gossip rev1 (seq=1) superseded by same-lineage reinstatement (seq=2 > 1) + 4-site skip-catchup from persisted seq=1 -> seq=3 -> ADMIT!
    j_gk_seed = sv.FencedJournal(_h32("d20-gk-j1"), chain_scope=("main", GENESIS_MAIN))
    j_gk_seed.append("log-head", {
        "block_hash": ch_gk["txs"][eco_gk["cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(gk_cp1_env),
        "checkpoint_object_id": sl.object_id(gk_cp1_p),
        "checkpoint_state_id": gk_cp1_sid,
        "checkpoint_txid": eco_gk["cp1_tx"],
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": ch_gk["txs"][eco_gk["cp1_tx"]]["confirmed_height"],
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": eco_gk["iss_name"],
        "issuer_registration": eco_gk["iss_reg"],
        "log_id": eco_gk["log_id"],
        "log_root_height": ch_gk["txs"][eco_gk["cp1_tx"]]["confirmed_height"],
        "max_seq": 1,
        "next_log_outpoint": {"txid": eco_gk["cp1_tx"], "vout": 1},
        "next_log_policy": eco_gk["seal_pol"],
        "role": "notary",
        "root_log_id": eco_gk["log_id"],
        "terminal": False,
    })
    add(
        "d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit",
        ["SL-ARTF-003", "SL-CONT-012"],
        "artifact_ticket",
        {
            "chain": ch_gk,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_gk_seed.entries], "journal_id": j_gk_seed.journal_id},
            "policy": gk_pol,
            "provisional_revocations": [gk_rev1],
            "ticket": gk_tkt,
        },
        "ADMIT",
        None,
        "D20-FIX-15 & D20-DEC-9: Gatekeeper verifies stateful seq=1 -> seq=3 catch-up via NotarizationTicketEntry.head_inclusion_proof and supersedes provisional gossip (seq=1) via same-lineage reinstatement (seq=2 > 1).",
        module="artifact-notarization",
    )
    # 4.18b Equal-seq gossip (seq=2 == head_state_seq=2) is NOT superseded (strict >) -> REFUSE ARTIFACT_POLICY_DENIED!
    gk_rev2_eq = sl.sign_envelope({**gk_rev1["payload"], "prev_record_id": sl.object_id(gk_rev1["payload"]), "state_seq": 2}, [eco_gk["iss_role"]["sk"]])
    add(
        "d20-fix15-gatekeeper-gossip-equal-seq-not-superseded-refuse",
        ["SL-ARTF-003", "SL-CONT-012"],
        "artifact_ticket",
        {"chain": ch_gk, "expect_zero_writes": True, "journal": {"journal_id": _h32("d20-gk-j2")}, "policy": gk_pol, "provisional_revocations": [gk_rev2_eq], "ticket": gk_tkt},
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "D20-FIX-15 (R19-5 H2): Provisional gossip at state_seq == head_state_seq (2 == 2) MUST NOT be superseded (strict >) and MUST refuse ARTIFACT_POLICY_DENIED with zero journal writes.",
        module="artifact-notarization",
    )
    # 4.18c Pinned log_id on trusted_notaries forbids downgrade to non-log 0x04 act -> REFUSE ARTIFACT_POLICY_DENIED!
    act_gk_04_p = {**act_gk_p, "lifecycle": "eternal"}
    act_gk_04_p.pop("log_id", None)
    act_gk_04_env = sl.sign_envelope(act_gk_04_p, [eco_gk["iss_role"]["sk"]])
    act_04_tx = _h32("d20-gk-act04")
    ch_gk_04 = copy.deepcopy(ch_gk)
    ch_gk_04["txs"][act_04_tx] = {"confirmed_height": 749510, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(act_gk_04_env)).hex(), "outputs": {}}
    gk_tkt_04 = {**gk_tkt, "notarizations": [{"anchor_txid": act_04_tx, "notary_act": act_gk_04_env}]}
    add(
        "d20-fix15-gatekeeper-pinned-log-id-forbids-0x04-downgrade-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": ch_gk_04, "journal": {"journal_id": _h32("d20-gk-j3")}, "policy": gk_pol, "ticket": gk_tkt_04},
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "D20-FIX-15 (R19-4 M-29): When GatekeeperPolicy pins log_id on a notary root, presenting an eternal 0x04 notary act MUST refuse ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 5: D20-FIX-20 (ALL 5 R19-4 H-18 seallink_ref.py Sabotage Pins S1..S5)
    # =========================================================================
    t2_s_k = _kp("d20-s14-own")
    t2_s_pol = {"kind": "key", "pk": t2_s_k["comp"]}
    pr_s1, hdr_s1 = bd11._build_synthetic_spv_proof(
        "d20-s1-base", t2_s_pol, [t2_s_k["sk"]], "id/d20-s1", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE", header_version=0x00010004,
        prev_block_hash_le=sl.dsha256(hdr_l0), block_time=1795220000,
    )
    hdr_s1_m = bd18._mine_rt_hdr(sl.dsha256(hdr_l0), hdr_s1[36:68], 1795220000)
    pr_s1["block_header_hex"] = hdr_s1_m.hex()
    pr_s1["block_hash"] = sl.dsha256(hdr_s1_m)[::-1].hex()
    s1_txid = sl.parse_raw_tx(bytes.fromhex(pr_s1["tx_hex"]))["txid"]

    # S1: verify_btc_merkle_branch (idx == 0 and cur == expected_root_le -> or): matching depth (idx==0) with WRONG Merkle branch hash!
    pr_s1_bad = copy.deepcopy(pr_s1)
    pr_s1_bad["txid_branch"] = [_h32("d20-s1-wrong-sib")]
    add(
        "d20-s1-merkle-branch-wrong-root-matching-depth-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_s_pol,
            "page": {**bd13._mk_t2_page("id/d20-s1", [pr_s1_bad], registration={"txid": s1_txid, "vout": 0}, headers=[{"header_hex": hdr_l0.hex(), "height": 0}, {"header_hex": hdr_s1_m.hex(), "height": 1}], has_more=False), "genesis": GENESIS_REGTEST},
            "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S1: Tier-2 Merkle branch with idx==0 (matching depth) but wrong sibling hash MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # S2: verify_segwit_name_update_proof coinbase_merkle_branch (not cb_branch or not verify... -> and): non-empty BOGUS coinbase_merkle_branch!
    pr_s2_bad = copy.deepcopy(pr_s1)
    pr_s2_bad["coinbase_merkle_branch"] = [_h32("d20-s2-wrong-cb-sib")]
    add(
        "d20-s2-coinbase-merkle-branch-nonempty-bogus-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_s_pol,
            "page": {**bd13._mk_t2_page("id/d20-s1", [pr_s2_bad], registration={"txid": s1_txid, "vout": 0}, headers=[{"header_hex": hdr_l0.hex(), "height": 0}, {"header_hex": hdr_s1_m.hex(), "height": 1}], has_more=False), "genesis": GENESIS_REGTEST},
            "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S2: Tier-2 proof with non-empty bogus coinbase_merkle_branch MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # S3 & S4: verify_namecoin_auxpow (merkle_size vs merkle_nonce, duplicate fabe6d6d, displaced fabe6d6d) on regtest AuxPoW header!
    def _mk_auxpow_page(tag_ap: str, *, mm_size: int = 1, mm_nonce: int = 0, dup_magic: bool = False, displace_magic: bool = False, extra_coinbase_size: int | None = None, extra_coinbase_nonce: int | None = None) -> dict[str, Any]:
        # Namecoin merged-mining version has bit 8 (0x100) set + chain_id=1 (0x00010104)
        aux_hdr_v = 0x00010104
        nmc_hdr = struct.pack("<I", aux_hdr_v) + sl.dsha256(hdr_l0) + (b"\x33" * 32) + struct.pack("<III", 1795220000, 0x207FFFFF, 0)
        nmc_hash_le = sl.dsha256(nmc_hdr)
        aux_root_be = nmc_hash_le[::-1]
        cb_sz = mm_size if extra_coinbase_size is None else extra_coinbase_size
        cb_nc = mm_nonce if extra_coinbase_nonce is None else extra_coinbase_nonce
        magic = bytes.fromhex("fabe6d6d")
        if dup_magic:
            ss = b"\x01\x01" + magic + aux_root_be + struct.pack("<II", cb_sz, cb_nc) + magic
        elif displace_magic:
            ss = b"\x01\x01" + magic + b"\x00" + aux_root_be + struct.pack("<II", cb_sz, cb_nc)
        else:
            ss = b"\x01\x01" + magic + aux_root_be + struct.pack("<II", cb_sz, cb_nc)
        p_cb = _build_raw_legacy_tx([(b"\x00" * 32, 0xFFFFFFFF, ss, 0xFFFFFFFF)], [(5000000000, b"\x51")], version=1)
        p_cb_txid_le = sl.dsha256(p_cb)
        p_hdr = bd18._mine_rt_hdr(b"\x44" * 32, p_cb_txid_le, 1795220000, nbits=0x207FFFFF, version=0x20000000)
        auxpow_obj = {
            "chain_branch": [],
            "chain_merkle_nonce": mm_nonce,
            "chain_merkle_size": mm_size,
            "coinbase_branch": [],
            "parent_coinbase_hex": p_cb.hex(),
            "parent_header_hex": p_hdr.hex(),
        }
        return {
            **bd13._mk_t2_page(
                f"id/d20-{tag_ap}", [],
                headers=[{"header_hex": hdr_l0.hex(), "height": 0}, {"auxpow": auxpow_obj, "header_hex": nmc_hdr.hex(), "height": 1}],
                has_more=True,
            ),
            "genesis": GENESIS_REGTEST,
            "next_header_checkpoint": {"block_hash": nmc_hash_le[::-1].hex(), "epoch_start_time": 1296688602, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1296688602, 1795220000]},
        }

    # Positive AuxPoW control!
    add(
        "d20-s34-auxpow-valid-control-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expect_bridged_pre_registration": True, "expect_final_owner_policy_is_none": True, "expected_owner_policy": t2_s_pol, "page": _mk_auxpow_page("ap-ok"), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "R19-4 H-18 S3/S4 positive control: Valid AuxPoW header with matching size/nonce and unique adjacent fabe6d6d admits cleanly.",
        module="artifact-notarization",
    )
    # S3a: matching merkle_size, WRONG merkle_nonce -> TICKET_PROOF_INVALID
    add(
        "d20-s3a-auxpow-wrong-merkle-nonce-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_s_pol, "page": _mk_auxpow_page("ap-s3a", mm_size=1, mm_nonce=7, extra_coinbase_nonce=9), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S3a: AuxPoW with matching merkle_size but mismatched merkle_nonce MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # S3b: matching merkle_nonce, WRONG merkle_size -> TICKET_PROOF_INVALID
    add(
        "d20-s3b-auxpow-wrong-merkle-size-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_s_pol, "page": _mk_auxpow_page("ap-s3b", mm_size=1, mm_nonce=0, extra_coinbase_size=2), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S3b: AuxPoW with matching merkle_nonce but mismatched merkle_size MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # S4a: duplicated fabe6d6d magic -> TICKET_PROOF_INVALID
    add(
        "d20-s4a-auxpow-duplicate-magic-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_s_pol, "page": _mk_auxpow_page("ap-s4a", dup_magic=True), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S4a: AuxPoW coinbase containing duplicated fabe6d6d magic MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # S4b: displaced fabe6d6d magic (not immediately before aux_root_be) -> TICKET_PROOF_INVALID
    add(
        "d20-s4b-auxpow-displaced-magic-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_s_pol, "page": _mk_auxpow_page("ap-s4b", displace_magic=True), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "R19-4 H-18 S4b: AuxPoW coinbase with fabe6d6d displaced from immediately before aux_root_be MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # S5: narrows_predicate eq vs eq mismatch in depth-2 delegation -> GRANT_CHILD_WIDER!
    for s5_lbl, p_val, c_val in [("eq-diff-str", "pytest", "ruff"), ("eq-str-vs-bool", "true", True)]:
        dfx_s5 = rm._delegation_fx()
        rg_p = copy.deepcopy(dfx_s5["bundle"]["grants"][0]["payload"])
        cg_p = copy.deepcopy(dfx_s5["bundle"]["grants"][1]["payload"])
        rg_p["delegate"]["groups"][0]["template"]["capabilities"][0]["where"] = {"tool_name": {"eq": p_val}}
        cg_p["capabilities"][0]["where"] = {"tool_name": {"eq": c_val}}
        rg_e = sl.sign_envelope(rg_p, [dfx_s5["_keys"]["alice_gr"]["sk"]])
        cg_p["parent"]["grant_id"] = sl.object_id(rg_p)
        cg_e = sl.sign_envelope(cg_p, [dfx_s5["_del_k"]["sk"]])
        r_iss = dfx_s5["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        c_iss = dfx_s5["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
        dfx_s5["chain"]["txs"][r_iss]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_e), 0x00).hex()
        dfx_s5["chain"]["txs"][c_iss]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_e), 0x00).hex()
        dfx_s5["bundle"]["grants"] = [rg_e, cg_e]
        inv_s5 = copy.deepcopy(dfx_s5["invocation"]["payload"])
        inv_s5["proof_path"] = [{"grant_id": sl.object_id(rg_p), "issuance_txid": r_iss}, {"grant_id": sl.object_id(cg_p), "issuance_txid": c_iss}]
        dfx_s5["invocation"] = sl.sign_envelope(inv_s5, [dfx_s5["_keys"]["agent_req"]["sk"]])
        add(
            f"d20-s5-delegation-eq-narrowing-{s5_lbl}-refuse",
            ["SL-ARCH-005", "SL-GRNT-004"],
            "invocation",
            dfx_s5,
            "REFUSE",
            "GRANT_CHILD_WIDER",
            f"R19-4 H-18 S5: Depth-2 child where.eq={c_val!r} against parent where.eq={p_val!r} MUST refuse GRANT_CHILD_WIDER.",
        )

    # =========================================================================
    # SECTION 6: ALL 15 Unpinned Ward-Gate (forbid_ward=True) Call Sites + Quorum Formula Pins (R19-4 H-18)
    # =========================================================================
    # Site 1: verify_issuer_role_at_height (ward acting as credential issuer -> WARD_AUTONOMOUS_FORBIDDEN)
    ch_w1 = copy.deepcopy(fx0["chain"])
    w1 = _build_ward_name_state(ch_w1, "s01")
    w1_cred_p = {
        "claims": {"ok": True}, "credential_kind": "org/v1", "genesis": GENESIS_MAIN, "issued_at": now0 - 100,
        "issuer": {"name": w1["name"], "owner_policy": w1["pol"], "registration": w1["reg"], "role_policy": {"m": 1, "pks": [w1["cr"]["xonly"]]}},
        "lifecycle": "eternal", "network": "main", "not_after_height": 760000, "not_before_height": 749000,
        "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}},
        "type": "seallink-credential/1",
    }
    w1_cred_env = sl.sign_envelope(w1_cred_p, [w1["cr"]["sk"]])
    w1_anc_tx = _h32("d20-w1-anc")
    ch_w1["txs"][w1_anc_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(w1_cred_env)).hex(), "outputs": {}}
    add(
        "d20-ward-forbid-01-issuer-role-credential-refuse",
        ["SL-ORIG-002"],
        "credential",
        {"anchor_txid": w1_anc_tx, "chain": ch_w1, "credential": w1_cred_env, "origin_bundle": w1["of"]["origin_bundle"], "origin_bundles_by_oid": {w1["oid"]: w1["of"]["origin_bundle"]}, "trusted_origin_issuer_pins": w1["of"]["trusted_origin_issuer_pins"]},
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #1 (verify_issuer_role_at_height): Ward acting as credential issuer MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 2: verify_set_entry (set_kind="auth" refuses WARD_AUTONOMOUS_FORBIDDEN; set_kind="certs" ADMITS!)
    ch_w2 = copy.deepcopy(fx0["chain"])
    w2 = _build_ward_name_state(ch_w2, "s02")
    k_w2_auth = _kp("d20-w2-auth")
    w2_as_pol = {"kind": "key", "pk": _kp("d20-w2-as")["comp"]}
    w2_as_tx = _h32("d20-w2-as-tx")
    ch_w2["txs"][w2_as_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(w2_as_pol)}}}
    w2_ahead, w2_aproofs = rm.make_salted_auth_set(w2["name"], [{"alg": "bip340", "key": k_w2_auth["xonly"], "label": "a1", "seal": {"script_policy": w2_as_pol, "txid": w2_as_tx, "vout": 0}}])
    w2_stmt = sl.sign_envelope(
        {
            "body_sha256": _h32("d20-w2-stmt-body"), "genesis": GENESIS_MAIN, "issued_at": now0 - 100,
            "network": "main", "owner": w2["name"], "registration": w2["reg"], "seq": 1,
            "statement_kind": "profile-section", "type": "seallink-statement/1",
        },
        [w2["gr"]["sk"]],
    )
    w2_chead, w2_cproofs = rm.make_salted_cert_set(w2["name"], [w2_stmt])
    w2_man = {**w2["man"], "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(w2_ahead)}, "certs": {"seq": 1, "sha256": sl.content_addr(w2_chead)}}}
    w2_man_h = sl.content_addr(w2_man)
    w2_prev_u = ch_w2["names"][w2["name"]]["updates"][-1]
    ch_w2["names"][w2["name"]]["updates"].append({
        "confirmed_height": int(w2_prev_u["confirmed_height"]) + 10, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(w2["pol"])), name=w2["name"].encode("utf-8"), value=sl.jcs_encode({"link": {"grant": w2["gr"]["xonly"], "origin": w2["oid"]}, "m": {"h": w2_man_h, "s": 1}})).hex(),
        "owner_policy": w2["pol"],
        "prev_input": {"sighash_bytes": [1], "txid": w2_prev_u["txid"], "vout": w2_prev_u["vout"], "witness_policy": w2["pol"]},
        "txid": _h32("d20-w2-m-upd"), "vout": 0,
    })
    ch_w2["manifests"][w2_man_h] = w2_man
    add(
        "d20-ward-forbid-02-set-entry-auth-refuse",
        ["SL-ORIG-002"],
        "set_entry",
        {"chain": ch_w2, "entry_proof": w2_aproofs[0], "origin_bundle": w2["of"]["origin_bundle"], "owner_manifest": w2_man, "owner_name": w2["name"], "set_kind": "auth", "trusted_origin_issuer_pins": w2["of"]["trusted_origin_issuer_pins"]},
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #2 (verify_set_entry): Ward owning sets.auth MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )
    add(
        "d20-ward-allow-02b-set-entry-certs-admit",
        ["SL-ORIG-002"],
        "set_entry",
        {"chain": ch_w2, "entry_proof": w2_cproofs[0], "origin_bundle": w2["of"]["origin_bundle"], "owner_manifest": w2_man, "owner_name": w2["name"], "set_kind": "certs", "trusted_origin_issuer_pins": w2["of"]["trusted_origin_issuer_pins"]},
        "ADMIT",
        None,
        "R19-4 H-18 Ward-Gate #2 control: Ward owning sets.certs is permitted and admits cleanly.",
    )

    # Site 3: verify_auth_challenge (ward signing autonomous auth challenge -> WARD_AUTONOMOUS_FORBIDDEN)
    w3_n = _h32("d20-w3-n")
    ac_w3 = sl.sign_envelope(
        {"auth_alg": "bip340", "auth_pubkey": k_w2_auth["xonly"], "expires_at": now0 + 120, "genesis": GENESIS_MAIN, "issued_at": now0, "name": w2["name"], "network": "main", "nonce": w3_n, "service_id": "https://sso.example.org", "type": "seallink-auth-challenge/1"},
        [k_w2_auth["sk"]],
    )
    add(
        "d20-ward-forbid-03-auth-challenge-refuse",
        ["SL-ORIG-002"],
        "auth_challenge",
        {
            "auth_proof": w2_aproofs[0], "chain": ch_w2, "challenge": ac_w3,
            "journal": {"auth_nonces": {w3_n: {"expires_at": now0 + 120, "issued_at": now0, "purpose": "auth-challenge", "service_id": "https://sso.example.org", "used": False}}, "journal_id": _h32("d20-w3-j")},
            "origin_bundle": w2["of"]["origin_bundle"], "manifests": {w2["name"]: w2_man}, "service_id": "https://sso.example.org",
            "trusted_origin_issuer_pins": w2["of"]["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #3 (verify_auth_challenge): Ward signing autonomous auth-challenge MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 4: verify_auth_upgrade (ward performing autonomous auth-upgrade -> WARD_AUTONOMOUS_FORBIDDEN)
    w4_n = _h32("d20-w4-n")
    k_w4_prov = k_w2_auth
    au_w4 = sl.sign_envelope(
        {
            "account_id": "acct-w4", "auth_alg": "bip340", "auth_pubkey": k_w4_prov["xonly"],
            "expires_at": now0 + 120, "firstupdate_txid": w2["reg"]["txid"], "genesis": GENESIS_MAIN,
            "issued_at": now0, "name": w2["name"], "network": "main", "nonce": w4_n,
            "service_id": "https://sso.example.org", "type": "seallink-auth-upgrade/1",
        },
        [k_w4_prov["sk"]],
    )
    add(
        "d20-ward-forbid-04-auth-upgrade-refuse",
        ["SL-ORIG-002"],
        "auth_upgrade",
        {
            "auth_proof": w2_aproofs[0], "chain": ch_w2, "expected_account_id": "acct-w4",
            "expected_provisional_auth_pubkey": k_w4_prov["xonly"], "expected_service_id": "https://sso.example.org",
            "journal": {"auth_nonces": {w4_n: {"expires_at": now0 + 120, "issued_at": now0, "purpose": "auth-upgrade", "service_id": "https://sso.example.org", "used": False}}, "journal_id": _h32("d20-w4-j")},
            "manifests": {w2["name"]: w2_man},
            "origin_bundle": w2["of"]["origin_bundle"],
            "trusted_origin_issuer_pins": w2["of"]["trusted_origin_issuer_pins"], "upgrade": au_w4,
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #4 (verify_auth_upgrade): Ward performing autonomous auth-upgrade MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 5: verify_owner_command (ward signing autonomous owner-command -> WARD_AUTONOMOUS_FORBIDDEN)
    w5_dhead, w5_dproofs = rm.make_salted_device_set(w2["name"], [{"alg": "bip340", "ceiling": 2, "key": k_w2_auth["xonly"], "label": "w5d", "presence": True, "seal": {"script_policy": w2_as_pol, "txid": w2_as_tx, "vout": 0}}])
    w5_man = {**w2["man"], "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(w5_dhead)}}}
    w5_man_h = sl.content_addr(w5_man)
    ch_w5 = copy.deepcopy(ch_w2)
    w5_prev_u = ch_w5["names"][w2["name"]]["updates"][-1]
    ch_w5["names"][w2["name"]]["updates"].append({
        "confirmed_height": int(w5_prev_u["confirmed_height"]) + 10, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(w2["pol"])), name=w2["name"].encode("utf-8"), value=sl.jcs_encode({"link": {"grant": w2["gr"]["xonly"], "origin": w2["oid"]}, "m": {"h": w5_man_h, "s": 1}})).hex(),
        "owner_policy": w2["pol"],
        "prev_input": {"sighash_bytes": [1], "txid": w5_prev_u["txid"], "vout": w5_prev_u["vout"], "witness_policy": w2["pol"]},
        "txid": _h32("d20-w5-m-upd"), "vout": 0,
    })
    ch_w5["manifests"][w5_man_h] = w5_man
    oc_w5 = sl.sign_envelope(
        {"arguments": {"reason": "ward_test", "session_id": _h32("w5-s")}, "command": "session-terminate", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main", "nonce": _h32("d20-w5-oc"), "owner": w2["name"], "target_executor": "id/station-a", "type": "seallink-owner-command/1"},
        [k_w2_auth["sk"]],
    )
    add(
        "d20-ward-forbid-05-owner-command-refuse",
        ["SL-ORIG-002"],
        "owner_command",
        {"chain": ch_w5, "command": oc_w5, "device_proof": w5_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d20-w5-j")}, "origin_bundle": w2["of"]["origin_bundle"], "owner_manifest": w5_man, "trust_root_pin": {"name": w2["name"], "owner_policy": w2["pol"], "registration": w2["reg"]}, "trusted_origin_issuer_pins": w2["of"]["trusted_origin_issuer_pins"]},
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #5 (verify_owner_command): Ward signing autonomous owner-command MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="bearer-sessions",
    )

    # Site 6: _verify_guardian_incoming_assent (distinct ward appointed as guardian in 0x0d/0x0e -> zero_authority, NOT active!)
    of_w6 = copy.deepcopy(of_cb0e)
    w6 = _build_ward_name_state(of_w6["chain"], "s06", distinct=True)
    # Replace appointed guardian record with ward w6 as guardian!
    g_w6_p = copy.deepcopy(g_cb0e_p)
    g_w6_p["guardian"] = {"name": w6["name"], "owner_policy": w6["pol"], "registration": w6["reg"]}
    g_w6 = sl.sign_envelope(g_w6_p, [of_w6["_keys"]["reg_cred"]["sk"]])
    g_w6_ass = sl.sign_envelope(
        {"expires_at": now0 + 100000, "genesis": GENESIS_MAIN, "issued_at": now0 - 100, "network": "main", "nonce": _h32("d20-w6-ga"), "party_id": "g-w6", "party_name": w6["name"], "party_role": "guardian", "target_id": sl.object_id(g_w6_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1"},
        [w6["gr"]["sk"]],
    )
    of_w6["origin_bundle"]["guardian_records"][-1] = g_w6
    of_w6["origin_bundle"]["guardian_assents"][-1] = g_w6_ass
    of_w6["chain"]["txs"][tx0d_cb0e]["opreturn_hex"] = sl.encode_opreturn(0x0D, sl.content_addr(g_w6)).hex()
    of_w6["chain"]["txs"][tx0e_cb0e]["opreturn_hex"] = sl.encode_opreturn(0x0E, sl.object_id(g_w6_p)).hex()
    add(
        "d20-ward-forbid-06-guardian-incoming-assent-zero-authority",
        ["SL-ORIG-002", "SL-ORIG-007"],
        "origin_status",
        {"chain": of_w6["chain"], "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": of_w6["origin_bundle"], "origin_bundles_by_oid": {w6["oid"]: w6["of"]["origin_bundle"]}, "trusted_origin_issuer_pins": of_w6["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "R19-4 H-18 Ward-Gate #6 (_verify_guardian_incoming_assent): Ward appointed as incoming guardian fails autonomous assent -> zero_authority.",
    )

    # Site 7: verify_ward_approvals (distinct ward acting as active guardian approving another ward -> GUARDIAN_INACTIVE via forbid_ward=True!)
    of_w7 = rm._base_origin_fixture()
    w7_inner = _build_ward_name_state(of_w7["chain"], "s07-inner", distinct=True)
    pa_u7 = of_w7["chain"]["names"]["id/parent-a"]["updates"][-1]
    pa_reg7 = of_w7["chain"]["names"]["id/parent-a"]["registration"]
    pa_pol7 = pa_u7["owner_policy"]
    w7_ob = copy.deepcopy(w7_inner["of"]["origin_bundle"])
    w7_orig_p = copy.deepcopy(w7_ob["origin"]["payload"])
    w7_orig_p["claims"]["intended_name"] = "id/parent-a"
    w7_orig_p["claims"]["intended_owner_policy"] = pa_pol7
    w7_orig_env = sl.sign_envelope(w7_orig_p, [of_w7["_keys"]["reg_cred"]["sk"]])
    w7_oid = sl.object_id(w7_orig_p)
    w7_nb = {**w7_ob["name_binding"], "name": "id/parent-a", "origin_id": w7_oid, "owner_policy": pa_pol7, "registration": pa_reg7}
    of_w7["chain"]["txs"][w7_ob["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(w7_orig_env)).hex()
    of_w7["chain"]["txs"][w7_ob["name_binding_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(w7_nb)).hex()
    w7_ob["origin"] = w7_orig_env
    w7_ob["name_binding"] = w7_nb
    pa_u7["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(pa_pol7)), name=b"id/parent-a", value=sl.jcs_encode({"link": {"grant": of_w7["_keys"]["g1_gr"]["xonly"], "origin": w7_oid}})).hex()
    wa_w7 = sl.sign_guardian_envelope(
        {"expires_at": now0 + 5000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_w7["_origin_id"], "revision": 1, "ward_name": "id/child-leo"}, "issued_at": now0 - 50, "network": "main", "nonce": _h32("d20-w7-wa"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(of_w7["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_w7["_keys"]["g1_gr"]["sk"]], "slot": 1}],
    )
    add(
        "d20-ward-forbid-07-ward-approvals-guardian-is-ward-refuse",
        ["SL-ORIG-002", "SL-ORIG-006"],
        "assent",
        {"assent": wa_w7, "chain": of_w7["chain"], "contract": of_w7["contract"], "origin_bundle": of_w7["origin_bundle"], "origin_bundles_by_oid": {w7_oid: w7_ob}, "trusted_origin_issuer_pins": of_w7["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "R19-4 H-18 Ward-Gate #7 (verify_ward_approvals): Distinct ward acting as active guardian approving another ward triggers forbid_ward=True -> GUARDIAN_INACTIVE.",
    )

    # Site 8: _verify_0x08_spend / verify_termination (ward acting as autonomous contract termination party -> WARD_AUTONOMOUS_FORBIDDEN)
    cfx_w8 = rm._contract_fx()
    w8 = _build_ward_name_state(cfx_w8["chain"], "s08")
    c_w8 = copy.deepcopy(cfx_w8["bundle"]["contract"])
    c_w8["parties"][0]["name_pin"] = {"name": w8["name"], "owner_policy": w8["pol"], "registration": w8["reg"]}
    c_w8["parties"][0]["signing_policy"] = {"m": 1, "pks": [w8["gr"]["xonly"]]}
    t_w8 = sl.sign_envelope(
        {"contract_id": sl.object_id(c_w8), "genesis": GENESIS_MAIN, "issued_at": now0 - 20, "network": "main", "reason": "done", "termination_branch": "either_party", "type": "seallink-termination/1"},
        [w8["gr"]["sk"]],
    )
    add(
        "d20-ward-forbid-08-termination-autonomous-ward-refuse",
        ["SL-ORIG-002", "SL-CONT-007"],
        "termination",
        {"chain": cfx_w8["chain"], "contract": c_w8, "origin_bundle": w8["of"]["origin_bundle"], "termination": t_w8, "trusted_origin_issuer_pins": w8["of"]["trusted_origin_issuer_pins"]},
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #8 (verify_termination): Ward signing autonomous contract termination MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 9: _verify_named_recipient_auth (ward acting as recipient.mode='name' grantee -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w9 = rm._base_invocation_fixture()
    w9 = _build_ward_name_state(fx_w9["chain"], "s09")
    k_w9_a, k_w9_as = _kp("d20-w9-a"), _kp("d20-w9-as")
    w9_as_pol = {"kind": "key", "pk": k_w9_as["comp"]}
    w9_as_tx = _h32("d20-w9-as-tx")
    fx_w9["chain"]["txs"][w9_as_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(w9_as_pol)}}}
    w9_ahead, w9_aproofs = rm.make_salted_auth_set(w9["name"], [{"alg": "bip340", "key": k_w9_a["xonly"], "label": "w9a", "seal": {"script_policy": w9_as_pol, "txid": w9_as_tx, "vout": 0}}])
    w9_man = {**w9["man"], "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(w9_ahead)}}}
    w9_man_h = sl.content_addr(w9_man)
    w9_prev_u = fx_w9["chain"]["names"][w9["name"]]["updates"][-1]
    fx_w9["chain"]["names"][w9["name"]]["updates"].append({
        "confirmed_height": int(w9_prev_u["confirmed_height"]) + 10, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(w9["pol"])), name=w9["name"].encode("utf-8"), value=sl.jcs_encode({"link": {"grant": w9["gr"]["xonly"], "origin": w9["oid"]}, "m": {"h": w9_man_h, "s": 1}})).hex(),
        "owner_policy": w9["pol"],
        "prev_input": {"sighash_bytes": [1], "txid": w9_prev_u["txid"], "vout": w9_prev_u["vout"], "witness_policy": w9["pol"]},
        "txid": _h32("d20-w9-m-upd"), "vout": 0,
    })
    fx_w9["chain"]["manifests"][w9_man_h] = w9_man
    gp_w9 = copy.deepcopy(fx_w9["bundle"]["grants"][0]["payload"])
    gp_w9["recipient"] = {"mode": "name", "name": w9["name"], "owner_policy": w9["pol"], "registration": w9["reg"]}
    rm._reanchor_grant(fx_w9, gp_w9)
    fx_w9["invocation"] = sl.sign_envelope(fx_w9["invocation"]["payload"], [k_w9_a["sk"]])
    fx_w9["bundle"]["manifests"][w9_man_h] = w9_man
    fx_w9["bundle"]["recipient_auth_proof"] = w9_aproofs[0]
    fx_w9["bundle"]["recipient_manifest"] = w9_man
    fx_w9["bundle"]["origin_bundles_by_oid"] = {w9["oid"]: w9["of"]["origin_bundle"]}
    fx_w9["trusted_origin_issuer_pins"] = w9["of"]["trusted_origin_issuer_pins"]
    add(
        "d20-ward-forbid-09-named-recipient-grantee-refuse",
        ["SL-ORIG-002", "SL-GRNT-003"],
        "invocation",
        fx_w9,
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #9 (_verify_named_recipient_auth): Ward acting as recipient.mode='name' grantee MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 10: _verify_backing_grant_chain (ward acting as root grant issuer -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w10 = rm._base_invocation_fixture()
    w10 = _build_ward_name_state(fx_w10["chain"], "s10")
    gp_w10 = copy.deepcopy(fx_w10["bundle"]["grants"][0]["payload"])
    gp_w10["issuer"] = {"name": w10["name"], "owner_policy": w10["pol"], "registration": w10["reg"], "role_policy": {"m": 1, "pks": [w10["gr"]["xonly"]]}}
    gp_w10["capabilities"][0]["target"] = f"mailbox:{w10['name']}:work"
    w10_stx = _h32("d20-w10-seal")
    w10_spol = fx_w10["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["script_policy"]
    gp_w10["revocation"]["seal"]["txid"] = w10_stx
    rm._reanchor_grant(fx_w10, gp_w10, signer_sk=w10["gr"]["sk"])
    iss_w10 = fx_w10["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_w10["chain"]["txs"][w10_stx] = {"confirmed_height": 749995, "outputs": {"0": {"script_pubkey_hex": _spk_hex(w10_spol)}, "1": {"script_pubkey_hex": _spk_hex(w10["pol"]), "spent_by_txid": iss_w10}}}
    fx_w10["chain"]["txs"][iss_w10]["inputs"] = [rm.make_policy_input(w10_stx, 1, w10["pol"])]
    fx_w10["chain"]["txs"][rm._h32("alice-seal-tx")]["outputs"]["1"].pop("spent_by_txid", None)
    inv_w10 = copy.deepcopy(fx_w10["invocation"]["payload"])
    inv_w10["target"] = f"mailbox:{w10['name']}:work"
    fx_w10["invocation"] = sl.sign_envelope(inv_w10, [fx_w10["_keys"]["agent_req"]["sk"]])
    fx_w10["executor_cfg"]["mailbox_bindings"][f"mailbox:{w10['name']}:work"] = {"name": w10["name"], "owner_policy": w10["pol"], "registration": w10["reg"]}
    fx_w10["bundle"]["origin_bundle"] = w10["of"]["origin_bundle"]
    fx_w10["trusted_origin_issuer_pins"] = w10["of"]["trusted_origin_issuer_pins"]
    add(
        "d20-ward-forbid-10-backing-grant-issuer-refuse",
        ["SL-ORIG-002", "SL-GRNT-003"],
        "invocation",
        fx_w10,
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #10 (_verify_backing_grant_chain): Ward issuing an autonomous grant without guardian approvals MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 11: _verify_backing_grant_chain (ward acting as executor_ref provider -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w11 = rm._base_invocation_fixture()
    w11 = _build_ward_name_state(fx_w11["chain"], "s11")
    # Bind w11 as id/alice's mail provider in id/alice's manifest so Step 9 reaches executor_ref/executor ward gate (not SERVICE_PROVIDER_UNBOUND)!
    alice_man_w11 = copy.deepcopy(fx_w11["_alice_man"])
    alice_man_w11["providers"] = [
        {"label": "work", "provider": {"name": w11["name"], "owner_policy": w11["pol"], "registration": w11["reg"]}, "service_type": "mail"},
    ]
    alice_man_w11_h = sl.content_addr(alice_man_w11)
    fx_w11["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_w11["_alice_reg"], fx_w11["_alice_owner_pol"],
        {"link": {"grant": fx_w11["_keys"]["alice_gr"]["xonly"]}, "m": {"h": alice_man_w11_h, "s": 1}},
        first_height=748000, update_height=749000,
    )
    fx_w11["chain"]["manifests"][alice_man_w11_h] = alice_man_w11
    fx_w11["bundle"]["manifests"] = {alice_man_w11_h: alice_man_w11, w11["man_h"]: w11["man"]}
    fx_w11["executor_cfg"] = {**fx_w11["executor_cfg"], "key": w11["rcpt"]["xonly"], "name": w11["name"], "pin": {"name": w11["name"], "owner_policy": w11["pol"], "registration": w11["reg"]}}
    gp_w11 = copy.deepcopy(fx_w11["bundle"]["grants"][0]["payload"])
    gp_w11.pop("executor", None)
    gp_w11["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    rm._reanchor_grant(fx_w11, gp_w11)
    inv_w11 = copy.deepcopy(fx_w11["invocation"]["payload"])
    inv_w11["executor"] = {"key": w11["rcpt"]["xonly"], "name": w11["name"]}
    fx_w11["invocation"] = sl.sign_envelope(inv_w11, [fx_w11["_keys"]["agent_req"]["sk"]])
    fx_w11["bundle"]["origin_bundles_by_oid"] = {w11["oid"]: w11["of"]["origin_bundle"]}
    fx_w11["trusted_origin_issuer_pins"] = w11["of"]["trusted_origin_issuer_pins"]
    add(
        "d20-ward-forbid-11-backing-grant-executor-refuse",
        ["SL-ORIG-002", "SL-GRNT-003"],
        "invocation",
        fx_w11,
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #11 (_verify_backing_grant_chain): Ward acting as grant executor/service provider MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )

    # Site 12: verify_bearer_session (ward acting as bearer session actor -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w12 = copy.deepcopy(fx_w11)
    tok_w12 = _h32("d20-w12-tok")
    tok_w12_h = sl.sha256(tok_w12.encode("utf-8")).hex()
    gid_w12 = sl.object_id(gp_w11)
    iss_w12 = fx_w12["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    add(
        "d20-ward-forbid-12-bearer-session-actor-refuse",
        ["SL-ORIG-002", "SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": fx_w12["chain"], "executor_cfg": fx_w12["executor_cfg"],
            "grant_env": fx_w12["bundle"]["grants"][0],
            "journal": {
                "journal_id": _h32("d20-w12-j"),
                "sessions": {
                    tok_w12_h: {
                        "actions": ["mail/read"], "closed": False, "exp": now0 + 300,
                        "grant_id": gid_w12, "opener_auth_seal": {"script_policy": fx0["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["script_policy"], "txid": fx0["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"], "vout": 0},
                        "proof_path": [{"grant_id": gid_w12, "issuance_txid": iss_w12}],
                        "session_id": _h32("d20-w12-sid"), "slot_binding": "slot:w12",
                        "token_sha256": tok_w12_h,
                    }
                },
            },
            "manifests": fx_w12["bundle"]["manifests"],
            "origin_bundles_by_oid": {w11["oid"]: w11["of"]["origin_bundle"]},
            "slot_binding": "slot:w12", "target": "mailbox:id/alice:work", "token": tok_w12,
            "trusted_origin_issuer_pins": w11["of"]["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #12 (verify_bearer_session): Ward acting as bearer session executor/provider MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="bearer-sessions",
    )

    # Sites 13 & 14: verify_migration (ward as source_executor AND ward as dest_executor -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w13 = rm._base_invocation_fixture()
    w13 = _build_ward_name_state(fx_w13["chain"], "s13")
    dest_ok_own, dest_ok_rcpt = _kp("d20-w13-d-own"), _kp("d20-w13-d-rcpt")
    dest_ok_pol = {"kind": "key", "pk": dest_ok_own["comp"]}
    dest_ok_reg = {"txid": _h32("d20-w13-d-reg"), "vout": 0}
    dest_ok_man = {
        "network": "main", "owner": "id/d20-dest-ok", "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://dest-ok.example.org/seallink", "receipt_key": dest_ok_rcpt["xonly"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    dest_ok_man_h = sl.content_addr(dest_ok_man)
    fx_w13["chain"]["names"]["id/d20-dest-ok"] = sv.make_name_history("id/d20-dest-ok", dest_ok_reg, dest_ok_pol, {"m": {"h": dest_ok_man_h, "s": 1}, "receipt_key": dest_ok_rcpt["xonly"]}, first_height=748000, update_height=749000)
    fx_w13["chain"]["manifests"][dest_ok_man_h] = dest_ok_man
    inv_w13 = {"holder_name": "id/alice", "items": [], "label": "work", "migration_id": _h32("d20-w13-mig-id"), "service_type": "mail"}
    inv_w13_h = sl.sha256(sl.jcs_encode(inv_w13)).hex()
    mig_src_w = sl.sign_envelope(
        {
            "dest_executor": {"name": "id/d20-dest-ok", "owner_policy": dest_ok_pol, "registration": dest_ok_reg},
            "genesis": GENESIS_MAIN, "holder": {"name": "id/alice", "owner_policy": fx_w13["_alice_owner_pol"], "registration": fx_w13["_alice_reg"]},
            "inventory_sha256": inv_w13_h, "issued_at": now0 - 50, "journal_commitment": _h32("d20-w13-jc"), "journal_pos": 1,
            "label": "work", "migration_id": _h32("d20-w13-mig-id"), "network": "main", "outstanding_exposure": [],
            "service_type": "mail", "source_executor": {"name": w13["name"], "owner_policy": w13["pol"], "registration": w13["reg"]},
            "type": "seallink-migration/1",
        },
        [w13["rcpt"]["sk"]],
    )
    add(
        "d20-ward-forbid-13-migration-source-executor-refuse",
        ["SL-ORIG-002", "SL-SERV-002"],
        "migration",
        {
            "chain": fx_w13["chain"],
            "export_bundle": {"inventory": inv_w13, "source_journal_commitment": _h32("d20-w13-jc"), "source_journal_pos": 1},
            "journal": {"journal_id": _h32("d20-w13-j")},
            "local_executor_pin": {"name": "id/d20-dest-ok", "owner_policy": dest_ok_pol, "registration": dest_ok_reg},
            "manifests": fx_w13["chain"]["manifests"], "migration": mig_src_w, "mode": "stage",
            "origin_bundles_by_oid": {w13["oid"]: w13["of"]["origin_bundle"]},
            "trusted_origin_issuer_pins": w13["of"]["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #13 (verify_migration): Ward acting as source_executor MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="service-migration",
    )
    inv_w14 = {"holder_name": "id/alice", "items": [], "label": "work", "migration_id": _h32("d20-w14-mig-id"), "service_type": "mail"}
    inv_w14_h = sl.sha256(sl.jcs_encode(inv_w14)).hex()
    mig_dst_w = sl.sign_envelope(
        {
            "dest_executor": {"name": w13["name"], "owner_policy": w13["pol"], "registration": w13["reg"]},
            "genesis": GENESIS_MAIN, "holder": {"name": "id/alice", "owner_policy": fx_w13["_alice_owner_pol"], "registration": fx_w13["_alice_reg"]},
            "inventory_sha256": inv_w14_h, "issued_at": now0 - 50, "journal_commitment": _h32("d20-w14-jc"), "journal_pos": 1,
            "label": "work", "migration_id": _h32("d20-w14-mig-id"), "network": "main", "outstanding_exposure": [],
            "service_type": "mail", "source_executor": {"name": "id/d20-dest-ok", "owner_policy": dest_ok_pol, "registration": dest_ok_reg},
            "type": "seallink-migration/1",
        },
        [dest_ok_rcpt["sk"]],
    )
    add(
        "d20-ward-forbid-14-migration-dest-executor-refuse",
        ["SL-ORIG-002", "SL-SERV-002"],
        "migration",
        {
            "chain": fx_w13["chain"],
            "export_bundle": {"inventory": inv_w14, "source_journal_commitment": _h32("d20-w14-jc"), "source_journal_pos": 1},
            "journal": {"journal_id": _h32("d20-w14-j")},
            "local_executor_pin": {"name": w13["name"], "owner_policy": w13["pol"], "registration": w13["reg"]},
            "manifests": fx_w13["chain"]["manifests"], "migration": mig_dst_w, "mode": "stage",
            "origin_bundles_by_oid": {w13["oid"]: w13["of"]["origin_bundle"]},
            "trusted_origin_issuer_pins": w13["of"]["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #14 (verify_migration): Ward acting as dest_executor MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="service-migration",
    )

    # Site 15: verify_federation_disclosure (ward acting as federated screening issuer -> WARD_AUTONOMOUS_FORBIDDEN)
    fx_w15 = copy.deepcopy(fx_w10)
    add(
        "d20-ward-forbid-15-federation-issuer-refuse",
        ["SL-ORIG-002", "SL-SERV-004"],
        "federation",
        {
            "chain": fx_w15["chain"],
            "grant": fx_w15["bundle"]["grants"][0],
            "journal": {"journal_id": _h32("d20-w15-j")},
            "peer_ctx": {
                "issuance_txid": fx_w15["invocation"]["payload"]["proof_path"][0]["issuance_txid"],
                "issuer_origin_bundle": w10["of"]["origin_bundle"],
                "peer_id": "id/peer-b",
                "phase": "screening",
            },
            "policy": {
                "local_executor_key": fx_w15["bundle"]["grants"][0]["payload"]["executor"]["key"],
                "local_executor_name": "id/mail-host-a",
                "trust_root_pin": {"name": w10["name"], "owner_policy": w10["pol"], "registration": w10["reg"]},
                "trusted_peers": ["id/peer-b"],
            },
            "trusted_origin_issuer_pins": w10["of"]["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WARD_AUTONOMOUS_FORBIDDEN",
        "R19-4 H-18 Ward-Gate #15 (verify_federation_disclosure): Ward issuing an autonomous federated-screening grant MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="federated-screening",
    )

    # =========================================================================
    # SECTION 6B: Guardianship Quorum max(min, ceil(num * revision_size / den)) Formula Pins (R19-4 H-18)
    # =========================================================================
    def _build_3slot_quorum_fx(tag_q: str, q_obj: dict[str, int]) -> dict[str, Any]:
        of_q = rm._base_origin_fixture()
        gp_q = of_q["origin_bundle"]["origin"]["payload"]["guardian_policy"]
        vac_q = gp_q["roster_seal"]["script_policy"]
        dly_q = gp_q["appointment_delay_blocks"]
        g1_id = sl.object_id(of_q["origin_bundle"]["guardian_records"][0]["payload"])
        g2_own, g2_gr, g2_s = _kp(f"{tag_q}-g2-own"), _kp(f"{tag_q}-g2-gr"), _kp(f"{tag_q}-g2-s")
        g3_own, g3_gr, g3_s = _kp(f"{tag_q}-g3-own"), _kp(f"{tag_q}-g3-gr"), _kp(f"{tag_q}-g3-s")
        g2_pol, g3_pol = {"kind": "key", "pk": g2_own["comp"]}, {"kind": "key", "pk": g3_own["comp"]}
        g2_reg, g3_reg = {"txid": _h32(f"{tag_q}-g2-reg"), "vout": 0}, {"txid": _h32(f"{tag_q}-g3-reg"), "vout": 0}
        of_q["chain"]["names"][f"id/{tag_q}-g2"] = sv.make_name_history(f"id/{tag_q}-g2", g2_reg, g2_pol, {"link": {"grant": g2_gr["xonly"]}}, first_height=748000, update_height=748600)
        of_q["chain"]["names"][f"id/{tag_q}-g3"] = sv.make_name_history(f"id/{tag_q}-g3", g3_reg, g3_pol, {"link": {"grant": g3_gr["xonly"]}}, first_height=748000, update_height=748600)
        rost_p = {
            "arbiter_pk": gp_q["arbiter_pk"], "challenger_pk": gp_q["challenger_pk"], "disposer_pk": gp_q["disposer_pk"],
            "effective_delay_blocks": dly_q, "genesis": GENESIS_MAIN, "issuer": of_q["origin_bundle"]["origin"]["payload"]["issuer"],
            "network": "main", "next_roster_policy": vac_q, "next_roster_vout": 0, "origin_id": of_q["_origin_id"],
            "prev_revision": 1, "prev_roster_outpoint": {"txid": gp_q["roster_seal"]["txid"], "vout": 0},
            "quorums": {k: q_obj for k in gp_q["quorums"]},
            "revision": 2, "revision_size": 3,
            "slots": [
                {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": g1_id, "slot": 1},
                {"action": "new_vacant", "new_vacant_policy": vac_q, "new_vacant_vout": 1, "slot": 2},
                {"action": "new_vacant", "new_vacant_policy": vac_q, "new_vacant_vout": 2, "slot": 3},
            ],
            "type": "seallink-guardian-roster/1",
        }
        rost_e = sl.sign_envelope(rost_p, [of_q["_keys"]["reg_cred"]["sk"]])
        rtx = _h32(f"{tag_q}-rtx")
        of_q["chain"]["txs"][gp_q["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
        of_q["chain"]["txs"][rtx] = {
            "confirmed_height": 749100, "inputs": [rm.make_policy_input(gp_q["roster_seal"]["txid"], 0, vac_q)],
            "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost_e)).hex(),
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_q)}, "1": {"script_pubkey_hex": _spk_hex(vac_q)}, "2": {"script_pubkey_hex": _spk_hex(vac_q)}},
        }
        of_q["origin_bundle"]["roster_records"] = [rost_e]
        for s_num, g_nm, g_pol, g_reg, g_gr, g_s, r_vout in [
            (2, f"id/{tag_q}-g2", g2_pol, g2_reg, g2_gr, g2_s, 1),
            (3, f"id/{tag_q}-g3", g3_pol, g3_reg, g3_gr, g3_s, 2),
        ]:
            p_pol = {"delay_blocks": dly_q, "keys": {"challenger": gp_q["challenger_pk"], "disposer": gp_q["disposer_pk"], "guardian": g_s["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}
            a_pol = {"keys": sl.canonical_branch_pair(gp_q["disposer_pk"], g_s["comp"]), "kind": "branch", "template": "either_of_2"}
            gp_rec_p = {
                "activation_mode": "appointed", "active_policy": a_pol, "effective_delay_blocks": dly_q,
                "genesis": GENESIS_MAIN, "guardian": {"name": g_nm, "owner_policy": g_pol, "registration": g_reg},
                "issuer": of_q["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
                "origin_id": of_q["_origin_id"], "pending_policy": p_pol, "pending_vout": 0,
                "prev_outpoint": {"txid": rtx, "vout": r_vout}, "revision": 2, "slot": s_num, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
            }
            gp_rec = sl.sign_envelope(gp_rec_p, [of_q["_keys"]["reg_cred"]["sk"]])
            gp_ass = sl.sign_envelope(
                {"expires_at": now0 + 100000, "genesis": GENESIS_MAIN, "issued_at": now0 - 100, "network": "main", "nonce": _h32(f"{tag_q}-ga-{s_num}"), "party_id": f"g-{s_num}", "party_name": g_nm, "party_role": "guardian", "target_id": sl.object_id(gp_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1"},
                [g_gr["sk"]],
            )
            of_q["origin_bundle"]["guardian_records"].append(gp_rec)
            of_q["origin_bundle"]["guardian_assents"].append(gp_ass)
            dtx = _h32(f"{tag_q}-0d-{s_num}")
            etx = _h32(f"{tag_q}-0e-{s_num}")
            of_q["chain"]["txs"][rtx]["outputs"][str(r_vout)]["spent_by_txid"] = dtx
            of_q["chain"]["txs"][dtx] = {"confirmed_height": 749300, "inputs": [rm.make_policy_input(rtx, r_vout, vac_q)], "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(gp_rec)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(p_pol), "spent_by_txid": etx}}}
            of_q["chain"]["txs"][etx] = {"confirmed_height": 749300 + dly_q, "inputs": [sv.make_guardian_csv_input(dtx, 0, p_pol, sequence=dly_q)], "opreturn_hex": sl.encode_opreturn(0x0E, sl.object_id(gp_rec_p)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(a_pol)}}, "version": 2}
        return {"of": of_q, "g2_nm": f"id/{tag_q}-g2", "g2_gr": g2_gr}

    for q_tag, q_spec, q_note in [
        ("ceil-1of2-of-3", {"den": 2, "min": 1, "num": 1}, "max(1, ceil(1*3/2)) == 2 (distinguishes ceil from floor=1)"),
        ("min-floor-1of3-of-3-min2", {"den": 3, "min": 2, "num": 1}, "max(2, ceil(1*3/3)) == 2 (distinguishes max(min, ...) from ceil=1)"),
    ]:
        qfx = _build_3slot_quorum_fx(q_tag, q_spec)
        of_q = qfx["of"]
        wa_base_p = {"expires_at": now0 + 5000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_q["_origin_id"], "revision": 2, "ward_name": "id/child-leo"}, "issued_at": now0 - 50, "network": "main", "nonce": _h32(f"d20-q-{q_tag}-1"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(of_q["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
        wa_1 = sl.sign_guardian_envelope(wa_base_p, [{"guardian_name": "id/parent-a", "revision": 2, "signers": [of_q["_keys"]["g1_gr"]["sk"]], "slot": 1}])
        wa_2 = sl.sign_guardian_envelope(
            {**wa_base_p, "nonce": _h32(f"d20-q-{q_tag}-2")},
            [
                {"guardian_name": "id/parent-a", "revision": 2, "signers": [of_q["_keys"]["g1_gr"]["sk"]], "slot": 1},
                {"guardian_name": qfx["g2_nm"], "revision": 2, "signers": [qfx["g2_gr"]["sk"]], "slot": 2},
            ],
        )
        add(
            f"d20-quorum-{q_tag}-1-approval-refuse",
            ["SL-ORIG-006", "SL-ORIG-016"],
            "assent",
            {"assent": wa_1, "chain": of_q["chain"], "contract": of_q["contract"], "origin_bundle": of_q["origin_bundle"], "trusted_origin_issuer_pins": of_q["trusted_origin_issuer_pins"]},
            "REFUSE",
            "GUARDIAN_QUORUM_UNMET",
            f"R19-4 H-18 Quorum pin ({q_note}): 1 guardian approval MUST refuse GUARDIAN_QUORUM_UNMET.",
        )
        add(
            f"d20-quorum-{q_tag}-2-approvals-admit",
            ["SL-ORIG-006", "SL-ORIG-016"],
            "assent",
            {"assent": wa_2, "chain": of_q["chain"], "contract": of_q["contract"], "origin_bundle": of_q["origin_bundle"], "trusted_origin_issuer_pins": of_q["trusted_origin_issuer_pins"]},
            "ADMIT",
            None,
            f"R19-4 H-18 Quorum pin ({q_note}): 2 guardian approvals satisfy quorum and ADMIT cleanly.",
        )

    # =========================================================================
    # SECTION 7: Targeted D20 Security Regressions (D20-DEC-5/7/9, D20-FIX-07/10/23/33/37)
    # =========================================================================
    # 7.1a D20-FIX-07: Non-cyclic 9-deep origin chain -> ORIGIN_UNVERIFIED (depth-8 control ADMITS!)
    ch_d9 = copy.deepcopy(rm._base_origin_fixture()["chain"])
    def _d9_bh(h_v: int) -> str:
        bh_s = _h32(f"d9-blk-{h_v}")
        ch_d9["blocks"][bh_s] = h_v
        ch_d9.setdefault("block_times", {})[str(h_v)] = now0 - (750000 - h_v) * 600
        return bh_s
    def _d9_nh(name_s: str, reg_d: dict[str, Any], opol_d: dict[str, Any], val_d: dict[str, Any], fh: int, uh: int) -> dict[str, Any]:
        nh = sv.make_name_history(name_s, reg_d, opol_d, val_d, first_height=fh, update_height=uh)
        for u_x in nh["updates"]:
            u_x["block_hash"] = _d9_bh(int(u_x["confirmed_height"]))
        return nh
    d9_pins: list[dict[str, Any]] = []
    d9_obs: dict[str, dict[str, Any]] = {}
    d9_nodes: list[dict[str, Any]] = []
    for i_d9 in range(10):
        k_o = _kp(f"d9-o-{i_d9}")
        k_c = _kp(f"d9-c-{i_d9}")
        k_bs = _kp(f"d9-bs-{i_d9}")
        k_ss = _kp(f"d9-ss-{i_d9}")
        opol = {"kind": "key", "pk": k_o["comp"]}
        reg_op = {"txid": _h32(f"d9-reg-{i_d9}"), "vout": 0}
        name_i = f"id/d9-n{i_d9}"
        pin_i = {"name": name_i, "owner_policy": opol, "registration": reg_op, "role_policy": {"m": 1, "pks": [k_c["xonly"]]}}
        d9_nodes.append({"name": name_i, "pin": pin_i, "k_o": k_o, "k_c": k_c, "k_bs": k_bs, "k_ss": k_ss, "opol": opol, "reg": reg_op})
        if i_d9 < 9:
            d9_pins.append({"name": name_i, "registration": reg_op, "valid_from_height": 0})
    ch_d9["names"][d9_nodes[0]["name"]] = _d9_nh(
        d9_nodes[0]["name"], d9_nodes[0]["reg"], d9_nodes[0]["opol"],
        {"link": {"cred": d9_nodes[0]["k_c"]["xonly"]}}, 748000, 748010,
    )
    for i_d9 in range(1, 10):
        nd = d9_nodes[i_d9]
        par = d9_nodes[i_d9 - 1]
        bs_pol = {"kind": "key", "pk": nd["k_bs"]["comp"]}
        ss_pol = {"kind": "key", "pk": nd["k_ss"]["comp"]}
        t_bs, t_ss = _h32(f"d9-tbs-{i_d9}"), _h32(f"d9-tss-{i_d9}")
        t_o, t_b = _h32(f"d9-to-{i_d9}"), _h32(f"d9-tb-{i_d9}")
        h_o = 748100 + i_d9 * 20
        orig_p_i = {
            "binding_seal": {"script_policy": bs_pol, "txid": t_bs, "vout": 0},
            "claims": {"intended_name": nd["name"], "intended_owner_policy": nd["opol"]},
            "genesis": GENESIS_MAIN,
            "issuer": par["pin"], "name_recovery": {"mode": "none"}, "network": "main",
            "origin_class": "organization", "request_sha256": _h32(f"d9-req-{i_d9}"),
            "status_seal": {"script_policy": ss_pol, "txid": t_ss, "vout": 0},
            "subject_initial_key": nd["k_o"]["xonly"], "type": "seallink-origin/1",
        }
        orig_env_i = sl.sign_envelope(orig_p_i, [par["k_c"]["sk"]])
        oid_i = sl.object_id(orig_p_i)
        bnd_i = {
            "binding_mode": "initial", "genesis": GENESIS_MAIN, "name": nd["name"], "network": "main",
            "origin_id": oid_i, "owner_policy": nd["opol"], "registration": nd["reg"], "seq": 1,
            "type": "seallink-name-binding/1",
        }
        ch_d9["txs"][t_bs] = {"block_hash": _d9_bh(h_o - 5), "confirmed_height": h_o - 5, "inputs": [rm.make_policy_input(_h32(f"d9-f-bs-{i_d9}"), 0, nd["opol"])], "outputs": {"0": {"script_pubkey_hex": _spk_hex(bs_pol), "spent_by_txid": t_b}}}
        ch_d9["txs"][t_ss] = {"block_hash": _d9_bh(h_o - 5), "confirmed_height": h_o - 5, "inputs": [rm.make_policy_input(_h32(f"d9-f-ss-{i_d9}"), 0, nd["opol"])], "outputs": {"0": {"script_pubkey_hex": _spk_hex(ss_pol)}}}
        ch_d9["txs"][t_o] = {"block_hash": _d9_bh(h_o), "confirmed_height": h_o, "inputs": [rm.make_policy_input(_h32(f"d9-f-o-{i_d9}"), 0, nd["opol"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env_i)).hex(), "outputs": {}}
        ch_d9["txs"][t_b] = {"block_hash": _d9_bh(h_o + 2), "confirmed_height": h_o + 2, "inputs": [rm.make_policy_input(t_bs, 0, bs_pol)], "opreturn_hex": rm.encode_0c(bnd_i).hex(), "outputs": {}}
        ch_d9["names"][nd["name"]] = _d9_nh(
            nd["name"], nd["reg"], nd["opol"],
            {"link": {"cred": nd["k_c"]["xonly"], "origin": oid_i}}, h_o + 1, h_o + 5,
        )
        nd["oid"] = oid_i
        nd["ob"] = {"name_binding": bnd_i, "name_binding_txid": t_b, "origin": orig_env_i, "origin_anchor_txid": t_o}
        d9_obs[oid_i] = nd["ob"]
    add(
        "d20-a-fix07-depth8-origin-admit",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": ch_d9, "expect_active_name": d9_nodes[8]["name"], "origin_bundle": d9_nodes[8]["ob"], "origin_bundles_by_oid": d9_obs, "trusted_origin_issuer_pins": d9_pins},
        "ADMIT_AUTONOMOUS",
        None,
        "D20-FIX-07: Non-cyclic 8-deep nested origin-certified issuer chain is within the depth-8 bound and ADMITS cleanly.",
    )
    add(
        "d20-a-fix07-depth9-origin-refuse",
        ["SL-ORIG-002"],
        "origin_status",
        {"chain": ch_d9, "origin_bundle": d9_nodes[9]["ob"], "origin_bundles_by_oid": d9_obs, "trusted_origin_issuer_pins": d9_pins},
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "D20-FIX-07: Non-cyclic 9-deep nested origin-certified issuer chain exceeds the depth-8 bound and MUST refuse ORIGIN_UNVERIFIED.",
    )

    # 7.1 D20-FIX-07: Cyclic guardian origin (id/parent-a pointing back to id/child-leo's own origin_id) -> GUARDIAN_INACTIVE (no recursion crash!)
    of_cyc = rm._base_origin_fixture()
    pa_u_cyc = of_cyc["chain"]["names"]["id/parent-a"]["updates"][-1]
    pa_u_cyc["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(pa_u_cyc["owner_policy"])),
        name=b"id/parent-a",
        value=sl.jcs_encode({"link": {"grant": of_cyc["_keys"]["g1_gr"]["xonly"], "origin": of_cyc["_origin_id"]}}),
    ).hex()
    wa_cyc = sl.sign_guardian_envelope(
        {"expires_at": now0 + 5000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_cyc["_origin_id"], "revision": 1, "ward_name": "id/child-leo"}, "issued_at": now0 - 50, "network": "main", "nonce": _h32("d20-cyc-wa"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(of_cyc["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_cyc["_keys"]["g1_gr"]["sk"]], "slot": 1}],
    )
    add(
        "d20-fix07-cyclic-guardian-origin-refuse",
        ["SL-ORIG-002", "SL-ORIG-006"],
        "assent",
        {"assent": wa_cyc, "chain": of_cyc["chain"], "contract": of_cyc["contract"], "origin_bundle": of_cyc["origin_bundle"], "origin_bundles_by_oid": {of_cyc["_origin_id"]: of_cyc["origin_bundle"]}, "trusted_origin_issuer_pins": of_cyc["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D20-FIX-07 (R19-10 B-01): Cyclic guardian link.origin pointing back to ward's own origin_id MUST terminate cleanly and refuse GUARDIAN_INACTIVE.",
    )

    # 7.2 D20-DEC-5: Observed unsupported_script update on B_1 (hostile P2PKH / non-UTF-8 value) does NOT brick 0x0c recovery to SegWit B_2!
    of_us = rm._base_origin_fixture()
    u_us_b1 = of_us["chain"]["names"]["id/child-leo"]["updates"]
    p_us_b1 = u_us_b1[-1]
    u_us_b1.append({
        "confirmed_height": 749050, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", b"\x76\xa9\x14" + (b"\x55" * 20) + b"\x88\xac", name=b"id/child-leo", value=b"\xff\xfe").hex(),
        "owner_policy": {"kind": "unsupported_script", "spk_hex": (b"\x76\xa9\x14" + (b"\x55" * 20) + b"\x88\xac").hex()},
        "prev_input": {"sighash_bytes": [1], "txid": p_us_b1["txid"], "vout": 0, "witness_policy": p_us_b1["owner_policy"]},
        "txid": _h32("d20-us-hostile-b1"), "vout": 0,
    })
    rec_s_us = of_us["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2_us_pol = {"kind": "key", "pk": _kp("d20-us-b2")["comp"]}
    b2_us_reg = {"txid": _h32("d20-us-b2-reg"), "vout": 0}
    b2_us = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-rescued", "network": "main",
        "next_recovery_policy": rec_s_us["script_policy"], "next_recovery_vout": 0, "origin_id": of_us["_origin_id"],
        "owner_policy": b2_us_pol, "registration": b2_us_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_us["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    t_rec_us = _h32("d20-us-rec-tx")
    of_us["chain"]["names"]["id/child-leo-rescued"] = sv.make_name_history("id/child-leo-rescued", b2_us_reg, b2_us_pol, {"link": {"origin": of_us["_origin_id"]}}, first_height=749060, update_height=749070)
    of_us["chain"]["txs"][rec_s_us["txid"]]["outputs"]["0"]["spent_by_txid"] = t_rec_us
    of_us["chain"]["txs"][t_rec_us] = {
        "confirmed_height": 749100, "inputs": [rm.make_policy_input(rec_s_us["txid"], 0, rec_s_us["script_policy"])],
        "opreturn_hex": rm.encode_0c(b2_us).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_s_us["script_policy"])}},
    }
    of_us["origin_bundle"]["recovery_bindings"] = [b2_us]
    add(
        "d20-dec5-unsupported-script-b1-does-not-brick-0x0c-admit",
        ["SL-ORIG-013", "SL-LDGR-005"],
        "origin_status",
        {"chain": of_us["chain"], "expect_active_name": "id/child-leo-rescued", "origin_bundle": of_us["origin_bundle"], "trusted_origin_issuer_pins": of_us["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-5 (R19-9 B-06): Observed hostile P2PKH/non-UTF-8 update on B_1 sets unsupported_script (NOT history_truncated), so 0x0c recovery to SegWit B_2 promotes cleanly.",
    )

    # 7.3 D20-DEC-7: Spent status_seal (end/1) survives a later 0x0b(role="cred") on civil-registry -> SUBJECT_ENDED (cannot resurrect dead origin!)
    of_end0b = rm._base_origin_fixture()
    ss_73 = of_end0b["origin_bundle"]["origin"]["payload"]["status_seal"]
    end_env_73 = sl.sign_envelope(
        {
            "basis_sha256": _h32("d20-end0b-basis"), "genesis": GENESIS_MAIN, "issued_at": now0 - 500,
            "issuer": of_end0b["origin_bundle"]["origin"]["payload"]["issuer"],
            "network": "main", "origin_id": of_end0b["_origin_id"], "reason": "death",
            "status_prev_outpoint": {"txid": ss_73["txid"], "vout": ss_73["vout"]},
            "type": "seallink-end/1",
        },
        [of_end0b["_keys"]["reg_cred"]["sk"]],
    )
    end_tx_73 = _h32("d20-end0b-tx")
    of_end0b["chain"]["txs"][ss_73["txid"]]["outputs"]["0"]["spent_by_txid"] = end_tx_73
    of_end0b["chain"]["txs"][end_tx_73] = {
        "confirmed_height": 749100, "inputs": [rm.make_policy_input(ss_73["txid"], 0, ss_73["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env_73)).hex(), "outputs": {},
    }
    of_end0b["origin_bundle"]["end_record"] = end_env_73
    # Later 0x0b(role="cred") on id/civil-registry with h_c=749050 (< end_tx_73 height 749100!) MUST NOT resurrect the ended origin!
    reg_u_73 = of_end0b["chain"]["names"]["id/civil-registry"]["updates"]
    reg_prev_73 = reg_u_73[-1]
    brk_73 = {
        "genesis": GENESIS_MAIN, "h_c": 749050,
        "issuer": {"name": "id/civil-registry", "registration": of_end0b["origin_bundle"]["origin"]["payload"]["issuer"]["registration"]},
        "name_input": {"txid": reg_prev_73["txid"], "vout": reg_prev_73["vout"]}, "role": "cred",
        "type": "seallink-credential-break/1",
    }
    reg_u_73.append({
        "confirmed_height": 749200, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_73).hex(), h_c=749050).hex(),
        "output_script_hex": reg_prev_73["output_script_hex"], "owner_policy": reg_prev_73["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": reg_prev_73["txid"], "vout": reg_prev_73["vout"], "witness_policy": reg_prev_73["owner_policy"]},
        "txid": _h32("d20-end0b-brk-tx"), "vout": 0,
    })
    add(
        "d20-dec7-spent-status-seal-end-survives-0x0b-cred-refuse",
        ["SL-ORIG-005", "SL-CONT-011"],
        "origin_status",
        {"chain": of_end0b["chain"], "origin_bundle": of_end0b["origin_bundle"], "trusted_origin_issuer_pins": of_end0b["trusted_origin_issuer_pins"]},
        "REFUSE",
        "SUBJECT_ENDED",
        "D20-DEC-7 (R19-4 H-11): Spent status_seal with confirmed end/1 cannot be resurrected by a later 0x0b(role='cred') on the civil registry -> SUBJECT_ENDED.",
    )

    # 7.4 D20-FIX-10: Reorg seq==max_seq+1 cumulative_entries_count mismatch AND non-reorg jump cumulative_entries_count reset -> LOG_COMPROMISED!
    eco_f10 = bd11._build_log_ecosystem("d20-f10", role="notary", with_4_checkpoints=False)
    ch_f10 = copy.deepcopy(eco_f10["chain_at_cp1"])
    cp1_f10_p = eco_f10["cp1_env"]["payload"]
    cp1_f10_sid = sl.checkpoint_state_id(cp1_f10_p)
    # Build cp2_bad with cumulative_entries_count=99 (should be cp1.cumulative_entries_count(0) + batch_count(0) == 0!)
    cp2_f10_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_f10_sid)]).hex(),
        "cumulative_entries_count": 99,
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_f10["gen_op"],
        "issuer": eco_f10["iss_role_pin"], "log_id": eco_f10["log_id"], "network": "main",
        "next_log_policy": eco_f10["seal_pol"], "next_log_vout": 1, "prev_checkpoint_id": cp1_f10_sid,
        "prev_log_outpoint": {"txid": eco_f10["cp1_tx"], "vout": 1}, "role": "notary", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp2_f10_env = sl.sign_envelope(cp2_f10_p, [eco_f10["iss_role"]["sk"]])
    cp2_f10_tx = _h32("d20-f10-cp2")
    ch_f10["txs"][eco_f10["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = cp2_f10_tx
    ch_f10["txs"][cp2_f10_tx] = {
        "confirmed_height": 749970, "inputs": [rm.make_policy_input(eco_f10["cp1_tx"], 1, eco_f10["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_f10_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_f10["seal_pol"])}},
    }
    j_f10_reorg = sv.FencedJournal(_h32("d20-f10-j1"), chain_scope=("main", GENESIS_MAIN))
    j_f10_reorg.append("log-head", {
        "block_hash": _h32("d20-f10-orphaned-bh"),  # orphaned ex_head block_hash!
        "checkpoint_id": sl.content_addr(eco_f10["cp1_env"]),
        "checkpoint_object_id": sl.object_id(cp1_f10_p),
        "checkpoint_state_id": cp1_f10_sid,
        "checkpoint_txid": eco_f10["cp1_tx"],
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": ch_f10["txs"][eco_f10["cp1_tx"]]["confirmed_height"],
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": eco_f10["iss_name"],
        "issuer_registration": eco_f10["iss_reg"],
        "log_id": eco_f10["log_id"],
        "log_root_height": ch_f10["txs"][eco_f10["cp1_tx"]]["confirmed_height"],
        "max_seq": 1,
        "next_log_outpoint": {"txid": eco_f10["cp1_tx"], "vout": 1},
        "next_log_policy": eco_f10["seal_pol"],
        "role": "notary",
        "root_log_id": eco_f10["log_id"],
        "terminal": False,
    })
    add(
        "d20-fix10-reorg-seq-plus-1-cumulative-count-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_f10, "checkpoint": cp2_f10_env, "checkpoint_txid": cp2_f10_tx,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_f10_reorg.entries], "journal_id": j_f10_reorg.journal_id},
            "reorg_prev_checkpoint": eco_f10["cp1_env"],
            "reorg_prev_checkpoint_txid": eco_f10["cp1_tx"],
            "reorg_prev_checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, cp1_f10_sid)], 0),
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "D20-FIX-10 (R19-10 H-05): Post-reorg seq==max_seq+1 checkpoint whose cumulative_entries_count mismatches ex_head.cumulative_entries_count + batch_count MUST refuse LOG_COMPROMISED.",
    )

    # 7.4b Non-reorg jump seq=1 -> seq=3 whose cumulative_entries_count drops below ex_head.cumulative_entries_count + batch_count -> LOG_COMPROMISED!
    cp2_f10_ok_p = {**cp2_f10_p, "cumulative_entries_count": 0}
    cp2_f10_ok_env = sl.sign_envelope(cp2_f10_ok_p, [eco_f10["iss_role"]["sk"]])
    cp2_f10_ok_sid = sl.checkpoint_state_id(cp2_f10_ok_p)
    cp3_f10_leaves = [sl.ckpt_leaf(1, cp1_f10_sid), sl.ckpt_leaf(2, cp2_f10_ok_sid)]
    cp3_f10_drop_p = {
        "batch_count": 2, "batch_root": sl.build_merkle_tree([_h32("f10-l1"), _h32("f10-l2")])[0],
        "checkpoints_root": sl.rfc9162_mth(cp3_f10_leaves).hex(),
        "cumulative_entries_count": 3,  # LESS than persisted ex_head(5) + batch_count(2) = 7!
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_f10["gen_op"],
        "issuer": eco_f10["iss_role_pin"], "log_id": eco_f10["log_id"], "network": "main",
        "next_log_policy": eco_f10["seal_pol"], "next_log_vout": 1, "prev_checkpoint_id": cp2_f10_ok_sid,
        "prev_log_outpoint": {"txid": cp2_f10_tx, "vout": 1}, "role": "notary", "seq": 3, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3_f10_drop_env = sl.sign_envelope(cp3_f10_drop_p, [eco_f10["iss_role"]["sk"]])
    cp3_f10_tx = _h32("d20-f10-cp3")
    ch_f10_j = copy.deepcopy(ch_f10)
    ch_f10_j["txs"][cp2_f10_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_f10_ok_env)).hex()
    ch_f10_j["txs"][cp2_f10_tx]["outputs"]["1"]["spent_by_txid"] = cp3_f10_tx
    ch_f10_j["txs"][cp3_f10_tx] = {
        "confirmed_height": 749980, "inputs": [rm.make_policy_input(cp2_f10_tx, 1, eco_f10["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3_f10_drop_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_f10["seal_pol"])}},
    }
    j_f10_drop = sv.FencedJournal(_h32("d20-f10-j2"), chain_scope=("main", GENESIS_MAIN))
    j_f10_drop.append("log-head", {
        "block_hash": ch_f10_j["txs"][eco_f10["cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(eco_f10["cp1_env"]),
        "checkpoint_object_id": sl.object_id(cp1_f10_p),
        "checkpoint_state_id": cp1_f10_sid,
        "checkpoint_txid": eco_f10["cp1_tx"],
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": ch_f10_j["txs"][eco_f10["cp1_tx"]]["confirmed_height"],
        "cumulative_entries_count": 5,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": eco_f10["iss_name"],
        "issuer_registration": eco_f10["iss_reg"],
        "log_id": eco_f10["log_id"],
        "log_root_height": ch_f10_j["txs"][eco_f10["cp1_tx"]]["confirmed_height"],
        "max_seq": 1,
        "next_log_outpoint": {"txid": eco_f10["cp1_tx"], "vout": 1},
        "next_log_policy": eco_f10["seal_pol"],
        "role": "notary",
        "root_log_id": eco_f10["log_id"],
        "terminal": False,
    })
    add(
        "d20-fix10-non-reorg-jump-count-reset-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_f10_j, "checkpoint": cp3_f10_drop_env, "checkpoint_txid": cp3_f10_tx,
            "head_inclusion_proof": sl.rfc9162_inclusion_proof(cp3_f10_leaves, 0),
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_f10_drop.entries], "journal_id": j_f10_drop.journal_id},
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "D20-FIX-10 (R19-10 H-05): Non-reorg jump seq=1 -> seq=3 whose cumulative_entries_count < ex_head.cumulative_entries_count + batch_count MUST refuse LOG_COMPROMISED.",
    )

    # 7.5 D20-DEC-9: Per-label migration journal_pos anti-replay (same label stale pos -> SERVICE_MIGRATION_INVALID; distinct label pos=1 -> ADMIT!)
    fx_ml = rm._base_invocation_fixture()
    src_ml_own, src_ml_rcpt = _kp("d20-ml-s-own"), _kp("d20-ml-s-rcpt")
    dst_ml_own, dst_ml_rcpt = _kp("d20-ml-d-own"), _kp("d20-ml-d-rcpt")
    src_ml_pol, dst_ml_pol = {"kind": "key", "pk": src_ml_own["comp"]}, {"kind": "key", "pk": dst_ml_own["comp"]}
    src_ml_reg, dst_ml_reg = {"txid": _h32("d20-ml-s-reg"), "vout": 0}, {"txid": _h32("d20-ml-d-reg"), "vout": 0}
    src_ml_man = {"network": "main", "owner": "id/d20-ml-src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org/sl", "receipt_key": src_ml_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    dst_ml_man = {"network": "main", "owner": "id/d20-ml-dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org/sl", "receipt_key": dst_ml_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    src_ml_mh, dst_ml_mh = sl.content_addr(src_ml_man), sl.content_addr(dst_ml_man)
    fx_ml["chain"]["names"]["id/d20-ml-src"] = sv.make_name_history("id/d20-ml-src", src_ml_reg, src_ml_pol, {"m": {"h": src_ml_mh, "s": 1}, "receipt_key": src_ml_rcpt["xonly"]}, first_height=748000, update_height=749000)
    fx_ml["chain"]["names"]["id/d20-ml-dst"] = sv.make_name_history("id/d20-ml-dst", dst_ml_reg, dst_ml_pol, {"m": {"h": dst_ml_mh, "s": 1}, "receipt_key": dst_ml_rcpt["xonly"]}, first_height=748000, update_height=749000)
    fx_ml["chain"]["manifests"][src_ml_mh] = src_ml_man
    fx_ml["chain"]["manifests"][dst_ml_mh] = dst_ml_man
    def _mk_mig_pair(lbl: str, pos: int, tag_m: str) -> tuple[dict[str, Any], dict[str, Any]]:
        mid = _h32(f"d20-ml-mid-{tag_m}")
        inv_m = {"holder_name": "id/alice", "items": [], "label": lbl, "migration_id": mid, "service_type": "mail"}
        mig_m = sl.sign_envelope(
            {
                "dest_executor": {"name": "id/d20-ml-dst", "owner_policy": dst_ml_pol, "registration": dst_ml_reg},
                "genesis": GENESIS_MAIN, "holder": {"name": "id/alice", "owner_policy": fx_ml["_alice_owner_pol"], "registration": fx_ml["_alice_reg"]},
                "inventory_sha256": sl.sha256(sl.jcs_encode(inv_m)).hex(), "issued_at": now0 - 50,
                "journal_commitment": _h32(f"d20-ml-jc-{tag_m}"), "journal_pos": pos, "label": lbl,
                "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
                "source_executor": {"name": "id/d20-ml-src", "owner_policy": src_ml_pol, "registration": src_ml_reg},
                "type": "seallink-migration/1",
            },
            [src_ml_rcpt["sk"]],
        )
        eb_m = {"inventory": inv_m, "source_journal_commitment": _h32(f"d20-ml-jc-{tag_m}"), "source_journal_pos": pos}
        return mig_m, eb_m
    mig_work_5, eb_work_5 = _mk_mig_pair("work", 5, "work5")
    mig_pers_1, eb_pers_1 = _mk_mig_pair("personal", 1, "pers1")
    j_ml_seed = sv.FencedJournal(_h32("d20-ml-j1"), enabled_modules=sv.ALL_OPTIONAL_MODULES, chain_scope=("main", GENESIS_MAIN))
    j_ml_seed.append("migration-applied", {
        "holder_name": "id/alice", "holder_registration": fx_ml["_alice_reg"],
        "inventory_sha256": _h32("d20-ml-prev-inv"), "label": "work",
        "migration_id": _h32("d20-ml-prev-work"), "recorded_at": now0 - 100, "service_type": "mail",
        "source_journal_pos": 5, "source_name": "id/d20-ml-src", "source_registration": src_ml_reg,
    })
    add(
        "d20-dec9-migration-same-label-stale-pos-refuse",
        ["SL-SERV-002"],
        "migration",
        {
            "chain": fx_ml["chain"], "export_bundle": eb_work_5,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_ml_seed.entries], "journal_id": j_ml_seed.journal_id},
            "local_executor_pin": {"name": "id/d20-ml-dst", "owner_policy": dst_ml_pol, "registration": dst_ml_reg},
            "manifests": fx_ml["chain"]["manifests"], "migration": mig_work_5, "mode": "activate",
        },
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "D20-DEC-9 (R19-4 M-18): Activating the same (service_type, holder, label='work') at stale source_journal_pos <= 5 MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    add(
        "d20-dec9-migration-distinct-label-pos-1-admit",
        ["SL-SERV-002"],
        "migration",
        {
            "chain": fx_ml["chain"], "export_bundle": eb_pers_1,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_ml_seed.entries], "journal_id": j_ml_seed.journal_id},
            "local_executor_pin": {"name": "id/d20-ml-dst", "owner_policy": dst_ml_pol, "registration": dst_ml_reg},
            "manifests": fx_ml["chain"]["manifests"], "migration": mig_pers_1, "mode": "stage",
        },
        "ADMIT",
        None,
        "D20-DEC-9 (R19-4 M-18): Per-label migration anti-replay allows distinct label='personal' with source_journal_pos=1 even after label='work' imported pos=5.",
        module="service-migration",
    )

    # 7.6 D20-FIX-23: Risk Class 2 (agent/brief) admits at tip_age == 4000s (<= 7200s), while Risk Class 1 (mail/send) refuses CHAIN_UNHEALTHY (> 3600s)!
    fx_rc2 = copy.deepcopy(fx_ab)
    fx_rc2["chain"]["tip_header_time"] = fx_rc2["chain"]["now"] - 4000
    fx_rc2["chain"]["tip_median_time_past"] = fx_rc2["chain"]["now"] - 4000
    fx_rc2["chain"]["block_times"] = {str(fx_rc2["chain"]["tip_height"]): fx_rc2["chain"]["now"] - 4000}
    add(
        "d20-fix23-risk-class2-agent-brief-4000s-tip-age-admit",
        ["SL-LDGR-001"],
        "invocation",
        fx_rc2,
        "ADMIT",
        None,
        "D20-FIX-23: Risk Class 2 action (agent/brief) admits cleanly at tip_age == 4000s (above Risk Class 1 3600s cap, within Risk Class 2 7200s cap).",
    )
    fx_rc1 = copy.deepcopy(fx_ms)
    fx_rc1["chain"]["tip_header_time"] = fx_rc1["chain"]["now"] - 4000
    fx_rc1["chain"]["tip_median_time_past"] = fx_rc1["chain"]["now"] - 4000
    fx_rc1["chain"]["block_times"] = {str(fx_rc1["chain"]["tip_height"]): fx_rc1["chain"]["now"] - 4000}
    add(
        "d20-fix23-risk-class1-mail-send-4000s-tip-age-refuse",
        ["SL-LDGR-001"],
        "invocation",
        fx_rc1,
        "REFUSE",
        "CHAIN_TIP_STALE",
        "D20-FIX-23: Risk Class 1 action (mail/send) refuses CHAIN_TIP_STALE at tip_age == 4000s (> 3600s cap).",
    )
