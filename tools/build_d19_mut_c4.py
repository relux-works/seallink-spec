#!/usr/bin/env python3
"""Targeted verifier-mutation conformance cases for cluster c4 (sections 09 & 11)."""
from __future__ import annotations

import copy
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
_DER_SIG_ALL = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-mc4:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc4:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _mine_regtest_hdr(ver: int, prev_le: bytes, merkle_le: bytes, ntime: int, nbits: int = 0x207FFFFF) -> bytes:
    tgt = sl.bits_to_target(nbits)
    for nonce in range(200000):
        cand = struct.pack("<I", ver) + prev_le + merkle_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(cand), "little") <= tgt:
            return cand
    raise AssertionError("regtest header mine failed")


def _add_pw_tx(
    chain: dict[str, Any],
    txid: str,
    *,
    height: int,
    opreturn_hex: str | None = None,
    outputs: dict[str, Any] | None = None,
    block_time: int | None = None,
    tag: str,
) -> None:
    """Insert a physically consistent Profile-W confirmed tx funded by a dedicated earlier confirmed UTXO."""
    fk = _kp(f"fund-{tag}")
    fpol = {"kind": "key", "pk": fk["comp"]}
    ftx = _h32(f"fund-tx-{tag}")
    f_blk = _h32(f"fund-blk-{tag}")
    blk = _h32(f"blk-{tag}")
    fh = height - 2
    chain.setdefault("blocks", {})[f_blk] = fh
    chain["blocks"][blk] = height
    chain["txs"][ftx] = {
        "block_hash": f_blk,
        "confirmed_height": fh,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(fpol), "spent_by_txid": txid}},
    }
    tx_obj: dict[str, Any] = {
        "block_hash": blk,
        "confirmed_height": height,
        "inputs": [rm.make_policy_input(ftx, 0, fpol)],
        "outputs": dict(outputs or {}),
    }
    if opreturn_hex is not None:
        tx_obj["opreturn_hex"] = opreturn_hex
    if block_time is not None:
        tx_obj["block_time"] = block_time
    chain["txs"][txid] = tx_obj


def _make_contract_and_assent(tag: str, *, with_moderation: bool = False) -> dict[str, Any]:
    """Build a clean autonomous contract + valid alice assent + chain."""
    fx = rm._contract_fx()
    ch = copy.deepcopy(fx["chain"])
    now0 = int(ch["now"])
    c_obj = copy.deepcopy(fx["bundle"]["contract"])
    c_obj["parties"][0]["name_pin"] = {
        "name": "id/alice",
        "owner_policy": fx["_alice_owner_pol"],
        "registration": fx["_alice_reg"],
    }
    mod_k = _kp(f"{tag}-mod")
    if with_moderation:
        c_obj["moderation"] = {
            "moderator_key": mod_k["xonly"],
            "moderator_kind": "organization",
            "rules_sha256": _h32(f"{tag}-mod-rules"),
        }
    cid = sl.object_id(c_obj)
    alice_gr = fx["_keys"]["alice_gr"]
    ass_p: dict[str, Any] = {
        "expires_at": now0 + 3600,
        "genesis": GENESIS_MAIN,
        "issued_at": now0 - 10,
        "network": "main",
        "nonce": _h32(f"{tag}-ass-nonce"),
        "party_id": c_obj["parties"][0]["party_id"],
        "party_name": "id/alice",
        "party_role": c_obj["parties"][0]["role"],
        "target_id": cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    ass_env = sl.sign_envelope(ass_p, [alice_gr["sk"]])
    return {
        "alice_gr": alice_gr,
        "alice_owner_pol": fx["_alice_owner_pol"],
        "alice_reg": fx["_alice_reg"],
        "ass_env": ass_env,
        "ass_p": ass_p,
        "chain": ch,
        "cid": cid,
        "contract": c_obj,
        "fx": fx,
        "mod_k": mod_k,
        "now0": now0,
    }


def add_cases(add: Callable[..., None]) -> None:
    """Append cluster c4 verifier-mutation conformance cases (sections 09 & 11)."""

    # =========================================================================
    # SECTION 1: verify_assent & verify_contract_assents
    # =========================================================================
    ca_base = _make_contract_and_assent("ass-base")
    now0 = ca_base["now0"]

    # 1.1 ap["network"] != pinned_network (kills L7527 or->and)
    ass_net_p = {**ca_base["ass_p"], "network": "regtest"}
    add(
        "d19-mc4-assent-network-mismatch-refuse",
        ["SL-CONT-002", "SL-LDGR-001"],
        "assent",
        {
            "assent": sl.sign_envelope(ass_net_p, [ca_base["alice_gr"]["sk"]]),
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Assent payload network != verifier pinned_network must refuse CHAIN_MISMATCH.",
    )

    # 1.2 contract_obj["genesis"] != pinned_genesis (kills L7530 or->and)
    c_wgen = {**ca_base["contract"], "genesis": _h32("wrong-contract-genesis")}
    ass_wgen_p = {**ca_base["ass_p"], "target_id": sl.object_id(c_wgen)}
    add(
        "d19-mc4-assent-contract-genesis-mismatch-refuse",
        ["SL-CONT-002", "SL-LDGR-001"],
        "assent",
        {
            "assent": sl.sign_envelope(ass_wgen_p, [ca_base["alice_gr"]["sk"]]),
            "chain": ca_base["chain"],
            "contract": c_wgen,
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Contract genesis != verifier pinned_genesis must refuse CHAIN_MISMATCH.",
    )

    # 1.3 contract_anchor_txid missing on chain (kills L7551 refusal-return & wrong-code)
    add(
        "d19-mc4-assent-contract-anchor-missing-refuse",
        ["SL-CONT-003"],
        "assent",
        {
            "assent": ca_base["ass_env"],
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
            "contract_anchor_txid": _h32("missing-contract-anchor"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Missing 0x07 contract_anchor_txid must refuse CHAIN_FRAME_INVALID.",
    )

    # 1.4 contract_anchor_txid confirmed 0x07 with BAD witness (kills L7553 refusal-return & wrong-code)
    ch_cabw = copy.deepcopy(ca_base["chain"])
    catx_bw = _h32("catx-bad-wit")
    blk_cabw = _h32("blk-catx-bw")
    ch_cabw["blocks"][blk_cabw] = 749950
    ch_cabw["txs"][catx_bw] = {
        "block_hash": blk_cabw,
        "block_time": now0 - 600,
        "confirmed_height": 749950,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x07, ca_base["cid"]).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-assent-contract-anchor-bad-witness-refuse",
        ["SL-CONT-003", "SL-LDGR-005"],
        "assent",
        {
            "_preserve_bad_witness_txids": [catx_bw],
            "assent": ca_base["ass_env"],
            "chain": ch_cabw,
            "contract": ca_base["contract"],
            "contract_anchor_txid": catx_bw,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "0x07 contract_anchor_txid violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # 1.5 Valid Profile-W 0x07 contract_anchor_txid with anchor_height mismatch (kills L7556)
    ch_caok = copy.deepcopy(ca_base["chain"])
    catx_ok = _h32("catx-ok")
    catx_h = 749950
    catx_bt = now0 - 600
    _add_pw_tx(
        ch_caok,
        catx_ok,
        height=catx_h,
        opreturn_hex=sl.encode_opreturn(0x07, ca_base["cid"]).hex(),
        block_time=catx_bt,
        tag="catx-ok",
    )
    add(
        "d19-mc4-assent-anchor-height-mismatch-refuse",
        ["SL-CONT-003"],
        "assent",
        {
            "anchor_height": catx_h - 1,
            "assent": ca_base["ass_env"],
            "chain": ch_caok,
            "contract": ca_base["contract"],
            "contract_anchor_txid": catx_ok,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Caller anchor_height disagreeing with confirmed 0x07 contract_anchor_txid height must refuse CHAIN_FRAME_INVALID.",
    )

    # 1.6 Valid Profile-W 0x07 contract_anchor_txid with anchor_time mismatch (kills L7558)
    add(
        "d19-mc4-assent-anchor-time-mismatch-refuse",
        ["SL-CONT-003"],
        "assent",
        {
            "anchor_height": catx_h,
            "anchor_time": catx_bt - 1,
            "assent": ca_base["ass_env"],
            "chain": ch_caok,
            "contract": ca_base["contract"],
            "contract_anchor_txid": catx_ok,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Caller anchor_time disagreeing with confirmed 0x07 contract_anchor_txid block_time must refuse CHAIN_FRAME_INVALID.",
    )

    # 1.7 anchor_height supplied without anchor_time or contract_anchor_txid (kills L7562)
    add(
        "d19-mc4-assent-anchor-height-without-time-refuse",
        ["SL-CONT-003"],
        "assent",
        {
            "anchor_height": 749950,
            "assent": ca_base["ass_env"],
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "anchor_height provided without anchor_time must fail closed CHAIN_FRAME_INVALID.",
    )

    # 1.8 expires_at == issued_at inside block_time_lag_slack_seconds window (kills L7567 <=-><)
    # ref_t = anchor_time, slack_s = 7200; issued_at == expires_at == ref_t + 10 => ref_t < expires_at <= ref_t + slack_s
    t_eq = now0 - 100
    ass_eq_p = {**ca_base["ass_p"], "expires_at": t_eq + 10, "issued_at": t_eq + 10, "nonce": _h32("ass-eq-n")}
    add(
        "d19-mc4-assent-expires-eq-issued-slack-refuse",
        ["SL-CONT-004"],
        "assent",
        {
            "anchor_height": 749950,
            "anchor_time": t_eq,
            "assent": sl.sign_envelope(ass_eq_p, [ca_base["alice_gr"]["sk"]]),
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
        },
        "REFUSE",
        "CONTRACT_ASSENT_INVALID",
        "Assent with expires_at == issued_at within anchor_time slack must refuse CONTRACT_ASSENT_INVALID.",
    )

    # 1.9 (expires_at - issued_at) == 259201 > 259200 (kills L7568 or->and)
    ass_ttl_p = {**ca_base["ass_p"], "expires_at": (now0 - 10) + 259201, "issued_at": now0 - 10, "nonce": _h32("ass-ttl-n")}
    add(
        "d19-mc4-assent-ttl-exceeds-259200-refuse",
        ["SL-CONT-004"],
        "assent",
        {
            "assent": sl.sign_envelope(ass_ttl_p, [ca_base["alice_gr"]["sk"]]),
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
        },
        "REFUSE",
        "CONTRACT_ASSENT_INVALID",
        "Assent TTL > 259200 seconds must refuse CONTRACT_ASSENT_INVALID.",
    )

    # 1.10 & 1.11 Historical ward assent 0x01 and 0x02 bad witness (kills L7619 & L7630)
    of_w = rm._base_origin_fixture()
    w_ch = copy.deepcopy(of_w["chain"])
    w_now = int(w_ch["now"])
    w_contract = copy.deepcopy(of_w["contract"])
    w_cid = sl.object_id(w_contract)
    # Find ward party_id & role in of_w["contract"]
    ward_pt = next(pt for pt in w_contract["parties"] if "ward_origin_id" in pt)
    w_ass_p: dict[str, Any] = {
        "expires_at": w_now + 3600,
        "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": of_w["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issued_at": w_now - 100,
        "network": "main",
        "nonce": _h32("ward-ass-nonce"),
        "party_id": ward_pt["party_id"],
        "party_name": "id/child-leo",
        "party_role": ward_pt["role"],
        "target_id": w_cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    w_ass_env = sl.sign_guardian_envelope(
        w_ass_p,
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_w["_keys"]["g1_gr"]["sk"]], "slot": 1}],
    )
    w_ass_ca = sl.content_addr(w_ass_env)

    # 0x01 bad witness on aatx
    w_ch_01 = copy.deepcopy(w_ch)
    aatx_01 = _h32("ward-aatx-01-bw")
    blk_aa01 = _h32("blk-ward-aa01")
    w_ch_01["blocks"][blk_aa01] = 749900
    w_ch_01["txs"][aatx_01] = {
        "block_hash": blk_aa01,
        "confirmed_height": 749900,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x01, w_ass_ca).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-assent-ward-0x01-bad-witness-refuse",
        ["SL-CONT-004", "SL-LDGR-005"],
        "assent",
        {
            "_preserve_bad_witness_txids": [aatx_01],
            "anchor_height": 749950,
            "anchor_time": w_now,
            "assent": w_ass_env,
            "assent_anchor_txid": aatx_01,
            "chain": w_ch_01,
            "contract": w_contract,
            "origin_bundle": of_w["origin_bundle"],
            "trusted_origin_issuer_pins": of_w["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Historical ward assent 0x01 anchor violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # 0x02 batch proof bad witness on aatx
    w_broot, w_bpfs = sl.build_merkle_tree([w_ass_ca, _h32("ward-batch-sib")])
    w_ch_02 = copy.deepcopy(w_ch)
    aatx_02 = _h32("ward-aatx-02-bw")
    blk_aa02 = _h32("blk-ward-aa02")
    w_ch_02["blocks"][blk_aa02] = 749900
    w_ch_02["txs"][aatx_02] = {
        "block_hash": blk_aa02,
        "confirmed_height": 749900,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x02, w_broot).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-assent-ward-0x02-batch-bad-witness-refuse",
        ["SL-CONT-004", "SL-LDGR-005"],
        "assent",
        {
            "_preserve_bad_witness_txids": [aatx_02],
            "anchor_height": 749950,
            "anchor_time": w_now,
            "assent": w_ass_env,
            "assent_anchor_txid": aatx_02,
            "assent_batch_proof": w_bpfs[w_ass_ca],
            "chain": w_ch_02,
            "contract": w_contract,
            "origin_bundle": of_w["origin_bundle"],
            "trusted_origin_issuer_pins": of_w["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Historical ward assent 0x02 batch anchor violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # 1.12 Persisted journal role CRED_ISSUER_CLOSED at exact cutoff_height == eval_h_a (kills L7693 >=->> and L7694)
    eval_h_exact = int(ca_base["chain"]["tip_height"])
    alice_pol_sha = sl.sha256(sl.jcs_encode({"m": 1, "pks": [ca_base["alice_gr"]["xonly"]]})).hex()
    cl_role_entry = {
        "kind": "closure",
        "body": {
            "cause": "CRED_ISSUER_CLOSED",
            "observed_at": now0 - 50,
            "observed_height": eval_h_exact,
            "subject": {
                "cutoff_height": eval_h_exact,
                "name": "id/alice",
                "policy_sha256": alice_pol_sha,
                "registration": ca_base["alice_reg"],
                "role": "grant",
                "subject_kind": "role",
            },
        },
    }
    add(
        "d19-mc4-assent-journal-role-closure-exact-cutoff-refuse",
        ["SL-CONT-004", "SL-CONT-009"],
        "assent",
        {
            "assent": ca_base["ass_env"],
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [cl_role_entry],
                "journal_id": _h32("ass-cl-j"),
            },
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "Journal CRED_ISSUER_CLOSED role closure at exact eval_h_a == cutoff_height must refuse CRED_ISSUER_CLOSED.",
    )

    # 1.13 verify_contract_assents propagates CHAIN_* refusal (kills L7762 or->and)
    add(
        "d19-mc4-contract-assents-propagate-chain-refusal",
        ["SL-CONT-003", "SL-CONT-004"],
        "contract_assents",
        {
            "anchor_height": 749950,
            "assents": [ca_base["ass_env"]],
            "chain": ca_base["chain"],
            "contract": ca_base["contract"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "verify_contract_assents must propagate CHAIN_* refusals from verify_assent rather than downgrading to CONTRACT_ASSENT_INVALID.",
    )

    # =========================================================================
    # SECTION 2: verify_credential
    # =========================================================================
    fx_cred = rm._base_invocation_fixture()
    c_now = int(fx_cred["chain"]["now"])
    c_iss_own = _kp("cred-iss-own")
    c_iss_role = _kp("cred-iss-role")
    c_iss_pol = {"kind": "key", "pk": c_iss_own["comp"]}
    c_iss_reg = {"txid": _h32("cred-iss-reg"), "vout": 0}
    c_seal_k = _kp("cred-seal-k")
    c_seal_pol = {"kind": "key", "pk": c_seal_k["comp"]}
    c_seal_tx = _h32("cred-seal-tx")
    c_anc_et_tx = _h32("cred-anc-et-tx")
    c_anc_rev_tx = _h32("cred-anc-rev-tx")

    ch_cred = copy.deepcopy(fx_cred["chain"])
    ch_cred["names"]["id/mc4-cred-iss"] = sv.make_name_history(
        "id/mc4-cred-iss",
        c_iss_reg,
        c_iss_pol,
        {"link": {"cred": c_iss_role["xonly"]}},
        first_height=748000,
        update_height=749000,
    )
    cred_et_p = {
        "claims": {"degree": "PhD"},
        "credential_kind": "education/diploma",
        "genesis": GENESIS_MAIN,
        "issued_at": c_now - 100,
        "issuer": {
            "name": "id/mc4-cred-iss",
            "owner_policy": c_iss_pol,
            "registration": c_iss_reg,
            "role_policy": {"m": 1, "pks": [c_iss_role["xonly"]]},
        },
        "lifecycle": "eternal",
        "network": "main",
        "not_before_height": 749000,
        "subject": {
            "mode": "name",
            "name_pin": {
                "name": "id/alice",
                "owner_policy": fx_cred["_alice_owner_pol"],
                "registration": fx_cred["_alice_reg"],
            },
        },
        "type": "seallink-credential/1",
    }

    # 2.1 cp["network"] != pinned_network (kills L7813 or->and)
    cred_net_env = sl.sign_envelope({**cred_et_p, "network": "regtest"}, [c_iss_role["sk"]])
    ch_cnet = copy.deepcopy(ch_cred)
    _add_pw_tx(
        ch_cnet,
        c_anc_et_tx,
        height=749500,
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cred_net_env)).hex(),
        tag="cred-net",
    )
    add(
        "d19-mc4-cred-network-mismatch-refuse",
        ["SL-CONT-008", "SL-LDGR-001"],
        "credential",
        {"anchor_txid": c_anc_et_tx, "chain": ch_cnet, "credential": cred_net_env},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Credential payload network != pinned_network must refuse CHAIN_MISMATCH.",
    )

    # 2.2 0x09 anchor tx bad witness (kills L7853 refusal-return & wrong-code)
    cred_et_env = sl.sign_envelope(cred_et_p, [c_iss_role["sk"]])
    ch_cbw = copy.deepcopy(ch_cred)
    blk_cbw = _h32("blk-cred-bw")
    ch_cbw["blocks"][blk_cbw] = 749500
    ch_cbw["txs"][c_anc_et_tx] = {
        "block_hash": blk_cbw,
        "confirmed_height": 749500,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_et_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-cred-0x09-anchor-bad-witness-refuse",
        ["SL-CONT-008", "SL-LDGR-005"],
        "credential",
        {
            "_preserve_bad_witness_txids": [c_anc_et_tx],
            "anchor_txid": c_anc_et_tx,
            "chain": ch_cbw,
            "credential": cred_et_env,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Credential 0x09 anchor tx violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # Revocable credential base
    cred_rev_p = {
        **cred_et_p,
        "lifecycle": "revocable",
        "not_after_height": 760000,
        "revocation_seal": {"script_policy": c_seal_pol, "txid": c_seal_tx, "vout": 0},
    }
    cred_rev_env = sl.sign_envelope(cred_rev_p, [c_iss_role["sk"]])
    cred_rev_id = sl.object_id(cred_rev_p)

    # 2.3 Revocable seal output has WRONG script_pubkey_hex AND spent by valid 0x0a tx (kills L7946 and->or)
    wrong_seal_pol = {"kind": "key", "pk": _kp("cred-wrong-seal")["comp"]}
    ch_cspk = copy.deepcopy(ch_cred)
    c_sp_0a = _h32("cred-sp-0a-wspk")
    _add_pw_tx(
        ch_cspk,
        c_anc_rev_tx,
        height=749505,
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cred_rev_env)).hex(),
        tag="cred-rev-anc-wspk",
    )
    _add_pw_tx(
        ch_cspk,
        c_seal_tx,
        height=749500,
        outputs={"0": {"script_pubkey_hex": _spk_hex(wrong_seal_pol), "spent_by_txid": c_sp_0a}},
        tag="cred-rev-seal-wspk",
    )
    blk_csp = _h32("blk-cred-sp-wspk")
    ch_cspk["blocks"][blk_csp] = 749600
    ch_cspk["txs"][c_sp_0a] = {
        "block_hash": blk_csp,
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(c_seal_tx, 0, wrong_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x0A, _h32("cred-wd-commit")).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-cred-revocable-wrong-seal-spk-spent-0x0a-refuse",
        ["SL-CONT-011"],
        "credential",
        {"anchor_txid": c_anc_rev_tx, "chain": ch_cspk, "credential": cred_rev_env},
        "REFUSE",
        "SEAL_UNAVAILABLE",
        "Revocable credential seal with wrong scriptPubKey spent by 0x0a must not emit CRED_REVOKED_FOR_CAUSE; must refuse SEAL_UNAVAILABLE.",
    )

    # 2.4 Revocable credential: valid Profile-W atx & seal_tx, BAD witness on 0x0a spend stx (kills L7950 or->and & L7951)
    ch_csbw = copy.deepcopy(ch_cred)
    c_sp_bw = _h32("cred-sp-0a-bw")
    _add_pw_tx(
        ch_csbw,
        c_anc_rev_tx,
        height=749505,
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cred_rev_env)).hex(),
        tag="cred-rev-anc-bw",
    )
    _add_pw_tx(
        ch_csbw,
        c_seal_tx,
        height=749500,
        outputs={"0": {"script_pubkey_hex": _spk_hex(c_seal_pol), "spent_by_txid": c_sp_bw}},
        tag="cred-rev-seal-bw",
    )
    blk_csbw = _h32("blk-cred-sp-bw")
    ch_csbw["blocks"][blk_csbw] = 749600
    ch_csbw["txs"][c_sp_bw] = {
        "block_hash": blk_csbw,
        "confirmed_height": 749600,
        "inputs": [{**rm.make_policy_input(c_seal_tx, 0, c_seal_pol), "script_sig_hex": "0101"}],
        "opreturn_hex": sl.encode_opreturn(0x0A, _h32("cred-wd-commit-bw")).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-cred-revocable-0x0a-spend-bad-witness-refuse",
        ["SL-CONT-011", "SL-LDGR-005"],
        "credential",
        {
            "_preserve_bad_witness_txids": [c_sp_bw],
            "anchor_txid": c_anc_rev_tx,
            "chain": ch_csbw,
            "credential": cred_rev_env,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Revocable credential 0x0a spend tx violating Witness Profile W (while seal_tx is Profile-W valid) must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # 2.5 & 2.6 withdrawal_doc checks on L7954 (kills BOTH matched c0=41 and original c0=131 or->and!)
    wd_bad_cid = {
        "cause_sha256": _h32("wd-cause-1"),
        "credential_id": _h32("wrong-cred-id"),
        "genesis": GENESIS_MAIN,
        "type": "seallink-credential-withdrawal/1",
    }
    wd_ok = {
        "cause_sha256": _h32("wd-cause-2"),
        "credential_id": cred_rev_id,
        "genesis": GENESIS_MAIN,
        "type": "seallink-credential-withdrawal/1",
    }
    for wd_lbl, wd_doc, op_commit, wd_note in [
        (
            "wrong-cred-id",
            wd_bad_cid,
            sl.signing_digest(wd_bad_cid).hex(),
            "Credential withdrawal_doc with mismatched credential_id (but valid schema, genesis, and 0x0a digest) must refuse CHAIN_FRAME_INVALID.",
        ),
        (
            "wrong-0x0a-commit",
            wd_ok,
            _h32("wrong-0x0a-digest"),
            "Credential withdrawal_doc with mismatched 0x0a commitment digest (but matching credential_id and genesis) must refuse CHAIN_FRAME_INVALID.",
        ),
    ]:
        ch_cwd = copy.deepcopy(ch_cred)
        sp_wd = _h32(f"cred-sp-wd-{wd_lbl}")
        _add_pw_tx(
            ch_cwd,
            c_anc_rev_tx,
            height=749505,
            opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cred_rev_env)).hex(),
            tag=f"cred-anc-wd-{wd_lbl}",
        )
        _add_pw_tx(
            ch_cwd,
            c_seal_tx,
            height=749500,
            outputs={"0": {"script_pubkey_hex": _spk_hex(c_seal_pol), "spent_by_txid": sp_wd}},
            tag=f"cred-seal-wd-{wd_lbl}",
        )
        blk_wd = _h32(f"blk-cred-wd-{wd_lbl}")
        ch_cwd["blocks"][blk_wd] = 749600
        ch_cwd["txs"][sp_wd] = {
            "block_hash": blk_wd,
            "confirmed_height": 749600,
            "inputs": [rm.make_policy_input(c_seal_tx, 0, c_seal_pol)],
            "opreturn_hex": sl.encode_opreturn(0x0A, op_commit).hex(),
            "outputs": {},
        }
        add(
            f"d19-mc4-cred-withdrawal-{wd_lbl}-refuse",
            ["SL-CONT-011"],
            "credential",
            {
                "anchor_txid": c_anc_rev_tx,
                "chain": ch_cwd,
                "credential": cred_rev_env,
                "withdrawal_doc": wd_doc,
            },
            "REFUSE",
            "CHAIN_FRAME_INVALID",
            wd_note,
        )

    # =========================================================================
    # SECTION 3: verify_notary_act
    # =========================================================================
    n_iss_own = _kp("not-iss-own")
    n_iss_role = _kp("not-iss-role")
    n_iss_pol = {"kind": "key", "pk": n_iss_own["comp"]}
    n_iss_reg = {"txid": _h32("not-iss-reg"), "vout": 0}
    n_seal_k = _kp("not-seal-k")
    n_seal_pol = {"kind": "key", "pk": n_seal_k["comp"]}
    n_seal_tx = _h32("not-seal-tx")
    n_anc_tx = _h32("not-anc-tx")
    n_art = {"digest": _h32("not-art"), "scheme": "sha256"}
    n_tid = sl.artifact_target_id(n_art)
    n_role_pin = {
        "name": "id/mc4-notary",
        "owner_policy": n_iss_pol,
        "registration": n_iss_reg,
        "role_policy": {"m": 1, "pks": [n_iss_role["xonly"]]},
    }
    ch_not = copy.deepcopy(fx_cred["chain"])
    ch_not["names"]["id/mc4-notary"] = sv.make_name_history(
        "id/mc4-notary",
        n_iss_reg,
        n_iss_pol,
        {"link": {"notary": n_iss_role["xonly"]}},
        first_height=748000,
        update_height=749000,
    )
    not_et_p = {
        "act_kind": "artifact-notarization",
        "attested_at": c_now - 100,
        "details": {
            "artifact_identity": n_art,
            "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN,
        "lifecycle": "eternal",
        "network": "main",
        "notary": n_role_pin,
        "target_sha256": n_tid,
        "tip_hash": ch_not["tip_hash"],
        "tip_height": ch_not["tip_height"],
        "type": "seallink-notary/1",
    }

    # 3.1 np["network"] != pinned_network (kills L8003 or->and)
    not_net_env = sl.sign_envelope({**not_et_p, "network": "regtest"}, [n_iss_role["sk"]])
    ch_nnet = copy.deepcopy(ch_not)
    _add_pw_tx(
        ch_nnet,
        n_anc_tx,
        height=749500,
        opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(not_net_env)).hex(),
        tag="not-net",
    )
    add(
        "d19-mc4-notary-network-mismatch-refuse",
        ["SL-CONT-008", "SL-LDGR-001"],
        "notary_act",
        {"anchor_txid": n_anc_tx, "chain": ch_nnet, "notary": not_net_env},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Notary act payload network != pinned_network must refuse CHAIN_MISMATCH.",
    )

    # 3.2 child-within-parent parent_grant_id mismatch (kills L8035 or->and)
    pgid = _h32("cwp-parent-gid")
    cgid = _h32("cwp-child-gid")
    not_cwp_p = {
        "act_kind": "child-within-parent",
        "attested_at": c_now - 100,
        "details": {"child_grant_id": cgid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": pgid},
        "genesis": GENESIS_MAIN,
        "lifecycle": "eternal",
        "network": "main",
        "notary": n_role_pin,
        "target_sha256": cgid,
        "tip_hash": ch_not["tip_hash"],
        "tip_height": ch_not["tip_height"],
        "type": "seallink-notary/1",
    }
    not_cwp_env = sl.sign_envelope(not_cwp_p, [n_iss_role["sk"]])
    ch_ncwp = copy.deepcopy(ch_not)
    _add_pw_tx(
        ch_ncwp,
        n_anc_tx,
        height=749500,
        opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(not_cwp_env)).hex(),
        tag="not-cwp",
    )
    add(
        "d19-mc4-notary-child-parent-grant-id-mismatch-refuse",
        ["SL-CONT-008"],
        "notary_act",
        {
            "anchor_txid": n_anc_tx,
            "chain": ch_ncwp,
            "expected_child_binding": {"child_grant_id": cgid, "ordinal": 1, "parent_grant_id": _h32("other-parent-gid")},
            "notary": not_cwp_env,
        },
        "REFUSE",
        "NOTARY_REQUIRED",
        "child-within-parent notary act with mismatched parent_grant_id must refuse NOTARY_REQUIRED.",
    )

    # 3.3 0x04 anchor bad witness (kills L8073 refusal-return & wrong-code)
    not_et_env = sl.sign_envelope(not_et_p, [n_iss_role["sk"]])
    ch_nbw = copy.deepcopy(ch_not)
    blk_nbw = _h32("blk-not-bw")
    ch_nbw["blocks"][blk_nbw] = 749500
    ch_nbw["txs"][n_anc_tx] = {
        "block_hash": blk_nbw,
        "confirmed_height": 749500,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(not_et_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-notary-0x04-anchor-bad-witness-refuse",
        ["SL-CONT-008", "SL-LDGR-005"],
        "notary_act",
        {
            "_preserve_bad_witness_txids": [n_anc_tx],
            "anchor_txid": n_anc_tx,
            "chain": ch_nbw,
            "notary": not_et_env,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Notary act 0x04 anchor tx violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # Revocable notary act base
    not_rev_p = {
        **not_et_p,
        "lifecycle": "revocable",
        "notary_seal": {"script_policy": n_seal_pol, "txid": n_seal_tx, "vout": 0},
    }
    not_rev_env = sl.sign_envelope(not_rev_p, [n_iss_role["sk"]])

    # 3.4 Revocable notary seal wrong script_pubkey_hex spent by valid 0x05 (kills L8092 and->or)
    wrong_nseal_pol = {"kind": "key", "pk": _kp("not-wrong-seal")["comp"]}
    ch_nspk = copy.deepcopy(ch_not)
    n_sp_05 = _h32("not-sp-05-wspk")
    _add_pw_tx(
        ch_nspk,
        n_anc_tx,
        height=749505,
        opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(not_rev_env)).hex(),
        tag="not-rev-anc-wspk",
    )
    _add_pw_tx(
        ch_nspk,
        n_seal_tx,
        height=749500,
        outputs={"0": {"script_pubkey_hex": _spk_hex(wrong_nseal_pol), "spent_by_txid": n_sp_05}},
        tag="not-rev-seal-wspk",
    )
    blk_nsp = _h32("blk-not-sp-wspk")
    ch_nspk["blocks"][blk_nsp] = 749600
    ch_nspk["txs"][n_sp_05] = {
        "block_hash": blk_nsp,
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(n_seal_tx, 0, wrong_nseal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x05, _h32("not-wd-commit")).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-notary-revocable-wrong-seal-spk-spent-0x05-refuse",
        ["SL-CONT-008"],
        "notary_act",
        {"anchor_txid": n_anc_tx, "chain": ch_nspk, "notary": not_rev_env},
        "REFUSE",
        "SEAL_UNAVAILABLE",
        "Revocable notary seal with wrong scriptPubKey spent by 0x05 must refuse SEAL_UNAVAILABLE, not CRED_REVOKED_FOR_CAUSE.",
    )

    # 3.5 Revocable notary: valid Profile-W atx & seal_tx, BAD witness on 0x05 spend stx (kills L8096 or->and & L8097)
    ch_nsbw = copy.deepcopy(ch_not)
    n_sp_bw = _h32("not-sp-05-bw")
    _add_pw_tx(
        ch_nsbw,
        n_anc_tx,
        height=749505,
        opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(not_rev_env)).hex(),
        tag="not-rev-anc-bw",
    )
    _add_pw_tx(
        ch_nsbw,
        n_seal_tx,
        height=749500,
        outputs={"0": {"script_pubkey_hex": _spk_hex(n_seal_pol), "spent_by_txid": n_sp_bw}},
        tag="not-rev-seal-bw",
    )
    blk_nsbw = _h32("blk-not-sp-bw")
    ch_nsbw["blocks"][blk_nsbw] = 749600
    ch_nsbw["txs"][n_sp_bw] = {
        "block_hash": blk_nsbw,
        "confirmed_height": 749600,
        "inputs": [{**rm.make_policy_input(n_seal_tx, 0, n_seal_pol), "script_sig_hex": "0101"}],
        "opreturn_hex": sl.encode_opreturn(0x05, _h32("not-wd-commit-bw")).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-notary-revocable-0x05-spend-bad-witness-refuse",
        ["SL-CONT-008", "SL-LDGR-005"],
        "notary_act",
        {
            "_preserve_bad_witness_txids": [n_sp_bw],
            "anchor_txid": n_anc_tx,
            "chain": ch_nsbw,
            "notary": not_rev_env,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Revocable notary 0x05 spend tx violating Witness Profile W (while seal_tx is Profile-W valid) must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # =========================================================================
    # SECTION 4: _validate_trusted_epoch_anchor (L8140 or->and & L8141 return False)
    # =========================================================================
    eco_tea = bd11._build_log_ecosystem("mc4-tea", role="notary")
    other_reg = {"txid": _h32("mc4-tea-other-reg"), "vout": 0}
    pred_gen_op = {"txid": _h32("mc4-tea-pred-gen"), "vout": 0}
    pred_term_tx = _h32("mc4-tea-pred-term-tx")
    pred_dr = sl.SMT_EMPTY_ROOT
    # Compute L1_other using same issuer_name but DIFFERENT issuer_registration!
    l1_other_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", eco_tea["iss_name"], other_reg, pred_gen_op
    )
    tea_wrong_reg = {
        "checkpoint_state_id": _h32("mc4-tea-pred-sid"),
        "checkpoint_txid": pred_term_tx,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": pred_dr,
        "genesis_seal_outpoint": pred_gen_op,
        "handover_next_policy": eco_tea["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": eco_tea["iss_name"],
        "issuer_registration": other_reg,
        "log_id": l1_other_lid,
        "log_root_height": 749200,
        "root_log_id": l1_other_lid,
        "seq": 1,
        "terminal": True,
    }
    ho_gen_tea = {"txid": pred_term_tx, "vout": 1}
    l2_tea_lid = sl.compute_log_id(
        "main",
        GENESIS_MAIN,
        "notary",
        eco_tea["iss_name"],
        eco_tea["iss_reg"],
        ho_gen_tea,
        predecessor_log_id=l1_other_lid,
        predecessor_terminal_denials_root=pred_dr,
    )
    l2_cp1_tx = _h32("mc4-tea-l2-cp1-tx")
    l2_cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": pred_dr,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": ho_gen_tea,
        "issuer": eco_tea["iss_role_pin"],
        "log_id": l2_tea_lid,
        "network": "main",
        "next_log_policy": eco_tea["seal_pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l1_other_lid,
        "predecessor_terminal_denials_root": pred_dr,
        "prev_log_outpoint": ho_gen_tea,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l2_cp1_env = sl.sign_envelope(l2_cp1_p, [eco_tea["iss_role"]["sk"]])
    ch_tea_wr = copy.deepcopy(eco_tea["chain_at_cp1"])
    _add_pw_tx(
        ch_tea_wr,
        pred_term_tx,
        height=749970,
        opreturn_hex=sl.encode_opreturn(0x14, _h32("mc4-tea-pred-ca")).hex(),
        outputs={"1": {"script_pubkey_hex": _spk_hex(eco_tea["seal_pol"]), "spent_by_txid": l2_cp1_tx}},
        tag="tea-pred-term",
    )
    blk_l2cp1 = _h32("blk-tea-l2cp1")
    ch_tea_wr["blocks"][blk_l2cp1] = 749990
    ch_tea_wr["txs"][l2_cp1_tx] = {
        "block_hash": blk_l2cp1,
        "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(pred_term_tx, 1, eco_tea["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_tea["seal_pol"])}},
    }
    add(
        "d19-mc4-tea-issuer-reg-mismatch-handover-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_tea_wr,
            "checkpoint": l2_cp1_env,
            "checkpoint_txid": l2_cp1_tx,
            "trusted_epoch_anchor": tea_wrong_reg,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "TrustedEpochAnchor with matching issuer_name but mismatched issuer_registration must not anchor predecessor handover chain.",
    )

    # =========================================================================
    # SECTION 5: verify_release
    # =========================================================================
    r_own = _kp("rel-own")
    r_role = _kp("rel-role")
    r_pol = {"kind": "key", "pk": r_own["comp"]}
    r_reg = {"txid": _h32("rel-reg"), "vout": 0}
    r_art = {"digest": _h32("rel-art"), "scheme": "sha256"}
    r_tid = sl.artifact_target_id(r_art)
    r_anc_tx = _h32("rel-anc-tx")
    ch_rel = copy.deepcopy(fx_cred["chain"])
    ch_rel["names"]["id/mc4-rel-iss"] = sv.make_name_history(
        "id/mc4-rel-iss",
        r_reg,
        r_pol,
        {"link": {"release": r_role["xonly"]}},
        first_height=748000,
        update_height=749000,
    )
    rel_et_p = {
        "artifact_identity": r_art,
        "genesis": GENESIS_MAIN,
        "issuer": {
            "name": "id/mc4-rel-iss",
            "owner_policy": r_pol,
            "registration": r_reg,
            "role_policy": {"m": 1, "pks": [r_role["xonly"]]},
        },
        "lifecycle": "eternal",
        "network": "main",
        "product_id": "works.relux/mc4-app",
        "release_seq": 1,
        "released_at": c_now - 100,
        "target_sha256": r_tid,
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }

    # 5.1 rp["network"] != pinned_network (kills L10404 or->and)
    rel_net_env = sl.sign_envelope({**rel_et_p, "network": "regtest"}, [r_role["sk"]])
    ch_rnet = copy.deepcopy(ch_rel)
    _add_pw_tx(
        ch_rnet,
        r_anc_tx,
        height=749500,
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(rel_net_env)).hex(),
        tag="rel-net",
    )
    add(
        "d19-mc4-release-network-mismatch-refuse",
        ["SL-CONT-012", "SL-LDGR-001"],
        "release",
        {"anchor_txid": r_anc_tx, "chain": ch_rnet, "release": rel_net_env},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Release payload network != pinned_network must refuse CHAIN_MISMATCH.",
    )

    # 5.2 Eternal 0x09 release anchor bad witness (kills L10425 refusal-return & wrong-code)
    rel_et_env = sl.sign_envelope(rel_et_p, [r_role["sk"]])
    ch_rbw = copy.deepcopy(ch_rel)
    blk_rbw = _h32("blk-rel-bw")
    ch_rbw["blocks"][blk_rbw] = 749500
    ch_rbw["txs"][r_anc_tx] = {
        "block_hash": blk_rbw,
        "confirmed_height": 749500,
        "inputs": [],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rel_et_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-release-0x09-anchor-bad-witness-refuse",
        ["SL-CONT-012", "SL-LDGR-005"],
        "release",
        {
            "_preserve_bad_witness_txids": [r_anc_tx],
            "anchor_txid": r_anc_tx,
            "chain": ch_rbw,
            "release": rel_et_env,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Eternal release 0x09 anchor tx violating Witness Profile W must refuse CHAIN_TX_CONSTRUCTION.",
    )

    # =========================================================================
    # SECTION 6: verify_artifact_ticket (Gatekeeper)
    # =========================================================================
    gk_n1 = bd11._build_log_ecosystem("mc4-gk-n1", role="notary")
    gk_n2 = bd11._build_log_ecosystem("mc4-gk-n2", role="notary")
    gk_n3 = bd11._build_log_ecosystem("mc4-gk-n3", role="notary")
    gk_art = {"digest": _h32("mc4-gk-art"), "scheme": "sha256"}
    gk_tid = sl.artifact_target_id(gk_art)

    gk_chain = copy.deepcopy(gk_n1["chain_at_cp1"])
    gk_chain["names"].update(gk_n2["chain_at_cp1"]["names"])
    gk_chain["names"].update(gk_n3["chain_at_cp1"]["names"])
    gk_chain["txs"].update(gk_n2["chain_at_cp1"]["txs"])
    gk_chain["txs"].update(gk_n3["chain_at_cp1"]["txs"])

    def _mint_notary_log(
        eco: dict[str, Any],
        tag: str,
        *,
        claims: list[dict[str, Any]] | None = None,
        override_target_sha: str | None = None,
        override_art: dict[str, Any] | None = None,
        revoke_act: bool = False,
        revoke_target: bool = False,
        reinstate_act: bool = False,
        handover: bool = False,
        target_chain: dict[str, Any] = gk_chain,
    ) -> dict[str, Any]:
        g_tx = _h32(f"gk-gen-{tag}")
        c1_tx = _h32(f"gk-cp1-{tag}")
        lid1 = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco["iss_name"], eco["iss_reg"], {"txid": g_tx, "vout": 0})
        use_art = override_art if override_art is not None else gk_art
        use_tsha = override_target_sha if override_target_sha is not None else gk_tid
        use_claims = claims if claims is not None else [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}]

        # Optional L1 -> L2 handover: put item on L2 with predecessor L1 (terminal cp1)
        if handover:
            cp1_p = {
                "batch_count": 0,
                "batch_root": sl.EMPTY_BATCH_ROOT,
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "cumulative_entries_count": 0,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": {"txid": g_tx, "vout": 0},
                "handover_next_policy": eco["seal_pol"],
                "handover_next_vout": 1,
                "issuer": eco["iss_role_pin"],
                "log_id": lid1,
                "network": "main",
                "prev_log_outpoint": {"txid": g_tx, "vout": 0},
                "role": "notary",
                "seq": 1,
                "terminal": True,
                "type": "seallink-log-checkpoint/1",
            }
            cp1_env = sl.sign_envelope(cp1_p, [eco["iss_role"]["sk"]])
            ho_op = {"txid": c1_tx, "vout": 1}
            lid2 = sl.compute_log_id(
                "main",
                GENESIS_MAIN,
                "notary",
                eco["iss_name"],
                eco["iss_reg"],
                ho_op,
                predecessor_log_id=lid1,
                predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
            )
            c2_tx = _h32(f"gk-cp2-ho-{tag}")
            na_p = {
                "act_kind": "artifact-notarization",
                "attested_at": 1795219500,
                "details": {"artifact_identity": use_art, "claims": use_claims, "kind": "artifact-notarization"},
                "genesis": GENESIS_MAIN,
                "lifecycle": "log_tracked",
                "log_id": lid2,
                "network": "main",
                "notary": eco["iss_role_pin"],
                "target_sha256": use_tsha,
                "tip_hash": target_chain["tip_hash"],
                "tip_height": target_chain["tip_height"],
                "type": "seallink-notary/1",
            }
            na_env = sl.sign_envelope(na_p, [eco["iss_role"]["sk"]])
            na_id = sl.object_id(na_p)
            e1 = sl.log_entry_digest(0x01, sl.content_addr(na_env))
            b_root, b_pfs = sl.build_log_batch_root([e1])
            cp2_p = {
                "batch_count": 1,
                "batch_root": b_root,
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "cumulative_entries_count": 1,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ho_op,
                "issuer": eco["iss_role_pin"],
                "log_id": lid2,
                "network": "main",
                "predecessor_log_id": lid1,
                "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
                "prev_log_outpoint": ho_op,
                "role": "notary",
                "seq": 1,
                "terminal": True,
                "type": "seallink-log-checkpoint/1",
            }
            cp2_env = sl.sign_envelope(cp2_p, [eco["iss_role"]["sk"]])
            _add_pw_tx(
                target_chain,
                g_tx,
                height=749900,
                outputs={"0": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": c1_tx}},
                tag=f"gk-gen-{tag}",
            )
            blk1 = _h32(f"gk-blk1-{tag}")
            blk2 = _h32(f"gk-blk2-{tag}")
            target_chain["blocks"][blk1] = 749980
            target_chain["blocks"][blk2] = 749995
            target_chain["txs"][c1_tx] = {
                "block_hash": blk1,
                "confirmed_height": 749980,
                "inputs": [rm.make_policy_input(g_tx, 0, eco["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(),
                "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": c2_tx}},
            }
            target_chain["txs"][c2_tx] = {
                "block_hash": blk2,
                "confirmed_height": 749995,
                "inputs": [rm.make_policy_input(c1_tx, 1, eco["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(),
                "outputs": {},
            }
            pred_chain = [{"checkpoint": cp1_env, "checkpoint_txid": c1_tx}]
            entry = {
                "act_smt_proof": sl.smt_prove({}, f"act:{na_id}|*"),
                "batch_proof": b_pfs[e1],
                "checkpoint": cp2_env,
                "checkpoint_txid": c2_tx,
                "notary_act": na_env,
                "predecessor_chain": pred_chain,
                "target_smt_proof": sl.smt_prove({}, f"target:{gk_tid}|*"),
            }
            return {
                "cp1_env": cp1_env,
                "cp1_tx": c1_tx,
                "cp_env": cp2_env,
                "cp_tx": c2_tx,
                "entry": entry,
                "log_id": lid1,
                "log_id_child": lid2,
                "na_id": na_id,
                "pin": eco["iss_pin"],
                "pred_chain": pred_chain,
                "role_pin": eco["iss_role_pin"],
                "role_sk": eco["iss_role"]["sk"],
            }

        na_p = {
            "act_kind": "artifact-notarization",
            "attested_at": 1795219500,
            "details": {"artifact_identity": use_art, "claims": use_claims, "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN,
            "lifecycle": "log_tracked",
            "log_id": lid1,
            "network": "main",
            "notary": eco["iss_role_pin"],
            "target_sha256": use_tsha,
            "tip_hash": target_chain["tip_hash"],
            "tip_height": target_chain["tip_height"],
            "type": "seallink-notary/1",
        }
        na_env = sl.sign_envelope(na_p, [eco["iss_role"]["sk"]])
        na_id = sl.object_id(na_p)
        e1 = sl.log_entry_digest(0x01, sl.content_addr(na_env))
        entries = [e1]
        kv: dict[str, str] = {}
        act_rec = None
        tgt_rec = None
        if revoke_act:
            act_rec = sl.sign_envelope(
                {
                    "denial_key": f"act:{na_id}|*",
                    "genesis": GENESIS_MAIN,
                    "issued_at": 1795219600,
                    "issuer": eco["iss_role_pin"],
                    "log_id": lid1,
                    "network": "main",
                    "reason_code": "withdrawn",
                    "role": "notary",
                    "state_seq": 1,
                    "type": "seallink-log-revocation/1",
                },
                [eco["iss_role"]["sk"]],
            )
            entries.append(sl.log_entry_digest(0x02, sl.content_addr(act_rec)))
            kv[f"act:{na_id}|*"] = sl.content_addr(act_rec)
        if revoke_target:
            tgt_rec = sl.sign_envelope(
                {
                    "denial_key": f"target:{gk_tid}|*",
                    "genesis": GENESIS_MAIN,
                    "issued_at": 1795219600,
                    "issuer": eco["iss_role_pin"],
                    "log_id": lid1,
                    "network": "main",
                    "reason_code": "malware-detected",
                    "role": "notary",
                    "state_seq": 1,
                    "type": "seallink-log-revocation/1",
                },
                [eco["iss_role"]["sk"]],
            )
            entries.append(sl.log_entry_digest(0x02, sl.content_addr(tgt_rec)))
            kv[f"target:{gk_tid}|*"] = sl.content_addr(tgt_rec)

        if reinstate_act:
            # 2-checkpoint chain: cp1 introduces na + rev1 (state_seq=1), cp2 introduces reinst2 (state_seq=2)!
            rev1_env = sl.sign_envelope(
                {
                    "denial_key": f"act:{na_id}|*",
                    "genesis": GENESIS_MAIN,
                    "issued_at": 1795219550,
                    "issuer": eco["iss_role_pin"],
                    "log_id": lid1,
                    "network": "main",
                    "reason_code": "temp-hold",
                    "role": "notary",
                    "state_seq": 1,
                    "type": "seallink-log-revocation/1",
                },
                [eco["iss_role"]["sk"]],
            )
            e_r1 = sl.log_entry_digest(0x02, sl.content_addr(rev1_env))
            b1_root, b1_pfs = sl.build_log_batch_root([e1, e_r1])
            kv1 = {f"act:{na_id}|*": sl.content_addr(rev1_env)}
            cp1_p = {
                "batch_count": 2,
                "batch_root": b1_root,
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "cumulative_entries_count": 2,
                "denials_root": sl.smt_root(kv1),
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": {"txid": g_tx, "vout": 0},
                "issuer": eco["iss_role_pin"],
                "log_id": lid1,
                "network": "main",
                "next_log_policy": eco["seal_pol"],
                "next_log_vout": 1,
                "prev_log_outpoint": {"txid": g_tx, "vout": 0},
                "role": "notary",
                "seq": 1,
                "terminal": False,
                "type": "seallink-log-checkpoint/1",
            }
            cp1_env = sl.sign_envelope(cp1_p, [eco["iss_role"]["sk"]])
            cp1_sid = sl.checkpoint_state_id(cp1_p)
            reinst2_env = sl.sign_envelope(
                {
                    "denial_key": f"act:{na_id}|*",
                    "genesis": GENESIS_MAIN,
                    "issued_at": 1795219650,
                    "issuer": eco["iss_role_pin"],
                    "log_id": lid1,
                    "network": "main",
                    "prev_record_id": sl.content_addr(rev1_env),
                    "reason_code": "cleared",
                    "role": "notary",
                    "state_seq": 2,
                    "type": "seallink-log-reinstatement/1",
                },
                [eco["iss_role"]["sk"]],
            )
            e_r2 = sl.log_entry_digest(0x03, sl.content_addr(reinst2_env))
            b2_root, b2_pfs = sl.build_log_batch_root([e_r2])
            kv2 = {f"act:{na_id}|*": sl.content_addr(reinst2_env)}
            leaves1 = [sl.ckpt_leaf(1, cp1_sid)]
            cr2 = sl.rfc9162_mth(leaves1).hex()
            c2_tx = _h32(f"gk-cp2-{tag}")
            cp2_p = {
                "batch_count": 1,
                "batch_root": b2_root,
                "checkpoints_root": cr2,
                "cumulative_entries_count": 3,
                "denials_root": sl.smt_root(kv2),
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": {"txid": g_tx, "vout": 0},
                "issuer": eco["iss_role_pin"],
                "log_id": lid1,
                "network": "main",
                "prev_checkpoint_id": cp1_sid,
                "prev_log_outpoint": {"txid": c1_tx, "vout": 1},
                "role": "notary",
                "seq": 2,
                "terminal": True,
                "type": "seallink-log-checkpoint/1",
            }
            cp2_env = sl.sign_envelope(cp2_p, [eco["iss_role"]["sk"]])
            _add_pw_tx(
                target_chain,
                g_tx,
                height=749900,
                outputs={"0": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": c1_tx}},
                tag=f"gk-gen-{tag}",
            )
            blk1 = _h32(f"gk-blk1-{tag}")
            blk2 = _h32(f"gk-blk2-{tag}")
            target_chain["blocks"][blk1] = 749985
            target_chain["blocks"][blk2] = 749995
            target_chain["txs"][c1_tx] = {
                "block_hash": blk1,
                "confirmed_height": 749985,
                "inputs": [rm.make_policy_input(g_tx, 0, eco["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(),
                "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": c2_tx}},
            }
            target_chain["txs"][c2_tx] = {
                "block_hash": blk2,
                "confirmed_height": 749995,
                "inputs": [rm.make_policy_input(c1_tx, 1, eco["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(),
                "outputs": {},
            }
            entry = {
                "act_smt_proof": sl.smt_prove(kv2, f"act:{na_id}|*"),
                "act_state_record": reinst2_env,
                "batch_proof": b1_pfs[e1],
                "checkpoint": cp1_env,
                "checkpoint_txid": c1_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves1, 0),
                "head_checkpoint": cp2_env,
                "head_checkpoint_txid": c2_tx,
                "notary_act": na_env,
                "target_smt_proof": sl.smt_prove(kv2, f"target:{gk_tid}|*"),
            }
            return {
                "cp_env": cp2_env,
                "cp_tx": c2_tx,
                "entry": entry,
                "kv": kv2,
                "log_id": lid1,
                "na_id": na_id,
                "pin": eco["iss_pin"],
                "role_pin": eco["iss_role_pin"],
                "role_sk": eco["iss_role"]["sk"],
            }

        b_root, b_pfs = sl.build_log_batch_root(entries)
        cp_p = {
            "batch_count": len(entries),
            "batch_root": b_root,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": len(entries),
            "denials_root": sl.smt_root(kv),
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": {"txid": g_tx, "vout": 0},
            "issuer": eco["iss_role_pin"],
            "log_id": lid1,
            "network": "main",
            "prev_log_outpoint": {"txid": g_tx, "vout": 0},
            "role": "notary",
            "seq": 1,
            "terminal": True,
            "type": "seallink-log-checkpoint/1",
        }
        cp_env = sl.sign_envelope(cp_p, [eco["iss_role"]["sk"]])
        _add_pw_tx(
            target_chain,
            g_tx,
            height=749900,
            outputs={"0": {"script_pubkey_hex": _spk_hex(eco["seal_pol"]), "spent_by_txid": c1_tx}},
            tag=f"gk-gen-{tag}",
        )
        blk = _h32(f"gk-blk-{tag}")
        target_chain["blocks"][blk] = 749995
        target_chain["txs"][c1_tx] = {
            "block_hash": blk,
            "confirmed_height": 749995,
            "inputs": [rm.make_policy_input(g_tx, 0, eco["seal_pol"])],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex(),
            "outputs": {},
        }
        entry = {
            "act_smt_proof": sl.smt_prove(kv, f"act:{na_id}|*"),
            "batch_proof": b_pfs[e1],
            "checkpoint": cp_env,
            "checkpoint_txid": c1_tx,
            "notary_act": na_env,
            "target_smt_proof": sl.smt_prove(kv, f"target:{gk_tid}|*"),
        }
        if act_rec is not None:
            entry["act_state_record"] = act_rec
        if tgt_rec is not None:
            entry["target_state_record"] = tgt_rec
        return {
            "cp_env": cp_env,
            "cp_tx": c1_tx,
            "entry": entry,
            "kv": kv,
            "log_id": lid1,
            "na_id": na_id,
            "pin": eco["iss_pin"],
            "role_pin": eco["iss_role_pin"],
            "role_sk": eco["iss_role"]["sk"],
            "tgt_rec": tgt_rec,
        }

    m1_ok = _mint_notary_log(gk_n1, "m1-ok")
    m1_bad_tsha = _mint_notary_log(gk_n1, "m1-bad-tsha", override_target_sha=_h32("wrong-tsha"))
    m1_bad_art = _mint_notary_log(gk_n1, "m1-bad-art", override_art={"digest": _h32("other-art"), "scheme": "sha256"})
    m1_ho = _mint_notary_log(gk_n1, "m1-ho", handover=True)
    m1_reinst = _mint_notary_log(gk_n1, "m1-reinst", reinstate_act=True)
    m2_act_rev = _mint_notary_log(gk_n2, "m2-act-rev", revoke_act=True)
    m2_tgt_rev = _mint_notary_log(gk_n2, "m2-tgt-rev", revoke_target=True)
    m3_abs_ok = _mint_notary_log(gk_n3, "m3-abs-ok")
    m3_abs_ho = _mint_notary_log(gk_n3, "m3-abs-ho", handover=True)
    m3_abs_veto = _mint_notary_log(gk_n3, "m3-abs-veto", revoke_target=True)

    pol_1of1 = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]}],
    }
    tkt_1of1 = {
        "artifact_identity": gk_art,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [m1_ok["entry"]],
        "target_sha256": gk_tid,
        "type": "seallink-ticket/1",
    }

    # 6.1 tp["network"] != pinned_network (kills L10484 or->and)
    add(
        "d19-mc4-ticket-network-mismatch-refuse",
        ["SL-ARTF-002", "SL-LDGR-001"],
        "artifact_ticket",
        {"chain": gk_chain, "policy": pol_1of1, "ticket": {**tkt_1of1, "network": "regtest"}},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Ticket network != pinned_network must refuse CHAIN_MISMATCH.",
        module="artifact-notarization",
    )

    # 6.2 Provisional gossip revocation with wrong network ignored (kills L10563 or->and)
    gossip_wrong_net = sl.sign_envelope(
        {
            "denial_key": f"target:{gk_tid}|*",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219700,
            "issuer": m1_ok["role_pin"],
            "log_id": m1_ok["log_id"],
            "network": "regtest",
            "reason_code": "malware-detected",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [m1_ok["role_sk"]],
    )
    add(
        "d19-mc4-ticket-gossip-wrong-network-ignored-admit",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {"chain": gk_chain, "policy": pol_1of1, "provisional_revocations": [gossip_wrong_net], "ticket": tkt_1of1},
        "ADMIT",
        None,
        "Provisional revocation for foreign network (even with matching genesis & valid sig) must be ignored.",
        module="artifact-notarization",
    )

    # 6.3 Provisional gossip revocation from trusted notary for UNMATCHED act: key ignored (kills L10584 or->and)
    gossip_other_act = sl.sign_envelope(
        {
            "denial_key": f"act:{_h32('unrelated-act-id')}|*",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219700,
            "issuer": m1_ok["role_pin"],
            "log_id": m1_ok["log_id"],
            "network": "main",
            "reason_code": "withdrawn",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [m1_ok["role_sk"]],
    )
    add(
        "d19-mc4-ticket-gossip-unmatched-act-key-ignored-admit",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {"chain": gk_chain, "policy": pol_1of1, "provisional_revocations": [gossip_other_act], "ticket": tkt_1of1},
        "ADMIT",
        None,
        "Trusted notary provisional revocation for unrelated act:<other>|* key must be ignored (matched_trust=True, key_matches=False).",
        module="artifact-notarization",
    )

    # 6.4 log_tracked notary act target_sha256 != target_id (kills L10683 or->and)
    add(
        "d19-mc4-ticket-notary-target-sha-mismatch-refuse",
        ["SL-ARTF-002"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": {**pol_1of1, "trusted_notaries": [{"log_id": m1_bad_tsha["log_id"], "notary_pin": m1_bad_tsha["pin"]}]},
            "ticket": {**tkt_1of1, "notarizations": [m1_bad_tsha["entry"]]},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "log_tracked notarization with target_sha256 != ticket target_id (but matching artifact_identity) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.5 log_tracked notary act artifact_identity != target_id (kills L10684 or->and)
    add(
        "d19-mc4-ticket-notary-art-identity-mismatch-refuse",
        ["SL-ARTF-002"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": {**pol_1of1, "trusted_notaries": [{"log_id": m1_bad_art["log_id"], "notary_pin": m1_bad_art["pin"]}]},
            "ticket": {**tkt_1of1, "notarizations": [m1_bad_art["entry"]]},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "log_tracked notarization with artifact_identity != ticket target_id (but matching target_sha256) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.6 lt_err == ARTIFACT_POLICY_DENIED overrides earlier non-veto TICKET_PROOF_INVALID (kills L10742 or->and)
    m1_bad_bp_entry = copy.deepcopy(m1_ok["entry"])
    m1_bad_bp_entry["batch_proof"]["leaf_digest"] = _h32("corrupted-batch-leaf")
    pol_2_n1_n2_act = {
        **pol_1of1,
        "trusted_notaries": [
            {"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]},
            {"log_id": m2_act_rev["log_id"], "notary_pin": m2_act_rev["pin"]},
        ],
    }
    add(
        "d19-mc4-ticket-lt-err-policy-denied-overrides-earlier-proof-err",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_2_n1_n2_act,
            "ticket": {**tkt_1of1, "notarizations": [m1_bad_bp_entry, m2_act_rev["entry"]]},
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "Revoked act: (lt_err == ARTIFACT_POLICY_DENIED) must immediately veto and never be masked by an earlier TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.7 td_err == ARTIFACT_POLICY_DENIED overrides earlier non-veto TICKET_PROOF_INVALID (kills L10777 or->and)
    pol_2_n1_n2_tgt = {
        **pol_1of1,
        "trusted_notaries": [
            {"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]},
            {"log_id": m2_tgt_rev["log_id"], "notary_pin": m2_tgt_rev["pin"]},
        ],
    }
    add(
        "d19-mc4-ticket-td-err-policy-denied-overrides-earlier-proof-err",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_2_n1_n2_tgt,
            "ticket": {**tkt_1of1, "notarizations": [m1_bad_bp_entry, m2_tgt_rev["entry"]]},
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "Present notary target: revocation (td_err == ARTIFACT_POLICY_DENIED) must immediately veto and never be masked by earlier TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.8 Duplicate ap_lid in absent_notary_proofs with role='release' (kills L10820 1st or->and)
    rlog_dummy = bd11._build_log_ecosystem("mc4-gk-rel-dummy", role="release")
    dup_abs_item = {
        "head_checkpoint": rlog_dummy["cp1_env"],
        "head_checkpoint_txid": rlog_dummy["cp1_tx"],
        "log_id": rlog_dummy["log_id"],
        "target_smt_proof": sl.smt_prove({}, f"target:{gk_tid}|*"),
    }
    add(
        "d19-mc4-ticket-absent-dup-log-id-non-notary-role-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_1of1,
            "ticket": {**tkt_1of1, "absent_notary_proofs": [dup_abs_item, copy.deepcopy(dup_abs_item)]},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Duplicate log_id entries in absent_notary_proofs[] (even with non-notary checkpoint role) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.9 absent_notary_proofs overlapping seen_present_all_lids (child L2) but NOT seen_trusted_log_ids (pinned L1) (kills L10820 2nd or->and)
    pol_1_ho = {
        **pol_1of1,
        "trusted_notaries": [{"log_id": m1_ho["log_id"], "notary_pin": m1_ho["pin"]}],
    }
    overlap_abs_item = {
        "head_checkpoint": rlog_dummy["cp1_env"],
        "head_checkpoint_txid": rlog_dummy["cp1_tx"],
        "log_id": m1_ho["log_id_child"],  # in seen_present_all_lids, NOT in seen_trusted_log_ids!
        "target_smt_proof": sl.smt_prove({}, f"target:{gk_tid}|*"),
    }
    add(
        "d19-mc4-ticket-absent-overlap-predecessor-log-id-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_1_ho,
            "ticket": {**tkt_1of1, "absent_notary_proofs": [overlap_abs_item], "notarizations": [m1_ho["entry"]]},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "absent_notary_proofs[] overlapping a present handover notary's child log_id (in seen_present_all_lids) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.10 Absent notary proof with bogus ap_item.log_id (matched via absent_by_actor) (kills L10849 or->and)
    pol_hard_n1_n3 = {
        "allow_reinstatement": False,
        "mode": "hardened",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [
            {"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]},
            {"log_id": m3_abs_ok["log_id"], "notary_pin": m3_abs_ok["pin"]},
        ],
    }
    add(
        "d19-mc4-ticket-absent-bogus-log-id-matched-by-actor-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_hard_n1_n3,
            "ticket": {
                **tkt_1of1,
                "absent_notary_proofs": [
                    {
                        "head_checkpoint": m3_abs_ok["cp_env"],
                        "head_checkpoint_txid": m3_abs_ok["cp_tx"],
                        "log_id": _h32("bogus-absent-lid"),
                        "target_smt_proof": sl.smt_prove({}, f"target:{gk_tid}|*"),
                    }
                ],
            },
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Absent notary proof whose log_id matches neither policy tn_lid nor head_checkpoint.log_id must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.11 Absent notary handover: policy pins L1, ap_item.log_id == L1, head_checkpoint on L2 + predecessor_chain -> ADMIT (kills L10849 and->or)
    pol_hard_n1_n3_ho = {
        **pol_hard_n1_n3,
        "trusted_notaries": [
            {"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]},
            {"log_id": m3_abs_ho["log_id"], "notary_pin": m3_abs_ho["pin"]},
        ],
    }
    add(
        "d19-mc4-ticket-absent-handover-log-id-pinned-l1-admit",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_hard_n1_n3_ho,
            "ticket": {
                **tkt_1of1,
                "absent_notary_proofs": [
                    {
                        "head_checkpoint": m3_abs_ho["cp_env"],
                        "head_checkpoint_txid": m3_abs_ho["cp_tx"],
                        "log_id": m3_abs_ho["log_id"],  # matches tn_lid (L1) while hp_a.log_id is L2!
                        "predecessor_chain": m3_abs_ho["pred_chain"],
                        "target_smt_proof": sl.smt_prove({}, f"target:{gk_tid}|*"),
                    }
                ],
            },
        },
        "ADMIT",
        None,
        "Absent notary proof after L1->L2 handover with ap_item.log_id == policy L1 and head_checkpoint on L2 admits cleanly.",
        module="artifact-notarization",
    )

    # 6.12 Absent notary ad_err == ARTIFACT_POLICY_DENIED overrides earlier non-veto TICKET_PROOF_INVALID (kills L10898 or->and)
    pol_hard_n1_n3_veto = {
        **pol_hard_n1_n3,
        "trusted_notaries": [
            {"log_id": m1_ok["log_id"], "notary_pin": m1_ok["pin"]},
            {"log_id": m3_abs_veto["log_id"], "notary_pin": m3_abs_veto["pin"]},
        ],
    }
    add(
        "d19-mc4-ticket-absent-ad-err-policy-denied-overrides-earlier-proof-err",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_hard_n1_n3_veto,
            "ticket": {
                **tkt_1of1,
                "absent_notary_proofs": [
                    {
                        "head_checkpoint": m3_abs_veto["cp_env"],
                        "head_checkpoint_txid": m3_abs_veto["cp_tx"],
                        "log_id": m3_abs_veto["log_id"],
                        "target_smt_proof": sl.smt_prove(m3_abs_veto["kv"], f"target:{gk_tid}|*"),
                        "target_state_record": m3_abs_veto["tgt_rec"],
                    }
                ],
                "notarizations": [m1_bad_bp_entry],
            },
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "Absent notary target: revocation (ad_err == ARTIFACT_POLICY_DENIED) must immediately veto and never be masked by earlier TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6.13 Deferred gossip veto at exact head_state_seq == g_sseq == 2 (kills L10909 >->= and L10911)
    pol_reinst = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": m1_reinst["log_id"], "notary_pin": m1_reinst["pin"]}],
    }
    gossip_sseq2 = sl.sign_envelope(
        {
            "denial_key": f"act:{m1_reinst['na_id']}|*",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219700,
            "issuer": m1_reinst["role_pin"],
            "log_id": m1_reinst["log_id"],
            "network": "main",
            "prev_record_id": _h32("gossip-prev-rec-1"),
            "reason_code": "re-revoked",
            "role": "notary",
            "state_seq": 2,
            "type": "seallink-log-revocation/1",
        },
        [m1_reinst["role_sk"]],
    )
    add(
        "d19-mc4-ticket-gossip-state-seq-equal-head-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": gk_chain,
            "policy": pol_reinst,
            "provisional_revocations": [gossip_sseq2],
            "ticket": {**tkt_1of1, "notarizations": [m1_reinst["entry"]]},
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "Provisional gossip revocation with state_seq == head_state_seq (2 == 2, not strictly superseded) must refuse ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 7: verify_tier2_name_history_page
    # =========================================================================
    t2_k1 = _kp("mc4-t2-k1")
    t2_k2 = _kp("mc4-t2-k2")
    t2_p1 = {"kind": "key", "pk": t2_k1["comp"]}
    t2_p2 = {"kind": "key", "pk": t2_k2["comp"]}
    t2_t0 = 1795220000
    pr1, hdr1 = bd11._build_synthetic_spv_proof(
        "mc4-t2-u1", t2_p1, [t2_k1["sk"]], "id/mc4-t2", "{}", op_kind="NAME_FIRSTUPDATE", block_height=750010, block_time=t2_t0
    )
    u1_txid = sl.parse_raw_tx(bytes.fromhex(pr1["tx_hex"]))["txid"]
    u1_bhash = sl.dsha256(hdr1)[::-1].hex()
    u1_nbits = f"{struct.unpack('<I', hdr1[72:76])[0]:08x}"
    r11_u1 = [t2_t0 - 10 * (10 - i) for i in range(11)]
    tcp_u1_ok = {
        "block_hash": u1_bhash,
        "epoch_start_time": t2_t0 - 1000,
        "height": 750010,
        "nbits_hex": u1_nbits,
        "recent_11_times": r11_u1,
    }
    pg_u1 = bd13._mk_t2_page(
        "id/mc4-t2",
        [pr1],
        registration={"txid": u1_txid, "vout": 0},
        headers=[{"header_hex": hdr1.hex(), "height": 750010}],
        has_more=False,
    )

    # 7.1 trusted_checkpoint block_hash mismatch (kills L11018 or->and, L11023 refusal-return & wrong-code)
    add(
        "d19-mc4-t2-checkpoint-bhash-mismatch-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": pg_u1,
            "pinned_network": "regtest",
            "trusted_checkpoint": {**tcp_u1_ok, "block_hash": _h32("wrong-tcp-bhash")},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 trusted_checkpoint block_hash mismatching headers[0] must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.2 trusted_checkpoint nbits_hex mismatch (kills L11019 or->and)
    add(
        "d19-mc4-t2-checkpoint-nbits-mismatch-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": pg_u1,
            "pinned_network": "regtest",
            "trusted_checkpoint": {**tcp_u1_ok, "nbits_hex": "203fffff"},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 trusted_checkpoint nbits_hex mismatching headers[0] must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.3 trusted_checkpoint recent_11_times wrong length (10 != 11 for h=750010) (kills L11020 or->and)
    add(
        "d19-mc4-t2-checkpoint-r11-len-mismatch-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": pg_u1,
            "pinned_network": "regtest",
            "trusted_checkpoint": {**tcp_u1_ok, "recent_11_times": r11_u1[1:]},
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 trusted_checkpoint recent_11_times with length 10 (!= min(h+1, 11) == 11) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.4 BIP94 timewarp violation at regtest height 2016 (kills original c4.json L11043!)
    nmc_ver = (0x0001 << 16) | 4
    t_2015 = 1795000000
    hdr_2015 = _mine_regtest_hdr(nmc_ver, b"\x00" * 32, b"\x22" * 32, t_2015, 0x207FFFFF)
    h2015_le = sl.dsha256(hdr_2015)
    # Median of r11 is t_2015 - 9950, so t_2015 - 601 PASSES MTP (> t_2015 - 9950) but FAILS BIP94 (< prev_ntime - 600)!
    r11_2015 = [t_2015 - 10000 + 10 * i for i in range(10)] + [t_2015]
    hdr_2016_tw = _mine_regtest_hdr(nmc_ver, h2015_le, b"\x33" * 32, t_2015 - 601, 0x207FFFFF)
    tcp_2015 = {
        "block_hash": h2015_le[::-1].hex(),
        "epoch_start_time": t_2015 - 10000,
        "height": 2015,
        "nbits_hex": "207fffff",
        "recent_11_times": r11_2015,
    }
    cur_2014 = {
        "custody_broken": False, "entries_seen": 1,
        "height": 2014,
        "last_block_hash": _h32("tw-bh-2014"),
        "name": "id/mc4-t2-tw",
        "owner_policy": t2_p1,
        "registration": {"txid": _h32("tw-reg"), "vout": 0},
        "registration_height": 2014, "h_seg": 2014, "last_tx_index": 1,
        "tip_value_validated": True,
        "txid": _h32("tw-cur-tx"),
        "vout": 0,
        "writer_verified": True,
    }
    pg_tw = {
        "cursor_height": 2014,
        "cursor_owner_policy": t2_p1,
        "cursor_txid": cur_2014["txid"],
        "cursor_vout": 0,
        "genesis": GENESIS_MAIN,
        "has_more": False,
        "headers": [{"header_hex": hdr_2015.hex(), "height": 2015}, {"header_hex": hdr_2016_tw.hex(), "height": 2016}],
        "limit": 10,
        "name": "id/mc4-t2-tw",
        "network": "regtest",
        "registration": cur_2014["registration"],
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    add(
        "d19-mc4-t2-bip94-timewarp-2016-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_cursor": cur_2014,
            "expected_owner_policy": t2_p1,
            "page": pg_tw,
            "pinned_network": "regtest",
            "trusted_checkpoint": tcp_2015,
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Regtest retarget boundary header (H=2016) with nTime = prev_nTime - 601 violates BIP94 timewarp and must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.6 Unseeded Page-1 with non-empty updates[] AND next_header_checkpoint with < 11 headers refuses (kills L11074 or->and)
    nhc_ok = {
        "block_hash": u1_bhash,
        "epoch_start_time": t2_t0,
        "height": 750010,
        "nbits_hex": u1_nbits,
        "recent_11_times": [t2_t0],
    }
    nc_ok_u1 = {
        "custody_broken": False, "entries_seen": 1,
        "height": 750010,
        "last_block_hash": u1_bhash,
        "name": "id/mc4-t2",
        "owner_policy": t2_p1,
        "registration": {"txid": u1_txid, "vout": 0},
        "registration_height": 750010, "h_seg": 750010, "last_tx_index": 1,
        "tip_value_validated": True,
        "txid": u1_txid,
        "vout": 0,
        "writer_verified": False,
    }
    add(
        "d19-mc4-t2-unseeded-with-updates-and-nhc-short-headers-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": {**pg_u1, "has_more": True, "next_cursor": nc_ok_u1, "next_header_checkpoint": nhc_ok},
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Unseeded Page-1 continuation with updates[] and next_header_checkpoint carrying only 1 header at height 750010 (< 11) must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.7 & 7.8 next_header_checkpoint epoch_start_time & recent_11_times mismatch (kills L11090 & L11091 or->and)
    add(
        "d19-mc4-t2-nhc-epoch-start-time-mismatch-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": {**pg_u1, "next_header_checkpoint": {**nhc_ok, "epoch_start_time": t2_t0 - 1}},
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 next_header_checkpoint.epoch_start_time mismatching computed checkpoint must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d19-mc4-t2-nhc-recent-11-times-mismatch-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": {**pg_u1, "next_header_checkpoint": {**nhc_ok, "recent_11_times": [t2_t0 - 1]}},
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 next_header_checkpoint.recent_11_times mismatching computed checkpoint must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.9 Page-1 cold rotation with EXACTLY 2 updates (kills L11133 >=->>)
    pr_2u_1, hdr_2u_1 = bd11._build_synthetic_spv_proof(
        "mc4-t2-2u-1", t2_p1, [t2_k1["sk"]], "id/mc4-t2-2u", "{}", op_kind="NAME_FIRSTUPDATE", block_height=750010, block_time=t2_t0
    )
    pr_2u_2, hdr_2u_2 = bd11._build_synthetic_spv_proof(
        "mc4-t2-2u-2",
        t2_p1,
        [t2_k1["sk"]],
        "id/mc4-t2-2u",
        "{}",
        op_kind="NAME_UPDATE",
        block_height=750011,
        prev_raw_override=bytes.fromhex(pr_2u_1["tx_hex"]),
        prev_block_hash_le=sl.dsha256(hdr_2u_1),
        block_time=t2_t0 + 60,
        new_owner_pol=t2_p2,
    )
    u2u_txid = sl.parse_raw_tx(bytes.fromhex(pr_2u_1["tx_hex"]))["txid"]
    pg_2u_cold = bd13._mk_t2_page(
        "id/mc4-t2-2u",
        [pr_2u_1, pr_2u_2],
        registration={"txid": u2u_txid, "vout": 0},
        headers=[{"header_hex": hdr_2u_1.hex(), "height": 750010}, {"header_hex": hdr_2u_2.hex(), "height": 750011}],
        has_more=False,
    )
    add(
        "d19-mc4-t2-page1-cold-rotation-exact-2-updates-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expect_final_owner_policy": t2_p2, "expected_owner_policy": t2_p2, "page": pg_2u_cold, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "Page-1 cold rotation with exact len(updates) == 2 derives P1 from updates[1] witness and admits with final_owner_policy == P2.",
        module="artifact-notarization",
    )

    # 7.10 Page-1 updates[0] is NAME_UPDATE instead of NAME_FIRSTUPDATE (kills L11202 refusal-return & wrong-code)
    pr_nu0, hdr_nu0 = bd11._build_synthetic_spv_proof(
        "mc4-t2-nu0", t2_p1, [t2_k1["sk"]], "id/mc4-t2-nu0", "{}", op_kind="NAME_UPDATE", block_height=750010, block_time=t2_t0
    )
    nu0_txid = sl.parse_raw_tx(bytes.fromhex(pr_nu0["tx_hex"]))["txid"]
    pg_nu0 = bd13._mk_t2_page(
        "id/mc4-t2-nu0",
        [pr_nu0],
        registration={"txid": nu0_txid, "vout": 0},
        headers=[{"header_hex": hdr_nu0.hex(), "height": 750010}],
        has_more=False,
    )
    add(
        "d19-mc4-t2-page1-first-update-not-firstupdate-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_p1, "page": pg_nu0, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Page-1 updates[0] carrying OP_NAME_UPDATE instead of OP_NAME_FIRSTUPDATE must fail chain_link_ok -> TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.11 Owner-authored update with empty string value "" admits (kills L11207 and->or)
    pr_empty_val, hdr_empty_val = bd11._build_synthetic_spv_proof(
        "mc4-t2-emptyval", t2_p1, [t2_k1["sk"]], "id/mc4-t2-empty", "", op_kind="NAME_FIRSTUPDATE", block_height=750010, block_time=t2_t0
    )
    ev_txid = sl.parse_raw_tx(bytes.fromhex(pr_empty_val["tx_hex"]))["txid"]
    pg_empty_val = bd13._mk_t2_page(
        "id/mc4-t2-empty",
        [pr_empty_val],
        registration={"txid": ev_txid, "vout": 0},
        headers=[{"header_hex": hdr_empty_val.hex(), "height": 750010}],
        has_more=False,
    )
    add(
        "d19-mc4-t2-empty-value-owner-authored-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expect_owner_authored": [True], "expected_owner_policy": t2_p1, "page": pg_empty_val, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "Owner-authored NAME_FIRSTUPDATE with empty value '' must skip JCS check and admit cleanly.",
        module="artifact-notarization",
    )

    # 7.13 Continuation page with tip height < cursor height (kills L11277 refusal-return & wrong-code)
    cur_hi = {
        "custody_broken": False, "entries_seen": 1,
        "height": 750015,
        "last_block_hash": _h32("cur-hi-bh"),
        "name": "id/mc4-t2",
        "owner_policy": t2_p1,
        "registration": {"txid": u1_txid, "vout": 0},
        "registration_height": 750010, "h_seg": 750010, "last_tx_index": 1,
        "tip_value_validated": True,
        "txid": _h32("cur-hi-tx"),
        "vout": 0,
        "writer_verified": True,
    }
    pg_tip_low = {
        "cursor_height": 750015,
        "cursor_owner_policy": t2_p1,
        "cursor_txid": cur_hi["txid"],
        "cursor_vout": 0,
        "genesis": GENESIS_MAIN,
        "has_more": False,
        "headers": [{"header_hex": hdr1.hex(), "height": 750010}],
        "limit": 10,
        "name": "id/mc4-t2",
        "network": "regtest",
        "registration": cur_hi["registration"],
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    add(
        "d19-mc4-t2-tip-below-cursor-height-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"expected_cursor": cur_hi, "expected_owner_policy": t2_p1, "page": pg_tip_low, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Continuation Tier-2 page whose verified tip height < expected_cursor.height must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.14 & 7.15 next_cursor.name & next_cursor.registration mismatch (kills L11287, L11288, L11290)
    nc_ok_u1 = {
        "custody_broken": False, "entries_seen": 1,
        "height": 750010,
        "last_block_hash": u1_bhash,
        "name": "id/mc4-t2",
        "owner_policy": t2_p1,
        "registration": {"txid": u1_txid, "vout": 0},
        "registration_height": 750010, "h_seg": 750010, "last_tx_index": 1,
        "tip_value_validated": True,
        "txid": u1_txid,
        "vout": 0,
        "writer_verified": False,
    }
    add(
        "d19-mc4-t2-next-cursor-name-mismatch-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": {**pg_u1, "has_more": True, "next_cursor": {**nc_ok_u1, "name": "id/wrong-nc-name"}},
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 next_cursor.name disagreeing with page.name must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d19-mc4-t2-next-cursor-registration-mismatch-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": {**pg_u1, "has_more": True, "next_cursor": {**nc_ok_u1, "registration": {"txid": _h32("wrong-nc-reg"), "vout": 0}}},
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 next_cursor.registration disagreeing with page.registration must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 7.16 Empty-updates continuation page with next_cursor.height mismatch (kills original c4.json L11306!)
    cur_eq = {
        "custody_broken": False, "entries_seen": 1,
        "height": 750010,
        "last_block_hash": u1_bhash,
        "name": "id/mc4-t2",
        "owner_policy": t2_p1,
        "registration": {"txid": u1_txid, "vout": 0},
        "registration_height": 750010, "h_seg": 750010, "last_tx_index": 1,
        "tip_value_validated": True,
        "txid": u1_txid,
        "vout": 0,
        "writer_verified": True,
    }
    pg_empty_bad_nc = {
        "cursor_height": 750010,
        "cursor_owner_policy": t2_p1,
        "cursor_txid": u1_txid,
        "cursor_vout": 0,
        "genesis": GENESIS_MAIN,
        "has_more": True,
        "headers": [{"header_hex": hdr1.hex(), "height": 750010}],
        "limit": 10,
        "name": "id/mc4-t2",
        "network": "regtest",
        "next_cursor": {**nc_ok_u1, "height": 750011},
        "registration": {"txid": u1_txid, "vout": 0},
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    add(
        "d19-mc4-t2-empty-updates-next-cursor-height-mismatch-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_cursor": cur_eq,
            "expected_owner_policy": t2_p1,
            "page": pg_empty_bad_nc,
            "pinned_network": "regtest",
            "trusted_checkpoint": tcp_u1_ok,
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Empty-updates continuation page whose next_cursor.height != expected_cursor.height must refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 8: verify_verdict
    # =========================================================================
    v_fx = _make_contract_and_assent("verd", with_moderation=True)
    v_c = v_fx["contract"]
    v_cid = v_fx["cid"]
    v_mod_sk = v_fx["mod_k"]["sk"]
    v_rules = v_c["moderation"]["rules_sha256"]
    v_gid = _h32("verd-gid")
    v1_base_p = {
        "contract_id": v_cid,
        "genesis": GENESIS_MAIN,
        "grant_id": v_gid,
        "network": "main",
        "ordinal": 1,
        "request_salted_sha256": _h32("verd-req-1"),
        "response_salted_sha256": _h32("verd-resp-1"),
        "rules_sha256": v_rules,
        "tip_height": int(v_fx["chain"]["tip_height"]),
        "type": "seallink-verdict/1",
        "violated_rule": "rule-001",
    }

    # 8.1 vp["network"] != pinned_network (kills L11378 or->and)
    add(
        "d19-mc4-verdict-network-mismatch-refuse",
        ["SL-CONT-006", "SL-LDGR-001"],
        "verdict",
        {
            "chain": v_fx["chain"],
            "contract": v_c,
            "verdict": sl.sign_envelope({**v1_base_p, "network": "regtest"}, [v_mod_sk]),
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Verdict payload network != pinned_network must refuse CHAIN_MISMATCH.",
    )

    # 8.2 contract["genesis"] != pinned_genesis (kills L11381 or->and)
    v_c_wgen = {**v_c, "genesis": _h32("wrong-v-c-gen")}
    add(
        "d19-mc4-verdict-contract-genesis-mismatch-refuse",
        ["SL-CONT-006", "SL-LDGR-001"],
        "verdict",
        {
            "chain": v_fx["chain"],
            "contract": v_c_wgen,
            "verdict": sl.sign_envelope({**v1_base_p, "contract_id": sl.object_id(v_c_wgen)}, [v_mod_sk]),
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Contract genesis != pinned_genesis in verify_verdict must refuse CHAIN_MISMATCH.",
    )

    # 8.3 vp["contract_id"] != object_id(contract) while moderation exists & rules_sha256 matches (kills L11392 or->and)
    add(
        "d19-mc4-verdict-contract-id-mismatch-refuse",
        ["SL-CONT-006"],
        "verdict",
        {
            "chain": v_fx["chain"],
            "contract": v_c,
            "verdict": sl.sign_envelope({**v1_base_p, "contract_id": _h32("wrong-v-cid")}, [v_mod_sk]),
        },
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Verdict with mismatched contract_id (with valid moderation & rules_sha256) must refuse CONTRACT_TERMS_MISMATCH.",
    )

    # 8.4..8.6 Chained ordinal=2 prev_verdict mismatches (kills L11406, L11407, L11408 or->and)
    for pv_lbl, pv_patch, pv_note in [
        ("contract-id", {"contract_id": _h32("pv-other-cid")}, "prev_verdict contract_id mismatch"),
        ("grant-id", {"grant_id": _h32("pv-other-gid")}, "prev_verdict grant_id mismatch"),
        ("rules-sha", {"rules_sha256": _h32("pv-other-rules")}, "prev_verdict rules_sha256 mismatch"),
    ]:
        pvp_bad = {**v1_base_p, **pv_patch}
        pv_env = sl.sign_envelope(pvp_bad, [v_mod_sk])
        v2_p = {
            **v1_base_p,
            "ordinal": 2,
            "prev_verdict_id": sl.object_id(pvp_bad),
            "request_salted_sha256": _h32(f"verd-req-2-{pv_lbl}"),
            "response_salted_sha256": _h32(f"verd-resp-2-{pv_lbl}"),
        }
        add(
            f"d19-mc4-verdict-prev-{pv_lbl}-mismatch-refuse",
            ["SL-CONT-006"],
            "verdict",
            {
                "chain": v_fx["chain"],
                "contract": v_c,
                "prev_verdict": pv_env,
                "verdict": sl.sign_envelope(v2_p, [v_mod_sk]),
            },
            "REFUSE",
            "CONTRACT_TERMS_MISMATCH",
            f"Chained ordinal=2 verdict with {pv_note} must refuse CONTRACT_TERMS_MISMATCH.",
        )

    # =========================================================================
    # SECTION 9: _verify_0x08_witness_branch via verify_termination
    # =========================================================================
    t_fx = _make_contract_and_assent("term")
    t_now = t_fx["now0"]

    # 9.1 P2WPKH kind=="key" contract seal with len(wit) == 2 ADMITs (kills L11466 <-><=)
    tk_seal = _kp("term-p2wpkh-seal")
    tk_seal_pol = {"kind": "key", "pk": tk_seal["comp"]}
    tk_seal_tx = _h32("term-p2wpkh-seal-tx")
    tk_sp_tx = _h32("term-p2wpkh-sp-tx")
    c_key = copy.deepcopy(t_fx["contract"])
    c_key["seal"] = {"script_policy": tk_seal_pol, "txid": tk_seal_tx, "vout": 0}
    c_key_id = sl.object_id(c_key)
    t_key_p = {
        "contract_id": c_key_id,
        "genesis": GENESIS_MAIN,
        "issued_at": t_now,
        "network": "main",
        "reason": "Issuer termination",
        "termination_branch": "issuer_only",
        "type": "seallink-termination/1",
    }
    t_key_env = sl.sign_envelope(t_key_p, [t_fx["alice_gr"]["sk"]])
    ch_tkey = copy.deepcopy(t_fx["chain"])
    _add_pw_tx(
        ch_tkey,
        tk_seal_tx,
        height=749990,
        outputs={"0": {"script_pubkey_hex": _spk_hex(tk_seal_pol), "spent_by_txid": tk_sp_tx}},
        tag="term-p2wpkh-seal",
    )
    blk_tksp = _h32("blk-term-p2wpkh-sp")
    ch_tkey["blocks"][blk_tksp] = 749995
    ch_tkey["txs"][tk_sp_tx] = {
        "block_hash": blk_tksp,
        "confirmed_height": 749995,
        "inputs": [rm.make_policy_input(tk_seal_tx, 0, tk_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_key_p).hex()).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-term-p2wpkh-key-seal-len-2-admit",
        ["SL-CONT-005", "SL-CONT-007"],
        "termination",
        {"chain": ch_tkey, "contract": c_key, "spend_txid": tk_sp_tx, "termination": t_key_env},
        "ADMIT",
        None,
        "Contract termination spending P2WPKH kind='key' seal with exact 2-item witness [sig, pk] admits cleanly.",
    )

    # 9.2 arbiter_or_both with 2-of-2 multisig arbiter: arbiter witness has len==5 & sel=='' paired with termination_branch=='both_together' (kills L11502 and->or!)
    ka_m, kb_m = _kp("term-aob-a"), _kp("term-aob-b")
    karb1, karb2 = _kp("term-aob-arb1"), _kp("term-aob-arb2")
    arb_role_m = _kp("term-aob-arb-role")
    ab_pair = sorted([ka_m["comp"], kb_m["comp"]])
    arb_ms_pol = {"m": 2, "pks": sorted([karb1["comp"], karb2["comp"]])}
    aob_ms_pol = {
        "keys": {"a": ab_pair[0], "arbiter": arb_ms_pol, "b": ab_pair[1]},
        "kind": "branch",
        "template": "arbiter_or_both",
    }
    aob_ms_spk, aob_ms_ws = sl.compile_script_policy(aob_ms_pol)
    assert aob_ms_ws is not None
    aob_seal_tx = _h32("term-aob-ms-seal-tx")
    aob_sp_tx = _h32("term-aob-ms-sp-tx")
    c_aob_ms = copy.deepcopy(t_fx["contract"])
    c_aob_ms["arbiter_signing_policy"] = {"m": 1, "pks": [arb_role_m["xonly"]]}
    c_aob_ms["seal"] = {"script_policy": aob_ms_pol, "txid": aob_seal_tx, "vout": 0}
    c_aob_ms_id = sl.object_id(c_aob_ms)
    t_both_p = {
        "contract_id": c_aob_ms_id,
        "genesis": GENESIS_MAIN,
        "issued_at": t_now,
        "network": "main",
        "reason": "Mutual termination",
        "termination_branch": "both_together",
        "type": "seallink-termination/1",
    }
    t_both_env = sl.sign_envelope(t_both_p, [t_fx["alice_gr"]["sk"]])
    ch_aob_ms = copy.deepcopy(t_fx["chain"])
    _add_pw_tx(
        ch_aob_ms,
        aob_seal_tx,
        height=749990,
        outputs={"0": {"script_pubkey_hex": aob_ms_spk.hex(), "spent_by_txid": aob_sp_tx}},
        tag="term-aob-ms-seal",
    )
    blk_aob_ms = _h32("blk-term-aob-ms")
    ch_aob_ms["blocks"][blk_aob_ms] = 749995
    # Valid Profile-W 2-of-2 multisig arbiter witness: ["", sig, sig, "", ws] -> len==5, wit[0]=="", sigs DER 0x01, sel==""!
    ch_aob_ms["txs"][aob_sp_tx] = {
        "block_hash": blk_aob_ms,
        "confirmed_height": 749995,
        "inputs": [
            {
                "prev_txid": aob_seal_tx,
                "prev_vout": 0,
                "prevout_script_pubkey_hex": aob_ms_spk.hex(),
                "script_sig_hex": "",
                "witness": ["", _DER_SIG_ALL, _DER_SIG_ALL, "", aob_ms_ws.hex()],
            }
        ],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_both_p).hex()).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-term-aob-multisig-arbiter-forged-both-together-refuse",
        ["SL-CONT-005", "SL-CONT-007"],
        "termination",
        {"chain": ch_aob_ms, "contract": c_aob_ms, "spend_txid": aob_sp_tx, "termination": t_both_env},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "termination_branch='both_together' paired with 5-item 2-of-2 multisig arbiter ('') witness must refuse CHAIN_FRAME_INVALID.",
    )

    # 9.3 arbiter_or_both: termination_branch='arbiter' paired with both_together ('01') witness (kills matched L11509 return False)
    t_arb_p = {
        "contract_id": c_aob_ms_id,
        "genesis": GENESIS_MAIN,
        "issued_at": t_now,
        "network": "main",
        "reason": "Arbiter ruling",
        "termination_branch": "arbiter",
        "type": "seallink-termination/1",
    }
    t_arb_env = sl.sign_envelope(t_arb_p, [arb_role_m["sk"]])
    aob_sp_forg = _h32("term-aob-arb-forg-tx")
    ch_aob_forg = copy.deepcopy(t_fx["chain"])
    _add_pw_tx(
        ch_aob_forg,
        aob_seal_tx,
        height=749990,
        outputs={"0": {"script_pubkey_hex": aob_ms_spk.hex(), "spent_by_txid": aob_sp_forg}},
        tag="term-aob-arb-forg",
    )
    blk_aob_f = _h32("blk-term-aob-forg")
    ch_aob_forg["blocks"][blk_aob_f] = 749995
    ch_aob_forg["txs"][aob_sp_forg] = {
        "block_hash": blk_aob_f,
        "confirmed_height": 749995,
        "inputs": [
            {
                "prev_txid": aob_seal_tx,
                "prev_vout": 0,
                "prevout_script_pubkey_hex": aob_ms_spk.hex(),
                "script_sig_hex": "",
                "witness": ["", _DER_SIG_ALL, _DER_SIG_ALL, "01", aob_ms_ws.hex()],
            }
        ],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_arb_p).hex()).hex(),
        "outputs": {},
    }
    add(
        "d19-mc4-term-aob-arbiter-forged-both-witness-refuse",
        ["SL-CONT-005", "SL-CONT-007"],
        "termination",
        {"chain": ch_aob_forg, "contract": c_aob_ms, "spend_txid": aob_sp_forg, "termination": t_arb_env},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "termination_branch='arbiter' paired with both_together ('01') witness stack must refuse CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # Wave 6 Final Closure Additions (C4: L10573, L10985, nostr.relays Tier-2 SSRF)
    # =========================================================================
    # L10985 (max_tip_age_seconds < 0 -> <= 0): max_tip_age_seconds == 0 with current_time == prev_ntime MUST ADMIT!
    add(
        "d19-mc4-t2-max-tip-age-zero-exact-time-admit",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "current_time": t2_t0,
            "expected_owner_policy": t2_p1,
            "max_tip_age_seconds": 0,
            "page": pg_u1,
            "pinned_network": "regtest",
            "trusted_checkpoint": tcp_u1_ok,
        },
        "ADMIT",
        None,
        "Tier-2 max_tip_age_seconds == 0 with current_time == prev_ntime ADMITS (kills L10985 < -> <=).",
        module="artifact-notarization",
    )

    # Tier-2 nostr.relays dict SSRF regression check (verifies _check_name_value_disjointness runs cleanly in Tier-2 too!)
    t2_k_ssrf = _kp("mc4-t2-ssrf")
    pr_ssrf, hdr_ssrf = bd11._build_synthetic_spv_proof(
        "mc4-t2-ssrf",
        t2_p1,
        [t2_k1["sk"]],
        "id/mc4-t2-ssrf",
        sl.jcs_encode({"nostr": {"names": {"_": t2_k_ssrf["xonly"]}, "relays": {t2_k_ssrf["xonly"]: ["wss://127.0.0.1/relay"]}}}).decode("utf-8"),
        op_kind="NAME_FIRSTUPDATE",
        block_height=750010,
        block_time=t2_t0,
    )
    ssrf_txid = sl.parse_raw_tx(bytes.fromhex(pr_ssrf["tx_hex"]))["txid"]
    ssrf_bhash = sl.dsha256(hdr_ssrf)[::-1].hex()
    ssrf_nbits = f"{struct.unpack('<I', hdr_ssrf[72:76])[0]:08x}"
    pg_ssrf = bd13._mk_t2_page(
        "id/mc4-t2-ssrf",
        [pr_ssrf],
        registration={"txid": ssrf_txid, "vout": 0},
        headers=[{"header_hex": hdr_ssrf.hex(), "height": 750010}],
        has_more=False,
    )
    add(
        "d19-mc4-t2-nostr-relays-ssrf-dict-refuse",
        ["SL-ARTF-005", "SL-IDEN-002"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_p1,
            "page": pg_ssrf,
            "pinned_network": "regtest",
            "trusted_checkpoint": {
                "block_hash": ssrf_bhash,
                "epoch_start_time": t2_t0 - 1000,
                "height": 750010,
                "nbits_hex": ssrf_nbits,
                "recent_11_times": r11_u1,
            },
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "Tier-2 name update carrying loopback SSRF URI in nostr.relays dict MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
