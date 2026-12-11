#!/usr/bin/env python3
"""
v1.0.0-draft.21 Conformance, Adversarial & Boundary Security Suite.

Pins every ratified decision and security closure in `v1.0.0-draft.21`
(D21-DEC-1..10, D21-FIX-01..32):
  1. D21-FIX-29: 7 same-depth wrong-sibling Tier-2 Merkle-root negative vectors
     (txid, coinbase, wtxid, wtxid-coinbase, legacy, AuxPoW parent-coinbase, AuxPoW chain-merkle).
  2. D21-FIX-02: Stateful RFC 9162 §2.1.4 consistency proof on log-head jumps,
     anti-DoS missing proof (0 closures), forged consistency proof (LOG_COMPROMISED),
     seq+1 after empty peaks, and reorg catch-up consistency proof.
  3. D21-FIX-03: Mode 4 cp_next_raw_hex dead-zone closure (schema-valid forged sig convicts;
     schema-valid lawful successor refuses CHAIN_FRAME_INVALID).
  4. D21-FIX-04/05/06/07: Multi-hop L0->L1->L2->L3 TEA root_log_id & 0x0b(log_seal) freeze,
     TEA walk encounter enforcement, Mode 3 post-h_b back-dated 0x0b(role) non-convicting vs
     pre-h_b convicting, Mode 3 L0->L1->L2 exact delta vs delta+1 fraud, Mode 4b seq==4096.
  5. D21-FIX-08/09/10/11: Consensus CNameScript non-owner non-UTF-8 inert update,
     unsupported->unknown_unspent_spk inert parity, Tier-2 tip_value_validated anti-spoofing &
     empty-tail refusal, >1 MiB (~1.06 MiB) Tier-2 page honoring 4 MiB wire cap,
     33-hash AuxPoW coinbase_branch (> old 32 cap).
  6. D21-FIX-12/13/14/15/16/22: Unconsented 0x13 pointing at truncated B_2 (inert),
     unspent self-funded 0x0c B_2 unknown_unspent_spk fail-closed (no B_1 resurrection),
     awaiting_activation B_2 origin gate refusal, withheld majority opening fail-closed,
     single_use + delegate schema ban (WIRE_MEMBER), guardianship challenger/disposer overlap,
     unconfirmed vacant_utxo fail-closed, depth-1 live 0x0f no-resurrection.
  7. D21-FIX-19/23/24/25/26/31: root-cancel positive/negative, mandatory policy-apply
     paired_statement, junk device_proof on root-rotate, migration source_name return & replay,
     pre-auth zero-journal-writes, bearer raw_body digest mismatch, op="extend" revoked
     opener_auth_seal before grant & rotated token supersession, anchor_time without
     anchor_height refusal, credential Risk Class 1 (3600s vs 3601s), child-contract 0x07
     framework T_ref fallback, Gatekeeper TEA log_id binding & global deny-wins,
     and Step 6 / numeric / URI-fragment / Step 7b-10 wire-order pins.
"""

from __future__ import annotations

import copy
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft14_suite as bd14
import build_draft18_suite as bd18
import build_draft20_suite as bd20
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex


def _flip_hex64(h: str) -> str:
    b = bytearray.fromhex(h)
    b[0] ^= 0x01
    return b.hex()


def _corrupt_first_sig(env: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(env)
    sigs = out["signatures"]
    if isinstance(sigs, dict) and isinstance(sigs.get("sigs"), list):
        s0 = sigs["sigs"][0]["sig"]
        sigs["sigs"][0]["sig"] = _flip_hex64(s0[:64]) + s0[64:]
    elif isinstance(sigs, list):
        s0 = sigs[0]["sig"]
        sigs[0]["sig"] = _flip_hex64(s0[:64]) + s0[64:]
    return out


def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data


def add_draft21_conformance_cases(add: Callable[..., None]) -> None:
    """Append all v1.0.0-draft.21 conformance, adversarial, and boundary vectors."""
    fx0 = rm._base_invocation_fixture()
    now0 = fx0["chain"]["now"]

    # =========================================================================
    # SECTION 1: D21-FIX-29 — 7 Same-Depth Wrong-Sibling Tier-2 Merkle-Root Pins
    # =========================================================================
    t2_k = _kp("d21-m7-own")
    t2_pol = {"kind": "key", "pk": t2_k["comp"]}
    t2_spk = sl.compile_script_policy(t2_pol)[0]
    hdr_rt0 = struct.pack(
        "<I32s32sIII", 1, b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1296688602, 0x207FFFFF, 2,
    )

    # SegWit proof with extra_dummy_txs=2 so all 4 branches have non-empty depth >= 2!
    pr_sw, hdr_sw = bd11._build_synthetic_spv_proof(
        "d21-m7-sw", t2_pol, [t2_k["sk"]], "id/d21-m7", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE",
        prev_block_hash_le=sl.dsha256(hdr_rt0), header_version=(0x0001 << 16) | 4,
        block_time=1795220000, extra_dummy_txs=2,
    )
    sw_txid = sl.parse_raw_tx(bytes.fromhex(pr_sw["tx_hex"]))["txid"]
    sw_reg = {"txid": sw_txid, "vout": 0}
    sw_hdrs = [{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_sw.hex(), "height": 1}]
    # Positive control for SegWit 4-tx block
    pg_sw_ok = {
        **bd13._mk_t2_page("id/d21-m7", [pr_sw], registration=sw_reg, headers=sw_hdrs),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d21-fix29-t2-merkle-segwit-control-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_sw_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D21-FIX-29 positive control: 4-tx SegWit Tier-2 proof with depth-2 Merkle branches admits cleanly.",
        module="artifact-notarization",
    )

    # 1..4: Same-depth wrong-sibling mutations on txid_branch, coinbase_merkle_branch, wtxid_branch, wtxid_coinbase_branch
    for br_field, cid_slug, label_br in [
        ("txid_branch", "txid", "txid_branch"),
        ("coinbase_merkle_branch", "coinbase", "coinbase_merkle_branch"),
        ("wtxid_branch", "wtxid", "wtxid_branch"),
        ("wtxid_coinbase_branch", "wtxid-coinbase", "wtxid_coinbase_branch"),
    ]:
        pr_mut = copy.deepcopy(pr_sw)
        assert len(pr_mut[br_field]) >= 1
        pr_mut[br_field][0] = _flip_hex64(pr_mut[br_field][0])
        pg_mut = {
            **bd13._mk_t2_page("id/d21-m7", [pr_mut], registration=sw_reg, headers=sw_hdrs),
            "genesis": GENESIS_REGTEST,
        }
        add(
            f"d21-fix29-t2-merkle-{cid_slug}-wrong-sibling-refuse",
            ["SL-ARTF-005"],
            "tier2_name_history",
            {"expected_owner_policy": t2_pol, "page": pg_mut, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
            "REFUSE",
            "TICKET_PROOF_INVALID",
            f"D21-FIX-29: Same-depth wrong sibling in {label_br} MUST fail Merkle-root verification -> TICKET_PROOF_INVALID.",
            module="artifact-notarization",
        )

    # 5: LegacyFirstUpdateProof same-depth wrong-sibling txid_branch
    rand_lg = b"\x31" * 20
    name_lg = b"id/d21-m7-leg"
    leg_p2pkh = b"\x76\xa9\x14" + (b"\x19" * 20) + b"\x88\xac"
    nn_lg_spk = bytes([0x51]) + _push_data(sl.hash160(rand_lg + name_lg)) + bytes([0x6D]) + leg_p2pkh
    nn_lg_tx = bd20._build_raw_legacy_tx(
        [(bytes.fromhex(_h32("d21-m7-leg-f"))[::-1], 0, b"\x01\x01", 0xFFFFFFFF)],
        [(100000, nn_lg_spk)], version=0x7100,
    )
    fu_lg_tx = bd20._build_raw_legacy_tx(
        [(sl.dsha256(nn_lg_tx), 0, b"\x01\x02", 0xFFFFFFFF)],
        [(10000, sl.encode_name_output("NAME_FIRSTUPDATE", t2_spk, name=name_lg, rand=rand_lg, value=b"{}"))], version=0x7100,
    )
    fu_lg_txid_le = sl.dsha256(fu_lg_tx)
    cb_lg_tx = bd20._build_raw_legacy_tx(
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01\x00\x00", 0xFFFFFFFF)],
        [(5000000000, t2_spk)], version=1,
    )
    cb_lg_txid_le = sl.dsha256(cb_lg_tx)
    hdr_lg1 = bd18._mine_rt_hdr(sl.dsha256(hdr_rt0), sl.dsha256(cb_lg_txid_le + fu_lg_txid_le), 1795220000)
    pr_lg_bad = {
        "block_hash": sl.dsha256(hdr_lg1)[::-1].hex(),
        "block_header_hex": hdr_lg1.hex(),
        "block_height": 1,
        "coinbase_merkle_branch": [fu_lg_txid_le[::-1].hex()],
        "coinbase_tx_hex": cb_lg_tx.hex(),
        "prevout_tx_hex": nn_lg_tx.hex(),
        "proof_kind": "legacy_firstupdate",
        "tx_hex": fu_lg_tx.hex(),
        "tx_index": 1,
        "txid_branch": [_flip_hex64(cb_lg_txid_le[::-1].hex())],
    }
    pg_lg_bad = {
        **bd13._mk_t2_page(
            "id/d21-m7-leg", [pr_lg_bad],
            registration={"txid": fu_lg_txid_le[::-1].hex(), "vout": 0},
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_lg1.hex(), "height": 1}],
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d21-fix29-t2-merkle-legacy-wrong-sibling-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_lg_bad, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-29: LegacyFirstUpdateProof same-depth wrong sibling in txid_branch MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6 & 7: AuxPoW parent-coinbase & chain-merkle same-depth wrong-sibling (+ D21-FIX-11 33-hash coinbase_branch positive!)
    def _mk_auxpow_depth_page(
        tag: str,
        *,
        cb_depth: int = 2,
        chain_depth: int = 1,
        flip_cb_sib: bool = False,
        flip_chain_sib: bool = False,
    ) -> dict[str, Any]:
        aux_hdr_v = 0x00010104
        nmc_hdr = struct.pack("<I", aux_hdr_v) + sl.dsha256(hdr_rt0) + (b"\x42" * 32) + struct.pack("<III", 1795220000, 0x207FFFFF, 0)
        nmc_hash_le = sl.dsha256(nmc_hdr)
        mm_size = 1 << chain_depth
        mm_nonce = 0
        # Compute slot index via Namecoin Core getExpectedIndex(nonce, chain_id=1, h=chain_depth)
        idx = mm_nonce
        idx = (idx * 1103515245 + 12345) & 0xFFFFFFFF
        idx = (idx + 1) & 0xFFFFFFFF
        idx = (idx * 1103515245 + 12345) & 0xFFFFFFFF
        slot_idx = idx % mm_size
        chain_sibs_le = [sl.sha256(f"{tag}-csib-{i}".encode("utf-8")) for i in range(chain_depth)]
        cur_c = nmc_hash_le
        for i, sib in enumerate(chain_sibs_le):
            cur_c = sl.dsha256((sib + cur_c) if ((slot_idx >> i) & 1) else (cur_c + sib))
        aux_root_be = cur_c[::-1]
        ss = b"\x01\x01" + bytes.fromhex("fabe6d6d") + aux_root_be + struct.pack("<II", mm_size, mm_nonce)
        p_cb = bd20._build_raw_legacy_tx([(b"\x00" * 32, 0xFFFFFFFF, ss, 0xFFFFFFFF)], [(5000000000, b"\x51")], version=1)
        cb_sibs_le = [sl.sha256(f"{tag}-pcbsib-{i}".encode("utf-8")) for i in range(cb_depth)]
        cur_cb = sl.dsha256(p_cb)
        for sib in cb_sibs_le:
            cur_cb = sl.dsha256(cur_cb + sib)  # coinbase is always index 0 (left child)
        p_hdr = bd18._mine_rt_hdr(b"\x55" * 32, cur_cb, 1795220000, nbits=0x207FFFFF, version=0x20000000)
        cb_branch_hex = [s[::-1].hex() for s in cb_sibs_le]
        ch_branch_hex = [s[::-1].hex() for s in chain_sibs_le]
        if flip_cb_sib and cb_branch_hex:
            cb_branch_hex[0] = _flip_hex64(cb_branch_hex[0])
        if flip_chain_sib and ch_branch_hex:
            ch_branch_hex[0] = _flip_hex64(ch_branch_hex[0])
        auxpow_obj = {
            "chain_branch": ch_branch_hex,
            "chain_merkle_nonce": mm_nonce,
            "chain_merkle_size": mm_size,
            "coinbase_branch": cb_branch_hex,
            "parent_coinbase_hex": p_cb.hex(),
            "parent_header_hex": p_hdr.hex(),
        }
        return {
            **bd13._mk_t2_page(
                f"id/{tag}", [],
                headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"auxpow": auxpow_obj, "header_hex": nmc_hdr.hex(), "height": 1}],
                has_more=True,
            ),
            "genesis": GENESIS_REGTEST,
            "next_header_checkpoint": {"block_hash": nmc_hash_le[::-1].hex(), "epoch_start_time": 1296688602, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1296688602, 1795220000]},
        }

    add(
        "d21-fix29-t2-merkle-auxpow-parent-coinbase-wrong-sibling-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": _mk_auxpow_depth_page("d21-ap-cb-bad", cb_depth=2, chain_depth=1, flip_cb_sib=True), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-29: AuxPoW same-depth wrong sibling in coinbase_branch MUST fail parent Merkle root -> TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d21-fix29-t2-merkle-auxpow-chain-merkle-wrong-sibling-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": _mk_auxpow_depth_page("d21-ap-ch-bad", cb_depth=2, chain_depth=1, flip_chain_sib=True), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-29: AuxPoW same-depth wrong sibling in chain_branch MUST fail AuxPoW chain Merkle root -> TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # D21-FIX-11: AuxPoW coinbase_branch with 33 hashes (> old 32 cap, <= new 1024 cap) ADMITS!
    add(
        "d21-fix11-t2-auxpow-33-coinbase-branch-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expect_bridged_pre_registration": True, "expect_final_owner_policy_is_none": True, "expected_owner_policy": t2_pol, "page": _mk_auxpow_depth_page("d21-ap-cb33", cb_depth=33, chain_depth=1), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D21-FIX-11: AuxPoW coinbase_branch of length 33 (> old 32 cap, <= lifted 1024 cap) MUST verify and ADMIT cleanly.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 2: D21-FIX-02 — Stateful RFC 9162 §2.1.4 Consistency Proof on 0x14
    # =========================================================================
    eco_c = bd11._build_log_ecosystem("d21-cons", with_4_checkpoints=True)
    ch_c4 = copy.deepcopy(eco_c["chain"])
    rm.normalize_chain_fixture(ch_c4, wire_context=eco_c, materialize_opreturn=False)
    cp2_bh = ch_c4["txs"][eco_c["cp2_tx"]]["block_hash"]
    cp3_bh = ch_c4["txs"][eco_c["cp3_tx"]]["block_hash"]
    lh_cp2 = {
        "block_hash": cp2_bh,
        "checkpoint_id": eco_c["cp2_ca"],
        "checkpoint_object_id": eco_c["cp2_oid"],
        "checkpoint_state_id": eco_c["cp2_sid"],
        "checkpoint_txid": eco_c["cp2_tx"],
        "checkpoints_peaks": [sl.ckpt_leaf(1, eco_c["cp1_sid"]).hex()],
        "checkpoints_root": eco_c["cp2_env"]["payload"]["checkpoints_root"],
        "confirmed_height": 749990,
        "cumulative_entries_count": 1,
        "denials_root": eco_c["cp2_env"]["payload"]["denials_root"],
        "issuer_name": eco_c["iss_name"],
        "issuer_registration": eco_c["iss_reg"],
        "log_id": eco_c["log_id"],
        "log_root_height": int(ch_c4["txs"][eco_c["cp1_tx"]]["confirmed_height"]),
        "max_seq": 2,
        "next_log_outpoint": {"txid": eco_c["cp2_tx"], "vout": 1},
        "next_log_policy": eco_c["seal_pol"],
        "role": "notary",
        "root_log_id": eco_c["log_id"],
        "terminal": False,
    }
    leaves_3 = eco_c["leaves_3"]  # [L1, L2, L3] (tree_size == 3 for cp4.seq == 4)
    inc_2_in_4 = sl.rfc9162_inclusion_proof(leaves_3, 1)  # leaf_index = 2 - 1 = 1
    cons_1_in_3 = sl.rfc9162_consistency_proof(leaves_3, 1, 3)  # first=2-1=1, second=4-1=3
    cons_2_in_3 = sl.rfc9162_consistency_proof(leaves_3, 2, 3)  # first=3-1=2, second=4-1=3
    inc_3_in_4 = sl.rfc9162_inclusion_proof(leaves_3, 2)  # leaf_index = 3 - 1 = 2

    # 2a. Positive jump seq=2 -> seq=4 with BOTH head_inclusion_proof + head_consistency_proof -> ADMIT
    add(
        "d21-fix02-log-jump-with-consistency-proof-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c4,
            "checkpoint": eco_c["cp4_env"],
            "checkpoint_txid": eco_c["cp4_tx"],
            "head_consistency_proof": cons_1_in_3,
            "head_inclusion_proof": inc_2_in_4,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-ok"), "log_heads": {eco_c["log_id"]: lh_cp2}},
        },
        "ADMIT",
        None,
        "D21-FIX-02: Stateful jump seq=2 -> seq=4 with valid head_inclusion_proof AND RFC 9162 head_consistency_proof ADMITS.",
    )
    # 2b. Anti-DoS: jump seq=2 -> seq=4 omitting head_consistency_proof -> CHAIN_FRAME_INVALID + ZERO closures!
    add(
        "d21-fix02-log-jump-missing-consistency-proof-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c4,
            "checkpoint": eco_c["cp4_env"],
            "checkpoint_txid": eco_c["cp4_tx"],
            "expect_closure_written": False,
            "head_inclusion_proof": inc_2_in_4,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-miss"), "log_heads": {eco_c["log_id"]: lh_cp2}},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-02: Stateful jump seq=2 -> seq=4 omitting head_consistency_proof refuses non-closing CHAIN_FRAME_INVALID (0 closures).",
    )
    # 2c. Bad/tampered off-chain consistency proof -> non-closing CHAIN_FRAME_INVALID + ZERO closures (anti-DoS per SPEC-05:194)!
    bad_cons_1_3 = copy.deepcopy(cons_1_in_3)
    bad_cons_1_3["hashes"][0] = _flip_hex64(bad_cons_1_3["hashes"][0])
    add(
        "d21-fix02-log-jump-bad-consistency-proof-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c4,
            "checkpoint": eco_c["cp4_env"],
            "checkpoint_txid": eco_c["cp4_tx"],
            "expect_closure_written": False,
            "head_consistency_proof": bad_cons_1_3,
            "head_inclusion_proof": inc_2_in_4,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-forg"), "log_heads": {eco_c["log_id"]: lh_cp2}},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-02: Tampered off-chain head_consistency_proof MUST refuse non-closing CHAIN_FRAME_INVALID with 0 closures (blocks third-party DoS closing honest log).",
    )
    # 2c-ii. Operator-signed consecutive seq+1 with equivocated checkpoints_root -> durable LOG_COMPROMISED!
    ch_c3_eq = copy.deepcopy(eco_c["chain_at_cp3"])
    cp3_eq_p = {**eco_c["cp3_env"]["payload"], "checkpoints_root": _flip_hex64(eco_c["cp3_env"]["payload"]["checkpoints_root"])}
    cp3_eq_env = sl.sign_envelope(cp3_eq_p, [eco_c["iss_role"]["sk"]])
    ch_c3_eq["txs"][eco_c["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_eq_env)).hex()
    add(
        "d21-fix02-log-seq-plus1-equivocated-checkpoints-root-compromised",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c3_eq,
            "checkpoint": cp3_eq_env,
            "checkpoint_txid": eco_c["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-eq-j"), "log_heads": {eco_c["log_id"]: lh_cp2}},
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "D21-FIX-02: Operator-signed consecutive seq+1 whose checkpoints_root diverges from tracked peaks MUST refuse LOG_COMPROMISED.",
    )
    # 2d. seq+1 (seq=4 -> seq=5, prev_sz=3 is non-power-of-2!) when persisted checkpoints_peaks == []: MUST require consistency proof!
    ch_c5 = copy.deepcopy(eco_c["chain_at_cp3"])
    cp4_nt_tx = _h32("d21-c5-cp4")
    cp5_tx = _h32("d21-c5-cp5")
    cp4_nt_p = {
        **eco_c["cp4_env"]["payload"],
        "next_log_policy": eco_c["seal_pol"],
        "next_log_vout": 1,
        "terminal": False,
    }
    cp4_nt_env = sl.sign_envelope(cp4_nt_p, [eco_c["iss_role"]["sk"]])
    cp4_nt_ca = sl.content_addr(cp4_nt_env)
    cp4_nt_oid = sl.object_id(cp4_nt_p)
    cp4_nt_sid = sl.checkpoint_state_id(cp4_nt_p)
    leaves_4 = leaves_3 + [sl.ckpt_leaf(4, cp4_nt_sid)]
    cp5_p = {
        **cp4_nt_p,
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves_4).hex(),
        "prev_checkpoint_id": cp4_nt_sid,
        "prev_log_outpoint": {"txid": cp4_nt_tx, "vout": 1},
        "seq": 5,
        "terminal": True,
    }
    cp5_p.pop("next_log_policy", None)
    cp5_p.pop("next_log_vout", None)
    cp5_env = sl.sign_envelope(cp5_p, [eco_c["iss_role"]["sk"]])
    ch_c5["txs"][eco_c["cp3_tx"]]["outputs"]["1"]["spent_by_txid"] = cp4_nt_tx
    ch_c5["txs"][cp4_nt_tx] = {
        "block_hash": _h32("d21-c5-blk4"), "confirmed_height": 749996,
        "inputs": [rm.make_policy_input(eco_c["cp3_tx"], 1, eco_c["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, cp4_nt_ca).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_c["seal_pol"]), "spent_by_txid": cp5_tx}},
    }
    ch_c5["txs"][cp5_tx] = {
        "block_hash": _h32("d21-c5-blk5"), "confirmed_height": 749998,
        "inputs": [rm.make_policy_input(cp4_nt_tx, 1, eco_c["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp5_env)).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(ch_c5, wire_context=eco_c, materialize_opreturn=False)
    lh_cp4_empty_peaks = {
        **lh_cp2,
        "block_hash": ch_c5["txs"][cp4_nt_tx]["block_hash"],
        "checkpoint_id": cp4_nt_ca,
        "checkpoint_object_id": cp4_nt_oid,
        "checkpoint_state_id": cp4_nt_sid,
        "checkpoint_txid": cp4_nt_tx,
        "checkpoints_peaks": [],
        "checkpoints_root": cp4_nt_p["checkpoints_root"],
        "confirmed_height": 749996,
        "cumulative_entries_count": cp4_nt_p["cumulative_entries_count"],
        "denials_root": cp4_nt_p["denials_root"],
        "max_seq": 4,
        "next_log_outpoint": {"txid": cp4_nt_tx, "vout": 1},
    }
    inc_4_in_5 = sl.rfc9162_inclusion_proof(leaves_4, 3)  # leaf_index = 4 - 1 = 3
    cons_3_in_4 = sl.rfc9162_consistency_proof(leaves_4, 3, 4)  # first=3, second=4
    add(
        "d21-fix02-log-seq-plus1-after-empty-peaks-requires-consistency-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c5,
            "checkpoint": cp5_env,
            "checkpoint_txid": cp5_tx,
            "expect_closure_written": False,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-ep-no"), "log_heads": {eco_c["log_id"]: lh_cp4_empty_peaks}},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-02: seq+1 advance (4->5, non-power-of-2 prev_sz=3) after checkpoints_peaks==[] MUST require consistency proof -> CHAIN_FRAME_INVALID.",
    )
    add(
        "d21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c5,
            "checkpoint": cp5_env,
            "checkpoint_txid": cp5_tx,
            "head_consistency_proof": cons_3_in_4,
            "head_inclusion_proof": inc_4_in_5,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-ep-ok"), "log_heads": {eco_c["log_id"]: lh_cp4_empty_peaks}},
        },
        "ADMIT",
        None,
        "D21-FIX-02: seq+1 advance (4->5, prev_sz=3) after checkpoints_peaks==[] with valid head_inclusion_proof + head_consistency_proof ADMITS.",
    )
    # 2e. Reorg catch-up jump with reorg_prev_consistency_proof -> ADMIT!
    lh_cp2_reorg = {**lh_cp2, "block_hash": _h32("d21-orphaned-cp2-blk")}
    add(
        "d21-fix02-log-reorg-jump-with-reorg-consistency-proof-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c4,
            "checkpoint": eco_c["cp4_env"],
            "checkpoint_txid": eco_c["cp4_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-rg"), "log_heads": {eco_c["log_id"]: lh_cp2_reorg}},
            "reorg_prev_checkpoint": eco_c["cp2_env"],
            "reorg_prev_checkpoint_txid": eco_c["cp2_tx"],
            "reorg_prev_checkpoints_proof": inc_2_in_4,
            "reorg_prev_consistency_proof": cons_1_in_3,
        },
        "ADMIT",
        None,
        "D21-FIX-02: Reorg catch-up jump seq=2 -> seq=4 with reorg_prev_checkpoints_proof + reorg_prev_consistency_proof ADMITS.",
    )

    # =========================================================================
    # SECTION 3: D21-FIX-03..07 — Mode 4 Dead Zone, Multi-Hop TEA, Mode 3 Guard & Delta
    # =========================================================================
    # 3a. D21-FIX-03: Schema-valid cp_next_raw_hex with forged signature convicts (ADMIT), while lawful successor refuses CHAIN_FRAME_INVALID!
    eco_m4 = bd11._build_log_ecosystem("d21-m4", with_4_checkpoints=False)
    ch_m4_forged = copy.deepcopy(eco_m4["chain_at_cp2"])
    cp2_forged_env = _corrupt_first_sig(eco_m4["cp2_env"])
    cp2_forged_raw = sl.jcs_encode(cp2_forged_env)
    ch_m4_forged["txs"][eco_m4["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.sha256(cp2_forged_raw).hex()).hex()
    add(
        "d21-fix03-mode4-schema-valid-forged-sig-convicts-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_m4_forged,
            "fraud": {
                "cp_next_raw_hex": cp2_forged_raw.hex(),
                "cp_next_txid": eco_m4["cp2_tx"],
                "cp_prev": eco_m4["cp1_env"],
                "cp_prev_txid": eco_m4["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"],
                "log_id": eco_m4["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d21-m4-f-j")},
        },
        "ADMIT",
        None,
        "D21-FIX-03: Mode 4 cp_next_raw_hex carrying schema-valid checkpoint with forged BIP-340 signature MUST convict (ADMIT fraud).",
    )
    cp2_lawful_raw = sl.jcs_encode(eco_m4["cp2_env"])
    add(
        "d21-fix03-mode4-schema-valid-lawful-successor-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": eco_m4["chain_at_cp2"],
            "expect_zero_closures": True,
            "fraud": {
                "cp_next_raw_hex": cp2_lawful_raw.hex(),
                "cp_next_txid": eco_m4["cp2_tx"],
                "cp_prev": eco_m4["cp1_env"],
                "cp_prev_txid": eco_m4["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"],
                "log_id": eco_m4["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d21-m4-ok-j")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-03: Mode 4 cp_next_raw_hex carrying a 100% lawful successor checkpoint MUST refuse CHAIN_FRAME_INVALID with 0 closures.",
    )

    # 3b. D21-FIX-04: Multi-hop L0 -> L1 -> L2 with TEA on L1 (root_log_id == L0) + 0x0b(log_seal, log_id=L0) freezes L2!
    ho3 = bd14._mk_handover_log_chain("d21-mh")
    ch_mh = copy.deepcopy(ho3["chain"])
    rm.normalize_chain_fixture(ch_mh, wire_context=ho3["eco0"], materialize_opreturn=False)
    tea_l1_mh = {
        "checkpoint_state_id": sl.checkpoint_state_id(ho3["l1_cp1_env"]["payload"]),
        "checkpoint_txid": ho3["l1_cp1_tx"],
        "checkpoints_root": ho3["l1_cp1_env"]["payload"]["checkpoints_root"],
        "denials_root": ho3["l1_cp1_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ho3["l1_cp1_env"]["payload"]["genesis_seal_outpoint"],
        "handover_next_policy": ho3["eco0"]["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": ho3["eco0"]["iss_name"],
        "issuer_registration": ho3["eco0"]["iss_reg"],
        "log_id": ho3["l1_lid"],
        "log_root_height": int(ch_mh["txs"][ho3["eco0"]["cp1_tx"]]["confirmed_height"]),
        "predecessor_log_id": ho3["eco0"]["log_id"],
        "predecessor_terminal_denials_root": ho3["l1_cp1_env"]["payload"]["predecessor_terminal_denials_root"],
        "root_log_id": ho3["eco0"]["log_id"],
        "seq": 1,
        "terminal": True,
    }
    # Add 0x0b(role="log_seal", log_id=L0, h_c=749990) on issuer's name -> MUST freeze L2 (confirmed at 750000) via root_log_id == L0!
    ch_mh_0b = copy.deepcopy(ch_mh)
    mh_iss_us = ch_mh_0b["names"][ho3["eco0"]["iss_name"]]["updates"]
    mh_prev_u = mh_iss_us[-1]
    brk_l0 = {
        "genesis": GENESIS_MAIN, "h_c": 749990,
        "issuer": {"name": ho3["eco0"]["iss_name"], "registration": ho3["eco0"]["iss_reg"]},
        "log_id": ho3["eco0"]["log_id"], "name_input": {"txid": mh_prev_u["txid"], "vout": mh_prev_u["vout"]},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    tx_0b_l0 = _h32("d21-mh-0b-l0")
    op_0b_l0 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_l0).hex(), h_c=749990).hex()
    mh_iss_us.append({
        "confirmed_height": 750002, "op": "NAME_UPDATE", "opreturn_hex": op_0b_l0,
        "output_script_hex": mh_prev_u["output_script_hex"], "owner_policy": mh_prev_u["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": mh_prev_u["txid"], "vout": mh_prev_u["vout"], "witness_policy": mh_prev_u["owner_policy"]},
        "txid": tx_0b_l0, "vout": 0,
    })
    add(
        "d21-fix04-multihop-tea-l0-0x0b-log-seal-freezes-l2-refuse",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_mh_0b,
            "checkpoint": ho3["l2_cp2_env"],
            "checkpoint_txid": ho3["l2_cp2_tx"],
            "trusted_epoch_anchor": tea_l1_mh,
        },
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "D21-FIX-04: Multi-hop L0->L1->L2 with TEA on L1 (root_log_id=L0) MUST propagate 0x0b(log_seal, log_id=L0) freeze to L2 -> CRED_ISSUER_CLOSED.",
    )
    # TEA configured on L0 with wrong checkpoint_txid (walk reaches genesis without encountering TEA!) -> CHAIN_FRAME_INVALID!
    tea_skip = {
        "checkpoint_state_id": _h32("d21-tea-skip-sid"),
        "checkpoint_txid": _h32("d21-tea-skip-tx"),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": eco_m4["gen_op"],
        "issuer_name": eco_m4["iss_name"],
        "issuer_registration": eco_m4["iss_reg"],
        "log_id": eco_m4["log_id"],
        "log_root_height": int(eco_m4["chain_at_cp2"]["txs"][eco_m4["cp1_tx"]]["confirmed_height"]),
        "next_log_policy": eco_m4["seal_pol"],
        "next_log_vout": 1,
        "root_log_id": eco_m4["log_id"],
        "seq": 1,
        "terminal": False,
    }
    add(
        "d21-fix04-tea-walk-must-encounter-anchor-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco_m4["chain_at_cp2"],
            "checkpoint": eco_m4["cp2_env"],
            "checkpoint_txid": eco_m4["cp2_tx"],
            "trusted_epoch_anchor": tea_skip,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-04: Configured TrustedEpochAnchor for log_id MUST be encountered during UTXO walk (never silently bypassed to genesis).",
    )

    # 3c. D21-FIX-05: Mode 3 post-h_b back-dated 0x0b(role) MUST NOT convict honest log (CHAIN_FRAME_INVALID, 0 closures),
    #     whereas pre-h_b 0x0b(role) (confirmed <= h_b) DOES convict (ADMIT)!
    eco_m3 = bd11._build_log_ecosystem("d21-m3", with_4_checkpoints=True)
    # Build cp3 -> cp4 where cp3 has rev1 (seq 1) and cp4 has valid reinst2 (seq 2, signed by iss_role)
    # Case A: issuer publishes back-dated 0x0b(role="notary", h_c=749990) AFTER cp4 (at confirmed_height=749999 > h_b=749998)!
    def _mk_m3_0b_chain(confirm_h_0b: int, tag_0b: str) -> dict[str, Any]:
        ch_x = copy.deepcopy(eco_m3["chain"])
        us_x = ch_x["names"][eco_m3["iss_name"]]["updates"]
        pu_x = us_x[-1]
        brk_r = {
            "compromised_policy": eco_m3["iss_role_pin"]["role_policy"],
            "genesis": GENESIS_MAIN, "h_c": 749990,
            "issuer": {"name": eco_m3["iss_name"], "registration": eco_m3["iss_reg"]},
            "name_input": {"txid": pu_x["txid"], "vout": pu_x["vout"]},
            "role": "notary", "type": "seallink-credential-break/1",
        }
        tx_b = _h32(f"d21-m3-0b-{tag_0b}")
        us_x.append({
            "confirmed_height": confirm_h_0b, "op": "NAME_UPDATE",
            "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_r).hex(), h_c=749990).hex(),
            "output_script_hex": pu_x["output_script_hex"], "owner_policy": pu_x["owner_policy"],
            "prev_input": {"sighash_bytes": [1], "txid": pu_x["txid"], "vout": pu_x["vout"], "witness_policy": pu_x["owner_policy"]},
            "txid": tx_b, "vout": 0,
        })
        return ch_x

    fraud_m3_0b = {
        "cp_a": eco_m3["cp3_env"], "cp_a_txid": eco_m3["cp3_tx"],
        "cp_b": eco_m3["cp4_env"], "cp_b_txid": eco_m3["cp4_tx"],
        "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_m3["gen_op"], "log_id": eco_m3["log_id"],
        "network": "main", "rec_a": eco_m3["rev1_env"], "rec_b": eco_m3["reinst2_env"],
        "rec_b_inclusion": {"batch_proof": eco_m3["b4_proof"], "checkpoint": eco_m3["cp4_env"], "checkpoint_txid": eco_m3["cp4_tx"]},
        "role": "notary",
        "smt_proof_a": sl.smt_prove(eco_m3["kv3"], eco_m3["denial_key"]),
        "smt_proof_b": sl.smt_prove(eco_m3["kv4"], eco_m3["denial_key"]),
        "type": "seallink-log-fraud/1",
    }
    add(
        "d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse",
        ["SL-CONT-009", "SL-CONT-013"],
        "log_fraud",
        {
            "chain": _mk_m3_0b_chain(749999, "post"),
            "expect_zero_closures": True,
            "fraud": fraud_m3_0b,
            "journal": {"journal_id": _h32("d21-m3-post-j")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-05: Back-dated 0x0b(role) confirmed at 749999 > h_b (749998) MUST NOT convict Mode 3 -> CHAIN_FRAME_INVALID (0 closures).",
    )
    add(
        "d21-fix05-mode3-pre-hb-0x0b-convicting-admit",
        ["SL-CONT-009", "SL-CONT-013"],
        "log_fraud",
        {
            "chain": _mk_m3_0b_chain(749995, "pre"),
            "fraud": fraud_m3_0b,
            "journal": {"journal_id": _h32("d21-m3-pre-j")},
        },
        "ADMIT",
        None,
        "D21-FIX-05: 0x0b(role) confirmed at 749995 <= h_b (749998) with h_c <= h_b DOES convict Mode 3 -> ADMIT fraud.",
    )

    # 3d. D21-FIX-06: Mode 3 cross-handover L0 -> L1 -> L2 exact delta (valid -> CHAIN_FRAME_INVALID) vs delta+1 (fraud -> ADMIT)
    # In ho3: cp_a = L0.cp3 (tail_seq=3, seq=3), L1 (tail_seq=1), cp_b = L2.cp2 (seq=2) -> delta = (3-3) + (1-1) + (2-1) = 1!
    ho_d6 = bd14._mk_handover_log_chain("d21-d6")
    eco_d6 = ho_d6["eco0"]
    # Build two L2.cp2 variants: valid reinst (state_seq=2 == 1 + delta, prev_record_id == rev1_ca) vs jump reinst (state_seq=3 == 1 + delta + 1)!
    def _mk_d6_case(state_seq_b: int, prev_rec_id: str, tag_s: str) -> tuple[dict[str, Any], dict[str, Any]]:
        rb_p = {
            "denial_key": eco_d6["denial_key"], "genesis": GENESIS_MAIN, "issued_at": 1795220000,
            "issuer": eco_d6["iss_role_pin"], "log_id": ho_d6["l2_lid"], "network": "main",
            "prev_record_id": prev_rec_id, "reason_code": f"d6-{tag_s}", "role": "notary",
            "state_seq": state_seq_b, "type": "seallink-log-reinstatement/1",
        }
        rb_env = sl.sign_envelope(rb_p, [eco_d6["iss_role"]["sk"]])
        rb_ca = sl.content_addr(rb_env)
        rb_ed = sl.log_entry_digest(0x03, rb_ca)
        br_r, br_pfs = sl.build_merkle_tree([rb_ed])
        kv_b = {eco_d6["denial_key"]: rb_ca}
        l2_cp1_sid = sl.checkpoint_state_id(ho_d6["l2_cp1_env"]["payload"])
        cp2_p = {
            **ho_d6["l2_cp2_env"]["payload"], "batch_count": 1, "batch_root": br_r,
            "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l2_cp1_sid)]).hex(),
            "cumulative_entries_count": 1, "denials_root": sl.smt_root(kv_b), "prev_checkpoint_id": l2_cp1_sid,
        }
        cp2_env = sl.sign_envelope(cp2_p, [eco_d6["iss_role"]["sk"]])
        ch_d = copy.deepcopy(ho_d6["chain"])
        ch_d["txs"][ho_d6["l2_cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex()
        fr_d = {
            "cp_a": ho_d6["l0_term_env"], "cp_a_txid": ho_d6["l0_term_tx"],
            "cp_b": cp2_env, "cp_b_txid": ho_d6["l2_cp2_tx"],
            "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": ho_d6["l2_gen_op"], "log_id": ho_d6["l2_lid"],
            "network": "main", "predecessor_chain": ho_d6["pred_chain_for_l2"],
            "predecessor_log_id": ho_d6["l1_lid"], "rec_a": eco_d6["rev1_env"], "rec_b": rb_env,
            "rec_b_inclusion": {"batch_proof": br_pfs[rb_ed], "checkpoint": cp2_env, "checkpoint_txid": ho_d6["l2_cp2_tx"]},
            "role": "notary",
            "smt_proof_a": sl.smt_prove(eco_d6["kv3"], eco_d6["denial_key"]),
            "smt_proof_b": sl.smt_prove(kv_b, eco_d6["denial_key"]),
            "type": "seallink-log-fraud/1",
        }
        return ch_d, fr_d

    ch_d6_ok, fr_d6_ok = _mk_d6_case(2, eco_d6["rev1_ca"], "ok")
    add(
        "d21-fix06-mode3-cross-handover-l0-l1-l2-exact-delta-valid-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_d6_ok, "expect_zero_closures": True, "fraud": fr_d6_ok, "journal": {"journal_id": _h32("d21-d6-ok-j")}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-06: Cross-handover L0->L1->L2 lawful transition (state_seq=2 == 1 + delta=1, matching prev_record_id) MUST refuse CHAIN_FRAME_INVALID.",
    )
    ch_d6_bad, fr_d6_bad = _mk_d6_case(3, _h32("d21-d6-skip"), "bad")
    add(
        "d21-fix06-mode3-cross-handover-l0-l1-l2-delta-plus1-fraud-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_d6_bad, "fraud": fr_d6_bad, "journal": {"journal_id": _h32("d21-d6-bad-j")}},
        "ADMIT",
        None,
        "D21-FIX-06: Cross-handover L0->L1->L2 transition exceeding delta (state_seq=3 > 1 + delta=1) proves illegal_reversion fraud (ADMIT).",
    )

    # 3e. D21-FIX-07 (M-13): Mode 4b non-terminal checkpoint at seq == 4096 convicts (ADMIT)!
    eco_4096 = bd11._build_log_ecosystem("d21-4096", with_4_checkpoints=True)
    ch_4096 = copy.deepcopy(eco_4096["chain_at_cp3"])
    cp4095_p = {**eco_4096["cp2_env"]["payload"], "seq": 4095, "terminal": False}
    cp4095_env = sl.sign_envelope(cp4095_p, [eco_4096["iss_role"]["sk"]])
    cp4095_sid = sl.checkpoint_state_id(cp4095_p)
    cp4096_p = {
        **eco_4096["cp3_env"]["payload"],
        "prev_checkpoint_id": cp4095_sid,
        "seq": 4096,
        "terminal": False,  # ILLEGAL! seq == 4096 MUST have terminal: true!
    }
    cp4096_env = sl.sign_envelope(cp4096_p, [eco_4096["iss_role"]["sk"]])
    ch_4096["txs"][eco_4096["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4095_env)).hex()
    ch_4096["txs"][eco_4096["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4096_env)).hex()
    tea_4095 = {
        "checkpoint_state_id": cp4095_sid,
        "checkpoint_txid": eco_4096["cp2_tx"],
        "checkpoints_root": cp4095_p["checkpoints_root"],
        "denials_root": cp4095_p["denials_root"],
        "genesis_seal_outpoint": eco_4096["gen_op"],
        "issuer_name": eco_4096["iss_name"],
        "issuer_registration": eco_4096["iss_reg"],
        "log_id": eco_4096["log_id"],
        "log_root_height": int(ch_4096["txs"][eco_4096["cp1_tx"]]["confirmed_height"]),
        "next_log_policy": eco_4096["seal_pol"],
        "next_log_vout": 1,
        "root_log_id": eco_4096["log_id"],
        "seq": 4095,
        "terminal": False,
    }
    add(
        "d21-fix07-mode4b-non-terminal-seq4096-convicts-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_4096,
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(cp4096_env).hex(),
                "cp_next_txid": eco_4096["cp3_tx"],
                "cp_prev": cp4095_env,
                "cp_prev_txid": eco_4096["cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_4096["gen_op"],
                "log_id": eco_4096["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d21-4096-j")},
            "trusted_epoch_anchor": tea_4095,
        },
        "ADMIT",
        None,
        "D21-FIX-07 (M-13): Mode 4b non-terminal checkpoint at seq == 4096 MUST convict via invalid_checkpoint_chain (ADMIT).",
    )

    # =========================================================================
    # SECTION 4: D21-FIX-08..11 — Consensus CNameScript, tip_value_validated, >1 MiB Tier-2
    # =========================================================================
    # 4a. D21-FIX-08: Non-owner-authored Tier-2 update with raw non-UTF-8 bytes (0xe9) is INERT (owner_authored=False, ADMIT!)
    k_no_a, k_no_b = _kp("d21-no-a"), _kp("d21-no-b")
    pol_no_a = {"kind": "key", "pk": k_no_a["comp"]}
    pol_no_b = {"kind": "key", "pk": k_no_b["comp"]}
    # First update (height 1) registered by k_no_a with SIGHASH_NONE (non-owner) or transfer k_no_a -> k_no_b with non-UTF-8 value,
    # followed by valid owner-authored self-update by k_no_b!
    pr_nu_0, hdr_nu_0 = bd11._build_synthetic_spv_proof(
        "d21-utf8-0", pol_no_a, [k_no_a["sk"]], "id/d21-nonutf8", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE",
        prev_block_hash_le=sl.dsha256(hdr_rt0), header_version=(0x0001 << 16) | 4,
        block_time=1795220000, new_owner_pol=pol_no_a,
    )
    # Build second tx manually with raw non-UTF-8 value b'{"note":"\xe9"}' transferring pol_no_a -> pol_no_b (non-owner-authored because policy changes!)
    spk_no_b = sl.compile_script_policy(pol_no_b)[0]
    raw_u0_p = sl.parse_raw_tx(bytes.fromhex(pr_nu_0["tx_hex"]))
    nonutf8_val = b'{"note":"\xe9"}'
    u1_spk_bin = sl.encode_name_output("NAME_UPDATE", spk_no_b, name=b"id/d21-nonutf8", value=nonutf8_val)
    u1_vins = [{"prev_txid": raw_u0_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    u1_vouts = [(1_000_000, u1_spk_bin)]
    u1_uns = sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, u1_vins, u1_vouts))
    pk_a_b = bytes.fromhex(k_no_a["comp"])
    sc_a = b"\x76\xa9\x14" + sl.hash160(pk_a_b) + b"\x88\xac"
    sig_u1 = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(u1_uns, 0, sc_a, 1_000_000, 0x01), k_no_a["sk"], high_s=False, sighash_byte=0x01)
    u1_raw = bd11._encode_raw_tx(0x7100, u1_vins, u1_vouts, witnesses=[[sig_u1, pk_a_b]])
    u1_p = sl.parse_raw_tx(u1_raw)
    wroot1, wbr1 = bd11._btc_merkle_root_and_branches([b"\x00" * 32, u1_p["wtxid_le"]])
    cb1_raw = bd11._encode_raw_tx(
        2, [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x03\x02\x00\x00sl"}],
        [(5_000_000_000, b"\x00\x14" + (b"\x55" * 20)), (0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot1 + (b"\x00" * 32)))],
        witnesses=[[b"\x00" * 32]],
    )
    cb1_p = sl.parse_raw_tx(cb1_raw)
    troot1, tbr1 = bd11._btc_merkle_root_and_branches([cb1_p["txid_le"], u1_p["txid_le"]])
    hdr_nu_1 = bd18._mine_rt_hdr(sl.dsha256(hdr_nu_0), troot1, 1795220060, version=(0x0001 << 16) | 4)
    pr_nu_1 = {
        "block_hash": sl.dsha256(hdr_nu_1)[::-1].hex(),
        "block_header_hex": hdr_nu_1.hex(),
        "block_height": 2,
        "coinbase_merkle_branch": tbr1[0],
        "coinbase_tx_hex": cb1_raw.hex(),
        "prevout_tx_hex": pr_nu_0["tx_hex"],
        "tx_hex": u1_raw.hex(),
        "tx_index": 1,
        "txid_branch": tbr1[1],
        "wtxid_branch": wbr1[1],
        "wtxid_coinbase_branch": wbr1[0],
    }
    pr_nu_2, hdr_nu_2 = bd11._build_synthetic_spv_proof(
        "d21-utf8-2", pol_no_b, [k_no_b["sk"]], "id/d21-nonutf8", "{}",
        block_height=3, op_kind="NAME_UPDATE",
        prev_raw_override=u1_raw, prev_block_hash_le=sl.dsha256(hdr_nu_1),
        header_version=(0x0001 << 16) | 4, block_time=1795220120,
    )
    pg_nonutf8 = {
        **bd13._mk_t2_page(
            "id/d21-nonutf8", [pr_nu_0, pr_nu_1, pr_nu_2],
            registration={"txid": raw_u0_p["txid"], "vout": 0},
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_nu_0.hex(), "height": 1}, {"header_hex": hdr_nu_1.hex(), "height": 2}, {"header_hex": hdr_nu_2.hex(), "height": 3}],
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d21-fix08-t2-non-owner-non-utf8-update-inert-admit",
        ["SL-ARTF-005", "SL-IDEN-002"],
        "tier2_name_history",
        {"expect_final_owner_policy": pol_no_b, "expect_owner_authored": [True, False, True], "expected_owner_policy": pol_no_b, "page": pg_nonutf8, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D21-FIX-08: Non-owner-authored Tier-2 transfer carrying raw non-UTF-8 bytes (0xe9) is inert (owner_authored=False), never bricking subsequent owner updates.",
        module="artifact-notarization",
    )

    # 4b. D21-FIX-08 Tier-1 parity: unsupported_script (legacy P2PKH) -> SegWit unknown_unspent_spk resolves deterministically as non-owner-authored!
    ch_u2u = copy.deepcopy(fx0["chain"])
    k_u2u = _kp("d21-u2u-own")
    pol_u2u = {"kind": "key", "pk": k_u2u["comp"]}
    spk_u2u = sl.compile_script_policy(pol_u2u)[0]
    tx_u2u_0, tx_u2u_1 = _h32("d21-u2u-0"), _h32("d21-u2u-1")
    ch_u2u["names"]["id/d21-u2u"] = {
        "registration": {"txid": tx_u2u_0, "vout": 0},
        "updates": [
            {
                "confirmed_height": 748000, "op": "NAME_FIRSTUPDATE",
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", leg_p2pkh, name=b"id/d21-u2u", rand=b"\x09" * 20, value=b"\xe9\xfe").hex(),
                "owner_policy": {"kind": "unsupported_script"},
                "txid": tx_u2u_0, "vout": 0,
            },
            {
                "confirmed_height": 748500, "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_u2u, name=b"id/d21-u2u", value=b"{}").hex(),
                "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_u2u.hex()},
                "prev_input": {"sighash_bytes": [1], "txid": tx_u2u_0, "vout": 0, "witness_policy": {"kind": "unsupported_script"}},
                "txid": tx_u2u_1, "vout": 0,
            },
        ],
    }
    add(
        "d21-fix08-t1-unsupported-prev-to-segwit-unknown-unspent-inert-admit",
        ["SL-IDEN-002"],
        "name_resolve",
        {"chain": ch_u2u, "name": "id/d21-u2u", "require_writer": False},
        "ADMIT",
        None,
        "D21-FIX-08: Tier-1 transition from unsupported_script (legacy P2PKH) to SegWit unknown_unspent_spk classifies deterministically as non-owner-authored (never NAME_HISTORY_UNAVAILABLE).",
    )

    # 4c. D21-FIX-09: Tier-2 tip_value_validated anti-spoofing + empty-tail refusal!
    # Build continuation page whose tip has INVALID name value '{"link":"bad"}' (invalid schema!) with has_more=True and spoofed tip_value_validated=True -> TICKET_PROOF_INVALID!
    pr_bad_tip, hdr_bad_tip = bd11._build_synthetic_spv_proof(
        "d21-tvv-bad", t2_pol, [t2_k["sk"]], "id/d21-tvv", '{"link":"bad"}',
        block_height=1, op_kind="NAME_FIRSTUPDATE",
        prev_block_hash_le=sl.dsha256(hdr_rt0), header_version=(0x0001 << 16) | 4,
        block_time=1795220000, sighash_byte=0x01,  # owner-authored invalid schema on continuation page -> computed tip_value_validated == False!
    )
    bad_tip_txid = sl.parse_raw_tx(bytes.fromhex(pr_bad_tip["tx_hex"]))["txid"]
    bad_tip_reg = {"txid": bad_tip_txid, "vout": 0}
    nc_spoof = {
        "custody_broken": False, "entries_seen": 1, "height": 1, "last_block_hash": pr_bad_tip["block_hash"], "name": "id/d21-tvv", "owner_policy": t2_pol,
        "registration": bad_tip_reg, "registration_height": 1, "h_seg": 1, "last_tx_index": 1,
        "tip_value_validated": True,  # SPOOFED! Tip value is invalid schema '{"link":"bad"}' -> computed tip_value_validated is False!
        "txid": bad_tip_txid, "vout": 0, "writer_verified": True,
    }
    pg_spoof = {
        **bd13._mk_t2_page(
            "id/d21-tvv", [pr_bad_tip], registration=bad_tip_reg,
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_bad_tip.hex(), "height": 1}],
            has_more=True, next_cursor=nc_spoof,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d21-fix09-t2-spoofed-tip-value-validated-true-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_spoof, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-09: Server spoofing next_cursor.tip_value_validated=True on an invalid tip name value MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # Empty terminal page (has_more=False, updates=[]) with expected_cursor.tip_value_validated=False -> TICKET_PROOF_INVALID (D22-FIX-07 / FORK #4 Option A)!
    hdr_tvv_2 = bd18._mine_rt_hdr(sl.dsha256(hdr_bad_tip), b"\x00" * 32, 1795220060, version=(0x0001 << 16) | 4)
    cur_tvv_false = {**nc_spoof, "tip_value_validated": False, "writer_verified": True}
    pg_empty_tail = {
        **bd13._mk_t2_page(
            "id/d21-tvv", [], registration=bad_tip_reg,
            headers=[{"header_hex": hdr_tvv_2.hex(), "height": 2}],
            cursor_height=1, cursor_txid=bad_tip_txid, cursor_vout=0, cursor_owner_policy=t2_pol,
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d21-fix09-t2-empty-tail-unvalidated-tip-refuse",
        ["SL-ARTF-005", "SL-IDEN-002"],
        "tier2_name_history",
        {"expected_cursor": cur_tvv_false, "expected_owner_policy": t2_pol, "page": pg_empty_tail, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-09 / D22-FIX-07 (FORK #4 Option A): Empty terminal Tier-2 page with expected_cursor.tip_value_validated=False MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 4d. D21-FIX-10 & D21-FIX-11: Valid > 1 MiB (~1.06 MiB) Tier-2 page with > 401 KB coinbase_tx_hex honors 4 MiB wire cap -> ADMIT!
    big_cb_pad = b"\x00" * 530_000  # 530 KB coinbase -> ~1.06 MB hex -> > 1,048,576 B raw JSON!
    pr_big, hdr_big = bd11._build_synthetic_spv_proof(
        "d21-big-t2", t2_pol, [t2_k["sk"]], "id/d21-big-t2", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE",
        prev_block_hash_le=sl.dsha256(hdr_rt0), header_version=(0x0001 << 16) | 4,
        block_time=1795220000,
    )
    # Rebuild coinbase with 530 KB extra OP_RETURN padding output (still valid SegWit coinbase!) and re-mine regtest header
    big_tx_p = sl.parse_raw_tx(bytes.fromhex(pr_big["tx_hex"]))
    wroot_b, wbr_b = bd11._btc_merkle_root_and_branches([b"\x00" * 32, big_tx_p["wtxid_le"]])
    wit_res_b = b"\x00" * 32
    # Pad across 7x 76KB OP_RETURN outputs (each push <= 76KB via OP_PUSHDATA4)
    cb_big_vouts: list[tuple[int, bytes]] = [
        (5_000_000_000, b"\x00\x14" + (b"\x55" * 20)),
        (0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot_b + wit_res_b)),
        (0, b"\x6a\x4e" + struct.pack("<I", len(big_cb_pad)) + big_cb_pad),
    ]
    cb_big_raw = bd11._encode_raw_tx(
        2, [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x03\x01\x00\x00slbig"}],
        cb_big_vouts, witnesses=[[wit_res_b]],
    )
    cb_big_p = sl.parse_raw_tx(cb_big_raw)
    troot_b, tbr_b = bd11._btc_merkle_root_and_branches([cb_big_p["txid_le"], big_tx_p["txid_le"]])
    hdr_big = bd18._mine_rt_hdr(sl.dsha256(hdr_rt0), troot_b, 1795220000, version=(0x0001 << 16) | 4)
    pr_big = {
        "block_hash": sl.dsha256(hdr_big)[::-1].hex(),
        "block_header_hex": hdr_big.hex(),
        "block_height": 1,
        "coinbase_merkle_branch": tbr_b[0],
        "coinbase_tx_hex": cb_big_raw.hex(),
        "prevout_tx_hex": pr_big["prevout_tx_hex"],
        "tx_hex": pr_big["tx_hex"],
        "tx_index": 1,
        "txid_branch": tbr_b[1],
        "wtxid_branch": wbr_b[1],
        "wtxid_coinbase_branch": wbr_b[0],
    }
    pg_big = {
        **bd13._mk_t2_page(
            "id/d21-big-t2", [pr_big],
            registration={"txid": big_tx_p["txid"], "vout": 0},
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_big.hex(), "height": 1}],
        ),
        "genesis": GENESIS_REGTEST,
    }
    assert len(sl.jcs_encode(pg_big)) > 1_048_576, len(sl.jcs_encode(pg_big))
    add(
        "d21-fix10-t2-page-over-1mib-honors-4mib-cap-admit",
        ["SL-ARTF-005", "SL-WIRE-001"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_big, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D21-FIX-10/11: >1 MiB (~1.06 MiB, 530 KB coinbase) seallink-tier2-name-history/1 honors its registered 4 MiB wire ceiling and ADMITS.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 5: D21-FIX-12..16 & D21-FIX-22 — Origin, 0x0c, 0x13, Grants & Guardianship
    # =========================================================================
    # 5a. D21-FIX-12: Unconsented 0x13 pointing at a truncated b2_reg MUST be strictly inert (preserves B_1 -> ADMIT_AUTONOMOUS)!
    rb_u13 = bd11._build_autonomous_origin_rebind_fixture("d21-u13-trunc", h_act=None)
    # Remove T_offer consent input from T_rebind (making 0x13 unconsented!) AND mark B_2 history_truncated=True!
    tx13_u = rb_u13["chain"]["txs"][rb_u13["_t_rebind_txid"]]
    tx13_u["inputs"] = [inp for inp in tx13_u["inputs"] if inp.get("prev_txid") != rb_u13["_t_offer_txid"]]
    rb_u13["chain"]["txs"][rb_u13["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    rb_u13["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    rb_u13["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749400
    add(
        "d21-fix12-unconsented-0x13-truncated-b2-inert-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_u13["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_u13["origin_bundle"], "trusted_origin_issuer_pins": rb_u13["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D21-FIX-12: Unconsented 0x13 pointing at a truncated b2_reg MUST be evaluated as strictly inert BEFORE b2_reg health checks, preserving B_1.",
    )

    # 5b. D21-FIX-13: Unspent self-funded 0x0c B_2 with unknown_unspent_spk MUST NOT abort and silently resurrect B_1!
    of_13u = rm._base_origin_fixture()
    k_b2_13 = _kp("d21-13-b2")
    pol_b2_13 = {"kind": "key", "pk": k_b2_13["comp"]}
    spk_b2_13 = sl.compile_script_policy(pol_b2_13)[0]
    b2_reg_13 = {"txid": _h32("d21-13-b2-reg"), "vout": 0}
    rs_13 = of_13u["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    cand_13 = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/d21-13-b2", "network": "main",
        "next_recovery_policy": rs_13["script_policy"], "next_recovery_vout": 0,
        "origin_id": of_13u["_origin_id"], "owner_policy": pol_b2_13, "registration": b2_reg_13,
        "seq": 2, "supersedes_binding_id": sl.object_id(of_13u["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rtx_13 = _h32("d21-13-rtx")
    of_13u["chain"]["txs"][rs_13["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_13
    of_13u["chain"]["txs"][rtx_13] = {
        "confirmed_height": 749500, "inputs": [rm.make_policy_input(rs_13["txid"], rs_13["vout"], rs_13["script_policy"])],
        "opreturn_hex": rm.encode_0c(cand_13).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rs_13["script_policy"])}},
    }
    of_13u["origin_bundle"]["recovery_bindings"] = [cand_13]
    # Unspent self-funded NAME_FIRSTUPDATE with matching P2WPKH unknown_unspent_spk + role key (cannot prove disjointness without owner_policy -> ORIGIN_STATUS_INCOMPLETE, NEVER resurrecting B_1!)
    of_13u["chain"]["names"]["id/d21-13-b2"] = {
        "registration": b2_reg_13,
        "updates": [{
            "confirmed_height": 749490, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_b2_13, name=b"id/d21-13-b2", rand=b"\x0b" * 20, value=sl.jcs_encode({"link": {"grant": _kp("d21-13-gr")["xonly"], "origin": of_13u["_origin_id"]}})).hex(),
            "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_b2_13.hex()},
            "txid": b2_reg_13["txid"], "vout": 0,
        }],
    }
    add(
        "d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": of_13u["chain"], "origin_bundle": of_13u["origin_bundle"], "trusted_origin_issuer_pins": of_13u["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-13: Unspent self-funded 0x0c target B_2 with unknown_unspent_spk and role key MUST fail closed ORIGIN_STATUS_INCOMPLETE (never aborting and resurrecting B_1).",
    )
    # Companion: unspent self-funded 0x0c target B_2 with valid SegWit unknown_unspent_spk and link.origin-only value promotes B_2 (never silently resurrecting B_1!)
    of_13u_ok = copy.deepcopy(of_13u)
    of_13u_ok["chain"]["names"]["id/d21-13-b2"]["updates"][0]["output_script_hex"] = sl.encode_name_output(
        "NAME_FIRSTUPDATE", spk_b2_13, name=b"id/d21-13-b2", rand=b"\x0b" * 20, value=sl.jcs_encode({"link": {"origin": of_13u["_origin_id"]}})
    ).hex()
    add(
        "d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": of_13u_ok["chain"], "expect_active_name": "id/d21-13-b2", "origin_bundle": of_13u_ok["origin_bundle"], "trusted_origin_issuer_pins": of_13u_ok["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D21-FIX-13: Unspent self-funded 0x0c target B_2 with valid SegWit unknown_unspent_spk and link.origin value promotes B_2 instead of aborting to B_1.",
    )

    # 5c. D21-FIX-14: Grant issued on unactivated 0x13 B_2 (awaiting_activation) MUST fail origin gate -> ORIGIN_BINDING_INVALID!
    rb_aw_g = bd11._build_autonomous_origin_rebind_fixture("d21-aw-grant", h_act=None)
    # Put link.grant on B_2? No, B_2 has only T_offer at 749500 (no Step 3 activation yet!), but add a non-origin update with link.grant on B_2
    # so issuer role resolves, while origin_status says awaiting_activation=True -> MUST refuse ORIGIN_BINDING_INVALID!
    b2_us_aw = rb_aw_g["chain"]["names"]["id/alice-v2"]["updates"]
    b2_last_aw = b2_us_aw[-1]
    u_b2_gr_tx = _h32("d21-aw-b2-gr")
    b2_us_aw.append({
        "confirmed_height": 749760, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(rb_aw_g["_b2_pol"])), name=b"id/alice-v2", value=sl.jcs_encode({"link": {"grant": rb_aw_g["_b2_gr"]["xonly"]}})).hex(),
        "owner_policy": rb_aw_g["_b2_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": b2_last_aw["txid"], "vout": b2_last_aw["vout"], "witness_policy": rb_aw_g["_b2_pol"]},
        "txid": u_b2_gr_tx, "vout": 0,
    })
    g_aw_seal_k = _kp("d21-aw-gseal")
    g_aw_seal_pol = {"kind": "key", "pk": g_aw_seal_k["comp"]}
    g_aw_seal_tx = _h32("d21-aw-gseal-tx")
    g_aw_iss_tx = _h32("d21-aw-giss-tx")
    aw_rec_blk = rb_aw_g["chain"]["tip_hash"]
    g_aw_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/alice-v2:work"}],
        "executor": fx0["invocation"]["payload"]["executor"],
        "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice-v2", "owner_policy": rb_aw_g["_b2_pol"], "registration": rb_aw_g["_b2"]["registration"], "role_policy": {"m": 1, "pks": [rb_aw_g["_b2_gr"]["xonly"]]}},
        "network": "main",
        "not_after_height": 760000, "not_before_height": 749000,
        "recent_block": aw_rec_blk,
        "recipient": {"key": fx0["_keys"]["agent_req"]["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": g_aw_seal_pol, "txid": g_aw_seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g_aw_env = sl.sign_envelope(g_aw_p, [rb_aw_g["_b2_gr"]["sk"]])
    g_aw_id = sl.object_id(g_aw_p)
    rb_aw_g["chain"]["txs"][g_aw_seal_tx] = {"confirmed_height": 749765, "outputs": {"0": {"script_pubkey_hex": _spk_hex(g_aw_seal_pol)}, "1": {"script_pubkey_hex": _spk_hex(rb_aw_g["_b2_pol"]), "spent_by_txid": g_aw_iss_tx}}}
    rb_aw_g["chain"]["txs"][g_aw_iss_tx] = {
        "confirmed_height": 749770,
        "inputs": [rm.make_policy_input(g_aw_seal_tx, 1, rb_aw_g["_b2_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_aw_env), "grant_id": g_aw_id, "type": "seallink-issuance/1"}).hex()).hex(),
        "outputs": {},
    }
    inv_aw = sl.sign_envelope({
        "action": "mail/read", "arguments": {"folder": "Inbox", "message_id": "m1"},
        "executor": fx0["invocation"]["payload"]["executor"], "exp": rb_aw_g["chain"]["now"] + 600,
        "genesis": GENESIS_MAIN, "iat": rb_aw_g["chain"]["now"] - 10, "network": "main",
        "nonce": _h32("d21-aw-inv-n"), "proof_path": [{"grant_id": g_aw_id, "issuance_txid": g_aw_iss_tx}],
        "target": "mailbox:id/alice-v2:work", "type": "seallink-invocation/1",
    }, [fx0["_keys"]["agent_req"]["sk"]])
    ecfg_aw = copy.deepcopy(fx0["executor_cfg"])
    ecfg_aw["mailbox_bindings"] = {"mailbox:id/alice-v2:work": {"name": "id/alice-v2", "owner_policy": rb_aw_g["_b2_pol"], "registration": rb_aw_g["_b2"]["registration"]}}
    add(
        "d21-fix14-awaiting-activation-b2-grant-origin-gate-refuse",
        ["SL-ORIG-017", "SL-GRNT-003"],
        "invocation",
        {
            "bundle": {"grants": [g_aw_env], "origin_bundle": rb_aw_g["origin_bundle"]},
            "chain": rb_aw_g["chain"],
            "executor_cfg": ecfg_aw,
            "invocation": inv_aw,
            "journal": {"journal_id": _h32("d21-aw-j")},
            "trusted_origin_issuer_pins": rb_aw_g["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "D21-FIX-14: Grant issued under an unactivated 0x13 target B_2 (awaiting_activation) MUST fail origin gate -> ORIGIN_BINDING_INVALID.",
    )

    # 5d. D21-FIX-15: Withheld majority opening on State-3/4 0x10 MUST fail closed ORIGIN_STATUS_INCOMPLETE!
    of_wmo = rm._base_origin_fixture()
    k_wmo_rec = {"kind": "key", "pk": _kp("d21-wmo-rec")["comp"]}
    rs_wmo = of_wmo["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2_wmo = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/d21-wmo-b2", "network": "main",
        "next_recovery_policy": rs_wmo["script_policy"], "next_recovery_vout": 0,
        "origin_id": of_wmo["_origin_id"], "owner_policy": k_wmo_rec, "registration": {"txid": _h32("d21-wmo-reg"), "vout": 0},
        "seq": 2, "supersedes_binding_id": sl.object_id(of_wmo["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rtx_wmo = _h32("d21-wmo-rtx")
    of_wmo["chain"]["txs"][rs_wmo["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_wmo
    of_wmo["chain"]["txs"][rtx_wmo] = {
        "confirmed_height": 749500, "inputs": [rm.make_policy_input(rs_wmo["txid"], rs_wmo["vout"], rs_wmo["script_policy"])],
        "opreturn_hex": rm.encode_0c(b2_wmo).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rs_wmo["script_policy"])}},
    }
    of_wmo["chain"]["names"]["id/d21-wmo-b2"] = sv.make_name_history("id/d21-wmo-b2", b2_wmo["registration"], k_wmo_rec, {"link": {"origin": of_wmo["_origin_id"]}}, first_height=749490, update_height=749495)
    of_wmo["origin_bundle"]["recovery_bindings"] = [b2_wmo]
    # Add 0x10 cancel on B_1 while WITHHOLDING opened_majority_unix / majority_salt_hex!
    u_leo_wmo = of_wmo["chain"]["names"]["id/child-leo"]["updates"]
    u_leo_prev = u_leo_wmo[-1]
    u_leo_wmo.append({
        "confirmed_height": 749510, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(b2_wmo)).hex(),
        "output_script_hex": u_leo_prev["output_script_hex"], "owner_policy": u_leo_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_leo_prev["txid"], "vout": u_leo_prev["vout"], "witness_policy": u_leo_prev["owner_policy"]},
        "txid": _h32("d21-wmo-0x10"), "vout": 0,
    })
    of_wmo["origin_bundle"].pop("opened_majority_unix", None)
    of_wmo["origin_bundle"].pop("majority_salt_hex", None)
    add(
        "d21-fix15-withheld-majority-opening-0x10-incomplete-refuse",
        ["SL-ORIG-014"],
        "origin_status",
        {"chain": of_wmo["chain"], "origin_bundle": of_wmo["origin_bundle"], "trusted_origin_issuer_pins": of_wmo["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-15: Withholding majority_commitment opening when evaluating 0x10 cancellation MUST fail closed ORIGIN_STATUS_INCOMPLETE.",
    )

    # 5e. D21-FIX-16: single_use + delegate schema ban -> WIRE_MEMBER!
    fx_del_su = rm._delegation_fx()
    p_dsu = copy.deepcopy(fx_del_su["bundle"]["grants"][0]["payload"])
    p_dsu["revocation"] = {
        "construction": "W", "kind": "single_use", "mode": "seal",
        "seal": {"script_policy": {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": _kp("d21-dsu-g")["comp"], "issuer": _kp("d21-dsu-i")["comp"]}}, "txid": _h32("d21-dsu-tx"), "vout": 0},
    }
    add(
        "d21-fix16-grant-single-use-with-delegate-wire-member",
        ["SL-GRNT-006"],
        "raw_wire",
        {"object": sl.sign_envelope(p_dsu, [fx_del_su["_keys"]["alice_gr"]["sk"]])},
        "REFUSE",
        "WIRE_MEMBER",
        "D21-FIX-16: Grant combining revocation.kind=='single_use' with delegate MUST be rejected by grant.schema.json -> WIRE_MEMBER.",
    )

    # 5f. D21-FIX-22: Guardianship challenger_pk == disposer_pk -> ORIGIN_UNVERIFIED (M-17) & missing slot vacant_utxo -> ORIGIN_STATUS_INCOMPLETE
    of_cd = rm._base_origin_fixture()
    o_cd_p = copy.deepcopy(of_cd["origin_bundle"]["origin"]["payload"])
    o_cd_p["guardian_policy"]["challenger_pk"] = o_cd_p["guardian_policy"]["disposer_pk"]
    o_cd_env = sl.sign_envelope(o_cd_p, [of_cd["_keys"]["reg_cred"]["sk"]])
    oid_cd = sl.object_id(o_cd_p)
    of_cd["origin_bundle"]["origin"] = o_cd_env
    of_cd["chain"]["txs"][of_cd["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(o_cd_env)).hex()
    of_cd["origin_bundle"]["name_binding"]["origin_id"] = oid_cd
    of_cd["chain"]["txs"][of_cd["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_cd["origin_bundle"]["name_binding"]).hex()
    add(
        "d21-fix22-guardianship-challenger-disposer-overlap-origin-unverified",
        ["SL-ORIG-005"],
        "origin_status",
        {"chain": of_cd["chain"], "origin_bundle": of_cd["origin_bundle"], "trusted_origin_issuer_pins": of_cd["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "D21-FIX-22 (M-17): Origin with guardian_policy.challenger_pk == disposer_pk MUST refuse ORIGIN_UNVERIFIED.",
    )
    of_vmiss = rm._base_origin_fixture()
    s2_vac_tx = of_vmiss["origin_bundle"]["origin"]["payload"]["guardian_policy"]["slots"][1]["vacant_utxo"]["txid"]
    of_vmiss["chain"]["txs"].pop(s2_vac_tx, None)
    add(
        "d21-fix22-guardianship-missing-vacant-utxo-incomplete-refuse",
        ["SL-ORIG-005"],
        "origin_status",
        {"chain": of_vmiss["chain"], "origin_bundle": of_vmiss["origin_bundle"], "trusted_origin_issuer_pins": of_vmiss["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-22: Missing/unconfirmed slot vacant_utxo in ChainView MUST fail closed ORIGIN_STATUS_INCOMPLETE (never silenced as contested_burned).",
    )

    # =========================================================================
    # SECTION 6: D21-FIX-19 / 23 / 24 / 25 / 26 / 31 — Commands, Migration, Sessions, Contracts, Gatekeeper, Wire
    # =========================================================================
    # 6a. D21-FIX-19: root-cancel statement (BIP-340 positive ADMIT + device-signed negative DEVICE_UNAUTHORIZED)
    #     + policy-apply missing mandatory paired_statement -> MANIFEST_UNAVAILABLE
    fx_oc = rm._base_invocation_fixture()
    k_oc_dev, k_oc_dseal = _kp("d21-oc-dev"), _kp("d21-oc-dseal")
    oc_dseal_tx = _h32("d21-oc-dseal-tx")
    fx_oc["chain"]["txs"][oc_dseal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_oc_dseal["comp"]})}}}
    oc_dhead, oc_dproofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": k_oc_dev["xonly"], "label": "dev-l2", "owner": "id/alice", "presence": True, "seal": {"script_policy": {"kind": "key", "pk": k_oc_dseal["comp"]}, "txid": oc_dseal_tx, "vout": 0}}],
    )
    oc_man = rm.bind_sets_manifest(fx_oc["chain"], "id/alice", fx_oc["_alice_owner_pol"], fx_oc["_alice_reg"], device_head=oc_dhead, extra_link={"grant": fx_oc["_keys"]["alice_gr"]["xonly"]})
    oc_pin = {"name": "id/alice", "owner_policy": fx_oc["_alice_owner_pol"], "registration": fx_oc["_alice_reg"]}
    st_rc_p = {
        "genesis": GENESIS_MAIN, "issuer": oc_pin, "network": "main",
        "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "root-cancel",
        "subject": {"host_id": "id/station-a", "override_id": _h32("d21-rc-ovr")},
        "type": "seallink-statement/1",
    }
    add(
        "d21-fix19-root-cancel-admit",
        ["SL-IDEN-011"],
        "statement",
        {
            "chain": fx_oc["chain"],
            "local_host_id": "id/station-a",
            "pending_override": {"effective_height": 750908, "host_id": "id/station-a", "override_id": _h32("d21-rc-ovr"), "started_height": 749900},
            "statement": sl.sign_envelope(st_rc_p, [fx_oc["_keys"]["alice_gr"]["sk"]]),
            "trust_root_pin": oc_pin,
        },
        "ADMIT",
        None,
        "D21-FIX-19 / D22-FIX-08: Privileged root-cancel statement signed by owner link.grant key with matching local_host_id and pending_override ADMITS cleanly.",
    )
    add(
        "d21-fix19-root-cancel-device-key-refuse",
        ["SL-IDEN-011"],
        "statement",
        {
            "chain": fx_oc["chain"],
            "device_proof": oc_dproofs[0],
            "local_host_id": "id/station-a",
            "owner_manifest": oc_man,
            "pending_override": {"effective_height": 750908, "host_id": "id/station-a", "override_id": _h32("d21-rc-ovr"), "started_height": 749900},
            "statement": sl.sign_envelope(st_rc_p, [k_oc_dev["sk"]]),
            "trust_root_pin": oc_pin,
        },
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "D21-FIX-19: Privileged root-cancel statement signed by device key MUST refuse DEVICE_UNAUTHORIZED.",
    )
    oc_pa_no_st = sl.sign_envelope(
        {
            "arguments": {"config_sha256": _h32("d21-pa-cfg"), "statement_id": _h32("d21-pa-stid")}, "command": "policy-apply",
            "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main",
            "nonce": _h32("d21-pa-nost-n"), "owner": "id/alice", "target_executor": "id/station-a",
            "type": "seallink-owner-command/1",
        },
        [k_oc_dev["sk"]],
    )
    add(
        "d21-fix19-policy-apply-missing-paired-statement-refuse",
        ["SL-IDEN-011"],
        "owner_command",
        {"chain": fx_oc["chain"], "command": oc_pa_no_st, "device_proof": oc_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d21-pa-nost-j")}, "owner_manifest": oc_man, "trust_root_pin": oc_pin},
        "REFUSE",
        "MANIFEST_UNAVAILABLE",
        "D21-FIX-19: Own-host policy-apply omitting mandatory paired config-section statement MUST refuse MANIFEST_UNAVAILABLE.",
    )

    # 6b. D21-FIX-23: Junk device_proof: {} on root-rotate statement -> DEVICE_UNAUTHORIZED;
    #     Migration watermark keyed by source_name: A -> B -> A succeeds, stale replay on same source refuses!
    st_rr_junk = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN, "issuer": oc_pin, "network": "main",
            "not_after": now0 + 600, "not_before": now0, "seq": 1, "statement_kind": "root-rotate",
            "subject": {"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [_kp("d21-rr-new")["xonly"]]}},
            "type": "seallink-statement/1",
        },
        [k_oc_dev["sk"]],
    )
    add(
        "d21-fix23-statement-junk-device-proof-root-rotate-refuse",
        ["SL-IDEN-011"],
        "statement",
        {"chain": fx_oc["chain"], "device_proof": {}, "owner_manifest": oc_man, "statement": st_rr_junk, "trust_root_pin": oc_pin},
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "D21-FIX-23 (H-8): Presenting junk device_proof={} on privileged root-rotate statement MUST refuse DEVICE_UNAUTHORIZED.",
    )

    # Migration A -> B -> A return + stale replay on same source_name
    fx_mig = rm._base_invocation_fixture()
    src_a_own, src_a_rcpt = _kp("d21-ma-own"), _kp("d21-ma-rcpt")
    src_b_own, src_b_rcpt = _kp("d21-mb-own"), _kp("d21-mb-rcpt")
    src_a_pol, src_b_pol = {"kind": "key", "pk": src_a_own["comp"]}, {"kind": "key", "pk": src_b_own["comp"]}
    src_a_reg, src_b_reg = {"txid": _h32("d21-ma-reg"), "vout": 0}, {"txid": _h32("d21-mb-reg"), "vout": 0}
    man_a = {"network": "main", "owner": "id/host-a", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://a.example.org/sl", "receipt_key": src_a_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_b = {"network": "main", "owner": "id/host-b", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://b.example.org/sl", "receipt_key": src_b_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_a_h, man_b_h = sl.content_addr(man_a), sl.content_addr(man_b)
    fx_mig["chain"]["names"]["id/host-a"] = sv.make_name_history("id/host-a", src_a_reg, src_a_pol, {"m": {"h": man_a_h, "s": 1}, "receipt_key": src_a_rcpt["xonly"]}, first_height=748000, update_height=749000)
    fx_mig["chain"]["names"]["id/host-b"] = sv.make_name_history("id/host-b", src_b_reg, src_b_pol, {"m": {"h": man_b_h, "s": 1}, "receipt_key": src_b_rcpt["xonly"]}, first_height=748000, update_height=749000)
    mig_mans = {**fx_mig["bundle"]["manifests"], man_a_h: man_a, man_b_h: man_b}
    src_a_pin = {"name": "id/host-a", "owner_policy": src_a_pol, "registration": src_a_reg}
    src_b_pin = {"name": "id/host-b", "owner_policy": src_b_pol, "registration": src_b_reg}
    mig_holder_pin = {"name": "id/alice", "owner_policy": fx_mig["_alice_owner_pol"], "registration": fx_mig["_alice_reg"]}

    def _mk_mig_docs(src_pin: dict[str, Any], src_rcpt: dict[str, Any], dst_pin: dict[str, Any], pos: int, tag_m: str) -> tuple[dict[str, Any], dict[str, Any]]:
        mid = _h32(f"d21-mid-{tag_m}")
        inv_m = {"holder_name": "id/alice", "items": [], "label": "work", "migration_id": mid, "service_type": "mail"}
        mig_doc = sl.sign_envelope(
            {
                "dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": mig_holder_pin,
                "inventory_sha256": sl.sha256(sl.jcs_encode(inv_m)).hex(), "issued_at": now0 - 50,
                "journal_commitment": _h32(f"d21-jc-{tag_m}"), "journal_pos": pos, "label": "work",
                "migration_id": mid, "network": "main", "outstanding_exposure": [],
                "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1",
            },
            [src_rcpt["sk"]],
        )
        exp_doc = {"inventory": inv_m, "source_journal_commitment": _h32(f"d21-jc-{tag_m}"), "source_journal_pos": pos}
        return mig_doc, exp_doc

    mig_ab, exp_ab = _mk_mig_docs(src_a_pin, src_a_rcpt, src_b_pin, 10, "ab")
    mig_ba, exp_ba = _mk_mig_docs(src_b_pin, src_b_rcpt, src_a_pin, 2, "ba")  # pos=2 < 10, DIFFERENT source_name id/host-b!
    mig_ab_stale, exp_ab_stale = _mk_mig_docs(src_a_pin, src_a_rcpt, src_b_pin, 10, "ab-stale")  # SAME source_name id/host-a, pos=10 <= 10!
    j_mig_seed = sv.FencedJournal(_h32("d21-mig-seed"), enabled_modules=sv.ALL_OPTIONAL_MODULES, chain_scope=("main", GENESIS_MAIN))
    j_mig_seed.append("migration-applied", {
        "holder_name": "id/alice", "holder_registration": fx_mig["_alice_reg"],
        "inventory_sha256": mig_ab["payload"]["inventory_sha256"], "label": "work",
        "migration_id": mig_ab["payload"]["migration_id"], "recorded_at": now0 - 100, "service_type": "mail",
        "source_journal_pos": 10, "source_name": "id/host-a", "source_registration": src_a_pin["registration"],
    })
    j_mig_init = [{"kind": e["kind"], "body": e["body"]} for e in j_mig_seed.entries]
    add(
        "d21-fix23-migration-return-a-to-b-to-a-admit",
        ["SL-SERV-003"],
        "migration",
        {
            "chain": fx_mig["chain"],
            "export_bundle": exp_ba,
            "journal": {"initial_entries": copy.deepcopy(j_mig_init), "journal_id": _h32("d21-mig-ret-j")},
            "local_executor_pin": src_a_pin,
            "manifests": mig_mans,
            "migration": mig_ba,
            "mode": "stage",
        },
        "ADMIT",
        None,
        "D21-FIX-23 (H-9): Return migration B->A with lower source_journal_pos=2 on distinct source_name 'id/host-b' ADMITS cleanly.",
        module="service-migration",
    )
    add(
        "d21-fix23-migration-stale-replay-same-source-refuse",
        ["SL-SERV-003"],
        "migration",
        {
            "chain": fx_mig["chain"],
            "export_bundle": exp_ab_stale,
            "journal": {"initial_entries": copy.deepcopy(j_mig_init), "journal_id": _h32("d21-mig-rep-j")},
            "local_executor_pin": src_b_pin,
            "manifests": mig_mans,
            "migration": mig_ab_stale,
            "mode": "activate",
        },
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "D21-FIX-23 (H-9): Replaying migration from same source_name 'id/host-a' with source_journal_pos=10 <= watermark 10 MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # 6c. D21-FIX-24: Pre-auth zero journal writes on forged statement with 0x0b;
    #     bearer raw_body digest mismatch -> INVOKE_CONSTRAINT_FAILED;
    #     op="extend" revoked opener_auth_seal checked before grant -> SEAL_SPENT;
    #     rotated token supersession -> SESSION_INVALID!
    ch_pa0b = copy.deepcopy(fx0["chain"])
    u_al_prev = ch_pa0b["names"]["id/alice"]["updates"][-1]
    brk_pa = {
        "compromised_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": 749000,
        "issuer": {"name": "id/alice", "registration": fx0["_alice_reg"]},
        "name_input": {"txid": u_al_prev["txid"], "vout": 0},
        "role": "grant", "type": "seallink-credential-break/1",
    }
    ch_pa0b["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749900, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_pa).hex(), h_c=749000).hex(),
        "output_script_hex": u_al_prev["output_script_hex"], "owner_policy": u_al_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_al_prev["txid"], "vout": 0, "witness_policy": u_al_prev["owner_policy"]},
        "txid": _h32("d21-pa0b-tx"), "vout": 0,
    })
    st_forged = sl.sign_envelope(
        {
            "body_sha256": _h32("d21-pa-body"), "genesis": GENESIS_MAIN, "issuer": oc_pin,
            "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1,
            "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink.profile/bio"},
            "type": "seallink-statement/1",
        },
        [fx0["_keys"]["alice_gr"]["sk"]],
    )
    st_forged = _corrupt_first_sig(st_forged)
    add(
        "d21-fix24-preauth-statement-zero-journal-writes-refuse",
        ["SL-CONT-009"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d21-pa0b-j")},
            "steps": [
                {
                    "chain": ch_pa0b,
                    "expect_closures_delta": 0,
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "preauth-forged-stmt-0b",
                    "statement": st_forged,
                    "want_refusal": "WIRE_SIGNATURE",
                    "want_verdict": "REFUSE",
                }
            ],
        },
        "ADMIT",
        None,
        "D21-FIX-24: Forged statement signature MUST refuse WIRE_SIGNATURE with ZERO journal writes (expect_entries_delta=0, expect_closures_delta=0) even when on-chain 0x0b exists.",
    )

    # Bearer raw_body_hex mismatch -> INVOKE_CONSTRAINT_FAILED
    fx_bs21 = rm._base_invocation_fixture()
    g_bs21_p = copy.deepcopy(fx_bs21["bundle"]["grants"][0]["payload"])
    g_bs21_p.pop("executor_ref", None)
    g_bs21_p["executor"] = fx_bs21["invocation"]["payload"]["executor"]
    g_bs21_p["capabilities"] = [{
        "action": "mail/send",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "seconds:86400"}],
        "target": "mailbox:id/alice:work",
    }]
    g_bs21 = sl.sign_envelope(g_bs21_p, [fx_bs21["_keys"]["alice_gr"]["sk"]])
    gid_bs21 = sl.object_id(g_bs21_p)
    itx_bs21 = fx_bs21["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_bs21["chain"]["txs"][itx_bs21]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_bs21), "grant_id": gid_bs21, "type": "seallink-issuance/1"}).hex()
    ).hex()
    tok_bs21 = _h32("d21-bs-tok")
    j_bs21 = {
        "journal_id": _h32("d21-bs-j"),
        "sessions": {
            sl.sha256(tok_bs21.encode("utf-8")).hex(): {
                "closed": False, "exp": now0 + 600, "grant_id": gid_bs21,
                "proof_path": [{"grant_id": gid_bs21, "issuance_txid": itx_bs21}],
                "quotas": g_bs21_p["capabilities"][0]["quotas"],
                "recorded_at": now0 - 5, "root_recent_height": int(fx_bs21["chain"]["blocks"][g_bs21_p["recent_block"]]),
                "session_id": _h32("d21-bs-sid"), "slot_binding": "slot:d21",
            }
        },
    }
    raw_real = b"hello-real"
    raw_tampered = b"hello-fake"
    add(
        "d21-fix24-bearer-raw-body-digest-mismatch-refuse",
        ["SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(raw_real).hex(), "size_bytes": str(len(raw_real)), "subject": "hi", "to": "bob@example.org"},
            "chain": fx_bs21["chain"],
            "executor_cfg": {**fx_bs21["executor_cfg"], "actions": ["mail/read", "mail/send"]},
            "grant_env": g_bs21,
            "journal": j_bs21,
            "manifests": fx_bs21["bundle"]["manifests"],
            "raw_body_hex": raw_tampered.hex(),
            "slot_binding": "slot:d21",
            "target": "mailbox:id/alice:work",
            "token": tok_bs21,
        },
        "REFUSE",
        "INVOKE_CONSTRAINT_FAILED",
        "D21-FIX-24: Bearer session mail/send with raw_body_bytes whose SHA-256 disagrees with arguments.body_sha256 MUST refuse INVOKE_CONSTRAINT_FAILED.",
        module="bearer-sessions",
    )

    # op="extend" revoked opener_auth_seal checked BEFORE backing grant + rotated token supersession!
    # D22-FIX-17: Enroll a second unspent auth key (k_se_auth2 / se_aseal2_tx) so op="extend" authenticates cleanly at Step 4 and hits Step 5 opener_auth_seal / exp checks (SESSION_INVALID)!
    fx_se = rm._base_invocation_fixture()
    k_se_auth, k_se_aseal = _kp("d21-se-auth"), _kp("d21-se-aseal")
    k_se_auth2, k_se_aseal2 = _kp("d21-se-auth2"), _kp("d21-se-aseal2")
    se_aseal_pol = {"kind": "key", "pk": k_se_aseal["comp"]}
    se_aseal2_pol = {"kind": "key", "pk": k_se_aseal2["comp"]}
    se_aseal_tx, se_aseal2_tx = _h32("d21-se-aseal-tx"), _h32("d21-se-aseal2-tx")
    fx_se["chain"]["txs"][se_aseal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(se_aseal_pol)}}}
    fx_se["chain"]["txs"][se_aseal2_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(se_aseal2_pol)}}}
    se_ahead, se_aproofs = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [
            {"alg": "bip340", "key": k_se_auth["xonly"], "label": "auth-se", "owner": "id/alice-acct-agent", "seal": {"script_policy": se_aseal_pol, "txid": se_aseal_tx, "vout": 0}},
            {"alg": "bip340", "key": k_se_auth2["xonly"], "label": "auth-se-2", "owner": "id/alice-acct-agent", "seal": {"script_policy": se_aseal2_pol, "txid": se_aseal2_tx, "vout": 0}},
        ],
    )
    se_ag_pol = fx_se["chain"]["names"]["id/alice-acct-agent"]["updates"][0]["owner_policy"]
    se_ag_reg = fx_se["chain"]["names"]["id/alice-acct-agent"]["registration"]
    se_man = rm.bind_sets_manifest(fx_se["chain"], "id/alice-acct-agent", se_ag_pol, se_ag_reg, auth_head=se_ahead)
    fx_se["bundle"]["manifests"] = {**fx_se["bundle"]["manifests"], sl.content_addr(se_man): se_man}
    g_se_p = copy.deepcopy(fx_se["bundle"]["grants"][0]["payload"])
    g_se_p.pop("executor_ref", None)
    g_se_p["executor"] = fx_se["invocation"]["payload"]["executor"]
    g_se_p["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": se_ag_pol, "registration": se_ag_reg}
    g_se_p["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]
    g_se = sl.sign_envelope(g_se_p, [fx_se["_keys"]["alice_gr"]["sk"]])
    gid_se = sl.object_id(g_se_p)
    itx_se = fx_se["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_se["chain"]["txs"][itx_se]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_se), "grant_id": gid_se, "type": "seallink-issuance/1"}).hex()
    ).hex()
    b_se = {**fx_se["bundle"], "grants": [g_se], "recipient_auth_proof": se_aproofs[0], "recipient_manifest": se_man}
    b_se_b = {**fx_se["bundle"], "grants": [g_se], "recipient_auth_proof": se_aproofs[1], "recipient_manifest": se_man}
    tok_se1, tok_se2 = _h32("d21-se-tok1"), _h32("d21-se-tok2")
    so_open = sl.sign_envelope(
        {
            "executor": fx_se["invocation"]["payload"]["executor"], "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0 - 10, "network": "main", "nonce": _h32("d21-se-n1"),
            "op": "open", "proof_path": [{"grant_id": gid_se, "issuance_txid": itx_se}],
            "quotas": g_se_p["capabilities"][0]["quotas"], "slot_binding": "slot:d21-se",
            "type": "seallink-session-open/1",
        },
        [k_se_auth["sk"]],
    )
    sid_se = sl.object_id(so_open["payload"])
    so_ext = sl.sign_envelope(
        {
            **so_open["payload"], "exp": now0 + 500, "nonce": _h32("d21-se-n2"), "op": "extend",
            "session_id": sid_se,
        },
        [k_se_auth["sk"]],
    )
    so_ext_b = sl.sign_envelope(
        {
            **so_open["payload"], "exp": now0 + 500, "nonce": _h32("d21-se-n2b"), "op": "extend",
            "session_id": sid_se,
        },
        [k_se_auth2["sk"]],
    )
    # Variant A: extend by unspent Device B after opener_auth_seal is spent AND backing grant expired -> Step 5 checks opener_auth_seal FIRST -> SESSION_INVALID (not GRANT_WINDOW_CLOSED)!
    ch_se_rev = copy.deepcopy(fx_se["chain"])
    se_spend_tx = _h32("d21-se-aseal-spend")
    ch_se_rev["txs"][se_aseal_tx]["outputs"]["0"]["spent_by_txid"] = se_spend_tx
    ch_se_rev["txs"][se_spend_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(se_aseal_tx, 0, se_aseal_pol)], "outputs": {}}
    ch_se_rev_exp = copy.deepcopy(ch_se_rev)
    rm.sync_chain_tip(ch_se_rev_exp, 760005, _h32("d21-se-exp-tip"))
    add(
        "d21-fix24-session-extend-revoked-opener-seal-before-grant-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": fx_se["executor_cfg"],
            "journal": {"journal_id": _h32("d21-se-rev-j")},
            "steps": [
                {"bearer_token": tok_se1, "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "open", "session_open": so_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bearer_token": tok_se2, "bundle": b_se_b, "chain": ch_se_rev_exp, "kind": "session_open", "label": "extend-revoked-opener-seal", "session_open": so_ext_b, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "D21-FIX-24 / D22-FIX-17 (R20-7 H4, SPEC-06 §5.1 Step 5): op='extend' signed by unspent sibling auth key MUST check pinned opener_auth_seal BEFORE re-checking the backing grant -> SESSION_INVALID (never masked by GRANT_WINDOW_CLOSED).",
        module="bearer-sessions",
    )
    # Variant B: extend rotates token tok_se1 -> tok_se2; presenting stale tok_se1 MUST refuse SESSION_INVALID while tok_se2 ADMITS!
    add(
        "d21-fix24-session-extend-rotated-token-superseded-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": fx_se["executor_cfg"],
            "journal": {"journal_id": _h32("d21-se-rot-j")},
            "steps": [
                {"bearer_token": tok_se1, "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "open", "session_open": so_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bearer_token": tok_se2, "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "extend-rotate-tok", "session_open": so_ext, "want_refusal": None, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_se["chain"], "executor_cfg": fx_se["executor_cfg"], "grant_env": g_se, "kind": "bearer_session", "label": "stale-tok1-refuse", "manifests": fx_se["bundle"]["manifests"], "slot_binding": "slot:d21-se", "target": "mailbox:id/alice:work", "token": tok_se1, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": fx_se["chain"], "executor_cfg": fx_se["executor_cfg"], "grant_env": g_se, "kind": "bearer_session", "label": "new-tok2-admit", "manifests": fx_se["bundle"]["manifests"], "slot_binding": "slot:d21-se", "target": "mailbox:id/alice:work", "token": tok_se2, "want_refusal": None, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT",
        None,
        "D21-FIX-24 (R20-6 H-06): Session op='extend' token rotation supersedes old token_sha256 (stale token -> SESSION_INVALID, new token -> ADMIT).",
        module="bearer-sessions",
    )

    # 6d. D21-FIX-25: anchor_time without anchor_height -> CHAIN_FRAME_INVALID;
    #     verify_credential Risk Class 1 (3600s ADMIT vs 3601s CHAIN_TIP_STALE);
    #     child-contract 0x07 framework T_ref fallback -> ADMIT!
    fx_cf = rm._contract_fx()
    add(
        "d21-fix25-assent-anchor-time-without-anchor-height-refuse",
        ["SL-CONT-002"],
        "contract_assents",
        {
            "anchor_time": 1795219500,
            "assents": fx_cf["bundle"]["contract_assents"],
            "chain": fx_cf["chain"],
            "contract": fx_cf["bundle"]["contract"],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D21-FIX-25 (R20-7 H3): verify_assent / verify_contract_assents with anchor_time but anchor_height=None MUST refuse CHAIN_FRAME_INVALID.",
    )
    # verify_credential Risk Class 1 (3600s ADMIT vs 3601s CHAIN_TIP_STALE)
    k_cr_own, k_cr_role = _kp("d21-cr-own"), _kp("d21-cr-role")
    cr_pol = {"kind": "key", "pk": k_cr_own["comp"]}
    cr_reg = {"txid": _h32("d21-cr-reg"), "vout": 0}
    cr_pin = {"name": "id/d21-cred-iss", "owner_policy": cr_pol, "registration": cr_reg, "role_policy": {"m": 1, "pks": [k_cr_role["xonly"]]}}
    cr_env = sl.sign_envelope(
        {
            "claims": {"ok": True}, "credential_kind": "org.seallink/membership-v1",
            "genesis": GENESIS_MAIN, "issued_at": now0 - 10,
            "issuer": cr_pin, "lifecycle": "eternal", "network": "main",
            "not_after_height": 760000, "not_before_height": 749000,
            "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}},
            "type": "seallink-credential/1",
        },
        [k_cr_role["sk"]],
    )
    cr_tx = _h32("d21-cr-0x09")
    ch_cr_3600 = copy.deepcopy(fx0["chain"])
    ch_cr_3600["names"]["id/d21-cred-iss"] = sv.make_name_history("id/d21-cred-iss", cr_reg, cr_pol, {"link": {"cred": k_cr_role["xonly"]}}, first_height=748000, update_height=749000)
    ch_cr_3600["txs"][cr_tx] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cr_env)).hex(), "outputs": {}}
    ch_cr_3600["tip_first_sight"] = ch_cr_3600["now"] - 3600  # EXACT Risk Class 1 boundary (3600s)!
    ch_cr_3600["tip_header_time"] = ch_cr_3600["now"] - 3600
    ch_cr_3600["tip_median_time_past"] = ch_cr_3600["now"] - 3605
    ch_cr_3601 = copy.deepcopy(ch_cr_3600)
    ch_cr_3601["tip_first_sight"] = ch_cr_3601["now"] - 3601  # > 3600s -> CHAIN_TIP_STALE!
    ch_cr_3601["tip_header_time"] = ch_cr_3601["now"] - 3601
    ch_cr_3601["tip_median_time_past"] = ch_cr_3601["now"] - 3605
    add(
        "d21-fix25-credential-risk-class1-3600s-admit",
        ["SL-LDGR-003", "SL-CONT-005"],
        "credential",
        {"anchor_txid": cr_tx, "chain": ch_cr_3600, "credential": cr_env},
        "ADMIT",
        None,
        "D21-FIX-25 (M-20): verify_credential enforces Risk Class 1 freshness (exact tip age == 3600s ADMITS).",
    )
    add(
        "d21-fix25-credential-risk-class1-3601s-refuse",
        ["SL-LDGR-003", "SL-CONT-005"],
        "credential",
        {"anchor_txid": cr_tx, "chain": ch_cr_3601, "credential": cr_env},
        "REFUSE",
        "CHAIN_TIP_STALE",
        "D21-FIX-25 (M-20): verify_credential enforces Risk Class 1 freshness (tip age == 3601s > 3600s refuses CHAIN_TIP_STALE, NOT 5400s).",
    )

    # Child-contract 0x07 fallback for framework assent T_ref (SPEC-05:46)!
    fx_fw_fb = rm._contract_fx()
    c_ch = copy.deepcopy(fx_fw_fb["bundle"]["contract"])
    fw_obj = copy.deepcopy(c_ch)
    fw_obj["contract_salt"] = _h32("d21-fw-salt")
    fw_obj["seal"]["txid"] = _h32("d21-fw-seal-tx")
    fw_id = sl.object_id(fw_obj)
    c_ch["framework_id"] = fw_id
    c_ch_id = sl.object_id(c_ch)
    # Framework assents issued at 1795219000 (anchored at 749495); NO framework_anchor_txid, ONLY child contract 0x07 anchor at 749500!
    fw_a1 = sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d21-fwa1"), "party_id": "client-1", "party_role": "client", "target_id": fw_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_fw_fb["_keys"]["alice_gr"]["sk"]])
    fw_a2 = sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d21-fwa2"), "party_id": "worker-1", "party_role": "worker", "target_id": fw_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_fw_fb["_keys"]["agent_req"]["sk"]])
    ch_a1 = sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d21-cha1"), "party_id": "client-1", "party_role": "client", "target_id": c_ch_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_fw_fb["_keys"]["alice_gr"]["sk"]])
    ch_a2 = sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d21-cha2"), "party_id": "worker-1", "party_role": "worker", "target_id": c_ch_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_fw_fb["_keys"]["agent_req"]["sk"]])
    g_fb_p = copy.deepcopy(fx_fw_fb["bundle"]["grants"][0]["payload"])
    g_fb_p["contract_id"] = c_ch_id
    g_fb_env = sl.sign_envelope(g_fb_p, [fx_fw_fb["_keys"]["alice_gr"]["sk"]])
    g_fb_id = sl.object_id(g_fb_p)
    ch_fb = copy.deepcopy(fx_fw_fb["chain"])
    ch_fb["txs"][fw_obj["seal"]["txid"]] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fw_obj["seal"]["script_policy"])}}}
    c_anc_tx = _h32("d21-ch-0x07-anc")
    ch_fb["txs"][c_anc_tx] = {"inputs": [rm.make_policy_input(_h32("d28-f21-funding"), 0, {"kind": "key", "pk": fx_fw_fb["_keys"]["alice_gr"]["comp"]})], "block_time": 1795219490, "confirmed_height": 749505, "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(c_ch)).hex(), "outputs": {}}
    fwa1_tx, fwa2_tx, cha1_tx, cha2_tx = _h32("d21-fwa1-tx"), _h32("d21-fwa2-tx"), _h32("d21-cha1-tx"), _h32("d21-cha2-tx")
    for txid_x, env_x in [(fwa1_tx, fw_a1), (fwa2_tx, fw_a2), (cha1_tx, ch_a1), (cha2_tx, ch_a2)]:
        ch_fb["txs"][txid_x] = {"block_time": 1795219485, "confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(env_x)).hex(), "outputs": {}}
    itx_fb = fx_fw_fb["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ch_fb["txs"][itx_fb]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"contract_id": c_ch_id, "genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_fb_env), "grant_id": g_fb_id, "type": "seallink-issuance/1"}).hex()).hex()
    inv_fb = sl.sign_envelope({**fx_fw_fb["invocation"]["payload"], "proof_path": [{"grant_id": g_fb_id, "issuance_txid": itx_fb}]}, [fx_fw_fb["_keys"]["agent_req"]["sk"]])
    add(
        "d21-fix25-child-contract-0x07-framework-tref-fallback-admit",
        ["SL-CONT-002", "SL-CONT-004"],
        "invocation",
        {
            "bundle": {
                **fx_fw_fb["bundle"],
                "assent_anchors": {"client-1": {"txid": cha1_tx}, "worker-1": {"txid": cha2_tx}},
                "contract": c_ch,
                "contract_anchor_txid": c_anc_tx,
                "contract_assents": [ch_a1, ch_a2],
                "framework_assent_anchors": {"client-1": {"txid": fwa1_tx}, "worker-1": {"txid": fwa2_tx}},
                "framework_assents": [fw_a1, fw_a2],
                "framework_contract": fw_obj,
                "framework_disclosed_clauses": copy.deepcopy(fx_fw_fb["bundle"]["disclosed_clauses"]),
                "grants": [g_fb_env],
            },
            "chain": ch_fb,
            "executor_cfg": fx_fw_fb["executor_cfg"],
            "invocation": inv_fb,
            "journal": {"journal_id": _h32("d21-fw-fb-j")},
        },
        "ADMIT",
        None,
        "D21-FIX-25 (SPEC-05:46): Unanchored framework_contract falls back to child contract 0x07 anchor for framework assent T_ref and ADMITS.",
    )

    # 6e. D21-FIX-26: Gatekeeper TrustedNotaryPin absent-notary TEA log_id binding & global deny-wins over pass!
    eco_ga = bd11._build_log_ecosystem("d21-gk-a", role="notary", with_4_checkpoints=False)
    eco_gb = bd11._build_log_ecosystem("d21-gk-b", role="notary", with_4_checkpoints=False)
    eco_gr = bd11._build_log_ecosystem("d21-gk-r", role="release", with_4_checkpoints=False)
    ch_gk = copy.deepcopy(eco_ga["chain_at_cp2"])
    for ex_e in (eco_gb, eco_gr):
        ch_gk["names"][ex_e["iss_name"]] = copy.deepcopy(ex_e["chain_at_cp2"]["names"][ex_e["iss_name"]])
        for tk_b, tv_b in ex_e["chain_at_cp2"]["txs"].items():
            ch_gk["txs"][tk_b] = copy.deepcopy(tv_b)
    art_gk = {"digest": _h32("d21-gk-art"), "params": {"block_size": 4096, "hash_alg": "sha256", "salt_hex": "", "version": 1}, "scheme": "fsverity-sha256"}
    tid_gk = sl.artifact_target_id(art_gk)

    def _mint_d21_notary(eco_x: dict[str, Any], tag_x: str, verdict_x: str) -> dict[str, Any]:
        g_tx, c_tx = _h32(f"d21-gk-g-{tag_x}"), _h32(f"d21-gk-c-{tag_x}")
        lid_x = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco_x["iss_name"], eco_x["iss_reg"], {"txid": g_tx, "vout": 0})
        na_p = {
            "act_kind": "artifact-notarization", "attested_at": 1795219500,
            "details": {"artifact_identity": art_gk, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": verdict_x}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": lid_x, "network": "main",
            "notary": eco_x["iss_role_pin"], "target_sha256": tid_gk,
            "tip_hash": ch_gk["tip_hash"], "tip_height": ch_gk["tip_height"], "type": "seallink-notary/1",
        }
        na_env = sl.sign_envelope(na_p, [eco_x["iss_role"]["sk"]])
        na_id = sl.object_id(na_p)
        e1 = sl.log_entry_digest(0x01, sl.content_addr(na_env))
        br, bp = sl.build_log_batch_root([e1])
        cp_p = {
            "batch_count": 1, "batch_root": br, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": {"txid": g_tx, "vout": 0}, "issuer": eco_x["iss_role_pin"],
            "log_id": lid_x, "network": "main", "prev_log_outpoint": {"txid": g_tx, "vout": 0},
            "role": "notary", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
        }
        cp_env = sl.sign_envelope(cp_p, [eco_x["iss_role"]["sk"]])
        ch_gk["txs"][g_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(eco_x["seal_pol"]), "spent_by_txid": c_tx}}}
        ch_gk["txs"][c_tx] = {"block_hash": _h32(f"d21-gk-blk-{tag_x}"), "confirmed_height": 749995, "inputs": [rm.make_policy_input(g_tx, 0, eco_x["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex(), "outputs": {}}
        return {
            "cp_env": cp_env, "cp_tx": c_tx, "log_id": lid_x, "pin": eco_x["iss_pin"],
            "entry": {
                "act_smt_proof": sl.smt_prove({}, f"act:{na_id}|*"), "batch_proof": bp[e1],
                "checkpoint": cp_env, "checkpoint_txid": c_tx, "notary_act": na_env,
                "target_smt_proof": sl.smt_prove({}, f"target:{tid_gk}|*"),
            },
        }

    gk_na = _mint_d21_notary(eco_ga, "na", "pass")
    gk_nb_fail = _mint_d21_notary(eco_gb, "nb-fail", "fail")
    gk_rel_env = sl.sign_envelope(
        {
            "artifact_identity": art_gk, "genesis": GENESIS_MAIN, "issuer": eco_gr["iss_role_pin"],
            "lifecycle": "eternal", "network": "main", "product_id": "works.relux/d21-cli",
            "release_seq": 1, "released_at": 1795219000, "target_sha256": tid_gk,
            "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [eco_gr["iss_role"]["sk"]],
    )
    gk_rel_tx = _h32("d21-gk-rel-0x09")
    ch_gk["txs"][gk_rel_tx] = {"confirmed_height": 749992, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(gk_rel_env)).hex(), "outputs": {}}
    gk_pol_dw = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"works.relux/d21-cli": 1}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [
            {"log_id": gk_na["log_id"], "notary_pin": gk_na["pin"]},
            {"log_id": gk_nb_fail["log_id"], "notary_pin": gk_nb_fail["pin"]},
        ],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["works.relux/"], "issuer_pin": eco_gr["iss_pin"]}],
    }
    gk_ticket_deny = {
        "artifact_identity": art_gk, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [gk_na["entry"], gk_nb_fail["entry"]],
        "release": gk_rel_env, "release_anchor_txid": gk_rel_tx,
        "target_sha256": tid_gk, "type": "seallink-ticket/1",
    }
    add(
        "d21-fix26-gatekeeper-global-deny-wins-over-pass-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": ch_gk, "policy": gk_pol_dw, "ticket": gk_ticket_deny},
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "D21-FIX-26 (R20-6 M-02): Global deny-wins MUST refuse ARTIFACT_POLICY_DENIED when notary B emits 'fail' even after notary A satisfies quorum with 'pass'.",
        module="artifact-notarization",
    )
    # TrustedNotaryPin absent-notary log_id binding: notary B absent, proof carries wrong log_id != TrustedNotaryPin.log_id -> TICKET_PROOF_INVALID!
    gk_ticket_abs = {
        "absent_notary_proofs": [{
            "head_checkpoint": gk_nb_fail["cp_env"], "head_checkpoint_txid": gk_nb_fail["cp_tx"],
            "log_id": gk_nb_fail["log_id"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_gk}|*"),
        }],
        "artifact_identity": art_gk, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [gk_na["entry"]],
        "release": gk_rel_env, "release_anchor_txid": gk_rel_tx,
        "target_sha256": tid_gk, "type": "seallink-ticket/1",
    }
    gk_pol_tea_bad = copy.deepcopy(gk_pol_dw)
    gk_pol_tea_bad["trusted_notaries"][1]["log_id"] = _h32("d21-wrong-pinned-lid")
    add(
        "d21-fix26-gatekeeper-absent-notary-log-id-mismatch-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": ch_gk, "policy": gk_pol_tea_bad, "ticket": gk_ticket_abs},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D21-FIX-26 (R20-6 M-01): AbsentNotaryProof whose checkpoint log_id disagrees with TrustedNotaryPin.log_id MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 6f. D21-FIX-31: Step 6 missing payload.type -> WIRE_TYPE; numeric .e5 -> WIRE_NUMBER; HttpsUri #frag -> WIRE_MEMBER; Step 7b-10 order!
    add(
        "d21-fix31-wire-missing-payload-type-wire-type",
        ["SL-WIRE-005"],
        "raw_wire",
        {"raw_bytes_hex": (b'{"payload":{"network":"main"},"policy":{"m":1,"pks":["' + (b"a" * 64) + b'"]},"signatures":[{"pk":"' + (b"a" * 64) + b'","sig":"' + (b"b" * 128) + b'"}],"type":"seallink-grant/1"}').hex()},
        "REFUSE",
        "WIRE_TYPE",
        "D21-FIX-31 (M-29): Envelope missing payload.type (even when outer object has 'type') MUST refuse WIRE_TYPE at Step 6 without root fallback.",
    )
    add(
        "d21-fix31-wire-numeric-dot-e5-wire-number",
        ["SL-WIRE-003"],
        "raw_wire",
        {"raw_bytes_hex": b'{"a":.e5}'.hex()},
        "REFUSE",
        "WIRE_NUMBER",
        "D21-FIX-31 (M-28): Malformed numeric token '.e5' MUST refuse WIRE_NUMBER.",
    )
    add(
        "d21-fix31-wire-numeric-plus-e5-wire-number",
        ["SL-WIRE-003"],
        "raw_wire",
        {"raw_bytes_hex": b'{"a":+e5}'.hex()},
        "REFUSE",
        "WIRE_NUMBER",
        "D21-FIX-31 (M-28): Malformed numeric token '+e5' MUST refuse WIRE_NUMBER.",
    )
    # HttpsUri with '#' fragment -> WIRE_MEMBER (schema pattern ban!)
    add(
        "d21-fix31-wire-uri-fragment-wire-member",
        ["SL-WIRE-006"],
        "raw_wire",
        {
            "object": {
                "genesis": GENESIS_MAIN, "network": "main", "owner": "id/alice",
                "profile_uri": "https://alice.example.org/profile#frag", "seq": 1,
                "sets": {}, "type": "seallink-manifest/1",
            }
        },
        "REFUSE",
        "WIRE_MEMBER",
        "D21-FIX-31 (L-14): HttpsUri containing '#' fragment MUST refuse WIRE_MEMBER.",
    )
    # Step 7b-10 first-refusal order: envelope with BOTH unknown member (Step 7b WIRE_MEMBER) AND invalid signature (Step 10 WIRE_SIGNATURE) -> Step 7b WIRE_MEMBER fires FIRST!
    g_ord_p = copy.deepcopy(fx0["bundle"]["grants"][0]["payload"])
    g_ord_env = sl.sign_envelope(g_ord_p, [fx0["_keys"]["alice_gr"]["sk"]])
    g_ord_env["payload"]["unknown_extra_field"] = True
    g_ord_env = _corrupt_first_sig(g_ord_env)
    add(
        "d21-fix31-wire-step7b-before-step10-first-refusal-order",
        ["SL-WIRE-006", "SL-WIRE-009"],
        "raw_wire",
        {"object": g_ord_env},
        "REFUSE",
        "WIRE_MEMBER",
        "D21-FIX-31 (M-27): Closed schema validation (Step 7b WIRE_MEMBER) MUST fire before signature verification (Step 10 WIRE_SIGNATURE).",
    )

    # =========================================================================
    # SECTION 7: D21-FIX-28 — Portable Clean-Room Conformance Closure
    #   (WebAuthn CBOR exact-length boundaries [seallink_ref.py:1360/1364],
    #    Mode 2/3/4 log-fraud single-field & boundary vectors, TEA validation,
    #    consistency proof edge cases, statement / migration / federation vectors)
    # =========================================================================
    # 7a. WebAuthn/FIDO2 CBOR Major Type 2 & 3 exact-length extensions (kills seallink_ref.py:1360 & 1364!)
    # D22-FIX-17: Enroll f2_pk_cbor in sets.devices + device_proof + owner_manifest + trust_root_pin + expected_hosts (SPEC-03:102,113)!
    f2_sk_cbor = sl.sha256(b"d21-f2-cbor-priv")
    f2_pk_cbor = sl.p256_compressed_pubkey(f2_sk_cbor)
    f2_ep_cbor = {"alg": "fido2-es256", "m": 1, "pks": [f2_pk_cbor], "rp_id": "example.org"}
    k_f2_dseal = _kp("d21-f2-cbor-dseal")
    f2_dseal_tx = _h32("d21-f2-cbor-dseal-tx")
    ch_f2_cbor = copy.deepcopy(fx_oc["chain"])
    ch_f2_cbor["txs"][f2_dseal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_f2_dseal["comp"]})}}}
    f2_dhead, f2_dproofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "fido2-es256", "ceiling": 1, "key": f2_pk_cbor, "label": "f2-cbor", "owner": "id/alice", "presence": True, "rp_id": "example.org", "seal": {"script_policy": {"kind": "key", "pk": k_f2_dseal["comp"]}, "txid": f2_dseal_tx, "vout": 0}}],
    )
    f2_man = rm.bind_sets_manifest(ch_f2_cbor, "id/alice", fx_oc["_alice_owner_pol"], fx_oc["_alice_reg"], device_head=f2_dhead, extra_link={"grant": fx_oc["_keys"]["alice_gr"]["xonly"]})
    st_f2_base_p = {
        "body_sha256": _h32("d21-f2-cbor-body"), "genesis": GENESIS_MAIN, "issuer": oc_pin,
        "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1,
        "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink.profile/bio"},
        "type": "seallink-statement/1",
    }
    st_f2_dig = sl.signing_digest(st_f2_base_p)
    for tag_cbor, ext_hex, want_v, want_rc, desc_cbor in (
        ("tstr-exact", "a161616178", "ADMIT", None, "CBOR Major Type 3 text string ending exactly at len(data) (pos+val==len) ADMITS."),
        ("bstr-exact", "a1616141ff", "ADMIT", None, "CBOR Major Type 2 byte string ending exactly at len(data) (pos+val==len) ADMITS."),
        ("tstr-trunc", "a161616278", "REFUSE", "WIRE_SIGNATURE", "CBOR Major Type 3 text string truncated by 1 byte MUST refuse WIRE_SIGNATURE."),
    ):
        ent_f2 = sl.fido2_sign_entry(
            "fido2-es256", st_f2_dig, f2_sk_cbor, "example.org",
            origin="https://example.org", flags=0x85, extensions_cbor=bytes.fromhex(ext_hex),
        )
        st_f2_env = {"payload": st_f2_base_p, "signatures": {"policy": f2_ep_cbor, "sigs": [ent_f2]}}
        add(
            f"d21-fix28-fido2-cbor-ext-{tag_cbor}",
            ["SL-WIRE-009"],
            "statement",
            {
                "chain": ch_f2_cbor,
                "device_proof": f2_dproofs[0],
                "expected_hosts": ["example.org"],
                "expected_rp_id": "example.org",
                "owner_manifest": f2_man,
                "statement": st_f2_env,
                "trust_root_pin": oc_pin,
            },
            want_v,
            want_rc,
            f"D21-FIX-28 / D22-FIX-17: WebAuthn ED=1 {desc_cbor}",
            module="webauthn-fido2",
        )

    # 7b. _valid_consistency_proof field mismatches, reorg missing/bad consistency proof, & backdated 0x0b(log_seal) freeze rollback
    add(
        "d21-fix28-log-consistency-first-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c5, "checkpoint": cp5_env, "checkpoint_txid": cp5_tx,
            "head_consistency_proof": {**cons_3_in_4, "first": 2}, "head_inclusion_proof": inc_4_in_5,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-fmis"), "log_heads": {eco_c["log_id"]: lh_cp4_empty_peaks}},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: Consistency proof with first != prev_sz MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d21-fix28-log-consistency-second-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c5, "checkpoint": cp5_env, "checkpoint_txid": cp5_tx,
            "head_consistency_proof": {**cons_3_in_4, "second": 5}, "head_inclusion_proof": inc_4_in_5,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-smis"), "log_heads": {eco_c["log_id"]: lh_cp4_empty_peaks}},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: Consistency proof with second != new_sz MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d21-fix28-log-reorg-jump-missing-consistency-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_c4, "checkpoint": eco_c["cp4_env"], "checkpoint_txid": eco_c["cp4_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-c2-rg-no"), "log_heads": {eco_c["log_id"]: lh_cp2_reorg}},
            "reorg_prev_checkpoint": eco_c["cp2_env"], "reorg_prev_checkpoint_txid": eco_c["cp2_tx"],
            "reorg_prev_checkpoints_proof": inc_2_in_4,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: Reorg catch-up jump seq=2 -> seq=4 missing reorg_prev_consistency_proof MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Backdated 0x0b(role="log_seal", h_c == ex_head.confirmed_height) allows rollback to seq < max_seq (kills L10579 >= -> >!)
    ch_frz_rb = copy.deepcopy(eco_c["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_frz_rb, wire_context=eco_c, materialize_opreturn=False)
    frz_iss_us = ch_frz_rb["names"][eco_c["iss_name"]]["updates"]
    frz_prev_u = frz_iss_us[-1]
    cp2_h_frz = int(ch_frz_rb["txs"][eco_c["cp2_tx"]]["confirmed_height"])
    brk_frz_eq = {
        "genesis": GENESIS_MAIN, "h_c": cp2_h_frz,
        "issuer": {"name": eco_c["iss_name"], "registration": eco_c["iss_reg"]},
        "log_id": eco_c["log_id"], "name_input": {"txid": frz_prev_u["txid"], "vout": frz_prev_u["vout"]},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    frz_iss_us.append({
        "confirmed_height": cp2_h_frz + 1, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_frz_eq).hex(), h_c=cp2_h_frz).hex(),
        "output_script_hex": frz_prev_u["output_script_hex"], "owner_policy": frz_prev_u["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": frz_prev_u["txid"], "vout": frz_prev_u["vout"], "witness_policy": frz_prev_u["owner_policy"]},
        "txid": _h32("d21-frz-rb-0b"), "vout": 0,
    })
    lh_cp2_frz = {**lh_cp2, "confirmed_height": cp2_h_frz}
    add(
        "d21-fix28-log-freeze-exact-hc-allows-rollback-admit",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_frz_rb, "checkpoint": eco_c["cp1_env"], "checkpoint_txid": eco_c["cp1_tx"],
            "is_head": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d21-frz-rb-j"), "log_heads": {eco_c["log_id"]: lh_cp2_frz}},
        },
        "ADMIT", None,
        "D21-FIX-28: Backdated 0x0b(log_seal, h_c == ex_head.confirmed_height) allows rollback verification of earlier cp1 (seq < max_seq) -> ADMIT.",
    )

    # 7c. Mode 4 cp_next_raw_hex + Structured Mode 4 + Mode 2/3 single-field & boundary vectors (_check_fraud_ancestry!)
    def _mk_m4_raw_case(tag_r: str, ch_base: dict[str, Any], prev_e: dict[str, Any], prev_tx: str, raw_b: bytes, lid: str, gop: dict[str, Any], want_v: str, want_rc: str | None, desc_r: str, *, pred_lid: str | None = None, pred_chain: list[dict[str, Any]] | None = None) -> None:
        ch_r = copy.deepcopy(ch_base)
        ntx = _h32(f"d21-m4r-tx-{tag_r}")
        ch_r["txs"][prev_tx]["outputs"]["1"]["spent_by_txid"] = ntx
        h_prev_r = int(ch_r["txs"][prev_tx]["confirmed_height"])
        ch_r["txs"][ntx] = {
            "block_hash": _h32(f"d21-m4r-blk-{tag_r}"), "confirmed_height": h_prev_r + 2,
            "inputs": [rm.make_policy_input(prev_tx, 1, eco_m4["seal_pol"] if lid == eco_m4["log_id"] else ho3["eco0"]["seal_pol"])],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(raw_b).hex()).hex(),
            "outputs": {"1": {"script_pubkey_hex": ch_r["txs"][prev_tx]["outputs"]["1"]["script_pubkey_hex"], "value_sat": 9000}},
        }
        fp_r: dict[str, Any] = {
            "cp_next_raw_hex": raw_b.hex(), "cp_next_txid": ntx, "cp_prev": prev_e, "cp_prev_txid": prev_tx,
            "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": gop,
            "log_id": lid, "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
        }
        if pred_lid is not None:
            fp_r["predecessor_log_id"] = pred_lid
        if pred_chain is not None:
            fp_r["predecessor_chain"] = pred_chain
        add(f"d21-fix28-m4raw-{tag_r}", ["SL-CONT-013"], "log_fraud", {"chain": ch_r, "fraud": fp_r}, want_v, want_rc, f"D21-FIX-28: {desc_r}")

    ch_m4_base = copy.deepcopy(eco_m4["chain_at_cp2"])
    ch_m4_base["txs"][eco_m4["cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_m4_base["txs"].pop(eco_m4["cp2_tx"], None)
    for m4_tag, m4_mut in (
        ("seq-gap", {"seq": 3}),
        ("prev-sid", {"prev_checkpoint_id": _h32("d21-wrong-psid")}),
        ("cum-count", {"cumulative_entries_count": 99}),
    ):
        bad_c2 = sl.sign_envelope({**eco_m4["cp2_env"]["payload"], **m4_mut}, [eco_m4["iss_role"]["sk"]])
        _mk_m4_raw_case(m4_tag, ch_m4_base, eco_m4["cp1_env"], eco_m4["cp1_tx"], sl.jcs_encode(bad_c2), eco_m4["log_id"], eco_m4["gen_op"], "ADMIT", None, f"Mode 4 raw non-terminal single-field defect ({m4_tag}) convicts.")

    # Handover L0_term -> L1 seq=1 single-field defects + L0 zombie forged/lawful/EOL
    l0t_e, l0t_tx = ho3["l0_term_env"], ho3["l0_term_tx"]
    l1_1_p_ok = {**ho3["l1_cp1_env"]["payload"], "next_log_policy": ho3["eco0"]["seal_pol"], "next_log_vout": 1, "terminal": False}
    l1_1_p_ok.pop("handover_next_policy", None); l1_1_p_ok.pop("handover_next_vout", None)
    ch_ho_m4 = copy.deepcopy(ch_mh)
    ch_ho_m4["txs"][l0t_tx]["outputs"]["1"].pop("spent_by_txid", None)
    # D22-FIX-17: Remove superseded L1/L2 handover spenders of l0t_tx:1 so Mode 4 successor/zombie spends l0t_tx:1 cleanly with zero double-spend!
    for _sup_tx in (ho3["l1_cp1_tx"], ho3["l2_cp1_tx"], ho3["l2_cp2_tx"]):
        ch_ho_m4["txs"].pop(_sup_tx, None)
    for ho_tag, ho_mut in (
        ("ho-pred-lid", {"predecessor_log_id": _h32("d21-ho-wpl")}),
        ("ho-pred-dr", {"predecessor_terminal_denials_root": _h32("d21-ho-wdr")}),
        ("ho-dr", {"denials_root": _h32("d21-ho-dr")}),
        ("ho-cr", {"checkpoints_root": _h32("d21-ho-cr")}),
        ("ho-cum", {"cumulative_entries_count": 5}),
    ):
        bad_l1 = sl.sign_envelope({**l1_1_p_ok, **ho_mut}, [ho3["eco0"]["iss_role"]["sk"]])
        _mk_m4_raw_case(
            ho_tag, ch_ho_m4, l0t_e, l0t_tx, sl.jcs_encode(bad_l1), ho3["l1_lid"],
            ho3["l1_cp1_env"]["payload"]["genesis_seal_outpoint"], "ADMIT", None,
            f"Mode 4 raw handover L0->L1 single-field defect ({ho_tag}) convicts L1.",
            pred_lid=ho3["eco0"]["log_id"], pred_chain=[{"checkpoint": l0t_e, "checkpoint_txid": l0t_tx}],
        )
    # Zombie L0: forged sig & L1 payload attributed to L0 -> CHAIN_FRAME_INVALID; permanent EOL -> CHAIN_FRAME_INVALID; missing cp_prev_txid -> CRED_ANCHOR_MISSING; bad vout1 SPK -> CHAIN_FRAME_INVALID!
    _mk_m4_raw_case("zombie-forged-sig", ch_ho_m4, l0t_e, l0t_tx, sl.jcs_encode(_corrupt_first_sig(ho3["eco0"]["cp1_env"])), ho3["eco0"]["log_id"], ho3["eco0"]["gen_op"], "REFUSE", "CHAIN_FRAME_INVALID", "Mode 4 zombie L0 with forged sig refuses CHAIN_FRAME_INVALID.")
    _mk_m4_raw_case("zombie-l1-payload", ch_ho_m4, l0t_e, l0t_tx, sl.jcs_encode(ho3["l1_cp1_env"]), ho3["eco0"]["log_id"], ho3["eco0"]["gen_op"], "REFUSE", "CHAIN_FRAME_INVALID", "Mode 4 zombie L0 carrying L1 log_id refuses CHAIN_FRAME_INVALID.")
    l0_eol_p = {k: v for k, v in l0t_e["payload"].items() if k not in ("handover_next_policy", "handover_next_vout")}
    l0_eol_e = sl.sign_envelope(l0_eol_p, [ho3["eco0"]["iss_role"]["sk"]])
    ch_ho_eol = copy.deepcopy(ch_ho_m4)
    ch_ho_eol["txs"][l0t_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l0_eol_e)).hex()
    _mk_m4_raw_case("zombie-perm-eol", ch_ho_eol, l0_eol_e, l0t_tx, b"malformed-zombie", ho3["eco0"]["log_id"], ho3["eco0"]["gen_op"], "REFUSE", "CHAIN_FRAME_INVALID", "Mode 4 zombie against permanent-EOL terminal cp_prev refuses CHAIN_FRAME_INVALID.")
    add(
        "d21-fix28-m4raw-missing-cp-prev-txid-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": eco_m4["chain_at_cp2"],
            "fraud": {
                "cp_next_raw_hex": b"bad".hex(), "cp_next_txid": eco_m4["cp2_tx"],
                "cp_prev": eco_m4["cp1_env"], "cp_prev_txid": _h32("d21-missing-prev-tx"),
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"], "log_id": eco_m4["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE", "CRED_ANCHOR_MISSING",
        "D21-FIX-28: Mode 4 raw with missing cp_prev_txid refuses CRED_ANCHOR_MISSING.",
    )
    ch_m4_bspk = copy.deepcopy(ch_m4_forged)
    wrong_v1_pol = {"kind": "key", "pk": _kp("d21-m4-wrong-v1")["comp"]}
    ch_m4_bspk["txs"][eco_m4["cp1_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex(wrong_v1_pol)
    ch_m4_bspk["txs"][eco_m4["cp2_tx"]]["inputs"] = [rm.make_policy_input(eco_m4["cp1_tx"], 1, wrong_v1_pol)]
    add(
        "d21-fix28-m4raw-bad-prev-vout1-spk-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m4_bspk,
            "fraud": {
                "cp_next_raw_hex": cp2_forged_raw.hex(), "cp_next_txid": eco_m4["cp2_tx"],
                "cp_prev": eco_m4["cp1_env"], "cp_prev_txid": eco_m4["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"], "log_id": eco_m4["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: Mode 4 raw with mismatched cp_prev vout1 scriptPubKey refuses CHAIN_FRAME_INVALID.",
    )
    # Structured Mode 4 (cp_next): seq=1 empty batch_count with non-empty batch_root; seq=2 seq-gap / seq=4097 / seq=4096 non-terminal / batch_root mismatch!
    for s4_tag, s4_mut, with_prev in (
        ("s1-batchroot", {"batch_count": 0, "batch_root": _h32("d21-ne-br1"), "cumulative_entries_count": 0}, False),
        ("s2-seq-gap", {"seq": 3}, True),
        ("s2-seq-4097", {"seq": 4097}, True),
        ("s2-seq-4096-nt", {"seq": 4096, "terminal": False}, True),
        ("s2-batchroot", {"batch_count": 0, "batch_root": _h32("d21-ne-br2")}, True),
    ):
        base_p = eco_m4["cp2_env"]["payload"] if with_prev else eco_m4["cp1_env"]["payload"]
        s4_e = sl.sign_envelope({**base_p, **s4_mut}, [eco_m4["iss_role"]["sk"]])
        ch_s4 = copy.deepcopy(ch_m4_base if with_prev else eco_m4["chain_at_cp2"])
        if with_prev:
            s4_tx = _h32(f"d21-s4-tx-{s4_tag}")
            ch_s4["txs"][eco_m4["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = s4_tx
            ch_s4["txs"][s4_tx] = {
                "block_hash": _h32(f"d21-s4-blk-{s4_tag}"), "confirmed_height": int(ch_s4["txs"][eco_m4["cp1_tx"]]["confirmed_height"]) + 2,
                "inputs": [rm.make_policy_input(eco_m4["cp1_tx"], 1, eco_m4["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(s4_e)).hex(),
                "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_m4["seal_pol"]), "value_sat": 9000}},
            }
            fp_s4: dict[str, Any] = {
                "cp_next": s4_e, "cp_next_txid": s4_tx, "cp_prev": eco_m4["cp1_env"], "cp_prev_txid": eco_m4["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"], "log_id": eco_m4["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            }
        else:
            s4_tx = eco_m4["cp1_tx"]
            ch_s4["txs"][s4_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(s4_e)).hex()
            fp_s4 = {
                "cp_next": s4_e, "cp_next_txid": s4_tx,
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m4["gen_op"], "log_id": eco_m4["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            }
        add(f"d21-fix28-m4struct-{s4_tag}", ["SL-CONT-013"], "log_fraud", {"chain": ch_s4, "fraud": fp_s4}, "ADMIT", None, f"D21-FIX-28: Structured Mode 4 ({s4_tag}) convicts.")

    # Mode 3 delta==2 boundary: state_seq_b == state_seq_a + delta (valid -> REFUSE CHAIN_FRAME_INVALID) vs state_seq_b == state_seq_a + delta + 1 (over-jump -> ADMIT) + wrong rec_b fields!
    eco_m3v = bd11._build_log_ecosystem("d21-m3v", with_4_checkpoints=False)
    dk_m3v = f"act:{_h32('d21-m3v-act')}|*"
    rec_a1 = sl.sign_envelope({
        "denial_key": dk_m3v, "genesis": GENESIS_MAIN, "issued_at": now0 - 200,
        "issuer": eco_m3v["iss_role_pin"], "log_id": eco_m3v["log_id"], "network": "main",
        "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [eco_m3v["iss_role"]["sk"]])
    rec_a1_ca = sl.content_addr(rec_a1)
    # Build cp1 (empty), cp2 (rec_a1), cp3 (dummy), cp4 (rec_b) so delta(cp2, cp4) = 2!
    def _mk_m3_chain(tag_m3: str, rec_b_env: dict[str, Any], *, a_empty: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        ch_3 = copy.deepcopy(eco_m3v["chain_at_cp2"])
        ch_3["txs"][eco_m3v["cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
        ch_3["txs"].pop(eco_m3v["cp2_tx"], None)
        kv_a = {} if a_empty else {dk_m3v: rec_a1_ca}
        kv_b = {dk_m3v: sl.content_addr(rec_b_env)}
        p1 = eco_m3v["cp1_env"]["payload"]; sid1 = sl.checkpoint_state_id(p1); l1 = sl.ckpt_leaf(1, sid1)
        p2 = {**eco_m3v["cp2_env"]["payload"], "denials_root": sl.smt_root(kv_a)}
        e2 = sl.sign_envelope(p2, [eco_m3v["iss_role"]["sk"]]); tx2 = _h32(f"d21-m3-{tag_m3}-cp2")
        sid2 = sl.checkpoint_state_id(p2); l2 = sl.ckpt_leaf(2, sid2)
        p3 = {**p2, "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([l1, l2]).hex(), "prev_checkpoint_id": sid2, "prev_log_outpoint": {"txid": tx2, "vout": 1}, "seq": 3}
        e3 = sl.sign_envelope(p3, [eco_m3v["iss_role"]["sk"]]); tx3 = _h32(f"d21-m3-{tag_m3}-cp3")
        sid3 = sl.checkpoint_state_id(p3); l3 = sl.ckpt_leaf(3, sid3)
        p4 = {**p3, "checkpoints_root": sl.rfc9162_mth([l1, l2, l3]).hex(), "denials_root": sl.smt_root(kv_b), "prev_checkpoint_id": sid3, "prev_log_outpoint": {"txid": tx3, "vout": 1}, "seq": 4}
        e4 = sl.sign_envelope(p4, [eco_m3v["iss_role"]["sk"]]); tx4 = _h32(f"d21-m3-{tag_m3}-cp4")
        h1 = int(ch_3["txs"][eco_m3v["cp1_tx"]]["confirmed_height"])
        prev_t = eco_m3v["cp1_tx"]
        for step_i, (ce, ct) in enumerate(((e2, tx2), (e3, tx3), (e4, tx4)), 1):
            ch_3["txs"][prev_t]["outputs"]["1"]["spent_by_txid"] = ct
            ch_3["txs"][ct] = {
                "block_hash": _h32(f"d21-m3-{tag_m3}-b{step_i}"), "confirmed_height": h1 + step_i,
                "inputs": [rm.make_policy_input(prev_t, 1, eco_m3v["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(ce)).hex(),
                "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_m3v["seal_pol"]), "value_sat": 9000}},
            }
            prev_t = ct
        fp3: dict[str, Any] = {
            "checkpoints_proof": sl.rfc9162_inclusion_proof([l1, l2, l3], 1),
            "cp_a": e2, "cp_a_txid": tx2, "cp_b": e4, "cp_b_txid": tx4,
            "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": eco_m3v["gen_op"], "log_id": eco_m3v["log_id"],
            "network": "main", "rec_b": rec_b_env, "role": "notary",
            "smt_proof_a": sl.smt_prove(kv_a, dk_m3v), "smt_proof_b": sl.smt_prove(kv_b, dk_m3v),
            "type": "seallink-log-fraud/1",
        }
        if not a_empty:
            fp3["rec_a"] = rec_a1
        return ch_3, fp3

    # Exact delta=2 boundary: state_seq=3 (1+2 -> lawful -> REFUSE CHAIN_FRAME_INVALID!) vs state_seq=4 (1+2+1 -> over_jump_inc -> ADMIT!)
    rec_b_s3 = sl.sign_envelope({**rec_a1["payload"], "prev_record_id": rec_a1_ca, "state_seq": 3}, [eco_m3v["iss_role"]["sk"]])
    ch_m3_eq, fp_m3_eq = _mk_m3_chain("eq-delta2", rec_b_s3)
    add("d21-fix28-m3-delta2-exact-state-seq-refuse", ["SL-CONT-013"], "log_fraud", {"chain": ch_m3_eq, "fraud": fp_m3_eq}, "REFUSE", "CHAIN_FRAME_INVALID", "D21-FIX-28: Mode 3 non-adjacent delta=2 with state_seq_b == state_seq_a + delta (1 -> 3) is lawful -> REFUSE CHAIN_FRAME_INVALID.")
    rec_b_s4 = sl.sign_envelope({**rec_a1["payload"], "prev_record_id": rec_a1_ca, "state_seq": 4}, [eco_m3v["iss_role"]["sk"]])
    ch_m3_oj, fp_m3_oj = _mk_m3_chain("oj-delta2", rec_b_s4)
    add("d21-fix28-m3-delta2-over-jump-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_m3_oj, "fraud": fp_m3_oj}, "ADMIT", None, "D21-FIX-28: Mode 3 non-adjacent delta=2 with state_seq_b == state_seq_a + delta + 1 (1 -> 4) convicts.")
    # Mode 3 populated -> populated wrong genesis/role/log_id/denial_key in rec_b (kills L11625-11628!)
    for m3f_tag, m3f_mut in (
        ("pop-genesis", {"genesis": _h32("d21-m3-wgen")}),
        ("pop-role", {"denial_key": f"rel:{_h32('d21-m3-wrel')}|*", "role": "release"}),
        ("pop-lid", {"log_id": _h32("d21-m3-wlid")}),
        ("pop-dkey", {"denial_key": f"act:{_h32('d21-m3-wact')}|*"}),
    ):
        rb_m = sl.sign_envelope({**rec_a1["payload"], "prev_record_id": rec_a1_ca, "state_seq": 2, **m3f_mut}, [eco_m3v["iss_role"]["sk"]])
        ch_mf, fp_mf = _mk_m3_chain(m3f_tag, rb_m)
        add(f"d21-fix28-m3-{m3f_tag}-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_mf, "fraud": fp_mf}, "ADMIT", None, f"D21-FIX-28: Mode 3 rec_b wrong {m3f_tag} convicts.")
    # Mode 3 empty -> populated wrong genesis/role/log_id/denial_key/issuer + adjacent delta==1 empty->reinstatement (kills L11568-11576!)
    for m3e_tag, rb_e in (
        ("emp-genesis", sl.sign_envelope({**rec_a1["payload"], "genesis": _h32("d21-m3e-g")}, [eco_m3v["iss_role"]["sk"]])),
        ("emp-role", sl.sign_envelope({**rec_a1["payload"], "denial_key": f"rel:{_h32('d21-m3e-rel')}|*", "role": "release"}, [eco_m3v["iss_role"]["sk"]])),
        ("emp-lid", sl.sign_envelope({**rec_a1["payload"], "log_id": _h32("d21-m3e-l")}, [eco_m3v["iss_role"]["sk"]])),
        ("emp-dkey", sl.sign_envelope({**rec_a1["payload"], "denial_key": f"act:{_h32('d21-m3e-k')}|*"}, [eco_m3v["iss_role"]["sk"]])),
        ("emp-issuer", sl.sign_envelope({**rec_a1["payload"], "issuer": {**eco_m3v["iss_role_pin"], "name": "id/other-notary"}}, [eco_m3v["iss_role"]["sk"]])),
    ):
        ch_me, fp_me = _mk_m3_chain(m3e_tag, rb_e, a_empty=True)
        add(f"d21-fix28-m3-{m3e_tag}-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_me, "fraud": fp_me}, "ADMIT", None, f"D21-FIX-28: Mode 3 empty->populated {m3e_tag} convicts.")
    # Adjacent delta==1 empty -> reinstatement(state_seq=2) convicts (kills L11576!)
    rec_reinst_adj = sl.sign_envelope({
        "denial_key": dk_m3v, "genesis": GENESIS_MAIN, "issued_at": now0 - 100,
        "issuer": eco_m3v["iss_role_pin"], "log_id": eco_m3v["log_id"], "network": "main",
        "prev_record_id": _h32("d21-fake-prev"), "reason_code": "reinstated", "role": "notary",
        "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [eco_m3v["iss_role"]["sk"]])
    ch_m3_adj = copy.deepcopy(eco_m3v["chain_at_cp2"])
    kv_ra = {dk_m3v: sl.content_addr(rec_reinst_adj)}
    p2_ra = {**eco_m3v["cp2_env"]["payload"], "denials_root": sl.smt_root(kv_ra)}
    e2_ra = sl.sign_envelope(p2_ra, [eco_m3v["iss_role"]["sk"]])
    ch_m3_adj["txs"][eco_m3v["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(e2_ra)).hex()
    add(
        "d21-fix28-m3-emp-reinst-adj-admit", ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m3_adj,
            "fraud": {
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(eco_m3v["cp1_env"]["payload"]))], 0),
                "cp_a": eco_m3v["cp1_env"], "cp_a_txid": eco_m3v["cp1_tx"], "cp_b": e2_ra, "cp_b_txid": eco_m3v["cp2_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_m3v["gen_op"],
                "log_id": eco_m3v["log_id"], "network": "main", "rec_b": rec_reinst_adj, "role": "notary",
                "smt_proof_a": sl.smt_prove({}, dk_m3v), "smt_proof_b": sl.smt_prove(kv_ra, dk_m3v),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT", None,
        "D21-FIX-28: Mode 3 adjacent delta==1 empty->reinstatement(state_seq=2) convicts.",
    )

    # 7d. verify_statement closure (L13900-13902, L14008-14027, L14220-14229: junk device_proof, expected_policy 0x0b exact cutoff, foreign service, emergency-override boundaries!)
    add(
        "d21-fix28-stmt-junk-device-proof-non-fido2-ep-refuse",
        ["SL-IDEN-011"], "statement",
        {
            "chain": fx_oc["chain"], "device_proof": {},
            "expected_policy": {"m": 1, "pks": [fx_oc["_keys"]["alice_gr"]["xonly"]]},
            "statement": sl.sign_envelope(st_f2_base_p, [fx_oc["_keys"]["alice_gr"]["sk"]]),
        },
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D21-FIX-28: Non-FIDO2 expected_policy with junk device_proof={} MUST refuse DEVICE_UNAUTHORIZED.",
    )
    add(
        "d21-fix28-stmt-foreign-service-device-proof-refuse",
        ["SL-IDEN-011"], "statement",
        {
            "chain": fx_oc["chain"],
            "device_proof": oc_dproofs[0],
            "is_foreign_service": True,
            "owner_manifest": oc_man,
            "statement": sl.sign_envelope(st_f2_base_p, [k_oc_dev["sk"]]),
        },
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D21-FIX-28: Device-signed statement under is_foreign_service=True MUST refuse DEVICE_UNAUTHORIZED.",
    )
    # expected_policy with exact cutoff_height == tip_height in journal -> CRED_ISSUER_CLOSED (kills L14008 >= -> > & L14009!)
    j_ep_cl = sv.FencedJournal(_h32("d21-ep-cl-j"), chain_scope=("main", GENESIS_MAIN))
    j_ep_cl.record_closure(
        {"cutoff_height": int(fx_oc["chain"]["tip_height"]), "name": "id/alice", "policy_sha256": sv._policy_sha256({"m": 1, "pks": [fx_oc["_keys"]["alice_gr"]["xonly"]]}), "registration": fx_oc["_alice_reg"], "role": "grant", "subject_kind": "role"},
        "CRED_ISSUER_CLOSED", observed_at=now0 - 5, observed_height=int(fx_oc["chain"]["tip_height"]),
    )
    add(
        "d21-fix28-stmt-expected-policy-journal-cutoff-exact-refuse",
        ["SL-CONT-009"], "statement",
        {
            "chain": fx_oc["chain"],
            "expected_policy": {"m": 1, "pks": [fx_oc["_keys"]["alice_gr"]["xonly"]]},
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_ep_cl.entries], "journal_id": _h32("d21-ep-cl-j")},
            "statement": sl.sign_envelope(st_f2_base_p, [fx_oc["_keys"]["alice_gr"]["sk"]]),
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D21-FIX-28: expected_policy statement with journal CRED_ISSUER_CLOSED at exact tip_height == cutoff_height MUST refuse CRED_ISSUER_CLOSED.",
    )
    # expected_policy with on-chain 0x0b at exact tip_height == h_c -> CRED_ISSUER_CLOSED (kills L14011 >= -> > & L14022!)
    ch_ep_0b = copy.deepcopy(fx_oc["chain"])
    u_oc_prev = ch_ep_0b["names"]["id/alice"]["updates"][-1]
    h_tip_oc = int(ch_ep_0b["tip_height"])
    brk_ep_eq = {
        "compromised_policy": {"m": 1, "pks": [fx_oc["_keys"]["alice_gr"]["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": h_tip_oc,
        "issuer": {"name": "id/alice", "registration": fx_oc["_alice_reg"]},
        "name_input": {"txid": u_oc_prev["txid"], "vout": 0},
        "role": "grant", "type": "seallink-credential-break/1",
    }
    ch_ep_0b["names"]["id/alice"]["updates"].append({
        "confirmed_height": h_tip_oc, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_ep_eq).hex(), h_c=h_tip_oc).hex(),
        "output_script_hex": u_oc_prev["output_script_hex"], "owner_policy": u_oc_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_oc_prev["txid"], "vout": 0, "witness_policy": u_oc_prev["owner_policy"]},
        "txid": _h32("d21-ep-0b-eq"), "vout": 0,
    })
    add(
        "d21-fix28-stmt-expected-policy-onchain-0x0b-exact-refuse",
        ["SL-CONT-009"], "statement",
        {
            "chain": ch_ep_0b,
            "expected_policy": {"m": 1, "pks": [fx_oc["_keys"]["alice_gr"]["xonly"]]},
            "statement": sl.sign_envelope(st_f2_base_p, [fx_oc["_keys"]["alice_gr"]["sk"]]),
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D21-FIX-28: expected_policy statement with on-chain 0x0b at exact tip_height == h_c MUST refuse CRED_ISSUER_CLOSED.",
    )
    # Normal grant-signed statement with on-chain 0x0b at exact tip_height == h_c -> CRED_ISSUER_CLOSED (kills L14185 >= -> >!)
    add(
        "d21-fix28-stmt-grant-onchain-0x0b-exact-refuse",
        ["SL-CONT-009"], "statement",
        {
            "chain": ch_ep_0b,
            "statement": sl.sign_envelope(st_f2_base_p, [fx_oc["_keys"]["alice_gr"]["sk"]]),
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D21-FIX-28: Grant-signed statement with on-chain 0x0b at exact tip_height == h_c MUST refuse CRED_ISSUER_CLOSED.",
    )
    # root-cancel pending_override boundary checks (kills L14220-14229!)
    st_eo_p = {
        "genesis": GENESIS_MAIN, "issuer": oc_pin, "network": "main",
        "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1,
        "statement_kind": "root-cancel",
        "subject": {"host_id": "id/station-a", "override_id": _h32("d21-ov-1")},
        "type": "seallink-statement/1",
    }
    st_eo_env = sl.sign_envelope(st_eo_p, [fx_oc["_keys"]["alice_gr"]["sk"]])
    for eo_tag, po_obj, want_eo_v, want_eo_rc in (
        ("ok-before-eff", {"host_id": "id/station-a", "override_id": _h32("d21-ov-1"), "started_height": h_tip_oc - 1007}, "ADMIT", None),
        ("neg-start", {"host_id": "id/station-a", "override_id": _h32("d21-ov-1"), "started_height": -1}, "REFUSE", "MANIFEST_MISMATCH"),
        ("bad-ov-id", {"host_id": "id/station-a", "override_id": _h32("d21-ov-other"), "started_height": h_tip_oc - 5}, "REFUSE", "MANIFEST_MISMATCH"),
        ("bad-host-id", {"host_id": "id/station-other", "override_id": _h32("d21-ov-1"), "started_height": h_tip_oc - 5}, "REFUSE", "MANIFEST_MISMATCH"),
        ("bad-eff-h", {"effective_height": h_tip_oc + 1, "host_id": "id/station-a", "override_id": _h32("d21-ov-1"), "started_height": h_tip_oc - 5}, "REFUSE", "MANIFEST_MISMATCH"),
        ("exact-eff-h", {"host_id": "id/station-a", "override_id": _h32("d21-ov-1"), "started_height": h_tip_oc - 1008}, "REFUSE", "INVOKE_TIME_INVALID"),
    ):
        add(
            f"d21-fix28-stmt-override-cancel-{eo_tag}",
            ["SL-IDEN-011"], "statement",
            {"chain": fx_oc["chain"], "local_host_id": "id/station-a", "pending_override": po_obj, "statement": st_eo_env, "trust_root_pin": oc_pin},
            want_eo_v, want_eo_rc,
            f"D21-FIX-28: emergency-override-cancel pending_override check ({eo_tag}).",
        )

    # 7e. verify_migration activate + fencing_statement 6 single-field mismatches + predecessor_grant_seals 3 mismatches + propagation (kills ~20 sites in _is_mig_propagate_err!)
    mig_act_env, exp_act_base = _mk_mig_docs(src_a_pin, src_a_rcpt, src_b_pin, 20, "act-full")
    mid_act = mig_act_env["payload"]["migration_id"]
    p_seal_k = _kp("d21-mig-pseal")
    p_seal_pol = {"kind": "key", "pk": p_seal_k["comp"]}
    p_seal_cre_tx = _h32("d21-mig-pseal-cre")
    p_seal_sp_tx = _h32("d21-mig-pseal-sp")
    ch_mig_act = copy.deepcopy(fx_mig["chain"])
    ch_mig_act["txs"][p_seal_cre_tx] = {
        "confirmed_height": 749900, "inputs": [rm.make_policy_input(_h32("d21-mig-ps-f"), 0, p_seal_pol)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(p_seal_pol), "spent_by_txid": p_seal_sp_tx, "value_sat": 1000}},
    }
    ch_mig_act["txs"][_h32("d21-mig-ps-f")] = {"confirmed_height": 749800, "outputs": {"0": {"script_pubkey_hex": _spk_hex(p_seal_pol), "spent_by_txid": p_seal_cre_tx, "value_sat": 2000}}}
    ch_mig_act["txs"][p_seal_sp_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(p_seal_cre_tx, 0, p_seal_pol)], "outputs": {}}
    # Holder manifest already updated to point to dest_executor id/host-b!
    h_man_dest = {
        "network": "main", "owner": "id/alice",
        "providers": [{"label": "work", "provider": src_b_pin, "service_type": "mail"}],
        "seq": 2, "type": "seallink-manifest/1",
    }
    h_man_dest_h = sl.content_addr(h_man_dest)
    ch_mig_act["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_mig["_alice_reg"], fx_mig["_alice_owner_pol"],
        {"link": {"grant": fx_mig["_keys"]["alice_gr"]["xonly"]}, "m": {"h": h_man_dest_h, "s": 2}},
        first_height=748000, update_height=749000,
    )
    mig_act_mans = {**mig_mans, h_man_dest_h: h_man_dest}
    p_seals_list = [{"script_policy": p_seal_pol, "txid": p_seal_cre_tx, "vout": 0}]
    fence_p_ok = {
        "genesis": GENESIS_MAIN, "issuer": src_a_pin, "network": "main",
        "not_after": now0 + 600, "not_before": now0 - 60, "seq": 1, "statement_kind": "migration-fence",
        "subject": {
            "dest_executor": src_b_pin, "holder": mig_holder_pin,
            "inventory_sha256": mig_act_env["payload"]["inventory_sha256"],
            "migration_id": mid_act, "predecessor_grant_seals": p_seals_list,
            "source_journal_commitment": mig_act_env["payload"]["journal_commitment"],
            "source_journal_pos": 20,
        },
        "type": "seallink-statement/1",
    }
    fence_ok = sl.sign_envelope(fence_p_ok, [src_a_rcpt["sk"]])
    accept_ok = sl.sign_envelope({
        "genesis": GENESIS_MAIN, "issuer": src_b_pin, "network": "main",
        "not_after": now0 + 600, "not_before": now0 - 60, "seq": 1, "statement_kind": "migration-accept",
        "subject": {
            "fencing_statement_id": sl.object_id(fence_p_ok),
            "holder": mig_holder_pin, "inventory_sha256": mig_act_env["payload"]["inventory_sha256"],
            "migration_id": mid_act, "source_executor": src_a_pin,
        },
        "type": "seallink-statement/1",
    }, [src_b_rcpt["sk"]])
    h_assent_ok = sl.sign_envelope({
        "expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 60,
        "network": "main", "nonce": _h32("d21-mig-ha-n"), "party_id": "holder",
        "party_name": "id/alice", "party_role": "holder",
        "target_id": sl.object_id(mig_act_env["payload"]), "target_type": "seallink-migration/1",
        "type": "seallink-assent/1",
    }, [fx_mig["_keys"]["alice_gr"]["sk"]])
    exp_act_ok = {
        **exp_act_base,
        "fencing_statement": fence_ok,
    }
    add(
        "d21-fix28-migration-activate-full-admit",
        ["SL-SERV-003"], "migration",
        {
            "chain": ch_mig_act, "dest_accept_stmt": accept_ok, "export_bundle": exp_act_ok,
            "holder_assent": h_assent_ok, "journal": {"journal_id": _h32("d21-mig-act-ok")},
            "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
        },
        "ADMIT", None,
        "D21-FIX-28: Full migration activate with fencing_statement, spent predecessor_grant_seals, holder_assent, and dest_accept_stmt ADMITS.",
        module="service-migration",
    )
    # 6 single-field fencing_statement mismatches (kills L17809-17814!)
    for f_tag, f_p_mut, f_s_mut, f_sk in (
        ("kind", {"statement_kind": "profile-section", "body_sha256": _h32("d21-fb")}, {"section_kind": "org.seallink.profile/bio"}, src_a_rcpt["sk"]),
        ("issuer", {"issuer": src_b_pin}, None, src_b_rcpt["sk"]),
        ("mid", {}, {"migration_id": _h32("d21-wrong-mid")}, src_a_rcpt["sk"]),
        ("holder", {}, {"holder": {**mig_holder_pin, "name": "id/other-holder"}}, src_a_rcpt["sk"]),
        ("dest", {}, {"dest_executor": src_a_pin}, src_a_rcpt["sk"]),
        ("pos", {}, {"source_journal_pos": 19}, src_a_rcpt["sk"]),
    ):
        fp_bad = copy.deepcopy(fence_p_ok)
        fp_bad.update(f_p_mut)
        if f_s_mut is not None:
            if f_tag == "kind":
                fp_bad["subject"] = f_s_mut
            else:
                fp_bad["subject"].update(f_s_mut)
        add(
            f"d21-fix28-migration-fence-bad-{f_tag}-refuse",
            ["SL-SERV-003"], "migration",
            {
                "chain": ch_mig_act, "dest_accept_stmt": accept_ok,
                "export_bundle": {**exp_act_ok, "fencing_statement": sl.sign_envelope(fp_bad, [f_sk])},
                "holder_assent": h_assent_ok, "journal": {"journal_id": _h32(f"d21-mig-fb-{f_tag}")},
                "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
            },
            "REFUSE", "SERVICE_MIGRATION_INVALID",
            f"D21-FIX-28: Migration activate with mismatched fencing_statement ({f_tag}) MUST refuse SERVICE_MIGRATION_INVALID.",
            module="service-migration",
        )
    # 3 predecessor_grant_seals mismatches (wrong spk, non-Profile-W creation, unspent -> kills L17832-17834!)
    ch_ps_spk = copy.deepcopy(ch_mig_act); ch_ps_spk["txs"][p_seal_cre_tx]["outputs"]["0"]["script_pubkey_hex"] = _spk_hex(src_a_pol)
    ch_ps_nw = copy.deepcopy(ch_mig_act); ch_ps_nw["txs"][p_seal_cre_tx]["inputs"] = [{"prev_txid": _h32("d21-mig-ps-f"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    ch_ps_unsp = copy.deepcopy(ch_mig_act); ch_ps_unsp["txs"][p_seal_cre_tx]["outputs"]["0"].pop("spent_by_txid", None); ch_ps_unsp["txs"].pop(p_seal_sp_tx, None)
    for ps_tag, ps_ch in (("bad-spk", ch_ps_spk), ("non-w", ch_ps_nw), ("unspent", ch_ps_unsp)):
        add(
            f"d21-fix28-migration-pred-seal-{ps_tag}-refuse",
            ["SL-SERV-003"], "migration",
            {
                "chain": ps_ch, "dest_accept_stmt": accept_ok, "export_bundle": exp_act_ok,
                "holder_assent": h_assent_ok, "journal": {"journal_id": _h32(f"d21-mig-ps-{ps_tag}")},
                "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
            },
            "REFUSE", "SERVICE_MIGRATION_INVALID",
            f"D21-FIX-28: Migration activate with defective predecessor_grant_seals ({ps_tag}) MUST refuse SERVICE_MIGRATION_INVALID.",
            module="service-migration",
        )
    # Error propagation in verify_migration: holder 0x0b at exact tip_height == h_c -> CRED_ISSUER_CLOSED (kills L17928 & L17781!), MANIFEST_ROLLBACK, CHAIN_UNHEALTHY!
    ch_mig_0b = copy.deepcopy(ch_mig_act)
    u_ma_p = ch_mig_0b["names"]["id/alice"]["updates"][-1]
    h_tip_mig = int(ch_mig_0b["tip_height"])
    brk_mig_h = {
        "compromised_policy": {"m": 1, "pks": [fx_mig["_keys"]["alice_gr"]["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": h_tip_mig,
        "issuer": {"name": "id/alice", "registration": fx_mig["_alice_reg"]},
        "name_input": {"txid": u_ma_p["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1",
    }
    ch_mig_0b["names"]["id/alice"]["updates"].append({
        "confirmed_height": h_tip_mig, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_mig_h).hex(), h_c=h_tip_mig).hex(),
        "output_script_hex": u_ma_p["output_script_hex"], "owner_policy": u_ma_p["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_ma_p["txid"], "vout": 0, "witness_policy": u_ma_p["owner_policy"]},
        "txid": _h32("d21-mig-h-0b"), "vout": 0,
    })
    add(
        "d21-fix28-migration-holder-0x0b-exact-hc-refuse",
        ["SL-SERV-003", "SL-CONT-009"], "migration",
        {
            "chain": ch_mig_0b, "dest_accept_stmt": accept_ok, "export_bundle": exp_act_ok,
            "holder_assent": h_assent_ok, "journal": {"journal_id": _h32("d21-mig-0b-j")},
            "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D21-FIX-28: Migration activate MUST propagate holder CRED_ISSUER_CLOSED at exact tip_height == h_c.",
        module="service-migration",
    )
    j_mig_rb = sv.FencedJournal(_h32("d21-mig-mrb-j"), chain_scope=("main", GENESIS_MAIN))
    j_mig_rb.append("manifest-head", {"anchoring_txid": ch_mig_act["names"]["id/host-b"]["updates"][-1]["txid"], "manifest_sha256": _h32("d21-higher-man"), "name": "id/host-b", "registration": src_b_reg, "seq": 9})
    add(
        "d21-fix28-migration-dest-manifest-rollback-refuse",
        ["SL-SERV-003"], "migration",
        {
            "chain": ch_mig_act, "dest_accept_stmt": accept_ok, "export_bundle": exp_act_ok,
            "holder_assent": h_assent_ok,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_mig_rb.entries], "journal_id": _h32("d21-mig-mrb-j")},
            "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
        },
        "REFUSE", "MANIFEST_ROLLBACK",
        "D21-FIX-28: Migration activate MUST propagate dest_executor MANIFEST_ROLLBACK verbatim.",
        module="service-migration",
    )

    # 7f. verify_federation_disclosure ward / origin / pre-auth / pii_disclosure policy vectors (kills ~25 sites!)
    fx_fd = rm._base_invocation_fixture()
    ch_fd = copy.deepcopy(fx_fd["chain"])
    fd_rcpt_o, fd_rcpt_g = _kp("d21-fdr-o"), _kp("d21-fdr-g")
    fd_rcpt_pol = {"kind": "key", "pk": fd_rcpt_o["comp"]}
    fd_rcpt_reg = {"txid": _h32("d21-fdr-reg"), "vout": 0}
    ch_fd["names"]["id/fd-peer"] = sv.make_name_history(
        "id/fd-peer", fd_rcpt_reg, fd_rcpt_pol, {"link": {"grant": fd_rcpt_g["xonly"]}}, first_height=748000, update_height=749000,
    )
    fd_holder_pin = {"name": "id/alice", "owner_policy": fx_fd["_alice_owner_pol"], "registration": fx_fd["_alice_reg"]}
    fd_rcpt_pin = {"name": "id/fd-peer", "owner_policy": fd_rcpt_pol, "registration": fd_rcpt_reg}
    fd_rb = fx_fd["bundle"]["grants"][0]["payload"]["recent_block"]
    fd_seal_rev = copy.deepcopy(fx_fd["bundle"]["grants"][0]["payload"]["revocation"])
    fd_itx = fx_fd["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fd_gr_p = {
        "capabilities": [{
            "action": "mail/read",
            "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}],
            "target": "mailbox:id/alice:work",
        }],
        "executor": fx_fd["invocation"]["payload"]["executor"],
        "genesis": GENESIS_MAIN,
        "issuer": {**fd_holder_pin, "role_policy": {"m": 1, "pks": [fx_fd["_keys"]["alice_gr"]["xonly"]]}},
        "network": "main", "not_after_height": 755000, "not_before_height": int(ch_fd["blocks"][fd_rb]),
        "recent_block": fd_rb,
        "recipient": {"mode": "name", **fd_rcpt_pin},
        "revocation": fd_seal_rev,
        "type": "seallink-grant/1",
    }
    fd_gr_ok = sl.sign_envelope(fd_gr_p, [fx_fd["_keys"]["alice_gr"]["sk"]])
    fd_gid_ok = sl.object_id(fd_gr_p)
    ch_fd["txs"][fd_itx]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(fd_gr_ok), "grant_id": fd_gid_ok, "type": "seallink-issuance/1"}).hex()
    ).hex()
    fd_pol_base = {
        "local_executor_key": fd_gr_p["executor"]["key"],
        "local_executor_name": fx_fd["executor_cfg"]["name"],
        "trust_root_pin": fd_holder_pin,
        "trusted_peer_keys": {"id/fd-peer": {"m": 1, "pks": [fd_rcpt_g["xonly"]]}},
        "trusted_peers": ["id/fd-peer"],
    }
    # Forged autonomous grant signature -> WIRE_SIGNATURE (kills L18224!)
    add(
        "d21-fix28-fed-forged-grant-sig-refuse",
        ["SL-SERV-004"], "federation",
        {"chain": ch_fd, "expect_zero_writes": True, "grant": _corrupt_first_sig(fd_gr_ok), "journal": {"journal_id": _h32("d21-fd-fsig")}, "peer_ctx": {"issuance_txid": fd_itx, "peer_id": "id/fd-peer", "phase": "screening"}, "policy": fd_pol_base},
        "REFUSE", "WIRE_SIGNATURE",
        "D21-FIX-28: Federation disclosure with forged grant signature refuses WIRE_SIGNATURE with zero writes.",
        module="federated-screening",
    )
    # Ward grant (guardian_approvals) missing origin_bundle -> ORIGIN_UNVERIFIED, and with 0x13 _voluntary_rebinds -> ORIGIN_STATUS_INCOMPLETE (kills L18169!)
    fd_w_gr = sl.sign_guardian_envelope(
        {
            **{k: v for k, v in fd_gr_p.items() if k != "issuer"},
            "guardian_context": {"event_class": "effect_grant", "origin_id": _h32("d21-fd-woid"), "revision": 1, "ward_name": "id/alice"},
            "issuer": fd_holder_pin,
        },
        [{"guardian_name": "id/fd-peer", "revision": 1, "signers": [fd_rcpt_g["sk"]], "slot": 1}],
    )
    add(
        "d21-fix28-fed-ward-missing-origin-refuse",
        ["SL-SERV-004"], "federation",
        {"chain": ch_fd, "expect_zero_writes": True, "grant": fd_w_gr, "journal": {"journal_id": _h32("d21-fd-wmo")}, "peer_ctx": {"issuance_txid": fd_itx, "peer_id": "id/fd-peer", "phase": "screening"}, "policy": fd_pol_base},
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D21-FIX-28: Federation ward grant with no origin link or origin_bundle refuses ORIGIN_UNVERIFIED.",
        module="federated-screening",
    )
    ch_fd_13 = copy.deepcopy(ch_fd)
    u_fd_al = ch_fd_13["names"]["id/alice"]["updates"][-1]
    ch_fd_13["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749995, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x13, _h32("d21-fd-13c"), b2_reg_txid_hex=_h32("d21-fd-b2r"), b2_reg_vout=0, delay_blocks=144).hex(),
        "output_script_hex": u_fd_al["output_script_hex"], "owner_policy": u_fd_al["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_fd_al["txid"], "vout": 0, "witness_policy": u_fd_al["owner_policy"]},
        "txid": _h32("d21-fd-13tx"), "vout": 0,
    })
    # Pass a real schema-valid non-matching origin_bundle in peer_ctx so resolve_name allows _voluntary_rebinds and reaches L18169!
    other_ob_fd = rm._base_origin_fixture()["origin_bundle"]
    add(
        "d21-fix28-fed-ward-voluntary-rebind-origin-incomplete-refuse",
        ["SL-SERV-004"], "federation",
        {"chain": ch_fd_13, "expect_zero_writes": True, "grant": fd_w_gr, "journal": {"journal_id": _h32("d21-fd-wvr")}, "peer_ctx": {"issuance_txid": fd_itx, "origin_bundle": other_ob_fd, "peer_id": "id/fd-peer", "phase": "screening"}, "policy": fd_pol_base},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: Federation ward grant on name with unresolved 0x13 rebind and non-matching origin_bundle refuses ORIGIN_STATUS_INCOMPLETE.",
        module="federated-screening",
    )
    # pii_disclosure phase policy denials: missing disclosure_fields / bad peer_id / multi-hop route_hops (kills L18399, L18403, L18406!)
    for pii_tag, pii_pctx, pii_pol_extra in (
        ("no-fields", {"issuance_txid": fd_itx, "phase": "pii_disclosure", "peer_id": "id/fd-peer", "route_hops": [{"actor": "id/fd-peer"}]}, {}),
        ("wrong-peer", {"issuance_txid": fd_itx, "phase": "pii_disclosure", "peer_id": "id/other-peer", "route_hops": [{"actor": "id/fd-peer"}]}, {"disclosure_fields": {"email": _h32("d21-email-v")}}),
        ("multi-hop", {"issuance_txid": fd_itx, "phase": "pii_disclosure", "peer_id": "id/fd-peer", "route_hops": [{"actor": "id/fd-peer"}, {"actor": "id/hop-2"}]}, {"disclosure_fields": {"email": _h32("d21-email-v")}}),
    ):
        add(
            f"d21-fix28-fed-pii-policy-denied-{pii_tag}-refuse",
            ["SL-SERV-004"], "federation",
            {"chain": ch_fd, "expect_zero_writes": True, "grant": fd_gr_ok, "journal": {"journal_id": _h32(f"d21-fd-pii-{pii_tag}")}, "peer_ctx": pii_pctx, "policy": {**fd_pol_base, **pii_pol_extra}},
            "REFUSE", "FEDERATION_POLICY_DENIED",
            f"D21-FIX-28: Federation pii_disclosure policy denial ({pii_tag}) MUST refuse FEDERATION_POLICY_DENIED.",
            module="federated-screening",
        )

    # 7g. _validate_trusted_epoch_anchor schema-valid invalid TEAs (root_log_id == log_id with predecessor_log_id, seq > 4096 -> CHAIN_FRAME_INVALID!)
    add(
        "d21-fix28-tea-root-equals-log-with-predecessor-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ch_mh, "checkpoint": ho3["l2_cp2_env"], "checkpoint_txid": ho3["l2_cp2_tx"],
            "trusted_epoch_anchor": {**tea_l1_mh, "root_log_id": tea_l1_mh["log_id"]},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: TrustedEpochAnchor with predecessor_log_id set and root_log_id == log_id MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d21-fix28-tea-mismatched-log-id-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": eco_m4["chain_at_cp2"], "checkpoint": eco_m4["cp2_env"], "checkpoint_txid": eco_m4["cp2_tx"],
            "trusted_epoch_anchor": {**tea_skip, "log_id": _h32("d21-tea-bad-lid"), "root_log_id": _h32("d21-tea-bad-lid")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D21-FIX-28: TrustedEpochAnchor whose log_id disagrees with deterministic compute_log_id(...) MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 7h. _tx_bt (origin_status Profile W, binding/status seal SPK, B1 active-chain & h_bind boundary, negative MTP -> ~22 kills!)
    of_txb = rm._base_origin_fixture()
    ch_txb = of_txb["chain"]
    ob_txb = of_txb["origin_bundle"]
    pin_txb = of_txb["trusted_origin_issuer_pins"]
    # (1) origin anchor tx non-Profile-W -> CHAIN_TX_CONSTRUCTION (kills L5685 RR+WC!)
    ch_txb_nw_anc = copy.deepcopy(ch_txb)
    ch_txb_nw_anc["txs"][ob_txb["origin_anchor_txid"]]["inputs"] = [{"prev_txid": _h32("d21-leg-anc"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    add(
        "d21-fix28-orig-anchor-non-w-refuse", ["SL-ORIG-001", "SL-LDGR-014"], "origin_status",
        {"chain": ch_txb_nw_anc, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "CHAIN_TX_CONSTRUCTION",
        "D21-FIX-28: Origin anchor 0x09 tx failing Witness Profile W MUST refuse CHAIN_TX_CONSTRUCTION.",
    )
    # (2) historical at_height with origin anchor tx non-Profile-W -> CHAIN_TX_CONSTRUCTION (kills L5699 RR+WC!)
    add(
        "d21-fix28-orig-hist-anchor-non-w-refuse", ["SL-ORIG-001", "SL-LDGR-014"], "origin_status",
        {"at_height": int(ch_txb["txs"][ob_txb["origin_anchor_txid"]]["confirmed_height"]), "chain": ch_txb_nw_anc, "origin_bundle": {k: v for k, v in ob_txb.items() if k not in ("name_binding", "name_binding_txid")}, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "CHAIN_TX_CONSTRUCTION",
        "D21-FIX-28: Historical pre-binding origin anchor tx failing Profile W MUST refuse CHAIN_TX_CONSTRUCTION.",
    )
    # (3) missing name_binding_txid -> ORIGIN_BINDING_INVALID (kills L5724 RR+WC!)
    add(
        "d21-fix28-orig-missing-bind-txid-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_txb, "origin_bundle": {k: v for k, v in ob_txb.items() if k != "name_binding_txid"}, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D21-FIX-28: Live origin_bundle omitting name_binding_txid MUST refuse ORIGIN_BINDING_INVALID.",
    )
    # (4) confirmed binding_seal wrong SPK -> ORIGIN_BINDING_INVALID (kills L5745!)
    bseal_txid_t = ob_txb["origin"]["payload"]["binding_seal"]["txid"]
    bseal_vout_t = str(ob_txb["origin"]["payload"]["binding_seal"]["vout"])
    alt_spk_t = _spk_hex({"kind": "key", "pk": _kp("d21-txb-alt")["comp"]})
    ch_txb_bs_spk = copy.deepcopy(ch_txb)
    ch_txb_bs_spk["txs"][bseal_txid_t]["outputs"][bseal_vout_t]["script_pubkey_hex"] = alt_spk_t
    add(
        "d21-fix28-orig-bseal-wrong-spk-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_txb_bs_spk, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D21-FIX-28: Confirmed binding_seal with mismatched scriptPubKey MUST refuse ORIGIN_BINDING_INVALID.",
    )
    # (5) binding_seal creation tx non-Profile-W & bind_tx non-Profile-W -> CHAIN_TX_CONSTRUCTION (kills L5750, L5751 RR+WC!)
    ch_txb_bs_nw = copy.deepcopy(ch_txb)
    ch_txb_bs_nw["txs"][bseal_txid_t]["inputs"] = [{"prev_txid": _h32("d21-leg-bs"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    add(
        "d21-fix28-orig-bseal-tx-non-w-refuse", ["SL-ORIG-004", "SL-LDGR-014"], "origin_status",
        {"chain": ch_txb_bs_nw, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "CHAIN_TX_CONSTRUCTION",
        "D21-FIX-28: binding_seal creation tx failing Profile W MUST refuse CHAIN_TX_CONSTRUCTION.",
    )
    ch_txb_bt_nw = copy.deepcopy(ch_txb)
    ch_txb_bt_nw["txs"][ob_txb["name_binding_txid"]]["inputs"] = [{"prev_txid": bseal_txid_t, "prev_vout": int(bseal_vout_t), "script_sig_hex": "00", "witness": []}]
    add(
        "d21-fix28-orig-bind-tx-non-w-refuse", ["SL-ORIG-004", "SL-LDGR-014"], "origin_status",
        {"chain": ch_txb_bt_nw, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "CHAIN_TX_CONSTRUCTION",
        "D21-FIX-28: 0x0c name_binding tx failing Profile W MUST refuse CHAIN_TX_CONSTRUCTION.",
    )
    # (6) B1 missing blocks[bh] + non-FIRSTUPDATE op -> ORIGIN_STATUS_INCOMPLETE (kills L5761 RR+WC!)
    b1_nm_t = ob_txb["origin"]["payload"]["claims"]["intended_name"]
    ch_txb_b1_bh = copy.deepcopy(ch_txb)
    rm.normalize_chain_fixture(ch_txb_b1_bh, upgrade_witness_w=True, wire_context={"origin_bundle": ob_txb})
    b1_u0_bh = ch_txb_b1_bh["names"][b1_nm_t]["updates"][0]["block_hash"]
    ch_txb_b1_bh["blocks"].pop(b1_u0_bh, None)
    ch_txb_b1_bh["names"][b1_nm_t]["updates"][0]["op"] = "NAME_UPDATE"
    add(
        "d21-fix28-orig-b1-missing-block-hash-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_txb_b1_bh, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: B_1 update missing active-chain blocks[block_hash] MUST refuse ORIGIN_STATUS_INCOMPLETE before B_1 op check.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # (7) B1 with non-schema JCS at u[0] AND second update at exact h == h_bind -> ADMIT (kills L5771 <= -> < and L5773 > -> >=!)
    ch_txb_hbeq = copy.deepcopy(ch_txb)
    h_bind_t = int(ch_txb_hbeq["txs"][ob_txb["name_binding_txid"]]["confirmed_height"])
    u0_b1_t = ch_txb_hbeq["names"][b1_nm_t]["updates"][0]
    u0_b1_spk = sl.compile_script_policy(u0_b1_t["owner_policy"])[0]
    oid_txb = sl.object_id(ob_txb["origin"]["payload"])
    u0_b1_t["output_script_hex"] = sl.encode_name_output(
        "NAME_FIRSTUPDATE", u0_b1_spk, name=b1_nm_t.encode("utf-8"), rand=b"\x44" * 20,
        value=sl.jcs_encode({"link": {"notary": "not-64-hex", "origin": oid_txb}}),
    ).hex()
    u1_b1_t = ch_txb_hbeq["names"][b1_nm_t]["updates"][1]
    u1_b1_t["confirmed_height"] = h_bind_t
    u1_b1_t.pop("block_hash", None)
    add(
        "d21-fix28-orig-b1-superseded-at-exact-h-bind-admit", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_txb_hbeq, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "ADMIT_WARD", None,
        "D21-FIX-28: B_1 NAME_FIRSTUPDATE superseded by a confirmed update at exact h == h_bind uses JCS-only value parsing -> ADMIT_WARD.",
    )
    # (8) status_seal wrong SPK & non-Profile-W creation tx -> ORIGIN_STATUS_INCOMPLETE (kills L5828, L5829!)
    sseal_txid_t = ob_txb["origin"]["payload"]["status_seal"]["txid"]
    sseal_vout_t = str(ob_txb["origin"]["payload"]["status_seal"]["vout"])
    ch_txb_ss_spk = copy.deepcopy(ch_txb); ch_txb_ss_spk["txs"][sseal_txid_t]["outputs"][sseal_vout_t]["script_pubkey_hex"] = alt_spk_t
    add(
        "d21-fix28-orig-sseal-wrong-spk-refuse", ["SL-ORIG-005"], "origin_status",
        {"chain": ch_txb_ss_spk, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: Confirmed status_seal with mismatched scriptPubKey MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )
    ch_txb_ss_nw = copy.deepcopy(ch_txb)
    ch_txb_ss_nw["txs"][sseal_txid_t]["inputs"] = [{"prev_txid": _h32("d21-leg-ss"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    add(
        "d21-fix28-orig-sseal-non-w-refuse", ["SL-ORIG-005", "SL-LDGR-014"], "origin_status",
        {"_preserve_bad_witness_txids": [sseal_txid_t], "chain": ch_txb_ss_nw, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: status_seal creation tx failing Profile W MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )
    # (9) status_seal spend non-Profile-W -> ORIGIN_STATUS_INCOMPLETE (kills L5854!)
    ch_txb_ssp_nw = copy.deepcopy(ch_txb)
    sp_nw_tx = _h32("d21-ssp-nw")
    ch_txb_ssp_nw["txs"][sseal_txid_t]["outputs"][sseal_vout_t]["spent_by_txid"] = sp_nw_tx
    ch_txb_ssp_nw["txs"][sp_nw_tx] = {"confirmed_height": 749500, "inputs": [{"prev_txid": sseal_txid_t, "prev_vout": int(sseal_vout_t), "script_sig_hex": "00", "witness": []}], "opreturn_hex": sl.encode_opreturn(0x09, _h32("d21-end-ca")).hex(), "outputs": {}}
    add(
        "d21-fix28-orig-sseal-spend-non-w-refuse", ["SL-ORIG-005", "SL-LDGR-014"], "origin_status",
        {"_preserve_bad_witness_txids": [sp_nw_tx], "chain": ch_txb_ssp_nw, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: status_seal spend failing Profile W MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )

    # 7i. tier2_name_history pagination, next_cursor, expected_cursor, max_history_steps & writer_verified closure (_compile_t2_owner_spk: ~26 kills!)
    # Build a 2-update SegWit Tier-2 chain (block 1: NAME_FIRSTUPDATE, block 2: owner-authored NAME_UPDATE)
    pr_sw2, hdr_sw2 = bd11._build_synthetic_spv_proof(
        "d21-m7-sw-u2", t2_pol, [t2_k["sk"]], "id/d21-m7", "{}",
        block_height=2, op_kind="NAME_UPDATE",
        prev_block_hash_le=sl.dsha256(hdr_sw), header_version=(0x0001 << 16) | 4,
        block_time=1795220010, prev_raw_override=bytes.fromhex(pr_sw["tx_hex"]),
    )
    sw_hdrs_p1 = [{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_sw.hex(), "height": 1}]
    sw_hdrs_p2 = [{"header_hex": hdr_sw.hex(), "height": 1}, {"header_hex": hdr_sw2.hex(), "height": 2}]
    sw_hdrs_full = sw_hdrs_p1 + [{"header_hex": hdr_sw2.hex(), "height": 2}]
    tc_sw_h1 = {
        "block_hash": sl.dsha256(hdr_sw)[::-1].hex(), "epoch_start_time": 1296688602,
        "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1296688602, 1795220000],
    }
    cur_p1_ok = {
        "custody_broken": False, "entries_seen": 1, "height": 1, "last_block_hash": pr_sw["block_hash"], "name": "id/d21-m7", "owner_policy": t2_pol,
        "registration": sw_reg, "registration_height": 1, "h_seg": 1, "last_tx_index": 1, "tip_value_validated": True,
        "txid": sw_txid, "vout": 0, "writer_verified": True,
    }
    pg_sw_p1_ok = {
        "genesis": GENESIS_REGTEST, "has_more": True, "headers": sw_hdrs_p1,
        "limit": 1, "name": "id/d21-m7", "network": "regtest", "next_cursor": cur_p1_ok,
        "registration": sw_reg, "type": "seallink-tier2-name-history/1", "updates": [pr_sw],
    }
    pg_sw_p2_ok = {
        "cursor_height": 1, "cursor_owner_policy": t2_pol, "cursor_txid": sw_txid, "cursor_vout": 0,
        "genesis": GENESIS_REGTEST, "has_more": False, "headers": sw_hdrs_p2,
        "limit": 1, "name": "id/d21-m7", "network": "regtest",
        "registration": sw_reg, "type": "seallink-tier2-name-history/1", "updates": [pr_sw2],
    }
    add(
        "d21-fix28-t2-page1-valid-admit", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_sw_p1_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT", None, "D21-FIX-28: Valid Tier-2 Page 1 with next_cursor ADMITS.", module="artifact-notarization",
    )
    add(
        "d21-fix28-t2-page2-valid-admit", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_cursor": cur_p1_ok, "expected_owner_policy": t2_pol, "page": pg_sw_p2_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
        "ADMIT", None, "D21-FIX-28: Valid Tier-2 Page 2 resuming from expected_cursor ADMITS.", module="artifact-notarization",
    )
    # next_cursor single-field mismatches on Page 1 (kills L13269..L13291!)
    for nc_tag, nc_mut in (
        ("name", {"name": "id/wrong-nm"}),
        ("reg", {"registration": {"txid": _h32("d21-nc-wreg"), "vout": 0}}),
        ("entries-seen", {"entries_seen": 2}),
        ("writer-verified", {"writer_verified": False}),
        ("height", {"height": 2}),
        ("txid", {"txid": _h32("d21-nc-wtx")}),
        ("vout", {"vout": 1}),
    ):
        add(
            f"d21-fix28-t2-p1-bad-next-cursor-{nc_tag}-refuse", ["SL-ARTF-005"], "tier2_name_history",
            {"expected_owner_policy": t2_pol, "page": {**pg_sw_p1_ok, "next_cursor": {**cur_p1_ok, **nc_mut}}, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
            "REFUSE", "TICKET_PROOF_INVALID",
            f"D21-FIX-28: Tier-2 Page 1 next_cursor mismatch ({nc_tag}) MUST refuse TICKET_PROOF_INVALID.",
            module="artifact-notarization",
        )
    # expected_cursor & cursor_* mismatches on Page 2 (kills L13088, L13094, L13098, L13099, L13113, L13114!)
    add(
        "d21-fix28-t2-p2-missing-expected-cursor-refuse", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_sw_p2_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D21-FIX-28: Continuation Page 2 presented without expected_cursor MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d21-fix28-t2-p2-missing-page-cursor-refuse", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_cursor": cur_p1_ok, "expected_owner_policy": t2_pol, "page": {k: v for k, v in pg_sw_p2_ok.items() if not k.startswith("cursor_")}, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D21-FIX-28: Continuation Page 2 omitting cursor_* while expected_cursor is given MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    for ec_tag, ec_mut, pg_mut_2 in (
        ("ec-name", {"name": "id/wrong-ec"}, {}),
        ("ec-reg", {"registration": {"txid": _h32("d21-ec-wreg"), "vout": 0}}, {}),
        ("pg-txid", {}, {"cursor_txid": _h32("d21-ec-wtx")}),
        ("pg-vout", {}, {"cursor_vout": 1}),
    ):
        add(
            f"d21-fix28-t2-p2-cursor-mismatch-{ec_tag}-refuse", ["SL-ARTF-005"], "tier2_name_history",
            {"expected_cursor": {**cur_p1_ok, **ec_mut}, "expected_owner_policy": t2_pol, "page": {**pg_sw_p2_ok, **pg_mut_2}, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
            "REFUSE", "TICKET_PROOF_INVALID",
            f"D21-FIX-28: Tier-2 Page 2 cursor mismatch ({ec_tag}) MUST refuse TICKET_PROOF_INVALID.",
            module="artifact-notarization",
        )
    # max_history_steps exact boundary on Tier-2 (entries_seen=1 + 1 == 2 -> ADMIT; max_history_steps=1 -> NAME_HISTORY_UNAVAILABLE; kills L13136/13137!)
    add(
        "d21-fix28-t2-max-history-steps-exact-admit", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_cursor": cur_p1_ok, "expected_owner_policy": t2_pol, "max_history_steps": 2, "page": pg_sw_p2_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
        "ADMIT", None, "D21-FIX-28: Tier-2 entries_seen + len(updates) == max_history_steps (2 == 2) ADMITS.", module="artifact-notarization",
    )
    add(
        "d21-fix28-t2-max-history-steps-exceeded-refuse", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_cursor": cur_p1_ok, "expected_owner_policy": t2_pol, "max_history_steps": 1, "page": pg_sw_p2_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_sw_h1},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D21-FIX-28: Tier-2 entries_seen + len(updates) > max_history_steps (2 > 1) MUST refuse NAME_HISTORY_UNAVAILABLE.", module="artifact-notarization",
    )
    # Terminal final_owner_spk != expected_owner_policy -> TICKET_PROOF_INVALID (kills L13319!) & require_writer=True on non-self-funded -> NAME_WRITER_UNVERIFIED (kills L13322!)
    add(
        "d21-fix28-t2-final-owner-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": {"kind": "key", "pk": _kp("d21-t2-other")["comp"]}, "page": pg_sw_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE", "TICKET_PROOF_INVALID", "D21-FIX-28: Tier-2 terminal final_owner_policy mismatch MUST refuse TICKET_PROOF_INVALID.", module="artifact-notarization",
    )
    pg_leg_ok = {
        **pg_lg_bad,
        "updates": [{**pr_lg_bad, "txid_branch": [cb_lg_txid_le[::-1].hex()]}],
    }
    add(
        "d21-fix28-t2-require-writer-unverified-refuse", ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_leg_ok, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_writer": True},
        "REFUSE", "NAME_WRITER_UNVERIFIED", "D21-FIX-28: Tier-2 non-self-funded LegacyFirstUpdateProof with require_writer=True MUST refuse NAME_WRITER_UNVERIFIED.", module="artifact-notarization",
    )

    # 7j. verify_federation_disclosure L18399 / L18403 / L18445..L18449 (pii_disclosure WITH valid approval_command + single-field mismatches!)
    fd_df = {"email": _h32("d21-fd-email")}
    fd_exp_fsha = sl.pii_disclosure_digest("id/alice", "id/fd-peer", fx_fd["executor_cfg"]["name"], fd_df)
    fd_oc_cmd_p = {
        "arguments": {"fields_sha256": fd_exp_fsha, "grant_id": fd_gid_ok, "recipient_name": "id/fd-peer", "route_mode": "direct"},
        "command": "approve-pii-disclosure", "exp": now0 + 600, "genesis": GENESIS_MAIN,
        "iat": now0 - 10, "level": 2, "network": "main", "nonce": _h32("d21-fd-oc-n"),
        "owner": "id/alice", "target_executor": fx_fd["executor_cfg"]["name"], "type": "seallink-owner-command/1",
    }
    fd_oc_cmd_ok = sl.sign_envelope(fd_oc_cmd_p, [k_oc_dev["sk"]])
    # Attach oc_man (with sets.devices for k_oc_dev) onto id/alice in ch_fd_pii!
    ch_fd_pii = copy.deepcopy(ch_fd)
    ch_fd_pii["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_fd["_alice_reg"], fx_fd["_alice_owner_pol"],
        {"link": {"grant": fx_fd["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(oc_man), "s": 1}},
        first_height=748000, update_height=749000,
    )
    ch_fd_pii["txs"][oc_dseal_tx] = copy.deepcopy(fx_oc["chain"]["txs"][oc_dseal_tx])
    fd_pii_pctx_ok = {
        "approval_command": fd_oc_cmd_ok, "device_proof": oc_dproofs[0], "issuance_txid": fd_itx,
        "peer_id": "id/fd-peer", "phase": "pii_disclosure", "route_hops": [{"actor": "id/fd-peer", "role": "recipient"}],
    }
    fd_pii_pol_ok = {**fd_pol_base, "disclosure_fields": fd_df}
    add(
        "d21-fix28-fed-pii-full-admit", ["SL-SERV-004"], "federation",
        {"chain": ch_fd_pii, "grant": fd_gr_ok, "journal": {"journal_id": _h32("d21-fd-pii-ok")}, "manifests": {sl.content_addr(oc_man): oc_man}, "peer_ctx": fd_pii_pctx_ok, "policy": fd_pii_pol_ok},
        "ADMIT", None, "D21-FIX-28: Valid Phase-2 pii_disclosure with L2 approve-pii-disclosure owner command ADMITS.", module="federated-screening",
    )
    # Missing policy.disclosure_fields -> L18399; mismatched peer_ctx.fields_sha256 -> L18403; bad approval_command args -> L18445-18449!
    add(
        "d21-fix28-fed-pii-missing-pol-df-refuse", ["SL-SERV-004"], "federation",
        {"chain": ch_fd_pii, "expect_zero_writes": True, "grant": fd_gr_ok, "journal": {"journal_id": _h32("d21-fd-pii-ndf")}, "manifests": {sl.content_addr(oc_man): oc_man}, "peer_ctx": fd_pii_pctx_ok, "policy": fd_pol_base},
        "REFUSE", "FEDERATION_POLICY_DENIED", "D21-FIX-28: Phase-2 pii_disclosure missing verifier-local policy.disclosure_fields MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening",
    )
    add(
        "d21-fix28-fed-pii-bad-peer-fsha-refuse", ["SL-SERV-004"], "federation",
        {"chain": ch_fd_pii, "expect_zero_writes": True, "grant": fd_gr_ok, "journal": {"journal_id": _h32("d21-fd-pii-bfsha")}, "manifests": {sl.content_addr(oc_man): oc_man}, "peer_ctx": {**fd_pii_pctx_ok, "fields_sha256": _h32("d21-wrong-fsha")}, "policy": fd_pii_pol_ok},
        "REFUSE", "FEDERATION_POLICY_DENIED", "D21-FIX-28: Phase-2 pii_disclosure with mismatched peer_ctx.fields_sha256 MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening",
    )
    for ca_tag, ca_mut in (
        ("grant-id", {"grant_id": _h32("d21-wrong-gid")}),
        ("rcpt", {"recipient_name": "id/other-peer"}),
        ("fsha", {"fields_sha256": _h32("d21-wrong-arg-fsha")}),
    ):
        bad_cmd = sl.sign_envelope({**fd_oc_cmd_p, "arguments": {**fd_oc_cmd_p["arguments"], **ca_mut}}, [k_oc_dev["sk"]])
        add(
            f"d21-fix28-fed-pii-bad-cmd-{ca_tag}-refuse", ["SL-SERV-004"], "federation",
            {"chain": ch_fd_pii, "expect_zero_writes": True, "grant": fd_gr_ok, "journal": {"journal_id": _h32(f"d21-fd-pii-bc-{ca_tag}")}, "manifests": {sl.content_addr(oc_man): oc_man}, "peer_ctx": {**fd_pii_pctx_ok, "approval_command": bad_cmd}, "policy": fd_pii_pol_ok},
            "REFUSE", "FEDERATION_POLICY_DENIED", f"D21-FIX-28: Phase-2 pii_disclosure approval_command arg mismatch ({ca_tag}) MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening",
        )

    # 7k. Exact Boundary Sweep (L8485, L10469, L11217, L16511+L16518, L17773, L5515, L5532, L3359, L3585, L14220, L5161!)
    # (1) L8485: verify_assent expires_at == issued_at with confirmed assent_anchor_txid -> CONTRACT_ASSENT_INVALID
    a0_cf = fx_cf["bundle"]["contract_assents"][0]
    a0_zero_p = {**a0_cf["payload"], "expires_at": a0_cf["payload"]["issued_at"]}
    a0_zero_env = sl.sign_envelope(a0_zero_p, [fx_cf["_keys"]["alice_gr"]["sk"]])
    a0_anc_tx = _h32("d21-a0-zero-anc")
    ch_cf_z = copy.deepcopy(fx_cf["chain"])
    ch_cf_z["txs"][a0_anc_tx] = {"block_hash": _h32("d21-a0-z-bh"), "confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a0_zero_env)).hex(), "outputs": {}}
    add(
        "d21-fix28-bnd-assent-zero-lifetime-refuse", ["SL-CONT-002"], "assent",
        {"assent": a0_zero_env, "assent_anchor_txid": a0_anc_tx, "chain": ch_cf_z, "contract": fx_cf["bundle"]["contract"]},
        "REFUSE", "CONTRACT_ASSENT_INVALID", "D21-FIX-28: Assent with expires_at == issued_at MUST refuse CONTRACT_ASSENT_INVALID (L8485 boundary).",
    )
    # (2) L10469: verify_log_checkpoint with tea.seq == p.seq (non-identical anchor txid) -> CHAIN_FRAME_INVALID
    tea_at_cp2 = {
        "checkpoint_state_id": _h32("d21-tea-other-sid"),
        "checkpoint_txid": _h32("d21-tea-other-cp2"),
        "checkpoints_root": eco_m4["cp2_env"]["payload"]["checkpoints_root"],
        "denials_root": eco_m4["cp2_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": eco_m4["gen_op"], "issuer_name": eco_m4["iss_role_pin"]["name"],
        "issuer_registration": eco_m4["iss_role_pin"]["registration"], "log_id": eco_m4["log_id"],
        "log_root_height": int(eco_m4["chain_at_cp2"]["txs"][eco_m4["cp1_tx"]]["confirmed_height"]),
        "next_log_policy": eco_m4["seal_pol"], "next_log_vout": 1, "root_log_id": eco_m4["log_id"],
        "seq": 2, "terminal": False,
    }
    add(
        "d21-fix28-bnd-tea-seq-eq-cp-refuse", ["SL-CONT-013"], "log_checkpoint",
        {"chain": eco_m4["chain_at_cp2"], "checkpoint": eco_m4["cp2_env"], "checkpoint_txid": eco_m4["cp2_tx"], "trusted_epoch_anchor": tea_at_cp2},
        "REFUSE", "CHAIN_FRAME_INVALID", "D21-FIX-28: verify_log_checkpoint with p.seq == trusted_epoch_anchor.seq MUST refuse CHAIN_FRAME_INVALID (L10469).",
    )
    # (3) L11217: log_fraud with tea.seq == cp_a.seq (cp1 == seq 1) -> ADMIT!
    tea_at_m3_cp1 = {
        "checkpoint_state_id": sl.checkpoint_state_id(eco_m3v["cp1_env"]["payload"]),
        "checkpoint_txid": eco_m3v["cp1_tx"],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": eco_m3v["cp1_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": eco_m3v["gen_op"], "issuer_name": eco_m3v["iss_role_pin"]["name"],
        "issuer_registration": eco_m3v["iss_role_pin"]["registration"], "log_id": eco_m3v["log_id"],
        "log_root_height": int(eco_m3v["chain_at_cp1"]["txs"][eco_m3v["cp1_tx"]]["confirmed_height"]),
        "next_log_policy": eco_m3v["seal_pol"], "next_log_vout": 1, "root_log_id": eco_m3v["log_id"],
        "seq": 1, "terminal": False,
    }
    add(
        "d21-fix28-bnd-fraud-tea-seq-eq-cp-a-admit", ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m3_adj,
            "fraud": {
                "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(eco_m3v["cp1_env"]["payload"]))], 0),
                "cp_a": eco_m3v["cp1_env"], "cp_a_txid": eco_m3v["cp1_tx"], "cp_b": e2_ra, "cp_b_txid": eco_m3v["cp2_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_m3v["gen_op"],
                "log_id": eco_m3v["log_id"], "network": "main", "rec_b": rec_reinst_adj, "role": "notary",
                "smt_proof_a": sl.smt_prove({}, dk_m3v), "smt_proof_b": sl.smt_prove(kv_ra, dk_m3v),
                "type": "seallink-log-fraud/1",
            },
            "trusted_epoch_anchor": tea_at_m3_cp1,
        },
        "ADMIT", None, "D21-FIX-28: log_fraud with cp_a == trusted_epoch_anchor (seq 1 == seq 1) ADMITS cleanly (L11217 boundary).",
    )
    # (4) L16920 + L16927 + L17242/L17243 + L17402/17409/17411/17412:
    # (4a) D22-FIX-17 (SPEC-06 §5.1 Step 5): op="extend" at exact decision_now == existing.exp on clean unspent chain MUST refuse SESSION_INVALID (kills >= -> > at L16920!)
    ch_se_eq_exp = copy.deepcopy(fx_se["chain"])
    ch_se_eq_exp["now"] = so_open["payload"]["exp"]
    ch_se_eq_exp["tip_header_time"] = so_open["payload"]["exp"] - 30
    ch_se_eq_exp["tip_median_time_past"] = so_open["payload"]["exp"] - 60
    ch_se_eq_exp["tip_first_sight"] = so_open["payload"]["exp"] - 10
    ch_se_eq_exp["credible_utc_interval"] = [so_open["payload"]["exp"] - 60, so_open["payload"]["exp"] + 60]
    so_ext_at_exp = sl.sign_envelope({**so_open["payload"], "exp": so_open["payload"]["exp"] + 300, "iat": so_open["payload"]["exp"] - 10, "nonce": _h32("d21-se-n-eq"), "op": "extend", "session_id": sid_se}, [k_se_auth2["sk"]])
    add(
        "d21-fix28-bnd-session-extend-at-exact-exp-and-closure-refuse", ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": fx_se["executor_cfg"],
            "journal": {"journal_id": _h32("d21-se-bnd-j")},
            "steps": [
                {"bearer_token": tok_se1, "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "open", "session_open": so_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bearer_token": tok_se2, "bundle": b_se_b, "chain": ch_se_eq_exp, "kind": "session_open", "label": "extend-exact-exp", "session_open": so_ext_at_exp, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None, "D21-FIX-28 / D22-FIX-17: op='extend' at exact decision_now == existing.exp refuses SESSION_INVALID at Step 5 (L16920 >= boundary).", module="bearer-sessions",
    )
    # Variant 2: Durable journal closure on opener_auth_seal persisted via extend -> subsequent extend by Device B on unspent chain hits L16927 SESSION_INVALID, and re-open by Device A hits SEAL_SPENT!
    so_ext_b2 = sl.sign_envelope({**so_open["payload"], "exp": now0 + 510, "nonce": _h32("d21-se-n2b2"), "op": "extend", "session_id": sid_se}, [k_se_auth2["sk"]])
    so_open_a2 = sl.sign_envelope({**so_open["payload"], "nonce": _h32("d21-se-n1a2")}, [k_se_auth["sk"]])
    add(
        "d21-fix28-session-extend-journal-closure-opener-seal-refuse", ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": fx_se["executor_cfg"],
            "journal": {"journal_id": _h32("d21-se-cl-j2")},
            "steps": [
                {"bearer_token": tok_se1, "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "open-clean", "session_open": so_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bearer_token": tok_se2, "bundle": b_se_b, "chain": ch_se_rev, "kind": "session_open", "label": "extend-persists-opener-seal-closure", "session_open": so_ext_b, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"bearer_token": _h32("d21-se-tok3"), "bundle": b_se_b, "chain": fx_se["chain"], "kind": "session_open", "label": "extend-hits-durable-closure-on-unspent-chain", "session_open": so_ext_b2, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"bearer_token": _h32("d21-se-tok4"), "bundle": b_se, "chain": fx_se["chain"], "kind": "session_open", "label": "reopen-hits-durable-auth-seal-closure", "session_open": so_open_a2, "want_refusal": "SEAL_SPENT", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None, "D21-FIX-28 / D22-FIX-17: Durable journal closure on opener_auth_seal refuses SESSION_INVALID on sibling extend (L16927) and SEAL_SPENT on reopen even against an unspent chain.", module="bearer-sessions",
    )
    # Variant 3: Direct bearer_session with durable closure & CHAIN_OBSERVATION_VOID propagation + agent/brief & agent/tool raw_brief_hex / raw_input_hex / executed_resource_path mismatches (kills L17242, L17243, L17402, L17409, L17411, L17412!)
    fx_ag_bs = rm._base_invocation_fixture()
    k_ag_hgr = _kp("d21-ag-hgr")
    ag_tgt = "station:id/mail-host-a:worker"
    ag_g_p = copy.deepcopy(fx_ag_bs["bundle"]["grants"][0]["payload"])
    ag_g_p["issuer"] = {"name": "id/mail-host-a", "owner_policy": fx_ag_bs["_host_owner_pol"], "registration": fx_ag_bs["_host_reg"], "role_policy": {"m": 1, "pks": [k_ag_hgr["xonly"]]}}
    ag_g_p["capabilities"] = [
        {"action": "agent/brief", "quotas": [{"kind": "seallink/count", "max": "5", "resource": ag_tgt, "unit": "starts", "window": "seconds:3600"}], "target": ag_tgt, "where": {}},
        {"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": "5", "resource": ag_tgt, "unit": "calls", "window": "seconds:3600"}], "target": ag_tgt, "where": {}},
    ]
    ag_g = sl.sign_envelope(ag_g_p, [k_ag_hgr["sk"]])
    ag_gid = sl.object_id(ag_g["payload"])
    ag_itx = fx_ag_bs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_ag_bs["chain"]["txs"][ag_itx]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(ag_g), "grant_id": ag_gid, "type": "seallink-issuance/1"}).hex()
    ).hex()
    ag_cfg = {**fx_ag_bs["executor_cfg"], "actions": ["agent/brief", "agent/tool"], "service_type": "agent-session"}
    ag_host_man = copy.deepcopy(fx_ag_bs["_host_man"])
    ag_host_man["service"]["actions"] = ["agent/brief", "agent/tool"]
    ag_host_man["service"]["service_type"] = "agent-session"
    ag_hm_ca = sl.content_addr(ag_host_man)
    fx_ag_bs["chain"]["names"]["id/mail-host-a"] = sv.make_name_history(
        "id/mail-host-a", fx_ag_bs["_host_reg"], fx_ag_bs["_host_owner_pol"],
        {"link": {"grant": k_ag_hgr["xonly"]}, "m": {"h": ag_hm_ca, "s": 1}}, first_height=748000, update_height=749000,
    )
    ag_b = {**fx_ag_bs["bundle"], "grants": [ag_g], "manifests": {**fx_ag_bs["bundle"]["manifests"], ag_hm_ca: ag_host_man}}
    so_ag_open = sl.sign_envelope({
        "executor": fx_ag_bs["invocation"]["payload"]["executor"], "exp": now0 + 300, "genesis": GENESIS_MAIN,
        "iat": now0 - 10, "network": "main", "nonce": _h32("d21-ag-bs-n1"), "op": "open",
        "proof_path": [{"grant_id": ag_gid, "issuance_txid": ag_itx}],
        "quotas": ag_g_p["capabilities"][0]["quotas"] + ag_g_p["capabilities"][1]["quotas"],
        "slot_binding": "slot:d21-ag", "type": "seallink-session-open/1",
    }, [fx_ag_bs["_keys"]["agent_req"]["sk"]])
    tok_ag = _h32("d21-ag-bs-tok")
    good_brief_b = b"brief-payload-ok"
    good_inp_b = b"tool-input-ok"
    add(
        "d21-fix28-bearer-agent-brief-tool-raw-bindings-refuse", ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": ag_cfg, "journal": {"journal_id": _h32("d21-ag-bs-j")},
            "steps": [
                {"bearer_token": tok_ag, "bundle": ag_b, "chain": fx_ag_bs["chain"], "kind": "session_open", "label": "open-ag", "session_open": so_ag_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"action": "agent/brief", "arguments": {"brief_sha256": sl.sha256(good_brief_b).hex(), "max_duration_sec": "60", "task_id": "t1"}, "chain": fx_ag_bs["chain"], "executor_cfg": ag_cfg, "grant_env": ag_g, "kind": "bearer_session", "label": "brief-bad-sha", "manifests": ag_b["manifests"], "raw_brief_hex": b"tampered".hex(), "slot_binding": "slot:d21-ag", "target": ag_tgt, "token": tok_ag, "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE"},
                {"action": "agent/tool", "arguments": {"input_sha256": sl.sha256(good_inp_b).hex(), "max_output_bytes": "1024", "resource_path": "/safe/path", "tool_name": "grep"}, "chain": fx_ag_bs["chain"], "executor_cfg": ag_cfg, "grant_env": ag_g, "kind": "bearer_session", "label": "tool-bad-inp", "manifests": ag_b["manifests"], "raw_input_hex": b"tampered".hex(), "slot_binding": "slot:d21-ag", "target": ag_tgt, "token": tok_ag, "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE"},
                {"action": "agent/tool", "arguments": {"input_sha256": sl.sha256(good_inp_b).hex(), "max_output_bytes": "1024", "resource_path": "/safe/path", "tool_name": "grep"}, "chain": fx_ag_bs["chain"], "executed_resource_path": "/etc/passwd", "executor_cfg": ag_cfg, "grant_env": ag_g, "kind": "bearer_session", "label": "tool-bad-path", "manifests": ag_b["manifests"], "raw_input_hex": good_inp_b.hex(), "slot_binding": "slot:d21-ag", "target": ag_tgt, "token": tok_ag, "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE"},
                {"action": "agent/tool", "arguments": {"input_sha256": sl.sha256(good_inp_b).hex(), "max_output_bytes": "1024", "resource_path": "/safe/path", "tool_name": "grep"}, "chain": fx_ag_bs["chain"], "executed_resource_path": "/safe/path", "executor_cfg": ag_cfg, "grant_env": ag_g, "kind": "bearer_session", "label": "tool-ok", "manifests": ag_b["manifests"], "raw_input_hex": good_inp_b.hex(), "slot_binding": "slot:d21-ag", "target": ag_tgt, "token": tok_ag, "want_refusal": None, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None, "D21-FIX-28: Bearer session enforces agent/brief raw_brief_bytes, agent/tool raw_input_bytes, and executed_resource_path (L17402/L17409/L17411/L17412).", module="bearer-sessions",
    )
    # (5) L17773: migration activate mode with exact journal_pos == prev_mig_pos (on fully valid mig_act_env!) -> SERVICE_MIGRATION_INVALID!
    j_mig_act_eq = sv.FencedJournal(_h32("d21-mig-act-eq-seed"), enabled_modules=sv.ALL_OPTIONAL_MODULES, chain_scope=("main", GENESIS_MAIN))
    j_mig_act_eq.append("migration-applied", {
        "holder_name": "id/alice", "holder_registration": fx_mig["_alice_reg"],
        "inventory_sha256": _h32("d21-prev-inv-eq"), "label": "work",
        "migration_id": _h32("d21-prev-mid-eq"), "recorded_at": now0 - 100, "service_type": "mail",
        "source_journal_pos": int(mig_act_env["payload"]["journal_pos"]), "source_name": "id/host-a",
        "source_registration": src_a_pin["registration"],
    })
    add(
        "d21-fix28-bnd-migration-activate-eq-journal-pos-refuse", ["SL-SERV-003"], "migration",
        {
            "chain": ch_mig_act, "dest_accept_stmt": accept_ok, "export_bundle": exp_act_ok,
            "holder_assent": h_assent_ok,
            "journal": {"initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j_mig_act_eq.entries], "journal_id": _h32("d21-mig-act-eq-j")},
            "local_executor_pin": src_b_pin, "manifests": mig_act_mans, "migration": mig_act_env, "mode": "activate",
        },
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D21-FIX-28: Migration activate mode with exact journal_pos == prev_mig_pos for same source_name MUST refuse SERVICE_MIGRATION_INVALID (L17773 boundary).",
        module="service-migration",
    )
    # (6) _verify_active_binding_custody_and_owner on autonomous rb_u13 (kills L5505, L5515, L5520, L5528, L5531, L5532, L5538: 2 boundary + ~12 RR/WC!)
    auto_b1_nm = rb_u13["origin_bundle"]["name_binding"]["name"]
    auto_ob = rb_u13["origin_bundle"]
    auto_pins = rb_u13["trusted_origin_issuer_pins"]
    ch_auto_base = copy.deepcopy(rb_u13["chain"])
    _removed_13_txids = {
        u["txid"] for u in ch_auto_base["names"][auto_b1_nm]["updates"]
        if isinstance(u.get("opreturn_hex"), str) and u["opreturn_hex"].startswith("6a")
    }
    ch_auto_base["names"][auto_b1_nm]["updates"] = [
        u for u in ch_auto_base["names"][auto_b1_nm]["updates"]
        if u["txid"] not in _removed_13_txids
    ]
    for _rtid in _removed_13_txids:
        ch_auto_base["txs"].pop(_rtid, None)
    _au_tip_tx = ch_auto_base["txs"].get(ch_auto_base["names"][auto_b1_nm]["updates"][-1]["txid"])
    if isinstance(_au_tip_tx, dict) and isinstance(_au_tip_tx.get("outputs"), dict):
        for _ao in _au_tip_tx["outputs"].values():
            if isinstance(_ao, dict) and _ao.get("spent_by_txid") in _removed_13_txids:
                _ao.pop("spent_by_txid", None)
    # (6a) L5515 exact expiry gap (uh == prev_h + 36000) -> ORIGIN_BINDING_INVALID (D22-FIX-17: chain from updates[-1] with real NAME_UPDATE script!)
    ch_au_gap = copy.deepcopy(ch_auto_base)
    au_prev = ch_au_gap["names"][auto_b1_nm]["updates"][-1]
    au_prev_h = int(au_prev["confirmed_height"])
    _au_parsed = sl.parse_name_output_raw(bytes.fromhex(au_prev["output_script_hex"]))
    assert _au_parsed is not None
    au_gap_script = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(au_prev["owner_policy"])), name=auto_b1_nm.encode("utf-8"), value=_au_parsed["value_bytes"]
    ).hex()
    ch_au_gap["names"][auto_b1_nm]["updates"].append({
        "confirmed_height": au_prev_h + 36000, "op": "NAME_UPDATE",
        "output_script_hex": au_gap_script, "owner_policy": au_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": au_prev["txid"], "vout": 0, "witness_policy": au_prev["owner_policy"]},
        "txid": _h32("d21-au-gap-u1"), "vout": 0,
    })
    rm.sync_chain_tip(ch_au_gap, au_prev_h + 36100, _h32("d21-au-gap-tip"))
    add(
        "d21-fix28-bnd-orig-auto-exact-expiry-gap-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_au_gap, "origin_bundle": auto_ob, "trusted_origin_issuer_pins": auto_pins},
        "REFUSE", "ORIGIN_BINDING_INVALID", "D21-FIX-28: Autonomous binding update at exact prev_h + 36000 custody gap MUST refuse ORIGIN_BINDING_INVALID (L5515).",
    )
    # (6b) L5532 exact expiry at tip (eval_h == last_h + 36000) -> ORIGIN_BINDING_INVALID
    ch_au_tip = copy.deepcopy(ch_auto_base)
    au_last_h = int(ch_au_tip["names"][auto_b1_nm]["updates"][-1]["confirmed_height"])
    rm.sync_chain_tip(ch_au_tip, au_last_h + 36000, _h32("d21-au-tip-exp"))
    add(
        "d21-fix28-bnd-orig-auto-exact-expiry-tip-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_au_tip, "origin_bundle": auto_ob, "trusted_origin_issuer_pins": auto_pins},
        "REFUSE", "ORIGIN_BINDING_INVALID", "D21-FIX-28: Autonomous binding at exact tip == last_h + 36000 MUST refuse ORIGIN_BINDING_INVALID (L5532).",
    )
    # (6c) L5505 history_truncated=True -> ORIGIN_STATUS_INCOMPLETE
    ch_au_tr = copy.deepcopy(ch_auto_base)
    ch_au_tr["names"][auto_b1_nm]["history_truncated"] = True
    add(
        "d21-fix28-orig-auto-history-truncated-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_au_tr, "origin_bundle": auto_ob, "trusted_origin_issuer_pins": auto_pins},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D21-FIX-28: Autonomous binding with history_truncated=True refuses ORIGIN_STATUS_INCOMPLETE (L5505).",
    )
    # (6d) L5531 conflicting link.origin on owner-authored update -> ORIGIN_BINDING_INVALID
    ch_au_corig = copy.deepcopy(ch_auto_base)
    au_prev = ch_au_corig["names"][auto_b1_nm]["updates"][-1]
    ch_au_corig["names"][auto_b1_nm]["updates"].append({
        "confirmed_height": int(au_prev["confirmed_height"]) + 10, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(au_prev["owner_policy"])[0], name=auto_b1_nm.encode("utf-8"), value=sl.jcs_encode({"link": {"origin": _h32("d21-conflict-oid")}})).hex(),
        "owner_policy": au_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": au_prev["txid"], "vout": 0, "witness_policy": au_prev["owner_policy"]},
        "txid": _h32("d21-au-corig"), "vout": 0,
    })
    add(
        "d21-fix28-orig-auto-conflicting-link-origin-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_au_corig, "origin_bundle": auto_ob, "trusted_origin_issuer_pins": auto_pins},
        "REFUSE", "ORIGIN_BINDING_INVALID", "D21-FIX-28: Autonomous binding owner-authored update writing conflicting link.origin refuses ORIGIN_BINDING_INVALID (L5531).",
    )
    # (6e) L5538 non-owner-authored last update (alien registrar witness) -> ORIGIN_BINDING_INVALID
    ch_au_noa = copy.deepcopy(ch_auto_base)
    au_prev2 = ch_au_noa["names"][auto_b1_nm]["updates"][-1]
    ch_au_noa["names"][auto_b1_nm]["updates"].append({
        "confirmed_height": int(au_prev2["confirmed_height"]) + 10, "op": "NAME_UPDATE",
        "output_script_hex": au_prev2["output_script_hex"], "owner_policy": au_prev2["owner_policy"],
        "prev_input": {"sighash_bytes": [2], "txid": au_prev2["txid"], "vout": 0, "witness_policy": au_prev2["owner_policy"]},
        "txid": _h32("d21-au-noa"), "vout": 0,
    })
    add(
        "d21-fix28-orig-auto-non-owner-last-upd-refuse", ["SL-ORIG-004"], "origin_status",
        {"chain": ch_au_noa, "origin_bundle": auto_ob, "trusted_origin_issuer_pins": auto_pins},
        "REFUSE", "ORIGIN_BINDING_INVALID", "D21-FIX-28: Autonomous binding whose latest update uses SIGHASH_NONE (not owner_authored) refuses ORIGIN_BINDING_INVALID (L5538).",
    )
    # (7) L5161: origin_status at_height == u1.confirmed_height where u1.block_hash is missing -> ORIGIN_STATUS_INCOMPLETE!
    ch_txb_u1_bh = copy.deepcopy(ch_txb)
    rm.normalize_chain_fixture(ch_txb_u1_bh, upgrade_witness_w=True, wire_context={"origin_bundle": ob_txb})
    u1_bh_t = ch_txb_u1_bh["names"][b1_nm_t]["updates"][1]["block_hash"]
    ch_txb_u1_bh["blocks"].pop(u1_bh_t, None)
    add(
        "d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse", ["SL-ORIG-004"], "origin_status",
        {"at_height": int(ch_txb_u1_bh["names"][b1_nm_t]["updates"][1]["confirmed_height"]), "chain": ch_txb_u1_bh, "origin_bundle": ob_txb, "trusted_origin_issuer_pins": pin_txb},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D21-FIX-28: _name_updates_active_chain_ok checks updates at exact ch_u == max_h (L5161 boundary).",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # (8) L3359: resolve_role_policy recent_block_height == uh (exact equality) -> ADMIT!
    alice_u_h = int(fx0["chain"]["names"]["id/alice"]["updates"][-1]["confirmed_height"])
    add(
        "d21-fix28-bnd-resolve-role-recent-h-eq-uh-admit", ["SL-IDEN-004"], "name_resolve",
        {"chain": fx0["chain"], "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]}, "recent_block_height": alice_u_h},
        "ADMIT", None, "D21-FIX-28: resolve_role_policy with recent_block_height == uh (exact boundary) ADMITS (L3359).",
    )
    # (9) L3585: _policy_compromised_cutoff 0x0b break confirmed at exact inc_h == h_iss -> CRED_ISSUER_CLOSED!
    ch_cr_0b_eq = copy.deepcopy(ch_cr_3600)
    u_cr_prev = ch_cr_0b_eq["names"]["id/d21-cred-iss"]["updates"][-1]
    cr_0b_tx = _h32("d21-cr-0b-tx")
    cr_0b_doc = {
        "compromised_policy": {"m": 1, "pks": [k_cr_role["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": 749850,
        "issuer": {"name": "id/d21-cred-iss", "registration": cr_reg},
        "name_input": {"txid": u_cr_prev["txid"], "vout": 0},
        "role": "cred", "type": "seallink-credential-break/1",
    }
    cr_0b_op = sl.encode_opreturn(0x0B, sl.signing_digest(cr_0b_doc).hex(), h_c=749850).hex()
    ch_cr_0b_eq["names"]["id/d21-cred-iss"]["updates"].append({
        "confirmed_height": 749900, "op": "NAME_UPDATE",
        "opreturn_hex": cr_0b_op, "output_script_hex": u_cr_prev["output_script_hex"],
        "owner_policy": u_cr_prev["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": u_cr_prev["txid"], "vout": 0, "witness_policy": u_cr_prev["owner_policy"]},
        "txid": cr_0b_tx, "vout": 0,
    })
    add(
        "d21-fix28-bnd-0x0b-break-at-exact-cred-height-refuse", ["SL-CONT-005"], "credential",
        {"anchor_txid": cr_tx, "chain": ch_cr_0b_eq, "credential": cr_env},
        "REFUSE", "CRED_ISSUER_CLOSED", "D21-FIX-28: 0x0b credential-break included at exact inc_h == h_cred (749900) MUST close the credential (L3585 boundary).",
    )

    # 7l. Genesis Mode 3 (_check_fraud_ancestry L11495..L11501: 7 logic kills!)
    for gm_tag, gm_mut, gm_type in (
        ("genesis", {"genesis": _h32("d21-gm-wg")}, "seallink-log-revocation/1"),
        ("role", {"denial_key": f"rel:{_h32('d21-gm-wr')}|*", "role": "release"}, "seallink-log-revocation/1"),
        ("lid", {"log_id": _h32("d21-gm-wl")}, "seallink-log-revocation/1"),
        ("dkey", {"denial_key": f"act:{_h32('d21-gm-wk')}|*"}, "seallink-log-revocation/1"),
        ("issuer", {"issuer": {**eco_m3v["iss_role_pin"], "name": "id/other-gm"}}, "seallink-log-revocation/1"),
        ("type-reinst", {"prev_record_id": _h32("d21-gm-pr"), "reason_code": "reinstated", "state_seq": 2}, "seallink-log-reinstatement/1"),
        ("seq2", {"prev_record_id": _h32("d21-gm-pr2"), "state_seq": 2}, "seallink-log-revocation/1"),
    ):
        rec_gm = sl.sign_envelope({**rec_a1["payload"], "type": gm_type, **gm_mut}, [eco_m3v["iss_role"]["sk"]])
        kv_gm = {dk_m3v: sl.content_addr(rec_gm)}
        p1_gm = {**eco_m3v["cp1_env"]["payload"], "denials_root": sl.smt_root(kv_gm)}
        e1_gm = sl.sign_envelope(p1_gm, [eco_m3v["iss_role"]["sk"]])
        ch_gm = copy.deepcopy(eco_m3v["chain_at_cp1"])
        ch_gm["txs"][eco_m3v["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(e1_gm)).hex()
        add(
            f"d21-fix28-m3-gen-{gm_tag}-admit", ["SL-CONT-013"], "log_fraud",
            {
                "chain": ch_gm,
                "fraud": {
                    "cp_b": e1_gm, "cp_b_txid": eco_m3v["cp1_tx"], "fraud_mode": "illegal_reversion",
                    "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_m3v["gen_op"],
                    "log_id": eco_m3v["log_id"], "network": "main", "rec_b": rec_gm, "role": "notary",
                    "smt_proof_b": sl.smt_prove(kv_gm, dk_m3v), "type": "seallink-log-fraud/1",
                },
            },
            "ADMIT", None, f"D21-FIX-28: Genesis Mode 3 (seq=1) illegal initial record ({gm_tag}) convicts (L11495-11501).",
        )
