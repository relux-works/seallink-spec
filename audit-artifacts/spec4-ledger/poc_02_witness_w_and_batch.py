#!/usr/bin/env python3
"""
PoC 02 — Witness Profile W (`_spend_violates_profile_w` / `_tx_satisfies_witness_w`)
         & Multi-Grant Same-Block `0x02` Merkle Batch Anchor Construction Audit

Reproduces confirmed findings:
  - F-05 [MEDIUM]: `_spend_violates_profile_w` (seallink_verifier.py:3559-3580) fails open on
                   missing/empty witness, zero-signature witness, and malformed 0x30/non-BIP66
                   witness signatures; additionally `seal_tx` with empty/omitted `inputs`
                   skips `_tx_satisfies_witness_w(seal_tx)` at lines 9907 & 10567.
  - F-06 [MEDIUM]: `_verify_backing_grant_chain` (9879-9888) and `_verify_issuance_anchor_live`
                   (10572-10579) falsely refuse `CHAIN_TX_CONSTRUCTION` on a valid multi-grant
                   `0x02` Merkle batch anchor when two seal-creation txs T_1 and T_2 confirm
                   in the same block as batch anchor A (explicitly allowed by SPEC-02 §5.1).

Also verifies `_tx_satisfies_witness_w` (1855-1887) cleanly rejects non-DER/non-SIGHASH_ALL
witnesses and accepts legitimate P2WSH branch witnesses (either_of_2, both_of_2, arbiter_or_both,
single_use_1_of_2, guardian_slot_pending).
"""

from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import ChainView, FencedJournal, Tier1Verifier

GENESIS_REG = "aa" * 32


def _make_bip66_der(r: int, s: int, sighash: int) -> str:
    def _di(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = _di(r) + _di(s)
    return (b"\x30" + bytes([len(body)]) + body + bytes([sighash])).hex()


def _comp_pk(sk_int: int) -> str:
    pt = sl._point_mul(sl._G, sk_int)
    assert pt is not None
    return (bytes([0x02 if pt[1] % 2 == 0 else 0x03]) + pt[0].to_bytes(32, "big")).hex()


def _bip340_keypair(seed_int: int) -> tuple[bytes, str]:
    sk = seed_int.to_bytes(32, "big")
    pk = sl.xonly_pubkey(sk)
    return sk, pk


def _sign_env(payload: dict, sk: bytes, pk: str) -> dict:
    sig = sl.schnorr_sign(sl.signing_digest(payload), sk, b"\x00" * 32)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"m": 1, "pks": [pk]},
            "sigs": [{"pk": pk, "sig": sig}],
        },
    }


# ---------------------------------------------------------------------------
# F-05a: _spend_violates_profile_w fail-open gaps
# ---------------------------------------------------------------------------

def test_f05a_spend_violates_profile_w() -> None:
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    op = {"txid": "11" * 32, "vout": 0}
    pk = _comp_pk(11)

    # 1. Missing witness completely -> _spend_violates_profile_w returns False (treats as valid Profile W!)
    tx_no_wit = {"inputs": [{"prev_txid": "11" * 32, "prev_vout": 0, "script_sig_hex": ""}]}
    assert v._spend_violates_profile_w(tx_no_wit, op) is False
    assert v._tx_satisfies_witness_w(tx_no_wit) is False  # Contrast: real Profile W rejects!

    # 2. Empty witness list -> fails open
    tx_empty_wit = {"inputs": [{"prev_txid": "11" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": []}]}
    assert v._spend_violates_profile_w(tx_empty_wit, op) is False
    assert v._tx_satisfies_witness_w(tx_empty_wit) is False

    # 3. Witness with >= 2 items but ZERO signatures (e.g., hashlock / OP_TRUE / non-DER bytes) -> fails open
    tx_zero_sig = {"inputs": [{"prev_txid": "11" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": ["01", "51"]}]}
    assert v._spend_violates_profile_w(tx_zero_sig, op) is False
    assert v._tx_satisfies_witness_w(tx_zero_sig) is False

    # 4. Malformed 0x30-prefixed non-BIP66 item (len(wb) != wb[1]+3) with SIGHASH_NONE (0x02) -> fails open!
    #    (wb[1] = 0x06, len(wb) = 10 != 9 -> naive length check skips it!)
    bad_der_sighash_none = "30060201010201010002"
    tx_bad_der = {"inputs": [{"prev_txid": "11" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": [bad_der_sighash_none, pk]}]}
    assert v._spend_violates_profile_w(tx_bad_der, op) is False
    assert v._tx_satisfies_witness_w(tx_bad_der) is False

    # 5. Non-canonical BIP-66 DER (leading 0x00 on positive r) with SIGHASH_ALL (0x01) -> fails open!
    non_canonical_bip66 = "30070202000102010101"
    assert sl.parse_bip66_der_sig(bytes.fromhex(non_canonical_bip66)) is None
    tx_noncanon = {"inputs": [{"prev_txid": "11" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": [non_canonical_bip66, pk]}]}
    assert v._spend_violates_profile_w(tx_noncanon, op) is False
    assert v._tx_satisfies_witness_w(tx_noncanon) is False

    print("[CONFIRMED F-05a] _spend_violates_profile_w fails open (returns False) on: "
          "missing witness, empty witness, zero-sig witness, malformed 0x30 SIGHASH_NONE, and non-canonical BIP-66 DER "
          "(all 5 rejected by _tx_satisfies_witness_w)")


# ---------------------------------------------------------------------------
# F-05b & F-06: seal_tx empty-inputs Profile W bypass + 2-grant same-block 0x02 batch false refusal
# ---------------------------------------------------------------------------

def _build_batch_fixture(*, t1_height: int, t2_height: int, a_height: int, t1_empty_inputs: bool = False):
    iss_owner_pk = _comp_pk(101)
    iss_owner_pol = {"kind": "key", "pk": iss_owner_pk}
    iss_owner_spk, _ = sl.compile_script_policy(iss_owner_pol)
    iss_sk, iss_pk = _bip340_keypair(201)
    rcpt_sk, rcpt_pk = _bip340_keypair(202)
    exec_sk, exec_pk = _bip340_keypair(203)
    seal1_pol = {"kind": "key", "pk": _comp_pk(301)}
    seal2_pol = {"kind": "key", "pk": _comp_pk(302)}
    seal1_spk, _ = sl.compile_script_policy(seal1_pol)
    seal2_spk, _ = sl.compile_script_policy(seal2_pol)
    link_spk, _ = sl.compile_script_policy({"kind": "key", "pk": _comp_pk(303)})
    good_sig = _make_bip66_der(0x123456, 0x654321, 0x01)
    valid_w_in = lambda prev_txid, prev_vout: {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "witness": [good_sig, iss_owner_pk],
    }

    reg_txid = "a0" * 32
    t_recent_hash = "b0" * 32
    t_a_hash = "b1" * 32
    t_tip_hash = "b2" * 32
    t_fund1 = "c1" * 32
    t_fund2 = "c2" * 32
    t_seal1 = "d1" * 32
    t_seal2 = "d2" * 32
    t_anchor = "e1" * 32
    now_ts = 1_700_000_600

    name_val_str = sl.jcs_encode({
        "link": {"grant": iss_pk},
    }).decode("utf-8")
    name_spk = sl.encode_name_output(
        "NAME_FIRSTUPDATE", iss_owner_spk, name=b"id/issuer", rand=b"\x01" * 16, value=name_val_str.encode()
    )

    def _mk_grant(seal_txid: str, seal_pol: dict) -> dict:
        gp = {
            "type": "seallink-grant/1",
            "network": "regtest",
            "genesis": GENESIS_REG,
            "issuer": {
                "name": "id/issuer",
                "registration": {"txid": reg_txid, "vout": 0},
                "owner_policy": iss_owner_pol,
                "role_policy": {"m": 1, "pks": [iss_pk]},
            },
            "recipient": {
                "mode": "key",
                "key": rcpt_pk,
            },
            "executor": {"name": "id/issuer", "key": exec_pk},
            "capabilities": [
                {"action": "mail/read", "target": "mailbox:id/issuer:work", "where": {"folder": {"in": ["Invoices"]}}}
            ],
            "recent_block": t_recent_hash,
            "not_before_height": 100,
            "not_after_height": 120,
            "min_depth": 1,
            "revocation": {
                "mode": "seal",
                "kind": "revocable",
                "construction": "W",
                "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
            },
        }
        return _sign_env(gp, iss_sk, iss_pk)

    g1 = _mk_grant(t_seal1, seal1_pol)
    g2 = _mk_grant(t_seal2, seal2_pol)
    def _iss_digest(g: dict) -> str:
        return sl.signing_digest({
            "genesis": GENESIS_REG,
            "grant_content_addr": sl.content_addr(g),
            "grant_id": sl.object_id(g["payload"]),
            "type": "seallink-issuance/1",
        }).hex()

    # Build 2-leaf 0x02 Merkle batch tree (SPEC-02 §5.3)
    d1 = _iss_digest(g1)
    d2 = _iss_digest(g2)
    root_hex, proofs = sl.build_merkle_tree([d1, d2])
    opret_0x02 = sl.encode_opreturn(0x02, root_hex).hex()

    inv_p = {
        "type": "seallink-invocation/1",
        "network": "regtest",
        "genesis": GENESIS_REG,
        "executor": {"name": "id/issuer", "key": exec_pk},
        "action": "mail/read",
        "target": "mailbox:id/issuer:work",
        "arguments": {"folder": "Invoices", "message_id": "msg-1"},
        "proof_path": [
            {
                "grant_id": sl.object_id(g1["payload"]),
                "issuance_txid": t_anchor,
                "batch_proof": proofs[d1],
            }
        ],
        "nonce": "99" * 32,
        "iat": now_ts - 10,
        "exp": now_ts + 60,
    }
    inv = _sign_env(inv_p, rcpt_sk, rcpt_pk)
    bundle = {"grants": [g1]}

    t1_tx = {
        "confirmed_height": t1_height,
        "block_hash": t_a_hash if t1_height == a_height else t_recent_hash,
        "inputs": [] if t1_empty_inputs else [valid_w_in(t_fund1, 0)],
        "outputs": {
            "0": {"script_pubkey_hex": seal1_spk.hex(), "value_sat": 10000},
            "1": {"script_pubkey_hex": link_spk.hex(), "value_sat": 10000},
        },
    }
    t2_tx = {
        "confirmed_height": t2_height,
        "block_hash": t_a_hash if t2_height == a_height else t_recent_hash,
        "inputs": [valid_w_in(t_fund2, 0)],
        "outputs": {
            "0": {"script_pubkey_hex": seal2_spk.hex(), "value_sat": 10000},
            "1": {"script_pubkey_hex": link_spk.hex(), "value_sat": 10000},
        },
    }
    a_tx = {
        "confirmed_height": a_height,
        "block_hash": t_a_hash,
        # Batch anchor A spends BOTH linkage outputs (T_1, 1) and (T_2, 1) per SPEC-02 §5.1 / §5.3!
        "inputs": [valid_w_in(t_seal1, 1), valid_w_in(t_seal2, 1)],
        "outputs": {
            "0": {"script_pubkey_hex": opret_0x02, "value_sat": 0},
        },
        "opreturn_hex": opret_0x02,
        "opreturns": [{"script_pubkey_hex": opret_0x02, "value_sat": 0}],
    }

    chain = ChainView({
        "network": "regtest",
        "genesis": GENESIS_REG,
        "tip_height": 105,
        "tip_hash": t_tip_hash,
        "tip_header_time": now_ts - 30,
        "tip_first_sight": now_ts - 30,
        "tip_median_time_past": now_ts - 60,
        "best_header_height": 105,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now_ts,
        "clock_watermark": now_ts - 10,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": t_tip_hash, "height": 105},
            "end": {"hash": t_tip_hash, "height": 105},
        },
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": 105, "hash_at_tip": t_tip_hash}],
        "blocks": {t_recent_hash: 100, t_a_hash: a_height, t_tip_hash: 105},
        "block_times": {"100": now_ts - 600, str(a_height): now_ts - 120, "105": now_ts - 60},
        "names": {
            "id/issuer": {
                "registration": {"txid": reg_txid, "vout": 0},
                "history_truncated": False,
                "updates": [{
                    "txid": reg_txid,
                    "vout": 0,
                    "op": "NAME_FIRSTUPDATE",
                    "confirmed_height": 99,
                    "output_script_hex": name_spk.hex(),
                    "owner_policy": iss_owner_pol,
                    "firstupdate_self_funded": True,
                }],
            }
        },
        "txs": {
            t_fund1: {"confirmed_height": 98, "block_hash": t_recent_hash, "inputs": [valid_w_in("f0" * 32, 0)], "outputs": {"0": {"script_pubkey_hex": link_spk.hex(), "value_sat": 50000}}},
            t_fund2: {"confirmed_height": 98, "block_hash": t_recent_hash, "inputs": [valid_w_in("f1" * 32, 0)], "outputs": {"0": {"script_pubkey_hex": link_spk.hex(), "value_sat": 50000}}},
            t_seal1: t1_tx,
            t_seal2: t2_tx,
            t_anchor: a_tx,
        },
    })
    executor_cfg = {
        "name": "id/issuer",
        "key": exec_pk,
        "actions": ["mail/read"],
        "self_hosted": True,
        "pin": {"name": "id/issuer", "registration": {"txid": reg_txid, "vout": 0}, "owner_policy": iss_owner_pol},
    }
    return inv, bundle, chain, executor_cfg


def test_f05b_and_f06() -> None:
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)

    # Control: T_1 and T_2 confirm at height 101, batch anchor A confirms at height 102 -> ADMIT
    inv, bundle, chain_prev, ecfg = _build_batch_fixture(t1_height=101, t2_height=101, a_height=102)
    r_ctrl = v.admit_and_reserve(inv, bundle, chain_prev, FencedJournal("11" * 32), ecfg, actual_message_meta={"folder": "Invoices"})
    assert r_ctrl.verdict == "ADMIT", f"Control failed: {r_ctrl}"

    # F-06: T_1 and T_2 confirm in the SAME block as batch anchor A (height 102 == 102, explicitly allowed by SPEC-02 §5.1!)
    inv2, bundle2, chain_same, ecfg2 = _build_batch_fixture(t1_height=102, t2_height=102, a_height=102)
    r_same = v.admit_and_reserve(inv2, bundle2, chain_same, FencedJournal("22" * 32), ecfg2, actual_message_meta={"folder": "Invoices"})
    assert r_same.verdict == "REFUSE" and r_same.refusal_code == "CHAIN_TX_CONSTRUCTION", f"Expected F-06 refusal, got {r_same}"
    print(f"[CONFIRMED F-06] Valid 2-grant 0x02 Merkle batch anchor with same-block T_1, T_2 (h=102==a_height): "
          f"control (h=101<102) -> {r_ctrl.verdict}; same-block (h=102==102) -> {r_same.verdict}/{r_same.refusal_code}")

    # F-05b: seal_tx T_1 with empty inputs: [] bypasses _tx_satisfies_witness_w(seal_tx) at line 9907!
    inv3, bundle3, chain_empty_in, ecfg3 = _build_batch_fixture(t1_height=101, t2_height=101, a_height=102, t1_empty_inputs=True)
    assert v._tx_satisfies_witness_w(chain_empty_in.get_tx("d1" * 32)) is False
    r_bypass = v.admit_and_reserve(inv3, bundle3, chain_empty_in, FencedJournal("33" * 32), ecfg3, actual_message_meta={"folder": "Invoices"})
    assert r_bypass.verdict == "ADMIT", f"Expected F-05b bypass ADMIT, got {r_bypass}"
    print(f"[CONFIRMED F-05b] seal_tx with inputs=[] fails _tx_satisfies_witness_w (False), "
          f"yet admit_and_reserve returns {r_bypass.verdict} (line 9907 truthiness skip)")


# ---------------------------------------------------------------------------
# VERIFIED CLEAN: _tx_satisfies_witness_w across all P2WSH branches & DER edge cases
# ---------------------------------------------------------------------------

def verify_clean_tx_satisfies_witness_w() -> None:
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    pks = sorted([_comp_pk(501), _comp_pk(502), _comp_pk(503)])
    sig_all = _make_bip66_der(0x1111, 0x2222, 0x01)
    sig_all2 = _make_bip66_der(0x3333, 0x4444, 0x01)

    # All legitimate P2WSH branch witnesses MUST be accepted
    _, ws_either = sl.compile_script_policy({"kind": "branch", "template": "either_of_2", "keys": {"a": pks[0], "b": pks[1]}})
    _, ws_both = sl.compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": {"a": pks[0], "b": pks[1]}})
    _, ws_arb = sl.compile_script_policy({"kind": "branch", "template": "arbiter_or_both", "keys": {"a": pks[0], "b": pks[1], "arbiter": pks[2]}})
    _, ws_su = sl.compile_script_policy({"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": pks[0], "grantee": pks[1]}})
    _, ws_gsp = sl.compile_script_policy({"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 144, "keys": {"disposer": pks[0], "challenger": pks[1], "guardian": pks[2]}})

    valid_witnesses = [
        [sig_all, pks[0]],                                       # P2WPKH
        ["", sig_all, ws_either.hex()],                          # either_of_2 (1-of-2 multisig)
        ["", sig_all, sig_all2, ws_both.hex()],                  # both_of_2 (2-of-2 multisig)
        ["", sig_all, sig_all2, "01", ws_arb.hex()],             # arbiter_or_both mutual branch
        [sig_all, "", ws_arb.hex()],                             # arbiter_or_both arbiter branch
        [sig_all, "01", ws_su.hex()],                            # single_use_1_of_2 issuer branch
        [sig_all, "", ws_su.hex()],                              # single_use_1_of_2 grantee branch
        [sig_all, "", "", ws_gsp.hex()],                         # guardian_slot_pending CSV branch
    ]
    for wit in valid_witnesses:
        assert v._tx_satisfies_witness_w({"inputs": [{"prev_txid": "00" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": wit}]}) is True

    # Reject every non-0x01 sighash byte (0x02, 0x03, 0x81, 0x82, 0x83)
    for bad_sh in (0x02, 0x03, 0x81, 0x82, 0x83, 0x00):
        bad_sig = _make_bip66_der(0x1111, 0x2222, bad_sh)
        assert v._tx_satisfies_witness_w({"inputs": [{"prev_txid": "00" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": [bad_sig, pks[0]]}]}) is False
    # Reject non-empty scriptSig
    assert v._tx_satisfies_witness_w({"inputs": [{"prev_txid": "00" * 32, "prev_vout": 0, "script_sig_hex": "00", "witness": [sig_all, pks[0]]}]}) is False

    print("[VERIFIED CLEAN] _tx_satisfies_witness_w accepts all 8 legitimate P2WPKH/P2WSH branch witnesses & rejects all non-0x01 sighash / non-DER / non-empty scriptSig")


if __name__ == "__main__":
    test_f05a_spend_violates_profile_w()
    test_f05b_and_f06()
    verify_clean_tx_satisfies_witness_w()
    print("PoC 02 ALL CHECKS PASSED")
