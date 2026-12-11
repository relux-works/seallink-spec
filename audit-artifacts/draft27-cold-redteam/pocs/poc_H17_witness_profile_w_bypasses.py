#!/usr/bin/env python3
"""PoC H-17 [Class I — MEDIUM-HIGH]: Witness Profile W OP_NAME_* stripping on non-name txs, unmaterialized parent causality bypass, & CSV optional fields.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §5.1 (L206-208), §6.2 (L308-317);
          conformance/schemas/chainview.schema.json ChainViewInput/ChainViewTx (L170-250)
  - Impl: tools/seallink_verifier.py:3625-3629 (_tx_satisfies_witness_w unconditionally strips OP_NAME_* on any non-name tx),
          tools/seallink_verifier.py:3601-3606,3620-3621 (parent causality skipped when prev_tx unmaterialized & prevout_script_pubkey_hex supplied),
          tools/seallink_verifier.py:3683-3703 (guardian_slot_pending CSV branch omits tx.version/inp.sequence check in Profile W; defended for 0x0e at L6858-6875)

Demonstrates:
  - Positive (Class I live exploits in _tx_satisfies_witness_w):
    (1) H-17(2): A non-name version=2 0x01 anchor tx spending an OP_NAME_UPDATE-prefixed prevout
        returns True from _tx_satisfies_witness_w (violating SPEC-02 §5.1 "ONLY for spent name inputs").
    (2) H-17(3): A tx spending guardian_slot_pending CSV branch with BOTH version and sequence
        omitted returns True from _tx_satisfies_witness_w (while _is_0x0e_guardian_csv_branch rejects).
    (3) H-17(4): A confirmed tx at h=150 referencing an unmaterialized parent prev_txid via
        prevout_script_pubkey_hex bypasses parent causality and returns True from _tx_satisfies_witness_w.
  - Negative controls:
    (a) When the parent tx IS materialized at prev_h=160 > h_tx=150 (or unconfirmed), _tx_satisfies_witness_w returns False.
    (b) _is_0x0e_guardian_csv_branch rejects missing version/sequence (False).
    (c) H-17(1): evaluate_single_use_seal defends mempool branch-1 (issuer) revocation with legacy P2PKH fee input -> permanent SEAL_SPENT closure!
"""
from __future__ import annotations

import sys

import seallink_ref as sl
import seallink_verifier as sv


def _mk_chain(tip_h: int = 200, now: int = 1770000000) -> dict:
    tip_hash = sl.sha256(f"blk-{tip_h}".encode()).hex()
    blocks = {sl.sha256(f"blk-{h}".encode()).hex(): h for h in range(0, tip_h + 1)}
    return {
        "network": "regtest",
        "genesis": "00" * 32,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_memory",
        "tip_header_time": now - 60,
        "tip_first_sight": now - 50,
        "tip_median_time_past": now - 120,
        "credible_utc_interval": [now - 60, now + 60],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "now": now},
        },
        "rebracket_tip": {
            "height": tip_h,
            "hash": tip_hash,
            "now": now,
            "header_time": now - 60,
            "first_sight": now - 50,
        },
        "blocks": blocks,
        "block_times": {str(h): now - 120 - (tip_h - h) * 60 for h in range(0, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
        "manifests": {},
    }


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    v = sv.Tier1Verifier("regtest", "00" * 32)
    pk1 = sl.compressed_pubkey(sl.deterministic_privkey("h17-pk1"))
    spk1, _ = sl.compile_script_policy({"kind": "key", "pk": pk1})
    name_spk1 = sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/alice", value=b"{}")
    sig01 = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    ch = _mk_chain(tip_h=200)
    prev_tx_ok = "aa" * 32
    prev_tx_future = "ab" * 32
    ch["txs"][prev_tx_ok] = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"blk-100").hex(),
        "outputs": {"0": {"script_pubkey_hex": name_spk1.hex(), "value_sat": 1000}},
    }
    ch["txs"][prev_tx_future] = {
        "confirmed_height": 160,
        "block_hash": sl.sha256(b"blk-160").hex(),
        "outputs": {"0": {"script_pubkey_hex": spk1.hex(), "value_sat": 1000}},
    }

    # Positive 1 (H-17(2)): Non-name v2 0x01 tx spending OP_NAME_UPDATE-prefixed prevout passes Profile W AND public evaluate_seal!
    tx_nonname_id = "c1" * 32
    tx_nonname = {
        "version": 2,
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "inputs": [{"prev_txid": prev_tx_ok, "prev_vout": 0, "script_sig_hex": "", "witness": [sig01, pk1]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x01, "11" * 32).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": spk1.hex(), "value_sat": 546},
        },
    }
    ch["txs"][tx_nonname_id] = tx_nonname
    assert v._tx_satisfies_witness_w(tx_nonname, sv.ChainView(ch)) is True
    assert v.evaluate_seal({"txid": tx_nonname_id, "vout": 1, "script_policy": {"kind": "key", "pk": pk1}}, sv.ChainView(ch)) == ("unspent", None, None)

    # Positive 2 (H-17(3)): guardian_slot_pending CSV spend without version/sequence passes Profile W!
    gsp_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": 144,
        "keys": {
            "disposer": sl.compressed_pubkey(sl.deterministic_privkey("h17-d")),
            "challenger": sl.compressed_pubkey(sl.deterministic_privkey("h17-c")),
            "guardian": sl.compressed_pubkey(sl.deterministic_privkey("h17-g")),
        },
    }
    gsp_spk, gsp_ws = sl.compile_script_policy(gsp_pol)
    assert gsp_ws is not None
    tx_csv_nov = {
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "inputs": [{"prev_txid": "bb" * 32, "prev_vout": 0, "script_sig_hex": "", "prevout_script_pubkey_hex": gsp_spk.hex(), "witness": [sig01, "", "", gsp_ws.hex()]}],
        "outputs": {},
    }
    assert v._tx_satisfies_witness_w(tx_csv_nov, sv.ChainView(ch)) is True

    # Positive 3 (H-17(4)): Confirmed tx at h=150 using prevout_script_pubkey_hex with UNMATERIALIZED parent passes Profile W AND public evaluate_seal!
    tx_unmat_id = "c2" * 32
    tx_unmat = {
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "inputs": [{"prev_txid": "cc" * 32, "prev_vout": 0, "script_sig_hex": "", "prevout_script_pubkey_hex": spk1.hex(), "witness": [sig01, pk1]}],
        "outputs": {"0": {"script_pubkey_hex": spk1.hex(), "value_sat": 546}},
    }
    ch["txs"][tx_unmat_id] = tx_unmat
    assert v._tx_satisfies_witness_w(tx_unmat, sv.ChainView(ch)) is True
    assert v.evaluate_seal({"txid": tx_unmat_id, "vout": 0, "script_policy": {"kind": "key", "pk": pk1}}, sv.ChainView(ch)) == ("unspent", None, None)
    print("PASS [positive/Class I]: Profile W & public evaluate_seal accept non-name OP_NAME_UPDATE prevout stripping (H-17(2)), CSV spend omitting version/sequence (H-17(3)), and unmaterialized parent via prevout_script_pubkey_hex (H-17(4))")

    # Negative controls:
    # (a) Materialized parent at prev_h=160 > h_tx=150 IS rejected by Profile W!
    tx_bad_parent = {
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "inputs": [{"prev_txid": prev_tx_future, "prev_vout": 0, "script_sig_hex": "", "prevout_script_pubkey_hex": spk1.hex(), "witness": [sig01, pk1]}],
        "outputs": {},
    }
    assert v._tx_satisfies_witness_w(tx_bad_parent, sv.ChainView(ch)) is False
    # (b) _is_0x0e_guardian_csv_branch strictly rejects omitted version/sequence!
    assert v._is_0x0e_guardian_csv_branch(tx_csv_nov, {"txid": "bb" * 32, "vout": 0}, gsp_pol, 144) is False
    # (c) H-17(1): evaluate_single_use_seal closes branch-1 (issuer) mempool spend with legacy P2PKH fee input as SEAL_SPENT!
    su_pol = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {"issuer": sl.compressed_pubkey(sl.deterministic_privkey("h17-sui")), "grantee": sl.compressed_pubkey(sl.deterministic_privkey("h17-sug"))},
    }
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    assert su_ws is not None
    seal_tx, spend_tx = "dd" * 32, "ee" * 32
    ch["txs"][seal_tx] = {
        "confirmed_height": 190,
        "block_hash": sl.sha256(b"blk-190").hex(),
        "inputs": [sv.make_segwit_input("01" * 32, 0)],
        "outputs": {"0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 1000, "spent_by_txid": spend_tx}},
    }
    ch["txs"][spend_tx] = {
        "in_mempool": True,
        "inputs": [
            {"prev_txid": seal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig01, "01", su_ws.hex()]},
            {"prev_txid": "02" * 32, "prev_vout": 0, "script_sig_hex": "4730440220" + "11" * 32, "witness": []},
        ],
        "outputs": {},
    }
    j = sv.FencedJournal("12" * 32, chain_scope=("regtest", "00" * 32))
    st_su, code_su, jw_su = v.evaluate_single_use_seal(
        {"txid": seal_tx, "vout": 0, "script_policy": su_pol}, None, "99" * 32, 1, sv.ChainView(ch), journal=j, grant_id="88" * 32
    )
    assert st_su == "revoked" and code_su == "SEAL_SPENT" and jw_su is not None
    print("PASS [negative control]: materialized future parent rejected by Profile W, 0x0e rejects missing version/sequence, and branch-1 legacy-fee revocation closes SEAL_SPENT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
