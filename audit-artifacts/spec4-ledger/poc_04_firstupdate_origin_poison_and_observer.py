#!/usr/bin/env python3
"""
PoC 04 — OP_NAME_FIRSTUPDATE / Transfer link.origin Poisoning, Tier-1 vs Tier-2 Parity,
         Clock Rebracket & ColdNamecoinObserver (nc_rpc_adapter.py) Audit

Reproduces confirmed findings:
  - F-09 [HIGH]:   resolve_name() (seallink_verifier.py:2192-2272) lacks owner_policy continuity
                   on OP_NAME_UPDATE transfers: a departing seller/registrar can permanently
                   poison `historical_origin_id` (or brick the buyer with ORIGIN_UNVERIFIED /
                   ORIGIN_STATUS_INCOMPLETE via 0x13/0x15) even after buyer's clean SIGHASH_ALL
                   self-update; also a future or registrar non-JCS value retroactively breaks
                   historical `at_height` lookups with NAME_VALUE_INVALID.
  - F-10 [MEDIUM]: Tier-1 vs Tier-2 parity break on self-funded OP_NAME_FIRSTUPDATE carrying 0x13
                   (resolve_name:2261 ignores it vs verify_tier2_name_history_page:8161 refuses
                   ORIGIN_STATUS_INCOMPLETE); nc_rpc_adapter._extract_sighash_bytes (150-159)
                   fails to slice wit[:-1] or validate BIP-66 DER.
  - F-11 [MEDIUM]: ColdNamecoinObserver hint-budget DoS on schema-valid bundles (3-notary 64-hop
                   predecessor_chain > 512 txids; single count=2048 delegation range + stop_txid
                   + seal > 4096 outpoints), pre_effect_recheck state/consistency bugs (1680-1721),
                   and check_rebracket TypeError crash on malformed first_sight/clock_watermark.

Also verifies clean behavior of ColdNamecoinObserver on:
  - recipient.mode="name" sets.auth seal tracking (including mempool spends),
  - seq=17 (> max_spend_hops=16) terminal 0x14 handover_next_vout spend discovery, and
  - check_chain_observation clock/watermark/peer guards.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
from nc_rpc_adapter import ColdNamecoinObserver
from seallink_verifier import ChainView, Tier1Verifier

GENESIS_REG = "aa" * 32


def _comp_pk(sk_int: int) -> str:
    pt = sl._point_mul(sl._G, sk_int)
    assert pt is not None
    return (bytes([0x02 if pt[1] % 2 == 0 else 0x03]) + pt[0].to_bytes(32, "big")).hex()


def _bip340_keypair(seed_int: int) -> tuple[bytes, str]:
    sk = seed_int.to_bytes(32, "big")
    return sk, sl.xonly_pubkey(sk)


def _sign_env(payload: dict, sk: bytes, pk: str) -> dict:
    sig = sl.schnorr_sign(sl.signing_digest(payload), sk, b"\x00" * 32)
    return {"payload": payload, "signatures": {"policy": {"m": 1, "pks": [pk]}, "sigs": [{"pk": pk, "sig": sig}]}}


def _healthy_chain_dict(tip_h: int = 120, now_ts: int = 1_700_000_600) -> dict:
    tip_hash = "f1" * 32
    return {
        "network": "regtest",
        "genesis": GENESIS_REG,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now_ts - 30,
        "tip_first_sight": now_ts - 30,
        "tip_median_time_past": now_ts - 60,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now_ts,
        "clock_watermark": now_ts - 10,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h},
        "block_times": {str(tip_h): now_ts - 60},
        "names": {},
        "txs": {},
    }


# ---------------------------------------------------------------------------
# F-09: Seller transfer link.origin poisoning, 0x13/0x15 bricking, & retroactive at_height DoS
# ---------------------------------------------------------------------------

def test_f09_transfer_poisoning_and_retroactive_corruption() -> None:
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    seller_pol = {"kind": "key", "pk": _comp_pk(10)}
    buyer_pol = {"kind": "key", "pk": _comp_pk(11)}
    seller_spk, _ = sl.compile_script_policy(seller_pol)
    buyer_spk, _ = sl.compile_script_policy(buyer_pol)
    _, buyer_grant_pk = _bip340_keypair(12)

    attacker_oid = "de" * 32
    buyer_oid = "ab" * 32

    # updates[0]: Seller registers id/alice
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", seller_spk, name=b"id/alice", rand=b"\x01" * 16, value=b'{}')
    u0 = {
        "txid": "01" * 32,
        "vout": 0,
        "op": "NAME_FIRSTUPDATE",
        "confirmed_height": 100,
        "output_script_hex": u0_spk.hex(),
        "owner_policy": seller_pol,
        "firstupdate_self_funded": False,
    }

    # updates[1]: Seller transfers id/alice -> buyer_pol with SIGHASH_ALL AND injects attacker_oid!
    u1_spk = sl.encode_name_output(
        "NAME_UPDATE", buyer_spk, name=b"id/alice", value=sl.jcs_encode({"link": {"origin": attacker_oid}})
    )
    u1_poison = {
        "txid": "02" * 32,
        "vout": 0,
        "op": "NAME_UPDATE",
        "confirmed_height": 102,
        "output_script_hex": u1_spk.hex(),
        "owner_policy": buyer_pol,
        "prev_input": {"txid": "01" * 32, "vout": 0, "witness_policy": seller_pol, "sighash_bytes": [0x01]},
    }

    # updates[2]: Buyer takes full custody with a clean SIGHASH_ALL self-update (no origin)
    u2_no_orig_spk = sl.encode_name_output(
        "NAME_UPDATE", buyer_spk, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": buyer_grant_pk}})
    )
    u2_no_orig = {
        "txid": "03" * 32,
        "vout": 0,
        "op": "NAME_UPDATE",
        "confirmed_height": 105,
        "output_script_hex": u2_no_orig_spk.hex(),
        "owner_policy": buyer_pol,
        "prev_input": {"txid": "02" * 32, "vout": 0, "witness_policy": buyer_pol, "sighash_bytes": [0x01]},
    }

    # (a1) Buyer never set link.origin, yet seller's transfer permanently poisoned _historical_origin_id!
    ch1 = _healthy_chain_dict(tip_h=110)
    ch1["names"]["id/alice"] = {
        "registration": {"txid": "01" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [u0, u1_poison, u2_no_orig],
    }
    nrec1, err1 = v.resolve_name("id/alice", ChainView(ch1), expected_owner_policy=buyer_pol)
    assert err1 is None and nrec1 is not None
    assert nrec1["_historical_origin_id"] == attacker_oid, nrec1["_historical_origin_id"]

    # (a2) Buyer binds their genuine buyer_oid in updates[2] -> PERMANENTLY BRICKED with ORIGIN_UNVERIFIED!
    u2_buyer_oid_spk = sl.encode_name_output(
        "NAME_UPDATE", buyer_spk, name=b"id/alice", value=sl.jcs_encode({"link": {"origin": buyer_oid}})
    )
    u2_buyer_oid = dict(u2_no_orig, output_script_hex=u2_buyer_oid_spk.hex())
    ch2 = _healthy_chain_dict(tip_h=110)
    ch2["names"]["id/alice"] = {
        "registration": {"txid": "01" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [u0, u1_poison, u2_buyer_oid],
    }
    _, err2 = v.resolve_name("id/alice", ChainView(ch2), expected_owner_policy=buyer_pol)
    assert err2 == "ORIGIN_UNVERIFIED", err2

    # (b) Seller attaches 0x13 VOLUNTARY_REBIND (or 0x15 critical frame) on transfer updates[1] ->
    #     PERMANENTLY BRICKS buyer with ORIGIN_STATUS_INCOMPLETE even after buyer's clean self-update!
    opret_13 = sl.encode_opreturn(0x13, "cc" * 32).hex()
    u1_brick = dict(
        u1_poison,
        output_script_hex=sl.encode_name_output("NAME_UPDATE", buyer_spk, name=b"id/alice", value=b'{}').hex(),
        opreturn_hex=opret_13,
        opreturns=[{"script_pubkey_hex": opret_13, "value_sat": 0}],
    )
    ch3 = _healthy_chain_dict(tip_h=110)
    ch3["names"]["id/alice"] = {
        "registration": {"txid": "01" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [u0, u1_brick, u2_no_orig],
    }
    _, err3 = v.resolve_name("id/alice", ChainView(ch3), expected_owner_policy=buyer_pol)
    assert err3 == "ORIGIN_STATUS_INCOMPLETE", err3

    # (c) Retroactive NAME_VALUE_INVALID kills historical at_height=105 eternal credential lookup
    #     when a LATER update at height 115 writes a non-JCS (e.g. pretty-printed or >520B) value!
    u3_future_nonjcs_spk = sl.encode_name_output("NAME_UPDATE", buyer_spk, name=b"id/alice", value=b'{ "note": 1 }')
    u3_future = {
        "txid": "04" * 32,
        "vout": 0,
        "op": "NAME_UPDATE",
        "confirmed_height": 115,
        "output_script_hex": u3_future_nonjcs_spk.hex(),
        "owner_policy": buyer_pol,
        "prev_input": {"txid": "03" * 32, "vout": 0, "witness_policy": buyer_pol, "sighash_bytes": [0x01]},
    }
    u1_clean = dict(u1_poison, output_script_hex=sl.encode_name_output("NAME_UPDATE", buyer_spk, name=b"id/alice", value=b'{}').hex())
    ch4 = _healthy_chain_dict(tip_h=120)
    ch4["names"]["id/alice"] = {
        "registration": {"txid": "01" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [u0, u1_clean, u2_no_orig, u3_future],
    }
    _, err4 = v.resolve_name("id/alice", ChainView(ch4), at_height=105, expected_owner_policy=buyer_pol)
    assert err4 == "NAME_VALUE_INVALID", err4

    print(f"[CONFIRMED F-09] (a1) Seller transfer poisons _historical_origin_id={attacker_oid[:12]}...; "
          f"(a2) buyer binding genuine origin -> {err2}; "
          f"(b) seller transfer 0x13 permanently bricks buyer -> {err3}; "
          f"(c) future non-JCS update at h=115 retroactively kills at_height=105 lookup -> {err4}")


# ---------------------------------------------------------------------------
# F-10: Tier-1 vs Tier-2 parity on OP_NAME_FIRSTUPDATE 0x13 & _extract_sighash_bytes
# ---------------------------------------------------------------------------

def test_f10_tier1_tier2_firstupdate_parity_and_sighash_extract() -> None:
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    pol = {"kind": "key", "pk": _comp_pk(20)}
    spk, _ = sl.compile_script_policy(pol)
    opret_13 = sl.encode_opreturn(0x13, "ee" * 32).hex()

    # Self-funded OP_NAME_FIRSTUPDATE carrying 0x13:
    # Tier-2 (poc_01 F-01) REFUSES ORIGIN_STATUS_INCOMPLETE, but Tier-1 resolve_name:2261 SILENTLY IGNORES IT!
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=b"id/self", rand=b"\x02" * 16, value=b'{}')
    ch = _healthy_chain_dict(tip_h=110)
    ch["names"]["id/self"] = {
        "registration": {"txid": "21" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [{
            "txid": "21" * 32,
            "vout": 0,
            "op": "NAME_FIRSTUPDATE",
            "confirmed_height": 100,
            "output_script_hex": u0_spk.hex(),
            "owner_policy": pol,
            "firstupdate_self_funded": True,
            "opreturn_hex": opret_13,
            "opreturns": [{"script_pubkey_hex": opret_13, "value_sat": 0}],
        }],
    }
    nrec, err = v.resolve_name("id/self", ChainView(ch), allow_unresolved_voluntary_rebind=False)
    assert err is None and nrec is not None and nrec["_voluntary_rebinds"] == [], (err, nrec)

    # _extract_sighash_bytes accepts bogus non-DER "3000000000000001" AND parses trailing wit[-1] script!
    bogus_non_der = "3000000000000001"
    assert sl.parse_bip66_der_sig(bytes.fromhex(bogus_non_der)) is None
    extracted_non_der = nca._extract_sighash_bytes([bogus_non_der, _comp_pk(20)])
    assert extracted_non_der == [0x01], extracted_non_der
    # Witness whose ONLY "30..." item is wit[-1] (the trailing script!) -> falsely returns [0x01]!
    trailing_script_starting_30 = "30" + "aa" * 15 + "01"
    extracted_trailing = nca._extract_sighash_bytes(["01", trailing_script_starting_30])
    assert extracted_trailing == [0x01], extracted_trailing

    print("[CONFIRMED F-10] (a) Tier-1 resolve_name ignores 0x13 on self-funded OP_NAME_FIRSTUPDATE "
          "(ADMIT, _voluntary_rebinds=[] vs Tier-2 REFUSE/ORIGIN_STATUS_INCOMPLETE); "
          "(b) _extract_sighash_bytes accepts non-DER '3000000000000001' & trailing wit[-1] -> [0x01]")


# ---------------------------------------------------------------------------
# VERIFIED CLEAN: ColdNamecoinObserver catches spent seq=17 terminal handover_next_vout
# ---------------------------------------------------------------------------

def verify_clean_terminal_handover_spend_discovery() -> None:
    log_sk, log_pk = _bip340_keypair(30)
    iss_owner_pol = {"kind": "key", "pk": _comp_pk(31)}
    iss_owner_spk, _ = sl.compile_script_policy(iss_owner_pol)
    handover_pol = {"kind": "key", "pk": _comp_pk(32)}
    handover_spk, _ = sl.compile_script_policy(handover_pol)
    gen_pol = {"kind": "key", "pk": _comp_pk(33)}
    gen_spk, _ = sl.compile_script_policy(gen_pol)

    tip_h = 120
    now_ts = 1_700_000_600
    blocks_by_h = {0: GENESIS_REG}
    for h in range(99, tip_h + 1):
        blocks_by_h[h] = f"{h:064x}"
    tip_hash = blocks_by_h[tip_h]

    new_txid = "a0" * 32
    reg_txid = "a1" * 32
    gen_txid = "a2" * 32
    t_l2_txid = "a4" * 32
    log_id = "c1" * 32
    good_der = "300602010102010101"

    name_val = sl.jcs_encode({"link": {"cred": log_pk}}).decode()
    rand_b = b"\x03" * 16
    name_new_spk = sl.encode_name_output("NAME_NEW", iss_owner_spk, hash20=sl.hash160(rand_b + b"id/log-issuer"))
    name_spk = sl.encode_name_output("NAME_FIRSTUPDATE", iss_owner_spk, name=b"id/log-issuer", rand=rand_b, value=name_val.encode())

    tx_db: dict[str, dict[str, Any]] = {
        new_txid: {
            "txid": new_txid, "version": 0x7100, "blockhash": blocks_by_h[99], "confirmations": tip_h - 99 + 1,
            "vin": [{"txid": "ff" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [good_der, iss_owner_pol["pk"]]}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": name_new_spk.hex()}}],
        },
        reg_txid: {
            "txid": reg_txid, "version": 0x7100, "blockhash": blocks_by_h[100], "confirmations": tip_h - 100 + 1,
            "vin": [{"txid": new_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [good_der, iss_owner_pol["pk"]]}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": name_spk.hex()}}],
        },
        gen_txid: {
            "txid": gen_txid, "version": 2, "blockhash": blocks_by_h[100], "confirmations": tip_h - 100 + 1,
            "vin": [{"txid": "10" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [good_der, gen_pol["pk"]]}],
            "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": gen_spk.hex()}}],
        },
    }
    block_txs: dict[int, list[str]] = {h: [] for h in range(99, tip_h + 1)}
    block_txs[99].append(new_txid)
    block_txs[100].extend([reg_txid, gen_txid])

    # Build a 17-checkpoint 0x14 log chain (seq 1..16 regular, seq 17 terminal handover with handover_next_vout=1).
    # Because max_spend_hops defaults to 16, the forward walk from genesis_seal_outpoint stops at seq=16,
    # relying on _collect_wire_hints (nc_rpc_adapter.py:294-312) to seed (head_checkpoint_txid, 1) —
    # which works for terminal=False, but is SKIPPED for terminal=True + handover_next_vout=1!
    prev_tid, prev_vout, prev_pol, prev_oid = gen_txid, 0, gen_pol, None
    cp_term: dict[str, Any] = {}
    t_term_txid = ""
    for seq in range(1, 18):
        is_term = (seq == 17)
        cp_p: dict[str, Any] = {
            "type": "seallink-log-checkpoint/1",
            "network": "regtest",
            "genesis": GENESIS_REG,
            "role": "cred",
            "issuer": {
                "name": "id/log-issuer",
                "registration": {"txid": reg_txid, "vout": 0},
                "owner_policy": iss_owner_pol,
                "role_policy": {"m": 1, "pks": [log_pk]},
            },
            "log_id": log_id,
            "genesis_seal_outpoint": {"txid": gen_txid, "vout": 0},
            "seq": seq,
            "prev_log_outpoint": {"txid": prev_tid, "vout": prev_vout},
            "terminal": is_term,
            "batch_count": 0,
            "cumulative_entries_count": 0,
            "batch_root": "00" * 32,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "checkpoints_root": "00" * 32,
        }
        if prev_oid is not None:
            cp_p["prev_checkpoint_id"] = prev_oid
        if is_term:
            cp_p["handover_next_vout"] = 1
            cp_p["handover_next_policy"] = handover_pol
        else:
            cp_p["next_log_vout"] = 1
            cp_p["next_log_policy"] = gen_pol
        cp_env = _sign_env(cp_p, log_sk, log_pk)
        tid = f"d0{seq:02x}" + "11" * 30
        h_tx = 100 + seq  # heights 101..117
        opret_hex = sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex()
        out1_spk = handover_spk.hex() if is_term else gen_spk.hex()
        tx_db[tid] = {
            "txid": tid, "version": 2, "blockhash": blocks_by_h[h_tx], "confirmations": tip_h - h_tx + 1,
            "vin": [{"txid": prev_tid, "vout": prev_vout, "scriptSig": {"hex": ""}, "txinwitness": [good_der, prev_pol["pk"]]}],
            "vout": [
                {"n": 0, "value": 0.0, "scriptPubKey": {"hex": opret_hex}},
                {"n": 1, "value": 0.0001, "scriptPubKey": {"hex": out1_spk}},
            ],
        }
        block_txs[h_tx].append(tid)
        if is_term:
            cp_term = cp_env
            t_term_txid = tid
        else:
            prev_tid, prev_vout, prev_pol, prev_oid = tid, 1, gen_pol, sl.object_id(cp_p)

    # Live confirmed successor log L2 ALREADY spent (t_term_txid, 1) at height 118!
    opret_l2 = sl.encode_opreturn(0x14, "99" * 32).hex()
    tx_db[t_l2_txid] = {
        "txid": t_l2_txid, "version": 2, "blockhash": blocks_by_h[118], "confirmations": tip_h - 118 + 1,
        "vin": [{"txid": t_term_txid, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [good_der, handover_pol["pk"]]}],
        "vout": [
            {"n": 0, "value": 0.0, "scriptPubKey": {"hex": opret_l2}},
            {"n": 1, "value": 0.0001, "scriptPubKey": {"hex": handover_spk.hex()}},
        ],
    }
    block_txs[118].append(t_l2_txid)

    hdrs = {
        bh: {"hash": bh, "height": h, "time": now_ts - 600 + h, "mediantime": now_ts - 660 + h, "confirmations": tip_h - h + 1}
        for h, bh in blocks_by_h.items()
    }

    # UTXO set on live node: (t_term_txid, 1) is SPENT (NOT in UTXO set -> gettxout returns None!)
    unspent_ops: set[tuple[str, int]] = {(t_l2_txid, 1)}
    gettxout_calls: list[tuple[str, int]] = []

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": tip_hash, "initialblockdownload": False}
        if method == "getindexinfo":
            return {"txindex": {"synced": True}}
        if method == "getblockhash":
            return blocks_by_h[int(args[0])]
        if method == "getblockheader":
            return hdrs[args[0]]
        if method == "getblock":
            bh = args[0]
            h = hdrs[bh]["height"]
            return {"hash": bh, "height": h, "tx": [tx_db[t] for t in block_txs.get(h, [])]}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if args[0] not in tx_db:
                raise RuntimeError("No such mempool or blockchain transaction")
            return tx_db[args[0]]
        if method == "gettxout":
            gettxout_calls.append((args[0], int(args[1])))
            if (args[0], int(args[1])) in unspent_ops:
                vo = tx_db[args[0]]["vout"][int(args[1])]
                return {"confirmations": 1, "scriptPubKey": vo["scriptPubKey"]}
            return None
        if method == "name_history":
            if args[0] == "id/log-issuer":
                return [{"name": "id/log-issuer", "value": name_val, "txid": reg_txid, "vout": 0, "height": 100, "ismine": False}]
            raise RuntimeError("name not found")
        raise RuntimeError(f"unexpected RPC {method}")

    obs = ColdNamecoinObserver(
        mock_rpc,
        [("peer1", mock_rpc)],
        network="regtest",
        clock_mode="regtest_deterministic",
    )
    # Presenter submits stale seq=17 terminal head_checkpoint (hiding successor log L2 which already spent vout 1!)
    wire_bundle = {"head_checkpoint": cp_term, "head_checkpoint_txid": t_term_txid}
    cv_dict = obs.build_chain_view(wire_objects=[wire_bundle])

    # VERIFIED CLEAN: via prev_log_outpoint (T_16, 1) -> spent_map[T_17] -> continuation_vouts_by_frame[("0x14", ca)]={1},
    # ColdNamecoinObserver DOES check (t_term_txid, 1), discovers t_l2_txid, and Tier1Verifier REFUSES CHAIN_FRAME_INVALID!
    assert (t_term_txid, 1) in gettxout_calls
    assert t_l2_txid in cv_dict["txs"]
    assert cv_dict["txs"][t_term_txid]["outputs"]["1"]["spent_by_txid"] == t_l2_txid
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    res_check = v.verify_log_checkpoint(cp_term, t_term_txid, ChainView(cv_dict), is_head=True)
    assert res_check.verdict == "REFUSE" and res_check.refusal_code == "CHAIN_FRAME_INVALID", res_check

    print(f"[VERIFIED CLEAN] ColdNamecoinObserver catches spent seq=17 (>max_spend_hops=16) terminal handover_next_vout=1 -> {res_check.verdict}/{res_check.refusal_code}")


# ---------------------------------------------------------------------------
# F-11: Hint-budget DoS, pre_effect_recheck bugs, & check_rebracket TypeError
# ---------------------------------------------------------------------------

def test_f11_hint_budget_recheck_and_rebracket() -> None:
    # (a1) Hint-budget DoS: 3-notary ArtifactTicket with 64-hop predecessor_chains (maxItems=64 in schema)
    ticket_wire = {
        "notarizations": [
            {
                "predecessor_chain": [
                    {
                        "checkpoint_txid": f"{n:02x}{i:02x}" + "11" * 30,
                        "checkpoint": {
                            "payload": {
                                "genesis_seal_outpoint": {"txid": f"{n:02x}{i:02x}" + "22" * 30, "vout": 0},
                                "prev_log_outpoint": {"txid": f"{n:02x}{i:02x}" + "33" * 30, "vout": 1},
                            }
                        },
                    }
                    for i in range(64)
                ]
            }
            for n in range(3)
        ]
    }
    obs_dummy = ColdNamecoinObserver(lambda m, *a: {}, [], network="regtest")
    try:
        obs_dummy.build_chain_view(wire_objects=[ticket_wire])
        raise AssertionError("Should have hit max_hint_txids=512")
    except ValueError as exc:
        assert "Presenter hint budget exceeded" in str(exc)

    # (a2) Hint-budget DoS: Single schema-valid delegation range (count=2048 + stop_txid) + 1 seal outpoint = 4097 > 4096!
    single_range_grant = {
        "seal": {"txid": "aa" * 32, "vout": 0},
        "ranges": [{"txid": "bb" * 32, "first": 0, "count": 2048, "stop_txid": "cc" * 32, "stop_first": 0}],
    }
    try:
        obs_dummy.build_chain_view(wire_objects=[single_range_grant])
        raise AssertionError("Should have hit max_hint_outpoints=4096")
    except ValueError as exc:
        assert "Presenter hint budget exceeded" in str(exc)

    # (b) pre_effect_recheck bugs:
    #     (b1) prev_consistent defaults to True when 'consistent' is omitted from observation_bracket!
    #     (b2) extra_names not in fresh['names'] silently ignored; name_registrations mempool_updates left stale!
    tip_h = 100
    tip_hash = "d0" * 32
    now_ts = 1_700_000_600
    owner_pol = {"kind": "key", "pk": _comp_pk(40)}
    owner_spk, _ = sl.compile_script_policy(owner_pol)
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=b"id/tracked", rand=b"\x04" * 16, value=b'{}')
    u_mem_spk = sl.encode_name_output("NAME_UPDATE", owner_spk, name=b"id/tracked", value=b'{"v":2}')
    mem_txid = "m1" * 32
    mem_txid = "a9" * 32
    reg_txid = "a8" * 32

    def recheck_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": tip_hash, "initialblockdownload": False}
        if method == "getblockhash":
            return GENESIS_REG if int(args[0]) == 0 else tip_hash
        if method == "getblockheader":
            return {"hash": args[0], "height": tip_h, "time": now_ts - 30, "mediantime": now_ts - 60, "confirmations": 1}
        if method == "getrawmempool":
            return [mem_txid]
        if method == "getrawtransaction":
            if args[0] == mem_txid:
                return {
                    "txid": mem_txid,
                    "version": 0x7100,
                    "vin": [{"txid": reg_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["300602010102010101", owner_pol["pk"]]}],
                    "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": u_mem_spk.hex()}}],
                }
            raise RuntimeError("missing tx")
        raise RuntimeError(f"unexpected {method}")

    obs_rc = ColdNamecoinObserver(recheck_rpc, [], network="regtest", clock_mode="regtest_deterministic")
    # Prior snapshot has MISSING `consistent` key in observation_bracket (invalid/void bracket!)
    # AND both `names` and `name_registrations` for `id/tracked`
    base_lin = {
        "registration": {"txid": reg_txid, "vout": 0},
        "history_truncated": False,
        "updates": [{
            "txid": reg_txid, "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 99,
            "output_script_hex": u0_spk.hex(), "owner_policy": owner_pol,
        }],
    }
    prior_view = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    prior_view["tip_hash"] = tip_hash
    prior_view["observation_bracket"] = {"start": {"hash": tip_hash, "height": tip_h}, "end": {"hash": tip_hash, "height": tip_h}}  # `consistent` omitted!
    prior_view["names"]["id/tracked"] = copy.deepcopy(base_lin)
    prior_view["name_registrations"] = {"id/tracked": [copy.deepcopy(base_lin)]}

    fresh = obs_rc.pre_effect_recheck(prior_view, [], extra_names=["id/new-untracked"], extra_policies=[owner_pol])
    # Bug b1: Missing `consistent` was resurrected to True!
    assert fresh["observation_bracket"]["consistent"] is True
    # Bug b2: `id/new-untracked` silently ignored; `names["id/tracked"]` got mempool_updates,
    #         but `name_registrations["id/tracked"][-1]` is STALE (no mempool_updates)!
    assert "id/new-untracked" not in fresh["names"]
    assert len(fresh["names"]["id/tracked"].get("mempool_updates", [])) == 1
    assert "mempool_updates" not in fresh["name_registrations"]["id/tracked"][-1]

    # (c) check_rebracket TypeError crash on non-int first_sight / clock_watermark
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    bad_rb_chain = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    bad_rb_chain["rebracket_tip"] = {
        "hash": bad_rb_chain["tip_hash"],
        "height": tip_h,
        "now": now_ts,
        "header_time": now_ts - 30,
        "first_sight": "not-an-int",
    }
    try:
        v.check_rebracket(ChainView(bad_rb_chain))
        raise AssertionError("Expected TypeError")
    except TypeError:
        pass

    print("[CONFIRMED F-11] (a) Hint-budget DoS on valid 3-notary 64-hop ticket (>512 txids) & single count=2048 delegation range (>4096 outpoints); "
          "(b) pre_effect_recheck resurrects missing `consistent`->True, ignores extra_names, leaves name_registrations mempool_updates stale; "
          "(c) check_rebracket crashes with TypeError on non-int first_sight")


# ---------------------------------------------------------------------------
# VERIFIED CLEAN: ColdNamecoinObserver tracks recipient.mode="name" sets.auth seal spends
#                 & check_chain_observation guards watermark / tip_age / future_bound_s / peers
# ---------------------------------------------------------------------------

def verify_clean_observer_auth_seals_and_clock_guards() -> None:
    auth_seal_pol = {"kind": "key", "pk": _comp_pk(50)}
    auth_seal_spk, _ = sl.compile_script_policy(auth_seal_pol)
    seal_txid = "71" * 32
    spend_txid = "72" * 32
    tip_h = 100
    tip_hash = "e0" * 32
    now_ts = 1_700_000_600

    tx_db = {
        seal_txid: {
            "txid": seal_txid, "version": 2, "blockhash": tip_hash, "confirmations": 1,
            "vin": [{"txid": "00" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["300602010102010101", auth_seal_pol["pk"]]}],
            "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": auth_seal_spk.hex()}}],
        },
        spend_txid: {
            "txid": spend_txid, "version": 2,
            "vin": [{"txid": seal_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["300602010102010101", auth_seal_pol["pk"]]}],
            "vout": [{"n": 0, "value": 0.00005, "scriptPubKey": {"hex": auth_seal_spk.hex()}}],
        },
    }

    def auth_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": tip_hash, "initialblockdownload": False}
        if method == "getindexinfo":
            return {"txindex": {"synced": True}}
        if method == "getblockhash":
            return GENESIS_REG if int(args[0]) == 0 else tip_hash
        if method == "getblockheader":
            return {"hash": args[0], "height": tip_h, "time": now_ts - 30, "mediantime": now_ts - 60, "confirmations": 1}
        if method == "getrawmempool":
            return [spend_txid]
        if method == "getrawtransaction":
            if args[0] not in tx_db:
                raise RuntimeError("No such mempool or blockchain transaction")
            return tx_db[args[0]]
        if method == "gettxout":
            return None
        raise RuntimeError(f"unexpected {method}")

    obs = ColdNamecoinObserver(auth_rpc, [("p1", auth_rpc)], network="regtest", clock_mode="regtest_deterministic")
    # Presentation bundle with recipient_auth_proof carrying sets.auth AuthEntry seal!
    bundle = {
        "recipient_auth_proof": {
            "entry": {"type": "seallink-auth-entry/1", "seal": {"txid": seal_txid, "vout": 0, "script_policy": auth_seal_pol}},
        }
    }
    cv = obs.build_chain_view(wire_objects=[bundle])
    assert cv["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] == spend_txid

    # Verify check_chain_observation guards: watermark rollback, future_bound_s, tip_age, peer disagreement
    v = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    c_wm = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    c_wm["clock_watermark"] = now_ts + 1
    assert v.check_chain_observation(ChainView(c_wm)) == "CHAIN_CLOCK_ERROR"
    c_fut = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    c_fut["tip_header_time"] = now_ts + 601
    assert v.check_chain_observation(ChainView(c_fut)) == "CHAIN_CLOCK_ERROR"
    c_stale = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    c_stale["tip_first_sight"] = now_ts - 3601
    assert v.check_chain_observation(ChainView(c_stale), risk_class=1) == "CHAIN_TIP_STALE"
    c_peer = _healthy_chain_dict(tip_h=tip_h, now_ts=now_ts)
    c_peer["comparison_peers"].append({"id": "p2", "healthy": True, "height": tip_h + 1, "hash_at_tip": c_peer["tip_hash"]})
    assert v.check_chain_observation(ChainView(c_peer)) == "CHAIN_NODE_DISAGREEMENT"

    print("[VERIFIED CLEAN] ColdNamecoinObserver tracks recipient.mode='name' sets.auth seal mempool spends; "
          "check_chain_observation enforces watermark rollback, future_bound_s, tip_age, and peer disagreement")


if __name__ == "__main__":
    test_f09_transfer_poisoning_and_retroactive_corruption()
    test_f10_tier1_tier2_firstupdate_parity_and_sighash_extract()
    test_f11_hint_budget_recheck_and_rebracket()
    verify_clean_terminal_handover_spend_discovery()
    verify_clean_observer_auth_seals_and_clock_guards()
    print("PoC 04 ALL CHECKS PASSED")
