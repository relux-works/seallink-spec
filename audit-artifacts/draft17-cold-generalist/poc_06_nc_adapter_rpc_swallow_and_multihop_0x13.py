#!/usr/bin/env python3
"""PoC for HIGH-04: ColdNamecoinObserver Transient RPC Error Swallowing & Single-Pass 0x13 Discovery.

Demonstrates two fail-open / discovery defects in tools/nc_rpc_adapter.py:
  1. `_get_raw_tx` (L789) catches ALL RuntimeError exceptions (including RPC timeouts,
     HTTP 503, connection resets — not just `-5` not-found) and silently returns `None`
     WITHOUT setting `node_reachable = False`. During Step 4b `0x13` discovery (L1795),
     a transient RPC timeout fetching `b2_reg_txid` silently omits `id/b2` from `ChainView`
     while keeping `node_reachable = True`. End-to-end: `Tier1Verifier.verify_origin_and_status()`
     then sees `b2_nrec is None` (`seallink_verifier.py:5395`), treats the matured `0x13`
     rebind as on-chain inert, and SILENTLY ADMITS superseded `id/b1` (instead of refusing
     `ORIGIN_STATUS_INCOMPLETE` or `CHAIN_UNHEALTHY`)!
  2. Step 4b (`L1780-1818`) runs only ONE discovery pass over `collected_txs`, so a
     2-hop withheld voluntary rebind chain (`B_1 -> B_2 -> B_3`) discovers `B_2` but
     NEVER discovers `B_3` or its maturity `block_times`.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _det_comp_key(seed: bytes) -> tuple[bytes, str]:
    d = hashlib.sha256(seed).digest()
    return d, sl.compressed_pubkey(d)


def _det_bip340_key(seed: bytes) -> tuple[bytes, str]:
    d = hashlib.sha256(seed).digest()
    return d, sl.xonly_pubkey(d)


def _mk_wit(pub_hex: str) -> list[str]:
    return ["30440220" + "11" * 32 + "0220" + "22" * 32 + "01", pub_hex]


def _build_env(*, inject_timeout_on_b2: bool) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, str]]:
    """Build autonomous origin + B_1 (0x13 -> B_2) + B_2 (0x13 -> B_3) on mock Namecoin RPC."""
    main_gen = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    block_hashes = {0: main_gen, **{h: hashlib.sha256(f"poc06-blk-{h}".encode()).hexdigest() for h in range(95, 601)}}
    now_ts = 1795220500

    _, pk_iss_owner = _det_comp_key(b"poc06-iss-owner")
    d_iss_cred, pk_iss_cred = _det_bip340_key(b"poc06-iss-cred")
    _, pk_b1 = _det_comp_key(b"poc06-b1")
    _, pk_b2 = _det_comp_key(b"poc06-b2")
    _, pk_b3 = _det_comp_key(b"poc06-b3")
    _, pk_bind_seal = _det_comp_key(b"poc06-bind-seal")
    _, pk_stat_a = _det_comp_key(b"poc06-stat-a")
    _, pk_stat_b = _det_comp_key(b"poc06-stat-b")
    _, pk_subj_init = _det_bip340_key(b"poc06-subj-init")

    iss_owner_pol = {"kind": "key", "pk": pk_iss_owner}
    b1_pol = {"kind": "key", "pk": pk_b1}
    b2_pol = {"kind": "key", "pk": pk_b2}
    b3_pol = {"kind": "key", "pk": pk_b3}
    bind_seal_pol = {"kind": "key", "pk": pk_bind_seal}
    stat_seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(pk_stat_a, pk_stat_b)}

    spk_iss = sl.compile_script_policy(iss_owner_pol)[0]
    spk1 = sl.compile_script_policy(b1_pol)[0]
    spk2 = sl.compile_script_policy(b2_pol)[0]
    spk3 = sl.compile_script_policy(b3_pol)[0]
    spk_bind = sl.compile_script_policy(bind_seal_pol)[0]
    spk_stat = sl.compile_script_policy(stat_seal_pol)[0]

    tx_iss_new = hashlib.sha256(b"iss-new").hexdigest()
    tx_iss_fu = hashlib.sha256(b"iss-fu").hexdigest()
    tx_root_coin = hashlib.sha256(b"root-coin").hexdigest()
    tx_seals = hashlib.sha256(b"seals-tx").hexdigest()
    tx_origin_anchor = hashlib.sha256(b"origin-anchor").hexdigest()
    tx_b1_new = hashlib.sha256(b"b1-new").hexdigest()
    tx_b1_fu = hashlib.sha256(b"b1-fu").hexdigest()
    tx_b1_bind = hashlib.sha256(b"b1-bind-0x0c").hexdigest()
    tx_b1_13 = hashlib.sha256(b"b1-13").hexdigest()
    tx_b2_new = hashlib.sha256(b"b2-new").hexdigest()
    tx_b2_fu = hashlib.sha256(b"b2-fu").hexdigest()
    tx_b2_13 = hashlib.sha256(b"b2-13").hexdigest()
    tx_b3_new = hashlib.sha256(b"b3-new").hexdigest()
    tx_b3_fu = hashlib.sha256(b"b3-fu").hexdigest()

    iss_pin = {
        "name": "id/registry",
        "registration": {"txid": tx_iss_fu, "vout": 0},
        "owner_policy": iss_owner_pol,
    }
    origin_payload: dict[str, Any] = {
        "type": "seallink-origin/1",
        "network": "main",
        "genesis": main_gen,
        "origin_class": "person",
        "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [pk_iss_cred]}},
        "capacity_authority": iss_pin,
        "subject_initial_key": pk_subj_init,
        "request_sha256": "11" * 32,
        "claims": {"intended_name": "id/b1", "intended_owner_policy": b1_pol},
        "binding_seal": {"txid": tx_seals, "vout": 0, "script_policy": bind_seal_pol},
        "status_seal": {"txid": tx_seals, "vout": 1, "script_policy": stat_seal_pol},
        "name_recovery": {"mode": "none"},
    }
    origin_env = sl.sign_envelope(origin_payload, [d_iss_cred], policy_pks=[pk_iss_cred], m=1, alg="bip340")
    origin_id = sl.object_id(origin_payload)
    origin_ca = sl.content_addr(origin_env)

    name_binding_b1 = {
        "type": "seallink-name-binding/1",
        "network": "main",
        "genesis": main_gen,
        "origin_id": origin_id,
        "seq": 1,
        "binding_mode": "initial",
        "name": "id/b1",
        "registration": {"txid": tx_b1_fu, "vout": 0},
        "owner_policy": b1_pol,
    }
    b1_bid = sl.object_id(name_binding_b1)

    origin_bundle = {
        "origin": origin_env,
        "origin_anchor_txid": tx_origin_anchor,
        "name_binding": name_binding_b1,
        "name_binding_txid": tx_b1_bind,
    }

    opret_origin = sl.encode_opreturn(0x09, origin_ca).hex()
    opret_b1_bind = sl.encode_opreturn(0x0C, b1_bid).hex()
    opret_b1_to_b2 = sl.encode_opreturn(0x13, "22" * 32, b2_reg_txid_hex=tx_b2_fu, b2_reg_vout=0, delay_blocks=144).hex()
    opret_b2_to_b3 = sl.encode_opreturn(0x13, "33" * 32, b2_reg_txid_hex=tx_b3_fu, b2_reg_vout=0, delay_blocks=144).hex()

    iss_val = json.dumps({"v": 1, "link": {"cred": pk_iss_cred}}, separators=(",", ":"), sort_keys=True)
    b1_val = json.dumps({"v": 1, "link": {"origin": origin_id}}, separators=(",", ":"), sort_keys=True)
    b2_val = json.dumps({"v": 1, "link": {"origin": origin_id}}, separators=(",", ":"), sort_keys=True)

    txs_rpc: dict[str, dict[str, Any]] = {
        tx_iss_new: {
            "txid": tx_iss_new, "version": 0x7100, "blockhash": block_hashes[96], "confirmations": 505,
            "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk_iss, hash20=sl.hash160(b"\x09" * 20 + b"id/registry")).hex()}}],
        },
        tx_iss_fu: {
            "txid": tx_iss_fu, "version": 0x7100, "blockhash": block_hashes[96], "confirmations": 505,
            "vin": [{"txid": tx_iss_new, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_iss_owner)}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_iss, name=b"id/registry", rand=b"\x09" * 20, value=iss_val.encode()).hex()}}],
        },
        tx_root_coin: {
            "txid": tx_root_coin, "version": 2, "blockhash": block_hashes[96], "confirmations": 505,
            "vin": [], "vout": [{"n": 0, "value": 1.0, "scriptPubKey": {"hex": spk_bind.hex()}}],
        },
        tx_seals: {
            "txid": tx_seals, "version": 2, "blockhash": block_hashes[98], "confirmations": 503,
            "vin": [{"txid": tx_root_coin, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_bind_seal)}],
            "vout": [
                {"n": 0, "value": 0.0001, "scriptPubKey": {"hex": spk_bind.hex()}},
                {"n": 1, "value": 0.0001, "scriptPubKey": {"hex": spk_stat.hex()}},
            ],
        },
        tx_origin_anchor: {
            "txid": tx_origin_anchor, "version": 2, "blockhash": block_hashes[99], "confirmations": 502,
            "vin": [{"txid": tx_root_coin, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_bind_seal)}],
            "vout": [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": opret_origin}}],
        },
        tx_b1_new: {
            "txid": tx_b1_new, "version": 0x7100, "blockhash": block_hashes[100], "confirmations": 501,
            "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(b"\x01" * 20 + b"id/b1")).hex()}}],
        },
        tx_b1_fu: {
            "txid": tx_b1_fu, "version": 0x7100, "blockhash": block_hashes[100], "confirmations": 501,
            "vin": [{"txid": tx_b1_new, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_b1)}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/b1", rand=b"\x01" * 20, value=b1_val.encode()).hex()}}],
        },
        tx_b1_bind: {
            "txid": tx_b1_bind, "version": 2, "blockhash": block_hashes[102], "confirmations": 499,
            "vin": [{"txid": tx_seals, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_bind_seal)}],
            "vout": [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": opret_b1_bind}}],
        },
        tx_b1_13: {
            "txid": tx_b1_13, "version": 0x7100, "blockhash": block_hashes[150], "confirmations": 451,
            "vin": [{"txid": tx_b1_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_b1)}],
            "vout": [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/b1", value=b"{}").hex()}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": opret_b1_to_b2}},
            ],
        },
        tx_b2_new: {
            "txid": tx_b2_new, "version": 0x7100, "blockhash": block_hashes[120], "confirmations": 481,
            "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk2, hash20=sl.hash160(b"\x02" * 20 + b"id/b2")).hex()}}],
        },
        tx_b2_fu: {
            "txid": tx_b2_fu, "version": 0x7100, "blockhash": block_hashes[120], "confirmations": 481,
            "vin": [{"txid": tx_b2_new, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_b2)}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/b2", rand=b"\x02" * 20, value=b"").hex()}}],
        },
        tx_b2_13: {
            "txid": tx_b2_13, "version": 0x7100, "blockhash": block_hashes[350], "confirmations": 251,
            "vin": [{"txid": tx_b2_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_b2)}],
            "vout": [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/b2", value=b2_val.encode()).hex()}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": opret_b2_to_b3}},
            ],
        },
        tx_b3_new: {
            "txid": tx_b3_new, "version": 0x7100, "blockhash": block_hashes[320], "confirmations": 281,
            "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk3, hash20=sl.hash160(b"\x03" * 20 + b"id/b3")).hex()}}],
        },
        tx_b3_fu: {
            "txid": tx_b3_fu, "version": 0x7100, "blockhash": block_hashes[320], "confirmations": 281,
            "vin": [{"txid": tx_b3_new, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": _mk_wit(pk_b3)}],
            "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk3, name=b"id/b3", rand=b"\x03" * 20, value=b"").hex()}}],
        },
    }
    spent_utxos = {(tx_seals, 0)}
    blocks_rpc = {}
    for h, bh in block_hashes.items():
        if h == 0:
            continue
        blocks_rpc[bh] = {
            "hash": bh, "height": h, "time": now_ts - (600 - h) * 600,
            "mediantime": now_ts - (600 - h) * 600, "confirmations": 601 - h,
            "tx": [tx for tx in txs_rpc.values() if tx.get("blockhash") == bh],
        }

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "main", "blocks": 600, "headers": 600, "bestblockhash": block_hashes[600], "initialblockdownload": False, "mediantime": now_ts}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": 600}}
        if method == "getblockhash":
            return block_hashes[int(args[0])]
        if method == "getblockheader":
            bh = str(args[0])
            b = blocks_rpc[bh]
            return {"hash": bh, "height": b["height"], "time": b["time"], "mediantime": b["mediantime"], "confirmations": b["confirmations"]}
        if method == "getblock":
            return blocks_rpc[str(args[0])]
        if method == "getrawmempool":
            return []
        if method == "gettxout":
            key = (str(args[0]), int(args[1]))
            if key in spent_utxos:
                return None
            txd_u = txs_rpc[key[0]]
            out_u = next(o for o in txd_u["vout"] if int(o["n"]) == key[1])
            return {"bestblock": block_hashes[600], "confirmations": 500, "value": out_u["value"], "scriptPubKey": out_u["scriptPubKey"]}
        if method == "getrawtransaction":
            tid = str(args[0])
            if inject_timeout_on_b2 and tid == tx_b2_fu:
                # Transient node timeout / HTTP 503 — NOT "-5 No such transaction"!
                raise RuntimeError("namecoin-cli getrawtransaction timed out")
            txd = txs_rpc.get(tid)
            if txd is None:
                raise RuntimeError("error code: -5 No such transaction")
            return txd
        if method == "name_history":
            nm = str(args[0])
            if nm == "id/registry":
                return [{"name": "id/registry", "txid": tx_iss_fu, "vout": 0, "height": 96, "expired": False, "expires_in": 35496}]
            if nm == "id/b1":
                return [
                    {"name": "id/b1", "txid": tx_b1_fu, "vout": 0, "height": 100, "expired": False, "expires_in": 35500},
                    {"name": "id/b1", "txid": tx_b1_13, "vout": 0, "height": 150, "expired": False, "expires_in": 35550},
                ]
            if nm == "id/b2":
                return [
                    {"name": "id/b2", "txid": tx_b2_fu, "vout": 0, "height": 120, "expired": False, "expires_in": 35520},
                    {"name": "id/b2", "txid": tx_b2_13, "vout": 0, "height": 350, "expired": False, "expires_in": 35750},
                ]
            if nm == "id/b3":
                return [
                    {"name": "id/b3", "txid": tx_b3_fu, "vout": 0, "height": 320, "expired": False, "expires_in": 35720},
                ]
            return []
        raise RuntimeError(f"Unexpected RPC {method} {args}")

    def mock_peer(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "main", "blocks": 600, "headers": 600, "bestblockhash": block_hashes[600], "initialblockdownload": False}
        if method == "getblockhash":
            return block_hashes[int(args[0])]
        raise RuntimeError(f"Unexpected peer RPC {method}")

    obs = nca.ColdNamecoinObserver(
        mock_rpc,
        [("peer-1", mock_peer)],
        network="main",
        clock_mode="operational",
        clock_now_fn=lambda: now_ts,
    )
    # Hostile presenter presents ONLY origin_bundle for superseded B_1 (withholding B_2 JSON!)
    cv_raw = obs.build_chain_view(wire_objects=[origin_bundle], extra_txids=[tx_origin_anchor, tx_b1_bind])
    return cv_raw, origin_bundle, iss_pin, {"tx_b2_fu": tx_b2_fu, "tx_b3_fu": tx_b3_fu}


def main() -> None:
    main_gen = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

    # Baseline (healthy RPC): ColdNamecoinObserver discovers id/b2 -> Tier1Verifier refuses ORIGIN_STATUS_INCOMPLETE!
    cv_healthy, ob_h, iss_pin_h, meta_h = _build_env(inject_timeout_on_b2=False)
    v_h = sv.Tier1Verifier(pinned_network="main", pinned_genesis=main_gen, trusted_origin_issuer_pins=[iss_pin_h], require_jsonschema=True)
    st_h, err_h = v_h.verify_origin_and_status(ob_h, sv.ChainView(cv_healthy))
    print("[Baseline: Healthy RPC on withheld 0x13 (B_1 -> B_2 -> B_3)]")
    print(f"  node_reachable    = {cv_healthy['node_reachable']}")
    print(f"  discovered names  = {sorted(cv_healthy['names'].keys())}")
    print(f"  verify_origin_and_status(B_1 bundle) -> state={st_h}, err={err_h}")
    assert cv_healthy["node_reachable"] is True
    assert "id/b2" in cv_healthy["names"]
    assert st_h is None and err_h == "ORIGIN_STATUS_INCOMPLETE"

    # Part 1: Transient RPC timeout on b2_reg_txid -> silently swallowed -> SUPERSEDED B_1 ADMITTED!
    cv_timeout, ob_t, iss_pin_t, meta_t = _build_env(inject_timeout_on_b2=True)
    v_t = sv.Tier1Verifier(pinned_network="main", pinned_genesis=main_gen, trusted_origin_issuer_pins=[iss_pin_t], require_jsonschema=True)
    st_t, err_t = v_t.verify_origin_and_status(ob_t, sv.ChainView(cv_timeout))
    print()
    print("[Part 1: Transient RPC timeout on getrawtransaction(b2_reg_txid) during Step 4b]")
    print(f"  node_reachable    = {cv_timeout['node_reachable']}  (BUG: timeout swallowed, kept True!)")
    print(f"  'id/b2' in names  = {'id/b2' in cv_timeout['names']}  (BUG: silently omitted!)")
    print(f"  verify_origin_and_status(B_1 bundle) -> err={err_t}, capacity={st_t['capacity'] if st_t else None}, active_binding={st_t['binding']['name'] if st_t else None}")
    assert cv_timeout["node_reachable"] is True
    assert "id/b2" not in cv_timeout["names"]
    assert err_t is None and st_t is not None and st_t["binding"]["name"] == "id/b1"

    # Part 2: Multi-hop withheld 0x13 chain (B_1 -> B_2 -> B_3) under healthy RPC
    print()
    print("[Part 2: Multi-hop withheld 0x13 chain B_1 -> B_2 -> B_3 (healthy RPC)]")
    print(f"  'id/b2' discovered? {'id/b2' in cv_healthy['names']}")
    print(f"  'id/b3' discovered? {'id/b3' in cv_healthy['names']}  (BUG: Step 4b runs only 1 pass!)")
    print(f"  b3_reg_txid in txs? {meta_h['tx_b3_fu'] in cv_healthy['txs']}")
    assert "id/b2" in cv_healthy["names"]
    assert "id/b3" not in cv_healthy["names"]
    assert meta_h["tx_b3_fu"] not in cv_healthy["txs"]

    print()
    print("CONFIRMED HIGH-04: Transient RPC error in _get_raw_tx causes end-to-end fail-open")
    print("admission of superseded B_1; single-pass Step 4b drops multi-hop withheld 0x13 chains.")


if __name__ == "__main__":
    main()
