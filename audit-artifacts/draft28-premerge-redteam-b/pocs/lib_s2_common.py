#!/usr/bin/env python3
"""Shared pure-public-API fixture builders for Surface S2 Phase-2 audit scripts.

Zero private helper calls into $WT; zero monkey-patching; strict Draft 2020-12 jsonschema active.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import pathlib
import struct
import sys
from typing import Any

WT = pathlib.Path(
    str(Path(__file__).resolve().parents[3])
)
sys.path.insert(0, str(WT / "tools"))

import jsonschema
import seallink_ref as sl
import seallink_verifier as sv
import nc_rpc_adapter as nca

assert sv.jsonschema_available(), "jsonschema MUST be active!"

# Pure-Python secp256k1 ECDSA BIP-66 DER signer (for constructing test tx witnesses)
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _ec_mul(pt: tuple[int, int], k: int) -> tuple[int, int]:
    res = None
    cur: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _ec_add(res, cur)
        cur = _ec_add(cur, cur)
        k >>= 1
    assert res is not None
    return res


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def ecdsa_sign_bip66(msg32: bytes, privkey: bytes, sighash_type: int = 0x01, *, high_s: bool = False) -> bytes:
    d = int.from_bytes(privkey, "big")
    z = int.from_bytes(msg32, "big")
    k = int.from_bytes(hashlib.sha256(privkey + msg32 + bytes([sighash_type])).digest(), "big") % (_N - 1) + 1
    R = _ec_mul(_G, k)
    r = R[0] % _N
    s = (pow(k, _N - 2, _N) * (z + r * d)) % _N
    if high_s:
        if s <= _N // 2:
            s = _N - s
    else:
        if s > _N // 2:
            s = _N - s
    body = _der_int(r) + _der_int(s)
    return bytes([0x30, len(body)]) + body + bytes([sighash_type])


def dummy_der_sig_hex(label: str = "sig", sighash_type: int = 0x01) -> str:
    priv = sl.deterministic_privkey(f"dummy-der-{label}")
    msg = sl.sha256(label.encode("utf-8"))
    return ecdsa_sign_bip66(msg, priv, sighash_type=sighash_type).hex()


def enc_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def serialize_tx(
    version: int,
    vins: list[dict[str, Any]],
    vouts: list[tuple[int, bytes]],
    locktime: int = 0,
    *,
    force_segwit: bool = False,
) -> bytes:
    has_wit = force_segwit or any(v.get("witness") for v in vins)
    out = bytearray(struct.pack("<I", version))
    if has_wit:
        out.extend(b"\x00\x01")
    out.extend(enc_varint(len(vins)))
    for v in vins:
        out.extend(bytes.fromhex(v["prev_txid"])[::-1])
        out.extend(struct.pack("<I", v["prev_vout"]))
        ss = v.get("script_sig", b"")
        out.extend(enc_varint(len(ss)))
        out.extend(ss)
        out.extend(struct.pack("<I", v.get("sequence", 0xFFFFFFFF)))
    out.extend(enc_varint(len(vouts)))
    for val_sat, spk in vouts:
        out.extend(struct.pack("<Q", val_sat))
        out.extend(enc_varint(len(spk)))
        out.extend(spk)
    if has_wit:
        for v in vins:
            w = v.get("witness", [])
            out.extend(enc_varint(len(w)))
            for it in w:
                out.extend(enc_varint(len(it)))
                out.extend(it)
    out.extend(struct.pack("<I", locktime))
    return bytes(out)


def make_key_policy(label: str) -> tuple[bytes, dict[str, Any], bytes]:
    priv = sl.deterministic_privkey(label)
    pk = sl.compressed_pubkey(priv)
    pol = {"kind": "key", "pk": pk}
    spk, _ = sl.compile_script_policy(pol)
    return priv, pol, spk


def make_multisig_policy(labels: list[str], m: int) -> tuple[dict[str, bytes], dict[str, Any], bytes, bytes]:
    by_pk: dict[str, bytes] = {}
    for lb in labels:
        priv = sl.deterministic_privkey(lb)
        by_pk[sl.compressed_pubkey(priv)] = priv
    pks = sorted(by_pk.keys())
    pol = {"kind": "multisig", "m": m, "pks": pks}
    spk, ws = sl.compile_script_policy(pol)
    assert ws is not None
    return by_pk, pol, spk, ws


def make_arbiter_or_both_policy(la: str, lb: str, larb: str) -> tuple[dict[str, bytes], dict[str, Any], bytes, bytes]:
    pa = sl.deterministic_privkey(la)
    pb = sl.deterministic_privkey(lb)
    parb = sl.deterministic_privkey(larb)
    pka, pkb, pkarb = sl.compressed_pubkey(pa), sl.compressed_pubkey(pb), sl.compressed_pubkey(parb)
    a, b = sorted([pka, pkb])
    pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a, "b": b, "arbiter": pkarb}}
    spk, ws = sl.compile_script_policy(pol)
    assert ws is not None
    return {pka: pa, pkb: pb, pkarb: parb}, pol, spk, ws


def mine_regtest_header(
    height: int,
    prev_hash_be: str,
    merkle_root_le: bytes,
    ntime: int,
    nbits: int = 0x207FFFFF,
) -> tuple[str, str]:
    nver = 1 if height == 0 else ((1 << 16) | 4)
    target = sl.bits_to_target(nbits)
    prev_le = bytes.fromhex(prev_hash_be)[::-1]
    prefix = struct.pack("<I", nver) + prev_le + merkle_root_le + struct.pack("<II", ntime, nbits)
    for nonce in range(100000):
        hdr = prefix + struct.pack("<I", nonce)
        h_le = sl.dsha256(hdr)
        if int.from_bytes(h_le, "little") <= target:
            return hdr.hex(), h_le[::-1].hex()
    raise RuntimeError("failed to mine regtest header")


def build_regtest_block_with_tx(
    height: int,
    prev_hash_be: str,
    ntime: int,
    tx_raw: bytes,
    *,
    legacy_block: bool = False,
    extra_txs: list[bytes] | None = None,
) -> dict[str, Any]:
    """Build a consensus-valid regtest block containing [coinbase, tx, *extra_txs] and exact Merkle proofs."""
    tx_parsed = sl.parse_raw_tx(tx_raw)
    all_non_cb = [tx_parsed] + [sl.parse_raw_tx(r) for r in (extra_txs or [])]
    # Build wtxid root for BIP-141 coinbase commitment
    reserved = b"\x00" * 32
    wtxids = [b"\x00" * 32] + [t["wtxid_le"] for t in all_non_cb]

    def _btc_merkle(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
        levels = [list(leaves)]
        while len(levels[-1]) > 1:
            cur = levels[-1]
            if len(cur) % 2 == 1:
                cur = cur + [cur[-1]]
            nxt = [sl.dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)]
            levels.append(nxt)
        return levels[-1][0], levels

    def _branch(levels: list[list[bytes]], index: int) -> list[str]:
        br: list[str] = []
        idx = index
        for lvl in levels[:-1]:
            if len(lvl) % 2 == 1:
                lvl = lvl + [lvl[-1]]
            sib = lvl[idx ^ 1]
            br.append(sib[::-1].hex())
            idx >>= 1
        return br

    wtxid_root_le, w_levels = _btc_merkle(wtxids)
    wit_commit = sl.dsha256(wtxid_root_le + reserved)

    # CoinBase tx (height push in scriptSig >= 4 bytes so non_witness_bytes != 64)
    cb_ss = struct.pack("<BI", 4, height) + b"seallink-cb-pad"
    cb_vouts = [(50_0000_0000, b"\x00\x14" + b"\x11" * 20)]
    if not legacy_block:
        cb_vouts.append((0, b"\x6a\x24\xaa\x21\xa9\xed" + wit_commit))
    cb_vin = {
        "prev_txid": "00" * 32,
        "prev_vout": 0xFFFFFFFF,
        "script_sig": cb_ss,
        "sequence": 0xFFFFFFFF,
        "witness": ([] if legacy_block else [reserved]),
    }
    cb_raw = serialize_tx(2, [cb_vin], cb_vouts, force_segwit=(not legacy_block))
    cb_parsed = sl.parse_raw_tx(cb_raw)
    assert len(cb_parsed["non_witness_bytes"]) != 64

    txids = [cb_parsed["txid_le"]] + [t["txid_le"] for t in all_non_cb]
    merkle_root_le, t_levels = _btc_merkle(txids)
    hdr_hex, bhash = mine_regtest_header(height, prev_hash_be, merkle_root_le, ntime)
    return {
        "height": height,
        "header_hex": hdr_hex,
        "block_hash": bhash,
        "ntime": ntime,
        "coinbase_tx_hex": cb_raw.hex(),
        "coinbase_merkle_branch": _branch(t_levels, 0),
        "tx_index": 1,
        "txid_branch": _branch(t_levels, 1),
        "wtxid_branch": _branch(w_levels, 1),
        "wtxid_coinbase_branch": _branch(w_levels, 0),
        "tx_raw": tx_raw,
        "tx_parsed": tx_parsed,
        "t_levels": t_levels,
        "w_levels": w_levels,
        "branch_fn": _branch,
    }


def make_empty_regtest_block(height: int, prev_hash_be: str, ntime: int) -> dict[str, Any]:
    cb_ss = struct.pack("<BI", 4, height) + b"seallink-empty-cb"
    cb_raw = serialize_tx(
        2,
        [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": cb_ss, "sequence": 0xFFFFFFFF}],
        [(50_0000_0000, b"\x00\x14" + b"\x11" * 20)],
    )
    cb_parsed = sl.parse_raw_tx(cb_raw)
    hdr_hex, bhash = mine_regtest_header(height, prev_hash_be, cb_parsed["txid_le"], ntime)
    return {"height": height, "header_hex": hdr_hex, "block_hash": bhash, "ntime": ntime}


def sign_p2wpkh_input(
    tx_raw_unsigned: bytes,
    in_idx: int,
    prev_val_sat: int,
    priv: bytes,
    sighash_type: int = 0x01,
    *,
    high_s: bool = False,
) -> list[bytes]:
    tx_p = sl.parse_raw_tx(tx_raw_unsigned)
    pk_b = bytes.fromhex(sl.compressed_pubkey(priv))
    sc = b"\x76\xa9\x14" + sl.hash160(pk_b) + b"\x88\xac"
    sh = sl.compute_bip143_sighash(tx_p, in_idx, sc, prev_val_sat, sighash_type)
    sig = ecdsa_sign_bip66(sh, priv, sighash_type=sighash_type, high_s=high_s)
    return [sig, pk_b]


def sign_p2wsh_witness(
    tx_raw_unsigned: bytes,
    in_idx: int,
    prev_val_sat: int,
    ws: bytes,
    privs: list[bytes],
    sighash_type: int = 0x01,
    *,
    prefix_items: list[bytes] | None = None,
    suffix_items: list[bytes] | None = None,
) -> list[bytes]:
    tx_p = sl.parse_raw_tx(tx_raw_unsigned)
    sh = sl.compute_bip143_sighash(tx_p, in_idx, ws, prev_val_sat, sighash_type)
    sigs = [ecdsa_sign_bip66(sh, pr, sighash_type=sighash_type) for pr in privs]
    return list(prefix_items or []) + sigs + list(suffix_items or []) + [ws]


_CV_VALIDATOR = None


def validate_chainview_schema(cv_raw: dict[str, Any]) -> None:
    global _CV_VALIDATOR
    if _CV_VALIDATOR is None:
        from referencing import Registry, Resource
        resources = []
        for sdir in (WT / "schemas", WT / "conformance" / "schemas"):
            for sp in sorted(sdir.glob("*.schema.json")):
                doc = json.loads(sp.read_text())
                if "$id" in doc:
                    resources.append((doc["$id"], Resource.from_contents(doc)))
        reg = Registry().with_resources(resources)
        cv_doc = json.loads((WT / "conformance" / "schemas" / "chainview.schema.json").read_text())
        _CV_VALIDATOR = jsonschema.Draft202012Validator(cv_doc, registry=reg)
    errs = list(_CV_VALIDATOR.iter_errors(cv_raw))
    assert not errs, f"ChainView failed strict Draft 2020-12 chainview.schema.json: {errs[0].message} at {list(errs[0].path)}"


def make_base_chainview(
    *,
    network: str = "regtest",
    genesis: str | None = None,
    tip_height: int = 100,
    now: int = 1700001000,
) -> dict[str, Any]:
    if genesis is None:
        genesis = (
            "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
            if network == "main"
            else "aa" * 32
        )
    blocks = {f"{h:064x}": h for h in range(0, tip_height + 1)}
    block_times = {str(h): now - (tip_height - h) * 10 - 60 for h in range(0, tip_height + 1)}
    tip_hash = f"{tip_height:064x}"
    tip_mtp = block_times[str(tip_height)]
    cv = {
        "network": network,
        "genesis": genesis,
        "tip_height": tip_height,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 50,
        "tip_median_time_past": tip_mtp,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_utc",
        "best_header_height": tip_height,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_height},
            "end": {"hash": tip_hash, "height": tip_height},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_height, "hash_at_tip": tip_hash}
        ],
        "blocks": blocks,
        "block_times": block_times,
        "txs": {},
        "names": {},
    }
    validate_chainview_schema(cv)
    return cv


def make_funding_tx(
    cv: dict[str, Any],
    txid: str,
    confirmed_height: int,
    outputs: dict[str, dict[str, Any]],
    *,
    prev_txid: str | None = None,
    prev_vout: int = 0,
    prev_pol: dict[str, Any] | None = None,
    version: int = 2,
) -> str:
    if prev_pol is None:
        _, prev_pol, _ = make_key_policy("global-funder")
    spk_p = sl.compile_script_policy(prev_pol)[0].hex()
    wit_extra = [prev_pol["pk"]] if prev_pol.get("kind") == "key" else None
    inputs = []
    if prev_txid is not None:
        inputs.append(sv.make_segwit_input(prev_txid, prev_vout, witness_extra=wit_extra, prevout_script_pubkey_hex=spk_p))
    else:
        inputs.append(sv.make_segwit_input("ff" * 32, 0, witness_extra=wit_extra, prevout_script_pubkey_hex=spk_p))
    cv["txs"][txid] = {
        "confirmed_height": confirmed_height,
        "block_hash": f"{confirmed_height:064x}",
        "block_time": cv["block_times"][str(confirmed_height)],
        "version": version,
        "inputs": inputs,
        "outputs": outputs,
    }
    return txid
