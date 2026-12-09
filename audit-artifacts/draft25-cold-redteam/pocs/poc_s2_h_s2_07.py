#!/usr/bin/env python3
"""
PoC for H-S2-07 (Class I, HIGH):
Tier-2 SPV Retroactively Bricks Historical `at_height` Verification After 16,384 Post-`at_height`
Lawful Updates (`tools/seallink_verifier.py:14987-14988` & `schemas/profile-artifact.schema.json:155`),
Violating `SPEC-02 §3.3` Non-Retroactivity & Breaking Tier-1/Tier-2 Parity.

Empirically demonstrates:
  1. Schema cap: `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` enforces
     `entries_seen <= 16384` (rejecting `16385` with `WIRE_MEMBER`), even when `at_height_snapshot`
     captured historical state at only 1 entry `<= at_height`.
  2. Code bug (`tools/seallink_verifier.py:14987-14988` with default `max_history_steps=16384`):
     A valid Page 2 continuing from `expected_cursor` with `entries_seen = 16384` (only 1 update
     `<= at_height=2`, followed by 16,383 post-`at_height` lawful SIGHASH_ALL self-updates) and
     presenting update #16,385 at `h=5 > at_height=2` is REFUSED with `NAME_HISTORY_UNAVAILABLE`!
  3. Negative controls:
     - Tier-1 `resolve_name(..., at_height=2)` with default `max_history_steps=16384` on a 16,385-update
       lineage (1 update `<= at_height=2`, 16,384 post-`at_height` lawful updates) ADMITS!
     - Identical Tier-2 Page 2 with `entries_seen = 16383` (total 16,384) ADMITS!
"""
from __future__ import annotations

from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

REGTEST_NBITS = 0x207FFFFF


def _der_u(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def _sign_ecdsa_der(z32: bytes, sk_b: bytes, sht: int = 0x01) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"poc-ecdsa:" + sk_b + z32), "big") % (sl._N - 1) + 1
    r_pt = sl._point_mul(sl._G, k_i)
    assert r_pt is not None
    rv = r_pt[0] % sl._N
    sv_i = (pow(k_i, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + rv * d_i)) % sl._N
    if sv_i > sl._N // 2:
        sv_i = sl._N - sv_i
    body = _der_u(rv) + _der_u(sv_i)
    return b"\x30" + bytes([len(body)]) + body + bytes([sht])


def _build_raw_tx(ver: int, vins: list[tuple[bytes, int, bytes, int, list[bytes]]], vouts: list[tuple[int, bytes]]) -> bytes:
    has_w = any(w for *_, w in vins)
    out = bytearray(struct.pack("<I", ver))
    if has_w:
        out.extend(b"\x00\x01")
    out.extend(sl._encode_varint(len(vins)))
    for ptx_le, pv, ss_b, seq_i, _ in vins:
        out.extend(ptx_le + struct.pack("<I", pv) + sl._encode_varint(len(ss_b)) + ss_b + struct.pack("<I", seq_i))
    out.extend(sl._encode_varint(len(vouts)))
    for val_s, spk_b in vouts:
        out.extend(struct.pack("<Q", val_s) + sl._encode_varint(len(spk_b)) + spk_b)
    if has_w:
        for *_, w_i in vins:
            out.extend(sl._encode_varint(len(w_i)))
            for it_w in w_i:
                out.extend(sl._encode_varint(len(it_w)) + it_w)
    out.extend(struct.pack("<I", 0))
    return bytes(out)


def _mine_header(ver: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int) -> tuple[bytes, bytes]:
    target = sl.bits_to_target(REGTEST_NBITS)
    prefix = struct.pack("<I", ver) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, REGTEST_NBITS)
    for nonce in range(1000000):
        hdr = prefix + struct.pack("<I", nonce)
        h_le = sl.dsha256(hdr)
        if int.from_bytes(h_le, "little") <= target:
            return hdr, h_le
    raise RuntimeError("failed to mine regtest header")


def _build_update_proof(prev_raw: bytes, new_spk: bytes, sk: bytes, pk_hex: str, prev_hash_le: bytes, ntime: int, height: int) -> tuple[bytes, dict, bytes, bytes]:
    prev_t = sl.parse_raw_tx(prev_raw)
    utx = sl.parse_raw_tx(_build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, new_spk)]))
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_hex)) + b"\x88\xac"
    sh = sl.compute_bip143_sighash(utx, 0, sc, 1000, 0x01)
    wit = [_sign_ecdsa_der(sh, sk, 0x01), bytes.fromhex(pk_hex)]
    tx_raw = _build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, wit)], [(1000, new_spk)])
    tx_t = sl.parse_raw_tx(tx_raw)
    w_res = b"\x00" * 32
    w_comm = sl.dsha256(sl.dsha256(b"\x00" * 32 + tx_t["wtxid_le"]) + w_res)
    cb_raw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [w_res])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)])
    cb_t = sl.parse_raw_tx(cb_raw)
    hdr, h_le = _mine_header(0x00010004, prev_hash_le, sl.dsha256(cb_t["txid_le"] + tx_t["txid_le"]), ntime)
    proof = {
        "block_hash": h_le[::-1].hex(),
        "block_header_hex": hdr.hex(),
        "block_height": height,
        "coinbase_merkle_branch": [tx_t["txid"]],
        "coinbase_tx_hex": cb_raw.hex(),
        "prevout_tx_hex": prev_raw.hex(),
        "tx_hex": tx_raw.hex(),
        "tx_index": 1,
        "txid_branch": [cb_t["txid"]],
        "wtxid_branch": ["00" * 32],
        "wtxid_coinbase_branch": [tx_t["wtxid"]],
    }
    return tx_raw, proof, hdr, h_le


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"

    t0 = 1700000000
    gen_hdr, gen_le = _mine_header(1, b"\x00" * 32, sl.dsha256(b"gen-h-s2-07"), t0)
    gen_hex = gen_le[::-1].hex()

    sk1 = sl.sha256(b"h-s2-07-sk1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)
    name = "id/high-vol-issuer"
    reg_txid = sl.sha256(b"h-s2-07-reg").hex()

    # Build a synthetic prevout tx representing update #16,384 at height 4, and update #16,385 at height 5!
    upd_spk = sl.encode_name_output("NAME_UPDATE", spk1, name=name.encode(), value=b"{}")
    u16384_raw = _build_raw_tx(0x7100, [(b"\x77" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, upd_spk)])
    u16384_txid = sl.parse_raw_tx(u16384_raw)["txid"]

    h1_hdr, h1_le = _mine_header(0x00010004, gen_le, sl.dsha256(b"b1-07"), t0 + 600)
    h2_hdr, h2_le = _mine_header(0x00010004, h1_le, sl.dsha256(b"b2-07"), t0 + 1200)
    h3_hdr, h3_le = _mine_header(0x00010004, h2_le, sl.dsha256(b"b3-07"), t0 + 1800)
    h4_hdr, h4_le = _mine_header(0x00010004, h3_le, sl.dsha256(b"b4-07"), t0 + 2400)
    _, pf_16385, h5_hdr, _ = _build_update_proof(u16384_raw, upd_spk, sk1, pk1, h4_le, t0 + 3000, height=5)

    # Default Tier1Verifier (max_history_steps=16384!)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=gen_hex,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )
    assert v.max_history_steps == 16384

    base_cursor = {
        "name": name,
        "registration": {"txid": reg_txid, "vout": 0},
        "txid": u16384_txid,
        "vout": 0,
        "height": 4,
        "owner_policy": pol1,
        "registration_height": 1,
        "h_seg": 1,
        "last_block_hash": h4_le[::-1].hex(),
        "last_tx_index": 1,
        "entries_seen": 16384,
        "writer_verified": True,
        "tip_value_validated": True,
        "custody_broken": False,
        "at_height_snapshot": {
            "at_height": 2,
            "height": 1,  # Only 1 update existed <= at_height=2!
            "owner_policy": pol1,
            "writer_verified": True,
            "tip_value_validated": True,
            "custody_broken": False,
        },
    }
    # 1. Schema confirms entries_seen = 16384 is valid, while 16385 is rejected WIRE_MEMBER!
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor", base_cursor, require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor", {**base_cursor, "entries_seen": 16385}, require_jsonschema=True) == "WIRE_MEMBER"

    page2 = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": reg_txid, "vout": 0},
        "cursor_txid": u16384_txid,
        "cursor_vout": 0,
        "cursor_height": 4,
        "cursor_owner_policy": pol1,
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 0, "header_hex": gen_hdr.hex()},
            {"height": 1, "header_hex": h1_hdr.hex()},
            {"height": 2, "header_hex": h2_hdr.hex()},
            {"height": 3, "header_hex": h3_hdr.hex()},
            {"height": 4, "header_hex": h4_hdr.hex()},
            {"height": 5, "header_hex": h5_hdr.hex()},
        ],
        "updates": [pf_16385],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page2, require_jsonschema=True) is None

    # 2. Positive Exploit Assertion (Tier-2): Update #16,385 (> at_height=2) retroactively bricks at_height=2!
    res_brick = v.verify_tier2_name_history_page(page2, pol1, expected_cursor=base_cursor, current_time=t0 + 3060, at_height=2)
    assert res_brick.verdict == "REFUSE" and res_brick.refusal_code == "NAME_HISTORY_UNAVAILABLE", (
        f"Expected Tier-2 retroactive brick NAME_HISTORY_UNAVAILABLE, got {res_brick}"
    )

    # 3. Negative Control A (Tier-2 at 16,384 total): entries_seen=16383 + 1 update = 16,384 -> ADMIT!
    res_ok_t2 = v.verify_tier2_name_history_page(
        page2, pol1, expected_cursor={**base_cursor, "entries_seen": 16383}, current_time=t0 + 3060, at_height=2
    )
    assert res_ok_t2.verdict == "ADMIT", f"Tier-2 16,384 control failed: {res_ok_t2}"

    # 4. Negative Control B (Tier-1 Parity): 16,385-update lineage (1 <= at_height=2, 16,384 > at_height=2) ADMITS on Tier-1!
    bh1 = h1_le[::-1].hex()
    bh4 = h4_le[::-1].hex()
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x11" * 20, value=b"{}")
    updates_t1 = [{
        "op": "NAME_FIRSTUPDATE",
        "txid": reg_txid,
        "vout": 0,
        "confirmed_height": 1,
        "block_hash": bh1,
        "owner_policy": pol1,
        "output_script_hex": fu_spk.hex(),
        "firstupdate_self_funded": True,
    }]
    prev_tid = reg_txid
    upd_spk_hex = upd_spk.hex()
    for i in range(1, 16385):
        cur_tid = f"{i:064x}"
        updates_t1.append({
            "op": "NAME_UPDATE",
            "txid": cur_tid,
            "vout": 0,
            "confirmed_height": 4,
            "block_hash": bh4,
            "owner_policy": pol1,
            "output_script_hex": upd_spk_hex,
            "prev_input": {"txid": prev_tid, "vout": 0, "witness_policy": pol1, "sighash_bytes": [0x01]},
        })
        prev_tid = cur_tid
    assert len(updates_t1) == 16385
    cv_t1 = sv.ChainView({
        "network": "regtest",
        "genesis": gen_hex,
        "tip_height": 5,
        "tip_hash": bh4,
        "now": t0 + 3060,
        "blocks": {bh1: 1, bh4: 4},
        "names": {name: {"registration": {"txid": reg_txid, "vout": 0}, "updates": updates_t1}},
        "txs": {},
    })
    nrec_t1, err_t1 = v.resolve_name(name, cv_t1, expected_owner_policy=pol1, at_height=2)
    assert err_t1 is None and nrec_t1 is not None, f"Tier-1 16,385-update non-retroactive control failed: {err_t1}"

    print("PASS H-S2-07 (Class I, HIGH): Confirmed Tier-2 SPV retroactively bricks historical at_height=2 at update #16,385 (L14987-14988 & schema cap 16384), while Tier-1 ADMITS 16,385 updates non-retroactively.")


if __name__ == "__main__":
    main()
