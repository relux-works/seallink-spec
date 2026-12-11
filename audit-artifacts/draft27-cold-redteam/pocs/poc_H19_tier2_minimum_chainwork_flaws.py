#!/usr/bin/env python3
"""PoC H-19 [Class I — MEDIUM]: Tier-2 SPV minimum_chainwork Uint53 overflow & 1-header terminal page lockout (+ regtest epoch_start_time & H-19(2) Class II spec gaps).

Citations:
  - Spec: profiles/PROFILE-artifact-v1.md §3 (L57-58, L80), §3.2;
          schemas/runner-contract.schema.json (L7038: minimum_chainwork -> common.schema.json#/$defs/Uint53)
  - Impl: tools/seallink_verifier.py:16998-17007 (total_chainwork accumulates only headers[1:], compared per-page
          against minimum_chainwork -> 1-header terminal page ALWAYS has total_chainwork == 0!),
          tools/seallink_verifier.py:16984 (regtest skips H%2016==0 epoch_start_time update -> Class II interop gap),
          tools/seallink_ref.py:4918,4924-4956 (multi-CNameScript rejected & multi-output prevout_tx defended -> Class II spec gap)

Demonstrates:
  - Positive (Class I live exploits):
    1. A single mainnet Namecoin block at nBits=0x17053894 has work = 231,550,258,105,073,408,054,453
       (~2.57e7x larger than Uint53 max 9,007,199,254,740,991): runner-contract.schema.json rejects
       even 1 mainnet block's work as WIRE_MEMBER, capping minimum_chainwork at ~3.9e-8 of 1 block!
    2. A valid 1-header terminal continuation page (headers=[h3], no new blocks beyond checkpoint h3)
       has total_chainwork == 0 -> ADMITS at minimum_chainwork=0, but REFUSES TICKET_PROOF_INVALID
       for ANY minimum_chainwork >= 1 (no cross-page chainwork accumulation!).
    3. Regtest crossing H=2016 leaves next_header_checkpoint.epoch_start_time unchanged at genesis
       time rather than updating at the retarget boundary (Class II interop divergence).
  - Negative controls:
    1. A 2-header continuation page (headers=[h3, h4]) accumulates work for h4 (>= 1) and ADMITS
       with minimum_chainwork=1.
    2. H-19(2) defended in tools/: a tx with 2 CNameScript outputs returns (False, "TICKET_PROOF_INVALID"),
       while a valid NAME_FIRSTUPDATE spending vin[0]=change, vin[1]=NAME_NEW (non-zero prevout vout=1)
       passes verify_tier2_name_update_tx (Class II spec gap only).
"""
from __future__ import annotations

import struct
import sys

import seallink_ref as sl
import seallink_verifier as sv

G_PT = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _der_sign(msg32: bytes, sk32: bytes, sht: int = 0x01) -> bytes:
    d = int.from_bytes(sk32, "big")
    z = int.from_bytes(msg32, "big")
    k = int.from_bytes(sl.sha256(sk32 + msg32 + bytes([sht])), "big") % (SECP_N - 1) + 1
    pt = sl._point_mul(G_PT, k)
    assert pt is not None
    r = pt[0] % SECP_N
    s = (pow(k, SECP_N - 2, SECP_N) * (z + r * d)) % SECP_N
    if s > SECP_N // 2:
        s = SECP_N - s

    def _ei(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return bytes([0x02, len(b)]) + b

    body = _ei(r) + _ei(s)
    return bytes([0x30, len(body)]) + body + bytes([sht])


def _raw_tx(ver: int, vins: list, vouts: list) -> bytes:
    has_w = any(w for _, _, w in vins)
    out = struct.pack("<I", ver) + (b"\x00\x01" if has_w else b"") + sl._encode_varint(len(vins))
    for ptx_le, pv, _ in vins:
        out += ptx_le + struct.pack("<I", pv) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
    out += sl._encode_varint(len(vouts))
    for val, spk in vouts:
        out += struct.pack("<Q", val) + sl._encode_varint(len(spk)) + spk
    if has_w:
        for _, _, w in vins:
            out += sl._encode_varint(len(w))
            for it in w:
                out += sl._encode_varint(len(it)) + it
    return out + struct.pack("<I", 0)


def _mine_rt(prev_hdr: bytes | None, mr_le: bytes, ntime_i: int, ver: int = 0x00010004) -> bytes:
    prev_le = sl.dsha256(prev_hdr) if prev_hdr else b"\x00" * 32
    tgt = sl.bits_to_target(0x207FFFFF)
    for nc in range(100000):
        hb = struct.pack("<I32s32sIII", ver, prev_le, mr_le, ntime_i, 0x207FFFFF, nc)
        if int.from_bytes(sl.dsha256(hb)[::-1], "big") <= tgt:
            return hb
    raise RuntimeError("mine failed")


def _mk_blk(prev_hdr: bytes, h_i: int, ntime_i: int, prev_raw: bytes, tx_raw: bytes):
    tx_t = sl.parse_raw_tx(tx_raw)
    w_res = b"\x00" * 32
    w_comm = sl.dsha256(sl.dsha256(b"\x00" * 32 + tx_t["wtxid_le"]) + w_res)
    cb_ss = b"\x02\x01" + bytes([h_i & 0xFF]) + bytes([(h_i >> 8) & 0xFF])
    cb_raw = (
        struct.pack("<I", 1)
        + b"\x00\x01\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + sl._encode_varint(len(cb_ss))
        + cb_ss
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 5000)
        + sl._encode_varint(38)
        + (b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)
        + b"\x01\x20"
        + w_res
        + struct.pack("<I", 0)
    )
    cb_t = sl.parse_raw_tx(cb_raw)
    mr_le = sl.dsha256(cb_t["txid_le"] + tx_t["txid_le"])
    hb = _mine_rt(prev_hdr, mr_le, ntime_i)
    return hb, {
        "block_hash": sl.dsha256(hb)[::-1].hex(),
        "block_header_hex": hb.hex(),
        "block_height": h_i,
        "coinbase_merkle_branch": [tx_t["txid"]],
        "coinbase_tx_hex": cb_raw.hex(),
        "prevout_tx_hex": prev_raw.hex(),
        "tx_hex": tx_raw.hex(),
        "tx_index": 1,
        "txid_branch": [cb_t["txid"]],
        "wtxid_branch": ["00" * 32],
        "wtxid_coinbase_branch": [tx_t["wtxid"]],
    }


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    # --- Positive 1: Mainnet 1-block chainwork overflows Uint53 by ~2.57e7x ---
    mainnet_nbits = 0x17053894
    one_mainnet_block_work = (1 << 256) // (sl.bits_to_target(mainnet_nbits) + 1)
    uint53_max = (1 << 53) - 1
    assert one_mainnet_block_work == 231550258105073408054453
    assert one_mainnet_block_work > uint53_max * 25_000_000
    assert sv.validate_against_schema("common.schema.json#/$defs/Uint53", one_mainnet_block_work) == "WIRE_MEMBER"
    assert sv.validate_against_schema("common.schema.json#/$defs/Uint53", uint53_max) is None

    # --- Positive 2: 1-header terminal continuation page has total_chainwork == 0 -> breaks at minimum_chainwork >= 1 ---
    rt_gen = _mine_rt(None, sl.dsha256(b"rt-h19"), 1296688602, ver=1)
    rt_genesis = sl.dsha256(rt_gen)[::-1].hex()
    v_rt = sv.Tier1Verifier("regtest", rt_genesis, enabled_modules={"core", "artifact-notarization"})

    sk1 = sl.deterministic_privkey("h19-k1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"

    nm = b"id/t2h19"
    rand = b"\x33" * 20
    nn_raw = _raw_tx(0x7100, [(b"\x55" * 32, 0, [])], [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + nm)))])
    nn_t = sl.parse_raw_tx(nn_raw)
    fu_u = sl.parse_raw_tx(_raw_tx(0x7100, [(nn_t["txid_le"], 0, [])], [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b""))]))
    fu_z = sl.compute_bip143_sighash(fu_u, 0, sc1, 1000, 0x01)
    fu_raw = _raw_tx(0x7100, [(nn_t["txid_le"], 0, [_der_sign(fu_z, sk1), bytes.fromhex(pk1)])], [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b""))])
    fu_t = sl.parse_raw_tx(fu_raw)
    reg = {"txid": fu_t["txid"], "vout": 0}

    h1 = _mine_rt(rt_gen, sl.dsha256(b"h19-1"), 1296688610)
    h2, u0 = _mk_blk(h1, 2, 1296688620, nn_raw, fu_raw)
    h3 = _mine_rt(h2, sl.dsha256(b"h19-3"), 1296688630)
    h4 = _mine_rt(h3, sl.dsha256(b"h19-4"), 1296688640)

    nc1 = {
        "custody_broken": False,
        "entries_seen": 1,
        "h_seg": 2,
        "height": 2,
        "last_block_hash": u0["block_hash"],
        "last_tx_index": 1,
        "name": "id/t2h19",
        "owner_policy": pol1,
        "registration": reg,
        "registration_height": 2,
        "tip_value_validated": True,
        "txid": fu_t["txid"],
        "vout": 0,
        "writer_verified": True,
    }
    pg1 = {
        "genesis": rt_genesis,
        "has_more": True,
        "headers": [
            {"header_hex": rt_gen.hex(), "height": 0},
            {"header_hex": h1.hex(), "height": 1},
            {"header_hex": h2.hex(), "height": 2},
            {"header_hex": h3.hex(), "height": 3},
        ],
        "limit": 10,
        "name": "id/t2h19",
        "network": "regtest",
        "next_cursor": nc1,
        "registration": reg,
        "type": "seallink-tier2-name-history/1",
        "updates": [u0],
    }
    r1 = v_rt.verify_tier2_name_history_page(pg1, pol1, current_time=1296688660, minimum_chainwork=1)
    assert r1.verdict == "ADMIT", r1
    cp3 = r1.details["next_header_checkpoint"]
    cur1 = r1.details["next_cursor"]

    pg2_single = {
        "cursor_height": cur1["height"],
        "cursor_owner_policy": cur1["owner_policy"],
        "cursor_txid": cur1["txid"],
        "cursor_vout": cur1["vout"],
        "genesis": rt_genesis,
        "has_more": False,
        "headers": [{"header_hex": h3.hex(), "height": 3}],
        "limit": 10,
        "name": "id/t2h19",
        "network": "regtest",
        "registration": reg,
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    r2_zero = v_rt.verify_tier2_name_history_page(pg2_single, pol1, trusted_checkpoint=cp3, expected_cursor=cur1, current_time=1296688660, minimum_chainwork=0)
    r2_one = v_rt.verify_tier2_name_history_page(pg2_single, pol1, trusted_checkpoint=cp3, expected_cursor=cur1, current_time=1296688660, minimum_chainwork=1)
    assert r2_zero.verdict == "ADMIT", r2_zero
    assert r2_one.verdict == "REFUSE" and r2_one.refusal_code == "TICKET_PROOF_INVALID", r2_one

    # --- Positive 3 (Class II interop): Regtest crossing H=2016 leaves epoch_start_time unchanged ---
    h2015 = _mine_rt(h2, sl.dsha256(b"h2015"), 1296690000)
    h2016 = _mine_rt(h2015, sl.dsha256(b"h2016"), 1296690600)
    cp2015 = {
        "block_hash": sl.dsha256(h2015)[::-1].hex(),
        "epoch_start_time": 1296688602,
        "height": 2015,
        "nbits_hex": f"{0x207FFFFF:08x}",
        "recent_11_times": [1296689900 + i * 10 for i in range(11)],
    }
    cur_2010 = {**cur1, "height": 2010, "registration_height": 2010, "h_seg": 2010}
    pg_2016 = {
        **pg2_single,
        "cursor_height": 2010,
        "headers": [{"header_hex": h2015.hex(), "height": 2015}, {"header_hex": h2016.hex(), "height": 2016}],
    }
    r_2016 = v_rt.verify_tier2_name_history_page(pg_2016, pol1, trusted_checkpoint=cp2015, expected_cursor=cur_2010, current_time=1296691000)
    assert r_2016.verdict == "ADMIT" and r_2016.details["next_header_checkpoint"]["epoch_start_time"] == 1296688602, r_2016

    # --- Negative Control 1: 2-header continuation page [h3, h4] ADMITS at minimum_chainwork=1 ---
    pg2_two = {**pg2_single, "headers": [{"header_hex": h3.hex(), "height": 3}, {"header_hex": h4.hex(), "height": 4}]}
    r2_ctrl = v_rt.verify_tier2_name_history_page(pg2_two, pol1, trusted_checkpoint=cp3, expected_cursor=cur1, current_time=1296688660, minimum_chainwork=1)
    assert r2_ctrl.verdict == "ADMIT", r2_ctrl

    # --- Negative Control 2 (H-19(2)): Multi-CNameScript output rejected & vin[0]=change, vin[1]=NAME_NEW accepted ---
    fu_2out_raw = _raw_tx(
        0x7100,
        [(nn_t["txid_le"], 0, [_der_sign(fu_z, sk1), bytes.fromhex(pk1)])],
        [
            (1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b"")),
            (1000, sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/other", value=b"")),
        ],
    )
    _, prf_2out = _mk_blk(h1, 2, 1296688621, nn_raw, fu_2out_raw)
    ok_2out, err_2out = sl.verify_segwit_name_update_proof(prf_2out, pol1, "id/t2h19")
    assert ok_2out is False and err_2out == "TICKET_PROOF_INVALID", (ok_2out, err_2out)

    # Multi-output prevout_tx (vout 0 = change, vout 1 = NAME_NEW) spent at vin[1] (vin[0] = unrelated funding)
    nn_multi_raw = _raw_tx(
        0x7100,
        [(b"\x66" * 32, 0, [])],
        [(2000, spk1), (1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + nm)))],
    )
    nn_multi_t = sl.parse_raw_tx(nn_multi_raw)
    fu_m_u = sl.parse_raw_tx(
        _raw_tx(
            0x7100,
            [(b"\x77" * 32, 0, []), (nn_multi_t["txid_le"], 1, [])],
            [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b""))],
        )
    )
    fu_m_z = sl.compute_bip143_sighash(fu_m_u, 1, sc1, 1000, 0x01)
    fu_m_raw = _raw_tx(
        0x7100,
        [(b"\x77" * 32, 0, []), (nn_multi_t["txid_le"], 1, [_der_sign(fu_m_z, sk1), bytes.fromhex(pk1)])],
        [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b""))],
    )
    _, prf_m = _mk_blk(h1, 2, 1296688622, nn_multi_raw, fu_m_raw)
    ok_m, info_m = sl.verify_segwit_name_update_proof(prf_m, pol1, "id/t2h19")
    assert ok_m is True and isinstance(info_m, dict), (ok_m, info_m)

    print("PASS [positive/Class I]: mainnet 1-block work (2.31e23) overflows Uint53 schema by 2.57e7x; 1-header terminal page refuses TICKET_PROOF_INVALID for any minimum_chainwork>=1; regtest H=2016 preserves genesis epoch_start_time")
    print("PASS [negative control]: 2-header page ADMITS at minimum_chainwork=1; H-19(2) 2-CNameScript tx refuses TICKET_PROOF_INVALID and vin[1]=NAME_NEW(vout=1) succeeds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
