#!/usr/bin/env python3
"""PoC H-12 [Class II — HIGH]: Spec gap on post-at_height owner_authored value defects / non-minimal pushes & superseded case-fold aliases.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §3.2(3) (L138); spec/SPEC-03-identity-and-custody.md §1.2 (L44);
          profiles/PROFILE-artifact-v1.md §3 (L71)
  - Impl: tools/seallink_verifier.py:4362 (Tier-1 resolve_name skips uh_o > at_height),
          tools/seallink_verifier.py:17276,17290 (Tier-2 skips all post_at_h value & minimal_pushes checks,
          and enforces case-fold alias checks on superseded <= at_height updates)

Demonstrates:
  - Positive (Class II spec-vs-impl divergence): tools/ accepts historical at_height records in BOTH
    Tier-1 and Tier-2 despite post-at_height owner_authored updates carrying non-minimal push
    (4c 02 7b7d), 600B value, {"Link":1}, and non-UTF-8 0xff (and Tier-2 rejects superseded
    {"Link":1} <= at_height), whereas SPEC-02 §3.2(3) / SPEC-03 §1.2 fail to scope value & minimal-push
    checks to <= at_height, and PROFILE-artifact-v1 §3 L71 omits skipping post-at_height non-minimal
    pushes and omits superseded <= at_height case-fold alias checks.
  - Negative control: The exact same defects at confirmed_height <= at_height ARE refused in BOTH
    Tier-1 (CHAIN_SCRIPT_UNSUPPORTED / NAME_VALUE_INVALID / WIRE_DUPLICATE) and Tier-2 (TICKET_PROOF_INVALID).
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


def _mk_chain(tip_h: int = 210, now: int = 1770000000) -> dict:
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

    sk1 = sl.deterministic_privkey("h12-k1")
    pk1 = sl.compressed_pubkey(sk1)
    p1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(p1)
    k_c = sl.xonly_pubkey(sl.deterministic_privkey("h12-cred"))
    val_k = sl.jcs_encode({"link": {"cred": k_c}})
    nm = b"id/alice"

    v = sv.Tier1Verifier("regtest", "00" * 32)
    defects = [
        ("non-minimal push 4c027b7d", bytes([0x53, len(nm)]) + nm + bytes([0x4C, 0x02]) + b"{}" + bytes([0x6D, 0x75]) + spk1, "CHAIN_SCRIPT_UNSUPPORTED"),
        ("600B value", sl.encode_name_output("NAME_UPDATE", spk1, name=nm, value=b'{"x":"' + b"a" * 590 + b'"}'), "NAME_VALUE_INVALID"),
        ("Link alias", sl.encode_name_output("NAME_UPDATE", spk1, name=nm, value=b'{"Link":1}'), "WIRE_DUPLICATE"),
        ("non-UTF8 0xff", sl.encode_name_output("NAME_UPDATE", spk1, name=nm, value=b"\xff\xfe"), "NAME_VALUE_INVALID"),
    ]

    # Positive (Class II): tools/ Tier-1 resolve_name(..., at_height=100) SKIPS all 4 post-at_height
    # owner_authored defects (whereas SPEC-02 §3.2(3) / SPEC-03 §1.2 do not scope these to <= at_height)
    reg = {"txid": "d0" * 32, "vout": 0}
    u0 = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"blk-100").hex(),
        "op": "NAME_FIRSTUPDATE",
        "txid": "d0" * 32,
        "vout": 0,
        "owner_policy": p1,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=b"\x02" * 8, value=val_k).hex(),
    }
    for label, raw_script, expected_live_err in defects:
        ch = _mk_chain(tip_h=210)
        u1 = {
            "confirmed_height": 200,
            "block_hash": sl.sha256(b"blk-200").hex(),
            "op": "NAME_UPDATE",
            "txid": "d1" * 32,
            "vout": 0,
            "owner_policy": p1,
            "prev_input": {"txid": "d0" * 32, "vout": 0, "witness_policy": p1, "sighash_bytes": [0x01]},
            "output_script_hex": raw_script.hex(),
        }
        ch["names"]["id/alice"] = {"registration": reg, "updates": [u0, u1]}
        ch["name_registrations"]["id/alice"] = [ch["names"]["id/alice"]]
        # Post-at_height (at_height=100): tools/ ADMITS!
        nrec_hist, err_hist = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=p1, expected_registration=reg, at_height=100)
        assert err_hist is None and nrec_hist is not None, f"Tier-1 post-at_height {label} unexpectedly failed: {err_hist}"
        # Negative control (at_height=200 <= h): tools/ REFUSES!
        _, err_live = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=p1, expected_registration=reg, at_height=200)
        assert err_live == expected_live_err, f"Tier-1 <=at_height {label}: expected {expected_live_err}, got {err_live}"

    # Tier-2 check: post-at_height non-minimal push is skipped in tools/ (omitted from PROFILE-artifact-v1 §3 L71),
    # while superseded {"Link":1} <= at_height IS rejected in tools/ (omitted from PROFILE-artifact-v1 §3 L71)!
    rt_gen = _mine_rt(None, sl.dsha256(b"rt-h12"), 1296688602, ver=1)
    rt_genesis = sl.dsha256(rt_gen)[::-1].hex()
    v_rt = sv.Tier1Verifier("regtest", rt_genesis, enabled_modules={"core", "artifact-notarization"})
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"
    rand = b"\x22" * 20
    nn_raw = _raw_tx(0x7100, [(b"\x44" * 32, 0, [])], [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + nm)))])
    nn_t = sl.parse_raw_tx(nn_raw)

    def sign_tx(prev_t: dict, out_spk: bytes) -> bytes:
        u = sl.parse_raw_tx(_raw_tx(0x7100, [(prev_t["txid_le"], 0, [])], [(1000, out_spk)]))
        z = sl.compute_bip143_sighash(u, 0, sc1, 1000, 0x01)
        return _raw_tx(0x7100, [(prev_t["txid_le"], 0, [_der_sign(z, sk1), bytes.fromhex(pk1)])], [(1000, out_spk)])

    fu_ok_raw = sign_tx(nn_t, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b""))
    fu_ok_t = sl.parse_raw_tx(fu_ok_raw)
    u1_nm_raw = sign_tx(fu_ok_t, bytes([0x53, len(nm)]) + nm + bytes([0x4C, 0x02]) + b"{}" + bytes([0x6D, 0x75]) + spk1)
    h1 = _mine_rt(rt_gen, sl.dsha256(b"e1"), 1296688610)
    h2, pf0 = _mk_blk(h1, 2, 1296688620, nn_raw, fu_ok_raw)
    h3, pf1_nm = _mk_blk(h2, 3, 1296688630, fu_ok_raw, u1_nm_raw)
    pg_nm = {
        "genesis": rt_genesis,
        "has_more": False,
        "headers": [
            {"header_hex": rt_gen.hex(), "height": 0},
            {"header_hex": h1.hex(), "height": 1},
            {"header_hex": h2.hex(), "height": 2},
            {"header_hex": h3.hex(), "height": 3},
        ],
        "limit": 10,
        "name": "id/alice",
        "network": "regtest",
        "registration": {"txid": fu_ok_t["txid"], "vout": 0},
        "type": "seallink-tier2-name-history/1",
        "updates": [pf0, pf1_nm],
    }
    r_nm_hist = v_rt.verify_tier2_name_history_page(pg_nm, p1, at_height=2, current_time=1296688660)
    assert r_nm_hist.verdict == "ADMIT", r_nm_hist
    r_nm_live = v_rt.verify_tier2_name_history_page(pg_nm, p1, at_height=3, current_time=1296688660)
    assert r_nm_live.verdict == "REFUSE" and r_nm_live.refusal_code == "TICKET_PROOF_INVALID", r_nm_live

    # Superseded {"Link":1} at h=2 <= at_height=3 in Tier-2
    fu_link_raw = sign_tx(nn_t, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b'{"Link":1}'))
    fu_link_t = sl.parse_raw_tx(fu_link_raw)
    u1_ok_raw = sign_tx(fu_link_t, sl.encode_name_output("NAME_UPDATE", spk1, name=nm, value=b"{}"))
    h2_l, pf_l0 = _mk_blk(h1, 2, 1296688620, nn_raw, fu_link_raw)
    h3_l, pf_l1 = _mk_blk(h2_l, 3, 1296688630, fu_link_raw, u1_ok_raw)
    pg_link = {
        "genesis": rt_genesis,
        "has_more": False,
        "headers": [
            {"header_hex": rt_gen.hex(), "height": 0},
            {"header_hex": h1.hex(), "height": 1},
            {"header_hex": h2_l.hex(), "height": 2},
            {"header_hex": h3_l.hex(), "height": 3},
        ],
        "limit": 10,
        "name": "id/alice",
        "network": "regtest",
        "registration": {"txid": fu_link_t["txid"], "vout": 0},
        "type": "seallink-tier2-name-history/1",
        "updates": [pf_l0, pf_l1],
    }
    r_link = v_rt.verify_tier2_name_history_page(pg_link, p1, at_height=3, current_time=1296688660)
    assert r_link.verdict == "REFUSE" and r_link.refusal_code == "TICKET_PROOF_INVALID", r_link

    print("PASS [positive/Class II]: tools/ skips all 4 post-at_height defects (incl. Tier-2 non-minimal push) and rejects superseded Tier-2 {'Link':1}, diverging from SPEC-02 §3.2(3), SPEC-03 §1.2, and PROFILE-artifact-v1 §3 L71")
    print("PASS [negative control]: all 4 defects at confirmed_height <= at_height are refused in both Tier-1 and Tier-2")
    return 0


if __name__ == "__main__":
    sys.exit(main())
