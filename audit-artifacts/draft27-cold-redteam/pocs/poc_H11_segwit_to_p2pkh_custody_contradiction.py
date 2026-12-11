#!/usr/bin/env python3
"""PoC H-11 [Class II — HIGH]: Normative contradiction on SegWit -> unsupported_script (SIGHASH_ALL) custody break.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §3.3(2) (L153), §3.3(5) Sentence 1 vs Sentence 6 (L156);
          profiles/PROFILE-artifact-v1.md §3 (L71)
  - Impl: tools/seallink_verifier.py:4007 (_classify_name_update_authorship marks u_1: P1->P2PKH SIGHASH_ALL custody_broken=True),
          tools/seallink_verifier.py:4305 (Tier-1 stop-at-h_seg stops at h_1),
          tools/seallink_verifier.py:17263,17402 (Tier-2 marks post_at_h and new_spk_unsup as is_cur_custody_break -> stopped_at_h_seg=h_1)

Demonstrates:
  - Positive (Class II normative contradiction): Both Tier-1 and Tier-2 in tools/ treat a
    post-at_height SegWit -> P2PKH update WITH SIGHASH_ALL (0x01) as custody_broken=True /
    stopped_at_h_seg=h_1 (preserving pre-theft eternal records despite truncation/legacy spam at h>h_1),
    directly contradicting SPEC-02 §3.3(2),(5) Sentence 1 which says custody breaks ONLY on a
    non-SIGHASH_ALL transfer or a *prior* unsupported_script hop. A clean-room impl following
    Sentence 1 computes custody_broken=False on u_1 and fails NAME_HISTORY_UNAVAILABLE on truncation
    at first_error_height=160!
  - Negative control: Without the post-at_height custody break (e.g. clean SIGHASH_ALL SegWit update
    at h=150 followed by truncation at first_error_height=160), Tier-1 properly refuses NAME_HISTORY_UNAVAILABLE;
    and on multi-break H-11(2) (Break #1 at 150 < at_height=200, valid Segment-2 0x0b at 220), tools/
    preserves the valid Segment-2 0x0b.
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


def _mk_chain(tip_h: int = 230, now: int = 1770000000) -> dict:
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

    sk1 = sl.deterministic_privkey("h11-k1")
    pk1 = sl.compressed_pubkey(sk1)
    p1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(p1)
    sk2 = sl.deterministic_privkey("h11-k2")
    p2 = {"kind": "key", "pk": sl.compressed_pubkey(sk2)}
    spk2, _ = sl.compile_script_policy(p2)
    k_cred = sl.xonly_pubkey(sl.deterministic_privkey("h11-cred"))
    val_k = sl.jcs_encode({"link": {"cred": k_cred}})
    p2pkh_spk = bytes.fromhex("76a914" + "11" * 20 + "88ac")

    v = sv.Tier1Verifier("regtest", "00" * 32)
    ch = _mk_chain(tip_h=230)
    reg = {"txid": "b0" * 32, "vout": 0}
    u0 = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"blk-100").hex(),
        "op": "NAME_FIRSTUPDATE",
        "txid": "b0" * 32,
        "vout": 0,
        "owner_policy": p1,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/alice", rand=b"\x02" * 8, value=val_k).hex(),
    }
    # u1: SegWit P1 -> P2PKH (unsupported_script) WITH SIGHASH_ALL (0x01) at h=150 > at_height=100,
    # followed by history_truncated=True at first_error_height=160!
    u1_p2pkh_all = {
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "op": "NAME_UPDATE",
        "txid": "b1" * 32,
        "vout": 0,
        "owner_policy": {"kind": "unsupported_script"},
        "prev_input": {"txid": "b0" * 32, "vout": 0, "witness_policy": p1, "sighash_bytes": [0x01]},
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", p2pkh_spk, name=b"id/alice", value=b"{}").hex(),
    }
    ch["names"]["id/alice"] = {"registration": reg, "updates": [u0, u1_p2pkh_all], "history_truncated": True, "first_error_height": 160}
    ch["name_registrations"]["id/alice"] = [ch["names"]["id/alice"]]

    # Positive assertion (Class II): BOTH Tier-1 and Tier-2 mark u1 (P1->P2PKH with SIGHASH_ALL) as
    # custody_broken=True & stop-at-h_seg=150 (contradicting SPEC-02 §3.3(2),(5) Sentence 1)!
    cls1 = v._classify_name_update_authorship([u0, u1_p2pkh_all], 1)
    assert cls1["status"] == "script_unsupported" and cls1["custody_broken"] is True
    nrec1, err1 = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=p1, expected_registration=reg, at_height=100)
    assert err1 is None and nrec1 is not None, f"Tier-1 expected stop-at-h_seg ADMIT, got {err1}"

    # Verify Tier-2 matches Tier-1 (stopped_at_h_seg=3 on P1->P2PKH SIGHASH_ALL at h=3 > at_height=2)
    rt_gen = _mine_rt(None, sl.dsha256(b"rt-h11"), 1296688602, ver=1)
    rt_genesis = sl.dsha256(rt_gen)[::-1].hex()
    v_rt = sv.Tier1Verifier("regtest", rt_genesis, enabled_modules={"core", "artifact-notarization"})
    nm = b"id/alice"
    rand = b"\x22" * 20
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"
    nn_raw = _raw_tx(0x7100, [(b"\x44" * 32, 0, [])], [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + nm)))])
    nn_t = sl.parse_raw_tx(nn_raw)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm, rand=rand, value=b"")
    fu_u = sl.parse_raw_tx(_raw_tx(0x7100, [(nn_t["txid_le"], 0, [])], [(1000, fu_spk)]))
    fu_raw = _raw_tx(0x7100, [(nn_t["txid_le"], 0, [_der_sign(sl.compute_bip143_sighash(fu_u, 0, sc1, 1000, 0x01), sk1), bytes.fromhex(pk1)])], [(1000, fu_spk)])
    fu_t = sl.parse_raw_tx(fu_raw)
    u1_spk = sl.encode_name_output("NAME_UPDATE", p2pkh_spk, name=nm, value=b"")
    u1_u = sl.parse_raw_tx(_raw_tx(0x7100, [(fu_t["txid_le"], 0, [])], [(1000, u1_spk)]))
    u1_raw = _raw_tx(0x7100, [(fu_t["txid_le"], 0, [_der_sign(sl.compute_bip143_sighash(u1_u, 0, sc1, 1000, 0x01), sk1), bytes.fromhex(pk1)])], [(1000, u1_spk)])
    h1 = _mine_rt(rt_gen, sl.dsha256(b"e1"), 1296688610)
    h2, t2_u0 = _mk_blk(h1, 2, 1296688620, nn_raw, fu_raw)
    h3, t2_u1 = _mk_blk(h2, 3, 1296688630, fu_raw, u1_raw)
    pg_t2 = {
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
        "registration": {"txid": fu_t["txid"], "vout": 0},
        "type": "seallink-tier2-name-history/1",
        "updates": [t2_u0, t2_u1],
    }
    r_t2 = v_rt.verify_tier2_name_history_page(pg_t2, p1, at_height=2, current_time=1296688660)
    assert r_t2.verdict == "ADMIT" and r_t2.details.get("stopped_at_h_seg") == 3, r_t2
    print("PASS [positive/Class II]: BOTH Tier-1 & Tier-2 mark P1->P2PKH (SIGHASH_ALL) as custody_broken/stopped_at_h_seg, contradicting SPEC-02 §3.3(2),(5) Sentence 1 ('prior unsupported_script hop')")

    # Negative control: (a) Without custody break (clean SIGHASH_ALL P1->P2 SegWit at h=150 + trunc@160),
    # Tier-1 refuses NAME_HISTORY_UNAVAILABLE; (b) H-11(2) Break #1@150 < at_height=200 does NOT drop Segment-2 0x0b@220!
    u1_segwit_all = {
        "confirmed_height": 150,
        "block_hash": sl.sha256(b"blk-150").hex(),
        "op": "NAME_UPDATE",
        "txid": "b1" * 32,
        "vout": 0,
        "owner_policy": p2,
        "prev_input": {"txid": "b0" * 32, "vout": 0, "witness_policy": p1, "sighash_bytes": [0x01]},
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/alice", value=b"{}").hex(),
    }
    ch["names"]["id/alice"]["updates"] = [u0, u1_segwit_all]
    _, err_ctrl = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=p1, expected_registration=reg, at_height=100)
    assert err_ctrl == "NAME_HISTORY_UNAVAILABLE", f"expected NAME_HISTORY_UNAVAILABLE, got {err_ctrl}"

    # H-11(2) check: Break #1 at 150 < at_height=200, Segment-2 valid 0x0b(h_c=180) at 220 preserved!
    u_m1 = {**u1_segwit_all, "prev_input": {"txid": "b0" * 32, "vout": 0, "witness_policy": p1, "sighash_bytes": [0x81]}}
    u_m2 = {
        "confirmed_height": 180,
        "block_hash": sl.sha256(b"blk-180").hex(),
        "op": "NAME_UPDATE",
        "txid": "b2" * 32,
        "vout": 0,
        "owner_policy": p2,
        "prev_input": {"txid": "b1" * 32, "vout": 0, "witness_policy": p2, "sighash_bytes": [0x01]},
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/alice", value=val_k).hex(),
    }
    brk_obj = {
        "compromised_policy": {"m": 1, "pks": [k_cred]},
        "genesis": "00" * 32,
        "h_c": 180,
        "issuer": {"name": "id/alice", "registration": reg},
        "name_input": {"txid": "b2" * 32, "vout": 0},
        "role": "cred",
        "type": "seallink-credential-break/1",
    }
    u_m3 = {
        "confirmed_height": 220,
        "block_hash": sl.sha256(b"blk-220").hex(),
        "op": "NAME_UPDATE",
        "txid": "b3" * 32,
        "vout": 0,
        "owner_policy": p2,
        "prev_input": {"txid": "b2" * 32, "vout": 0, "witness_policy": p2, "sighash_bytes": [0x01]},
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/alice", value=val_k).hex(),
        "opreturns": [{"vout": 1, "script_pubkey_hex": sl.encode_opreturn(0x0b, sl.signing_digest(brk_obj).hex(), h_c=180).hex(), "value_sat": 0}],
    }
    ch["names"]["id/alice"] = {"registration": reg, "updates": [u0, u_m1, u_m2, u_m3]}
    ch["name_registrations"]["id/alice"] = [ch["names"]["id/alice"]]
    nrec_m, err_m = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=p2, expected_registration=reg, at_height=200)
    assert err_m is None and nrec_m is not None and len(nrec_m["_compromised_breaks"]) == 1 and nrec_m["_compromised_breaks"][0]["h_c"] == 180
    print("PASS [negative control]: unbroken SegWit transfer + truncation refuses NAME_HISTORY_UNAVAILABLE, and Break #1@150 preserves Segment-2 0x0b@220")
    return 0


if __name__ == "__main__":
    sys.exit(main())
