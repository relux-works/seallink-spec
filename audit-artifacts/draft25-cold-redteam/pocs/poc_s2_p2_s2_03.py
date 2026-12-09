#!/usr/bin/env python3
"""
PoC for P2-S2-03 (NEW WHITE-BOX FINDING — Class I, MEDIUM):
Multi-Page Tier-2 SPV Historical `at_height` Deadlock After Post-`at_height` Lawful Cold Rotation
to an Unspent Address (`tools/seallink_verifier.py:15232-15234` + `schemas/profile-artifact.schema.json:144`).

Root cause:
  - Issuer registers with `P1` at h=1, anchors an eternal artifact at `at_height = 2` (`expected_owner_policy = P1`),
    and at h=4 performs a lawful `SIGHASH_ALL` cold rotation `P1 -> P2` to a fresh UNSPENT P2WPKH/P2WSH address.
  - Because `u1` (`P2`) has never been spent, on-chain data reveals ONLY `spk(P2) = 0014<hash160(pk2)>` (one-way hash!),
    NEVER `pk2` / `P2`!
  - Whenever bridging headers from h=4 to tip requires `>= 2` pages (`has_more = True` on Page 1):
      (a) Omitting `next_cursor` fails Draft 2020-12 `Tier2NameHistoryPage` schema (`WIRE_MEMBER`);
      (b) Using Tier-1's `{"kind": "unknown_unspent_spk", "spk_hex": ...}` fails Draft 2020-12 `NameHistoryCursor` schema (`WIRE_MEMBER`);
      (c) Supplying `P1` (the only known policy!) fails `verify_tier2_name_history_page:15233` (`TICKET_PROOF_INVALID`)!
  - Negative control: On a single terminal page (`has_more = False`, omitting `final_owner_policy`),
    `verify_tier2_name_history_page` ADMITS WITHOUT knowing `P2` (L15261 sets `final_owner_pol = None`)!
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


def _build_tx_and_block(prev_raw: bytes, new_spk: bytes, sk: bytes, pk_hex: str, prev_hash_le: bytes, ntime: int, height: int) -> tuple[bytes, dict, bytes, bytes]:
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
    gen_hdr, gen_le = _mine_header(1, b"\x00" * 32, sl.dsha256(b"gen-p2-s2-03"), t0)
    gen_hex = gen_le[::-1].hex()

    sk1 = sl.sha256(b"p2-s2-03-sk1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)

    # Fresh unspent P2WPKH cold destination (cold SPV server only sees hash160(pk2), NEVER pk2!)
    unknown_p2_spk = b"\x00\x14" + sl.sha256(b"unspent-cold-hash160")[:20]

    name = "id/unspent-rot"
    rand = sl.sha256(b"p2-s2-03-rand")[:20]
    prev_new_raw = _build_raw_tx(
        0x7100, [(b"\x23" * 32, 0, b"", 0xFFFFFFFF, [])],
        [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + name.encode())))],
    )
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=rand, value=b"{}")
    fu_raw, pf_fu, h1_hdr, h1_le = _build_tx_and_block(prev_new_raw, fu_spk, sk1, pk1, gen_le, t0 + 600, height=1)
    fu_txid = sl.parse_raw_tx(fu_raw)["txid"]

    h2_hdr, h2_le = _mine_header(0x00010004, h1_le, sl.dsha256(b"b2-p2-03"), t0 + 1200)
    h3_hdr, h3_le = _mine_header(0x00010004, h2_le, sl.dsha256(b"b3-p2-03"), t0 + 1800)

    # Lawful SIGHASH_ALL cold rotation P1 -> unknown_p2_spk at h=4 (> at_height=2)
    rot_spk = sl.encode_name_output("NAME_UPDATE", unknown_p2_spk, name=name.encode(), value=b"{}")
    rot_raw, pf_rot, h4_hdr, h4_le = _build_tx_and_block(fu_raw, rot_spk, sk1, pk1, h3_le, t0 + 2400, height=4)
    rot_txid = sl.parse_raw_tx(rot_raw)["txid"]

    # Pad to 11 headers so unseeded continuation page has >= 11 timestamps for next_header_checkpoint
    headers_11 = [
        {"height": 0, "header_hex": gen_hdr.hex()},
        {"height": 1, "header_hex": h1_hdr.hex()},
        {"height": 2, "header_hex": h2_hdr.hex()},
        {"height": 3, "header_hex": h3_hdr.hex()},
        {"height": 4, "header_hex": h4_hdr.hex()},
    ]
    cur_le, cur_t = h4_le, t0 + 2400
    for h in range(5, 11):
        cur_t += 600
        bh_b, cur_le = _mine_header(0x00010004, cur_le, sl.dsha256(f"b{h}-p2-03".encode()), cur_t)
        headers_11.append({"height": h, "header_hex": bh_b.hex()})

    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=gen_hex,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )

    ah_snap = {
        "at_height": 2,
        "height": 1,
        "owner_policy": pol1,
        "writer_verified": True,
        "tip_value_validated": True,
        "custody_broken": False,
    }
    base_nc = {
        "name": name,
        "registration": {"txid": fu_txid, "vout": 0},
        "txid": rot_txid,
        "vout": 0,
        "height": 4,
        "registration_height": 1,
        "h_seg": 1,
        "last_block_hash": h4_le[::-1].hex(),
        "last_tx_index": 1,
        "entries_seen": 2,
        "writer_verified": False,
        "tip_value_validated": False,
        "custody_broken": False,
        "at_height_snapshot": ah_snap,
    }
    page_base = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": fu_txid, "vout": 0},
        "limit": 10,
        "headers": headers_11,
        "updates": [pf_fu, pf_rot],
    }

    # Deadlock proof for multi-page (has_more=True) without knowing hash160 preimage pk2:
    # (a) Omitting next_cursor -> schema fails WIRE_MEMBER!
    res_a = v.verify_tier2_name_history_page({**page_base, "has_more": True}, pol1, at_height=2)
    assert res_a.verdict == "REFUSE" and res_a.refusal_code == "WIRE_MEMBER"

    # (b) Using Tier-1's unknown_unspent_spk -> schema fails WIRE_MEMBER!
    nc_unk = {**base_nc, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": unknown_p2_spk.hex()}}
    res_b = v.verify_tier2_name_history_page({**page_base, "has_more": True, "next_cursor": nc_unk}, pol1, at_height=2)
    assert res_b.verdict == "REFUSE" and res_b.refusal_code == "WIRE_MEMBER"

    # (c) Using known pol1 -> fails L15233 (nc_spk != new_trailing_script_pubkey) -> TICKET_PROOF_INVALID!
    nc_p1 = {**base_nc, "owner_policy": pol1}
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor", nc_p1, require_jsonschema=True) is None
    res_c = v.verify_tier2_name_history_page({**page_base, "has_more": True, "next_cursor": nc_p1}, pol1, at_height=2)
    assert res_c.verdict == "REFUSE" and res_c.refusal_code == "TICKET_PROOF_INVALID"

    # Negative control: Single terminal page (has_more=False, final_owner_policy omitted) ADMITS without knowing pk2!
    res_ctrl = v.verify_tier2_name_history_page({**page_base, "has_more": False}, pol1, current_time=cur_t + 60, at_height=2)
    assert res_ctrl.verdict == "ADMIT" and res_ctrl.details["final_owner_policy"] == pol1, f"Control failed: {res_ctrl}"

    print("PASS P2-S2-03 (NEW Class I, MEDIUM): Confirmed multi-page Tier-2 SPV deadlock on post-at_height lawful cold rotation to unspent P2WPKH/P2WSH (NameHistoryCursor lacks unknown_unspent_spk).")


if __name__ == "__main__":
    main()
