#!/usr/bin/env python3
"""
PoC for H-S2-02 (Class I + Class II BLOCKER, HIGH):
Tier-2 SPV Tip-Freshness / Tip-Expiry & final_owner_policy Contradictions on Historical at_height Verification.

Empirically demonstrates BOTH:
  1. Class I (tools/seallink_verifier.py:14772-14774): A terminal (`has_more=False`) Tier-2 SPV page stopping
     at a historical post-at_height custody break `h_seg` (where `current_time - nTime(h_seg) > max_tip_age_seconds`)
     is prematurely rejected with `CHAIN_TIP_STALE` BEFORE `updates[]` and `stopped_at_h_seg` (L15172) are evaluated!
  2. Class II (PROFILE-artifact-v1.md §3:70 vs tools/seallink_verifier.py:15198,15279-15289):
     PROFILE-artifact-v1.md §3:70 unconditionally mandates `prev_h < prev_h_u + name_expiry_blocks` (`NAME_EXPIRED`)
     on EVERY page and `final_owner_policy == expected_owner_policy` on terminal pages without scoping to
     `at_height is None`, causing a clean-room deadlock on (a) expired eternal issuers and (b) post-at_height
     cold rotations, whereas tools/seallink_verifier.py silently scopes both checks to `at_height is None`.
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


def _mine_header(ver: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int, nbits: int = REGTEST_NBITS) -> tuple[bytes, bytes]:
    target = sl.bits_to_target(nbits)
    prefix = struct.pack("<I", ver) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, nbits)
    for nonce in range(1000000):
        hdr = prefix + struct.pack("<I", nonce)
        h_le = sl.dsha256(hdr)
        if int.from_bytes(h_le, "little") <= target:
            return hdr, h_le
    raise RuntimeError("failed to mine regtest header")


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


def _sign_p2wpkh(utx: dict, sk: bytes, pk_hex: str, val_sat: int = 1000, sighash: int = 0x01) -> list[bytes]:
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_hex)) + b"\x88\xac"
    sh = sl.compute_bip143_sighash(utx, 0, sc, val_sat, sighash)
    return [_sign_ecdsa_der(sh, sk, sighash), bytes.fromhex(pk_hex)]


def _build_tx_and_block(prev_raw: bytes, new_spk: bytes, sk: bytes, pk_hex: str, prev_hash_le: bytes, ntime: int, sighash: int = 0x01) -> tuple[bytes, dict, bytes, bytes]:
    prev_t = sl.parse_raw_tx(prev_raw)
    utx = sl.parse_raw_tx(_build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, new_spk)]))
    wit = _sign_p2wpkh(utx, sk, pk_hex, 1000, sighash)
    tx_raw = _build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, wit)], [(1000, new_spk)])
    tx_t = sl.parse_raw_tx(tx_raw)
    w_res = b"\x00" * 32
    w_root = sl.dsha256(b"\x00" * 32 + tx_t["wtxid_le"])
    w_comm = sl.dsha256(w_root + w_res)
    cb_raw = _build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [w_res])],
        [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)],
    )
    cb_t = sl.parse_raw_tx(cb_raw)
    mr = sl.dsha256(cb_t["txid_le"] + tx_t["txid_le"])
    hdr, h_le = _mine_header(0x00010004, prev_hash_le, mr, ntime)
    proof = {
        "block_hash": h_le[::-1].hex(),
        "block_header_hex": hdr.hex(),
        "block_height": 0,  # filled by caller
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


def _build_empty_block(prev_hash_le: bytes, ntime: int, salt: int) -> tuple[bytes, bytes]:
    mr = sl.dsha256(struct.pack("<I", salt))
    return _mine_header(0x00010004, prev_hash_le, mr, ntime)


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"

    t0 = 1700000000
    gen_hdr, gen_le = _mine_header(1, b"\x00" * 32, sl.dsha256(b"gen-h-s2-02"), t0)
    gen_hex = gen_le[::-1].hex()

    sk1 = sl.sha256(b"h-s2-02-sk1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)

    sk2 = sl.sha256(b"h-s2-02-sk2")
    pk2 = sl.compressed_pubkey(sk2)
    pol2 = {"kind": "key", "pk": pk2}
    spk2, _ = sl.compile_script_policy(pol2)

    name = "id/eternal-cert"
    rand = sl.sha256(b"h-s2-02-rand")[:20]
    name_new_spk = sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + name.encode()))
    prev_new_raw = _build_raw_tx(0x7100, [(b"\x33" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, name_new_spk)])

    # Block 1: self-funded OP_NAME_FIRSTUPDATE (P1)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=rand, value=b"{}")
    fu_raw, pf_fu, h1_hdr, h1_le = _build_tx_and_block(prev_new_raw, fu_spk, sk1, pk1, gen_le, t0 + 600, sighash=0x01)
    pf_fu["block_height"] = 1
    fu_txid = sl.parse_raw_tx(fu_raw)["txid"]

    # Blocks 2, 3: empty blocks (at_height = 2)
    h2_hdr, h2_le = _build_empty_block(h1_le, t0 + 1200, 2)
    h3_hdr, h3_le = _build_empty_block(h2_le, t0 + 1800, 3)

    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=gen_hex,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )

    # =========================================================================
    # PART 1 (CLASS I EXPLOIT): Terminal stopped_at_h_seg page (has_more=False)
    # stopping at historical custody break h_seg=4 (>5400s ago) is prematurely
    # rejected with CHAIN_TIP_STALE at tools/seallink_verifier.py:14772-14774!
    # =========================================================================
    brk_spk = sl.encode_name_output("NAME_UPDATE", spk2, name=name.encode(), value=b"{}")
    # SIGHASH_NONE|ANYONECANPAY (0x82) transfer P1 -> P2 = custody break at h_seg = 4!
    _, pf_brk, h4_brk_hdr, _ = _build_tx_and_block(fu_raw, brk_spk, sk1, pk1, h3_le, t0 + 2400, sighash=0x82)
    pf_brk["block_height"] = 4

    page_stop = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": fu_txid, "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 0, "header_hex": gen_hdr.hex()},
            {"height": 1, "header_hex": h1_hdr.hex()},
            {"height": 2, "header_hex": h2_hdr.hex()},
            {"height": 3, "header_hex": h3_hdr.hex()},
            {"height": 4, "header_hex": h4_brk_hdr.hex()},
        ],
        "updates": [pf_fu, pf_brk],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page_stop, require_jsonschema=True) is None

    # Today is 100,000s (~28h) after h_seg=4 -> Class I bug: prematurely refuses CHAIN_TIP_STALE BEFORE stopped_at_h_seg!
    res_stale = v.verify_tier2_name_history_page(page_stop, pol1, current_time=t0 + 102400, at_height=2)
    assert res_stale.verdict == "REFUSE" and res_stale.refusal_code == "CHAIN_TIP_STALE", (
        f"Expected Class I premature CHAIN_TIP_STALE on terminal stopped_at_h_seg page, got {res_stale}"
    )
    # Negative control: identical page with current_time within 5400s of h_seg ADMITS with stopped_at_h_seg == 4!
    res_ok_stop = v.verify_tier2_name_history_page(page_stop, pol1, current_time=t0 + 3000, at_height=2)
    assert res_ok_stop.verdict == "ADMIT" and res_ok_stop.details["stopped_at_h_seg"] == 4, (
        f"Negative control failed: {res_ok_stop}"
    )

    # =========================================================================
    # PART 2 (CLASS II SPEC-ONLY DEADLOCK): PROFILE-artifact-v1.md §3:70 prose
    # omits `at_height is None` guards on BOTH tip-expiry and final_owner_policy!
    # =========================================================================
    # 2A: Expired eternal issuer (regtest D=30: reg at h=1, expires at h=31; tip at h=35, at_height=2)
    headers_exp = [
        {"height": 0, "header_hex": gen_hdr.hex()},
        {"height": 1, "header_hex": h1_hdr.hex()},
        {"height": 2, "header_hex": h2_hdr.hex()},
        {"height": 3, "header_hex": h3_hdr.hex()},
    ]
    cur_le = h3_le
    cur_t = t0 + 1800
    for h in range(4, 36):
        cur_t += 600
        bh_b, cur_le = _build_empty_block(cur_le, cur_t, h)
        headers_exp.append({"height": h, "header_hex": bh_b.hex()})

    page_expired = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": fu_txid, "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": headers_exp,
        "updates": [pf_fu],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page_expired, require_jsonschema=True) is None
    # Literal PROFILE-artifact-v1.md §3:70 check: prev_h (35) >= prev_h_u (1) + D (30) -> NAME_EXPIRED deadlock!
    assert 35 >= 1 + v.binding_profile.name_expiry_blocks
    # Reference code (L15198) silently waives tip-expiry when at_height is set -> ADMIT!
    res_exp_hist = v.verify_tier2_name_history_page(page_expired, pol1, current_time=cur_t + 60, at_height=2)
    assert res_exp_hist.verdict == "ADMIT", f"Expected reference ADMIT on expired at_height=2, got {res_exp_hist}"
    # Negative control: live lookup (at_height=None) on the exact same page refuses NAME_EXPIRED
    res_exp_live = v.verify_tier2_name_history_page(page_expired, pol1, current_time=cur_t + 60, at_height=None)
    assert res_exp_live.verdict == "REFUSE" and res_exp_live.refusal_code == "NAME_EXPIRED"

    # 2B: Post-at_height lawful SIGHASH_ALL cold rotation P1 -> P2 at h=4 (at_height=2, expected_owner_policy=P1)
    _, pf_rot, h4_rot_hdr, _ = _build_tx_and_block(fu_raw, brk_spk, sk1, pk1, h3_le, t0 + 2400, sighash=0x01)
    pf_rot["block_height"] = 4
    page_rot = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": fu_txid, "vout": 0},
        "limit": 10,
        "has_more": False,
        "final_owner_policy": pol2,
        "headers": [
            {"height": 0, "header_hex": gen_hdr.hex()},
            {"height": 1, "header_hex": h1_hdr.hex()},
            {"height": 2, "header_hex": h2_hdr.hex()},
            {"height": 3, "header_hex": h3_hdr.hex()},
            {"height": 4, "header_hex": h4_rot_hdr.hex()},
        ],
        "updates": [pf_fu, pf_rot],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page_rot, require_jsonschema=True) is None
    # Literal PROFILE-artifact-v1.md §3:70 mandates final_owner_policy (pol2) == expected_owner_policy (pol1) -> TICKET_PROOF_INVALID!
    assert page_rot["final_owner_policy"] != pol1
    # Reference code (L15279-15289) waives final_owner_policy == expected_owner_policy when at_height is set -> ADMIT!
    res_rot_hist = v.verify_tier2_name_history_page(page_rot, pol1, current_time=t0 + 2460, at_height=2)
    assert res_rot_hist.verdict == "ADMIT" and res_rot_hist.details["final_owner_policy"] == pol1, (
        f"Expected reference ADMIT with at_height snapshot pol1, got {res_rot_hist}"
    )

    print("PASS H-S2-02 (Class I + Class II, HIGH): Confirmed Class I premature CHAIN_TIP_STALE on terminal stopped_at_h_seg page (L14772-14774) + Class II PROFILE-artifact-v1 §3:70 tip-expiry/final_owner_policy clean-room deadlock.")


if __name__ == "__main__":
    main()
