#!/usr/bin/env python3
"""
PoC for H-S2-03 (Class II — Spec-Only / Clean-Room Divergence, HIGH):
Tier-2 SPV Missing Terminal `headers[-1].height >= at_height` Bound in PROFILE-artifact-v1.md §3.

Normative citations:
  - PROFILE-artifact-v1.md §3 (L68-71): requires `prev_h >= prev_h_u`, `at_height >= registration_height`,
    `at_height < at_height_h + name_expiry_blocks`, and `current_time - headers[-1].nTime <= max_tip_age_seconds`,
    but NEVER states `headers[-1].height >= at_height` on terminal pages (`has_more == false`).
  - Reference defense (undocumented in spec prose): tools/seallink_verifier.py:15158 (`_validate_at_height_snap(check_tip_ge_at=True)`
    called from L15280) rejects `prev_h < at_height` with `TICKET_PROOF_INVALID`.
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


def _mine_header(ver: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int) -> tuple[bytes, bytes]:
    target = sl.bits_to_target(REGTEST_NBITS)
    prefix = struct.pack("<I", ver) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, REGTEST_NBITS)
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


def _sign_p2wpkh(utx: dict, sk: bytes, pk_hex: str) -> list[bytes]:
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_hex)) + b"\x88\xac"
    sh = sl.compute_bip143_sighash(utx, 0, sc, 1000, 0x01)
    return [_sign_ecdsa_der(sh, sk, 0x01), bytes.fromhex(pk_hex)]


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"

    t0 = 1700000000
    gen_hdr, gen_le = _mine_header(1, b"\x00" * 32, sl.dsha256(b"gen-h-s2-03"), t0)
    gen_hex = gen_le[::-1].hex()

    sk1 = sl.sha256(b"h-s2-03-sk1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)

    name = "id/trunc-target"
    rand = sl.sha256(b"h-s2-03-rand")[:20]
    prev_new_raw = _build_raw_tx(
        0x7100, [(b"\x44" * 32, 0, b"", 0xFFFFFFFF, [])],
        [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + name.encode())))],
    )
    prev_t = sl.parse_raw_tx(prev_new_raw)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=rand, value=b"{}")
    utx = sl.parse_raw_tx(_build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, fu_spk)]))
    fu_raw = _build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, _sign_p2wpkh(utx, sk1, pk1))], [(1000, fu_spk)])
    fu_t = sl.parse_raw_tx(fu_raw)
    w_res = b"\x00" * 32
    w_comm = sl.dsha256(sl.dsha256(b"\x00" * 32 + fu_t["wtxid_le"]) + w_res)
    cb_raw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [w_res])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)])
    cb_t = sl.parse_raw_tx(cb_raw)
    h1_hdr, h1_le = _mine_header(0x00010004, gen_le, sl.dsha256(cb_t["txid_le"] + fu_t["txid_le"]), t0 + 600)
    h2_hdr, h2_le = _mine_header(0x00010004, h1_le, sl.dsha256(b"b2"), t0 + 1200)
    h3_hdr, h3_le = _mine_header(0x00010004, h2_le, sl.dsha256(b"b3"), t0 + 1800)
    h4_hdr, h4_le = _mine_header(0x00010004, h3_le, sl.dsha256(b"b4"), t0 + 2400)
    h5_hdr, _ = _mine_header(0x00010004, h4_le, sl.dsha256(b"b5"), t0 + 3000)

    pf_fu = {
        "block_hash": h1_le[::-1].hex(),
        "block_header_hex": h1_hdr.hex(),
        "block_height": 1,
        "coinbase_merkle_branch": [fu_t["txid"]],
        "coinbase_tx_hex": cb_raw.hex(),
        "prevout_tx_hex": prev_new_raw.hex(),
        "tx_hex": fu_raw.hex(),
        "tx_index": 1,
        "txid_branch": [cb_t["txid"]],
        "wtxid_branch": ["00" * 32],
        "wtxid_coinbase_branch": [fu_t["wtxid"]],
    }

    # Malicious SPV server truncates headers at height 3 (< at_height=5) within default 5400s tip freshness window
    # (hiding an actual transfer / key rotation / 0x0b confirmed at height 4!)
    at_height = 5
    current_time = t0 + 3100  # 1300s after h=3 (<= 5400s default max_tip_age_seconds!)
    page_truncated = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": gen_hex,
        "name": name,
        "registration": {"txid": fu_t["txid"], "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 0, "header_hex": gen_hdr.hex()},
            {"height": 1, "header_hex": h1_hdr.hex()},
            {"height": 2, "header_hex": h2_hdr.hex()},
            {"height": 3, "header_hex": h3_hdr.hex()},
        ],
        "updates": [pf_fu],
    }

    # 1. Passes strict Draft 2020-12 schema validation
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page_truncated, require_jsonschema=True) is None

    # 2. Satisfies EVERY written predicate in PROFILE-artifact-v1.md §3:68-71
    prev_h = page_truncated["headers"][-1]["height"]  # 3
    prev_h_u = 1
    assert prev_h >= prev_h_u                          # 3 >= 1
    assert prev_h < prev_h_u + 30                      # 3 < 31
    assert at_height >= prev_h_u                       # 5 >= 1
    assert at_height < prev_h_u + 30                   # 5 < 31
    assert current_time - (t0 + 1800) <= 5400          # 1300 <= 5400
    assert prev_h < at_height                          # TRUNCATED before at_height!

    # 3. Contrast / Reference Defense: tools/seallink_verifier.py:15158 rejects ONLY via undocumented prev_h < at_height guard
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=gen_hex,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )
    res_trunc = v.verify_tier2_name_history_page(page_truncated, pol1, current_time=current_time, at_height=at_height)
    assert res_trunc.verdict == "REFUSE" and res_trunc.refusal_code == "TICKET_PROOF_INVALID", (
        f"Expected undocumented reference guard TICKET_PROOF_INVALID, got {res_trunc}"
    )

    # 4. Negative control: Extending headers through at_height=5 ADMITS!
    page_full = {
        **page_truncated,
        "headers": page_truncated["headers"] + [
            {"height": 4, "header_hex": h4_hdr.hex()},
            {"height": 5, "header_hex": h5_hdr.hex()},
        ],
    }
    res_ok = v.verify_tier2_name_history_page(page_full, pol1, current_time=current_time, at_height=at_height)
    assert res_ok.verdict == "ADMIT", f"Honest negative control failed: {res_ok}"

    print("PASS H-S2-03 (Class II, HIGH): Truncated headers[-1].height=3 < at_height=5 passes Draft 2020-12 schema & all written PROFILE-artifact-v1 §3 predicates; tools/seallink_verifier.py:15158 blocks it only via undocumented guard.")


if __name__ == "__main__":
    main()
