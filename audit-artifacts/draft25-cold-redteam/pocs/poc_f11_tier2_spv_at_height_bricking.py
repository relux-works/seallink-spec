#!/usr/bin/env python3
"""PoC for F-11 [HIGH, Class I — H2-05]:
Tier-2 SPV Historical `at_height` Verification Bricking Across 3 Divergences from Tier-1:
  (1) Post-`at_height` P2PKH theft (`unsupported_script`):
      seallink_ref.py:4639-4641 (`verify_segwit_name_update_proof`) rejects ANY non-SegWit
      trailing scriptPubKey (P2PKH) outright -> TICKET_PROOF_INVALID, AND seallink_verifier.py:15020
      defines `is_cur_custody_break = owner_rotated and not prev_owner_sighash_all`.
      An attacker who later compromises a name and transfers it to legacy P2PKH PERMANENTLY
      bricks all Tier-2 historical `at_height` proofs (whereas SPEC-02 §3.3:153 mandates
      stopping cleanly at h_seg for historical queries <= h_seg)!
  (2) Post-`at_height` owner-authored invalid value:
      seallink_verifier.py:15044-15050 refuses non-JCS / non-UTF-8 owner-authored values
      EVEN strictly AFTER `at_height` (returning TICKET_PROOF_INVALID), diverging from
      Tier-1 resolve_name:3609-3610 which preserves historical `at_height` validity!
  (3) Post-`at_height` updates counted against `max_history_steps`:
      seallink_verifier.py:14987-14988 enforces `entries_seen >= self.max_history_steps`
      even for updates strictly after `at_height` -> NAME_HISTORY_UNAVAILABLE!
  - NEGATIVE CONTROL: Clean Tier-2 SPV page at `at_height=1` (with valid SegWit post-`at_height`
    update within `max_history_steps`) ADMITs cleanly!

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def ecdsa_der(z32: bytes, sk_b: bytes) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"f11-ecdsa:" + sk_b + z32), "big") % (sl._N - 1) + 1
    rp_i = sl._point_mul(sl._G, k_i)
    assert rp_i is not None
    rv = rp_i[0] % sl._N
    s_raw = (pow(k_i, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + rv * d_i)) % sl._N
    if s_raw > sl._N // 2:
        s_raw = sl._N - s_raw

    def _du(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
        b = (b"\x00" + b) if (b[0] & 0x80) else b
        return b"\x02" + bytes([len(b)]) + b

    bd_i = _du(rv) + _du(s_raw)
    return b"\x30" + bytes([len(bd_i)]) + bd_i + b"\x01"


def raw_tx(ver: int, vins: list[tuple[bytes, int, list[bytes]]], vouts: list[tuple[int, bytes]]) -> bytes:
    has_w = any(w for *_, w in vins)
    out = bytearray(struct.pack("<I", ver))
    if has_w:
        out.extend(b"\x00\x01")
    out.extend(sl._encode_varint(len(vins)))
    for ptx_le, pv, _ in vins:
        out.extend(ptx_le + struct.pack("<I", pv) + b"\x00" + struct.pack("<I", 0xFFFFFFFF))
    out.extend(sl._encode_varint(len(vouts)))
    for vs, sb in vouts:
        out.extend(struct.pack("<Q", vs) + sl._encode_varint(len(sb)) + sb)
    if has_w:
        for *_, wi in vins:
            out.extend(sl._encode_varint(len(wi)))
            for it in wi:
                out.extend(sl._encode_varint(len(it)) + it)
    out.extend(struct.pack("<I", 0))
    return bytes(out)


def mine_rt(prev_hdr_b: bytes, mr_le: bytes, ntime_i: int) -> bytes:
    prev_le = sl.dsha256(prev_hdr_b)
    tgt = sl.bits_to_target(0x207FFFFF)
    for nc in range(10000):
        hb = struct.pack("<I32s32sIII", 0x00010004, prev_le, mr_le, ntime_i, 0x207FFFFF, nc)
        if int.from_bytes(sl.dsha256(hb)[::-1], "big") <= tgt:
            return hb
    raise AssertionError("failed to mine regtest header")


def blk_spv(prev_hdr_b: bytes, h_i: int, ntime_i: int, prev_raw: bytes, tx_raw: bytes) -> tuple[bytes, dict]:
    tx_t = sl.parse_raw_tx(tx_raw)
    w_res = b"\x00" * 32
    w_comm = sl.dsha256(sl.dsha256(b"\x00" * 32 + tx_t["wtxid_le"]) + w_res)
    cb_raw = (
        struct.pack("<I", 1)
        + b"\x00\x01\x01"
        + (b"\x00" * 32)
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x02\x01"
        + bytes([h_i])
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
    hb = mine_rt(prev_hdr_b, mr_le, ntime_i)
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


def build_spv_page(mode: str) -> tuple[sv.Tier1Verifier, dict, dict]:
    # Namecoin regtest genesis header matching ledger-profiles.json
    rt_gen_hdr = bytes.fromhex(
        "01000000"
        + "00" * 32
        + "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
        + "da1b494d"
        + "ffff7f20"
        + "02000000"
    )
    # Use the exact regtest genesis header from ledger profile if needed; mine synthetic regtest genesis pinned explicitly:
    rt_gen_hdr = struct.pack("<I32s32sIII", 1, b"\x00" * 32, b"\x11" * 32, 1296688602, 0x207FFFFF, 2)
    while int.from_bytes(sl.dsha256(rt_gen_hdr)[::-1], "big") > sl.bits_to_target(0x207FFFFF):
        rt_gen_hdr = struct.pack(
            "<I32s32sIII", 1, b"\x00" * 32, b"\x11" * 32, 1296688602, 0x207FFFFF, struct.unpack("<I", rt_gen_hdr[-4:])[0] + 1
        )
    rt_genesis = sl.dsha256(rt_gen_hdr)[::-1].hex()

    v_rt = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=rt_genesis,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        max_history_steps=2 if mode == "cap_overflow" else 16384,
    )
    assert v_rt.enforce_schemas is True and v_rt.require_jsonschema is True

    sk_own = sl.deterministic_privkey("f11-own")
    pk_own = sl.compressed_pubkey(sk_own)
    own_pol = {"kind": "key", "pk": pk_own}
    own_spk, _ = sl.compile_script_policy(own_pol)
    own_sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_own)) + b"\x88\xac"

    nm = b"id/f11-alice"
    rand = b"\x55" * 20
    nn_spk = sl.encode_name_output("NAME_NEW", own_spk, hash20=sl.hash160(rand + nm))
    nn_raw = raw_tx(0x7100, [(b"\x66" * 32, 0, [])], [(1000, nn_spk)])
    nn_t = sl.parse_raw_tx(nn_raw)

    # Height 1: Valid OP_NAME_FIRSTUPDATE at h=1 (our historical at_height=1!)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", own_spk, name=nm, rand=rand, value=b"{}")
    fu_u = sl.parse_raw_tx(raw_tx(0x7100, [(nn_t["txid_le"], 0, [])], [(1000, fu_spk)]))
    fu_z = sl.compute_bip143_sighash(fu_u, 0, own_sc, 1000, 0x01)
    fu_raw = raw_tx(0x7100, [(nn_t["txid_le"], 0, [ecdsa_der(fu_z, sk_own), bytes.fromhex(pk_own)])], [(1000, fu_spk)])
    fu_t = sl.parse_raw_tx(fu_raw)
    h1, u1 = blk_spv(rt_gen_hdr, 1, 1296688610, nn_raw, fu_raw)

    headers = [{"header_hex": rt_gen_hdr.hex(), "height": 0}, {"header_hex": h1.hex(), "height": 1}]
    updates = [u1]
    prev_hdr, prev_raw, prev_t = h1, fu_raw, fu_t

    if mode == "p2pkh_theft":
        # Height 2 (strictly AFTER at_height=1): P2PKH transfer (unsupported_script)!
        p2pkh_tail = b"\x76\xa9\x14" + (b"\xaa" * 20) + b"\x88\xac"
        u2_spk = sl.encode_name_output("NAME_UPDATE", p2pkh_tail, name=nm, value=b"{}")
        u2_u = sl.parse_raw_tx(raw_tx(0x7100, [(prev_t["txid_le"], 0, [])], [(1000, u2_spk)]))
        u2_z = sl.compute_bip143_sighash(u2_u, 0, own_sc, 1000, 0x01)
        u2_raw = raw_tx(0x7100, [(prev_t["txid_le"], 0, [ecdsa_der(u2_z, sk_own), bytes.fromhex(pk_own)])], [(1000, u2_spk)])
        h2, u2 = blk_spv(prev_hdr, 2, 1296688620, prev_raw, u2_raw)
        headers.append({"header_hex": h2.hex(), "height": 2})
        updates.append(u2)
    elif mode == "bad_val_post_ah":
        # Height 2 (strictly AFTER at_height=1): owner-authored non-JCS value b"{ }"!
        u2_spk = sl.encode_name_output("NAME_UPDATE", own_spk, name=nm, value=b"{ }")
        u2_u = sl.parse_raw_tx(raw_tx(0x7100, [(prev_t["txid_le"], 0, [])], [(1000, u2_spk)]))
        u2_z = sl.compute_bip143_sighash(u2_u, 0, own_sc, 1000, 0x01)
        u2_raw = raw_tx(0x7100, [(prev_t["txid_le"], 0, [ecdsa_der(u2_z, sk_own), bytes.fromhex(pk_own)])], [(1000, u2_spk)])
        h2, u2 = blk_spv(prev_hdr, 2, 1296688620, prev_raw, u2_raw)
        headers.append({"header_hex": h2.hex(), "height": 2})
        updates.append(u2)
    elif mode in ("cap_overflow", "clean_neg"):
        # Clean SegWit updates at h=2 (and h=3 for cap_overflow with max_history_steps=2 -> 3 > 2!)
        n_extra = 2 if mode == "cap_overflow" else 1
        for k in range(n_extra):
            hi = 2 + k
            uk_spk = sl.encode_name_output("NAME_UPDATE", own_spk, name=nm, value=b"{}")
            uk_u = sl.parse_raw_tx(raw_tx(0x7100, [(prev_t["txid_le"], 0, [])], [(1000, uk_spk)]))
            uk_z = sl.compute_bip143_sighash(uk_u, 0, own_sc, 1000, 0x01)
            uk_raw = raw_tx(0x7100, [(prev_t["txid_le"], 0, [ecdsa_der(uk_z, sk_own), bytes.fromhex(pk_own)])], [(1000, uk_spk)])
            uk_t = sl.parse_raw_tx(uk_raw)
            hk, uk = blk_spv(prev_hdr, hi, 1296688610 + 10 * hi, prev_raw, uk_raw)
            headers.append({"header_hex": hk.hex(), "height": hi})
            updates.append(uk)
            prev_hdr, prev_raw, prev_t = hk, uk_raw, uk_t
    else:
        raise ValueError(mode)

    page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": rt_genesis,
        "name": "id/f11-alice",
        "registration": {"txid": fu_t["txid"], "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": headers,
        "updates": updates,
    }
    return v_rt, page, own_pol


def main() -> None:
    # --- EXPLOIT (1): Post-at_height P2PKH theft bricks historical at_height=1 proof (TICKET_PROOF_INVALID)! ---
    v1, pg1, pol1 = build_spv_page("p2pkh_theft")
    r1 = v1.verify_tier2_name_history_page(pg1, pol1, at_height=1, current_time=1296688660)
    assert r1.verdict == "REFUSE" and r1.refusal_code == "TICKET_PROOF_INVALID", r1

    # --- EXPLOIT (2): Post-at_height non-JCS value bricks historical at_height=1 proof (TICKET_PROOF_INVALID)! ---
    v2, pg2, pol2 = build_spv_page("bad_val_post_ah")
    r2 = v2.verify_tier2_name_history_page(pg2, pol2, at_height=1, current_time=1296688660)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "TICKET_PROOF_INVALID", r2

    # --- EXPLOIT (3): Post-at_height updates exceeding max_history_steps brick historical at_height=1 proof! ---
    v3, pg3, pol3 = build_spv_page("cap_overflow")
    r3 = v3.verify_tier2_name_history_page(pg3, pol3, at_height=1, current_time=1296688660)
    assert r3.verdict == "REFUSE" and r3.refusal_code == "NAME_HISTORY_UNAVAILABLE", r3

    # --- NEGATIVE CONTROL: Clean Tier-2 SPV page at at_height=1 ADMITs cleanly! ---
    vn, pgn, poln = build_spv_page("clean_neg")
    rn = vn.verify_tier2_name_history_page(pgn, poln, at_height=1, current_time=1296688660)
    assert rn.verdict == "ADMIT", rn

    print(
        "PASS F-11: Confirmed all 3 Tier-2 SPV historical at_height=1 bricking exploits "
        "(post-at_height P2PKH theft -> TICKET_PROOF_INVALID, post-at_height non-JCS value -> TICKET_PROOF_INVALID, "
        "post-at_height cap overflow -> NAME_HISTORY_UNAVAILABLE) + clean ADMIT negative control."
    )


if __name__ == "__main__":
    main()
