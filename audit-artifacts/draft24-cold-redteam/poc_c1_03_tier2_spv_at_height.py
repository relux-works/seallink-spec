#!/usr/bin/env python3
"""PoC C1-03 (F-03, BLOCKER, Class I): Tier-2 SPV verify_tier2_name_history_page(..., at_height=...)
Four-Vector Historical Validation Collapse.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  Vector 1 (SL-IDEN-003 & nostr.relays SSRF Bypass at at_height):
    When at_height is set and no post-at_height custody break occurs, line 14568
    sets is_final_terminal_upd = False and line 14780 only checks
    tip_value_validated on empty-tail pages. An owner-authored update violating
    SL-IDEN-003 (link.grant == owner_xonly) AND containing SSRF relay
    "wss://127.0.0.1" returns ADMIT at at_height=1 (negative control at_height=None
    refuses TICKET_PROOF_INVALID).
  Vector 2 (Pre-Registration ADMIT, Unverified-Writer ADMIT, Owner-Rotation Inversion):
    (2a) Querying at_height=1 < registration_height=2 returns ADMIT!
    (2b) Unverified writer at at_height=1 (SIGHASH_ANYONECANPAY 0x81) followed by
         owner-authored u2 at h=2 returns ADMIT with require_writer=True!
    (2c) Lawful SIGHASH_ALL cold rotation K1 (h=1) -> K2 (h=2): querying
         at_height=1 REFUSES true historical owner K1 (TICKET_PROOF_INVALID) and
         ADMITs wrong future owner K2!
    Negative control: adding a custody break at h=3 (entering stopped_at_h_seg)
    restores K1 -> ADMIT and K2 -> TICKET_PROOF_INVALID.
  Vector 3 (Post-at_height Forward-Only 0x15 Retroactively Kills Historical at_height):
    A forward-only critical SLNK frame (0x15) at h=2 causes at_height=1 to
    refuse ORIGIN_STATUS_INCOMPLETE (violating SPEC-02 §5.2).
  Vector 4 (Multi-Page at_height Drops at_height_seen Across Cursor Boundary):
    Page 1 has u1(h=1), u2(h=2, cursor.height=2); Page 2 has custody break at h=3.
    Verifying Page 2 at at_height=1 fails closed with NAME_HISTORY_UNAVAILABLE
    because NameHistoryCursor omits at_height state (negative control at_height=2
    returns ADMIT).
"""
import os
import struct
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

RT_GEN_HDR = struct.pack(
    "<I32s32sIII",
    1,
    b"\x00" * 32,
    bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
    1296688602,
    0x207FFFFF,
    2,
)
RT_GEN = sl.dsha256(RT_GEN_HDR)[::-1].hex()
CUR_TIME = 1296688700


def _ecdsa_der(z32: bytes, sk_b: bytes, sighash: int = 0x01) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"c1-03-ecdsa:" + sk_b + z32), "big") % (sl._N - 1) + 1
    rp_i = sl._point_mul(sl._G, k_i)
    assert rp_i is not None
    rv = rp_i[0] % sl._N
    sv_i = (pow(k_i, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + rv * d_i)) % sl._N
    if sv_i > sl._N // 2:
        sv_i = sl._N - sv_i

    def _du(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
        b = (b"\x00" + b) if (b[0] & 0x80) else b
        return b"\x02" + bytes([len(b)]) + b

    bd = _du(rv) + _du(sv_i)
    return b"\x30" + bytes([len(bd)]) + bd + bytes([sighash])


def _raw_tx(ver: int, vins: list[tuple[bytes, int, list[bytes]]], vouts: list[tuple[int, bytes]]) -> bytes:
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


def _mine_hdr(prev_hdr: bytes, mr_le: bytes, ntime: int) -> bytes:
    prev_le = sl.dsha256(prev_hdr)
    tgt = sl.bits_to_target(0x207FFFFF)
    for nc in range(50000):
        hb = struct.pack("<I32s32sIII", 0x00010004, prev_le, mr_le, ntime, 0x207FFFFF, nc)
        if int.from_bytes(sl.dsha256(hb)[::-1], "big") <= tgt:
            return hb
    raise AssertionError("failed to mine regtest header")


def _blk_spv(prev_hdr: bytes, h_i: int, ntime: int, prev_raw: bytes, tx_raw: bytes) -> tuple[bytes, dict]:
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
    hb = _mine_hdr(prev_hdr, mr_le, ntime)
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


def _make_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk, _ = sl.compile_script_policy(pol)
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(cpk)) + b"\x88\xac"
    return {"cpk": cpk, "pol": pol, "sc": sc, "sk": sk, "spk": spk, "xpk": xpk}


def _build_firstupdate(name: bytes, k_owner: dict, val_bytes: bytes, sighash: int = 0x01) -> tuple[bytes, bytes, dict]:
    rand_b = sl.sha256(b"rand:" + name)[:20]
    nn_spk = sl.encode_name_output("NAME_NEW", k_owner["spk"], hash20=sl.hash160(rand_b + name))
    nn_raw = _raw_tx(0x7100, [(sl.sha256(b"seed:" + name), 0, [])], [(1000, nn_spk)])
    nn_t = sl.parse_raw_tx(nn_raw)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", k_owner["spk"], name=name, rand=rand_b, value=val_bytes)
    fu_u = sl.parse_raw_tx(_raw_tx(0x7100, [(nn_t["txid_le"], 0, [])], [(1000, fu_spk)]))
    fu_z = sl.compute_bip143_sighash(fu_u, 0, k_owner["sc"], 1000, sighash)
    fu_raw = _raw_tx(
        0x7100,
        [(nn_t["txid_le"], 0, [_ecdsa_der(fu_z, k_owner["sk"], sighash), bytes.fromhex(k_owner["cpk"])])],
        [(1000, fu_spk)],
    )
    fu_t = sl.parse_raw_tx(fu_raw)
    return nn_raw, fu_raw, {"txid": fu_t["txid"], "vout": 0}


def _build_update(
    name: bytes,
    prev_raw: bytes,
    k_signer: dict,
    k_new_owner: dict,
    val_bytes: bytes,
    sighash: int = 0x01,
    extra_vouts: list[tuple[int, bytes]] | None = None,
) -> bytes:
    prev_t = sl.parse_raw_tx(prev_raw)
    upd_spk = sl.encode_name_output("NAME_UPDATE", k_new_owner["spk"], name=name, value=val_bytes)
    vouts = [(1000, upd_spk)] + (extra_vouts or [])
    upd_u = sl.parse_raw_tx(_raw_tx(0x7100, [(prev_t["txid_le"], 0, [])], vouts))
    upd_z = sl.compute_bip143_sighash(upd_u, 0, k_signer["sc"], 1000, sighash)
    return _raw_tx(
        0x7100,
        [(prev_t["txid_le"], 0, [_ecdsa_der(upd_z, k_signer["sk"], sighash), bytes.fromhex(k_signer["cpk"])])],
        vouts,
    )


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(
        "regtest",
        RT_GEN,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )

    k1 = _make_key("c1-03-owner-k1")
    k2 = _make_key("c1-03-owner-k2")
    k_role = _make_key("c1-03-role")

    # --- VECTOR 1: SL-IDEN-003 (link.grant == owner_xonly) + nostr.relays SSRF ADMITted at at_height=1 ---
    name1 = b"id/t2-ssrf"
    bad_nv = sl.jcs_encode(
        {
            "link": {"grant": k1["xpk"]},  # violates SL-IDEN-003!
            "nostr": {"names": {"_": k_role["xpk"]}, "relays": {k_role["xpk"]: ["wss://127.0.0.1"]}},  # SSRF!
        }
    )
    nn1, fu1, reg1 = _build_firstupdate(name1, k1, bad_nv)
    h1_v1, u1_v1 = _blk_spv(RT_GEN_HDR, 1, 1296688610, nn1, fu1)
    pg_v1 = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [{"header_hex": RT_GEN_HDR.hex(), "height": 0}, {"header_hex": h1_v1.hex(), "height": 1}],
        "limit": 10,
        "name": name1.decode(),
        "network": "regtest",
        "registration": reg1,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_v1],
    }
    res_v1_nc = v.verify_tier2_name_history_page(pg_v1, k1["pol"], at_height=None, current_time=CUR_TIME)
    assert res_v1_nc.verdict == "REFUSE" and res_v1_nc.refusal_code == "TICKET_PROOF_INVALID", f"V1 NC got {res_v1_nc}"
    res_v1_exp = v.verify_tier2_name_history_page(pg_v1, k1["pol"], at_height=1, current_time=CUR_TIME)
    assert res_v1_exp.verdict == "ADMIT", f"V1 exploit expected ADMIT, got {res_v1_exp}"

    # --- VECTOR 2a: Pre-registration at_height=1 < registration_height=2 ADMITted ---
    name2a = b"id/t2-prereg"
    nn2a, fu2a, reg2a = _build_firstupdate(name2a, k1, b"{}")
    h1_empty = _mine_hdr(RT_GEN_HDR, sl.sha256(b"empty-blk-1"), 1296688610)
    h2_v2a, u1_v2a = _blk_spv(h1_empty, 2, 1296688620, nn2a, fu2a)
    pg_v2a = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_empty.hex(), "height": 1},
            {"header_hex": h2_v2a.hex(), "height": 2},
        ],
        "limit": 10,
        "name": name2a.decode(),
        "network": "regtest",
        "registration": reg2a,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_v2a],
    }
    res_v2a = v.verify_tier2_name_history_page(pg_v2a, k1["pol"], at_height=1, current_time=CUR_TIME)
    assert res_v2a.verdict == "ADMIT", f"V2a pre-reg expected ADMIT, got {res_v2a}"

    # --- VECTOR 2b: Unverified writer at at_height=1 (0x81) ADMITted with require_writer=True ---
    name2b = b"id/t2-unw"
    nn2b, fu2b, reg2b = _build_firstupdate(name2b, k1, b"{}", sighash=0x81)  # owner_authored == False!
    u2_2b_raw = _build_update(name2b, fu2b, k1, k1, b"{}", sighash=0x01)    # owner_authored == True at tip!
    h1_2b, u1_2b = _blk_spv(RT_GEN_HDR, 1, 1296688610, nn2b, fu2b)
    h2_2b, u2_2b = _blk_spv(h1_2b, 2, 1296688620, fu2b, u2_2b_raw)
    pg_v2b = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_2b.hex(), "height": 1},
            {"header_hex": h2_2b.hex(), "height": 2},
        ],
        "limit": 10,
        "name": name2b.decode(),
        "network": "regtest",
        "registration": reg2b,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_2b, u2_2b],
    }
    res_v2b = v.verify_tier2_name_history_page(pg_v2b, k1["pol"], at_height=1, require_writer=True, current_time=CUR_TIME)
    assert res_v2b.verdict == "ADMIT", f"V2b expected ADMIT, got {res_v2b}"
    assert res_v2b.details["verified_updates"][0]["owner_authored"] is False

    # --- VECTOR 2c: Lawful SIGHASH_ALL cold rotation K1 (h=1) -> K2 (h=2) inverts at_height=1 owner! ---
    name2c = b"id/t2-rot"
    nn2c, fu2c, reg2c = _build_firstupdate(name2c, k1, b"{}", sighash=0x01)
    rot2c_raw = _build_update(name2c, fu2c, k1, k2, b"{}", sighash=0x01)
    h1_2c, u1_2c = _blk_spv(RT_GEN_HDR, 1, 1296688610, nn2c, fu2c)
    h2_2c, u2_2c = _blk_spv(h1_2c, 2, 1296688620, fu2c, rot2c_raw)
    pg_v2c = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_2c.hex(), "height": 1},
            {"header_hex": h2_2c.hex(), "height": 2},
        ],
        "limit": 10,
        "name": name2c.decode(),
        "network": "regtest",
        "registration": reg2c,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_2c, u2_2c],
    }
    # True historical owner K1 at h=1 is REFUSED; wrong future owner K2 at h=1 is ADMITted!
    res_v2c_k1 = v.verify_tier2_name_history_page(pg_v2c, k1["pol"], at_height=1, current_time=CUR_TIME)
    res_v2c_k2 = v.verify_tier2_name_history_page(pg_v2c, k2["pol"], at_height=1, current_time=CUR_TIME)
    assert res_v2c_k1.verdict == "REFUSE" and res_v2c_k1.refusal_code == "TICKET_PROOF_INVALID", f"V2c K1 got {res_v2c_k1}"
    assert res_v2c_k2.verdict == "ADMIT", f"V2c K2 expected ADMIT, got {res_v2c_k2}"

    # Negative Control 2c: with custody break at h=3 (entering stopped_at_h_seg), K1 ADMITs & K2 REFUSEs
    brk2c_raw = _build_update(name2c, fu2c, k1, k2, b"{}", sighash=0x81)  # custody break at h=2
    h2_2c_brk, u2_2c_brk = _blk_spv(h1_2c, 2, 1296688620, fu2c, brk2c_raw)
    pg_v2c_nc = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_2c.hex(), "height": 1},
            {"header_hex": h2_2c_brk.hex(), "height": 2},
        ],
        "limit": 10,
        "name": name2c.decode(),
        "network": "regtest",
        "registration": reg2c,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_2c, u2_2c_brk],
    }
    res_nc_k1 = v.verify_tier2_name_history_page(pg_v2c_nc, k1["pol"], at_height=1, current_time=CUR_TIME)
    res_nc_k2 = v.verify_tier2_name_history_page(pg_v2c_nc, k2["pol"], at_height=1, current_time=CUR_TIME)
    assert res_nc_k1.verdict == "ADMIT" and res_nc_k2.refusal_code == "TICKET_PROOF_INVALID"

    # --- VECTOR 3: Post-at_height forward-only SLNK 0x15 at h=2 kills historical at_height=1 ---
    name3 = b"id/t2-fwd15"
    nn3, fu3, reg3 = _build_firstupdate(name3, k1, b"{}", sighash=0x01)
    # Forward-only critical SLNK frame: magic SLNK + ver 0x01 + action 0x15 (unknown odd/forward-only? Check criticality!)
    # SPEC-02 §5.2: 6a 05 SLNK <action in 0x15..0x1f> <push payload> is forward_only critical
    fwd_opret = b"\x6a\x05SLNK\x15\x20" + (b"\xaa" * 32)
    assert sl.decode_opreturn_with_criticality(fwd_opret)["critical_scope"] == "forward_only"
    u2_3_raw = _build_update(name3, fu3, k1, k1, b"{}", sighash=0x01, extra_vouts=[(0, fwd_opret)])
    h1_3, u1_3 = _blk_spv(RT_GEN_HDR, 1, 1296688610, nn3, fu3)
    h2_3, u2_3 = _blk_spv(h1_3, 2, 1296688620, fu3, u2_3_raw)
    pg_v3 = {
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_3.hex(), "height": 1},
            {"header_hex": h2_3.hex(), "height": 2},
        ],
        "limit": 10,
        "name": name3.decode(),
        "network": "regtest",
        "registration": reg3,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_3, u2_3],
    }
    res_v3 = v.verify_tier2_name_history_page(pg_v3, k1["pol"], at_height=1, current_time=CUR_TIME)
    assert res_v3.verdict == "REFUSE" and res_v3.refusal_code == "ORIGIN_STATUS_INCOMPLETE", f"V3 got {res_v3}"

    # --- VECTOR 4: Multi-page at_height=1 with Page-1 cursor at h=2 + Page-2 custody break at h=3 ---
    name4 = b"id/t2-mpage"
    nn4, fu4, reg4 = _build_firstupdate(name4, k1, b"{}", sighash=0x01)
    u2_4_raw = _build_update(name4, fu4, k1, k1, b"{}", sighash=0x01)
    u3_4_raw = _build_update(name4, u2_4_raw, k1, k2, b"{}", sighash=0x81)  # custody break at h=3
    h1_4, u1_4 = _blk_spv(RT_GEN_HDR, 1, 1296688610, nn4, fu4)
    h2_4, u2_4 = _blk_spv(h1_4, 2, 1296688620, fu4, u2_4_raw)
    h3_4, u3_4 = _blk_spv(h2_4, 3, 1296688630, u2_4_raw, u3_4_raw)
    u2_4_t = sl.parse_raw_tx(u2_4_raw)
    p1_cur = {
        "custody_broken": False,
        "entries_seen": 2,
        "h_seg": 1,
        "height": 2,
        "last_tx_index": 1,
        "name": name4.decode(),
        "owner_policy": k1["pol"],
        "registration": reg4,
        "registration_height": 1,
        "tip_value_validated": True,
        "txid": u2_4_t["txid"],
        "vout": 0,
        "writer_verified": True,
    }
    pg4_p1 = {
        "genesis": RT_GEN,
        "has_more": True,
        "headers": [
            {"header_hex": RT_GEN_HDR.hex(), "height": 0},
            {"header_hex": h1_4.hex(), "height": 1},
            {"header_hex": h2_4.hex(), "height": 2},
        ],
        "limit": 2,
        "name": name4.decode(),
        "network": "regtest",
        "next_cursor": p1_cur,
        "registration": reg4,
        "type": "seallink-tier2-name-history/1",
        "updates": [u1_4, u2_4],
    }
    r4_p1 = v.verify_tier2_name_history_page(pg4_p1, k1["pol"], at_height=1, current_time=CUR_TIME)
    assert r4_p1.verdict == "ADMIT", f"V4 Page 1 got {r4_p1}"
    pg4_p2 = {
        "cursor_height": 2,
        "cursor_owner_policy": k1["pol"],
        "cursor_txid": u2_4_t["txid"],
        "cursor_vout": 0,
        "genesis": RT_GEN,
        "has_more": False,
        "headers": [{"header_hex": h2_4.hex(), "height": 2}, {"header_hex": h3_4.hex(), "height": 3}],
        "limit": 2,
        "name": name4.decode(),
        "network": "regtest",
        "registration": reg4,
        "type": "seallink-tier2-name-history/1",
        "updates": [u3_4],
    }
    r4_p2_bug = v.verify_tier2_name_history_page(
        pg4_p2,
        k1["pol"],
        trusted_checkpoint=r4_p1.details["next_header_checkpoint"],
        expected_cursor=r4_p1.details["next_cursor"],
        at_height=1,
        current_time=CUR_TIME,
    )
    assert r4_p2_bug.verdict == "REFUSE" and r4_p2_bug.refusal_code == "NAME_HISTORY_UNAVAILABLE", f"V4 P2 got {r4_p2_bug}"
    # Negative Control 4: at_height=2 == cursor.height works cleanly (ADMIT)
    r4_p2_nc = v.verify_tier2_name_history_page(
        pg4_p2,
        k1["pol"],
        trusted_checkpoint=r4_p1.details["next_header_checkpoint"],
        expected_cursor=r4_p1.details["next_cursor"],
        at_height=2,
        current_time=CUR_TIME,
    )
    assert r4_p2_nc.verdict == "ADMIT", f"V4 NC got {r4_p2_nc}"

    print("[PASS] poc_c1_03_tier2_spv_at_height:")
    print(f"  Vector 1 (SL-IDEN-003 + SSRF wss://127.0.0.1 at_height=1):  {res_v1_exp.verdict} (NC at_height=None: {res_v1_nc.refusal_code})")
    print(f"  Vector 2a (pre-registration at_height=1 < reg_h=2):         {res_v2a.verdict}")
    print(f"  Vector 2b (unverified writer at_height=1, require_writer):  {res_v2b.verdict}")
    print(f"  Vector 2c (lawful rotation K1->K2 at_height=1):             K1={res_v2c_k1.refusal_code}, K2={res_v2c_k2.verdict} (NC w/ break: K1={res_nc_k1.verdict}, K2={res_nc_k2.refusal_code})")
    print(f"  Vector 3 (post-at_height 0x15 kills at_height=1):           {res_v3.verdict} {res_v3.refusal_code}")
    print(f"  Vector 4 (multi-page at_height=1 drops at_height_seen):     {r4_p2_bug.verdict} {r4_p2_bug.refusal_code} (NC at_height=2: {r4_p2_nc.verdict})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
