#!/usr/bin/env python3
"""
PoC for F-40 (H2-06 + H2-07 + NEW-S2-02 + NEW-S2-03, Surface 2 Consensus & Tier-2 Mediums):

Verifies all 9 findings with positive exploit/divergence assertions AND negative controls:
  1. [H2-06 #1] `(2-of-2, 3-of-5)` `either_of_2` rejected with `CHAIN_SCRIPT_UNSUPPORTED`
     (`seallink_ref.py:2503`), vs `(1-of-1, 2-of-2)` neg-ctrl compiling to 34B P2WSH and
     `arbiter_or_both` compiling/parsing as `arbiter_or_both`.
  2. [H2-06 #2] High-S ECDSA (`s > N/2`, Class II): accepted in Tier-2 (`ok=True, owner_authored=True`)
     AND Tier-1 Witness Profile W (`True`), omitted from SPEC-02 (present only in PROFILE-artifact-v1:84),
     with low-S negative control.
  3. [H2-06 #3] `CScriptNum` (`1,16,17,127,128,32767,32768,65535`) exact round-trips &
     `target_to_bits` sign-bit shift (`0x1d008000`, omitted from PROFILE-artifact-v1:101) +
     Namecoin 1-byte push `0x01 0x05` (`minimal_pushes=True`) vs `OP_5` (`0x55`) negative control.
  4. [H2-06 #4] `tip_first_sight = now + 99999999` returns `None` (ADMIT) in `check_chain_observation`;
     `tip_header_time = now + 500 <= 600` returns `None` (Class II uint53 underflow risk);
     negative controls `tip_header_time = now + 601 -> CHAIN_CLOCK_ERROR` and
     `tip_first_sight = now - 5000 -> CHAIN_TIP_STALE`.
  5. [H2-06 #5a] Dormant `2-of-2` `{"p": H}` matching `owner_policy` bypasses
     `_check_name_value_disjointness` (`True`), vs negative control dormant `1-of-1` `{"p": H}` (`False`).
  6. [H2-07 #1] Tier-2 same-block reverse `tx_index` (`2 -> 1`) ADMITTED across 2-page boundary
     (because `NameHistoryCursor` lacks `tx_index` and `if idx > 0` skips page-start check),
     vs negative control REFUSED (`TICKET_PROOF_INVALID`) on 1 page.
  7. [NEW-S2-02 / H2-07 #2] 1-header bridge loop (`headers=[tc10]`, `updates=[]`, `has_more=True`,
     `next_header_checkpoint == tc10`) ADMITTED with 0-progress AND satisfies `minimum_chainwork = work(tc10)`
     with 0 newly mined PoW blocks; negative controls `minimum_chainwork = work(tc10) + 1` and
     `has_more=False, updates=[]` REFUSE `TICKET_PROOF_INVALID`.
  8. [H2-07 #3] BIP-143 non-standard/consensus sighashes `0x00`, `0x41`, `SIGHASH_SINGLE(in_idx=0<1)`,
     and `SIGHASH_SINGLE(in_idx=1 >= len(vout)=1)` verify `ok=True, owner_authored=False` (Class II
     omission in PROFILE-artifact-v1:84), vs negative control `0x01` (`ok=True, owner_authored=True`).
  9. [NEW-S2-03] Superseded `{"Link":1}` -> `resolve_name` ADMIT (`None`),
     `resolve_role_policy(recent_block_height=None)` ADMIT (`None`),
     `resolve_role_policy(recent_block_height=10)` REFUSE `WIRE_DUPLICATE`,
     Tier-2 `verify_tier2_name_history_page` REFUSE `TICKET_PROOF_INVALID`;
     superseded duplicate key `{"a":1,"a":2}` -> `NAME_VALUE_INVALID` vs tip -> `WIRE_DUPLICATE`;
     negative control clean superseded `{"a":1}` ADMITS in both Tier-1 and Tier-2.
"""
from __future__ import annotations

import copy
import hashlib
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
GENESIS_RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def der_u(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_ecdsa_der(z32: bytes, sk_b: bytes, sht: int = 0x01, *, force_high_s: bool = False, force_low_s: bool = False) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"poc40-ecdsa:" + sk_b + z32 + bytes([sht])), "big") % (sl._N - 1) + 1
    r_pt = sl._point_mul(sl._G, k_i)
    rv = r_pt[0] % sl._N
    sv_i = (pow(k_i, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + rv * d_i)) % sl._N
    if force_high_s and sv_i <= sl._N // 2:
        sv_i = sl._N - sv_i
    if force_low_s and sv_i > sl._N // 2:
        sv_i = sl._N - sv_i
    body = der_u(rv) + der_u(sv_i)
    return b"\x30" + bytes([len(body)]) + body + bytes([sht])


def build_raw_tx(ver: int, vins: list, vouts: list) -> bytes:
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


def mine_rt_hdr(prev_hash_le: bytes, mr_le: bytes, ntime: int, nbits: int = 0x207FFFFF) -> bytes:
    target = sl.bits_to_target(nbits)
    for nonce in range(100000):
        hdr = struct.pack("<I", 0x00010004) + prev_hash_le + mr_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("failed to mine")


def make_block(prev_hash_le: bytes, ntime: int, height: int, txs_parsed: list[dict]) -> dict:
    def mt(leaves: list[bytes]) -> tuple[bytes, list[list[str]]]:
        lvls = [list(leaves)]
        while len(lvls[-1]) > 1:
            cur = lvls[-1]
            if len(cur) % 2 == 1:
                cur = cur + [cur[-1]]
            lvls.append([sl.dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
        brs = []
        for idx in range(len(leaves)):
            br, pos = [], idx
            for lvl in lvls[:-1]:
                row = lvl + ([lvl[-1]] if len(lvl) % 2 == 1 else [])
                br.append(row[pos ^ 1][::-1].hex())
                pos >>= 1
            brs.append(br)
        return lvls[-1][0], brs

    w_res = b"\x00" * 32
    w_root, w_brs = mt([b"\x00" * 32] + [t["wtxid_le"] for t in txs_parsed])
    cb_raw = build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02" + struct.pack("<H", height), 0xFFFFFFFF, [w_res])],
        [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(w_root + w_res))],
    )
    cb_t = sl.parse_raw_tx(cb_raw)
    t_root, t_brs = mt([cb_t["txid_le"]] + [t["txid_le"] for t in txs_parsed])
    hdr = mine_rt_hdr(prev_hash_le, t_root, ntime)
    bh_le = sl.dsha256(hdr)
    return {
        "height": height,
        "header_hex": hdr.hex(),
        "block_hash_le": bh_le,
        "block_hash": bh_le[::-1].hex(),
        "cb_raw": cb_raw,
        "cb_br": t_brs[0],
        "w_cb_br": w_brs[0],
        "t_brs": t_brs,
        "w_brs": w_brs,
    }


def mk_proof(blk: dict, idx: int, tx_raw: bytes, prev_raw: bytes) -> dict:
    return {
        "block_height": blk["height"],
        "block_hash": blk["block_hash"],
        "block_header_hex": blk["header_hex"],
        "tx_index": idx,
        "tx_hex": tx_raw.hex(),
        "prevout_tx_hex": prev_raw.hex(),
        "coinbase_tx_hex": blk["cb_raw"].hex(),
        "coinbase_merkle_branch": blk["cb_br"],
        "txid_branch": blk["t_brs"][idx],
        "wtxid_branch": blk["w_brs"][idx],
        "wtxid_coinbase_branch": blk["w_cb_br"],
    }


def signed_ntx(
    prev_t: dict,
    sk_b: bytes,
    pk_h: str,
    out_spk: bytes,
    *,
    sht: int = 0x01,
    force_high_s: bool = False,
    force_low_s: bool = False,
) -> tuple[bytes, dict]:
    vouts = [(1000, out_spk)]
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_h)) + b"\x88\xac"
    uns = sl.parse_raw_tx(build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], vouts))
    sig = sign_ecdsa_der(
        sl.compute_bip143_sighash(uns, 0, sc, 1000, sht),
        sk_b,
        sht=sht,
        force_high_s=force_high_s,
        force_low_s=force_low_s,
    )
    raw = build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [sig, bytes.fromhex(pk_h)])], vouts)
    return raw, sl.parse_raw_tx(raw)


def make_base_chain(tip_h: int = 200) -> dict:
    now = 1750000000
    tip_hash = h32(f"poc40-blk-{tip_h}")
    return {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 60,
        "tip_median_time_past": now - 120,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_persisted",
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "blocks": {tip_hash: tip_h},
        "block_times": {str(tip_h): now - 120},
        "txs": {},
        "names": {},
        "name_registrations": {},
        "manifests": {},
    }


def main() -> None:
    v_main = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, operator_min_depth=1, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    v_rt = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, operator_min_depth=1, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    pks = [sl.compressed_pubkey(sl.deterministic_privkey(f"poc40-k{i}")) for i in range(7)]

    # ==========================================================================
    # 1. H2-06 #1: (2-of-2, 3-of-5) either_of_2 -> CHAIN_SCRIPT_UNSUPPORTED
    # ==========================================================================
    p2of2 = {"m": 2, "pks": sorted(pks[:2])}
    p3of5 = {"m": 3, "pks": sorted(pks[2:7])}
    pair_blocked = sl.canonical_branch_pair(p2of2, p3of5)
    assert pair_blocked["a"] == p2of2 and pair_blocked["b"] == p3of5
    err_e2: str | None = None
    try:
        sl.compile_script_policy({"kind": "branch", "template": "either_of_2", "keys": pair_blocked})
    except ValueError as e:
        err_e2 = str(e)
    pair_ok = sl.canonical_branch_pair(pks[6], p2of2)
    spk_e2_ok, _ = sl.compile_script_policy({"kind": "branch", "template": "either_of_2", "keys": pair_ok})
    _, aob_ws = sl.compile_script_policy({"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p2of2["pks"][0], "b": p2of2["pks"][1], "arbiter": p3of5}})
    aob_parsed = sl.parse_p2wsh_branch_script(aob_ws)
    print(f"[1 H2-06#1] either_of_2(2-of-2,3-of-5)={err_e2!r}, neg-ctrl(1-of-1,2-of-2) len={len(spk_e2_ok)}, arbiter_or_both={aob_parsed['template']}")
    assert err_e2 == "CHAIN_SCRIPT_UNSUPPORTED"
    assert isinstance(pair_ok["a"], str) and len(spk_e2_ok) == 34
    assert aob_parsed["template"] == "arbiter_or_both"

    # Shared Tier-2 regtest setup for items 2, 6, 7, 8, 9
    sk1 = sl.deterministic_privkey("poc40-t2-own")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"

    nm_b = b"id/poc40t2"
    rand_b = b"\x40" * 20
    t0 = 1750000000
    b10_h = mine_rt_hdr(b"\x00" * 32, b"\x55" * 32, t0)
    b10_le = sl.dsha256(b10_h)
    tc10 = {
        "height": 10, "block_hash": b10_le[::-1].hex(), "nbits_hex": "207fffff",
        "epoch_start_time": t0, "recent_11_times": [t0 - 10 + i for i in range(11)],
    }
    tx_nn_r = build_raw_tx(
        0x7100, [(b"\xaa" * 32, 0, b"", 0xFFFFFFFF, [])],
        [(1000, sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand_b + nm_b)))],
    )
    tx_nn = sl.parse_raw_tx(tx_nn_r)
    tx_fu_r, tx_fu = signed_ntx(tx_nn, sk1, pk1, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm_b, rand=rand_b, value=b""))
    blk11 = make_block(b10_le, t0 + 10, 11, [tx_fu])
    p_fu = mk_proof(blk11, 1, tx_fu_r, tx_nn_r)
    u_spk = sl.encode_name_output("NAME_UPDATE", spk1, name=nm_b, value=b"")

    # ==========================================================================
    # 2. H2-06 #2: High-S ECDSA Class II (Tier-2 + Tier-1 Witness W)
    # ==========================================================================
    spec02_txt = (REPO_ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
    prof_txt = (REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text(encoding="utf-8")
    assert "high-S" not in spec02_txt and "high-S" in prof_txt

    tx_hs_r, tx_hs = signed_ntx(tx_fu, sk1, pk1, u_spk, sht=0x01, force_high_s=True)
    sig_hs = tx_hs["vin"][0]["witness"][0]
    _, s_hs, _ = sl.parse_bip66_der_sig(sig_hs)
    assert s_hs > sl._N // 2
    blk_hs = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_hs])
    ok_hs, res_hs = sl.verify_segwit_name_update_proof(mk_proof(blk_hs, 1, tx_hs_r, tx_fu_r), pol1, "id/poc40t2")
    w_hs_ok = v_rt._tx_satisfies_witness_w({"inputs": [{"prevout_script_pubkey_hex": spk1.hex(), "script_sig_hex": "", "witness": [sig_hs.hex(), pk1]}]})

    tx_ls_r, tx_ls = signed_ntx(tx_fu, sk1, pk1, u_spk, sht=0x01, force_low_s=True)
    sig_ls = tx_ls["vin"][0]["witness"][0]
    _, s_ls, _ = sl.parse_bip66_der_sig(sig_ls)
    assert s_ls <= sl._N // 2
    blk_ls = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_ls])
    ok_ls, res_ls = sl.verify_segwit_name_update_proof(mk_proof(blk_ls, 1, tx_ls_r, tx_fu_r), pol1, "id/poc40t2")
    w_ls_ok = v_rt._tx_satisfies_witness_w({"inputs": [{"prevout_script_pubkey_hex": spk1.hex(), "script_sig_hex": "", "witness": [sig_ls.hex(), pk1]}]})
    print(f"[2 H2-06#2] High-S(s>N/2): T2={(ok_hs, res_hs['owner_authored'])}, W={w_hs_ok}; neg-ctrl Low-S: T2={(ok_ls, res_ls['owner_authored'])}, W={w_ls_ok}")
    assert ok_hs and res_hs["owner_authored"] is True and w_hs_ok is True
    assert ok_ls and res_ls["owner_authored"] is True and w_ls_ok is True

    # ==========================================================================
    # 3. H2-06 #3: CScriptNum / target_to_bits sign-bit Class II + Namecoin 0x01 0x05
    # ==========================================================================
    expected_enc = {1: "51", 16: "60", 17: "0111", 127: "017f", 128: "028000", 32767: "02ff7f", 32768: "03008000", 65535: "03ffff00"}
    for d, exp_hex in expected_enc.items():
        enc_hex = sl.encode_script_int(d).hex()
        assert enc_hex == exp_hex, f"CScriptNum({d})={enc_hex} != {exp_hex}"
        _, ws = sl.compile_script_policy({"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": d, "keys": {"disposer": pks[0], "challenger": pks[1], "guardian": pks[2]}})
        parsed = sl.parse_p2wsh_supported_template(ws)
        assert parsed is not None and parsed["delay_blocks"] == d
    t_sign = 0x00800000 << (8 * 25)
    nb_sign = sl.target_to_bits(t_sign)
    assert nb_sign == 0x1D008000 and sl.bits_to_target(nb_sign) == t_sign
    assert "0x00800000" not in prof_txt and "sign bit" not in prof_txt.lower()
    spk_k0, _ = sl.compile_script_policy({"kind": "key", "pk": pks[0]})
    p_0105 = sl.parse_name_output_raw(bytes([0x53, 0x04]) + b"id/a" + bytes([0x01, 0x05, 0x6D, 0x75]) + spk_k0)
    p_op5 = sl.parse_name_output_raw(bytes([0x53, 0x04]) + b"id/a" + bytes([0x55, 0x6D, 0x75]) + spk_k0)
    print(f"[3 H2-06#3] CScriptNum(128,32768,65535)=OK, target_to_bits=0x{nb_sign:08x}, 0x0105=({p_0105 is not None},{p_0105['minimal_pushes']}), OP_5={p_op5 is not None}")
    assert p_0105 is not None and p_0105["minimal_pushes"] is True and p_op5 is None

    # ==========================================================================
    # 4. H2-06 #4: tip_first_sight = now + 99999999 ADMIT & hdr_time = now + 500
    # ==========================================================================
    ch_fs_fut = make_base_chain(200)
    ch_fs_fut["tip_first_sight"] = ch_fs_fut["now"] + 99999999
    err_fs_fut = v_main.check_chain_observation(sv.ChainView(ch_fs_fut))

    ch_hdr_fut = make_base_chain(200)
    ch_hdr_fut["tip_header_time"] = ch_hdr_fut["now"] + 500
    err_hdr_fut = v_main.check_chain_observation(sv.ChainView(ch_hdr_fut))

    ch_hdr_over = make_base_chain(200)
    ch_hdr_over["tip_header_time"] = ch_hdr_over["now"] + 601
    err_hdr_over = v_main.check_chain_observation(sv.ChainView(ch_hdr_over))

    ch_fs_stale = make_base_chain(200)
    ch_fs_stale["tip_first_sight"] = ch_fs_stale["now"] - 5000
    err_fs_stale = v_main.check_chain_observation(sv.ChainView(ch_fs_stale))
    print(f"[4 H2-06#4] tip_first_sight=+99999999->{err_fs_fut}, hdr+500->{err_hdr_fut}, neg-ctrl hdr+601->{err_hdr_over}, neg-ctrl fs-5000->{err_fs_stale}")
    assert err_fs_fut is None
    assert err_hdr_fut is None
    assert err_hdr_over == "CHAIN_CLOCK_ERROR"
    assert err_fs_stale == "CHAIN_TIP_STALE"

    # ==========================================================================
    # 5. H2-06 #5a: Dormant 2-of-2 {"p": H} matching owner_policy bypass
    # ==========================================================================
    ms2_pol = {"kind": "multisig", "m": 2, "pks": sorted(pks[:2])}
    ms2_xs = sorted([pks[0][2:], pks[1][2:]])
    dormant_2of2 = sl.sha256(sl.jcs_encode({"m": 2, "pks": ms2_xs})).hex()
    dormant_1of1 = sl.sha256(sl.jcs_encode({"m": 1, "pks": [pks[0][2:]]})).hex()
    bypass_2of2 = sv.Tier1Verifier._check_name_value_disjointness({"link": {"cred": {"p": dormant_2of2}}}, ms2_pol)
    neg_1of1 = sv.Tier1Verifier._check_name_value_disjointness({"link": {"cred": {"p": dormant_1of1}}}, ms2_pol)
    print(f"[5 H2-06#5a] dormant 2-of-2 == owner_policy accepted={bypass_2of2}, neg-ctrl dormant 1-of-1 accepted={neg_1of1}")
    assert bypass_2of2 is True and neg_1of1 is False

    # ==========================================================================
    # 6. H2-07 #1: Tier-2 same-block reverse tx_index (2 -> 1) across page boundary
    # ==========================================================================
    tx_sb1_r, tx_sb1 = signed_ntx(tx_fu, sk1, pk1, u_spk, sht=0x01)
    tx_sb2_r, tx_sb2 = signed_ntx(tx_sb1, sk1, pk1, u_spk, sht=0x01)
    # Block 12 intentionally places child tx_sb2 at tx_index=1 and parent tx_sb1 at tx_index=2!
    blk12_rev = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_sb2, tx_sb1])
    p_sb1_idx2 = mk_proof(blk12_rev, 2, tx_sb1_r, tx_fu_r)
    p_sb2_idx1 = mk_proof(blk12_rev, 1, tx_sb2_r, tx_sb1_r)

    pg_1p_rev = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu["txid"], "vout": 0},
        "limit": 10, "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_h.hex()},
            {"height": 11, "header_hex": blk11["header_hex"]},
            {"height": 12, "header_hex": blk12_rev["header_hex"]},
        ],
        "updates": [p_fu, p_sb1_idx2, p_sb2_idx1],
    }
    r_rev_1p = v_rt.verify_tier2_name_history_page(pg_1p_rev, pol1, trusted_checkpoint=tc10, current_time=t0 + 30)

    nc_rev = {
        "name": "id/poc40t2", "registration": {"txid": tx_fu["txid"], "vout": 0},
        "height": 12, "txid": tx_sb1["txid"], "vout": 0, "owner_policy": pol1,
        "registration_height": 11, "entries_seen": 2, "writer_verified": True, "tip_value_validated": True, "custody_broken": False,
    }
    pg_rev_p1 = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu["txid"], "vout": 0},
        "limit": 2, "has_more": True, "next_cursor": nc_rev,
        "headers": pg_1p_rev["headers"],
        "updates": [p_fu, p_sb1_idx2],
    }
    r_rev_p1 = v_rt.verify_tier2_name_history_page(pg_rev_p1, pol1, trusted_checkpoint=tc10, current_time=t0 + 30)
    pg_rev_p2 = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu["txid"], "vout": 0},
        "cursor_height": 12, "cursor_txid": tx_sb1["txid"], "cursor_vout": 0, "cursor_owner_policy": pol1,
        "limit": 2, "has_more": False,
        "headers": [{"height": 12, "header_hex": blk12_rev["header_hex"]}],
        "updates": [p_sb2_idx1],
    }
    r_rev_p2 = v_rt.verify_tier2_name_history_page(
        pg_rev_p2, pol1,
        trusted_checkpoint=r_rev_p1.details["next_header_checkpoint"],
        expected_cursor=r_rev_p1.details["next_cursor"],
        current_time=t0 + 30,
    )
    print(f"[6 H2-07#1] same-block reverse tx_index(2->1): 1-page={(r_rev_1p.verdict, r_rev_1p.refusal_code)}, 2-page EXPLOIT=(P1:{r_rev_p1.verdict}, P2:{r_rev_p2.verdict})")
    assert r_rev_1p.verdict == "REFUSE" and r_rev_1p.refusal_code == "TICKET_PROOF_INVALID"
    assert r_rev_p1.verdict == "ADMIT" and r_rev_p2.verdict == "ADMIT" and r_rev_p2.refusal_code is None

    # ==========================================================================
    # 7. NEW-S2-02 / H2-07 #2: 1-header bridge loop & 0-new-PoW minimum_chainwork
    # ==========================================================================
    w_tc10 = (1 << 256) // (sl.bits_to_target(0x207FFFFF) + 1)
    pg_bridge = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu["txid"], "vout": 0},
        "limit": 10, "has_more": True, "next_header_checkpoint": tc10,
        "headers": [{"height": 10, "header_hex": b10_h.hex()}],
        "updates": [],
    }
    r_br_ex = v_rt.verify_tier2_name_history_page(pg_bridge, pol1, trusted_checkpoint=tc10, current_time=t0 + 10, minimum_chainwork=w_tc10)
    r_br_neg_cw = v_rt.verify_tier2_name_history_page(pg_bridge, pol1, trusted_checkpoint=tc10, current_time=t0 + 10, minimum_chainwork=w_tc10 + 1)
    pg_br_term = {**pg_bridge, "has_more": False}
    del pg_br_term["next_header_checkpoint"]
    r_br_neg_hm = v_rt.verify_tier2_name_history_page(pg_br_term, pol1, trusted_checkpoint=tc10, current_time=t0 + 10)
    print(f"[7 NEW-S2-02] 1-header bridge (0 new PoW, min_cw=w_tc10): {r_br_ex.verdict}, tip_h={r_br_ex.details.get('verified_tip_height')}, nhc==tc10={r_br_ex.details.get('next_header_checkpoint')==tc10}; neg-ctrls={(r_br_neg_cw.refusal_code, r_br_neg_hm.refusal_code)}")
    assert r_br_ex.verdict == "ADMIT" and r_br_ex.details.get("verified_tip_height") == 10 and r_br_ex.details.get("next_header_checkpoint") == tc10
    assert r_br_neg_cw.verdict == "REFUSE" and r_br_neg_cw.refusal_code == "TICKET_PROOF_INVALID"
    assert r_br_neg_hm.verdict == "REFUSE" and r_br_neg_hm.refusal_code == "TICKET_PROOF_INVALID"

    # ==========================================================================
    # 8. H2-07 #3: BIP-143 0x00 / 0x41 / SIGHASH_SINGLE (both in_idx < and >= len(vout))
    # ==========================================================================
    for sht_val, lbl in [(0x00, "0x00"), (0x41, "0x41"), (0x03, "SIGHASH_SINGLE(0<1)")]:
        tx_ns_r, tx_ns = signed_ntx(tx_fu, sk1, pk1, u_spk, sht=sht_val)
        blk_ns = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_ns])
        ok_ns, res_ns = sl.verify_segwit_name_update_proof(mk_proof(blk_ns, 1, tx_ns_r, tx_fu_r), pol1, "id/poc40t2")
        assert ok_ns is True and res_ns["owner_authored"] is False, f"Failed {lbl}: {(ok_ns, res_ns)}"

    # SIGHASH_SINGLE with in_idx=1 >= len(vout)=1 (BIP-143 special 0100..00 hashOutputs!)
    vouts_s = [(1000, u_spk)]
    uns_s = sl.parse_raw_tx(build_raw_tx(0x7100, [(b"\xbb" * 32, 0, b"", 0xFFFFFFFF, []), (tx_fu["txid_le"], 0, b"", 0xFFFFFFFF, [])], vouts_s))
    sig_s = sign_ecdsa_der(sl.compute_bip143_sighash(uns_s, 1, sc1, 1000, 0x03), sk1, sht=0x03)
    tx_ss_r = build_raw_tx(0x7100, [(b"\xbb" * 32, 0, b"", 0xFFFFFFFF, [b""]), (tx_fu["txid_le"], 0, b"", 0xFFFFFFFF, [sig_s, bytes.fromhex(pk1)])], vouts_s)
    tx_ss = sl.parse_raw_tx(tx_ss_r)
    blk_ss = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_ss])
    ok_ss, res_ss = sl.verify_segwit_name_update_proof(mk_proof(blk_ss, 1, tx_ss_r, tx_fu_r), pol1, "id/poc40t2")
    # Negative control: SIGHASH_ALL (0x01) -> owner_authored=True
    tx_all_r, tx_all = signed_ntx(tx_fu, sk1, pk1, u_spk, sht=0x01)
    blk_all = make_block(blk11["block_hash_le"], t0 + 20, 12, [tx_all])
    ok_all, res_all = sl.verify_segwit_name_update_proof(mk_proof(blk_all, 1, tx_all_r, tx_fu_r), pol1, "id/poc40t2")
    print(f"[8 H2-07#3] BIP-143 0x00/0x41/SINGLE(0<1)=ok&!oa, SINGLE(1>=1)={(ok_ss, res_ss['owner_authored'])}, neg-ctrl 0x01={(ok_all, res_all['owner_authored'])}")
    assert ok_ss is True and res_ss["owner_authored"] is False
    assert ok_all is True and res_all["owner_authored"] is True

    # ==========================================================================
    # 9. NEW-S2-03: Superseded {"Link":1} & duplicate-key {"a":1,"a":2} divergence
    # ==========================================================================
    pol0 = {"kind": "key", "pk": pks[0]}
    spk0, _ = sl.compile_script_policy(pol0)
    g_x = sl.xonly_pubkey(sl.deterministic_privkey("poc40-grant"))
    val_tip_ok = sl.jcs_encode({"link": {"grant": g_x}})
    fu_al, u1_al = h32("p40-al-fu"), h32("p40-al-u1")
    b10_m, b11_m = h32("p40-al-b10"), h32("p40-al-b11")

    def make_t1_alias_chain(val_u0: bytes, val_u1: bytes) -> dict:
        ch_a = make_base_chain(20)
        ch_a["blocks"].update({b10_m: 10, b11_m: 11})
        ch_a["names"]["id/alias"] = {
            "registration": {"txid": fu_al, "vout": 0},
            "updates": [
                {
                    "txid": fu_al, "vout": 0, "op": "NAME_FIRSTUPDATE",
                    "confirmed_height": 10, "block_hash": b10_m,
                    "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk0, name=b"id/alias", rand=b"\x01" * 20, value=val_u0).hex(),
                    "owner_policy": pol0, "firstupdate_self_funded": True,
                },
                {
                    "txid": u1_al, "vout": 0, "op": "NAME_UPDATE",
                    "confirmed_height": 11, "block_hash": b11_m,
                    "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk0, name=b"id/alias", value=val_u1).hex(),
                    "owner_policy": pol0,
                    "prev_input": {"txid": fu_al, "vout": 0, "witness_policy": pol0, "sighash_bytes": [0x01]},
                },
            ],
        }
        ch_a["name_registrations"]["id/alias"] = [ch_a["names"]["id/alias"]]
        return ch_a

    # (9a) Superseded {"Link":1} -> valid tip across Tier-1 entrypoints AND Tier-2
    ch_al = make_t1_alias_chain(b'{"Link":1}', val_tip_ok)
    nr_al, err_rn_al = v_main.resolve_name("id/alias", sv.ChainView(ch_al))
    _, err_rrp_none = v_main.resolve_role_policy(nr_al, "grant")
    _, err_rrp_rb = v_main.resolve_role_policy(nr_al, "grant", recent_block_height=10)

    # Same superseded {"Link":1} -> valid tip in Tier-2
    tx_fu_al_r, tx_fu_al = signed_ntx(tx_nn, sk1, pk1, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm_b, rand=rand_b, value=b'{"Link":1}'))
    blk11_al = make_block(b10_le, t0 + 10, 11, [tx_fu_al])
    tx_u1_al_r, tx_u1_al = signed_ntx(tx_fu_al, sk1, pk1, sl.encode_name_output("NAME_UPDATE", spk1, name=nm_b, value=val_tip_ok))
    blk12_al = make_block(blk11_al["block_hash_le"], t0 + 20, 12, [tx_u1_al])
    pg_al = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu_al["txid"], "vout": 0},
        "limit": 10, "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_h.hex()},
            {"height": 11, "header_hex": blk11_al["header_hex"]},
            {"height": 12, "header_hex": blk12_al["header_hex"]},
        ],
        "updates": [mk_proof(blk11_al, 1, tx_fu_al_r, tx_nn_r), mk_proof(blk12_al, 1, tx_u1_al_r, tx_fu_al_r)],
    }
    r_t2_al = v_rt.verify_tier2_name_history_page(pg_al, pol1, trusted_checkpoint=tc10, current_time=t0 + 30)

    # (9b) Duplicate JSON key {"a":1,"a":2}: superseded -> NAME_VALUE_INVALID vs tip -> WIRE_DUPLICATE
    _, err_dup_sup = v_main.resolve_name("id/alias", sv.ChainView(make_t1_alias_chain(b'{"a":1,"a":2}', val_tip_ok)))
    _, err_dup_tip = v_main.resolve_name("id/alias", sv.ChainView(make_t1_alias_chain(b"", b'{"a":1,"a":2}')))

    # (9-neg) Negative control: clean superseded {"a":1,"link":{"grant":g_x}} -> valid tip admits in ALL Tier-1 modes AND Tier-2
    val_u0_clean = sl.jcs_encode({"a": 1, "link": {"grant": g_x}})
    ch_neg = make_t1_alias_chain(val_u0_clean, val_tip_ok)
    nr_neg, err_rn_neg = v_main.resolve_name("id/alias", sv.ChainView(ch_neg))
    _, err_rrp_neg1 = v_main.resolve_role_policy(nr_neg, "grant")
    _, err_rrp_neg2 = v_main.resolve_role_policy(nr_neg, "grant", recent_block_height=10)
    tx_fu_ok_r, tx_fu_ok = signed_ntx(tx_nn, sk1, pk1, sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=nm_b, rand=rand_b, value=val_u0_clean))
    blk11_ok = make_block(b10_le, t0 + 10, 11, [tx_fu_ok])
    tx_u1_ok_r, tx_u1_ok = signed_ntx(tx_fu_ok, sk1, pk1, sl.encode_name_output("NAME_UPDATE", spk1, name=nm_b, value=val_tip_ok))
    blk12_ok = make_block(blk11_ok["block_hash_le"], t0 + 20, 12, [tx_u1_ok])
    pg_ok = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT,
        "name": "id/poc40t2", "registration": {"txid": tx_fu_ok["txid"], "vout": 0},
        "limit": 10, "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_h.hex()},
            {"height": 11, "header_hex": blk11_ok["header_hex"]},
            {"height": 12, "header_hex": blk12_ok["header_hex"]},
        ],
        "updates": [mk_proof(blk11_ok, 1, tx_fu_ok_r, tx_nn_r), mk_proof(blk12_ok, 1, tx_u1_ok_r, tx_fu_ok_r)],
    }
    r_t2_ok = v_rt.verify_tier2_name_history_page(pg_ok, pol1, trusted_checkpoint=tc10, current_time=t0 + 30)

    print(
        f"[9 NEW-S2-03] superseded {{'Link':1}}: rn={err_rn_al}, rrp(None)={err_rrp_none}, rrp(10)={err_rrp_rb}, "
        f"T2={(r_t2_al.verdict, r_t2_al.refusal_code)}; dup-key: sup={err_dup_sup} vs tip={err_dup_tip}; "
        f"neg-ctrl clean: T1={(err_rn_neg, err_rrp_neg1, err_rrp_neg2)}, T2={r_t2_ok.verdict}"
    )
    assert err_rn_al is None and err_rrp_none is None and err_rrp_rb == "WIRE_DUPLICATE"
    assert r_t2_al.verdict == "REFUSE" and r_t2_al.refusal_code == "TICKET_PROOF_INVALID"
    assert err_dup_sup == "NAME_VALUE_INVALID" and err_dup_tip == "WIRE_DUPLICATE"
    assert (err_rn_neg, err_rrp_neg1, err_rrp_neg2) == (None, None, None) and r_t2_ok.verdict == "ADMIT"

    print("PASS: poc_40_surface2_consensus_tier2_mediums")


if __name__ == "__main__":
    main()
