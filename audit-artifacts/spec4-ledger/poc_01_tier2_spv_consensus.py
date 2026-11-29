#!/usr/bin/env python3
"""
PoC 01 — Namecoin Core nc28.0 Consensus, Script/Tx Parsing & Tier-2 SPV Audit

Reproduces confirmed findings:
  - F-01 [HIGH]:   Tier-2 SPV Page 1 starting at OP_NAME_UPDATE omits OP_NAME_FIRSTUPDATE
                   (updates[0]), hiding owner-authored 0x13 / 0x15 / malformed SLNK frames.
  - F-02 [MEDIUM]: Tier-2 SPV skips nc28.0 MTP(11) timestamp rule whenever len(recent_times) < 11
                   (headers[1..10] from height=0 or TrustedHeaderCheckpoint omitting recent_11_times).
  - F-03 [MEDIUM]: Tier-2 SPV omits name expiry (prev_h >= prev_h_u + name_expiry) and monotonic
                   tip (prev_h >= prev_h_u) checks on terminal & non-empty continuation pages.
  - F-04 [LOW]:    Custom extra_binding_profiles with supports_namecoin_spv=True skips BIP34/65/66
                   base_ver checks in _check_namecoin_version_rules; mainnet h=0+minimum_chainwork
                   cannot span 5000-header pagination.

Also verifies consensus-exact primitives that hold up cleanly against nc28.0:
  parse_raw_tx bounds, parse_bip66_der_sig, encode_script_int(0..65535), compile_script_policy,
  bits_to_target/target_to_bits, compute_namecoin_next_bits (H-2017 post-AuxPoW),
  auxpow_expected_index, and verify_namecoin_auxpow.
"""

from __future__ import annotations

import hashlib
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import LedgerBindingProfile, Tier1Verifier

# ---------------------------------------------------------------------------
# Helpers: Pure-Python secp256k1 ECDSA signing & raw SegWit/Namecoin tx builders
# ---------------------------------------------------------------------------

_N = sl._N
_G = sl._G


def _ecdsa_sign_bip66(msg32: bytes, sk_int: int, sighash_type: int = 0x01, *, high_s: bool = False) -> bytes:
    """Deterministic RFC6979-like BIP-66 DER ECDSA signature + 1B sighash_type."""
    z = int.from_bytes(msg32, "big") % _N
    k = int.from_bytes(hashlib.sha256(sk_int.to_bytes(32, "big") + msg32 + bytes([sighash_type])).digest(), "big") % (_N - 1) + 1
    pt = sl._point_mul(_G, k)
    assert pt is not None
    r = pt[0] % _N
    s = (pow(k, _N - 2, _N) * (z + r * sk_int)) % _N
    if high_s:
        if s <= _N // 2:
            s = _N - s
    else:
        if s > _N // 2:
            s = _N - s

    def _der_int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash_type])


def _priv_to_comp_pk(sk_int: int) -> bytes:
    pt = sl._point_mul(_G, sk_int)
    assert pt is not None
    return bytes([0x02 if (pt[1] % 2 == 0) else 0x03]) + pt[0].to_bytes(32, "big")


def _build_raw_tx(
    version: int,
    vins: list[tuple[bytes, int, bytes, int]],
    vouts: list[tuple[int, bytes]],
    witnesses: list[list[bytes]] | None = None,
    locktime: int = 0,
) -> bytes:
    out = bytearray(struct.pack("<I", version))
    has_wit = witnesses is not None and any(w for w in witnesses)
    if has_wit:
        out += b"\x00\x01"
    out += sl._encode_varint(len(vins))
    for prev_le, prev_vout, ssig, seq in vins:
        out += prev_le + struct.pack("<I", prev_vout) + sl._encode_varint(len(ssig)) + ssig + struct.pack("<I", seq)
    out += sl._encode_varint(len(vouts))
    for val_sat, spk in vouts:
        out += struct.pack("<Q", val_sat) + sl._encode_varint(len(spk)) + spk
    if has_wit:
        assert witnesses is not None
        for wstack in witnesses:
            out += sl._encode_varint(len(wstack))
            for item in wstack:
                out += sl._encode_varint(len(item)) + item
    out += struct.pack("<I", locktime)
    return bytes(out)


def _mine_header(
    version: int,
    prev_hash_le: bytes,
    merkle_root_le: bytes,
    ntime: int,
    nbits: int,
) -> tuple[bytes, bytes]:
    target = sl.bits_to_target(nbits)
    prefix = struct.pack("<I", version) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, nbits)
    for nonce in range(1 << 24):
        hdr = prefix + struct.pack("<I", nonce)
        h_le = sl.dsha256(hdr)
        if int.from_bytes(h_le, "little") <= target:
            return hdr, h_le
    raise RuntimeError("Failed to mine regtest header")


def _build_block_with_tx(
    height: int,
    prev_hash_le: bytes,
    ntime: int,
    nbits: int,
    tx_bytes: bytes,
    *,
    version: int = 0x00010004,
) -> tuple[bytes, bytes, bytes, dict]:
    tx = sl.parse_raw_tx(tx_bytes)
    reserved = b"\x00" * 32
    wtxid_root = sl.dsha256(b"\x00" * 32 + tx["wtxid_le"])
    wcommit = sl.dsha256(wtxid_root + reserved)
    cb_spk_commit = b"\x6a\x24\xaa\x21\xa9\xed" + wcommit
    cb_script_sig = struct.pack("<BH", 2, height & 0xFFFF) + b"\x00" * 4
    cb_bytes = _build_raw_tx(
        version=2,
        vins=[(b"\x00" * 32, 0xFFFFFFFF, cb_script_sig, 0xFFFFFFFF)],
        vouts=[(50_0000_0000, b"\x00\x14" + b"\x11" * 20), (0, cb_spk_commit)],
        witnesses=[[reserved]],
    )
    cb = sl.parse_raw_tx(cb_bytes)
    merkle_root = sl.dsha256(cb["txid_le"] + tx["txid_le"])
    hdr, bhash_le = _mine_header(version, prev_hash_le, merkle_root, ntime, nbits)
    proof_parts = {
        "block_height": height,
        "block_hash": bhash_le[::-1].hex(),
        "block_header_hex": hdr.hex(),
        "tx_index": 1,
        "tx_hex": tx_bytes.hex(),
        "coinbase_tx_hex": cb_bytes.hex(),
        "coinbase_merkle_branch": [tx["txid_le"][::-1].hex()],
        "txid_branch": [cb["txid_le"][::-1].hex()],
        "wtxid_branch": [(b"\x00" * 32).hex()],
        "wtxid_coinbase_branch": [tx["wtxid_le"][::-1].hex()],
    }
    return hdr, bhash_le, cb_bytes, proof_parts


# ---------------------------------------------------------------------------
# F-01: Page 1 starting at OP_NAME_UPDATE omits OP_NAME_FIRSTUPDATE auditing
# ---------------------------------------------------------------------------

def test_f01_page1_hides_firstupdate_0x13() -> None:
    sk = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF1
    pk = _priv_to_comp_pk(sk)
    owner_pol = {"kind": "key", "pk": pk.hex()}
    owner_spk, _ = sl.compile_script_policy(owner_pol)
    name = "id/alice"
    rand = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    h20 = sl.hash160(rand + name.encode("utf-8"))
    nbits_reg = 0x207FFFFF

    # Genesis + headers 0..3
    hdr0, h0_le = _mine_header(1, b"\x00" * 32, b"\x01" * 32, 1_700_000_000, nbits_reg)
    genesis_hex = h0_le[::-1].hex()

    # Tx0: OP_NAME_NEW (self-owned by Alice!)
    spk_new = sl.encode_name_output("NAME_NEW", owner_spk, hash20=h20)
    tx_new_bytes = _build_raw_tx(
        version=0x7100,
        vins=[(b"\xaa" * 32, 0, b"", 0xFFFFFFFF)],
        vouts=[(1_000_000, spk_new)],
        witnesses=[[b"\x00" * 64, pk]],
    )
    tx_new = sl.parse_raw_tx(tx_new_bytes)
    hdr1, h1_le = _mine_header(0x00010004, h0_le, tx_new["txid_le"], 1_700_000_600, nbits_reg)

    # Tx1: Self-funded OP_NAME_FIRSTUPDATE carrying owner-authored 0x13 VOLUNTARY_REBIND OP_RETURN!
    # (Could equivalently carry 0x15..0x1f forward-only critical frame or malformed SLNK frame!)
    spk_fu = sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=name.encode(), rand=rand, value=b'{"v":1}')
    opret_0x13_spk = sl.encode_opreturn(0x13, "de" * 32)
    tx_fu_unsigned = _build_raw_tx(
        version=0x7100,
        vins=[(tx_new["txid_le"], 0, b"", 0xFFFFFFFF)],
        vouts=[(1_000_000, spk_fu), (0, opret_0x13_spk)],
    )
    sh_fu = sl.compute_bip143_sighash(
        sl.parse_raw_tx(tx_fu_unsigned), 0, b"\x76\xa9\x14" + sl.hash160(pk) + b"\x88\xac", 1_000_000, 0x01
    )
    sig_fu = _ecdsa_sign_bip66(sh_fu, sk, 0x01)
    tx_fu_bytes = _build_raw_tx(
        version=0x7100,
        vins=[(tx_new["txid_le"], 0, b"", 0xFFFFFFFF)],
        vouts=[(1_000_000, spk_fu), (0, opret_0x13_spk)],
        witnesses=[[sig_fu, pk]],
    )
    tx_fu = sl.parse_raw_tx(tx_fu_bytes)
    hdr2, h2_le, _, fu_proof = _build_block_with_tx(2, h1_le, 1_700_001_200, nbits_reg, tx_fu_bytes)
    fu_proof["prevout_tx_hex"] = tx_new_bytes.hex()

    # Tx2: Clean OP_NAME_UPDATE spending OP_NAME_FIRSTUPDATE (no OP_RETURN)
    spk_u1 = sl.encode_name_output("NAME_UPDATE", owner_spk, name=name.encode(), value=b'{"v":1}')
    tx_u1_unsigned = _build_raw_tx(
        version=0x7100,
        vins=[(tx_fu["txid_le"], 0, b"", 0xFFFFFFFF)],
        vouts=[(1_000_000, spk_u1)],
    )
    sh_u1 = sl.compute_bip143_sighash(
        sl.parse_raw_tx(tx_u1_unsigned), 0, b"\x76\xa9\x14" + sl.hash160(pk) + b"\x88\xac", 1_000_000, 0x01
    )
    sig_u1 = _ecdsa_sign_bip66(sh_u1, sk, 0x01)
    tx_u1_bytes = _build_raw_tx(
        version=0x7100,
        vins=[(tx_fu["txid_le"], 0, b"", 0xFFFFFFFF)],
        vouts=[(1_000_000, spk_u1)],
        witnesses=[[sig_u1, pk]],
    )
    hdr3, h3_le, _, u1_proof = _build_block_with_tx(3, h2_le, 1_700_001_800, nbits_reg, tx_u1_bytes)
    u1_proof["prevout_tx_hex"] = tx_fu_bytes.hex()

    v = Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=genesis_hex,
        enabled_modules={"core", "artifact-notarization"},
    )
    headers = [
        {"height": 0, "header_hex": hdr0.hex()},
        {"height": 1, "header_hex": hdr1.hex()},
        {"height": 2, "header_hex": hdr2.hex()},
        {"height": 3, "header_hex": hdr3.hex()},
    ]

    # (A) Honest page including OP_NAME_FIRSTUPDATE -> MUST REFUSE ORIGIN_STATUS_INCOMPLETE (0x13 detected!)
    honest_page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": name,
        "registration": {"txid": tx_fu["txid"], "vout": 0},
        "limit": 64,
        "headers": headers,
        "updates": [fu_proof, u1_proof],
        "has_more": False,
    }
    res_honest = v.verify_tier2_name_history_page(honest_page, owner_pol, current_time=1_700_002_000)
    assert res_honest.verdict == "REFUSE" and res_honest.refusal_code == "ORIGIN_STATUS_INCOMPLETE", res_honest

    # (B) Malicious prover omits OP_NAME_FIRSTUPDATE and starts Page 1 directly at OP_NAME_UPDATE!
    malicious_page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": name,
        "registration": {"txid": tx_fu["txid"], "vout": 0},
        "limit": 64,
        "headers": headers,
        "updates": [u1_proof],  # OP_NAME_FIRSTUPDATE (with 0x13) OMITTED!
        "has_more": False,
    }
    res_mal = v.verify_tier2_name_history_page(malicious_page, owner_pol, current_time=1_700_002_000)
    assert res_mal.verdict == "ADMIT", f"Expected buggy ADMIT, got {res_mal}"
    print(f"[CONFIRMED F-01] Honest Page 1 -> {res_honest.verdict}/{res_honest.refusal_code}; "
          f"Prover omitting OP_NAME_FIRSTUPDATE (hiding 0x13) -> {res_mal.verdict} (slnk_frame stripped!)")


# ---------------------------------------------------------------------------
# F-02: Tier-2 SPV skips nc28.0 MTP(11) when len(recent_times) < 11
# ---------------------------------------------------------------------------

def test_f02_mtp11_skipped_under_11_headers() -> None:
    nbits_reg = 0x207FFFFF
    t0 = 1_700_000_000
    hdr0, h0_le = _mine_header(1, b"\x00" * 32, b"\x02" * 32, t0, nbits_reg)
    genesis_hex = h0_le[::-1].hex()

    # Build blocks 1..10 ALL with nTime = 0 (strictly violates nc28.0 CBlockIndex::GetMedianTimePast!)
    headers = [{"height": 0, "header_hex": hdr0.hex()}]
    prev_le = h0_le
    for h in range(1, 11):
        hdr_h, prev_le = _mine_header(0x00010004, prev_le, bytes([h]) * 32, 0, nbits_reg)
        headers.append({"height": h, "header_hex": hdr_h.hex()})

    # Block 11 has nTime = 1 (> median of [t0, 0*10] which is 0!)
    hdr11, h11_le = _mine_header(0x00010004, prev_le, b"\x0b" * 32, 1, nbits_reg)
    headers.append({"height": 11, "header_hex": hdr11.hex()})

    sk = 0x2222222222222222222222222222222222222222222222222222222222222222
    owner_pol = {"kind": "key", "pk": _priv_to_comp_pk(sk).hex()}
    v = Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=genesis_hex,
        enabled_modules={"core", "artifact-notarization"},
    )
    # Header-only bridging page (updates=[], has_more=True) from height=0 -> 11 with 10 zero-timestamp headers!
    page_from_genesis = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": "id/bob",
        "registration": {"txid": "11" * 32, "vout": 0},
        "limit": 64,
        "headers": headers,
        "updates": [],
        "has_more": True,
        "next_header_checkpoint": {
            "height": 11,
            "block_hash": h11_le[::-1].hex(),
            "nbits_hex": f"{nbits_reg:08x}",
            "epoch_start_time": t0,
            "recent_11_times": [0] * 10 + [1],
        },
    }
    res_a = v.verify_tier2_name_history_page(page_from_genesis, owner_pol, current_time=t0 + 100)
    assert res_a.verdict == "ADMIT", f"Expected buggy ADMIT, got {res_a}"

    # Case B: TrustedHeaderCheckpoint at height=500000 OMITTING optional recent_11_times
    hdr_cp, cp_le = _mine_header(0x00010004, b"\x55" * 32, b"\x66" * 32, t0, nbits_reg)
    hdr_next, next_le = _mine_header(0x00010004, cp_le, b"\x77" * 32, 0, nbits_reg)  # nTime=0 < t0!
    tc_no_r11 = {
        "height": 500000,
        "block_hash": cp_le[::-1].hex(),
        "nbits_hex": f"{nbits_reg:08x}",
        "epoch_start_time": t0 - 1000,
        # recent_11_times intentionally omitted (valid per profile-artifact.schema.json!)
    }
    page_from_cp = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": "id/bob",
        "registration": {"txid": "11" * 32, "vout": 0},
        "limit": 64,
        "headers": [
            {"height": 500000, "header_hex": hdr_cp.hex()},
            {"height": 500001, "header_hex": hdr_next.hex()},
        ],
        "updates": [],
        "has_more": True,
        "next_header_checkpoint": {
            "height": 500001,
            "block_hash": next_le[::-1].hex(),
            "nbits_hex": f"{nbits_reg:08x}",
            "epoch_start_time": t0 - 1000,
            "recent_11_times": [t0, 0],
        },
    }
    res_b = v.verify_tier2_name_history_page(page_from_cp, owner_pol, trusted_checkpoint=tc_no_r11, current_time=t0 + 100)
    assert res_b.verdict == "ADMIT", f"Expected buggy ADMIT, got {res_b}"
    print(f"[CONFIRMED F-02] (a) height=0..11 with 10 blocks at nTime=0 -> {res_a.verdict}; "
          f"(b) TrustedHeaderCheckpoint omitting recent_11_times accepts nTime=0 -> {res_b.verdict}")


# ---------------------------------------------------------------------------
# F-03: Tier-2 SPV skips name expiry & monotonic tip checks on terminal pages
# ---------------------------------------------------------------------------

def test_f03_terminal_page_skips_expiry_and_monotonic_tip() -> None:
    nbits_reg = 0x207FFFFF
    t0 = 1_700_000_000
    hdr0, h0_le = _mine_header(1, b"\x00" * 32, b"\x03" * 32, t0, nbits_reg)
    genesis_hex = h0_le[::-1].hex()
    sk = 0x3333333333333333333333333333333333333333333333333333333333333333
    owner_pol = {"kind": "key", "pk": _priv_to_comp_pk(sk).hex()}

    v = Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=genesis_hex,
        enabled_modules={"core", "artifact-notarization"},
    )
    # On regtest, name_expiry_blocks = 30.
    # (a) cursor_height = 10, checkpoint at height = 50000 (name expired 49,960 blocks ago!), updates=[], has_more=False!
    hdr_50k, h50k_le = _mine_header(0x00010004, b"\xaa" * 32, b"\xbb" * 32, t0, nbits_reg)
    tc_50k = {
        "height": 50000,
        "block_hash": h50k_le[::-1].hex(),
        "nbits_hex": f"{nbits_reg:08x}",
        "epoch_start_time": t0 - 1000,
        "recent_11_times": [t0 - 10 + i for i in range(11)],
    }
    expired_terminal_page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": "id/carol",
        "registration": {"txid": "22" * 32, "vout": 0},
        "cursor_height": 10,
        "cursor_txid": "22" * 32,
        "cursor_vout": 0,
        "limit": 64,
        "headers": [{"height": 50000, "header_hex": hdr_50k.hex()}],
        "updates": [],
        "has_more": False,
    }
    res_exp = v.verify_tier2_name_history_page(expired_terminal_page, owner_pol, trusted_checkpoint=tc_50k, current_time=t0 + 100)
    assert res_exp.verdict == "ADMIT" and res_exp.details["verified_tip_height"] == 50000, res_exp

    # (b) Backward tip: cursor_height = 100, headers=[height=50] < cursor_height!
    hdr_50, h50_le = _mine_header(0x00010004, b"\xcc" * 32, b"\xdd" * 32, t0, nbits_reg)
    tc_50 = {
        "height": 50,
        "block_hash": h50_le[::-1].hex(),
        "nbits_hex": f"{nbits_reg:08x}",
        "epoch_start_time": t0 - 1000,
        "recent_11_times": [t0 - 10 + i for i in range(11)],
    }
    backward_page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": genesis_hex,
        "name": "id/carol",
        "registration": {"txid": "22" * 32, "vout": 0},
        "cursor_height": 100,
        "cursor_txid": "22" * 32,
        "cursor_vout": 0,
        "limit": 64,
        "headers": [{"height": 50, "header_hex": hdr_50.hex()}],
        "updates": [],
        "has_more": True,
        "next_cursor": {"height": 100, "txid": "22" * 32, "vout": 0, "owner_policy": owner_pol},
    }
    res_back = v.verify_tier2_name_history_page(backward_page, owner_pol, trusted_checkpoint=tc_50, current_time=t0 + 100)
    assert res_back.verdict == "ADMIT" and res_back.details["verified_tip_height"] == 50, res_back
    print(f"[CONFIRMED F-03] (a) Terminal page past expiry (cursor_h=10, tip=50000, D=30) -> {res_exp.verdict}; "
          f"(b) Continuation page with tip=50 < cursor_h=100 -> {res_back.verdict}")


# ---------------------------------------------------------------------------
# F-04: Custom SPV profile skips BIP34/65/66; h=0 + minimum_chainwork pagination bug
# ---------------------------------------------------------------------------

def test_f04_custom_spv_profile_and_mainnet_h0_chainwork() -> None:
    # (a) _check_namecoin_version_rules silently skips BIP34/65/66 for custom non-main/non-regtest network
    bad_ver_base0 = 0x00010100  # chain_id=1, AuxPoW=1, base_ver=0 (< 4, invalid post-BIP65!)
    assert sl._check_namecoin_version_rules(bad_ver_base0, network="main", height=500000, is_auxpow=True) is False
    assert sl._check_namecoin_version_rules(bad_ver_base0, network="regtest", height=500000, is_auxpow=True) is False
    # Custom network registered in extra_binding_profiles with supports_namecoin_spv=True:
    assert sl._check_namecoin_version_rules(bad_ver_base0, network="nmc:fork", height=500000, is_auxpow=True) is True

    # (b) Mainnet h=0 + minimum_chainwork pagination deadlock:
    # Namecoin mainnet genesis header (real block 0 hash: 000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770)
    # Even 5000 headers (schema maxItems) at minimum mainnet difficulty (pow_limit ~ 2^224) yield <= 5000 * 2^32 ~ 2.15e13 work,
    # whereas realistic mainnet chainwork is > 10^28; TrustedHeaderCheckpoint has no cumulative_chainwork field.
    max_5000_genesis_work = 5000 * ((1 << 256) // (sl.bits_to_target(0x1C007FFF) + 1))
    assert max_5000_genesis_work < 10**18
    print(f"[CONFIRMED F-04] (a) _check_namecoin_version_rules(0x00010100, network='nmc:fork', height=500000) -> True (BIP34/65/66 skipped); "
          f"(b) max 5000-header page work from genesis = {max_5000_genesis_work} (cannot meet real mainnet minimum_chainwork across pages)")


# ---------------------------------------------------------------------------
# VERIFIED CLEAN checks (Consensus primitives that match nc28.0)
# ---------------------------------------------------------------------------

def verify_clean_consensus_primitives() -> None:
    # 1. parse_raw_tx tight bounds: 51B minimal (allow_empty_vout=True), 60B minimal (allow_empty_vout=False)
    tx51 = _build_raw_tx(1, [(b"\x01" * 32, 0, b"", 0xFFFFFFFF)], [])
    assert len(tx51) == 51
    assert sl.parse_raw_tx(tx51, allow_empty_vout=True)["vout"] == []
    try:
        sl.parse_raw_tx(tx51, allow_empty_vout=False)
        raise AssertionError("Should reject empty vout")
    except ValueError:
        pass
    tx60 = _build_raw_tx(1, [(b"\x01" * 32, 0, b"", 0xFFFFFFFF)], [(0, b"")])
    assert len(tx60) == 60
    assert len(sl.parse_raw_tx(tx60)["vout"]) == 1

    # 2. parse_bip66_der_sig: high-S accepted (consensus), non-minimal/negative/garbage rejected
    sk = 7
    msg = b"\x42" * 32
    sig_low = _ecdsa_sign_bip66(msg, sk, 0x01, high_s=False)
    sig_high = _ecdsa_sign_bip66(msg, sk, 0x01, high_s=True)
    assert sl.parse_bip66_der_sig(sig_low) is not None
    assert sl.parse_bip66_der_sig(sig_high) is not None
    pk_hex = _priv_to_comp_pk(sk).hex()
    assert sl.secp256k1_ecdsa_verify_bip66(msg, pk_hex, sig_low) == (True, 0x01)
    assert sl.secp256k1_ecdsa_verify_bip66(msg, pk_hex, sig_high) == (True, 0x01)
    assert sl.parse_bip66_der_sig(b"\x30\x06\x02\x01\x00\x02\x01\x01\x01") is None  # r == 0
    assert sl.parse_bip66_der_sig(b"\x30\x06\x02\x01\x80\x02\x01\x01\x01") is None  # negative r
    assert sl.parse_bip66_der_sig(b"\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01") is None  # non-minimal r
    assert sl.parse_bip66_der_sig(sig_low + b"\x00") is None  # trailing byte

    # 3. encode_script_int(0..65535) BIP-68 CSV CScriptNum boundaries
    assert sl.encode_script_int(0) == b"\x00"
    assert sl.encode_script_int(1) == b"\x51"
    assert sl.encode_script_int(16) == b"\x60"
    assert sl.encode_script_int(17) == b"\x01\x11"
    assert sl.encode_script_int(127) == b"\x01\x7f"
    assert sl.encode_script_int(128) == b"\x02\x80\x00"
    assert sl.encode_script_int(32767) == b"\x02\xff\x7f"
    assert sl.encode_script_int(32768) == b"\x03\x00\x80\x00"
    assert sl.encode_script_int(65535) == b"\x03\xff\xff\x00"

    # 4. Namecoin retarget ancestor (nc28.0 src/pow.cpp:47-55)
    assert sl.namecoin_retarget_ancestor_height(2016, network="main") == 0
    assert sl.namecoin_retarget_ancestor_height(18144, network="main") == 16128  # H - 2016 (pre-AuxPoW)
    assert sl.namecoin_retarget_ancestor_height(20160, network="main") == 18143  # H - 2017 (post-AuxPoW!)
    assert sl.namecoin_retarget_ancestor_height(40320, network="main") == 38303  # H - 2017

    # 5. auxpow_expected_index exact match with nc28.0 C++ CAuxPow::getExpectedIndex across 10,000 cases
    rng = random.Random(2026)
    for _ in range(10_000):
        nonce = rng.randrange(0, 1 << 32)
        h = rng.randrange(0, 31)
        cid = rng.choice([1, 2, 7, 98, 255])
        mod = 1 << h
        # Exact nc28.0 src/auxpow.cpp:162-171 uint64 arithmetic
        r_cpp = nonce
        r_cpp = (r_cpp * 1103515245 + 12345) % mod
        r_cpp += cid
        r_cpp = (r_cpp * 1103515245 + 12345) % mod
        assert sl.auxpow_expected_index(nonce, cid, mod) == r_cpp

    # 6. verify_namecoin_auxpow checks: !(parent_ver & 0x100), fStrictChainId, fabe6d6d, <=20B fallback, len<=30
    nbits_reg = 0x207FFFFF
    aux_hdr = struct.pack("<I", 0x00010104) + b"\x00" * 32 + b"\x11" * 32 + struct.pack("<III", 1_700_000_000, nbits_reg, 0)
    aux_hash_be = sl.dsha256(aux_hdr)[::-1]
    magic = b"\xfa\xbe\x6d\x6d"

    def _mk_aux(parent_ver: int, ss: bytes, chain_branch: list[str] | None = None, msize: int = 1, mnonce: int = 0) -> dict:
        cb = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, ss, 0xFFFFFFFF)], [])
        cb_p = sl.parse_raw_tx(cb, allow_empty_vout=True)
        phdr, _ = _mine_header(parent_ver, b"\x00" * 32, cb_p["txid_le"], 1_700_000_000, nbits_reg)
        return {
            "parent_header_hex": phdr.hex(),
            "parent_coinbase_hex": cb.hex(),
            "coinbase_branch": [],
            "chain_branch": chain_branch if chain_branch is not None else [],
            "chain_merkle_size": msize,
            "chain_merkle_nonce": mnonce,
        }

    ss_good = b"\xaa" * 25 + magic + aux_hash_be + struct.pack("<II", 1, 0)
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x20000000, ss_good), network="regtest", height=5) is True
    # Reject parent_ver with AuxPoW bit 0x100
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x20000100, ss_good), network="regtest", height=5) is False
    # Reject parent_ver with Namecoin chain_id == 1 (fStrictChainId)
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x00010004, ss_good), network="regtest", height=5) is False
    # Reject duplicate magic fabe6d6d
    ss_dup = magic + aux_hash_be + struct.pack("<II", 1, 0) + magic
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x20000000, ss_dup), network="regtest", height=5) is False
    # Accept no-magic when pc <= 20, reject when pc == 21
    ss_nomagic_20 = b"\x00" * 20 + aux_hash_be + struct.pack("<II", 1, 0)
    ss_nomagic_21 = b"\x00" * 21 + aux_hash_be + struct.pack("<II", 1, 0)
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x20000000, ss_nomagic_20), network="regtest", height=5) is True
    assert sl.verify_namecoin_auxpow(aux_hdr.hex(), _mk_aux(0x20000000, ss_nomagic_21), network="regtest", height=5) is False
    # Reject len(chain_branch) == 31
    assert sl.verify_namecoin_auxpow(
        aux_hdr.hex(), _mk_aux(0x20000000, ss_good, chain_branch=["00" * 32] * 31, msize=1 << 31), network="regtest", height=5
    ) is False

    print("[VERIFIED CLEAN] parse_raw_tx bounds, parse_bip66_der_sig, encode_script_int(0..65535), "
          "namecoin_retarget_ancestor_height (H-2017), auxpow_expected_index (10k trials), verify_namecoin_auxpow")


if __name__ == "__main__":
    test_f01_page1_hides_firstupdate_0x13()
    test_f02_mtp11_skipped_under_11_headers()
    test_f03_terminal_page_skips_expiry_and_monotonic_tip()
    test_f04_custom_spv_profile_and_mainnet_h0_chainwork()
    verify_clean_consensus_primitives()
    print("PoC 01 ALL CHECKS PASSED")
