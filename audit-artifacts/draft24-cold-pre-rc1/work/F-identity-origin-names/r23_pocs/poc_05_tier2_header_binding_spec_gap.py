#!/usr/bin/env python3
"""
PoC for F-05 (H2-02, Class II BLOCKER):
Tier-2 updates[i].block_header_hex binding is completely omitted from normative
prose in spec/ and profiles/PROFILE-artifact-v1.md.

Demonstrates:
  (a) `block_header_hex` appears 0 times in `spec/` and `profiles/PROFILE-artifact-v1.md`
      (while required by `schemas/profile-artifact.schema.json` and checked in `tools/`).
  (b) A clean-room verifier following `profiles/PROFILE-artifact-v1.md:69,76` literally
      (verifying `headers[]` PoW/MTP/retarget, checking `updates[i].block_hash == headers[H].block_hash`,
      and checking coinbase/txid/wtxid Merkle branches against `updates[i].block_header_hex`'s
      `hashMerkleRoot` without verifying `SHA256d(updates[i].block_header_hex) == updates[i].block_hash`)
      ADMITS an arbitrary zero-PoW forged Tier-2 name update that was NEVER mined into any block!
  (c) Reference `tools/` defends via `seallink_ref.py:4410` (`verify_segwit_name_update_proof`)
      and `seallink_ref.py:4720` (`verify_legacy_firstupdate_proof`), returning `TICKET_PROOF_INVALID`.
  (d) Negative controls: valid `block_header_hex` (both SegWit and LegacyFirstUpdateProof)
      returns `ADMIT` in both reference `tools/` and the clean-room literal verifier.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS_RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def der_u(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_ecdsa_der(z32: bytes, sk_b: bytes, sht: int = 0x01) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"poc05-ecdsa:" + sk_b + z32 + bytes([sht])), "big") % (sl._N - 1) + 1
    r_pt = sl._point_mul(sl._G, k_i)
    rv = r_pt[0] % sl._N
    sv_i = (pow(k_i, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + rv * d_i)) % sl._N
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


def mine_rt_hdr(prev_hash_le: bytes, mr_le: bytes, ntime: int, ver: int = 0x00010004, nbits: int = 0x207FFFFF) -> bytes:
    target = sl.bits_to_target(nbits)
    for nonce in range(100000):
        hdr = struct.pack("<I", ver) + prev_hash_le + mr_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("failed to mine regtest header")


def merkle_tree_and_branches(leaves_le: list[bytes]) -> tuple[bytes, list[list[str]]]:
    lvls = [list(leaves_le)]
    while len(lvls[-1]) > 1:
        cur = lvls[-1]
        if len(cur) % 2 == 1:
            cur = cur + [cur[-1]]
        lvls.append([sl.dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    root = lvls[-1][0]
    branches: list[list[str]] = []
    for idx in range(len(leaves_le)):
        br: list[str] = []
        pos = idx
        for lvl in lvls[:-1]:
            row = lvl + ([lvl[-1]] if len(lvl) % 2 == 1 else [])
            br.append(row[pos ^ 1][::-1].hex())
            pos >>= 1
        branches.append(br)
    return root, branches


def make_block_with_txs(prev_hash_le: bytes, ntime: int, height: int, txs_parsed: list[dict], *, mine: bool = True) -> dict:
    w_res = b"\x00" * 32
    w_leaves = [b"\x00" * 32] + [t["wtxid_le"] for t in txs_parsed]
    w_root, w_branches = merkle_tree_and_branches(w_leaves)
    w_comm = sl.dsha256(w_root + w_res)
    wc_spk = b"\x6a\x24\xaa\x21\xa9\xed" + w_comm
    cb_raw = build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02" + struct.pack("<H", height), 0xFFFFFFFF, [w_res])],
        [(5000, wc_spk)],
    )
    cb_t = sl.parse_raw_tx(cb_raw)
    t_leaves = [cb_t["txid_le"]] + [t["txid_le"] for t in txs_parsed]
    t_root, t_branches = merkle_tree_and_branches(t_leaves)
    if mine:
        hdr = mine_rt_hdr(prev_hash_le, t_root, ntime)
    else:
        # Zero-PoW dummy 80-byte header with arbitrary prev_hash & forged hashMerkleRoot!
        # Even at mainnet difficulty (nbits=0x1703a30c), this requires ZERO hashing work.
        hdr = struct.pack("<I", 0x00010004) + (b"\xde" * 32) + t_root + struct.pack("<III", ntime, 0x1703A30C, 0)
    bhash_le = sl.dsha256(hdr)
    return {
        "height": height,
        "header": hdr,
        "header_hex": hdr.hex(),
        "block_hash_le": bhash_le,
        "block_hash": bhash_le[::-1].hex(),
        "merkle_root_le": t_root,
        "cb_raw": cb_raw,
        "cb_branch": t_branches[0],
        "w_cb_branch": w_branches[0],
        "txid_branches": t_branches,
        "wtxid_branches": w_branches,
    }


def make_segwit_proof(blk: dict, tx_idx: int, tx_raw: bytes, prev_tx_raw: bytes) -> dict:
    return {
        "block_height": blk["height"],
        "block_hash": blk["block_hash"],
        "block_header_hex": blk["header_hex"],
        "tx_index": tx_idx,
        "tx_hex": tx_raw.hex(),
        "prevout_tx_hex": prev_tx_raw.hex(),
        "coinbase_tx_hex": blk["cb_raw"].hex(),
        "coinbase_merkle_branch": blk["cb_branch"],
        "txid_branch": blk["txid_branches"][tx_idx],
        "wtxid_branch": blk["wtxid_branches"][tx_idx],
        "wtxid_coinbase_branch": blk["w_cb_branch"],
    }


def cleanroom_literal_verify_page(page: dict, expected_owner_policy: dict, trusted_checkpoint: dict, current_time: int) -> tuple[str, str | None]:
    """
    Clean-room verifier faithfully following `profiles/PROFILE-artifact-v1.md:54-84`:
      - Validates `headers[]` chain continuity, PoW, MTP, and retarget (line 54-56)
      - Validates `updates[i].block_hash == headers[H].block_hash` (line 69)
      - Validates Steps 1-7 (`SegWitNameUpdateProof`) using `merkle_root = block_header_hex[36:68]` (line 76)
      - OMITS `SHA256d(updates[i].block_header_hex) == updates[i].block_hash` because
        `block_header_hex` is NEVER mentioned anywhere in `spec/` or `profiles/PROFILE-artifact-v1.md`!
    """
    headers_by_h: dict[int, bytes] = {}
    hashes_by_h: dict[int, str] = {}
    prev_h = None
    prev_hash_le = None
    recent_times = list(trusted_checkpoint["recent_11_times"][:-1])
    for idx, hp in enumerate(page["headers"]):
        h = hp["height"]
        hdr = bytes.fromhex(hp["header_hex"])
        assert len(hdr) == 80
        bhash_le = sl.dsha256(hdr)
        bhash = bhash_le[::-1].hex()
        ntime = struct.unpack("<I", hdr[68:72])[0]
        nbits = struct.unpack("<I", hdr[72:76])[0]
        if idx == 0:
            if h != trusted_checkpoint["height"] or bhash != trusted_checkpoint["block_hash"]:
                return "REFUSE", "TICKET_PROOF_INVALID"
        else:
            if h != prev_h + 1 or hdr[4:36] != prev_hash_le:
                return "REFUSE", "TICKET_PROOF_INVALID"
            if int.from_bytes(bhash_le, "little") > sl.bits_to_target(nbits):
                return "REFUSE", "TICKET_PROOF_INVALID"
            win = sorted(recent_times[-11:])
            if ntime <= win[len(win) // 2] or ntime > current_time + 7200:
                return "REFUSE", "TICKET_PROOF_INVALID"
        recent_times.append(ntime)
        headers_by_h[h] = hdr
        hashes_by_h[h] = bhash
        prev_h = h
        prev_hash_le = bhash_le

    exp_spk, _ = sl.compile_script_policy(expected_owner_policy)
    for upd in page["updates"]:
        # Literal PROFILE-artifact-v1.md:69 check:
        if hashes_by_h.get(upd["block_height"]) != upd["block_hash"]:
            return "REFUSE", "TICKET_PROOF_INVALID"
        # Literal PROFILE-artifact-v1.md:76 check — reads hashMerkleRoot from block_header_hex
        # WITHOUT checking SHA256d(block_header_hex) == upd["block_hash"]!
        upd_hdr = bytes.fromhex(upd["block_header_hex"])
        mr_le = upd_hdr[36:68]
        tx = sl.parse_raw_tx(bytes.fromhex(upd["tx_hex"]))
        prev_tx = sl.parse_raw_tx(bytes.fromhex(upd["prevout_tx_hex"]))
        cb_tx = sl.parse_raw_tx(bytes.fromhex(upd["coinbase_tx_hex"]))
        if tx["version"] != 0x7100 or not tx["has_witness"]:
            return "REFUSE", "TICKET_PROOF_INVALID"
        if not sl.verify_btc_merkle_branch(cb_tx["txid_le"], 0, upd["coinbase_merkle_branch"], mr_le):
            return "REFUSE", "TICKET_PROOF_INVALID"
        if not sl.verify_btc_merkle_branch(tx["txid_le"], upd["tx_index"], upd["txid_branch"], mr_le):
            return "REFUSE", "TICKET_PROOF_INVALID"
        # Verify BIP-141 witness commitment & BIP-143 signature against prev_tx:
        w_comm = next((vo["script_pubkey"][6:38] for vo in reversed(cb_tx["vout"]) if vo["script_pubkey"][:6] == b"\x6a\x24\xaa\x21\xa9\xed"), None)
        if w_comm is None:
            return "REFUSE", "TICKET_PROOF_INVALID"
        cur_w = tx["wtxid_le"]
        idx_w = upd["tx_index"]
        for h_be in upd["wtxid_branch"]:
            sib = bytes.fromhex(h_be)[::-1]
            cur_w = sl.dsha256(sib + cur_w) if (idx_w & 1) else sl.dsha256(cur_w + sib)
            idx_w >>= 1
        if not sl.verify_btc_merkle_branch(b"\x00" * 32, 0, upd["wtxid_coinbase_branch"], cur_w):
            return "REFUSE", "TICKET_PROOF_INVALID"
        if sl.dsha256(cur_w + cb_tx["vin"][0]["witness"][0]) != w_comm:
            return "REFUSE", "TICKET_PROOF_INVALID"
        pn = sl.parse_name_output_raw(tx["vout"][0]["script_pubkey"])
        pp = sl.parse_name_output_raw(prev_tx["vout"][0]["script_pubkey"])
        if pn is None or pp is None or pn["trailing_script_pubkey"] != exp_spk.hex():
            return "REFUSE", "TICKET_PROOF_INVALID"
        if sl.hash160(pn["rand_bytes"] + pn["name_bytes"]).hex() != pp["hash20"]:
            return "REFUSE", "TICKET_PROOF_INVALID"
        wit = tx["vin"][0]["witness"]
        sc = b"\x76\xa9\x14" + sl.hash160(wit[1]) + b"\x88\xac"
        z = sl.compute_bip143_sighash(tx, 0, sc, prev_tx["vout"][0]["value_sat"], wit[0][-1])
        ok_sig, _ = sl.secp256k1_ecdsa_verify_bip66(z, expected_owner_policy["pk"], wit[0])
        if not ok_sig:
            return "REFUSE", "TICKET_PROOF_INVALID"
    return "ADMIT", None


def main() -> None:
    # (a) Static spec audit: block_header_hex appears 0 times in spec/ and profiles/PROFILE-artifact-v1.md
    spec_hits = []
    for p in sorted((REPO_ROOT / "spec").rglob("*.md")):
        txt = p.read_text(encoding="utf-8")
        if "block_header_hex" in txt:
            spec_hits.append(str(p.relative_to(REPO_ROOT)))
    profile_path = REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md"
    profile_txt = profile_path.read_text(encoding="utf-8")
    profile_hits = profile_txt.count("block_header_hex")
    schema_txt = (REPO_ROOT / "schemas" / "profile-artifact.schema.json").read_text(encoding="utf-8")
    schema_hits = schema_txt.count("block_header_hex")

    print(f"[a] spec/*.md occurrences of 'block_header_hex': {len(spec_hits)}")
    print(f"[a] profiles/PROFILE-artifact-v1.md occurrences of 'block_header_hex': {profile_hits}")
    print(f"[a] schemas/profile-artifact.schema.json occurrences of 'block_header_hex': {schema_hits}")
    assert len(spec_hits) == 0, f"Unexpected hits in spec/: {spec_hits}"
    assert profile_hits == 0, "Expected 0 occurrences of block_header_hex in PROFILE-artifact-v1.md"
    assert schema_hits >= 2, "Expected block_header_hex in schemas/profile-artifact.schema.json"

    # Build genuine mined regtest chain (h=10 checkpoint -> h=11 real mined block)
    sk_honest = sl.deterministic_privkey("poc05-honest-owner")
    pk_honest = sl.compressed_pubkey(sk_honest)
    pol_honest = {"kind": "key", "pk": pk_honest}
    spk_honest, _ = sl.compile_script_policy(pol_honest)

    sk_attacker = sl.deterministic_privkey("poc05-attacker")
    pk_attacker = sl.compressed_pubkey(sk_attacker)
    pol_attacker = {"kind": "key", "pk": pk_attacker}
    spk_attacker, _ = sl.compile_script_policy(pol_attacker)

    name_b = b"id/poc05target"
    rand_h = b"\x05" * 20
    t0 = 1750000000
    b10_hdr = mine_rt_hdr(b"\x00" * 32, b"\x11" * 32, t0)
    b10_hash_le = sl.dsha256(b10_hdr)
    tc10 = {
        "height": 10,
        "block_hash": b10_hash_le[::-1].hex(),
        "nbits_hex": "207fffff",
        "epoch_start_time": t0,
        "recent_11_times": [t0 - 10 + i for i in range(11)],
    }

    def make_signed_fu(sk_b: bytes, pk_h: str, spk_b: bytes, rand_b: bytes, val_b: bytes) -> tuple[bytes, bytes, dict]:
        nn_raw = build_raw_tx(
            0x7100,
            [(b"\xaa" * 32, 0, b"", 0xFFFFFFFF, [])],
            [(1000, sl.encode_name_output("NAME_NEW", spk_b, hash20=sl.hash160(rand_b + name_b)))],
        )
        tx_nn = sl.parse_raw_tx(nn_raw)
        fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_b, name=name_b, rand=rand_b, value=val_b)
        uns = sl.parse_raw_tx(build_raw_tx(0x7100, [(tx_nn["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, fu_spk)]))
        sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_h)) + b"\x88\xac"
        sig = sign_ecdsa_der(sl.compute_bip143_sighash(uns, 0, sc, 1000, 0x01), sk_b, sht=0x01)
        fu_raw = build_raw_tx(0x7100, [(tx_nn["txid_le"], 0, b"", 0xFFFFFFFF, [sig, bytes.fromhex(pk_h)])], [(1000, fu_spk)])
        return nn_raw, fu_raw, sl.parse_raw_tx(fu_raw)

    # Genuine mined SegWit block 11 containing honest FIRSTUPDATE
    nn_hon_raw, fu_hon_raw, tx_fu_hon = make_signed_fu(sk_honest, pk_honest, spk_honest, rand_h, b"")
    blk11_real = make_block_with_txs(b10_hash_le, t0 + 10, 11, [tx_fu_hon], mine=True)
    p_honest = make_segwit_proof(blk11_real, 1, fu_hon_raw, nn_hon_raw)

    # Attacker fabricates a NEVER-MINED forged SegWit FIRSTUPDATE in a zero-PoW dummy header!
    evil_cred_x = sl.xonly_pubkey(sl.deterministic_privkey("poc05-evil-cred"))
    nn_atk_raw, fu_atk_raw, tx_fu_atk = make_signed_fu(
        sk_attacker, pk_attacker, spk_attacker, b"\x99" * 20, sl.jcs_encode({"link": {"cred": evil_cred_x}})
    )
    blk11_dummy = make_block_with_txs(b10_hash_le, t0 + 10, 11, [tx_fu_atk], mine=False)
    assert blk11_dummy["block_hash"] != blk11_real["block_hash"], "dummy header hash must differ from real block 11"

    # Splice forged proof: keep block_hash == headers[11].block_hash (real PoW block 11),
    # but swap block_header_hex + Merkle proof to the zero-PoW dummy block!
    p_forged = make_segwit_proof(blk11_dummy, 1, fu_atk_raw, nn_atk_raw)
    p_forged["block_hash"] = blk11_real["block_hash"]  # Matches headers[11].block_hash!

    page_forged = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": GENESIS_RT,
        "name": "id/poc05target",
        "registration": {"txid": tx_fu_atk["txid"], "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_hdr.hex()},
            {"height": 11, "header_hex": blk11_real["header_hex"]},
        ],
        "updates": [p_forged],
    }

    # (b) Clean-room literal verifier following PROFILE-artifact-v1.md:69,76 ADMITS zero-PoW forgery!
    cr_forged_verdict, cr_forged_err = cleanroom_literal_verify_page(page_forged, pol_attacker, tc10, t0 + 20)
    print(f"[b] Clean-room literal verifier on zero-PoW forged Tier-2 update: {(cr_forged_verdict, cr_forged_err)}")
    assert cr_forged_verdict == "ADMIT" and cr_forged_err is None

    # (c) Reference tools/ defends via seallink_ref.py:4410 (SegWitNameUpdateProof)
    v_t2 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ref_forged = v_t2.verify_tier2_name_history_page(page_forged, pol_attacker, trusted_checkpoint=tc10, current_time=t0 + 20)
    print(f"[c] Reference tools/ (seallink_ref.py:4410) on forged SegWit block_header_hex: {(ref_forged.verdict, ref_forged.refusal_code)}")
    assert ref_forged.verdict == "REFUSE" and ref_forged.refusal_code == "TICKET_PROOF_INVALID"

    # Also verify defense at seallink_ref.py:4720 (LegacyFirstUpdateProof)
    reg_spk_p2pkh = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_attacker)) + b"\x88\xac"
    nn_leg_raw = build_raw_tx(
        0x7100,
        [(b"\xbb" * 32, 0, b"", 0xFFFFFFFF, [])],
        [(1000, sl.encode_name_output("NAME_NEW", reg_spk_p2pkh, hash20=sl.hash160(rand_h + name_b)))],
    )
    tx_nn_leg = sl.parse_raw_tx(nn_leg_raw)
    fu_leg_raw = build_raw_tx(
        0x7100,
        [(tx_nn_leg["txid_le"], 0, b"\x01\x01", 0xFFFFFFFF, [])],  # witnessless legacy tx
        [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", spk_honest, name=name_b, rand=rand_h, value=b""))],
    )
    tx_fu_leg = sl.parse_raw_tx(fu_leg_raw)
    blk11_leg_real = make_block_with_txs(b10_hash_le, t0 + 10, 11, [tx_fu_leg], mine=True)
    p_leg_valid = {
        "proof_kind": "legacy_firstupdate",
        "block_height": 11,
        "block_hash": blk11_leg_real["block_hash"],
        "block_header_hex": blk11_leg_real["header_hex"],
        "tx_index": 1,
        "tx_hex": fu_leg_raw.hex(),
        "prevout_tx_hex": nn_leg_raw.hex(),
        "coinbase_tx_hex": blk11_leg_real["cb_raw"].hex(),
        "coinbase_merkle_branch": blk11_leg_real["cb_branch"],
        "txid_branch": blk11_leg_real["txid_branches"][1],
    }
    p_leg_forged = {**p_leg_valid, "block_header_hex": blk11_dummy["header_hex"]}
    ok_leg_forged, err_leg_forged = sl.verify_legacy_firstupdate_proof(p_leg_forged, pol_honest, "id/poc05target")
    print(f"[c] Reference tools/ (seallink_ref.py:4720) on forged Legacy block_header_hex: {(ok_leg_forged, err_leg_forged)}")
    assert ok_leg_forged is False and err_leg_forged == "TICKET_PROOF_INVALID"

    # (d) Negative controls: valid block_header_hex returns ADMIT in BOTH reference tools/ and clean-room verifier
    page_valid = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": GENESIS_RT,
        "name": "id/poc05target",
        "registration": {"txid": tx_fu_hon["txid"], "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_hdr.hex()},
            {"height": 11, "header_hex": blk11_real["header_hex"]},
        ],
        "updates": [p_honest],
    }
    ref_valid = v_t2.verify_tier2_name_history_page(page_valid, pol_honest, trusted_checkpoint=tc10, current_time=t0 + 20)
    cr_valid_verdict, cr_valid_err = cleanroom_literal_verify_page(page_valid, pol_honest, tc10, t0 + 20)
    ok_leg_valid, _ = sl.verify_legacy_firstupdate_proof(p_leg_valid, pol_honest, "id/poc05target")
    print(f"[d] Negative control valid SegWit proof: ref={ref_valid.verdict}, cleanroom={cr_valid_verdict}, legacy_ok={ok_leg_valid}")
    assert ref_valid.verdict == "ADMIT" and ref_valid.refusal_code is None
    assert cr_valid_verdict == "ADMIT" and cr_valid_err is None
    assert ok_leg_valid is True

    print("PASS: poc_05_tier2_header_binding_spec_gap")


if __name__ == "__main__":
    main()
