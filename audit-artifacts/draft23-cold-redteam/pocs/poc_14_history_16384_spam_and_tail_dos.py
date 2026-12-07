#!/usr/bin/env python3
"""
PoC for F-14 (H2-01, Class I/II HIGH):
Post-theft update spam exceeding `max_history_steps` (16,384 in production; scaled to
`max_history_steps = 50` in Tier-1 and `2` in Tier-2 for fast execution):

Demonstrates:
  1. Tier-1 historical `verify_credential(eternal, h_anchor=11)` with full `updates[]`
     (64 confirmed updates > `max_history_steps = 50`, post-theft spam at h=25 after
     `h_seg=20`): **ADMITS** pre-theft eternal credential (`resolve_name:3204-3207` bounds
     only `prefix_len <= max_history_steps`) — WHILE scanning the post-`at_height` tail
     unboundedly beyond `max_history_steps` (empirically demonstrated by placing a
     legitimate `0x0b` frame at index `63 > 50` which `resolve_name(at_height=11)` STILL
     walks and returns!).
  2. Clean-room adapter truncation (`history_truncated = True`, as when any clean-room
     RPC adapter enforces `max_name_history_entries` at ingestion): `verify_credential`
     immediately refuses **`NAME_HISTORY_UNAVAILABLE`**, retroactively destroying the
     pre-theft eternal credential!
  3. Live Tier-1 `resolve_name(at_height=None)` on the 64-update history (`> 50`) refuses
     **`NAME_HISTORY_UNAVAILABLE`**.
  4. Tier-2 `verify_tier2_name_history_page` (no `at_height` support) permanently refuses
     **`NAME_HISTORY_UNAVAILABLE`** when total updates (`3`) exceed `max_history_steps = 2`.
  5. Negative controls:
     - Tier-1 live `resolve_name` and `verify_credential` when `len(updates) <= max_history_steps`
       (`max_history_steps = 100`) BOTH admit cleanly.
     - Tier-2 `verify_tier2_name_history_page` with `3` updates and `max_history_steps = 3`
       returns **`ADMIT`**.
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
FAKE_SIG_ALL = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def der_u(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_ecdsa_der(z32: bytes, sk_b: bytes, sht: int = 0x01) -> bytes:
    d_i = int.from_bytes(sk_b, "big")
    k_i = int.from_bytes(sl.sha256(b"poc14-ecdsa:" + sk_b + z32 + bytes([sht])), "big") % (sl._N - 1) + 1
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


def mine_rt_hdr(prev_hash_le: bytes, mr_le: bytes, ntime: int) -> bytes:
    target = sl.bits_to_target(0x207FFFFF)
    for nonce in range(100000):
        hdr = struct.pack("<I", 0x00010004) + prev_hash_le + mr_le + struct.pack("<III", ntime, 0x207FFFFF, nonce)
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


def signed_ntx(prev_t: dict, sk_b: bytes, pk_h: str, out_spk: bytes, sht: int = 0x01) -> tuple[bytes, dict]:
    vouts = [(1000, out_spk)]
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_h)) + b"\x88\xac"
    uns = sl.parse_raw_tx(build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], vouts))
    sig = sign_ecdsa_der(sl.compute_bip143_sighash(uns, 0, sc, 1000, sht), sk_b, sht=sht)
    raw = build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [sig, bytes.fromhex(pk_h)])], vouts)
    return raw, sl.parse_raw_tx(raw)


def main() -> None:
    sk_iss_own = sl.deterministic_privkey("poc14-iss-own")
    pk_iss_own = sl.compressed_pubkey(sk_iss_own)
    pol_iss_own = {"kind": "key", "pk": pk_iss_own}
    spk_iss_own, _ = sl.compile_script_policy(pol_iss_own)

    sk_thief = sl.deterministic_privkey("poc14-thief")
    pk_thief = sl.compressed_pubkey(sk_thief)
    pol_thief = {"kind": "key", "pk": pk_thief}
    spk_thief, _ = sl.compile_script_policy(pol_thief)

    sk_cred = sl.deterministic_privkey("poc14-cred")
    pk_cred_x = sl.xonly_pubkey(sk_cred)

    val_iss = sl.jcs_encode({"link": {"cred": pk_cred_x}})
    fu_txid, u1_txid, steal_txid = h32("p14-fu"), h32("p14-u1"), h32("p14-steal")
    blk5, blk10, blk11, blk20, blk25, blk200 = [h32(f"p14-b{x}") for x in (5, 10, 11, 20, 25, 200)]
    now = 1750000000

    ch = {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": 200,
        "tip_hash": blk200,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 60,
        "tip_median_time_past": now - 120,
        "best_header_height": 200,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_persisted",
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": 200, "hash_at_tip": blk200}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": 200, "hash": blk200},
            "end": {"height": 200, "hash": blk200},
        },
        "blocks": {blk5: 5, blk10: 10, blk11: 11, blk20: 20, blk25: 25, blk200: 200},
        "block_times": {"10": 1749995000, "11": 1749995100, "20": 1749996000, "25": 1749997000, "200": now - 120},
        "txs": {},
        "names": {},
        "name_registrations": {},
        "manifests": {},
    }

    updates = [
        {
            "txid": fu_txid, "vout": 0, "op": "NAME_FIRSTUPDATE",
            "confirmed_height": 10, "block_hash": blk10,
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_iss_own, name=b"id/issuer", rand=b"\x01" * 20, value=val_iss).hex(),
            "owner_policy": pol_iss_own, "firstupdate_self_funded": True,
        },
        {
            "txid": u1_txid, "vout": 0, "op": "NAME_UPDATE",
            "confirmed_height": 11, "block_hash": blk11,
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_iss_own, name=b"id/issuer", value=val_iss).hex(),
            "owner_policy": pol_iss_own,
            "prev_input": {"txid": fu_txid, "vout": 0, "witness_policy": pol_iss_own, "sighash_bytes": [0x01]},
        },
        {
            "txid": steal_txid, "vout": 0, "op": "NAME_UPDATE",
            "confirmed_height": 20, "block_hash": blk20,
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_thief, name=b"id/issuer", value=b"").hex(),
            "owner_policy": pol_thief,
            "prev_input": {"txid": u1_txid, "vout": 0, "witness_policy": pol_iss_own, "sighash_bytes": [0x81]},
        },
    ]
    prev_tid = steal_txid
    for i in range(60):
        tid = h32(f"p14-spam-{i}")
        updates.append({
            "txid": tid, "vout": 0, "op": "NAME_UPDATE",
            "confirmed_height": 25, "block_hash": blk25,
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_thief, name=b"id/issuer", value=b"").hex(),
            "owner_policy": pol_thief,
            "prev_input": {"txid": prev_tid, "vout": 0, "witness_policy": pol_thief, "sighash_bytes": [0x01]},
        })
        prev_tid = tid
    # Index 63 (> max_history_steps=50): thief post-break 0x0b(h_c=10 < h_seg=20)
    updates.append({
        "txid": h32("p14-thief-0b"), "vout": 0, "op": "NAME_UPDATE",
        "confirmed_height": 25, "block_hash": blk25,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_thief, name=b"id/issuer", value=b"").hex(),
        "owner_policy": pol_thief,
        "prev_input": {"txid": prev_tid, "vout": 0, "witness_policy": pol_thief, "sighash_bytes": [0x01]},
        "opreturns": [{"script_pubkey_hex": sl.encode_opreturn(0x0B, h32("p14-brk"), h_c=10).hex(), "value_sat": 0, "vout": 1}],
    })
    assert len(updates) == 64

    ch["names"]["id/issuer"] = {"registration": {"txid": fu_txid, "vout": 0}, "updates": updates}
    ch["name_registrations"]["id/issuer"] = [ch["names"]["id/issuer"]]

    cred_p = {
        "type": "seallink-credential/1",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "credential_kind": "degree",
        "lifecycle": "eternal",
        "issuer": {
            "name": "id/issuer",
            "registration": {"txid": fu_txid, "vout": 0},
            "owner_policy": pol_iss_own,
            "role_policy": {"m": 1, "pks": [pk_cred_x]},
        },
        "subject": {"mode": "key", "key": sl.xonly_pubkey(sl.deterministic_privkey("poc14-subj"))},
        "claims": {"degree": "BS"},
        "not_before_height": 10,
        "issued_at": 1749995000,
    }
    cred_env = sl.sign_envelope(cred_p, [sk_cred])
    fund_txid, anc_txid = h32("p14-fund"), h32("p14-anc")
    ch["txs"][fund_txid] = {
        "confirmed_height": 5, "block_hash": blk5, "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": spk_iss_own.hex(), "value_sat": 100000}},
    }
    ch["txs"][anc_txid] = {
        "confirmed_height": 11, "block_hash": blk11,
        "inputs": [{"prev_txid": fund_txid, "prev_vout": 0, "script_sig_hex": "", "witness": [FAKE_SIG_ALL, pk_iss_own]}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_env)).hex(), "value_sat": 0}},
    }

    v_50 = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, max_history_steps=50, operator_min_depth=1)

    # (1a) Tier-1 full updates[] (64 > max=50): pre-theft eternal credential ADMITS!
    r_full = v_50.verify_credential(cred_env, anc_txid, sv.ChainView(ch))
    print(f"[1a] Tier-1 historical eternal cred (len=64 > max=50, full updates[]): {(r_full.verdict, r_full.refusal_code)}")
    assert r_full.verdict == "ADMIT" and r_full.refusal_code is None

    # (1b) Prove unbounded tail scan past max_history_steps=50 in resolve_name(at_height=11):
    #      Replace theft with 61 honest owner self-updates + 0x0b(h_c=10) at index 63 (> 50).
    ch_tail = copy.deepcopy(ch)
    u_tail = copy.deepcopy(updates[:2])
    prev_t = u1_txid
    for i in range(61):
        tid = h32(f"p14-tail-hon-{i}")
        u_tail.append({
            "txid": tid, "vout": 0, "op": "NAME_UPDATE",
            "confirmed_height": 25, "block_hash": blk25,
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_iss_own, name=b"id/issuer", value=val_iss).hex(),
            "owner_policy": pol_iss_own,
            "prev_input": {"txid": prev_t, "vout": 0, "witness_policy": pol_iss_own, "sighash_bytes": [0x01]},
        })
        prev_t = tid
    u_tail.append({
        "txid": h32("p14-tail-0b-idx63"), "vout": 0, "op": "NAME_UPDATE",
        "confirmed_height": 25, "block_hash": blk25,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_iss_own, name=b"id/issuer", value=val_iss).hex(),
        "owner_policy": pol_iss_own,
        "prev_input": {"txid": prev_t, "vout": 0, "witness_policy": pol_iss_own, "sighash_bytes": [0x01]},
        "opreturns": [{"script_pubkey_hex": sl.encode_opreturn(0x0B, h32("p14-hon-brk"), h_c=10).hex(), "value_sat": 0, "vout": 1}],
    })
    assert len(u_tail) == 64
    ch_tail["names"]["id/issuer"]["updates"] = u_tail
    ch_tail["name_registrations"]["id/issuer"] = [ch_tail["names"]["id/issuer"]]
    nr_tail, err_tail = v_50.resolve_name("id/issuer", sv.ChainView(ch_tail), at_height=11)
    print(f"[1b] Tier-1 unbounded tail scan (max=50, 0x0b at idx=63): err={err_tail}, breaks_found={len(nr_tail['_compromised_breaks'])}")
    assert err_tail is None and len(nr_tail["_compromised_breaks"]) == 1 and nr_tail["_compromised_breaks"][0]["commitment"] == h32("p14-hon-brk")

    # (2) Clean-room adapter truncation (history_truncated=True): retroactively destroys eternal cred!
    ch_trunc = copy.deepcopy(ch)
    ch_trunc["names"]["id/issuer"]["history_truncated"] = True
    ch_trunc["name_registrations"]["id/issuer"][0]["history_truncated"] = True
    r_trunc = v_50.verify_credential(cred_env, anc_txid, sv.ChainView(ch_trunc))
    print(f"[2] Clean-room adapter truncation (history_truncated=True): {(r_trunc.verdict, r_trunc.refusal_code)}")
    assert r_trunc.verdict == "REFUSE" and r_trunc.refusal_code == "NAME_HISTORY_UNAVAILABLE"

    # (3) Live Tier-1 resolve_name(at_height=None) on 64 updates (> max=50) refuses NAME_HISTORY_UNAVAILABLE
    _, err_live = v_50.resolve_name("id/issuer", sv.ChainView(ch), require_writer=False)
    print(f"[3] Tier-1 live resolve_name (len=64 > max=50): err={err_live}")
    assert err_live == "NAME_HISTORY_UNAVAILABLE"

    # (4) Tier-2 verify_tier2_name_history_page permanently refuses NAME_HISTORY_UNAVAILABLE (> max_history_steps)
    t0 = 1750000000
    b10_h = mine_rt_hdr(b"\x00" * 32, b"\x44" * 32, t0)
    b10_le = sl.dsha256(b10_h)
    tc10 = {
        "height": 10, "block_hash": b10_le[::-1].hex(), "nbits_hex": "207fffff",
        "epoch_start_time": t0, "recent_11_times": [t0 - 10 + i for i in range(11)],
    }
    nm_rt, rand_rt = b"id/p14t2", b"\x14" * 20
    tx_nn_r = build_raw_tx(
        0x7100, [(b"\xaa" * 32, 0, b"", 0xFFFFFFFF, [])],
        [(1000, sl.encode_name_output("NAME_NEW", spk_iss_own, hash20=sl.hash160(rand_rt + nm_rt)))],
    )
    tx_nn = sl.parse_raw_tx(tx_nn_r)
    tx_u0_r, tx_u0 = signed_ntx(tx_nn, sk_iss_own, pk_iss_own, sl.encode_name_output("NAME_FIRSTUPDATE", spk_iss_own, name=nm_rt, rand=rand_rt, value=b""))
    blk11_t2 = make_block(b10_le, t0 + 10, 11, [tx_u0])
    p_u0 = mk_proof(blk11_t2, 1, tx_u0_r, tx_nn_r)

    tx_u1_r, tx_u1 = signed_ntx(tx_u0, sk_iss_own, pk_iss_own, sl.encode_name_output("NAME_UPDATE", spk_thief, name=nm_rt, value=b""), sht=0x81)
    blk12_t2 = make_block(blk11_t2["block_hash_le"], t0 + 20, 12, [tx_u1])
    p_u1 = mk_proof(blk12_t2, 1, tx_u1_r, tx_u0_r)

    tx_u2_r, tx_u2 = signed_ntx(tx_u1, sk_thief, pk_thief, sl.encode_name_output("NAME_UPDATE", spk_thief, name=nm_rt, value=b""), sht=0x01)
    blk13_t2 = make_block(blk12_t2["block_hash_le"], t0 + 30, 13, [tx_u2])
    p_u2 = mk_proof(blk13_t2, 1, tx_u2_r, tx_u1_r)

    pg_3 = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": GENESIS_RT,
        "name": "id/p14t2",
        "registration": {"txid": tx_u0["txid"], "vout": 0},
        "limit": 10,
        "has_more": False,
        "headers": [
            {"height": 10, "header_hex": b10_h.hex()},
            {"height": 11, "header_hex": blk11_t2["header_hex"]},
            {"height": 12, "header_hex": blk12_t2["header_hex"]},
            {"height": 13, "header_hex": blk13_t2["header_hex"]},
        ],
        "updates": [p_u0, p_u1, p_u2],
    }
    v_t2_max2 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, max_history_steps=2, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r_t2_cliff = v_t2_max2.verify_tier2_name_history_page(pg_3, pol_thief, trusted_checkpoint=tc10, current_time=t0 + 40)
    print(f"[4] Tier-2 permanent cliff (3 updates > max_history_steps=2): {(r_t2_cliff.verdict, r_t2_cliff.refusal_code)}")
    assert r_t2_cliff.verdict == "REFUSE" and r_t2_cliff.refusal_code == "NAME_HISTORY_UNAVAILABLE"

    # (5) Negative controls: within max_history_steps bound -> BOTH Tier-1 live and Tier-2 ADMIT!
    v_100 = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, max_history_steps=100, operator_min_depth=1)
    _, err_live_neg = v_100.resolve_name("id/issuer", sv.ChainView(ch), require_writer=False)
    r_cred_neg = v_100.verify_credential(cred_env, anc_txid, sv.ChainView(ch))
    v_t2_max3 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, max_history_steps=3, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r_t2_neg = v_t2_max3.verify_tier2_name_history_page(pg_3, pol_thief, trusted_checkpoint=tc10, current_time=t0 + 40)
    print(f"[5-neg] Within bound: Tier-1 live err={err_live_neg}, cred={r_cred_neg.verdict}, Tier-2(max=3)={r_t2_neg.verdict}")
    assert err_live_neg is None
    assert r_cred_neg.verdict == "ADMIT"
    assert r_t2_neg.verdict == "ADMIT" and r_t2_neg.refusal_code is None

    print("PASS: poc_14_history_16384_spam_and_tail_dos")


if __name__ == "__main__":
    main()
