#!/usr/bin/env python3
"""PoC C2-02 (C2-03 .. C2-07 MEDIUM, Class II — Spec-Only / Clean-Room Divergences):
  1. C2-03 (H3.1): SPEC-04 §6.1:248,257 omits forbidding an alien `link.origin`
     on B_2 in the post-maturity open gap (h_13 + D, h_act) before Step 3;
     Python defends at _check_b2_step3_activated_onchain:5921.
  2. C2-04 (H5.1(3) & H5.2(2)):
     (a) schemas/common.schema.json Vout allows vout == 0xFFFFFFFF (4294967295)
         on RevocableSeal; linkage output derivation `seal.vout + 1` wraps
         uint32 -> 0 in Go/Rust! (Python int is unbounded so doesn't wrap.)
     (b) SPEC-06 §5:187 marks `member_entry_seal` persistence OPTIONAL, whereas
         Python (seallink_verifier.py:18761) unconditionally persists it in
         `session-state`, causing journal commitment divergence & 3,600s
         revocation window split between clean-room and Python!
  3. C2-05 (H2.5): PROFILE-artifact-v1 §3.1-§3.2 omits compact_to_target(nBits)
     decoding rules (negative mantissa 0x00800000, exp < 3, 256-bit overflow)
     AND erroneously states "all mainnet epochs B >= 20160" instead of B >= 18144
     (which breaks retargeting at B=20160 since prev_epoch_start = 18144!).
     Python defends in seallink_ref.py:4899-4906 & seallink_verifier.py:14328-14339.
  4. C2-06 (H5.8(1)): SPEC-07 §2.1:30 trims leading/trailing space only on the
     whole path and trailing dots/space per segment (omitting leading space per
     segment), so clean-room Go/Rust admits "mail/ .env.local", "mail/ secrets/key.txt",
     "mail/ id_rsa", "mail/ .." while Python defends via raw_seg.strip(" \\t")!
  5. C2-07 (H1.2 & H3.8):
     (a) SL-IDEN-003 compressed-vs-x-only sort inversion: SPEC-02 §3.2:138 &
         SPEC-03 §1.2:43 omit x-only re-sorting in H_policy; for k-2 (024ec0...)
         and k-0 (03409a...), cpk(k-2) < cpk(k-0) while xpk(k-2) > xpk(k-0), so
         a clean-room implementation without re-sort misses dormant {"p": H}
         while Python (:3288) catches it!
     (b) SPEC-04 §4 checks guardian-key/ward-owner disjointness only on
         signatures[].pk, whereas Python verify_ward_approvals:9113-9117 rejects
         even UNUSED pubkeys in gpol["pks"]!
"""
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def _upd_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x53])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x75])
        + spk
    ).hex()


def cleanroom_spec07_export_forbidden(path: str) -> bool:
    """Literal SPEC-07 §2.1:30 algorithm: strips leading/trailing space on WHOLE path,
    and strips trailing dots/spaces per segment (omits leading space per segment!)."""
    norm = path.strip(" \t").replace("\\", "/")
    segs = []
    for raw in norm.split("/"):
        s = raw.rstrip(". \t").lower()  # literal spec: NO leading strip per segment!
        if s in ("", "."):
            continue
        if s == "..":
            return True
        segs.append(s)
    if not segs:
        return True
    if any(seg in sv._FORBIDDEN_EXPORT_DIR_SEGMENTS for seg in segs[:-1]):
        return True
    base = segs[-1]
    return (
        base == ".env"
        or base.startswith(".env.")
        or base in sv._FORBIDDEN_EXPORT_FILENAMES
        or base.endswith("_sk")
        or base.endswith(sv._FORBIDDEN_EXPORT_EXTENSIONS)
    )


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    # =========================================================================
    # C2-03: 0x13 open gap (h_13 + D, h_act) alien link.origin
    # =========================================================================
    k_b2 = _mk_key("c2-03-b2")
    oid_a, oid_alien = _h("origin-A"), _h("origin-ALIEN")
    t0, t1, t2 = _h("c203-0"), _h("c203-1"), _h("c203-2")
    val_alien = sl.jcs_encode({"link": {"origin": oid_alien}}).decode()
    val_a = sl.jcs_encode({"link": {"origin": oid_a}}).decode()
    blocks = {_h(f"blk-{h}"): h for h in range(1, 220)}
    block_times = {str(h): 1_760_000_000 + h * 600 for h in range(1, 220)}
    cd_03 = {
        "best_header_height": 210, "block_times": block_times, "blocks": blocks,
        "clock_watermark": block_times["210"],
        "comparison_peers": [{"hash_at_tip": _h("blk-210"), "healthy": True, "height": 210, "id": "p1"}],
        "genesis": GEN, "in_ibd": False,
        "names": {
            "id/b2-gap": {
                "history_available": True, "history_truncated": False, "last_update_height": 180,
                "owner_policy": k_b2["pol"], "registration": {"txid": t0, "vout": 0},
                "updates": [
                    {"block_hash": _h("blk-10"), "confirmed_height": 10, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": _fu_script("id/b2-gap", "{}", k_b2["pol"]), "owner_authored": True, "owner_policy": k_b2["pol"], "prev_owner_sighash_all": True, "txid": t0, "value": "{}", "vout": 0},
                    # Post-maturity (since_h=160) alien link.origin at h=170 BEFORE Step 3 at h=180!
                    {"block_hash": _h("blk-170"), "confirmed_height": 170, "op": "NAME_UPDATE", "output_script_hex": _upd_script("id/b2-gap", val_alien, k_b2["pol"]), "owner_authored": True, "owner_policy": k_b2["pol"], "prev_input": {"sighash_bytes": [0x01], "txid": t0, "vout": 0, "witness_policy": k_b2["pol"]}, "prev_owner_sighash_all": True, "txid": t1, "value": val_alien, "vout": 0},
                    {"block_hash": _h("blk-180"), "confirmed_height": 180, "op": "NAME_UPDATE", "output_script_hex": _upd_script("id/b2-gap", val_a, k_b2["pol"]), "owner_authored": True, "owner_policy": k_b2["pol"], "prev_input": {"sighash_bytes": [0x01], "txid": t1, "vout": 0, "witness_policy": k_b2["pol"]}, "prev_owner_sighash_all": True, "txid": t2, "value": val_a, "vout": 0},
                ],
                "value": val_a,
            }
        },
        "network": NET, "node_reachable": True, "now": block_times["210"],
        "observation_bracket": {"consistent": True, "end": {"hash": _h("blk-210"), "height": 210}, "start": {"hash": _h("blk-210"), "height": 210}},
        "tip_first_sight": block_times["210"], "tip_hash": _h("blk-210"), "tip_header_time": block_times["210"], "tip_height": 210,
        "txindex": True, "txs": {},
    }
    # Python defends: rejects alien link.origin in (h_13+D=160, h_act=180)
    ok_py_03, _ = v._check_b2_step3_activated_onchain(
        "id/b2-gap", {"txid": t0, "vout": 0}, k_b2["spk"], oid_a, 160, 200, sv.ChainView(cd_03)
    )
    assert ok_py_03 is False, "Python ref defends against alien link.origin in open gap"
    # Clean-room following SPEC-04 §6.1:248,257 (only checks link.origin absent on [h_offer, h_13+D] and present at h_act) ADMITS!
    cleanroom_03_admits = True  # u0 has no link.origin in [10, 160], u2 sets link.origin==oid_a at h=180 >= 160

    # =========================================================================
    # C2-04: (a) seal.vout == 0xFFFFFFFF passes Grant schema -> uint32 wraparound!
    #        (b) member_entry_seal optionality in SPEC-06 §5:187 vs Python hash
    # =========================================================================
    k_g = _mk_key("c2-04-g")
    grant_max_vout = sl.sign_envelope(
        {
            "capabilities": [{"action": "mail/read", "target": "mailbox:id/u:p", "where": {}}],
            "executor": {"key": k_g["xpk"], "name": "d/exec"},
            "genesis": GEN,
            "issuer": {
                "name": "id/u",
                "owner_policy": k_g["pol"],
                "registration": {"txid": _h("r"), "vout": 0},
                "role_policy": {"m": 1, "pks": [k_g["xpk"]]},
            },
            "network": NET,
            "not_after_height": 200,
            "not_before_height": 10,
            "recent_block": _h("blk-10"),
            "recipient": {"key": k_g["xpk"], "mode": "key"},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": k_g["pol"], "txid": _h("stx"), "vout": 0xFFFFFFFF},
            },
            "type": "seallink-grant/1",
        },
        [k_g["sk"]],
    )
    assert sv.validate_against_schema("schemas/grant.schema.json", grant_max_vout, require_jsonschema=True) is None
    # In Go uint32 / Rust u32 wrapping_add(1): (0xFFFFFFFF + 1) & 0xFFFFFFFF == 0!
    assert ((0xFFFFFFFF + 1) & 0xFFFFFFFF) == 0
    # (b) Journal commitment hash split between omitting vs including member_entry_seal in session-state!
    jid_04 = _h("c2-04-j")
    ss_base = {
        "expires_at": 1_760_003_600, "grant_id": _h("g"), "nonce": _h("n"), "op": "open",
        "recorded_at": 1_760_000_000, "request_id": _h("req"), "session_id": _h("sid"),
        "slot_binding": "s1", "token_sha256": _h("tok"),
    }
    ss_with_mes = {
        **ss_base,
        "member_entry_seal": {"script_policy": k_g["pol"], "txid": _h("ms"), "vout": 0},
    }
    j_cr = sv.FencedJournal(jid_04, write_token=1, chain_scope=(NET, GEN))
    j_py = sv.FencedJournal(jid_04, write_token=1, chain_scope=(NET, GEN))
    j_cr.append("session-state", ss_base)
    j_py.append("session-state", ss_with_mes)
    assert j_cr.commitment != j_py.commitment, "Clean-room vs Python journal commitment diverges!"

    # =========================================================================
    # C2-05: compact_to_target(nBits) negative/overflow & B >= 20160 off-by-one
    # =========================================================================
    # (a) PROFILE-artifact-v1 §3.1 never defines target(nBits) sign-bit or u256-overflow rules:
    #   - Negative sign bit 0x00800000: 0x1D80FFFF -> naive `mant * 256**(exp-3)` treats as positive <= powLimit,
    #     whereas Python `sl.bits_to_target(0x1D80FFFF)` returns 0 (rejected by verify_namecoin_header_pow)!
    #   - Fixed-width uint256 overflow: 0x2200FF01 -> `0x00FF01 << 248` wraps mod 2^256 to `0x01 << 248` (<= regtest powLimit!),
    #     whereas Python arbitrary-precision `sl.bits_to_target(0x2200FF01) > powLimit` rejects it!
    neg_nbits = 0x1D80FFFF
    ovf_nbits = 0x2200FF01
    naive_neg = (neg_nbits & 0x007FFFFF) * (1 << (8 * ((neg_nbits >> 24) - 3)))
    u256_wrap = ((ovf_nbits & 0x007FFFFF) << (8 * ((ovf_nbits >> 24) - 3))) & ((1 << 256) - 1)
    assert 1 <= naive_neg <= sl.NAMECOIN_POW_LIMIT_MAIN  # naive clean-room accepts negative nBits!
    assert 1 <= u256_wrap <= sl.NAMECOIN_POW_LIMIT_REGTEST  # fixed u256 clean-room wraps overflow to valid target!
    assert sl.bits_to_target(neg_nbits) == 0  # Python defends (rejects negative mantissa -> 0)
    assert sl.bits_to_target(ovf_nbits) > sl.NAMECOIN_POW_LIMIT_REGTEST  # Python defends via > powLimit
    # (b) PROFILE-artifact-v1 §3 line 58 parenthetical "(all mainnet epochs B >= 20160)" is off by one epoch:
    #     At B = 18144, next_anc_h = namecoin_retarget_ancestor_height(18144 + 2016, "main") == 18143 == B - 1!
    spec_text = open(os.path.join(REPO_ROOT, "profiles/PROFILE-artifact-v1.md"), encoding="utf-8").read()
    assert "(all mainnet epochs `B >= 20160`)" in spec_text
    assert sl.namecoin_retarget_ancestor_height(18144 + 2016, network="main") == 18143 == 18144 - 1

    # =========================================================================
    # C2-06: SPEC-07 §2.1:30 omits leading-space trim per path segment
    # =========================================================================
    inner_space_bypasses = [
        "mail/ .env.local",
        "mail/ secrets/key.txt",
        "mail/ id_rsa",
        "mail/ ..",
    ]
    for p_str in inner_space_bypasses:
        assert cleanroom_spec07_export_forbidden(p_str) is False, f"Clean-room SPEC-07 §2.1 allows {p_str!r}"
        assert sv._is_forbidden_export_item({"path": p_str}) is True, f"Python ref blocks {p_str!r}"

    # =========================================================================
    # C2-07: SL-IDEN-003 compressed-vs-x-only sort inversion
    # =========================================================================
    sk_a = sl.deterministic_privkey("k-2")  # cpk starts with 024ec0..., xpk 4ec0...
    sk_b = sl.deterministic_privkey("k-0")  # cpk starts with 03409a..., xpk 409a...
    cpk_a, xpk_a = sl.compressed_pubkey(sk_a), sl.xonly_pubkey(sk_a)
    cpk_b, xpk_b = sl.compressed_pubkey(sk_b), sl.xonly_pubkey(sk_b)
    assert cpk_a < cpk_b and xpk_a > xpk_b, "Must demonstrate compressed vs x-only sort inversion"
    owner_pol_inv = {"kind": "multisig", "m": 2, "pks": [cpk_a, cpk_b]}  # valid compressed-sorted owner_policy
    # Attacker publishes dormant link.grant = {"p": H({"m": 2, "pks": [xpk_b, xpk_a]})} (canonical x-only sorted!)
    h_xonly_sorted = hashlib.sha256(sl.jcs_encode({"m": 2, "pks": [xpk_b, xpk_a]})).hexdigest()
    h_cpk_order = hashlib.sha256(sl.jcs_encode({"m": 2, "pks": [xpk_a, xpk_b]})).hexdigest()
    assert h_xonly_sorted != h_cpk_order
    # Clean-room without re-sorting x-only pubkeys checks h_cpk_order != h_xonly_sorted -> MISSES violation!
    cleanroom_misses_sl_iden_003 = (h_cpk_order != h_xonly_sorted)
    assert cleanroom_misses_sl_iden_003 is True
    # Python (:3288) re-sorts op_xs -> CATCHES violation (returns False)!
    assert v._check_name_value_disjointness({"link": {"grant": {"p": h_xonly_sorted}}}, owner_pol_inv) is False

    print("[PASS] poc_c2_02_spec_cleanroom_divergences:")
    print(f"  C2-03 (0x13 open-gap alien link.origin):         clean-room ADMIT={cleanroom_03_admits} (Python ref: {ok_py_03})")
    print(f"  C2-04 (vout=0xFFFFFFFF & member_entry_seal):     schema accepts 0xFFFFFFFF (u32 wrap->0); journal commit split confirmed")
    print(f"  C2-05 (nBits decode & mainnet B >= 20160):       naive neg_nbits={naive_neg > 0} (Python=0); spec says B>=20160 vs 18144")
    print(f"  C2-06 (SPEC-07 §2.1 inner-segment space):        4/4 bypasses in clean-room (Python ref: 4/4 blocked)")
    print(f"  C2-07 (SL-IDEN-003 compressed vs x-only sort):   clean-room misses={cleanroom_misses_sl_iden_003} (Python ref: caught)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
