#!/usr/bin/env python3
"""PoC C1-09 (F-09 HIGH & F-10 HIGH, Class I): Tier-1 Historical Continuity,
stop-at-h_seg, 0x0b Truncation, & resolve_role_policy has_baseline Bypasses.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  F-09A (unsupported_script custody break bypasses stop-at-h_seg in resolve_name:3422):
    Name id/hist-victim is validly owned by K1 at h=10 (eternal cred/origin
    anchor at h=15). At h=20, theft transfers the name to an unsupported script
    (e.g. P2PKH / P2TR -> status="script_unsupported", custody_broken=True).
    Post-theft spam causes history_truncated=True at first_error_height=50.
    Because resolve_name:3422 checks `cls_brk["status"] == "ok" and
    cls_brk.get("custody_broken")`, the P2PKH/P2TR theft break NEVER triggers
    stop-at-h_seg, and line 3428 permanently bricks historical verification at
    at_height=15 with NAME_HISTORY_UNAVAILABLE!
    Negative Control F-09A: Same theft into a P2WPKH key (status="ok",
    custody_broken=True) triggers stop-at-h_seg=20 and cleanly resolves at
    at_height=15!
  F-09B (_scan_confirmed_0x0b_breaks:3922 lacks stop-at-h_seg):
    On a name with pre-theft log_root_height=15, P2WPKH custody break at h_seg=20,
    and post-theft history_truncated=True at first_error_height=50:
    resolve_name(..., at_height=15) SUCCEEDS via stop-at-h_seg=20, but
    _scan_confirmed_0x0b_breaks(rec, chain) immediately returns
    NAME_HISTORY_UNAVAILABLE at line 3922, bricking pre-theft 0x14 log checks!
  F-09C (resolve_name:3428 contradicts SPEC-02 §1.2/§7 on > max_history_steps):
    An unbroken lineage exceeding max_history_steps (tested with custom
    max_history_steps=3 on a 4-update lineage, querying at_height=15 after
    update 1) fails with NAME_HISTORY_UNAVAILABLE at line 3428 even though no
    truncation occurred and at_height=15 is at index 0 (< max_history_steps)!
  F-10 (resolve_role_policy:3648-3689 has_baseline latch bug):
    Name id/registrar-name has updates[0] registrar-sponsored NAME_FIRSTUPDATE
    (owner_authored=False, owner K1) at h=10, then post-recent_block_height=15:
      (1) Theft transfer to K2 (h=20, non-owner-authored, custody broken!)
      (2) Transfer back to K1 (h=25, non-owner-authored)
      (3) Owner-authored update by K1 introducing link.grant = G1 at h=30
          (where link.grant was None at recent_block_height=15!).
    Because updates[0] left has_baseline == False, line 3667/3681 silently
    accepts BOTH the post-recent_block_height K1->K2->K1 round-trip transfer
    AND the None -> G1 role introduction, returning (G1, None) instead of
    NAME_OWNER_MISMATCH / NAME_ROLE_CHANGED!
    Negative Control F-10: When updates[0] is self-funded (owner_authored=True,
    setting has_baseline=True at h=10), the exact same post-recent_block_height
    sequence cleanly refuses NAME_OWNER_MISMATCH (and without transfer,
    None -> G1 refuses NAME_ROLE_CHANGED)!
"""
import copy
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, spk_bytes: bytes) -> str:
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk_bytes
    ).hex()


def _upd_script(name: str, val_str: str, spk_bytes: bytes) -> str:
    return (
        bytes([0x53])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x75])
        + spk_bytes
    ).hex()


def _base_chain(tip_h: int = 100) -> dict:
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]
    return {
        "best_header_height": tip_h,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": tip_time,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
        "genesis": GEN,
        "in_ibd": False,
        "names": {},
        "network": NET,
        "node_reachable": True,
        "now": tip_time,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_h},
            "start": {"hash": tip_hash, "height": tip_h},
        },
        "tip_first_sight": tip_time,
        "tip_hash": tip_hash,
        "tip_header_time": tip_time,
        "tip_height": tip_h,
        "txindex": True,
        "txs": {},
    }


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    k1 = _mk_key("c1-09-k1")
    k2 = _mk_key("c1-09-k2")
    k_g1 = _mk_key("c1-09-grant-g1")
    p2pkh_spk = bytes.fromhex("76a914" + ("aa" * 20) + "88ac")

    # --- F-09A: unsupported_script (P2PKH) theft break misses stop-at-h_seg -> bricks pre-theft history ---
    cd = _base_chain(100)
    u0_val = sl.jcs_encode({"link": {"cred": k_g1["xpk"]}}).decode()
    tx0, tx1_p2pkh, tx1_p2wpkh = _h("f09-u0"), _h("f09-u1-p2pkh"), _h("f09-u1-p2wpkh")
    u0_entry = {
        "block_hash": _h("blk-10"),
        "confirmed_height": 10,
        "firstupdate_self_funded": True,
        "op": "NAME_FIRSTUPDATE",
        "output_script_hex": _fu_script("id/hist-victim", u0_val, bytes.fromhex(k1["spk"])),
        "owner_authored": True,
        "owner_policy": k1["pol"],
        "prev_owner_sighash_all": True,
        "txid": tx0,
        "value": u0_val,
        "vout": 0,
    }
    # Theft into P2PKH (unsupported_script, non-SIGHASH_ALL) at h=20 + post-theft truncation at h=50
    u1_p2pkh = {
        "block_hash": _h("blk-20"),
        "confirmed_height": 20,
        "op": "NAME_UPDATE",
        "output_script_hex": _upd_script("id/hist-victim", "{}", p2pkh_spk),
        "owner_authored": False,
        "owner_policy": {"kind": "unsupported_script", "script_pubkey_hex": p2pkh_spk.hex()},
        "prev_input": {"sighash_bytes": [0x81], "txid": tx0, "vout": 0, "witness_policy": k1["pol"]},
        "prev_owner_sighash_all": False,
        "txid": tx1_p2pkh,
        "value": "{}",
        "vout": 0,
    }
    cd["names"]["id/hist-victim"] = {
        "first_error_height": 50,
        "history_available": True,
        "history_truncated": True,
        "last_update_height": 20,
        "owner_policy": u1_p2pkh["owner_policy"],
        "registration": {"txid": tx0, "vout": 0},
        "updates": [u0_entry, u1_p2pkh],
        "value": "{}",
    }
    rec_f09a, err_f09a = v.resolve_name(
        "id/hist-victim",
        sv.ChainView(cd),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": tx0, "vout": 0},
        at_height=15,
    )
    assert rec_f09a is None and err_f09a == "NAME_HISTORY_UNAVAILABLE", f"F-09A expected NAME_HISTORY_UNAVAILABLE, got {(rec_f09a, err_f09a)}"

    # Negative Control F-09A: Same theft into P2WPKH (status="ok", custody_broken=True) stops cleanly at h_seg=20!
    cd_nc_09a = copy.deepcopy(cd)
    u1_p2wpkh = {
        "block_hash": _h("blk-20"),
        "confirmed_height": 20,
        "op": "NAME_UPDATE",
        "output_script_hex": _upd_script("id/hist-victim", "{}", bytes.fromhex(k2["spk"])),
        "owner_authored": False,
        "owner_policy": k2["pol"],
        "prev_input": {"sighash_bytes": [0x81], "txid": tx0, "vout": 0, "witness_policy": k1["pol"]},
        "prev_owner_sighash_all": False,
        "txid": tx1_p2wpkh,
        "value": "{}",
        "vout": 0,
    }
    cd_nc_09a["names"]["id/hist-victim"]["owner_policy"] = k2["pol"]
    cd_nc_09a["names"]["id/hist-victim"]["updates"][1] = u1_p2wpkh
    rec_nc_09a, err_nc_09a = v.resolve_name(
        "id/hist-victim",
        sv.ChainView(cd_nc_09a),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": tx0, "vout": 0},
        at_height=15,
    )
    assert err_nc_09a is None and rec_nc_09a is not None, f"NC F-09A failed: {err_nc_09a}"

    # --- F-09B: _scan_confirmed_0x0b_breaks lacks stop-at-h_seg on the EXACT same post-theft truncated name! ---
    breaks_09b, err_09b = v._scan_confirmed_0x0b_breaks(cd_nc_09a["names"]["id/hist-victim"], sv.ChainView(cd_nc_09a))
    assert err_09b == "NAME_HISTORY_UNAVAILABLE", f"F-09B expected NAME_HISTORY_UNAVAILABLE, got {(breaks_09b, err_09b)}"

    # --- F-09C: Unbroken lineage exceeding max_history_steps fails historical at_height=15 (idx 0) ---
    v_cap3 = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True, max_history_steps=3)
    cd_09c = _base_chain(100)
    upds_4 = []
    prev_tid = None
    for i in range(4):
        tid = _h(f"f09c-u{i}")
        hi = 10 + i * 5
        if i == 0:
            upds_4.append(
                {
                    "block_hash": _h(f"blk-{hi}"),
                    "confirmed_height": hi,
                    "firstupdate_self_funded": True,
                    "op": "NAME_FIRSTUPDATE",
                    "output_script_hex": _fu_script("id/long-hist", u0_val, bytes.fromhex(k1["spk"])),
                    "owner_authored": True,
                    "owner_policy": k1["pol"],
                    "prev_owner_sighash_all": True,
                    "txid": tid,
                    "value": u0_val,
                    "vout": 0,
                }
            )
        else:
            upds_4.append(
                {
                    "block_hash": _h(f"blk-{hi}"),
                    "confirmed_height": hi,
                    "op": "NAME_UPDATE",
                    "output_script_hex": _upd_script("id/long-hist", u0_val, bytes.fromhex(k1["spk"])),
                    "owner_authored": True,
                    "owner_policy": k1["pol"],
                    "prev_input": {"sighash_bytes": [0x01], "txid": prev_tid, "vout": 0, "witness_policy": k1["pol"]},
                    "prev_owner_sighash_all": True,
                    "txid": tid,
                    "value": u0_val,
                    "vout": 0,
                }
            )
        prev_tid = tid
    cd_09c["names"]["id/long-hist"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 25,
        "owner_policy": k1["pol"],
        "registration": {"txid": upds_4[0]["txid"], "vout": 0},
        "updates": upds_4,
        "value": u0_val,
    }
    rec_09c, err_09c = v_cap3.resolve_name(
        "id/long-hist",
        sv.ChainView(cd_09c),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": upds_4[0]["txid"], "vout": 0},
        at_height=12,
    )
    assert rec_09c is None and err_09c == "NAME_HISTORY_UNAVAILABLE", f"F-09C got {(rec_09c, err_09c)}"

    # --- F-10: resolve_role_policy has_baseline latch bug (registrar updates[0] -> post-recent_block K1->K2->K1 & None->G1) ---
    cd_10 = _base_chain(100)
    t0, t1, t2, t3 = _h("f10-u0"), _h("f10-u1"), _h("f10-u2"), _h("f10-u3")
    g1_val = sl.jcs_encode({"link": {"grant": k_g1["xpk"]}}).decode()
    upds_10 = [
        # updates[0] at h=10: registrar-sponsored FIRSTUPDATE (firstupdate_self_funded=False -> owner_authored=False, link.grant=None)
        {
            "block_hash": _h("blk-10"),
            "confirmed_height": 10,
            "firstupdate_self_funded": False,
            "op": "NAME_FIRSTUPDATE",
            "output_script_hex": _fu_script("id/reg-sponsored", "{}", bytes.fromhex(k1["spk"])),
            "owner_authored": False,
            "owner_policy": k1["pol"],
            "prev_owner_sighash_all": False,
            "txid": t0,
            "value": "{}",
            "vout": 0,
        },
        # updates[1] at h=20 (> recent_block_height=15!): custody-breaking transfer K1 -> K2!
        {
            "block_hash": _h("blk-20"),
            "confirmed_height": 20,
            "op": "NAME_UPDATE",
            "output_script_hex": _upd_script("id/reg-sponsored", "{}", bytes.fromhex(k2["spk"])),
            "owner_authored": False,
            "owner_policy": k2["pol"],
            "prev_input": {"sighash_bytes": [0x81], "txid": t0, "vout": 0, "witness_policy": k1["pol"]},
            "prev_owner_sighash_all": False,
            "txid": t1,
            "value": "{}",
            "vout": 0,
        },
        # updates[2] at h=25 (> recent_block_height=15!): transfer back K2 -> K1!
        {
            "block_hash": _h("blk-25"),
            "confirmed_height": 25,
            "op": "NAME_UPDATE",
            "output_script_hex": _upd_script("id/reg-sponsored", "{}", bytes.fromhex(k1["spk"])),
            "owner_authored": False,
            "owner_policy": k1["pol"],
            "prev_input": {"sighash_bytes": [0x81], "txid": t1, "vout": 0, "witness_policy": k2["pol"]},
            "prev_owner_sighash_all": False,
            "txid": t2,
            "value": "{}",
            "vout": 0,
        },
        # updates[3] at h=30 (> recent_block_height=15!): K1 introduces link.grant = G1 (was None at h=15!)
        {
            "block_hash": _h("blk-30"),
            "confirmed_height": 30,
            "op": "NAME_UPDATE",
            "output_script_hex": _upd_script("id/reg-sponsored", g1_val, bytes.fromhex(k1["spk"])),
            "owner_authored": True,
            "owner_policy": k1["pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": t2, "vout": 0, "witness_policy": k1["pol"]},
            "prev_owner_sighash_all": True,
            "txid": t3,
            "value": g1_val,
            "vout": 0,
        },
    ]
    cd_10["names"]["id/reg-sponsored"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 30,
        "owner_policy": k1["pol"],
        "registration": {"txid": t0, "vout": 0},
        "updates": upds_10,
        "value": g1_val,
    }
    nrec_10, nerr_10 = v.resolve_name(
        "id/reg-sponsored",
        sv.ChainView(cd_10),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": t0, "vout": 0},
    )
    assert nerr_10 is None and nrec_10 is not None, nerr_10
    rpol_10, rerr_10 = v.resolve_role_policy(
        nrec_10, "grant", {"m": 1, "pks": [k_g1["xpk"]]}, recent_block_height=15
    )
    # EXPLOIT: Returns (G1, None) despite post-recent_block_height K1->K2->K1 custody break AND None->G1 role introduction!
    assert rerr_10 is None and rpol_10 == {"m": 1, "pks": [k_g1["xpk"]]}, f"F-10 got {(rpol_10, rerr_10)}"

    # Negative Control F-10a: When updates[0] IS self-funded (has_baseline=True at h=10), K1->K2->K1 refuses NAME_OWNER_MISMATCH!
    cd_10_nc = copy.deepcopy(cd_10)
    cd_10_nc["names"]["id/reg-sponsored"]["updates"][0]["firstupdate_self_funded"] = True
    cd_10_nc["names"]["id/reg-sponsored"]["updates"][0]["owner_authored"] = True
    cd_10_nc["names"]["id/reg-sponsored"]["updates"][0]["prev_owner_sighash_all"] = True
    nrec_10_nc, _ = v.resolve_name(
        "id/reg-sponsored",
        sv.ChainView(cd_10_nc),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": t0, "vout": 0},
    )
    assert nrec_10_nc is not None
    rpol_nc_a, rerr_nc_a = v.resolve_role_policy(
        nrec_10_nc, "grant", {"m": 1, "pks": [k_g1["xpk"]]}, recent_block_height=15
    )
    assert rpol_nc_a is None and rerr_nc_a == "NAME_OWNER_MISMATCH", f"NC F-10a got {(rpol_nc_a, rerr_nc_a)}"

    # Negative Control F-10b: Self-funded updates[0] (no transfer) + post-recent_block None->G1 refuses NAME_ROLE_CHANGED!
    cd_10_ncb = copy.deepcopy(cd_10_nc)
    u_intro = copy.deepcopy(upds_10[3])
    u_intro["prev_input"] = {"sighash_bytes": [0x01], "txid": t0, "vout": 0, "witness_policy": k1["pol"]}
    cd_10_ncb["names"]["id/reg-sponsored"]["updates"] = [cd_10_ncb["names"]["id/reg-sponsored"]["updates"][0], u_intro]
    nrec_10_ncb, _ = v.resolve_name(
        "id/reg-sponsored",
        sv.ChainView(cd_10_ncb),
        expected_owner_policy=k1["pol"],
        expected_registration={"txid": t0, "vout": 0},
    )
    assert nrec_10_ncb is not None
    rpol_nc_b, rerr_nc_b = v.resolve_role_policy(
        nrec_10_ncb, "grant", {"m": 1, "pks": [k_g1["xpk"]]}, recent_block_height=15
    )
    assert rpol_nc_b is None and rerr_nc_b == "NAME_ROLE_CHANGED", f"NC F-10b got {(rpol_nc_b, rerr_nc_b)}"

    print("[PASS] poc_c1_09_tier1_history_and_baseline:")
    print(f"  F-09A (P2PKH theft break misses stop-at-h_seg):       REFUSE {err_f09a} (NC P2WPKH break: ADMIT)")
    print(f"  F-09B (_scan_confirmed_0x0b_breaks no stop-at-h_seg): REFUSE {err_09b}")
    print(f"  F-09C (unbroken > max_history_steps kills at_height): REFUSE {err_09c}")
    print(f"  F-10  (has_baseline latch K1->K2->K1 & None->G1):     ADMIT {rpol_10} (NCs: {rerr_nc_a}, {rerr_nc_b})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
