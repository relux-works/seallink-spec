#!/usr/bin/env python3
"""PoC F-10 (NEW-S1-02): NameValue.nostr.names.<other> skips BOTH BIP-340 curve
validation ("ff"*32 >= p) and SL-IDEN-003 role-key disjointness in
_check_name_value_disjointness and full resolve_name, with "_" negative controls.

Zero external network calls. Resolves REPO_ROOT dynamically.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path("/home/agent/seallink-spec-d24-cold-7a6ae2d2")
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def make_chain(nv_obj: dict, reg_tx: str, owner_pol: dict) -> sv.ChainView:
    bh = lambda h: h32(f"poc10-bh-{h}")
    rec = sv.make_name_history(
        "id/alice",
        {"txid": reg_tx, "vout": 0},
        owner_pol,
        nv_obj,
        first_height=80,
        update_height=100,
    )
    for u in rec["updates"]:
        u["block_hash"] = bh(u["confirmed_height"])
    return sv.ChainView(
        {
            "network": "main",
            "genesis": GEN,
            "tip_height": 100,
            "tip_hash": bh(100),
            "tip_header_time": 1500,
            "tip_first_sight": 1500,
            "now": 1500,
            "clock_watermark": 1000,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "best_header_height": 100,
            "comparison_peers": [{"id": "p1", "height": 100, "hash_at_tip": bh(100), "healthy": True}],
            "blocks": {bh(h): h for h in range(70, 101)},
            "names": {"id/alice": rec},
        }
    )


def main() -> None:
    v = sv.Tier1Verifier(require_observation_bracket=False)

    sk_grant = sl.deterministic_privkey("poc10-grant")
    pk_grant = sl.xonly_pubkey(sk_grant)

    sk_owner = sl.deterministic_privkey("poc10-owner")
    owner_cpk = sl.compressed_pubkey(sk_owner)
    owner_xonly = sl.xonly_pubkey(sk_owner)
    owner_pol = {"kind": "key", "pk": owner_cpk}

    sk_nostr_root = sl.deterministic_privkey("poc10-nostr-root")
    pk_nostr_root = sl.xonly_pubkey(sk_nostr_root)

    sk_nostr_other = sl.deterministic_privkey("poc10-nostr-other")
    pk_nostr_other = sl.xonly_pubkey(sk_nostr_other)

    bad_curve_xonly = "ff" * 32  # >= secp256k1 field prime p
    assert sl.is_valid_xonly_pubkey(bad_curve_xonly) is False
    assert sl.is_valid_xonly_pubkey(pk_grant) is True
    assert sl.is_valid_xonly_pubkey(pk_nostr_root) is True

    # =========================================================================
    # 1. Direct _check_name_value_disjointness bypasses on nostr.names.<other>
    # =========================================================================
    nv_bad_curve_other = {"nostr": {"names": {"_": pk_nostr_root, "alice": bad_curve_xonly}}}
    nv_reuse_grant_other = {
        "link": {"grant": pk_grant},
        "nostr": {"names": {"_": pk_nostr_root, "alice": pk_grant}},
    }
    nv_reuse_owner_other = {
        "nostr": {"names": {"_": pk_nostr_root, "alice": owner_xonly}},
    }

    assert v._check_name_value_disjointness(nv_bad_curve_other, owner_pol) is True, (
        "Expected nostr.names.alice='ff'*32 to bypass curve validation"
    )
    assert v._check_name_value_disjointness(nv_reuse_grant_other, owner_pol) is True, (
        "Expected nostr.names.alice == link.grant to bypass SL-IDEN-003 disjointness"
    )
    assert v._check_name_value_disjointness(nv_reuse_owner_other, owner_pol) is True, (
        "Expected nostr.names.alice == owner_xonly to bypass SL-IDEN-003 disjointness"
    )

    # Negative controls on "_" in _check_name_value_disjointness
    nv_bad_curve_root = {"nostr": {"names": {"_": bad_curve_xonly}}}
    nv_reuse_grant_root = {"link": {"grant": pk_grant}, "nostr": {"names": {"_": pk_grant}}}
    nv_reuse_owner_root = {"nostr": {"names": {"_": owner_xonly}}}
    nv_clean = {
        "link": {"grant": pk_grant},
        "nostr": {"names": {"_": pk_nostr_root, "alice": pk_nostr_other}},
    }

    assert v._check_name_value_disjointness(nv_bad_curve_root, owner_pol) is False
    assert v._check_name_value_disjointness(nv_reuse_grant_root, owner_pol) is False
    assert v._check_name_value_disjointness(nv_reuse_owner_root, owner_pol) is False
    assert v._check_name_value_disjointness(nv_clean, owner_pol) is True

    # =========================================================================
    # 2. Full resolve_name end-to-end bypasses & "_" negative controls
    # =========================================================================
    for tag, nv_exploit in (
        ("bad-curve-other", nv_bad_curve_other),
        ("reuse-grant-other", nv_reuse_grant_other),
        ("reuse-owner-other", nv_reuse_owner_other),
    ):
        ch = make_chain(nv_exploit, h32(f"poc10-reg-{tag}"), owner_pol)
        rec, err = v.resolve_name("id/alice", ch)
        assert rec is not None and err is None, (
            f"Expected resolve_name to ADMIT {tag}, got {(rec, err)}"
        )

    # Negative controls in full resolve_name
    for tag, nv_neg in (
        ("bad-curve-root", nv_bad_curve_root),
        ("reuse-grant-root", nv_reuse_grant_root),
        ("reuse-owner-root", nv_reuse_owner_root),
    ):
        ch = make_chain(nv_neg, h32(f"poc10-reg-{tag}"), owner_pol)
        assert v.resolve_name("id/alice", ch) == (None, "NAME_VALUE_INVALID"), (
            f"Negative control {tag} must fail NAME_VALUE_INVALID"
        )

    # Positive-valid negative control in full resolve_name
    ch_clean = make_chain(nv_clean, h32("poc10-reg-clean"), owner_pol)
    rec_clean, err_clean = v.resolve_name("id/alice", ch_clean)
    assert rec_clean is not None and err_clean is None

    print("PASS: poc_10_nostr_names_curve_and_disjointness")


if __name__ == "__main__":
    main()
