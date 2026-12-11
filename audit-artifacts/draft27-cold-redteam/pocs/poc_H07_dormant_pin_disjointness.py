#!/usr/bin/env python3
"""
PoC for H-07 [Class I — MEDIUM]: SL-IDEN-003 Dormant {"p": H} Disjointness Gaps
in resolve_name / resolve_manifest (Cross-Role Unions & Size-3..7 Subsets of
>=9-Key owner_policy) + Class II Spec Gaps (session-open op="close" & refusal-codes.json).

Citations:
  - spec/SPEC-03-identity-and-custody.md §1.1-1.2 (SL-IDEN-003, L23, L43)
  - registry/refusal-codes.json (NAME_VALUE_INVALID, L39)
  - tools/seallink_verifier.py _dormant_pin_collides (L4064-4111), _check_name_value_disjointness (L4114-4171)
"""

from __future__ import annotations

from pathlib import Path

import seallink_ref as sl
import seallink_verifier as sv

NOW = 1_770_000_000
TIP = 750_000


def _bh(h: int) -> str:
    return sl.sha256(f"h07-blk-{h}".encode("utf-8")).hex()


def _make_chain_with_name(v: sv.Tier1Verifier, name: str, reg_tag: bytes, owner_pol: dict, val_obj: dict) -> sv.ChainView:
    blks = {_bh(h): h for h in range(TIP - 3000, TIP + 1)}
    btimes = {str(h): (NOW - 300) - (TIP - h) * 600 for h in range(TIP - 3000, TIP + 1)}
    reg = {"txid": sl.sha256(reg_tag).hex(), "vout": 0}
    nrec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=749000)
    for u in nrec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = btimes[str(uh)]
    return sv.ChainView(
        {
            "network": v.pinned_network,
            "genesis": v.pinned_genesis,
            "tip_height": TIP,
            "tip_hash": _bh(TIP),
            "tip_header_time": NOW - 60,
            "tip_first_sight": NOW - 30,
            "now": NOW,
            "clock_watermark": NOW - 100,
            "tip_median_time_past": NOW - 300,
            "credible_utc_interval": [NOW - 10, NOW + 10],
            "best_header_height": TIP,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "observation_bracket": {
                "consistent": True,
                "start": {"height": TIP, "hash": _bh(TIP)},
                "end": {"height": TIP, "hash": _bh(TIP)},
            },
            "comparison_peers": [
                {"id": "p1", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
                {"id": "p2", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
            ],
            "blocks": blks,
            "block_times": btimes,
            "names": {name: nrec},
            "txs": {},
            "utxos": {},
            "manifests": {},
        }
    )


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"
    v = sv.Tier1Verifier(require_jsonschema=True)

    owner_sk = sl.deterministic_privkey("poc-h07-owner")
    owner_pol = {"kind": "key", "pk": sl.compressed_pubkey(owner_sk)}
    k_owner_x = owner_pol["pk"][2:]
    grant_pk = sl.xonly_pubkey(sl.deterministic_privkey("poc-h07-grant"))

    # --- Positive Exploit 1: Dormant {"p": H} over cross-role union {k_owner, k_grant} passes resolve_name ---
    cross_pol = {"m": 1, "pks": sorted([k_owner_x, grant_pk])}
    cross_pin_h = sl.sha256(sl.jcs_encode(cross_pol)).hex()
    ch_cross = _make_chain_with_name(v, "id/cross", b"h07-cross", owner_pol, {"link": {"grant": grant_pk, "cred": {"p": cross_pin_h}}})
    rec_cross, err_cross = v.resolve_name("id/cross", ch_cross)
    assert err_cross is None and rec_cross is not None, f"Expected cross-role dormant pin ADMIT, got {err_cross}"
    print("PASS [positive-1]: Dormant link.cred={p: H(1-of-2 [k_owner, k_grant])} (both keys public on-chain!) bypasses resolve_name SL-IDEN-003 check -> ADMIT")

    # --- Positive Exploit 2: Dormant {"p": H} over size-3 subset of 9-key multisig owner_policy passes resolve_name ---
    own9_pks = sorted([sl.compressed_pubkey(sl.deterministic_privkey(f"poc-h07-own9-{i}")) for i in range(9)])
    own9_pol = {"kind": "multisig", "m": 5, "pks": own9_pks}
    sub3_xs = sorted([pk[2:] for pk in own9_pks[:3]])
    sub3_pin_h = sl.sha256(sl.jcs_encode({"m": 2, "pks": sub3_xs})).hex()
    ch_sub3 = _make_chain_with_name(v, "id/sub3", b"h07-sub3", own9_pol, {"link": {"grant": grant_pk, "cred": {"p": sub3_pin_h}}})
    rec_sub3, err_sub3 = v.resolve_name("id/sub3", ch_sub3)
    assert err_sub3 is None and rec_sub3 is not None, f"Expected size-3 subset dormant pin ADMIT, got {err_sub3}"
    print("PASS [positive-2]: Dormant link.cred={p: H(2-of-3 subset of 9-key owner_policy)} bypasses _dormant_pin_collides (n>=9 checks only sizes 1,2,n-1,n) -> ADMIT")

    # Confirm spec/registry Class II omissions
    spec03_txt = Path("spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
    assert "seallink-session-open/1" not in spec03_txt.splitlines()[42]  # L43 omits session-open op="close"

    # --- Negative Controls: Size-2 subset of same 9-key owner_policy & orphan nostr.relays collision refused NAME_VALUE_INVALID ---
    sub2_xs = sorted([pk[2:] for pk in own9_pks[:2]])
    sub2_pin_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": sub2_xs})).hex()
    ch_sub2 = _make_chain_with_name(v, "id/sub2", b"h07-sub2", own9_pol, {"link": {"grant": grant_pk, "cred": {"p": sub2_pin_h}}})
    _, err_sub2 = v.resolve_name("id/sub2", ch_sub2)
    assert err_sub2 == "NAME_VALUE_INVALID", f"Control size-2 subset expected NAME_VALUE_INVALID, got {err_sub2}"

    ch_nr = _make_chain_with_name(
        v, "id/nr", b"h07-nr", owner_pol,
        {"link": {"grant": grant_pk}, "nostr": {"relays": {k_owner_x: ["wss://relay.example.com"]}}},
    )
    _, err_nr = v.resolve_name("id/nr", ch_nr)
    assert err_nr == "NAME_VALUE_INVALID", f"Control orphan nostr.relays collision expected NAME_VALUE_INVALID, got {err_nr}"

    # When cross-role dormant pin IS revealed to resolve_role_policy, tools/ catches it:
    _, err_rev = v.resolve_role_policy(rec_cross, "cred", cross_pol)
    assert err_rev == "NAME_VALUE_INVALID", f"Control revealed cross_pol expected NAME_VALUE_INVALID, got {err_rev}"
    print("PASS [negative-control]: Size-2 subset of 9-key owner_policy, orphan nostr.relays key collision, and revealed resolve_role_policy are all refused NAME_VALUE_INVALID")


if __name__ == "__main__":
    main()
