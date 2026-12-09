#!/usr/bin/env python3
"""
PoC for H-S2-14 (Class I + Class II, MEDIUM):
1. Class I (`tools/seallink_verifier.py:3404-3417, 3921-3925`):
   - `_check_name_value_disjointness` checks dormant `{"p": H}` pins ONLY against singletons `[k]`
     and the FULL `owner_policy` keyset `op_xs`, allowing a 2-key proper subset of a 2-of-3 cold
     `owner_policy` (`{"m": 2, "pks": [x1, x2]}`) to pass as a dormant `link.cred` pin!
   - `resolve_role_policy` (L3922-3924) checks a revealed multi-key role policy `rpks` against
     dormant `other_pin_hashes` ONLY as singletons `[k]`, allowing `link.grant = {"m": 1, "pks": [a, b]}`
     to ADMIT alongside a dormant `link.cred = {"p": H({"m": 2, "pks": [a, b]})}` reusing the exact same keys!
2. Class II (`tools/seallink_ref.py:2507` + `SPEC-02 §3.2` vs `SPEC-03 §1.2`):
   - `compile_script_policy` rejects schema-valid `either_of_2(a=2-of-2, b=2-of-3)` (when `JCS(a) < JCS(b)`)
     via undocumented D19-DEC-7D check while accepting `either_of_2(a=2-of-3, b=2-of-2)`.
   - Superseded historical `{"Link":1}` triggers `WIRE_DUPLICATE` (SPEC-02 §3.2) while superseded
     `{"link":"not-an-object"}` is accepted (SPEC-03 §1.2 / D20-DEC-5).
"""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, enforce_schemas=True, require_jsonschema=True)

    # =========================================================================
    # PART 1A (CLASS I): Dormant 2-key proper-subset pin of 2-of-3 cold owner_policy
    # bypasses _check_name_value_disjointness (tools/seallink_verifier.py:3404-3417)!
    # =========================================================================
    owner_pks = sorted([
        sl.compressed_pubkey(sl.sha256(b"h-s2-14-o1")),
        sl.compressed_pubkey(sl.sha256(b"h-s2-14-o2")),
        sl.compressed_pubkey(sl.sha256(b"h-s2-14-o3")),
    ])
    owner_pol = {"kind": "multisig", "m": 2, "pks": owner_pks}
    owner_xs = sorted([pk[2:] for pk in owner_pks])
    k_grant = sl.xonly_pubkey(sl.sha256(b"h-s2-14-grant"))

    # Dormant pin reuses 2 of the 3 cold owner keys [owner_xs[0], owner_xs[1]]!
    subset_pol = {"m": 2, "pks": owner_xs[:2]}
    h_subset = sl.sha256(sl.jcs_encode(subset_pol)).hex()
    val_subset = {"link": {"grant": k_grant, "cred": {"p": h_subset}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", val_subset, require_jsonschema=True) is None
    # Positive exploit: _check_name_value_disjointness ADMITS the 2-key owner subset pin!
    assert v._check_name_value_disjointness(val_subset, owner_pol) is True

    # Negative control: Full 3-key set pin IS rejected at L3415!
    h_full = sl.sha256(sl.jcs_encode({"m": 2, "pks": owner_xs})).hex()
    assert v._check_name_value_disjointness({"link": {"grant": k_grant, "cred": {"p": h_full}}}, owner_pol) is False

    # =========================================================================
    # PART 1B (CLASS I): Cross-threshold dormant pin collision in resolve_role_policy (L3922-3924)
    # link.grant reveals {"m": 1, "pks": [a, b]} while dormant link.cred pins {"m": 2, "pks": [a, b]}!
    # =========================================================================
    ab_xs = sorted([
        sl.xonly_pubkey(sl.sha256(b"h-s2-14-ab1")),
        sl.xonly_pubkey(sl.sha256(b"h-s2-14-ab2")),
    ])
    pol_m1 = {"m": 1, "pks": ab_xs}
    pol_m2 = {"m": 2, "pks": ab_xs}
    h_m1 = sl.sha256(sl.jcs_encode(pol_m1)).hex()
    h_m2 = sl.sha256(sl.jcs_encode(pol_m2)).hex()
    assert h_m1 != h_m2

    val_cross = {"link": {"grant": {"p": h_m1}, "cred": {"p": h_m2}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", val_cross, require_jsonschema=True) is None
    spk_o, _ = sl.compile_script_policy(owner_pol)
    t0 = sl.sha256(b"h-s2-14-t0").hex()
    bh100 = sl.sha256(b"h-s2-14-b100").hex()
    cv_cross = sv.ChainView({
        "network": "regtest", "genesis": gen, "tip_height": 100, "tip_hash": bh100, "now": 1700001000,
        "blocks": {bh100: 100}, "txs": {},
        "names": {
            "id/cross-pin": {
                "registration": {"txid": t0, "vout": 0},
                "updates": [{
                    "op": "NAME_FIRSTUPDATE", "txid": t0, "vout": 0, "confirmed_height": 100, "block_hash": bh100,
                    "owner_policy": owner_pol, "firstupdate_self_funded": True,
                    "output_script_hex": sl.encode_name_output(
                        "NAME_FIRSTUPDATE", spk_o, name=b"id/cross-pin", rand=b"\x14" * 20, value=sl.jcs_encode(val_cross)
                    ).hex(),
                }],
            }
        },
    })
    nrec_c, err_c = v.resolve_name("id/cross-pin", cv_cross)
    assert err_c is None and nrec_c is not None
    # Positive exploit: resolve_role_policy ADMITS pol_m1 despite dormant link.cred pinning exact same keys [a, b] with m=2!
    rp_c, rerr_c = v.resolve_role_policy(nrec_c, "grant", presented_role_policy=pol_m1)
    assert (rp_c, rerr_c) == (pol_m1, None), f"Expected Class I cross-threshold pin bypass, got {(rp_c, rerr_c)}"

    # Negative control: Singleton dormant pin H({"m":1,"pks":[ab_xs[0]]}) IS caught at L3923 -> NAME_VALUE_INVALID!
    h_single = sl.sha256(sl.jcs_encode({"m": 1, "pks": [ab_xs[0]]})).hex()
    nrec_c_ctrl = {**nrec_c, "_value_obj": {"link": {"grant": {"p": h_m1}, "cred": {"p": h_single}}}}
    assert v.resolve_role_policy(nrec_c_ctrl, "grant", presented_role_policy=pol_m1) == (None, "NAME_VALUE_INVALID")

    # =========================================================================
    # PART 2 (CLASS II): Undocumented either_of_2(a=2-of-2, b=2-of-3) ban (seallink_ref.py:2507)
    # & superseded historical name-value contradiction (SPEC-02 §3.2 vs SPEC-03 §1.2)
    # =========================================================================
    # Construct 2-of-2 and 2-of-3 BranchKeySpecs with canonical JCS order 2-of-2 < 2-of-3:
    # Since both start with `{"m":2,"pks":[`, pick 2-of-2's first pk < 2-of-3's first pk!
    pks_5 = sorted([sl.compressed_pubkey(sl.sha256(f"h-s2-14-br-{i}".encode())) for i in range(5)])
    br_2of2 = {"m": 2, "pks": [pks_5[0], pks_5[1]]}
    br_2of3 = {"m": 2, "pks": [pks_5[2], pks_5[3], pks_5[4]]}
    assert sl._branch_spec_sort_key(br_2of2) < sl._branch_spec_sort_key(br_2of3)
    pol_e2_a22 = {"kind": "branch", "template": "either_of_2", "keys": {"a": br_2of2, "b": br_2of3}}
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/ScriptPolicy", pol_e2_a22, require_jsonschema=True) is None
    try:
        sl.compile_script_policy(pol_e2_a22)
        raise AssertionError("Expected undocumented D19-DEC-7D rejection for either_of_2(a=2-of-2, b=2-of-3)")
    except ValueError as exc:
        assert str(exc) == "CHAIN_SCRIPT_UNSUPPORTED"
    # Negative control: Swapping key order so 2-of-3 sorts BEFORE 2-of-2 compiles cleanly!
    br_2of3_lo = {"m": 2, "pks": [pks_5[0], pks_5[1], pks_5[2]]}
    br_2of2_hi = {"m": 2, "pks": [pks_5[3], pks_5[4]]}
    assert sl._branch_spec_sort_key(br_2of3_lo) < sl._branch_spec_sort_key(br_2of2_hi)
    spk_e2_ok, _ = sl.compile_script_policy({"kind": "branch", "template": "either_of_2", "keys": {"a": br_2of3_lo, "b": br_2of2_hi}})
    assert len(spk_e2_ok) == 34

    # Superseded historical value contradiction: {"Link":1} -> WIRE_DUPLICATE vs {"link":"bad"} -> ADMIT!
    t1 = sl.sha256(b"h-s2-14-sup-t1").hex()
    u0_link_case = {
        "op": "NAME_FIRSTUPDATE", "txid": t0, "vout": 0, "confirmed_height": 100, "block_hash": bh100,
        "owner_policy": owner_pol, "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_o, name=b"id/sup", rand=b"\x14" * 20, value=b'{"Link":1}').hex(),
    }
    u0_link_bad = {
        **u0_link_case,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_o, name=b"id/sup", rand=b"\x14" * 20, value=b'{"link":"bad"}').hex(),
    }
    u1_clean = {
        "op": "NAME_UPDATE", "txid": t1, "vout": 0, "confirmed_height": 100, "block_hash": bh100,
        "owner_policy": owner_pol,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_o, name=b"id/sup", value=sl.jcs_encode({"link": {"grant": k_grant}})).hex(),
        "prev_input": {"txid": t0, "vout": 0, "witness_policy": owner_pol, "sighash_bytes": [0x01]},
    }
    cv_sup_case = sv.ChainView({"network": "regtest", "genesis": gen, "tip_height": 100, "tip_hash": bh100, "now": 1700001000, "blocks": {bh100: 100}, "txs": {}, "names": {"id/sup": {"registration": {"txid": t0, "vout": 0}, "updates": [u0_link_case, u1_clean]}}})
    cv_sup_bad = sv.ChainView({"network": "regtest", "genesis": gen, "tip_height": 100, "tip_hash": bh100, "now": 1700001000, "blocks": {bh100: 100}, "txs": {}, "names": {"id/sup": {"registration": {"txid": t0, "vout": 0}, "updates": [u0_link_bad, u1_clean]}}})
    assert v.resolve_name("id/sup", cv_sup_case) == (None, "WIRE_DUPLICATE")
    assert v.resolve_name("id/sup", cv_sup_bad)[1] is None

    print("PASS H-S2-14 (Class I + Class II, MEDIUM): Confirmed SL-IDEN-003 dormant 2-key subset & cross-threshold pin bypasses (L3404-3417, L3921-3925) + Class II either_of_2(a=2-of-2) & superseded-value contradictions.")


if __name__ == "__main__":
    main()
