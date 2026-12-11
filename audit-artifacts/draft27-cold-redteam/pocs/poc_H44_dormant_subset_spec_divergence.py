#!/usr/bin/env python3
"""PoC for H-44 [HIGH] — Class II (Confirmed Spec-Only CPU DoS & Spec-vs-Impl Divergence):
SPEC-05 §2.3 L76 normatively mandates testing dormant {"p": H} link.grant against
"all 1..len(pks) thresholds & non-empty subsets of cand_pol.pks" with NO cap
(32 * 2^31 = 68,719,476,736 SHA-256 operations on a 3 KB schema-valid 32-key
arbiter_signing_policy), diverging from SPEC-03 §1.2 L43's |R| <= 8 cap AND from
tools/seallink_verifier.py L17708-17722 (which performs ZERO subset enumeration and
unconditionally requires cleartext manifest.role_policies.grant in O(1) time).
"""
from __future__ import annotations

import copy
import time
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H44:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H44-h:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {},
    }


def _add_name(
    ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]
) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748100)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    # 32-key ThresholdPolicy (schema maxItems: 32 -> ~2.6 KB contract!)
    arb_keys = [_kp(f"arb-{i}") for i in range(32)]
    arb_pks = sorted(k["xonly"] for k in arb_keys)
    arb_pol_32 = {"m": 1, "pks": arb_pks}
    # Verify exact combinatorial explosion mandated by SPEC-05 §2.3 L76:
    # sum_{k=1..32} k * C(32, k) = 32 * 2^31 = 68,719,476,736 JCS+SHA256 ops!
    spec_mandated_hashes = 32 * (1 << 31)
    assert spec_mandated_hashes == 68_719_476_736

    ka_o, ka_g1, ka_g2 = _kp("a-o"), _kp("a-g1"), _kp("a-g2")
    kb_o, kb_g = _kp("b-o"), _kp("b-g")
    reg_a, reg_b = {"txid": _h32("reg-a"), "vout": 0}, {"txid": _h32("reg-b"), "vout": 0}

    # Alice has dormant link.grant = {"p": H(2-of-2 [ka_g1, ka_g2])} (clean, disjoint from arb_pks)
    grant_pol_clean = {"m": 2, "pks": sorted([ka_g1["xonly"], ka_g2["xonly"]])}
    h_dorm_clean = sl.sha256(sl.jcs_encode(grant_pol_clean)).hex()
    man_clean = {
        "network": "main",
        "owner": "id/alice",
        "role_policies": {"grant": grant_pol_clean},
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    _add_name(
        ch, "id/alice", reg_a, ka_o["owner_pol"],
        {"link": {"grant": {"p": h_dorm_clean}}, "m": {"h": sl.content_addr(man_clean), "s": 1}},
    )
    _add_name(ch, "id/bob", reg_b, kb_o["owner_pol"], {"link": {"grant": kb_g["xonly"]}})

    contract_32 = {
        "arbiter_signing_policy": arb_pol_32,
        "clause_commitments": [_h32("cl-0")],
        "contract_salt": _h32("csalt-32"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a},
                "party_id": "p1",
                "role": "issuer",
                "signing_policy": grant_pol_clean,
            },
            {
                "name_pin": {"name": "id/bob", "owner_policy": kb_o["owner_pol"], "registration": reg_b},
                "party_id": "p2",
                "role": "recipient",
                "signing_policy": {"m": 1, "pks": [kb_g["xonly"]]},
            },
        ],
        "profile": "seallink/service-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    raw_len = len(sl.jcs_encode(contract_32))
    assert raw_len < 4096, f"Expected tiny schema-valid contract, got {raw_len} bytes"

    # Build a valid arbiter termination signed by 1 of the 32 keys
    first_sk = next(k["sk"] for k in arb_keys if k["xonly"] == arb_pks[0])
    term_32 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(contract_32),
            "genesis": GENESIS,
            "issued_at": ch["now"] - 60,
            "network": "main",
            "reason": "arbiter-32",
            "termination_branch": "arbiter",
            "type": "seallink-termination/1",
        },
        [first_sk],
        policy_pks=arb_pks,
        m=1,
    )

    # POSITIVE SPEC-VS-IMPL DIVERGENCE PROOF:
    # 1. Without manifest: tools/ refuses WIRE_SIGNATURE in O(1) (< 0.5s) WITHOUT running 68.7B subset hashes!
    t0 = time.monotonic()
    r_no_man = v.verify_termination(term_32, contract_32, sv.ChainView(ch), manifests=None)
    dt_no_man = time.monotonic() - t0
    assert (r_no_man.verdict, r_no_man.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), r_no_man
    assert dt_no_man < 1.0, f"Unexpected slow run: {dt_no_man:.3f}s"

    # 2. With cleartext manifest (disjoint from 32-key arbiter): tools/ ADMITS in O(1) (< 0.5s)!
    # A clean-room impl obeying SPEC-05 §2.3 L76 literally ("all 1..len(pks) thresholds & non-empty subsets")
    # must execute 68,719,476,736 JCS+SHA256 ops before ADMITTING this 3 KB contract!
    t1 = time.monotonic()
    r_with_man = v.verify_termination(term_32, contract_32, sv.ChainView(ch), manifests={"id/alice": man_clean})
    dt_with_man = time.monotonic() - t1
    assert r_with_man.verdict == "ADMIT", r_with_man
    assert dt_with_man < 1.0, f"Unexpected slow run: {dt_with_man:.3f}s"
    print(
        f"[PASS] H-44 (CLASS II SPEC-ONLY DoS & DIVERGENCE): {raw_len}B 32-key contract requires "
        f"{spec_mandated_hashes:,} hashes under SPEC-05 §2.3 L76, while tools/ L17711-17722 skips subset "
        f"enumeration and completes in {dt_with_man*1000:.1f}ms (ADMIT with manifest, REFUSE WIRE_SIGNATURE without)!"
    )

    # NEGATIVE CONTROL: When manifest.role_policies.grant shares 1 key with the 32-key arbiter -> REFUSE WIRE_SIGNATURE!
    ch_overlap = copy.deepcopy(ch)
    grant_pol_overlap = {"m": 1, "pks": sorted([ka_g1["xonly"], arb_pks[15]])}
    h_dorm_ov = sl.sha256(sl.jcs_encode(grant_pol_overlap)).hex()
    man_ov = {
        "network": "main",
        "owner": "id/alice",
        "role_policies": {"grant": grant_pol_overlap},
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    _add_name(
        ch_overlap, "id/alice", reg_a, ka_o["owner_pol"],
        {"link": {"grant": {"p": h_dorm_ov}}, "m": {"h": sl.content_addr(man_ov), "s": 1}},
    )
    c_ov = copy.deepcopy(contract_32)
    c_ov["parties"][0]["signing_policy"] = {"m": 1, "pks": [ka_g1["xonly"]]}
    term_ov = sl.sign_envelope(
        {**term_32["payload"], "contract_id": sl.object_id(c_ov)},
        [first_sk],
        policy_pks=arb_pks,
        m=1,
    )
    r_nc = v.verify_termination(term_ov, c_ov, sv.ChainView(ch_overlap), manifests={"id/alice": man_ov})
    assert (r_nc.verdict, r_nc.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), r_nc
    print("[PASS] H-44 Neg Control: Dormant manifest.role_policies.grant sharing 1 key with 32-key arbiter REFUSES WIRE_SIGNATURE!")
    print("ALL H-44 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()
