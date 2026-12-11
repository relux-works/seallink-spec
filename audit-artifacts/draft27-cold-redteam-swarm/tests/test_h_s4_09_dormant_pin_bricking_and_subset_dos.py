#!/usr/bin/env python3
"""H-S4-09 Counterexample: D26-FORK-2 manifest-free dormant {"p": H} party bricking & 2^32 spec DoS (Badge I + II, tier-2).

Demonstrates:
  1. Badge I (live bricking in tools/seallink_verifier.py L17708-17722):
     An honest autonomous named party `id/alice` publishes a valid, manifest-free dormant `{"p": H}`
     `link.grant` pin on-chain (100% valid per schemas/name-value.schema.json, `m` omitted) whose
     exact cleartext preimage `{"m": 2, "pks": [K_a1, K_a2]}` is ALREADY disclosed in
     `contract.parties[0].signing_policy` and completely disjoint from neutral moderator `K_mod`.
     Because `_check_neutral_policy_disjoint_from_parties` (L17711-17720) unconditionally requires
     `resolve_manifest(...)` disclosure via `manifests` and NEVER recognizes `party.signing_policy`
     as a valid cleartext preimage of `H`, `verify_verdict` (and `verify_contract_assents` /
     `verify_termination`) refuses `WIRE_SIGNATURE` — bricking EVERY manifest-free dormant-pin party!
  2. Badge II (spec-only algorithmic DoS in SPEC-05 §2.3(3) L76):
     SPEC-05 §2.3(3) L76 literally mandates checking `H == SHA256(JCS({"m": k, "pks": sorted(S)}))`
     for every `1 <= k <= len(cand_pol.pks)` and every non-empty subset `S <= cand_pol.pks`
     (`32 * (2^32 - 1) = 1.37e11` hashes on a valid 32-key arbiter_signing_policy!), which tools/
     omits in favor of mandatory manifest lookup.
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-09:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-09:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    k_a_own = _kp("alice-own")
    k_a1, k_a2 = _kp("alice-g1"), _kp("alice-g2")
    k_b = _kp("bob-g")
    k_mod = _kp("neutral-mod")

    a_own_pol = {"kind": "key", "pk": k_a_own["comp"]}
    a_reg = {"txid": _h32("alice-reg"), "vout": 0}
    a_grant_pol = {"m": 2, "pks": sorted([k_a1["xonly"], k_a2["xonly"]])}
    a_dorm_h = sl.sha256(sl.jcs_encode(a_grant_pol)).hex()

    # Manifest-free Namecoin value (valid per name-value.schema.json!)
    nv_no_manifest = {"link": {"grant": {"p": a_dorm_h}}}
    _must_schema("schemas/name-value.schema.json", nv_no_manifest, "nv_no_manifest")

    # Manifest-backed Namecoin value for regression control
    manifest = {
        "network": "main",
        "owner": "id/alice",
        "role_policies": {"grant": a_grant_pol},
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    _must_schema("schemas/manifest.schema.json", manifest, "manifest")
    nv_with_manifest = {"link": {"grant": {"p": a_dorm_h}}, "m": {"h": sl.content_addr(manifest), "s": 1}}
    _must_schema("schemas/name-value.schema.json", nv_with_manifest, "nv_with_manifest")

    def _mk_ch(nv_obj: dict[str, Any]) -> dict[str, Any]:
        ch = _make_chain(tip, now)
        nh = sv.make_name_history("id/alice", a_reg, a_own_pol, nv_obj, first_height=92, update_height=95)
        for u in nh["updates"]:
            u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
        ch["names"]["id/alice"] = nh
        return ch

    a_pin = {"name": "id/alice", "owner_policy": a_own_pol, "registration": a_reg}
    rules_sha = _h32("rules")
    contract = {
        "clause_commitments": [_h32("cl0")],
        "contract_salt": _h32("salt"),
        "genesis": GENESIS_MAIN,
        "moderation": {"moderator_key": k_mod["xonly"], "moderator_kind": "organization", "rules_sha256": rules_sha},
        "network": "main",
        "parties": [
            {"name_pin": a_pin, "party_id": "alice", "role": "issuer", "signing_policy": a_grant_pol},
            {"party_id": "bob", "role": "counterparty", "signing_policy": {"m": 1, "pks": [k_b["xonly"]]}},
        ],
        "profile": "org.example/mod-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 100},
    }
    _must_schema("schemas/contract.schema.json#/$defs/Contract", contract, "contract")

    vp = {
        "contract_id": sl.object_id(contract),
        "genesis": GENESIS_MAIN,
        "grant_id": _h32("g1"),
        "network": "main",
        "ordinal": 1,
        "request_salted_sha256": _h32("req"),
        "response_salted_sha256": _h32("resp"),
        "rules_sha256": rules_sha,
        "tip_height": tip,
        "type": "seallink-verdict/1",
        "violated_rule": "rule-1",
    }
    verdict = sl.sign_envelope(vp, [k_mod["sk"]])
    _must_schema("schemas/contract.schema.json#/$defs/Verdict", verdict, "verdict")

    return {
        "ch_no_man": _mk_ch(nv_no_manifest),
        "ch_with_man": _mk_ch(nv_with_manifest),
        "contract": contract,
        "manifest": manifest,
        "verdict": verdict,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # With manifest published & supplied, the exact same dormant {"p": H} party & neutral moderator ADMIT!
    r_man = ver.verify_verdict(
        fx["verdict"], fx["contract"], sv.ChainView(fx["ch_with_man"]), manifests={"id/alice": fx["manifest"]}
    )
    assert r_man.verdict == "ADMIT", f"Manifest-disclosed dormant pin control failed: {r_man}"


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Without a manifest (valid manifest-free dormant {"p": H} whose EXACT preimage is ALREADY disclosed
    # right inside contract.parties[0].signing_policy and completely disjoint from K_mod!), verify_verdict
    # unconditionally refuses WIRE_SIGNATURE — bricking every manifest-free dormant-pin party!
    r_noman = ver.verify_verdict(fx["verdict"], fx["contract"], sv.ChainView(fx["ch_no_man"]))
    assert r_noman.verdict == "ADMIT", (
        f"H-S4-09 GAP: Honest manifest-free dormant {{\"p\": H}} party whose exact preimage is already "
        f"disclosed in contract.parties[0].signing_policy (disjoint from moderator_key) was BRICKED by "
        f"verify_verdict with {r_noman.verdict}({r_noman.refusal_code}) at L17711-17720 (plus SPEC-05 "
        f"§2.3(3) L76 specifies unbounded 2^32 subset enumeration DoS omitted by tools/)!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)
