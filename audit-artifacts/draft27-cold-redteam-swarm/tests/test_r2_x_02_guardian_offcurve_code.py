#!/usr/bin/env python3
"""
Standalone Counterexample Test — R2-X-02 (Badge I, tier-2)

Gap: Tier1Verifier.verify_wire_bytes() checks `sl.is_valid_compressed_pubkey(ks_g["a"])`
inside Step 9b.1 `_check_wire_semantics_pre_key()` (returning `WIRE_MEMBER`) strictly BEFORE
Step 9b.3 `_collect_curve_key_errors()` (returning `WIRE_KEY`), causing a Draft 2020-12
schema-valid `seallink-guardian/1` with an off-curve 66-hex `active_policy.keys.a` to refuse
`WIRE_MEMBER` instead of `WIRE_KEY` (contradicting SPEC-01 §7 Step 9b.3 and diverging from
an identical off-curve 66-hex `active_policy.keys.b`, which refuses `WIRE_KEY`).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve()
    for parent in [cur.parent, *cur.parents]:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Could not locate seallink-spec repository root")


REPO_ROOT = _find_repo_root()
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
import seallink_ref as sl
import seallink_verifier as sv


def _assert_draft202012_valid(instance: dict) -> None:
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
        (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
    ):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    target_doc = json.loads((REPO_ROOT / "schemas" / "guardian.schema.json").read_text(encoding="utf-8"))
    val = Draft202012Validator(
        {"$ref": f"{target_doc['$id']}#/$defs/GuardianRecord"},
        registry=Registry().with_resources(resources),
    )
    errs = list(val.iter_errors(instance))
    assert not errs, f"Fixture failed Draft 2020-12 GuardianRecord schema: {errs[0].message}"


def _build_guardian_records() -> tuple[dict, dict, dict]:
    sk1 = sl.sha256(b"r2-x-02-issuer")
    pk1_x = sl.xonly_pubkey(sk1)
    pk1_comp = sl.compressed_pubkey(sk1)
    sk2 = sl.sha256(b"r2-x-02-guardian")
    pk2_comp = sl.compressed_pubkey(sk2)
    a_valid, b_valid = sorted([pk1_comp, pk2_comp])
    off_curve_low = "02" + "ff" * 32
    off_curve_high = "03" + "ff" * 32
    assert not sl.is_valid_compressed_pubkey(off_curve_low)
    assert not sl.is_valid_compressed_pubkey(off_curve_high)
    assert off_curve_low < b_valid and a_valid < off_curve_high

    gen = "00" * 32
    tx0 = "aa" * 32
    base_payload = {
        "type": "seallink-guardian/1",
        "network": "main",
        "genesis": gen,
        "activation_mode": "initial",
        "origin_id": "55" * 32,
        "issuer": {
            "name": "id/issuer",
            "owner_policy": {"kind": "key", "pk": pk1_comp},
            "registration": {"txid": tx0, "vout": 0},
            "role_policy": {"m": 1, "pks": [pk1_x]},
        },
        "slot": 1,
        "revision": 1,
        "guardian": {
            "name": "id/guard",
            "owner_policy": {"kind": "key", "pk": pk2_comp},
            "registration": {"txid": "bb" * 32, "vout": 0},
        },
        "prev_outpoint": {"txid": tx0, "vout": 0},
        "active_vout": 0,
        "active_policy": {"kind": "branch", "template": "either_of_2", "keys": {"a": a_valid, "b": b_valid}},
        "term": {"mode": "indefinite"},
    }
    rec_valid = sl.sign_envelope(base_payload, [sk1])
    rec_off_b = sl.sign_envelope(
        {**base_payload, "active_policy": {"kind": "branch", "template": "either_of_2", "keys": {"a": a_valid, "b": off_curve_high}}},
        [sk1],
    )
    rec_off_a = sl.sign_envelope(
        {**base_payload, "active_policy": {"kind": "branch", "template": "either_of_2", "keys": {"a": off_curve_low, "b": b_valid}}},
        [sk1],
    )
    for rec in (rec_valid, rec_off_b, rec_off_a):
        _assert_draft202012_valid(rec)
    return rec_valid, rec_off_b, rec_off_a


def test_regression_control() -> None:
    """Valid GuardianRecord admits, and off-curve 66-hex keys.b refuses WIRE_KEY at Step 9b.3."""
    v = sv.Tier1Verifier(require_jsonschema=True)
    rec_valid, rec_off_b, _ = _build_guardian_records()

    ok_v, res_v = v.verify_wire_bytes(sl.jcs_encode(rec_valid))
    assert ok_v is True and isinstance(res_v, dict), f"Valid GuardianRecord failed: {res_v}"

    ok_b, res_b = v.verify_wire_bytes(sl.jcs_encode(rec_off_b))
    assert (ok_b, res_b) == (False, "WIRE_KEY"), (
        f"Off-curve active_policy.keys.b should refuse WIRE_KEY, got {(ok_b, res_b)!r}"
    )


def test_demonstration_gap() -> None:
    """SPEC-01 §7 Step 9b.3 requires off-curve 66-hex active_policy.keys.a to refuse WIRE_KEY (not WIRE_MEMBER)."""
    v = sv.Tier1Verifier(require_jsonschema=True)
    _, _, rec_off_a = _build_guardian_records()

    ok_a, res_a = v.verify_wire_bytes(sl.jcs_encode(rec_off_a))
    assert (ok_a, res_a) == (False, "WIRE_KEY"), (
        f"R2-X-02 CONFIRMED: off-curve 66-hex active_policy.keys.a in Draft 2020-12 schema-valid "
        f"seallink-guardian/1 returned {(ok_a, res_a)!r} instead of (False, 'WIRE_KEY') because "
        f"_check_wire_semantics_pre_key() calls is_valid_compressed_pubkey() at Step 9b.1 returning WIRE_MEMBER."
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED NON-ASSERTION ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: demonstration gap did not reproduce!", file=sys.stderr)
    sys.exit(3)
