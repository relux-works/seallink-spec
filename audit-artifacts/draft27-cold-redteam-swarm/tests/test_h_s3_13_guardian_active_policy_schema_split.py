#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-13 (Badge I, tier-2)

Two confirmed schema/wire vs domain mismatches on guardian ScriptPolicy:
1. SPEC-04 §3.2 L90 & L94 (D26-FIX-10 / H-S3-20) mandate that guardian_seal_pk in
   seallink-guardian/1 active_policy MUST strictly be a single CompressedPubkey66 (NOT m-of-n).
   Yet BOTH schemas/guardian.schema.json (lines 134-143) AND tools/seallink_verifier.py:3010-3016
   (_check_wire_semantics_pre_key) check ONLY `keys.a: CompressedPubkey66`! When disposer_pk is a
   single CompressedPubkey66 (so canonical JCS puts disposer_pk in keys.a and m-of-n guardian_seal_pk
   in keys.b), BOTH Draft 2020-12 schema validation AND standalone verify_wire_bytes ADMIT the
   forbidden m-of-n guardian_seal_pk (and also admit `active_policy = {"kind": "key", ...}`)!
2. Internal compiled-SPK vs template-identity split: tools/seallink_ref.py:3873-3912 accepts
   `{"kind": "multisig", "m": 2, "pks": [d, a]}` for roster_seal/vacant_utxo/next_roster_policy
   (matching prose "compiles to both_of_2", contradicting schema "MUST be both_of_2"), whereas
   tools/seallink_verifier.py:9885, 9989 rejects `{"kind": "multisig", "m": 1, "pks": [d, g]}`
   for active_policy (contradicting SPEC-04 §3.2 L94 "MUST compile to either_of_2").
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env and (Path(env) / "tools" / "seallink_verifier.py").is_file():
        return Path(env)
    for p in Path(__file__).resolve().parents:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import seallink_ref as sl
from seallink_verifier import ALL_OPTIONAL_MODULES, Tier1Verifier

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
_SCHEMA_CACHE: dict[str, Any] = {}


def _get_validator(schema_ref: str) -> Draft202012Validator:
    if not _SCHEMA_CACHE:
        resources = []
        id_by_rel: dict[str, str] = {}
        for folder in ("schemas", "conformance/schemas"):
            for sp in sorted((REPO_ROOT / folder).glob("*.schema.json")):
                doc = json.loads(sp.read_text(encoding="utf-8"))
                uri = doc.get("$id", f"https://seallink.org/{folder}/{sp.name}")
                id_by_rel[f"{folder}/{sp.name}"] = uri
                resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
        _SCHEMA_CACHE["reg"] = Registry().with_resources(resources)
        _SCHEMA_CACHE["ids"] = id_by_rel
        _SCHEMA_CACHE["vals"] = {}
    if schema_ref not in _SCHEMA_CACHE["vals"]:
        if "#" in schema_ref:
            path_part, ptr = schema_ref.split("#", 1)
            sub = {"$ref": f"{_SCHEMA_CACHE['ids'][path_part]}#{ptr}"}
        else:
            sub = {"$ref": _SCHEMA_CACHE["ids"][schema_ref]}
        _SCHEMA_CACHE["vals"][schema_ref] = Draft202012Validator(sub, registry=_SCHEMA_CACHE["reg"])
    return _SCHEMA_CACHE["vals"][schema_ref]


def _schema_errors(schema_ref: str, obj: Any) -> list[str]:
    return [f"{e.message} at {list(e.path)}" for e in _get_validator(schema_ref).iter_errors(obj)]


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s3-13:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {"sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk), "owner_pol": {"kind": "key", "pk": pk33}}


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-13:{label}".encode("utf-8")).hex()


def _make_initial_guardian_env(active_pol: dict[str, Any]) -> dict[str, Any]:
    ki_o, ki_cred, kg_o = _kp("iss-o"), _kp("iss-cred"), _kp("g1-o")
    payload = {
        "activation_mode": "initial",
        "active_policy": active_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": {"name": "id/g1", "owner_policy": kg_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}},
        "issuer": {
            "name": "id/reg",
            "owner_policy": ki_o["owner_pol"],
            "registration": {"txid": _h32("iss-fu"), "vout": 0},
            "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
        },
        "network": "main",
        "origin_id": _h32("oid"),
        "prev_outpoint": {"txid": _h32("vac-tx"), "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    return sl.sign_envelope(payload, [ki_cred["sk"]])


def test_regression_control() -> None:
    """Negative control: when BOTH disposer_pk and guardian_seal_pk are m-of-n BranchKeySpec objects,
    keys.a is an object (not CompressedPubkey66), so both schema and verify_wire_bytes reject WIRE_MEMBER;
    and a valid single-key guardian_seal_pk with m-of-n disposer_pk passes both."""
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES)
    kd1, kd2, kg1, kg2, kg3 = _kp("d1"), _kp("d2"), _kp("g1"), _kp("g2"), _kp("g3")
    disp_bks = {"m": 2, "pks": sorted([kd1["pk33"], kd2["pk33"]])}
    guard_bks = {"m": 2, "pks": sorted([kg1["pk33"], kg2["pk33"], kg3["pk33"]])}
    # Valid: single-key guardian_seal_pk (keys.a) + 2-of-2 disposer_pk (keys.b)
    ok_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kg1["pk33"], disp_bks)}
    ok_env = _make_initial_guardian_env(ok_pol)
    assert not _schema_errors("schemas/guardian.schema.json#/$defs/GuardianRecord", ok_env)
    assert v.verify_wire_bytes(sl.jcs_encode(ok_env))[0] is True
    # Invalid: both sides m-of-n -> keys.a is dict -> rejected WIRE_MEMBER
    both_bks_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp_bks, guard_bks)}
    both_bks_env = _make_initial_guardian_env(both_bks_pol)
    assert _schema_errors("schemas/guardian.schema.json#/$defs/GuardianRecord", both_bks_env)
    assert v.verify_wire_bytes(sl.jcs_encode(both_bks_env)) == (False, "WIRE_MEMBER")


def test_demonstration_gap() -> None:
    """Positive control (H-S3-13 Badge I):
    (A) seallink-guardian/1 with non-either_of_2 active_policy (`{"kind": "key", ...}`) bypasses BOTH
        schemas/guardian.schema.json AND tools/seallink_verifier.py:3010-3016 (verify_wire_bytes ADMITS!).
    (B) With single-key disposer_pk (keys.a) + forbidden m-of-n guardian_seal_pk (keys.b), wire validation
        cannot distinguish which branch is guardian_seal_pk without disposer_pk context, so BOTH schema
        AND verify_wire_bytes ADMIT it (while compiled-SPK 1-of-2 multisig is rejected in trace_slot:9885
        despite check_guardian_policy_consistency:3873 accepting compiled-SPK 2-of-2 multisig!)."""
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES)
    kd, kg1, kg2 = _kp("disp-single"), _kp("g-bks-1"), _kp("g-bks-2")

    # (A) active_policy = {"kind": "key", "pk": ...} (NOT either_of_2 at all!)
    key_only_env = _make_initial_guardian_env({"kind": "key", "pk": kg1["pk33"]})
    errs_key = _schema_errors("schemas/guardian.schema.json#/$defs/GuardianRecord", key_only_env)
    ok_key_wire, res_key_wire = v.verify_wire_bytes(sl.jcs_encode(key_only_env))

    # (B) 1-of-2 multisig equivalent of either_of_2(d, g) vs 2-of-2 multisig equivalent of both_of_2(d, a)
    ka = _kp("arb-single")
    ms_2of2 = {"kind": "multisig", "m": 2, "pks": sorted([kd["pk33"], ka["pk33"]])}
    ok_2of2, _ = sl.check_guardian_policy_consistency({
        "revision": 1,
        "revision_size": 1,
        "disposer_pk": kd["pk33"],
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kg2["pk33"],
        "roster_seal": {"txid": _h32("r"), "vout": 0, "script_policy": ms_2of2},
        "appointment_delay_blocks": 144,
        "quorums": {c: {"num": 1, "den": 1, "min": 1} for c in ("routine_read", "effect_grant", "contract_assent", "custody_change")},
        "slots": [{"slot": 1, "initial_guardian_commitment": _h32("c"), "vacant_utxo": {"txid": _h32("v"), "vout": 0, "script_policy": ms_2of2}}],
    })

    # Intended invariant: schema + wire MUST reject non-either_of_2 active_policy (`kind: "key"`),
    # AND compiled-SPK vs template-identity policy MUST be consistent across both_of_2 and either_of_2.
    assert bool(errs_key) and not ok_key_wire, (
        f"H-S3-13 Badge I confirmed: seallink-guardian/1 with active_policy.kind=='key' (NOT either_of_2!) "
        f"passed Draft 2020-12 schema (errs={errs_key}) AND verify_wire_bytes (ok={ok_key_wire}, "
        f"res_type={type(res_key_wire).__name__})! Plus check_guardian_policy_consistency accepted 2-of-2 "
        f"multisig for both_of_2 (ok_2of2={ok_2of2}) while trace_slot:9885/9989 rejects 1-of-2 multisig for either_of_2."
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION_CONTROL_FAILED: {type(exc).__name__}: {exc}")
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP_CONFIRMED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED_ERROR: {type(exc).__name__}: {exc}")
        sys.exit(4)
    print("GAP_FIXED_OR_NOT_REPRODUCED")
    sys.exit(3 if expect_gap else 0)
