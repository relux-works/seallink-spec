#!/usr/bin/env python3
"""
Standalone Counterexample Test — R2-X-01 (Badge I, tier-2)

Gap: Tier1Verifier.verify_wire_bytes() skips SPEC-01 §7 Step 9b.4 embedded-envelope
signature verification on container object `seallink-ticket/1` (ArtifactTicket),
admitting a Draft 2020-12 schema-valid ticket whose embedded `seallink-release/1`
(or `notary_act`, `checkpoint`, `provisional_revocations[]`) carries a forged BIP-340
signature instead of refusing `WIRE_SIGNATURE`.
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


def _assert_draft202012_valid(schema_rel: str, def_name: str, instance: dict) -> None:
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
        (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
    ):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    target_doc = json.loads((REPO_ROOT / schema_rel).read_text(encoding="utf-8"))
    val = Draft202012Validator(
        {"$ref": f"{target_doc['$id']}#/$defs/{def_name}"},
        registry=Registry().with_resources(resources),
    )
    errs = list(val.iter_errors(instance))
    assert not errs, f"Fixture failed Draft 2020-12 schema {schema_rel}#/$defs/{def_name}: {errs[0].message}"


def _build_tickets() -> tuple[dict, dict, dict]:
    sk = sl.sha256(b"r2-x-01-release-issuer")
    pk_x = sl.xonly_pubkey(sk)
    pk_comp = sl.compressed_pubkey(sk)
    gen = "00" * 32
    tx0 = "aa" * 32
    art_id = {"scheme": "sha256", "digest": "44" * 32}
    target_sha = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode(art_id)).hex()

    rel_payload = {
        "type": "seallink-release/1",
        "network": "main",
        "genesis": gen,
        "issuer": {
            "name": "id/vendor",
            "owner_policy": {"kind": "key", "pk": pk_comp},
            "registration": {"txid": tx0, "vout": 0},
            "role_policy": {"m": 1, "pks": [pk_x]},
        },
        "product_id": "vendor/app",
        "version_str": "1.0.0",
        "release_seq": 1,
        "artifact_identity": art_id,
        "target_sha256": target_sha,
        "lifecycle": "eternal",
        "released_at": 1700000000,
    }
    rel_valid = sl.sign_envelope(rel_payload, [sk])
    sig_hex = rel_valid["signatures"]["sigs"][0]["sig"]
    forged_sig = ("ff" if sig_hex[:2] != "ff" else "00") + sig_hex[2:]
    rel_forged = {
        "payload": rel_payload,
        "signatures": {
            "policy": {"m": 1, "pks": [pk_x]},
            "sigs": [{"pk": pk_x, "sig": forged_sig}],
        },
    }

    ticket_valid = {
        "type": "seallink-ticket/1",
        "network": "main",
        "genesis": gen,
        "artifact_identity": art_id,
        "target_sha256": target_sha,
        "release": rel_valid,
        "release_anchor_txid": tx0,
        "notarizations": [],
    }
    ticket_forged = {**ticket_valid, "release": rel_forged}

    _assert_draft202012_valid("schemas/log.schema.json", "ReleaseRecord", rel_valid)
    _assert_draft202012_valid("schemas/log.schema.json", "ReleaseRecord", rel_forged)
    _assert_draft202012_valid("schemas/profile-artifact.schema.json", "ArtifactTicket", ticket_valid)
    _assert_draft202012_valid("schemas/profile-artifact.schema.json", "ArtifactTicket", ticket_forged)
    return ticket_valid, ticket_forged, rel_forged


def test_regression_control() -> None:
    """Close correct variant: valid ticket passes verify_wire_bytes(), and standalone forged release refuses WIRE_SIGNATURE."""
    v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})
    ticket_valid, _, rel_forged = _build_tickets()

    ok_t, res_t = v.verify_wire_bytes(sl.jcs_encode(ticket_valid))
    assert ok_t is True and isinstance(res_t, dict), f"Valid ArtifactTicket unexpectedly failed wire check: {res_t}"

    ok_r, res_r = v.verify_wire_bytes(sl.jcs_encode(rel_forged))
    assert (ok_r, res_r) == (False, "WIRE_SIGNATURE"), (
        f"Standalone forged ReleaseRecord should refuse WIRE_SIGNATURE, got {(ok_r, res_r)!r}"
    )


def test_demonstration_gap() -> None:
    """SPEC-01 §7 Step 9b.4 mandates validating embedded signed objects in seallink-ticket/1 -> WIRE_SIGNATURE."""
    v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})
    _, ticket_forged, _ = _build_tickets()

    ok, res = v.verify_wire_bytes(sl.jcs_encode(ticket_forged))
    assert (ok, res) == (False, "WIRE_SIGNATURE"), (
        f"R2-X-01 CONFIRMED: verify_wire_bytes() admitted Draft 2020-12 schema-valid seallink-ticket/1 "
        f"with cryptographically forged embedded seallink-release/1 signature! "
        f"Got ok={ok!r} (expected (False, 'WIRE_SIGNATURE') per SPEC-01 §7 Step 9b.4)."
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
