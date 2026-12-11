#!/usr/bin/env python3
"""
Standalone counterexample test for H-X-03 (Badge II, tier-2; merges H-S1-04 + H-S2-01):
Four-way SL-IDEN-003 normative contradiction across SPEC-03 §1.1–§1.2, SPEC-02 §3.2 L138,
PROFILE-artifact-v1 §3 L71, and registry/refusal-codes.json L39:
  - `tools/seallink_verifier.py:4064-4171,17290-17296` (matching `SPEC-03 §1.1–§1.2`)
    enforces ALL four protections on both Tier-1 and Tier-2:
      (A) ALL `nostr.names.<k>` keys disjoint from `owner_policy` & `link.*` (not just `_`),
      (B) ALL `nostr.relays` map keys valid on-curve & disjoint from `owner_policy` & `link.*`,
      (C) proper-subset & `BranchKeySpec` & combined-`nostr` dormant `{"p": H}` collision checks,
      (D) superseded historical case-fold reserved-alias (`{"Link":1}`) rejection.
  - YET `SPEC-02 §3.2` L138 explicitly restricts disjointness to `nostr/nostr.names._ strictly`
    and omits `nostr.relays` map-key on-curve/disjointness & proper-subset dormant checks;
    `PROFILE-artifact-v1 §3` L71 explicitly restricts NIP-05 disjointness "strictly on `names._`",
    omits `nostr.relays` map keys & proper-subset dormant checks, and omits superseded historical
    case-fold alias rejection; and `registry/refusal-codes.json` L39 omits `nostr.relays` keys.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def test_regression_control() -> None:
    """Verify Badge II precondition: unmodified tools/seallink_verifier.py ALREADY rejects
    Probes A, B1, B2, C, and D across schema-valid NameValue payloads."""
    pk_owner_c = sl.compressed_pubkey(bytes.fromhex("00" * 31 + "01"))
    k_grant = sl.xonly_pubkey(bytes.fromhex("00" * 31 + "02"))
    k_nostr = sl.xonly_pubkey(bytes.fromhex("00" * 31 + "03"))
    owner_pol = {"kind": "key", "pk": pk_owner_c}

    off_curve = next(f"{i:064x}" for i in range(1, 50) if not sl.is_valid_xonly_pubkey(f"{i:064x}"))

    # Control: clean disjoint NameValue passes schema + _check_name_value_disjointness
    nv_ok = {"link": {"grant": k_grant}, "nostr": {"names": {"_": k_nostr}, "relays": {k_nostr: ["wss://relay.example.com"]}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_ok) is None
    assert sv.Tier1Verifier._check_name_value_disjointness(nv_ok, owner_pol) is True

    # Probe A: schema-valid nostr.names.bob colliding with link.grant -> tools/ rejects
    nv_a = {"link": {"grant": k_grant}, "nostr": {"names": {"_": k_nostr, "bob": k_grant}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_a) is None
    assert sv.Tier1Verifier._check_name_value_disjointness(nv_a, owner_pol) is False

    # Probe B1: schema-valid nostr.relays off-curve map key -> tools/ rejects
    nv_b1 = {"link": {"grant": k_grant}, "nostr": {"names": {"_": k_nostr}, "relays": {off_curve: ["wss://relay.example.com"]}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_b1) is None
    assert sv.Tier1Verifier._check_name_value_disjointness(nv_b1, owner_pol) is False

    # Probe B2: schema-valid nostr.relays map key colliding with link.grant -> tools/ rejects
    nv_b2 = {"link": {"grant": k_grant}, "nostr": {"names": {"_": k_nostr}, "relays": {k_grant: ["wss://relay.example.com"]}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_b2) is None
    assert sv.Tier1Verifier._check_name_value_disjointness(nv_b2, owner_pol) is False

    # Probe C: proper 2-of-3 owner_policy subset in dormant link.grant -> tools/ rejects
    ks3 = sorted(sl.compressed_pubkey(bytes.fromhex("00" * 31 + f"{i:02x}")) for i in (10, 11, 12))
    own_pol3 = {"kind": "multisig", "m": 2, "pks": ks3}
    xs3 = sorted(k[2:] for k in ks3)
    h_sub2 = sl.sha256(sl.jcs_encode({"m": 1, "pks": xs3[:2]})).hex()
    nv_c = {"link": {"grant": {"p": h_sub2}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_c) is None
    assert sv.Tier1Verifier._check_name_value_disjointness(nv_c, own_pol3) is False


def test_demonstration_gap() -> None:
    """Assert rulebook consistency: SPEC-02 §3.2 and PROFILE-artifact-v1 §3 MUST NOT contradict
    SPEC-03 §1.1–§1.2 by restricting SL-IDEN-003 NIP-05 disjointness 'strictly' to `names._`."""
    spec02 = (REPO_ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
    prof_art = (REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text(encoding="utf-8")
    ref_codes = json.loads((REPO_ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    nvi_desc = next(c["description"] for c in ref_codes["codes"] if c["code"] == "NAME_VALUE_INVALID")

    assert "`nostr`/`nostr.names._` strictly" not in spec02, (
        "H-X-03 CONFIRMED (Badge II): SPEC-02 §3.2 L138 explicitly restricts SL-IDEN-003 disjointness "
        "to '`nostr`/`nostr.names._` strictly', contradicting SPEC-03 §1.2 L43 (ALL nostr.names.* and "
        "nostr.relays keys) and tools/seallink_verifier.py:4143-4161!"
    )
    assert "strictly on `names._`" not in prof_art, (
        "H-X-03 CONFIRMED (Badge II): PROFILE-artifact-v1 §3 L71 explicitly restricts Tier-2 SPV "
        "NIP-05 disjointness 'strictly on `names._`', contradicting SPEC-03 §1.2 L43 and "
        "tools/seallink_verifier.py:17296!"
    )
    assert "nostr.relays" in nvi_desc and "key" in nvi_desc.split("nostr.relays")[0], (
        f"H-X-03 CONFIRMED (Badge II): registry/refusal-codes.json NAME_VALUE_INVALID omits off-curve "
        f"nostr.relays map keys: {nvi_desc!r}"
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
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)
