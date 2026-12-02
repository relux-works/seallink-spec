#!/usr/bin/env python3
"""Check the published bridge vector and ordinary ledger profile configuration."""
from collections import Counter
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as suite
import seallink_verifier as sv


def bridge_contract():
    vectors = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())
    case = next(c for c in vectors["cases"] if c["id"] == "d18-dec5-tier2-page1-pre-registration-bridge-admit")
    inputs = case["inputs"]
    page = inputs["page"]
    verifier = sv.Tier1Verifier(pinned_network=page["network"], pinned_genesis=page["genesis"],
                                enabled_modules=["core", "artifact-notarization"])
    result = verifier.verify_tier2_name_history_page(page, inputs["expected_owner_policy"])
    assert result.verdict == case["expected_verdict"]
    checkpoint = result.details["next_header_checkpoint"]
    length = len(checkpoint["recent_11_times"])
    required = min(checkpoint["height"] + 1, 11)
    print(f"Official bridge {case['id']}: {result.verdict}, height {checkpoint['height']}, "
          f"returned {length} timestamps, continuation requires {required}.")
    assert length < required

    fixture = json.loads((ROOT / "conformance/traces-regtest/trace-07-tier2-spv-fixture.json").read_bytes())
    anchored = sv.Tier1Verifier(pinned_network=fixture["network"], pinned_genesis=fixture["genesis"],
                                enabled_modules=["core", "artifact-notarization"])
    first = anchored.verify_tier2_name_history_page(fixture["page_1"], fixture["expected_initial_owner_policy"],
                                                   trusted_checkpoint=fixture["trusted_checkpoint"])
    assert first.verdict == "ADMIT"
    cursor = first.details["next_cursor"]
    second = anchored.verify_tier2_name_history_page(fixture["page_2"], cursor["owner_policy"],
                                                    trusted_checkpoint=first.details["next_header_checkpoint"],
                                                    expected_cursor=cursor)
    assert second.verdict == "ADMIT" and second.details["final_owner_policy"] == fixture["expected_final_owner_policy"]
    print(f"Trace 07 control: both seeded rotation pages verified, registration height {cursor['registration_height']}.")


def configuration_contract():
    ordinary = dict(network="audit:test", is_regtest=False, name_expiry_blocks=36000,
                    voluntary_rebind_max_delay_blocks=35000, recency_window_blocks=144)
    public = dict(ordinary, supports_namecoin_tier2_spv=False, max_name_history_entries=64)
    err = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LedgerBindingProfileCfg", public)
    assert err is None, err
    try:
        suite.execute_security_case(dict(runner="init_verifier", inputs=dict(binding_profile=public)))
    except TypeError as exc:
        print(f"Schema-valid profile: init_verifier raised {exc}")
    else:
        raise AssertionError("Runner now handles the public keys; revisit this finding.")

    profile = sv.LedgerBindingProfile(**ordinary, supports_namecoin_spv=False)
    verifier = sv.Tier1Verifier(pinned_network=profile.network, extra_binding_profiles={profile.network: profile})
    assert verifier.binding_profile is profile
    print(f"Registered profile K={profile.recency_window_blocks}, verifier uses K={verifier.recency_k}.")
    assert verifier.recency_k != profile.recency_window_blocks


def replay_published_cases():
    cases = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    selected = {"origin_status", "tier2_name_history", "assent", "name_resolve", "contract_assents"}
    totals = Counter()
    for case in cases:
        if case["runner"] not in selected:
            continue
        actual = suite.execute_security_case(case)
        expected = case["expected_verdict"], case["expected_refusal"]
        assert actual == expected, (case["id"], actual, expected)
        totals[case["runner"]] += 1
        if case["id"].startswith("d18-"):
            print(case["id"], *actual)
    print("All matched:", json.dumps(totals, sort_keys=True), "total", sum(totals.values()))


if __name__ == "__main__":
    if sys.argv[1:] == ["--published"]:
        replay_published_cases()
    elif not sys.argv[1:]:
        bridge_contract()
        configuration_contract()
    else:
        raise SystemExit("Usage: poc_ledger_contracts.py [--published]")
