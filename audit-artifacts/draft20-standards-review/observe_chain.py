"""Replay published vectors selected for the D20-DEC-4..7 review."""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from build_security_suite import execute_security_case

CASES = (
    "d20-dec4-cast-to-bool-zero-00-single-use-admit",
    "d20-dec4-cast-to-bool-negzero-80-single-use-admit",
    "d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit",
    "d12-b4-tier2-firstupdate-registrar-funded-admit",
    "d11-tier2-spv-non-sighash-all-owner-authored-false-admit",
    "d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit",
    "d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit",
    "d13-blk8-tier2-name-value-schema-casefold-LINK-refuse",
    "d14-b08-tier2-owner-key-reused-as-role-refuse",
    "d20-dec5-unsupported-script-b1-does-not-brick-0x0c-admit",
    "bnd-assent-exact-72h-ttl-admit",
    "bnd-grant-exact-window-recency-rk-depth-admit",
    "d17-dec6b-ward-historical-assent-0x02-batch-admit",
    "d18-dec7b-historical-assent-within-block-time-slack-admit",
    "d7-b10-assent-freshness-past-72h-at-anchor-time-refuse",
    "d20-dec3-contract-unanchored-autonomous-assent-refuse",
    "d20-fix20-window-only-positive-admit",
    "d20-fix34-seal-tx-same-block-funding-refuse",
    "d20-fix16-notary-0x05-withdrawal-doc-valid-revoked-for-cause",
    "d20-fix16-notary-0x05-withdrawal-doc-mismatch-frame-invalid",
    "d20-dec6-missing-incoming-guardian-assent-zero-authority-admit",
    "d7-roster-0x0f-issuer-0x0b-isolated-admit",
    "d20-dec7-spent-status-seal-end-survives-0x0b-cred-refuse",
    "d20-fix06-durable-halted-guardian-survives-0x0f-slot-renumbering-refuse",
    "d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse",
    "d20-a-fix07-depth8-origin-admit",
    "d20-a-fix07-depth9-origin-refuse",
    "d20-fix07-cyclic-guardian-origin-refuse",
)

def main():
    with (ROOT / "vectors" / "security-conformance.json").open() as stream:
        cases = {item["id"]: item for item in json.load(stream)["cases"]}
    failures = 0
    for case_id in CASES:
        case = cases[case_id]
        verdict, reason = execute_security_case(case, require_jsonschema=True)
        success = (verdict, reason) == (case["expected_verdict"], case["expected_refusal"])
        print(f"{'PASS' if success else 'FAIL'}\t{case_id}\t{verdict}\t{reason or '-'}")
        failures += not success
    print(f"{len(CASES) - failures}/{len(CASES)}")
    return bool(failures)

if __name__ == "__main__":
    sys.exit(main())
