#!/usr/bin/env python3
"""PoC (authz/agent profile): agent/session op=start is admitted when the host supplies no runtime config hash.

PROFILE-agent-v1 §6.1 / SPEC-05 §2.4: before `start` the host MUST compute the hash of the runtime
it is about to launch and require equality with contract.config_sha256 AND arguments.config_sha256;
a launcher that cannot reproduce the hash MUST refuse (CONTRACT_CONFIG_MISMATCH). The reference only
compares `executor_cfg["runtime_config_sha256"]` when the key is present; when it is absent the check
degenerates to "invoker-supplied arguments.config_sha256 == contract.config_sha256".

Fixture: published ADMIT case d7-b10-issuance-prep-without-assent-addrs-admit (contract-bound
agent/session start), with `runtime_config_sha256` removed from the executor config only.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_verifier as sv  # noqa: E402

CASE_ID = "d7-b10-issuance-prep-without-assent-addrs-admit"
PROSE = [
    "profiles/PROFILE-agent-v1.md:103   'the host MUST compute the hash of the assembled runtime profile, skills, and tool allowlist and require exact equality with both contract.config_sha256 and arguments.config_sha256 (CONTRACT_CONFIG_MISMATCH)'",
    "spec/SPEC-05-contracts-and-credentials.md:70   'A runtime launcher that cannot reproduce config_sha256 ... MUST refuse to start (CONTRACT_CONFIG_MISMATCH)'",
    "spec/SPEC-06-grants-and-delegation.md:149   Step 8: 'runtime config_sha256 if required (CONTRACT_CONFIG_MISMATCH)'",
    "tools/seallink_verifier.py:9621-9636   `if (rt_cfg is not None and rt_cfg != req_cfg) or ...` -> absent runtime hash passes (same pattern at 11039-11047 for bearer use)",
]


def run(case_inputs: dict) -> sv.VerifierResult:
    inp = case_inputs
    v = sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"),
        operator_min_depth=inp.get("operator_min_depth", 1),
        allow_window_only=inp.get("allow_window_only", False),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
        enabled_modules=inp.get("enabled_modules"),
    )
    return v.verify_invocation(
        inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), sv.FencedJournal.from_dict(inp["journal"]), inp["executor_cfg"],
        use_txid=inp.get("use_txid"), actual_message_meta=inp.get("actual_message_meta"), actual_quota_usage=inp.get("actual_quota_usage"),
    )


def main() -> int:
    cases = {c["id"]: c for c in json.loads((root / "vectors" / "security-conformance.json").read_text())["cases"]}
    inp = cases[CASE_ID]["inputs"]
    args = inp["invocation"]["payload"]["arguments"]
    contract_cfg = inp["bundle"]["contract"].get("config_sha256")
    base = run(inp)

    no_rt = copy.deepcopy(inp)
    removed = no_rt["executor_cfg"].pop("runtime_config_sha256", None)
    r_no_rt = run(no_rt)

    wrong_rt = copy.deepcopy(inp)
    wrong_rt["executor_cfg"]["runtime_config_sha256"] = "00" * 32
    r_wrong = run(wrong_rt)

    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print(f"published case {CASE_ID}: action={inp['invocation']['payload']['action']} op={args.get('op')}")
    print(f"  contract.config_sha256   = {contract_cfg}")
    print(f"  arguments.config_sha256  = {args.get('config_sha256')}  (chosen by the invoker)")
    print(f"  executor runtime hash    = {removed}")
    print()
    print(f"baseline (runtime hash supplied and equal)        : {base.verdict} {base.refusal_code}")
    print(f"control  (runtime hash supplied but different)    : {r_wrong.verdict} {r_wrong.refusal_code}")
    print("host supplies NO runtime hash (cannot reproduce it):")
    print("  expected by prose : REFUSE CONTRACT_CONFIG_MISMATCH")
    print(f"  actual            : {r_no_rt.verdict} {r_no_rt.refusal_code} outcome={r_no_rt.outcome}")
    ok = (
        removed is not None and base.verdict == "ADMIT"
        and r_wrong.refusal_code == "CONTRACT_CONFIG_MISMATCH"
        and r_no_rt.verdict == "ADMIT"
    )
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
