#!/usr/bin/env python3
"""Lens 5 — sample the `logic` (and<->or) mutation operator that CI and the "2067/2067 = 100%" claim exclude.

tools/mutation_audit.py implements `--mode logic` (1723 verifier + 346 ref sites) but .github/workflows/ci.yml only runs
`--target ref --mode {refusal-return,wrong-code,boundary}`; the verifier target and the logic operator never run in CI.
This script draws a deterministic sample of logic sites inside security-critical functions and executes each mutant with
the project's own harness (mutation_audit._worker_run -> speclint.py --require-jsonschema --fail-fast).

usage: python3 logic_mutation_sample.py <seallink-spec checkout> [per_function=4] [workers=8]
"""
from __future__ import annotations

import concurrent.futures
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
PER_FN = int(sys.argv[2]) if len(sys.argv) > 2 else 4
WORKERS = int(sys.argv[3]) if len(sys.argv) > 3 else 8
sys.path.insert(0, str(ROOT / "tools"))
import mutation_audit as ma  # noqa: E402

FUNCS = [
    "check_chain_observation", "_is_owner_authored_update", "_check_name_value_disjointness", "_verify_salted_set_entry_proof",
    "_verify_named_recipient_auth", "verify_tier2_name_history_page", "verify_log_fraud", "_verify_0x14_utxo_chain",
    "admit_and_reserve", "verify_bearer_session", "check_continuity", "evaluate_seal", "evaluate_single_use_seal",
    "resolve_name", "_validate_voluntary_rebind_tx", "verify_federation_disclosure", "_verify_rebound_pin",
    "_tx_satisfies_witness_w", "verify_auth_challenge", "verify_owner_command",
]
sites = ma.enumerate_sites(ROOT / "tools/seallink_verifier.py", "logic", target_key="verifier")
by_fn: dict[str, list] = {}
for s in sites:
    by_fn.setdefault(s["function"].split(".")[-1], []).append(s)
sample = []
for fn in FUNCS:
    cand = by_fn.get(fn, [])
    if cand:
        step = max(1, len(cand) // PER_FN)
        sample.extend(cand[::step][:PER_FN])
print(f"logic sites total (verifier): {len(sites)} | sampled: {len(sample)} across {len(FUNCS)} security-critical functions", flush=True)
chunks = [sample[i::WORKERS] for i in range(WORKERS)]
py = sys.executable
results: list = []
with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
    for res in ex.map(ma._worker_run, [(i, c, py) for i, c in enumerate(chunks)]):
        results.extend(res)
surv = [r for r in results if r["outcome"] == "survived"]
print(f"killed {len(results) - len(surv)}/{len(results)} | SURVIVED {len(surv)}")
for r in sorted(surv, key=lambda r: r["line"]):
    print(f"  SURVIVOR tools/seallink_verifier.py:{r['line']} {r['function']} {r['code']} :: {r['text']}")
out = Path(__file__).with_name("logs") / "logic_mutation_sample.json"
out.write_text(json.dumps({"sampled": len(results), "survived": len(surv), "results": results}, indent=1, sort_keys=True))
