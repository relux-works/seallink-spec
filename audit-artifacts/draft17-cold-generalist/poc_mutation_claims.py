#!/usr/bin/env python3
"""PoC: mutation-audit assurance is overstated.
Claims: CONFORMANCE.md §4 ("... plus 6-operator AST mutation audits over seallink_verifier.py,
seallink_ref.py, and nc_rpc_adapter.py pass in CI") and README.md:5 ("6-operator AST mutation audits").
Facts: tools/mutation_audit.py has 4 operators (refusal-return, wrong-code, boundary, logic);
.github/workflows/ci.yml + release.yml run only 3 (no `logic`); conformance/floor.json has no logic
floor; default kill accounting (no --strict-semantic in CI) counts uncaught exceptions as kills; and
no operator mutates toward false-REFUSE (see poc_revocable_lifecycle_untested.py).
This script runs the omitted `logic` operator on the smallest target (adapter, ~1-3 min).
Run: python3 audit-artifacts/draft17-cold-generalist/poc_mutation_claims.py
"""
import json, re, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
ops = re.findall(r'choices=\["refusal-return", "wrong-code", "boundary", "logic", "all"\]', (ROOT / "tools/mutation_audit.py").read_text())
ci = (ROOT / ".github/workflows/ci.yml").read_text() + (ROOT / ".github/workflows/release.yml").read_text()
ci_modes = sorted(set(re.findall(r"mode: \[([^\]]*)\]", ci)))
floor = json.loads((ROOT / "conformance/floor.json").read_text())["mutation_min_sites"]
print("operators in tool: refusal-return, wrong-code, boundary, logic (4)" if ops else "operator list changed")
print("CI matrix modes:", ci_modes, "| logic floor present:", any("logic" in v for v in floor.values()))
out = Path(tempfile.mkdtemp()) / "logic.json"
subprocess.run([sys.executable, "tools/mutation_audit.py", "--target", "adapter", "--mode", "logic",
                "--min-kill-pct", "100", "--json-out", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=1800)
r = json.loads(out.read_text())
print(f"adapter logic: killed {r['killed']}/{r['total']} ({r['kill_pct']}%), survived={r['survived']}, "
      f"of kills: semantic_fail={r['semantic_fail']} exception={r['exception']}")
if r["survived"] > 0 and not any("logic" in m for m in ci_modes):
    print("\nCONFIRMED: '6-operator ... pass in CI' is false; the 4th operator is not in CI and does not pass.")
    sys.exit(1)
print("not reproduced")
