#!/usr/bin/env python3
"""M-28 (draft.21 M-17 persists): CHANGELOG.md:7 explains the 25.5% `seallink_ref.py --vectors-only` score as
"remaining `ref` sites are low-level signing/generator/raw-tx/CAuxPow/CBOR and negative crypto-parse branches covered at
100.0% by `seallink_ref.py --self-test`". This PoC classifies the not-killed ref mutants from the project's OWN CI log
(draft.23 re-run by lead cc2b6a85: CI run 47698356715 on main@945e99c, job 146236422262; originally job 145864871371 on main@20750ef, `--target ref --mode all --strict-semantic --vectors-only`) by
function and counts those inside verification / parsing / validation routines.
Usage: poc_ref_vo_survivors_in_verifiers.py [ci_log]   (default: ops/ci_main_job_145864871371.log next to this file)"""
import collections
import re
import sys
from pathlib import Path

log = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "ops/ci_main_job_145864871371.log"
pat = re.compile(r"\[ref\s*\|(\S+)\s*\|(survived|exception)\s*\]\s*L\s*(\d+)\s*\[([^\]]+)\]")
by_fn = collections.Counter()
for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
    m = pat.search(line)
    if m:
        by_fn[m.group(4)] += 1
total = sum(by_fn.values())
verif = {f: n for f, n in by_fn.items() if re.search(r"verify|parse|decode|check|valid|jcs", f)}
n_verif = sum(verif.values())
top = sorted(verif.items(), key=lambda kv: -kv[1])[:12]
print(f"not-killed ref mutants in CI log: {total} across {len(by_fn)} functions")
print(f"... inside verify/parse/decode/check/validate/jcs routines: {n_verif}")
for f, n in top:
    print(f"   {n:4d}  {f}")
conf = total > 0 and n_verif > total / 2
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} {n_verif}/{total} not-killed ref vectors-only mutants sit in verification/parsing routines, "
      f"contradicting the 'low-level signing/generator … helpers' explanation (CHANGELOG.md:7)")
sys.exit(0 if conf else 1)
