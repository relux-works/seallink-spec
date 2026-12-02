#!/usr/bin/env python3
"""PoC (cross-domain, LOW): speclint's "every rule ID cited in vectors/*.json is declared" gate is a no-op for the
bare rule-ID strings actually used in vectors, so 11 undeclared rule IDs (SL-AUTH-*, SL-CRED-*, SL-LOG-*) pass.

tools/speclint.py section 7b iterates `rule`/`rules`/... values with RULE_ID_RE = r"`(SL-[A-Z]+-\\d{3})`", which only
matches BACK-TICKED IDs; vector JSON stores bare strings such as "SL-AUTH-006", so findall() returns [] and nothing
is ever checked.  This matters in the grants domain because e.g. the depth-1 delegating-root R8.5 vector
(d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse) cites only "SL-AUTH-006", which does not exist.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_speclint_vector_rule_gate_noop.py
"""
from __future__ import annotations

import glob
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))
import speclint  # noqa: E402  (module import only; main() is guarded)

BARE = re.compile(r"\b(SL-[A-Z]+-\d{3})\b")
declared = set()
for p in list((ROOT / "spec").glob("*.md")) + list((ROOT / "profiles").glob("*.md")) + [ROOT / "CONFORMANCE.md"]:
    declared |= set(BARE.findall(p.read_text()))
cited: dict[str, int] = {}
seen_by_gate = 0


def walk(n):
    global seen_by_gate
    if isinstance(n, dict):
        for k, v in n.items():
            if k in ("rule", "violated_rule", "rule_id", "rule_ids", "rules"):
                for s in ([v] if isinstance(v, str) else v if isinstance(v, list) else []):
                    if isinstance(s, str):
                        seen_by_gate += len(speclint.RULE_ID_RE.findall(s))
                        for r in BARE.findall(s):
                            cited[r] = cited.get(r, 0) + 1
            walk(v)
    elif isinstance(n, list):
        for x in n:
            walk(x)


for f in glob.glob(str(ROOT / "vectors/*.json")):
    walk(json.loads(open(f).read()))
undeclared = {r: c for r, c in sorted(cited.items()) if r not in declared}
print(f"speclint.RULE_ID_RE = {speclint.RULE_ID_RE.pattern!r}")
print(f"distinct rule IDs cited in vectors: {len(cited)}; IDs the speclint gate can even see: {seen_by_gate}")
print(f"undeclared (not in spec/profiles/CONFORMANCE): {undeclared}")
if seen_by_gate == 0 and undeclared:
    print("CONFIRMED: speclint's vector rule-ID gate matches only back-ticked IDs, so it checks nothing and "
          f"{len(undeclared)} undeclared rule IDs cited by {sum(undeclared.values())} vector cases pass lint")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
