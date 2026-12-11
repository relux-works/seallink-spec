#!/usr/bin/env python3
"""F-08 (LOW batch): stale / imprecise non-normative text and one imprecise normative summary.
  a) ADR-037:32 "78 Node B raw txs" vs 82 in observed-traces.json / traces README / CHANGELOG / release notes.
  b) ADR-020:30 "contested_burned is reserved for on-chain UTXO/script structural defects plus the 0x0f retain_active
     carry-over exception" vs SPEC-04:41/104 (uncited-slot disclosure failure) and SPEC-04:161 (retain_vacant).
  c) decisions/README.md:7 "25 draft iterations" (current release is draft.27; README.md:24 says draft.1–draft.27).
  d) tools/build_site.py:1506 landing text "21 drafts, 55+ adversarial audits, and 10+ clean-room Go/Rust ports" vs
     decisions/README.md:7 "25 draft iterations, 78+ ... audits, 16+ ... ports".
  e) tools/speclint.py:16 docstring "ALL 40/40 registered object types" vs 39 in registry/object-types.json.
  f) CONFORMANCE.md:32 "(unconditional `require_runtime_config = true`)" vs SPEC-07:70/74/75 + SPEC-05:36
     ("whenever the contract declares `config_sha256`").
Usage: python3 -I f08_low_stale_text.py [REPO_ROOT]   -> RESULT: CONFIRMED if any item is present.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")


def find(rel, needle):
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        if needle in l:
            return i
    return None


obs = json.loads((ROOT / "conformance/traces-regtest/observed-traces.json").read_text("utf-8"))
items = {
    "a": (find("decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md", "dynamically decoded across **78** Node B raw txs"),
          f"observed raw txs = {sum(obs['live_opreturn_action_counts'].values())}"),
    "b": (find("decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md", "`contested_burned` is reserved for on-chain UTXO/script structural defects plus the `0x0f` `retain_active` carry-over exception"),
          f"SPEC-04 uncited-slot rule line {find('spec/SPEC-04-origin-and-guardianship.md', 'on an **uncited** slot mark ONLY that uncited slot `contested_burned`')}, retain_vacant line {find('spec/SPEC-04-origin-and-guardianship.md', '**ONLY that ineligible `retain_active` or `retain_vacant` slot** as `contested_burned`')}"),
    "c": (find("decisions/README.md", "evolved through **25 draft iterations**"), "current = draft.27"),
    "d": (find("tools/build_site.py", "Permanent architectural memory across 21 drafts, 55+ adversarial audits, and 10+ clean-room Go/Rust ports"), "decisions/README.md says 25 / 78+ / 16+"),
    "e": (find("tools/speclint.py", "ALL 40/40 registered"), f"registry types = {len(json.loads((ROOT / 'registry/object-types.json').read_text('utf-8'))['types'])}"),
    "f": (find("CONFORMANCE.md", "(unconditional `require_runtime_config = true`)"),
          f"SPEC-07 qualified line {find('spec/SPEC-07-services-and-portability.md', 'unconditionally setting `require_runtime_config = true` whenever the contract declares `config_sha256`')}"),
}
for k, (n, ctx) in items.items():
    print(f"({k}) present at line {n}  [{ctx}]")
print("RESULT: CONFIRMED" if any(n for n, _ in items.values()) else "RESULT: REFUTED")
