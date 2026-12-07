#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room) - regression of draft.22 L-5 / slice-D D-07: step-array timelines still
rewrite already-observed history at unchanged tips.

Anchors:
  spec/SPEC-02:68  blocks "1-to-1 unique active-chain heights"; "blocks[tx.block_hash] == tx.confirmed_height" on every
                   confirmed tx; "BIP-113 MTP(11) lock everywhere"
  spec/SPEC-02:186-187 (§4.3) durable first_sight per block hash, atomic min-merge
  vectors/RUNNERS.md:254 multi_step_journal "Executes sequential stateful journal operations"; RUNNERS.md:183 step-array
                   runners assert each sub-step against one case
  CHANGELOG.md:7 claims 100% closure of R22-5 findings (L-5 included)
Uses timeline_checker.py rules R1-R5 (draft.22 rules) and R7-R9 (added in draft.23 audit: MTP of an already-observed height,
header time / tip MTP / first_sight of the SAME tip hash). Exit 0 + CONFIRMED if any unflagged case rewrites history."""
from __future__ import annotations

import collections
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import timeline_checker as T  # noqa: E402


def scan(docs):
    res = collections.defaultdict(set)  # case -> {(transition, rule)}
    for suite, cid, ev, amc, seq in T.timelines(docs):
        if amc:
            continue
        for (la, a, _), (lb, b, _) in zip(seq, seq[1:]):
            vs, _, _ = T.compare(a, b)
            for rule, _d in vs:
                if rule != "R6":
                    res[(suite, cid)].add((f"{la}->{lb}", rule))
    return res


def main() -> int:
    d23 = {p.name: json.loads(p.read_bytes()) for p in sorted(pathlib.Path("vectors").glob("*.json"))}
    names = list(d23)
    d22 = {n: json.loads(subprocess.run(["git", "show", f"20750ef:vectors/{n}"], capture_output=True, check=True).stdout) for n in names}
    r23, r22 = scan(d23), scan(d22)
    old5 = ("R1", "R2", "R3", "R4", "R5")
    def tally(r, rules):
        cases = {k for k, v in r.items() if any(x[1] in rules for x in v)}
        trans = {(k, x[0]) for k, v in r.items() for x in v if x[1] in rules}
        return cases, trans
    c23a, t23a = tally(r23, old5); c22a, t22a = tally(r22, old5)
    c23b, t23b = tally(r23, old5 + ("R7", "R8", "R9")); c22b, t22b = tally(r22, old5 + ("R7", "R8", "R9"))
    print(f"draft.22: R1-R5 {len(c22a)} cases / {len(t22a)} transitions;  R1-R9 {len(c22b)} cases / {len(t22b)} transitions")
    print(f"draft.23: R1-R5 {len(c23a)} cases / {len(t23a)} transitions;  R1-R9 {len(c23b)} cases / {len(t23b)} transitions")
    print(f"repaired since draft.22 (R1-R9): {sorted(k[1] for k in c22b - c23b)}")
    print(f"new in draft.23 (R1-R9): {sorted(k[1] for k in c23b - c22b)}")
    rule_ct = collections.Counter(x[1] for v in r23.values() for x in v)
    print(f"draft.23 transitions by rule: {dict(sorted(rule_ct.items()))}")
    for k in sorted(c23b)[:8]:
        print(f"   {k[1]}: {sorted(r23[k])[:3]}")
    if c23b:
        print(f"RESULT: CONFIRMED {len(c23a)} unflagged step-array cases ({len(t23a)} transitions) still rewrite observed history under "
              f"the draft.22 rules, {len(c23b)} cases ({len(t23b)} transitions) incl. same-tip header/MTP/first_sight rewrites")
        return 0
    print("RESULT: NOT-CONFIRMED no unflagged timeline rewrites history")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
