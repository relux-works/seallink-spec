#!/usr/bin/env python3
"""DOCS PoC: GUIDE-01 tells log operators they SHOULD hand over "at least every <= 4096 checkpoints"; under the
draft.19 hard cap, missing that hand-over irrecoverably dead-ends the log and any continuation is provable fraud.

Claim
-----
* guides/GUIDE-01-custody-and-signers.md:23 - "operators SHOULD also execute an on-chain O(1) handover
  (`terminal: true` with `handover_next_policy` at `vout 1`) at least every `<= 4096` checkpoints (`SPEC-05 §6`)";
  :35 repeats "periodic O(1) handover (`<= 4096` checkpoints)" as custody advice.
* spec/SPEC-05-contracts-and-credentials.md:154 - "Hard `seq <= 4096` cap (`MUST`) ... operators hand over cleanly
  to a successor log before reaching `seq = 4096`" (a verifier-side MUST; the operator duty is stated only as a
  description, and nowhere says that checkpoint #4096 must itself be the terminal hand-over).

What the reference and the published vectors actually do (so what an operator following the SHOULD risks):
  1. a NON-terminal checkpoint at seq == 4096 is admitted as a healthy head
     (`d19-dec1a-log-seq-4096-admit`);
  2. no successor can ever be accepted - even a `terminal: true` checkpoint at seq == 4097 is refused
     `CHAIN_FRAME_INVALID` (`d19-dec1a-log-seq-4097-refuse`), so neither a revocation batch nor the hand-over itself
     can be published any more;
  3. if the operator anchors #4097 anyway, anyone can present a Mode-4 fraud proof and the WHOLE log is closed
     `LOG_COMPROMISED` (`d19-mc5-fraud-m4b-seq4096-to-4097-admit`).
So the guide's SHOULD (and the absence of an operator MUST in SPEC-05 §6's "Two normative operator MUST rules") hides
a one-way door: after a non-terminal #4096 the issuer can no longer revoke any log-tracked item individually.
"""
import argparse
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as sec  # noqa: E402


def cite(rel: str, pat: str, before: int = 40, after: int = 160) -> int:
    hits = 0
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            print(f"  {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            hits += 1
    return hits


G = "guides/GUIDE-01-custody-and-signers.md"
S5 = "spec/SPEC-05-contracts-and-credentials.md"
print("== Operator guidance")
g1 = cite(G, r"operators SHOULD also execute an on-chain `O\(1\)` handover", 5, 150)
g2 = cite(G, r"periodic `O\(1\)` handover \(`<= 4096` checkpoints\)", 60, 5)
print("== Normative text")
s1 = cite(S5, r"\*\*Hard `seq <= 4096` cap \(`MUST`\):\*\*", 5, 120)
s2 = cite(S5, r"operators hand over cleanly to a successor log `L_\{m\+1\}` before reaching `seq = 4096`", 40, 5)
s3 = cite(S5, r"\*\*Two normative operator `MUST` rules:\*\*", 5, 5)
MUST_RX = re.compile(r"^\s+\d\. \*\*((?:At most 1 SMT|No distinct)[^*]*)\*\*")
op_must_lines = [(n, MUST_RX.match(l).group(1)) for n, l in enumerate((ROOT / S5).read_text(encoding="utf-8").splitlines(), 1) if MUST_RX.match(l)]
for n, title in op_must_lines:
    print(f"  {S5}:{n}: operator MUST rule: {title[:90]}")
print("  (the hand-over deadline is not one of the operator MUST rules)")

suite = {c["id"]: c for c in json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]}
print("== Published vectors through the oracle")
c_ok = suite["d19-dec1a-log-seq-4096-admit"]
c_no = suite["d19-dec1a-log-seq-4097-refuse"]
c_fr = suite["d19-mc5-fraud-m4b-seq4096-to-4097-admit"]
p_ok = c_ok["inputs"]["checkpoint"]["payload"]
p_no = c_no["inputs"]["checkpoint"]["payload"]
r_ok = sec.execute_security_case(c_ok)
r_no = sec.execute_security_case(c_no)
r_fr = sec.execute_security_case(c_fr)
print(f"  {c_ok['id']}: seq={p_ok['seq']} terminal={p_ok['terminal']} handover={'handover_next_policy' in p_ok} -> {r_ok}")
print(f"  {c_no['id']}: seq={p_no['seq']} terminal={p_no['terminal']} -> {r_no}")
print(f"  {c_fr['id']}: {c_fr['note'][:110]} -> fraud proof verdict {r_fr}")

ok = (g1 and g2 and s1 and s2 and s3 and len(op_must_lines) == 2
      and p_ok["seq"] == 4096 and p_ok["terminal"] is False and r_ok == ("ADMIT", None)
      and p_no["seq"] == 4097 and p_no["terminal"] is True and r_no == ("REFUSE", "CHAIN_FRAME_INVALID")
      and r_fr == ("ADMIT", None))
if ok:
    print("CONFIRMED: GUIDE-01 states the <=4096-checkpoint hand-over as SHOULD (and SPEC-05 §6 lists it under no operator MUST), "
          "while the reference/vectors admit a non-terminal seq=4096 head after which even a terminal seq=4097 is refused and an "
          "anchored #4097 is Mode-4 fraud closing the whole log (LOG_COMPROMISED)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
