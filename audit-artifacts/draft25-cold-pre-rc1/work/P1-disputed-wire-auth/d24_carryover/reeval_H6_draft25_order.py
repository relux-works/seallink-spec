#!/usr/bin/env python3
"""Re-evaluate draft.24 H-6 (poc_spec03_auth_precedence.py) against the draft.25 SPEC-03 unified numbered order.
The d24 PoC hard-codes the draft.24 "text" column; draft.25 rewrote SPEC-03:178-190 / :202 (D25-FIX-13/14). This script
re-runs that PoC (adapted harness, 3 shards) and compares each REFERENCE output with the first-failing step under the
draft.25 numbered order. Usage: reeval_H6_draft25_order.py [checkout]. Exit 0 = H-6 still CONFIRMED, 1 = fixed, 2 = error."""
import os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
co = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-p1"
spec = open(os.path.join(co, "spec/SPEC-03-identity-and-custody.md"), encoding="utf-8").read()
for a in ("(6) Provisional key continuity", "(7) Challenge TTL & wall-clock window", "(9) Named-mode / upgrade chain & set-entry authentication",
          "(10) Universal origin / rebind / end / ward gate (post-auth)", "Step 9b.4 payload-to-envelope policy binding",
          "(10) resolve `owner` against `trust_root_pin`", "(12) run the universal origin/rebind/end gate"):
    print(f"anchor SPEC-03 {a!r}: {a in spec}")
    if a not in spec:
        print("RESULT: ERROR anchor missing"); sys.exit(2)
# first failing step under draft.25 SPEC-03:179-190 (auth) / :202 (owner-command)
d25 = {"P1": ("AUTH_KEY_UNPINNED", "step 9 (missing auth_proof) before step 10 (ward gate)"),
       "P2": ("AUTH_KEY_UNPINNED", "step 9 before step 10"),
       "P3": ("DEVICE_UNAUTHORIZED", "owner step 10 (device proof) before step 12 (ward gate)"),
       "P4": ("DEVICE_UNAUTHORIZED", "owner step 11 (ceiling) before step 13 (seal)"),
       "P5": ("WIRE_SIGNATURE", "step 8/9 presence before step 11 seal"),
       "P6": ("WIRE_SIGNATURE", "step 8/9 presence before step 11 seal"),
       "P7": ("AUTH_KEY_UNPINNED", "step 6 (provisional key) before step 7 (expiry)"),
       "P8": ("WIRE_SIGNATURE", "step 1 (9b.4 policy binding) before step 5 (nonce)"),
       "P9": ("WIRE_SIGNATURE", "step 1 (9b.4 policy binding) before step 7 (expiry)")}
env = dict(os.environ, P1_CHECKOUT=co)
out = subprocess.run([sys.executable, "-P", "-s", os.path.join(HERE, "poc_spec03_auth_precedence.py")], capture_output=True, text=True, env=env, timeout=900).stdout
div = 0
for m in re.finditer(r"^(?:DIVERGE|same)\s+(P\d) .*?reference=\('REFUSE', '([A-Z_]+)'\)", out, re.M):
    p, ref = m.group(1), m.group(2)
    exp, why = d25[p]
    st = "OK " if ref == exp else "DIV"
    div += ref != exp
    print(f"{st} {p}: reference={ref} draft.25-order={exp}  [{why}]")
print(f"RESULT: {'CONFIRMED' if div else 'NOT-CONFIRMED'} {div}/9 probes diverge from the draft.25 SPEC-03 numbered order (d24 H-6 {'open' if div else 'fixed'})")
sys.exit(0 if div else 1)
