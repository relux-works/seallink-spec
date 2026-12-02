#!/usr/bin/env python3
"""PoC: the reference wire pipeline (SPEC-01 §7 Step 10) refuses a self-consistently signed seallink-origin/1 whose
guardian_policy.challenger_pk shares an x-coordinate with disposer_pk (ORIGIN_UNVERIFIED), but no prose rule
(SPEC-01 §7 Step 10, SPEC-04 §2.1(4), §3.1(1), §3.2(1-3)) requires disposer/challenger disjointness -- prose only
requires disposer_pk != arbiter_pk. A prose-faithful verifier ADMITs the same bytes: accept/reject divergence on a
core object, decided by a rule that exists only in tools/seallink_ref.py::check_guardian_policy_consistency."""
import argparse, json, os, sys, copy, re, glob
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
cases = {c['id']: c for c in json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']}
base = cases['d15-origin-identity-commitments-and-ceilings-admit']['inputs']['object']
v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
k = sl.deterministic_privkey('poc-origin-resigner')   # wire level checks self-consistency only (policy binding is domain-level)
def run(payload):
    r = v.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(payload, [k])))
    return (True, 'ADMIT') if r[0] is True else r
p0 = copy.deepcopy(base['payload'])
gp = p0['guardian_policy']
print('baseline (re-signed, unchanged payload) ->', run(p0))
p1 = copy.deepcopy(p0); p1['guardian_policy']['challenger_pk'] = gp['disposer_pk']
print('challenger_pk == disposer_pk ->', run(p1))
neg = ('03' if gp['disposer_pk'][:2] == '02' else '02') + gp['disposer_pk'][2:]
p2 = copy.deepcopy(p0); p2['guardian_policy']['challenger_pk'] = neg
print('challenger_pk == negated disposer_pk (same x) ->', run(p2) if sl.is_valid_compressed_pubkey(neg) else 'n/a')
p3 = copy.deepcopy(p0); p3['guardian_policy']['challenger_pk'] = gp['arbiter_pk']
print('challenger_pk == arbiter_pk (control: prose silent, reference silent) ->', run(p3))
spec01 = open(os.path.join(args.repo, 'spec/SPEC-01-wire-and-crypto.md'), encoding='utf-8').read()
step10 = spec01.split('10. **Chain-independent')[1].split('---')[0]
spec04 = open(os.path.join(args.repo, 'spec/SPEC-04-origin-and-guardianship.md'), encoding='utf-8').read()
s04 = spec04.split('### 2.1')[1].split('### 3.3')[0]          # SPEC-04 §2.1 .. §3.2 (origin + guardian_policy + invariants)
hits = [m.group(0).strip()[:160] for m in re.finditer(r'[^.\n]*challenger[^.\n]*(disjoint|distinct|!=)[^.\n]*', step10 + s04)]
print('SPEC-01 Step 10 mentions challenger:', 'challenger' in step10)
print('SPEC-04 §2.1-§3.2 sentences requiring challenger disjointness:', hits if hits else 'none')
print('(SPEC-02 §3.1 x-coordinate disjointness applies only when a guardian_slot_pending ScriptPolicy is compiled at Stage-1 appointment -> CHAIN_SCRIPT_UNSUPPORTED, not to origin validity)')
ok = run(p0)[0] is True and run(p1) == (False, 'ORIGIN_UNVERIFIED') and not hits
print('RESULT: CONFIRMED reference enforces an unspecified disposer/challenger disjointness rule at wire Step 10 (ORIGIN_UNVERIFIED)' if ok else 'RESULT: NOT CONFIRMED')
