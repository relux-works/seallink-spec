#!/usr/bin/env python3
"""Verified-clean check (tasks 2 & 3): every CHANGED / GONE security row is backed by a draft.23 -> draft.24 TEXT change,
and the draft.24 fixture actually reaches the changed rule.
 CHANGED d19-mc1-fido2-origin-bad-rp-host (ADMIT -> REFUSE AUTH_CHALLENGE_INVALID): SPEC-03:178 fallback removed;
   service_id 'https://bad..example.org' is neither a valid web origin (empty DNS label, SPEC-01:93 'valid non-IP DNS
   hostname') nor a NameStr (common.schema.json pattern) -> no derivable expected host -> AUTH_CHALLENGE_INVALID.
 CHANGED d9-m5-0x10-missing-block-time-locked-out-promotes: SPEC-04:217 'failing closed as locked out' ->
   'failing closed **ORIGIN_STATUS_INCOMPLETE**' (fixture-level derivation delegated to fork L2).
 GONE d19-mc2-{ac,au}-fido2-sub-localhost-admit: same text change; the replacement -refuse rows carry byte-identical inputs.
 GONE d7-b08-agent-session-checkpoint-zero-debit-admit: PROFILE-agent-v1:106 + registry constraints.json:75 now meter
   checkpoint (1 start); the replacement row uses op=halt."""
import json, re, subprocess, sys
def git(path): return subprocess.run(['git', 'show', '945e99c:' + path], capture_output=True, check=True).stdout.decode('utf-8')
def main():
    ok = True
    s03_24 = open('spec/SPEC-03-identity-and-custody.md', encoding='utf-8').read().splitlines()[177]
    s03_23 = git('spec/SPEC-03-identity-and-custody.md').splitlines()[177]
    t1 = ('otherwise falling back to `{expected_rp_id}`' in s03_23) and ('NO silent fallback to apex `expected_rp_id`' in s03_24) and ('`https://sub.localhost`' in s03_24)
    print('SPEC-03:178 fallback removed in d24 and sub.localhost named:', t1); ok &= t1
    s04_24 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().splitlines()[216]
    s04_23 = git('spec/SPEC-04-origin-and-guardianship.md').splitlines()[216]
    t2 = ('failing closed as locked out if omitted' in s04_23) and ('failing closed **`ORIGIN_STATUS_INCOMPLETE`** if omitted' in s04_24)
    print('SPEC-04:217 0x10 missing cancel_block_time: locked out -> ORIGIN_STATUS_INCOMPLETE:', t2); ok &= t2
    pa24 = open('profiles/PROFILE-agent-v1.md', encoding='utf-8').read().splitlines()[105]
    pa23 = git('profiles/PROFILE-agent-v1.md').splitlines()[105]
    c24 = json.load(open('registry/constraints.json')); c23 = json.loads(git('registry/constraints.json'))
    f = lambda c: [q['reserve_formula'] for q in c['standard_quota_kinds'] if q['kind'] == 'seallink/count'][0]
    t3 = ("op = \"checkpoint\"` or `op = \"halt\"` reserves **`0`** units" in pa23) and ('`op = "checkpoint"`) reserve `1` unit' in pa24) \
         and ("in ('checkpoint', 'halt')" in f(c23)) and ("== 'halt'" in f(c24))
    print('checkpoint metering changed in PROFILE-agent-v1:106 and constraints.json:', t3); ok &= t3
    ns = json.load(open('schemas/common.schema.json'))['$defs']['NameStr']['pattern']
    sid = 'https://bad..example.org'
    host = sid.split('://', 1)[1]
    ldh = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$')
    t4 = (re.match(ns, sid) is None) and (ldh.match(host) is None)
    print("service_id 'https://bad..example.org': NameStr?", re.match(ns, sid) is not None, '| valid DNS hostname?', ldh.match(host) is not None); ok &= t4
    d24 = json.load(open('vectors/security-conformance.json'))
    by = {c['id']: c for c in d24['cases']}; del d24
    raw = subprocess.run(['git', 'show', '945e99c:vectors/security-conformance.json'], capture_output=True, check=True).stdout
    d23 = json.loads(raw); del raw
    by23 = {c['id']: c for c in d23['cases'] if c['id'] in ('d19-mc2-ac-fido2-sub-localhost-admit', 'd19-mc2-au-fido2-sub-localhost-admit', 'd7-b08-agent-session-checkpoint-zero-debit-admit')}
    del d23
    for g, n in (('d19-mc2-ac-fido2-sub-localhost-admit', 'd19-mc2-ac-fido2-sub-localhost-refuse'), ('d19-mc2-au-fido2-sub-localhost-admit', 'd19-mc2-au-fido2-sub-localhost-refuse')):
        same = by23[g]['inputs'] == by[n]['inputs']
        print(f'GONE {g} -> NEW {n}: identical inputs={same}; new expected={by[n]["expected_verdict"]} {by[n]["expected_refusal"]}; gone still present={g in by}')
        ok &= same and n in by and g not in by
    old = by23['d7-b08-agent-session-checkpoint-zero-debit-admit']['inputs']['invocation']['payload']['arguments']['op']
    new = by['d7-b08-agent-session-halt-zero-debit-admit']['inputs']['invocation']['payload']['arguments']['op']
    print('GONE d7-b08 checkpoint (op=%s) replaced by d7-b08 halt (op=%s)' % (old, new)); ok &= (old == 'checkpoint' and new == 'halt')
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED', '- every CHANGED/GONE security row is backed by a d23->d24 text change' if ok else '- unbacked change found')
    return 0 if ok else 1
if __name__ == '__main__':
    try: sys.exit(main())
    except Exception as e: print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
