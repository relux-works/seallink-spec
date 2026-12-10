#!/usr/bin/env python3
"""A-03 PoC (clean-room; vectors + normative text only; no tools/ import).

Claim: NEW row d24-fix12-m7-preauth-zero-write-issuer-role-refuse (canonical NDJSON 3195: REFUSE CRED_ISSUER_CLOSED)
carries two independent defects: (1) the envelope is signed under a policy that is NOT the issuer's `link.grant`
(SPEC-01:128 "Any mismatch refuses with `WIRE_SIGNATURE`"), and (2) a confirmed owner-authored 0x0b(grant) break with
h_c <= anchor_height (-> CRED_ISSUER_CLOSED).  No normative text defines `verify_issuer_role_at_height` or orders these
two checks for it (RUNNERS.md:213 only names the call); the two nearest normative orders disagree:
SPEC-05:121 (verify_credential step 6) checks role_policy match (WIRE_SIGNATURE) BEFORE the 0x0b check, while
SPEC-06:156 (verify_invocation step 7c) checks 0x0b (CRED_ISSUER_CLOSED) BEFORE the policy/signature checks.
"""
import json, sys, glob

def pushes(script):
    out, i = [], 1
    while i < len(script):
        op = script[i]
        if 1 <= op <= 0x4b:
            out.append(script[i + 1:i + 1 + op]); i += 1 + op
        elif op == 0x4c:
            n = script[i + 1]; out.append(script[i + 2:i + 2 + n]); i += 2 + n
        elif op == 0x4d:
            n = int.from_bytes(script[i + 1:i + 3], 'little'); out.append(script[i + 3:i + 3 + n]); i += 3 + n
        else:
            break
    return out

def name_value(update):
    s = bytes.fromhex(update['output_script_hex'])
    p = pushes(s)
    if s[0] == 0x52:   # NAME_FIRSTUPDATE <name> <rand> <value>
        return json.loads(p[2])
    if s[0] == 0x53:   # NAME_UPDATE <name> <value>
        return json.loads(p[1])
    return None

def main():
    spec05 = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    spec06 = open('spec/SPEC-06-grants-and-delegation.md', encoding='utf-8').read().splitlines()
    spec01 = open('spec/SPEC-01-wire-and-crypto.md', encoding='utf-8').read().splitlines()
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    # X2 d25 adapter: content-based lookups (draft.25 moved/rewrote these lines); a missing needle counts as False.
    s121 = next((l for l in spec05 if 'verify_issuer_role_at_height' in l and l.lstrip().startswith('6.')), '')
    s155 = next((l for l in spec06 if '`CRED_ISSUER_CLOSED`' in l and '(`WIRE_SIGNATURE`)' in l and 'BEFORE' in l), '')
    s128 = next((l for l in spec01 if 'Any mismatch refuses with `WIRE_SIGNATURE`' in l), '')
    r213 = next((l for l in runners if l.startswith('| **`verify_issuer_role_at_height`')), '')
    def _lt(t, x, y):
        return x in t and y in t and t.index(x) < t.index(y)
    a = _lt(s121, 'role_policy', '`0x0b` compromise check') and 'WIRE_SIGNATURE' in s121
    b = _lt(s155, '`CRED_ISSUER_CLOSED`', '(`WIRE_SIGNATURE`)') and 'BEFORE' in s155
    c = 'Any mismatch refuses with `WIRE_SIGNATURE`' in s128
    print('X2 d25: SPEC-05 step 6 orders (6f) WIRE_SIGNATURE strictly BEFORE (6g) 0x0b:', '(6f) fail on envelope signature/policy mismatch' in s121 and _lt(s121, '(6f)', '(6g)'),
          '| RUNNERS verify_issuer_role_at_height row present & ordered:', bool(r213) and _lt(r213, '`(6)` envelope signature mismatch', '`(7)` unless `ignore_role_break`'))
    spec_defines = [f for f in sorted(glob.glob('spec/*.md') + glob.glob('profiles/PROFILE-*.md'))
                    if 'verify_issuer_role_at_height' in open(f, encoding='utf-8').read()]
    print('SPEC-05:121 (credential step 6) role_policy/WIRE_SIGNATURE listed before 0x0b/CRED_ISSUER_CLOSED:', a)
    print('SPEC-06:156 (invocation 7c) 0x0b/CRED_ISSUER_CLOSED BEFORE policy/WIRE_SIGNATURE:', b)
    print('SPEC-01:128 universal policy binding mismatch -> WIRE_SIGNATURE:', c)
    print('spec/profile files defining verify_issuer_role_at_height:', spec_defines, '| RUNNERS row order stated:', 'before' in r213.lower())
    d = json.load(open('vectors/security-conformance.json'))
    by = {x['id']: x for x in d['cases']}
    case = by['d24-fix12-m7-preauth-zero-write-issuer-role-refuse']
    i = case['inputs']
    pin = i['issuer_pin']; ah = i['anchor_height']; role = i['role']
    lin = i['chain']['names'][pin['name']]
    ups = [u for u in lin['updates'] if u['confirmed_height'] <= ah]
    vals = [(u['confirmed_height'], name_value(u)) for u in ups]
    grant_key = None
    for h, v in vals:
        if v and isinstance(v.get('link'), dict) and 'grant' in v['link']:
            grant_key = v['link']['grant']
    env_pks = i['envelope']['signatures']['policy']['pks']
    print('issuer', pin['name'], '| role', role, '| anchor_height', ah, '| link.grant at anchor =', grant_key, '| envelope signatures.policy.pks =', env_pks)
    unauthorized = grant_key is not None and env_pks != [grant_key]
    brk = None
    for u in ups:
        for hx in ([u.get('opreturn_hex')] if u.get('opreturn_hex') else []) + [o.get('script_hex') or o for o in (u.get('opreturns') or []) if isinstance(o, (str, dict))]:
            if not isinstance(hx, str): continue
            raw = bytes.fromhex(hx)
            if raw[:7] == bytes.fromhex('6a05534c4e4b0b'):
                payload = raw[8:8 + raw[7]]
                h_c = int.from_bytes(payload[33:41], 'little')
                brk = (u['confirmed_height'], h_c)
    print('confirmed 0x0b frame (block height, h_c):', brk, '| h_c <= anchor_height:', brk is not None and brk[1] <= ah)
    others = [x['id'] for x in d['cases'] if x['runner'] == 'issuer_role' and x['id'] != case['id']]
    print('other issuer_role vectors (none combines both defects; listed for reference):', len(others))
    print('expected:', case['expected_verdict'], case['expected_refusal'], '| expect_zero_writes/closures:', i.get('expect_zero_writes'), i.get('expect_zero_closures'))
    ok = a and b and c and not spec_defines and unauthorized and brk is not None and brk[1] <= ah and case['expected_refusal'] == 'CRED_ISSUER_CLOSED'
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          '- row 3195 has 2 defects (WIRE_SIGNATURE, CRED_ISSUER_CLOSED); no text orders them for verify_issuer_role_at_height and SPEC-05:121 vs SPEC-06:156 give opposite orders'
          if ok else '- precedence ambiguity not established')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
