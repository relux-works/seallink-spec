#!/usr/bin/env python3
"""poc_l2_mofn_hpolicy_undefined.py  (slice A / fork L2, clean-room; vectors + normative text only)

Claim: canonical row `d24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse` (REFUSE NAME_VALUE_INVALID) depends on
"canonical `H_policy(owner_policy)` for `m-of-n` multisig" (SPEC-02:138, new in draft.24).  `H_policy` occurs once in
the corpus and is never defined; SPEC-03:36/:43 define the canonical policy hash only for ThresholdPolicy
`{"m","pks":[xonly]}` and the 1-of-1 key form `SHA256(JCS({"m":1,"pks":[k]}))`.  The dormant pin in the fixture
equals the hash of a *derived* ThresholdPolicy (drop `kind`, map 33-byte compressed keys to 32-byte x-only,
keep order) - a conversion the text never states.  Hashing the OwnerScriptPolicy object itself (the literal
`H_policy(owner_policy)`) or the compressed-key form yields no collision -> ADMIT.

Run from repo root with the venv python (-P -s).  Exit 0 = confirmed, 1 = not, 2 = error.
"""
import hashlib, json, os, subprocess, sys

CASE = 'd24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse'


def jcs(o):
    # Restricted JCS for ASCII-only objects with string/int members: sorted keys, no whitespace
    return json.dumps(o, separators=(',', ':'), sort_keys=True, ensure_ascii=False).encode('utf-8')


def name_value(script_hex):
    b = bytes.fromhex(script_hex); i, items = 1, []
    while i < len(b) and len(items) < 3:
        op = b[i]; i += 1
        if 1 <= op <= 0x4b: ln = op
        elif op == 0x4c: ln = b[i]; i += 1
        elif op == 0x4d: ln = int.from_bytes(b[i:i + 2], 'little'); i += 2
        else: break
        items.append(b[i:i + ln]); i += ln
    return (items[2] if b[0] == 0x52 else items[1]).decode('utf-8')


def main():
    sec = json.load(open('vectors/security-conformance.json'))
    c = next(x for x in sec['cases'] if x['id'] == CASE)
    inp = c['inputs']; ups = inp['chain']['names'][inp['name']]['updates']
    owner = ups[-1]['owner_policy']
    val = json.loads(name_value(ups[-1]['output_script_hex']))
    pin = val['link']['grant']['p']
    print(f"[1] {CASE}: expected {c['expected_verdict']}/{c['expected_refusal']}; owner_policy kind={owner['kind']} m={owner['m']} "
          f"n={len(owner['pks'])}; value={json.dumps(val)}")
    readings = {
        'R1 SHA256(JCS({m, pks:[xonly(pk)]}))  [derived ThresholdPolicy]': {'m': owner['m'], 'pks': [k[2:] for k in owner['pks']]},
        'R2 SHA256(JCS(owner_policy))           [literal H_policy(owner_policy)]': owner,
        'R3 SHA256(JCS({m, pks:[compressed]}))  [no key mapping]': {'m': owner['m'], 'pks': owner['pks']},
    }
    res = {}
    for k, obj in readings.items():
        h = hashlib.sha256(jcs(obj)).hexdigest(); res[k] = (h == pin)
        print(f"    {k}: {h[:16]}... collides with dormant pin: {h == pin}")
    # 1-of-1 rule of SPEC-03:43 for each individual owner key: no collision either
    single = any(hashlib.sha256(jcs({'m': 1, 'pks': [k[2:]]})).hexdigest() == pin for k in owner['pks'])
    print(f"[2] SPEC-03:43 per-key 1-of-1 rule SHA256(JCS({{m:1,pks:[k]}})) collides for some owner key: {single}")

    corpus = ['spec/' + f for f in sorted(os.listdir('spec'))] + ['profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-artifact-v1.md',
              'profiles/PROFILE-mail-v1.md', 'vectors/RUNNERS.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md']
    occ = [(f, n) for f in corpus for n, l in enumerate(open(f, encoding='utf-8'), 1) if 'H_policy' in l]
    print(f"[3] occurrences of 'H_policy' in the prose corpus: {occ} (no definition anywhere)")
    old = subprocess.run(['git', 'show', '945e99c:spec/SPEC-02-ledger-and-names.md'], capture_output=True, text=True, check=True).stdout
    new_clause = 'canonical `H_policy(owner_policy)` for `m-of-n` multisig'
    print(f"[4] clause '{new_clause}' in draft.23 SPEC-02: {new_clause in old}; in draft.24: "
          f"{new_clause in open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read()}")
    keys = list(readings)
    ok = (c['expected_verdict'], c['expected_refusal']) == ('REFUSE', 'NAME_VALUE_INVALID') and res[keys[0]] and not res[keys[1]] \
        and not res[keys[2]] and not single and len(occ) == 1 and new_clause not in old
    if ok:
        print('RESULT: CONFIRMED - the REFUSE row exists only under an unstated owner_policy->ThresholdPolicy mapping (R1); the literal '
              'H_policy(owner_policy) (R2) and the stated 1-of-1 rule give no collision (ADMIT); H_policy is undefined')
        return 0
    print('RESULT: NOT-CONFIRMED - readings ' + json.dumps({k[:2]: v for k, v in res.items()}))
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f'RESULT: NOT-CONFIRMED - error {type(e).__name__}: {e}')
        sys.exit(2)
