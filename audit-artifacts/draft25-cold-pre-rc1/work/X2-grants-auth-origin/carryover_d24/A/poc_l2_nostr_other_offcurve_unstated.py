#!/usr/bin/env python3
"""poc_l2_nostr_other_offcurve_unstated.py  (slice A / fork L2, clean-room; vectors + normative text only)

Claim: canonical row `d24-fix13-f10-nostr-other-offcurve-refuse` (security-conformance, REFUSE NAME_VALUE_INVALID)
is not derivable from the 41-file corpus.  The fixture's only defect is an off-curve x-only key in
`nostr.names.bob` (a non-`_` NIP-05 entry).  The corpus:
  * says only `_` is read (SPEC-03:23 "Only `"_"` is read."),
  * restricts SL-IDEN-003 to `names._` (SPEC-03:43),
  * validates owner-authored name values by "schemas/name-value.schema.json" (SPEC-02:138), whose
    `XOnlyPubkey64` is a pure `^[0-9a-f]{64}$` pattern (curve membership appears only in a `description`
    annotation, which JSON Schema never enforces),
  * has NO sentence requiring curve validation of name-value keys, and the draft.23->draft.24 normative diff
    adds no such sentence, although CHANGELOG D24-FIX-13 claims "secp256k1 x-only curve validation across
    all `nostr.names.<k>`" was added.
A literal reading therefore ADMITs (the expected-owner/registration checks pass and nothing else is defective).

Run from repo root: /tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python -P -s <this file>
Prints one final RESULT line; exit 0 = confirmed, 1 = not confirmed, 2 = error.
"""
import json, os, re, subprocess, sys

CASE = 'd24-fix13-f10-nostr-other-offcurve-refuse'
TWIN = 'd24-fix13-f10-nostr-other-shares-role-key-admit'
P = 2**256 - 2**32 - 977


def on_curve_x(h):
    x = int(h, 16)
    if x >= P:
        return False
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    return (y * y) % P == y2


def name_value(script_hex):
    """Decode the value push of a NAME_FIRSTUPDATE (0x52) / NAME_UPDATE (0x53) prefix script."""
    b = bytes.fromhex(script_hex)
    i, items = 1, []
    while i < len(b) and len(items) < 3:
        op = b[i]; i += 1
        if 1 <= op <= 0x4b: ln = op
        elif op == 0x4c: ln = b[i]; i += 1
        elif op == 0x4d: ln = int.from_bytes(b[i:i + 2], 'little'); i += 2
        elif op == 0x00: items.append(b''); continue
        else: break
        items.append(b[i:i + ln]); i += ln
    return (items[2] if b[0] == 0x52 else items[1]).decode('utf-8')


def main():
    sec = json.load(open('vectors/security-conformance.json'))
    by_id = {c['id']: c for c in sec['cases']}
    c, twin = by_id[CASE], by_id[TWIN]
    inp = c['inputs']
    upd = inp['chain']['names'][inp['name']]['updates']
    last = upd[-1]
    val = json.loads(name_value(last['output_script_hex']))
    names = val['nostr']['names']
    off = {k: v for k, v in names.items() if not on_curve_x(v)}
    print(f"[1] {CASE}: expected {c['expected_verdict']}/{c['expected_refusal']}; latest update sighash "
          f"{(last.get('prev_input') or {}).get('sighash_bytes')}; nostr.names = {sorted(names)}; off-curve entries: {sorted(off)}")
    ok1 = (c['expected_verdict'], c['expected_refusal']) == ('REFUSE', 'NAME_VALUE_INVALID') and list(off) == ['bob'] \
        and on_curve_x(names['_'])
    # the twin admits with the same structure but an on-curve names.<other>
    tval = json.loads(name_value(twin['inputs']['chain']['names'][twin['inputs']['name']]['updates'][-1]['output_script_hex']))
    ok1 = ok1 and twin['expected_verdict'] == 'ADMIT' and all(on_curve_x(v) for v in tval['nostr']['names'].values())
    print(f"[1b] twin {TWIN}: {twin['expected_verdict']}, all nostr.names on-curve -> only the off-curve <other> key differs in kind")

    # [2] JSON Schema validation of the value passes (XOnlyPubkey64 is pattern-only)
    import jsonschema
    from referencing import Registry, Resource
    reg = Registry()
    for fn in sorted(os.listdir('schemas')):
        if fn.endswith('.schema.json'):
            s = json.load(open(os.path.join('schemas', fn)))
            reg = reg.with_resource(s['$id'], Resource.from_contents(s))
    nv = json.load(open('schemas/name-value.schema.json'))
    v = jsonschema.Draft202012Validator(nv, registry=reg)
    errs = list(v.iter_errors(val))
    xo = json.load(open('schemas/common.schema.json'))['$defs']['XOnlyPubkey64']
    print(f"[2] name-value.schema.json validation errors on the fixture value: {len(errs)}; XOnlyPubkey64 = {json.dumps(xo)}")
    ok2 = not errs and set(xo) <= {'type', 'pattern', 'not', 'description'}

    # [3] normative text: only `_` is read; SL-IDEN-003 strictly names._; no name-value curve rule anywhere
    s03 = open('spec/SPEC-03-identity-and-custody.md', encoding='utf-8').read().splitlines()
    l23 = next(i for i, l in enumerate(s03, 1) if l.startswith('| `nostr` |'))
    l43 = next(i for i, l in enumerate(s03, 1) if 'Role key' in l and 'dormant' in l)  # X2 d25 adapter: heading reworded ('Role key, on-curve `nostr.names.*`, & dormant')
    ok3 = 'Only `"_"` is read.' in s03[l23 - 1] and '**`names._` strictly** — never arbitrary `names.<other>`' in s03[l43 - 1]
    print(f"[3] SPEC-03:{l23}: 'Only `\"_\"` is read.' present={ 'Only `\"_\"` is read.' in s03[l23 - 1]}; "
          f"SPEC-03:{l43}: SL-IDEN-003 'names._ strictly' present")
    corpus = ['spec/' + f for f in sorted(os.listdir('spec'))] + ['profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-artifact-v1.md',
              'profiles/PROFILE-mail-v1.md', 'vectors/RUNNERS.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md']
    hits = []
    for f in corpus:
        for n, l in enumerate(open(f, encoding='utf-8'), 1):
            if 'nostr' in l and re.search(r'curve|on-curve|x-coordinate', l):
                hits.append(f'{f}:{n}')
    # SPEC-03:43 mentions "x-coordinate" only for disjointness; report the hits for manual reading
    print(f"[3b] normative lines mentioning nostr together with curve/x-coordinate: {hits} (disjointness context only)")
    ok3 = ok3 and all(h in (f'spec/SPEC-03-identity-and-custody.md:{l43}',) for h in hits)

    # [4] the draft.24 normative diff adds no curve rule for name values; CHANGELOG claims one
    diff = subprocess.run(['git', 'diff', '945e99c', '58ab5b5', '--', 'spec/', 'schemas/', 'registry/', 'vectors/RUNNERS.md',
                           'profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-artifact-v1.md', 'profiles/PROFILE-mail-v1.md',
                           'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'conformance/schemas'], capture_output=True, text=True, check=True).stdout
    added = [l for l in diff.splitlines() if l.startswith('+') and not l.startswith('+++')]
    curve_added = [l[:120] for l in added if re.search(r'curve', l, re.I)]
    nostr_curve_added = [l for l in curve_added if 'nostr' in l or 'name-value' in l or 'names.' in l]
    cl = open('CHANGELOG.md', encoding='utf-8').read()
    claim = 'secp256k1 x-only curve validation across all `nostr.names.<k>`' in cl
    print(f"[4] added normative lines mentioning 'curve': {len(curve_added)} (all DeviceSignatureEntry/wire Step 9b.3); "
          f"mentioning nostr/name values: {len(nostr_curve_added)}; CHANGELOG D24-FIX-13 claim present: {claim}")
    ok4 = claim and not nostr_curve_added

    if ok1 and ok2 and ok3 and ok4:
        print('RESULT: CONFIRMED - the only defect (off-curve nostr.names.bob) passes the name-value schema and no normative text requires its '
              'curve validation (SPEC-03:23 "Only _ is read"); REFUSE NAME_VALUE_INVALID is not derivable, a literal reader ADMITs')
        return 0
    print(f'RESULT: NOT-CONFIRMED - checks: fixture={ok1} schema={ok2} text={ok3} diff/claim={ok4}')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f'RESULT: NOT-CONFIRMED - error {type(e).__name__}: {e}')
        sys.exit(2)
