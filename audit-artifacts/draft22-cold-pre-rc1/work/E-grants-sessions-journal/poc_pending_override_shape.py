"""E-NEW: root-cancel `pending_override` record shape / defaults are undefined; two vectors depend on an unstated default.

SPEC-03 §6(3) defines the persisted override record as {override_id, host_id, proposed_trust_root, started_height,
effective_height, state: "pending"} with effective_height = started_height + 1008, and makes root-cancel fail closed with
MANIFEST_MISMATCH "on omitted or mismatched pending_override [invalid/negative started_height, mismatched override_id/host_id,
or effective_height != started_height + 1008]" and INVOKE_TIME_INVALID "once chain.tip_height >= effective_height".
The runner contract types `pending_override` as a bare {"type": "object"} and RUNNERS §4.2 gives no shape or defaults.

Vectors d21-fix28-stmt-override-cancel-ok-before-eff (ADMIT) and -exact-eff-h (INVOKE_TIME_INVALID) OMIT effective_height
(and proposed_trust_root/state). They are reproducible only if an omitted effective_height silently defaults to
started_height + 1008; the text-literal check "effective_height != started_height + 1008" on an absent field (None / 0)
yields MANIFEST_MISMATCH for both. d22-fix08-root-cancel-wrong-local-host-refuse uses a field `subject_host` that the text
never defines (harmless only because the local_host_id check fires first).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, load_json

S3 = 'spec/SPEC-03-identity-and-custody.md'
TEXT_FIELDS = {'override_id', 'host_id', 'proposed_trust_root', 'started_height', 'effective_height', 'state'}


def derive(i, tip, default_eff):
    """Text-literal root-cancel override checks (local_host_id first, then pending_override, then the effective-height clock)."""
    subj = i['statement']['payload']['subject']
    if subj['host_id'] != i.get('local_host_id'):
        return ('REFUSE', 'DEVICE_UNAUTHORIZED')
    po = i.get('pending_override')
    if not isinstance(po, dict):
        return ('REFUSE', 'MANIFEST_MISMATCH')
    st = po.get('started_height')
    eff = po.get('effective_height', (st + 1008) if (default_eff and isinstance(st, int)) else None)
    if not isinstance(st, int) or st < 0 or po.get('override_id') != subj['override_id'] or po.get('host_id') != subj['host_id'] \
            or eff != st + 1008:
        return ('REFUSE', 'MANIFEST_MISMATCH')
    if tip >= eff:
        return ('REFUSE', 'INVOKE_TIME_INVALID')
    return ('ADMIT', None)


def main():
    print('Normative text:')
    quote(S3, 'persists `{override_id, host_id, proposed_trust_root, started_height, effective_height, state: "pending"}` durably')
    quote(S3, '**`MANIFEST_MISMATCH`** on omitted or mismatched `pending_override` [invalid/negative `started_height`, mismatched `override_id`/`host_id`, or `effective_height != started_height + 1008`]')
    quote(S3, 'and **`INVOKE_TIME_INVALID`** once `chain.tip_height >= effective_height`')
    rc = load_json('schemas/runner-contract.schema.json')
    def find_po(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == 'pending_override':
                    yield v
                else:
                    yield from find_po(v)
        elif isinstance(o, list):
            for v in o:
                yield from find_po(v)
    shapes = list(find_po(rc))
    print('  runner-contract.schema.json pending_override definitions:', shapes)
    rows, flips = [], []
    for cid, c in security_cases().items():
        i = c['inputs']
        if c['runner'] != 'statement' or i['statement']['payload'].get('statement_kind') != 'root-cancel' or 'device_proof' in i:
            continue
        tip = i['chain']['tip_height']
        po = i.get('pending_override') or {}
        strict = derive(i, tip, default_eff=False)
        lenient = derive(i, tip, default_eff=True)
        want = (c['expected_verdict'], c['expected_refusal'])
        extra = sorted(set(po) - TEXT_FIELDS); missing = sorted(TEXT_FIELDS - set(po))
        rows.append(cid)
        print(f'  {cid}: tip={tip} pending_override keys={sorted(po)} missing={missing} non-text={extra}')
        print(f'      text-literal (absent effective_height = mismatch) -> {strict}; with unstated default started+1008 -> {lenient}; vector -> {want}')
        if strict != want and lenient == want:
            flips.append(cid)
    print('vectors reproducible ONLY with the unstated effective_height default:', flips)
    finish(len(flips) >= 1 and all(s == {'type': 'object'} for s in shapes),
           f'{len(flips)} root-cancel vectors ({", ".join(flips)}) need an unstated pending_override.effective_height default; the input is typed as a bare object with no defined shape')


run(main)
