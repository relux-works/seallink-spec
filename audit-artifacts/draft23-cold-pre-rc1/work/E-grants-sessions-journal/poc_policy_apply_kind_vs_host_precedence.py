"""E-NEW (draft.23, D23-FIX-14 M-21 vector): `d23-fix14-m21-policy-apply-wrong-statement-kind-refuse` carries two
defects whose precedence the text orders the other way.

SPEC-03:193 (L2 policy-apply): "... REQUIRES a paired ... `seallink-statement/1` with `statement_kind = "config-section"` ...
  — omitting the paired `config-section` statement MUST refuse fail-closed [`MANIFEST_UNAVAILABLE`] — enforcing all three
  exact equalities: (1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2)
  `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`], and (3)
  `config_stmt.payload.statement_kind == "config-section"`, `object_id(...) == ...statement_id`, AND `body_sha256 == ...`
  — refusing **`MANIFEST_MISMATCH`** on any pairing, statement-ID, or digest mismatch)"
RUNNERS:171 (Fixed Normative Validation Order, verify_owner_command): "... verifies `paired_statement.payload.issuer ==
  trust_root_pin` -> `NAME_OWNER_MISMATCH`, `paired_statement.payload.subject.host_id == cmd.payload.target_executor` ->
  `DEVICE_UNAUTHORIZED`, `statement_kind == "config-section"` & ... -> `MANIFEST_MISMATCH`"
The vector pairs a `profile-section` statement whose subject is `{"section_kind": ...}` (no `host_id`), so it violates both
(2) and (3). In the listed order (1)->(2)->(3) the first failure is DEVICE_UNAUTHORIZED; the vector pins MANIFEST_MISMATCH;
a third reading ("not a config-section statement = paired config-section statement omitted") gives MANIFEST_UNAVAILABLE.
The d22-fix19 policy-apply negatives, by contrast, each carry exactly one defect.
RESULT: CONFIRMED iff the vector has >= 2 defects and the listed order yields a different code than the vector.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S3, R
from slcrypto import object_id, verify_signature_set

CID = 'd23-fix14-m21-policy-apply-wrong-statement-kind-refuse'


def defects(i):
    cmd = i['command']['payload']; pp = i['paired_statement']['payload']; a = cmd['arguments']
    return [d for d, bad in (('(1) issuer -> NAME_OWNER_MISMATCH', pp['issuer'] != i['trust_root_pin']),
                             ('(2) subject.host_id -> DEVICE_UNAUTHORIZED', pp['subject'].get('host_id') != cmd['target_executor']),
                             ('(3) statement_kind -> MANIFEST_MISMATCH', pp['statement_kind'] != 'config-section'),
                             ('(3) statement_id -> MANIFEST_MISMATCH', object_id(pp) != a['statement_id']),
                             ('(3) body_sha256 -> MANIFEST_MISMATCH', pp.get('body_sha256') != a['config_sha256'])) if bad]


def main():
    print('Normative text:')
    quote(S3, 'enforcing all **three exact equalities**: (1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`], and (3) `config_stmt.payload.statement_kind == "config-section"`')
    quote(S3, 'omitting the paired `config-section` statement MUST refuse fail-closed [`MANIFEST_UNAVAILABLE`]')
    quote(R, '`paired_statement.payload.subject.host_id == cmd.payload.target_executor` -> `DEVICE_UNAUTHORIZED`, `statement_kind == "config-section"`')
    cs = security_cases()
    c = cs[CID]; i = c['inputs']
    d = defects(i)
    pp = i['paired_statement']['payload']
    print(f'  {CID}: paired statement_kind={pp["statement_kind"]!r} subject={pp["subject"]} signature valid={verify_signature_set(i["paired_statement"])}')
    print(f'  defects: {d}')
    ordered = d[0].split('-> ')[1] if d else None
    print(f'  listed order (1)->(2)->(3): {ordered}; "omitted config-section" reading: MANIFEST_UNAVAILABLE; vector: {c["expected_verdict"]}/{c["expected_refusal"]}')
    for cid in ('d22-fix19-policy-apply-paired-wrong-issuer-refuse', 'd22-fix19-policy-apply-paired-wrong-host-refuse', 'd22-fix19-policy-apply-paired-bad-digest-refuse'):
        print(f'  contrast {cid}: defects={defects(cs[cid]["inputs"])} vector={cs[cid]["expected_refusal"]}')
    finish(len(d) >= 2 and ordered != c['expected_refusal'],
           f'{CID} violates {len(d)} equalities; the listed order gives {ordered}, the vector pins {c["expected_refusal"]} '
           f'(a third reading gives MANIFEST_UNAVAILABLE); the canonical code depends on an unstated precedence'
           if len(d) >= 2 and ordered != c['expected_refusal'] else 'vector isolated or consistent with the listed order')


run(main)
