"""E3-F9: verify_statement's "mandatory trust_root_pin when device_proof present" has no refusal code in the corpus,
while the analogous owner-command rule maps an omitted/mismatched trust_root_pin to NAME_OWNER_MISMATCH.
Vector d21-fix28-stmt-junk-device-proof-non-fido2-ep-refuse (device_proof={}, trust_root_pin omitted) depends on it."""
import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, line, finish, run

CID = 'd21-fix28-stmt-junk-device-proof-non-fido2-ep-refuse'


def main():
    c = security_cases()[CID]
    i = c['inputs']
    print(f'{CID}: statement_kind={i["statement"]["payload"]["statement_kind"]} device_proof={i.get("device_proof")} '
          f'trust_root_pin present={"trust_root_pin" in i} expected_policy present={"expected_policy" in i} -> {c["expected_verdict"]}/{c["expected_refusal"]}')
    print('Normative text:')
    quote('vectors/RUNNERS.md', 163, '-> mandatory `trust_root_pin` when `device_proof` present -> name + universal origin/ward gate')
    quote('spec/SPEC-03-identity-and-custody.md', 102, 'mandatory `trust_root_pin` whenever `device_proof` is supplied')
    quote('spec/SPEC-03-identity-and-custody.md', 102, 'supplying `device_proof` (requiring non-null local `trust_root_pin` matching `issuer` and `not is_foreign_service`, `D20-FIX-12`)')
    quote('spec/SPEC-03-identity-and-custody.md', 190, 'mandatory `trust_root_pin` matching `owner` (`NAME_OWNER_MISMATCH` if omitted or mismatched)')
    quote('vectors/RUNNERS.md', 162, 'mandatory `trust_root_pin` (`NAME_OWNER_MISMATCH`)')
    # Does any line define the code for the statement-side trust_root_pin requirement?
    r163 = line('vectors/RUNNERS.md', 163)
    seg = r163.split('mandatory `trust_root_pin` when `device_proof` present')[1].split('->')[0]
    print('  RUNNERS.md:163 code attached to the trust_root_pin stage:', re.findall(r'`([A-Z_]{6,})`', seg) or 'none')
    stmt_codes = []
    for p in ('spec/SPEC-03-identity-and-custody.md', 'vectors/RUNNERS.md'):
        for n, l in enumerate(open(p, encoding='utf-8'), 1):
            for m in re.finditer(r'trust_root_pin`[^.;]{0,80}?\(`([A-Z_]+)`', l):
                stmt_codes.append((f'{p}:{n}', m.group(1)))
    print('  "trust_root_pin ... (`CODE`)" attachments in the corpus:', stmt_codes)
    statement_specific = [x for x in stmt_codes if x[1] == 'DEVICE_UNAUTHORIZED']
    finish(not re.findall(r'`([A-Z_]{6,})`', seg) and not statement_specific and c['expected_refusal'] == 'DEVICE_UNAUTHORIZED',
           'no statement-side refusal code for the trust_root_pin requirement; the only attached code (owner-command) is NAME_OWNER_MISMATCH, vector expects DEVICE_UNAUTHORIZED')


run(main)
