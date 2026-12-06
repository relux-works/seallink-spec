"""Re-check of draft.21 MEDIUM E3-08 / M-15b (no refusal code for an omitted trust_root_pin when device_proof is present).

draft.21: the corpus attached no code to the statement-side rule; the vector d21-fix28-stmt-junk-device-proof-non-fido2-ep-refuse
expected DEVICE_UNAUTHORIZED.  CONFIRMED = still no code; NOT-CONFIRMED = fixed.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run

CID = 'd21-fix28-stmt-junk-device-proof-non-fido2-ep-refuse'
S3 = 'spec/SPEC-03-identity-and-custody.md'


def main():
    print('Normative text (draft.22):')
    quote(S3, 'or omitted `trust_root_pin` (`DEVICE_UNAUTHORIZED`), and `trust_root_pin != issuer` (`NAME_OWNER_MISMATCH`)')
    quote(S3, 'requiring non-null local `trust_root_pin` matching `issuer` -> `DEVICE_UNAUTHORIZED` if omitted, `NAME_OWNER_MISMATCH` if mismatched')
    quote('vectors/RUNNERS.md', 'mandatory `trust_root_pin` when `device_proof` present (`DEVICE_UNAUTHORIZED` on missing/mismatched pin)')
    c = security_cases()[CID]
    i = c['inputs']
    print(f'{CID}: device_proof={i.get("device_proof")} trust_root_pin present={"trust_root_pin" in i} expected_policy present={"expected_policy" in i} '
          f'-> {c["expected_verdict"]}/{c["expected_refusal"]}')
    derived = 'DEVICE_UNAUTHORIZED'  # stage (4): device_proof with non-FIDO2 expected_policy AND omitted trust_root_pin -> DEVICE_UNAUTHORIZED
    finish(c['expected_refusal'] != derived,
           f'SPEC-03 §3.1 stage (4) now attaches DEVICE_UNAUTHORIZED to an omitted trust_root_pin (and to device_proof on a non-FIDO2 expected_policy); vector {c["expected_refusal"]} derives (E3-08 fixed; RUNNERS still says DEVICE_UNAUTHORIZED for a MISMATCHED pin where SPEC says NAME_OWNER_MISMATCH, see poc_r21_statement_order.py)')


run(main)
