"""Regression of draft.22 E-10 / L-6 (RUNNERS §3.3 verify_statement row vs SPEC-03 §3.1 stage order) on draft.23.

draft.22 divergences: (a) RUNNERS put the foreign-verifier refusal before network/genesis; (b) RUNNERS put the
root-rotate/root-cancel local_host_id binding after branch authentication; (c) RUNNERS gave DEVICE_UNAUTHORIZED for a
mismatched trust_root_pin with device_proof (SPEC: NAME_OWNER_MISMATCH). Residual: stage of the live 0x0b check
relative to branch authentication.
This PoC locates the stages in the draft.23 RUNNERS row and SPEC-03:102 and reports the residual.
RESULT: CONFIRMED iff any of (a)-(c) still diverges (E-10 NOT fixed).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import quote, line, find, finish, run, S3, R


def main():
    n = find(R, '| **`verify_statement` (`SPEC-03 §3`)** |')
    row = line(R, n)
    quote(R, '`(1)` Wire -> `(2)` `network`/`genesis` (`CHAIN_MISMATCH`)', n)
    quote(R, '`(3)` `is_foreign_service` refusing ALL own-host-only', n)
    quote(R, 'and `trust_root_pin != issuer` -> `NAME_OWNER_MISMATCH`', n)
    i_chain = row.find('`(2)` `network`/`genesis`')
    i_foreign = row.find('`(3)` `is_foreign_service`')
    i_local = row.find('`local_host_id` binding (`DEVICE_UNAUTHORIZED`)')
    i_branch = row.find('verify exact branch')
    a = not (0 <= i_chain < i_foreign)
    b = not (0 <= i_local < i_branch)
    c = 'trust_root_pin != issuer` -> `NAME_OWNER_MISMATCH`' not in row
    print(f'  [{R}:{n}] network/genesis@{i_chain} < foreign@{i_foreign}: {not a}; local_host_id@{i_local} < branch auth@{i_branch}: {not b}; '
          f'mismatched pin -> NAME_OWNER_MISMATCH: {not c}')
    s3 = find(S3, '`verify_statement` evaluates checks in exact stage order')
    quote(S3, '(5) branch cryptographic authentication (evaluating read-only `0x0b` / origin / seal checks without mutating `FencedJournal`', s3)
    seg = line(S3, s3).split('(5) branch cryptographic authentication')[1][:400]
    ordered = 'before' in seg.split('deferring')[0] or 'after' in seg.split('deferring')[0]
    print(f'  residual: inside stage (5) the read-only 0x0b check is ordered against the signer match: {ordered} '
          f'(a wire-valid stranger-signed statement for a 0x0b-broken issuer has two text-supported codes, CRED_ISSUER_CLOSED vs WIRE_SIGNATURE)')
    div = [x for x, bad in (('a', a), ('b', b), ('c', c)) if bad]
    finish(bool(div), f'RUNNERS verify_statement row still diverges from SPEC-03 on {div}' if div else
           'E-10 fixed: RUNNERS row now matches SPEC-03 stages (a)-(c); residual: 0x0b vs signer-match order inside stage (5) unstated')


run(main)
