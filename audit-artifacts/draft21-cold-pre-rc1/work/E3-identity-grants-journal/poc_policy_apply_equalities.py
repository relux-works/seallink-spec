"""E3-F13: policy-apply pairing. SPEC-03 §6 defines three equalities (issuer==trust_root_pin -> NAME_OWNER_MISMATCH,
subject.host_id==target_executor -> DEVICE_UNAUTHORIZED, kind/object_id==statement_id/body_sha256==config_sha256 ->
MANIFEST_MISMATCH); RUNNERS §3.3/§4.3 describe a different triple (body_sha256, payload.seq, expected_config_bytes).
Classifies every policy-apply vector by which SPEC-03 equality it violates."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, matrix_cases, quote, finish, run
import slcrypto as S


def classify(inp):
    cmd = inp['command']['payload']; a = cmd.get('arguments', {}); ps = inp.get('paired_statement')
    if not ps:
        return 'no paired_statement'
    p = ps['payload']; v = []
    if p.get('issuer') != inp.get('trust_root_pin'): v.append('issuer')
    if p.get('subject', {}).get('host_id') != cmd.get('target_executor'): v.append('host_id')
    if p.get('statement_kind') != 'config-section' or S.object_id(p) != a.get('statement_id'): v.append('statement_id')
    if p.get('body_sha256') != a.get('config_sha256'): v.append('body')
    return ','.join(v) or 'all-equal'


def main():
    quote('spec/SPEC-03-identity-and-custody.md', 193, '(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`]')
    quote('spec/SPEC-03-identity-and-custody.md', 193, '`object_id(config_stmt.payload) == cmd.payload.arguments.statement_id`')
    quote('vectors/RUNNERS.md', 162, 'enforces 3 equalities against `config_stmt.payload.body_sha256`, `config_stmt.payload.seq`, and `expected_config_bytes`')
    quote('vectors/RUNNERS.md', 209, 'enforces 3 equalities against `paired_statement.payload.body_sha256`, `paired_statement.payload.seq`, and `expected_config_bytes`')
    rows = []
    for cid, c in security_cases().items():
        if c['runner'] == 'owner_command' and c['inputs']['command']['payload'].get('command') == 'policy-apply':
            rows.append((cid, classify(c['inputs']), c['expected_verdict'], c['expected_refusal']))
        if c['runner'] == 'multi_step_journal':
            for s in c['inputs'].get('steps', []):
                if s.get('kind') == 'owner_command' and s.get('command', {}).get('payload', {}).get('command') == 'policy-apply':
                    rows.append((cid + '/' + s['label'], classify(s), s.get('want_verdict'), s.get('want_refusal')))
    for c in matrix_cases():
        if c.get('runner') == 'owner_command' and c['inputs'].get('command', {}).get('payload', {}).get('command') == 'policy-apply':
            rows.append(('matrix:' + c['code'], classify(c['inputs']), 'REFUSE', c['code']))
    for r in rows:
        print('  ', r)
    covered = {x for r in rows for x in r[1].split(',')}
    missing = [e for e in ('issuer', 'host_id', 'statement_id') if e not in covered]
    print('SPEC-03 equalities without any negative vector:', missing)
    finish(bool(missing), f'RUNNERS triple (body_sha256, payload.seq, expected_config_bytes) != SPEC-03 triple; no negative vector for {missing}')


run(main)
