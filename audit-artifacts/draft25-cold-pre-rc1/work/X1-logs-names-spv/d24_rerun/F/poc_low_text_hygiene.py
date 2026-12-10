"""F-09 PoC (LOW, text hygiene in draft.24 slice-F edits):
 (a) PROFILE-artifact-v1:59 prescribes "MUST refuse `WIRE_MEMBER` / `TICKET_PROOF_INVALID`" for 0-progress 1-header
     bridge pages, but the closed schema still has `headers.minItems: 1` (Step 8 cannot yield WIRE_MEMBER) and the
     reference returns TICKET_PROOF_INVALID; three canonical 1-header bridge rows expect TICKET_PROOF_INVALID.
 (b) SPEC-02:138 requires "canonical `H_policy(owner_policy)` for `m-of-n` multisig" — `H_policy` is defined nowhere;
     SPEC-03:43 (SL-IDEN-003) only bans `SHA256(JCS({"m":1,"pks":[k]}))`; the canonical row
     d24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse needs the unstated projection {m, sorted x-only keys}.
 (c) SPEC-04:265 (new in draft.24) cites the private reference helper `_party_matches_actor`.
 (d) d24-fix10-f19-tier2-legacy-fu-witness-strip-refuse tags the H-9/T-03 witness-strip guard as R23-3 "F-19"
     (F-19 is same-block 0x13/0x10 + NameStr).
"""
import copy
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

sl = F.sl
try:
    prof = open('profiles/PROFILE-artifact-v1.md', encoding='utf-8').read().split('\n')
    schema = json.load(open('schemas/profile-artifact.schema.json'))
    a_text = 'MUST refuse `WIRE_MEMBER` / `TICKET_PROOF_INVALID`' in prof[58]
    a_min = schema['$defs']['Tier2NameHistoryPage']['properties']['headers']['minItems']
    c = F.case('d14-b08-tier2-bridging-next-header-checkpoint-admit')
    c1 = copy.deepcopy(c)
    c1['inputs']['page']['headers'] = c1['inputs']['page']['headers'][:1]
    a_ref = F.run(c1)
    one_hdr_rows = [x['id'] for x in F.cases() if x['runner'] == 'tier2_name_history'
                    and isinstance(x['inputs'].get('page'), dict) and x['inputs']['page'].get('has_more')
                    and not x['inputs']['page'].get('updates') and len(x['inputs']['page']['headers']) == 1]
    print('(a) PROFILE:59 dual code:', a_text, '| schema headers.minItems =', a_min,
          '| reference on 1-header bridge page:', a_ref, '| canonical 1-header bridge rows:', one_hdr_rows)
    a_ok = a_text and a_min == 1 and a_ref == ('REFUSE', 'TICKET_PROOF_INVALID') and len(one_hdr_rows) == 3

    corpus = {p: open(p, encoding='utf-8').read() for p in (
        'spec/SPEC-00-architecture.md', 'spec/SPEC-01-wire-and-crypto.md', 'spec/SPEC-02-ledger-and-names.md',
        'spec/SPEC-03-identity-and-custody.md', 'spec/SPEC-04-origin-and-guardianship.md',
        'spec/SPEC-05-contracts-and-credentials.md', 'spec/SPEC-06-grants-and-delegation.md',
        'profiles/PROFILE-artifact-v1.md', 'vectors/RUNNERS.md', 'CONFORMANCE.md')}
    hp = {p: t.count('H_policy') for p, t in corpus.items() if 'H_policy' in t}
    s03 = corpus['spec/SPEC-03-identity-and-custody.md'].split('\n')[42]
    b_iden = 'SHA256(JCS({"m":1,"pks":[k]}))' in s03 and 'H_policy' not in s03
    mc = F.case('d24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse')
    op = mc['inputs']['chain']['names']['id/d24-mofn']['updates'][-1]['owner_policy']
    val = json.loads(sl.parse_name_output_raw(bytes.fromhex(mc['inputs']['chain']['names']['id/d24-mofn']['updates'][-1]['output_script_hex']))['value_bytes'])
    pin = val['link']['grant']['p']
    proj = sl.sha256(sl.jcs_encode({'m': op['m'], 'pks': sorted(k[2:] for k in op['pks'])})).hex()
    whole = sl.sha256(json.dumps(op, separators=(',', ':'), sort_keys=True).encode()).hex()
    print('(b) H_policy occurrences:', hp, '| SPEC-03:43 bans only 1-of-1 hashes:', b_iden,
          '| pin == H({m, sorted x-only}) :', pin == proj, '| pin == H(JCS(owner_policy)) :', pin == whole,
          '| reference:', F.run(mc))
    b_ok = hp == {'spec/SPEC-02-ledger-and-names.md': 1} and b_iden and pin == proj and pin != whole

    s04 = corpus['spec/SPEC-04-origin-and-guardianship.md']
    s04_23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-04-origin-and-guardianship.md'], capture_output=True, text=True, check=True).stdout
    c_ok = '`_party_matches_actor`' in s04 and '_party_matches_actor' not in s04_23
    print('(c) SPEC-04 cites `_party_matches_actor` (new in draft.24):', c_ok)

    f19 = F.case('d24-fix10-f19-tier2-legacy-fu-witness-strip-refuse')
    rt = subprocess.run(['git', 'show', 'origin/audit/draft23-cold-redteam:audit-artifacts/draft23-cold-redteam/REPORT.md'],
                        capture_output=True, text=True).stdout
    f19_title = [ln for ln in rt.split('\n') if ln.startswith('### `F-19`')]
    d_ok = 'F-19' in f19['note'] and bool(f19_title) and 'Same-Block' in f19_title[0]
    print('(d) vector note:', f19['note'][:110], '| R23-3 F-19 title:', (f19_title[0][:90] if f19_title else None))
    confirmed = a_ok and b_ok and c_ok and d_ok
    F.finish(confirmed, 'all four text-hygiene defects present (a=%s b=%s c=%s d=%s)' % (a_ok, b_ok, c_ok, d_ok))
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
