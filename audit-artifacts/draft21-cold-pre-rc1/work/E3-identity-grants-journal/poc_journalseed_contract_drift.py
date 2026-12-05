"""E3-F7: RUNNERS §2.2 JournalSeed index formats contradict schemas/runner-contract.schema.json#/$defs/JournalSeed
and the seeds actually used by the vectors. Scans every JournalSeed in security-conformance.json and the matrix."""
import hashlib, json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, matrix_cases, quote, ROOT, finish, run


def seeds(o, owner):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == 'journal' and isinstance(v, dict):
                yield owner, v
            yield from seeds(v, owner)
    elif isinstance(o, list):
        for v in o:
            yield from seeds(v, owner)


def main():
    print('Normative text (RUNNERS §2.2):')
    quote('vectors/RUNNERS.md', 92, '`closures`: map keyed by canonical closure key (`"<subject_kind>|<id_fields>"`) -> `ClosureSeed` (`subject` matching `ClosureSubject`, `reason`, optional `cutoff_height`, `retired_before_height`, `recorded_at`)')
    quote('vectors/RUNNERS.md', 93, '`nonces`: list of `[scope, nonce]` pairs')
    quote('vectors/RUNNERS.md', 94, '`auth_nonces`: map `"<purpose>|<account_or_name>|<nonce>"` -> `AuthNonceSeed`')
    quote('vectors/RUNNERS.md', 95, '`quotas_used`: map `"<account>|<quota_key_json>|<bucket_id>"` -> integer used total')
    quote('vectors/RUNNERS.md', 96, '`quota_watermarks`: map `"<account>|<quota_key_json>"` -> monotonic `uint53` unix timestamp')
    quote('vectors/RUNNERS.md', 97, '`sessions`: map `"<session_id>"` -> `SessionSeed`')
    quote('vectors/RUNNERS.md', 98, '`manifest_heads`: map `"<name>"` -> `ManifestHeadSeed` (`seq`, `manifest_sha256`, `anchoring_txid`')
    sch = json.load(open(os.path.join(ROOT, 'schemas/runner-contract.schema.json')))['$defs']
    print('Schema (runner-contract.schema.json):')
    print('  JournalSeed.quotas_used:', json.dumps(sch['JournalSeed']['properties']['quotas_used'])[:120])
    print('  JournalSeed.manifest_heads:', json.dumps(sch['JournalSeed']['properties']['manifest_heads'])[:120], '; ManifestHeadSeed.required =', sch['ManifestHeadSeed']['required'])
    print('  JournalSeed.auth_nonces.propertyNames:', sch['JournalSeed']['properties']['auth_nonces']['propertyNames'])
    print('  SessionSeed.description:', sch['SessionSeed']['description'])
    print('  ClosureSeed.properties:', sorted(sch['ClosureSeed']['properties']), 'additionalProperties =', sch['ClosureSeed']['additionalProperties'])
    viol = collections.Counter(); cases_hit = collections.defaultdict(set); ex = {}
    all_cases = [(cid, c) for cid, c in security_cases().items()] + [('matrix:' + c['code'], c) for c in matrix_cases()]
    for cid, c in all_cases:
        for _, s in seeds(c['inputs'], cid):
            def hit(tag, e):
                viol[tag] += 1; cases_hit[tag].add(cid); ex.setdefault(tag, (cid, e))
            if 'sessions' in s:
                for k, v in s['sessions'].items():
                    tok = c['inputs'].get('token')
                    if isinstance(tok, str) and hashlib.sha256(tok.encode()).hexdigest() == k:
                        hit('sessions keyed by SHA256(token), not session_id', k[:16])
            if 'closures' in s:
                for k, v in s['closures'].items():
                    if '|' not in k:
                        hit('closure key not "<subject_kind>|<id_fields>"', k[:40])
                    if 'subject' not in v:
                        hit('closure seed without subject (identity only in key)', (k[:40], v))
            if 'nonces' in s and not (isinstance(s['nonces'], list) and all(isinstance(x, list) and len(x) == 2 for x in s['nonces'])):
                hit('nonces not a list of [scope, nonce] pairs', json.dumps(s['nonces'])[:80])
            if 'auth_nonces' in s:
                for k in s['auth_nonces']:
                    if '|' not in k:
                        hit('auth_nonces key is bare nonce, not "<purpose>|<account>|<nonce>"', k[:16])
            if 'quotas_used' in s and not isinstance(s['quotas_used'], dict):
                hit('quotas_used is a list of {scope,quota_key,bucket_id,used}', json.dumps(s['quotas_used'])[:100])
            if 'manifest_heads' in s and not isinstance(s['manifest_heads'], dict):
                hit('manifest_heads is a list with reg_key/sha256, not a name-keyed map', json.dumps(s['manifest_heads'])[:100])
    for tag, n in viol.items():
        print(f'  [{n:3d} seeds / {len(cases_hit[tag]):3d} cases] {tag}; e.g. {ex[tag][0]}: {str(ex[tag][1])[:110]}')
    total = len(set().union(*cases_hit.values())) if cases_hit else 0
    finish(total > 0, f'{total} vector cases use JournalSeed indices whose format contradicts RUNNERS §2.2 ({len(viol)} distinct contradictions)')


run(main)
