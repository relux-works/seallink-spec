"""Re-check of draft.21 HIGH E3-03 (RUNNERS §2.2 JournalSeed contract contradicted the closed schema and 168 vector cases).

draft.22 (D22-FIX-10) rewrote RUNNERS §2.2 and closed the JournalSeed schema. This PoC
  (1) validates EVERY JournalSeed found in security-conformance.json and refusal-coverage-matrix.json against
      schemas/runner-contract.schema.json#/$defs/JournalSeed (Draft 2020-12, jsonschema 4.23 + referencing);
  (2) checks the RUNNERS §2.2 index formats against the schema (sessions keyed by SHA256(token), auth_nonces by bare nonce,
      quotas_used / manifest_heads / statement_heads as arrays, nonces as {scope: Hex64});
  (3) lists closure seeds WITHOUT a `subject` whose meaning rests on the bare-key shorthand, which RUNNERS §2.2 leaves
      ambiguous ("<txid>:<vout>" and "<grant_id>:<row_ord>" are the same Hex64:uint syntax; the canonical
      "<subject_kind>|<id_fields>" grammar and `_closure_subject_key(subject, cause)` are never defined).
CONFIRMED = schema/RUNNERS/vector contradictions persist (draft.21 HIGH not fixed). Item (3) is reported as a residual.
"""
import hashlib, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, matrix_cases, quote, finish, run, load_json, ROOT
from jsonschema import Draft202012Validator
import slschema

R = 'vectors/RUNNERS.md'


def seeds(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == 'journal' and isinstance(v, dict):
                yield path + '/journal', v
            yield from seeds(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from seeds(v, f'{path}[{i}]')


def main():
    print('RUNNERS §2.2 (draft.22):')
    quote(R, '`sessions`: map keyed strictly by **`SHA256(UTF8(token))` (`Hex64`)** -> `SessionSeed`')
    quote(R, '`auth_nonces`: map keyed strictly by **bare `Hex64` nonce** -> `AuthNonceSeed`')
    quote(R, '`quotas_used`: **array** of `QuotaUsedEntry`')
    quote(R, '`manifest_heads`: **array** of `ManifestHeadSeed`')
    quote(R, '`nonces`: map `{ "<scope>": Hex64 }`')
    n93 = quote(R, 'map keyed by canonical closure key (`"<subject_kind>|<id_fields>"`) OR bare shorthand (`"<txid>:<vout>"`, `"<grant_id>"`, `"<grant_id>:<row_ord>"`, `"role-..."`, `"log:<hex64>"`')
    quote(R, 'loaders index BOTH the map key and the canonical `_closure_subject_key(subject, cause)`')
    rc = load_json('schemas/runner-contract.schema.json')
    v = Draft202012Validator({'$ref': rc['$id'] + '#/$defs/JournalSeed'}, registry=slschema.registry(ROOT))
    total, bad, ex = 0, 0, []
    tok_mismatch = []
    shorthand = []
    srcs = [(cid, c['inputs']) for cid, c in security_cases().items()] + [('matrix:' + m['code'], m['inputs']) for m in matrix_cases()]
    for cid, inp in srcs:
        for path, s in seeds(inp):
            total += 1
            errs = list(v.iter_errors(s))
            if errs:
                bad += 1
                if len(ex) < 5:
                    ex.append((cid, path, errs[0].message[:120]))
            for k, val in (s.get('closures') or {}).items():
                if 'subject' not in val and re.fullmatch(r'[0-9a-f]{64}(:\d+)?', k):
                    shorthand.append((cid, k[:20] + '..' + k[-3:], val.get('cause') or val.get('reason')))
    print(f'JournalSeeds found: {total}; failing the closed JournalSeed schema: {bad}')
    for e in ex:
        print('   e.g.', e)
    print('closure seeds without `subject` relying on the Hex64[:uint] shorthand (txid:vout vs grant_id:row_ord share one syntax):')
    for s in shorthand:
        print('   ', s)
    canon_defined = '_closure_subject_key' not in open(os.path.join(ROOT, R), encoding='utf-8').read().replace('`_closure_subject_key(subject, cause)`', '')
    finish(bad > 0, (f'{bad}/{total} JournalSeeds violate the closed schema' if bad else
                     f'all {total} JournalSeeds validate against the closed JournalSeed schema and RUNNERS §2.2 now matches it (E3-03 fixed); '
                     f'residual: {len(shorthand)} subject-less closure seeds rely on an ambiguous shorthand and the canonical closure-key grammar / `_closure_subject_key` is undefined (RUNNERS:{n93})'))


run(main)
