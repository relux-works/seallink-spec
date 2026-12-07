"""F-10 PoC (LOW): PROFILE-artifact-v1:68 requires a same-height continuation page to carry the *identical block_hash*
of the cursor block, but the closed NameHistoryCursor (schemas/profile-artifact.schema.json) carries no block hash, so
the check cannot be performed from the verifier-carried cursor as written. The reference compares the update's
block_hash with the header at that height taken from the *same untrusted page* (tautological after the per-update
header binding of PROFILE:69); real protection comes only from trusted-checkpoint chaining, which the text does not
tie to this rule.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

try:
    prof = open('profiles/PROFILE-artifact-v1.md', encoding='utf-8').read().split('\n')
    t68 = ('whenever `updates[0].block_height == expected_cursor.height` MUST enforce identical `block_hash` and strictly '
           'ascending **`updates[0].tx_index > expected_cursor.last_tx_index`**') in prof[67]
    schema = json.load(open('schemas/profile-artifact.schema.json'))
    cur = schema['$defs']['NameHistoryCursor']
    props = sorted(cur['properties'].keys())
    has_hash = any('hash' in p for p in props)
    src = open('tools/seallink_verifier.py', encoding='utf-8').read()
    ref_src = 'prev_bhash_u = header_hashes_by_h.get(prev_h_u)' in src and 'header_hashes_by_h[h_num] = bhash_hex' in src
    print('PROFILE:68 same-height identical block_hash requirement:', t68)
    print('NameHistoryCursor properties:', props, '| additionalProperties =', cur.get('additionalProperties'), '| any *hash* field:', has_hash)
    print('reference takes the comparison hash from the current page headers (header_hashes_by_h):', ref_src)
    confirmed = t68 and not has_hash and cur.get('additionalProperties') is False and ref_src
    F.finish(confirmed, 'same-height continuation hash equality is mandated against a cursor that cannot carry the hash'
             if confirmed else 'cursor carries the block hash')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
