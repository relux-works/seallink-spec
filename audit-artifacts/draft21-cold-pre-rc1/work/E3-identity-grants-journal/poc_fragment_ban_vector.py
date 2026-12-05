"""E3-F10: the only vector for the D21-DEC-10 '#'-fragment ban (HttpsUri/RelayUri -> Step 8 WIRE_MEMBER) refuses for an
unrelated reason: its manifest carries two unknown members ('genesis', 'profile_uri'), so it refuses WIRE_MEMBER with
or without the fragment. No vector puts a '#' into a real HttpsUri/RelayUri field."""
import copy, glob, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, ROOT, quote, finish, run
import slschema

CID = 'd21-fix31-wire-uri-fragment-wire-member'


def main():
    quote('spec/SPEC-01-wire-and-crypto.md', 233, '`#` fragments (alongside userinfo `@`, whitespace, control characters, and `\\`) on closed `HttpsUri` and `RelayUri` fields are rejected at **Step 8 (`WIRE_MEMBER`)**')
    c = security_cases()[CID]
    obj = c['inputs']['object']
    print(f'{CID}: note="{c["note"]}" expected={c["expected_refusal"]}')
    e1 = slschema.errors('seallink-manifest/1', obj)
    o2 = copy.deepcopy(obj); o2['profile_uri'] = o2['profile_uri'].split('#')[0]
    e2 = slschema.errors('seallink-manifest/1', o2)
    print('  schema errors with fragment   :', e1)
    print('  schema errors without fragment:', e2)
    # Every string 'https://...#...' or 'wss://...#...' anywhere in the vector suites:
    hits = []
    for f in sorted(glob.glob(os.path.join(ROOT, 'vectors', '*.json'))):
        t = open(f, encoding='utf-8').read()
        hits += [(os.path.basename(f), m.group(0)[:60]) for m in re.finditer(r'"(?:https|wss)://[^"]*#[^"]*"', t)]
    print('  https/wss strings containing "#" across vectors/*.json:', hits)
    finish(e1 and e1 == e2 and len(hits) == 1,
           'fragment vector fails Step 8 on unknown members independent of "#"; no other vector exercises the HttpsUri/RelayUri "#" ban')


run(main)
