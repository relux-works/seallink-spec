#!/usr/bin/env python3
"""PoC: vectors/RUNNERS.md runner rows (the clean-room contract) omit inputs that the closed
schemas/runner-contract.schema.json permits, that vectors actually use, and that tools/build_security_suite.py
feeds to the verifier. Removing the undocumented key flips the reference verdict, so a runner written from
RUNNERS.md alone cannot reproduce those vectors (contradicting RUNNERS.md line 8: '...execute 100% of vectors/*.json
strictly from spec/, schemas/, registry/, and this document')."""
import argparse, json, os, re, sys, copy
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
import build_security_suite as bss
md = open(os.path.join(args.repo, 'vectors/RUNNERS.md'), encoding='utf-8').read()
def md_row(runner):
    for i, l in enumerate(md.splitlines(), 1):
        if l.startswith(f'| `{runner}` |'):
            cols = l.split('|')
            return i, set(re.findall(r'`([a-z0-9_]+)`', cols[3])), set(re.findall(r'`([a-z0-9_]+)`', cols[4]))
    return None, set(), set()
defaults_section = md.split('### 2.1')[0].split('## 2.')[1]
rc = json.load(open(os.path.join(args.repo, 'schemas/runner-contract.schema.json')))
def contract_props(runner):
    for br in rc['$defs']['SecurityCase']['allOf']:
        if br['if']['properties']['runner']['const'] == runner:
            return set(br['then']['properties']['inputs']['properties'])
    return set()
cases = json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']
confirmed = 0
for runner, key in [('statement', 'expected_rp_id'), ('issuer_role', 'require_custody_chain'), ('init_verifier', 'binding_profile')]:
    line, req, opt = md_row(runner)
    in_md = key in req or key in opt or f'`{key}`' in defaults_section
    in_contract = key in contract_props(runner)
    users = [c for c in cases if c['runner'] == runner and key in c['inputs']]
    print(f'{runner}.{key}: RUNNERS.md row (line {line}) or §2 defaults lists it: {in_md}; runner-contract allows it: {in_contract}; vectors using it: {len(users)}')
    for c in users:
        got = bss.execute_security_case(c)
        c2 = copy.deepcopy(c); del c2['inputs'][key]
        got2 = bss.execute_security_case(c2)
        flip = got != got2
        print(f'   {c["id"]}: expected {c["expected_verdict"]}/{c.get("expected_refusal")} ref={got}; without {key!r} -> {got2}  verdict_changes={flip}')
        if flip and not in_md and in_contract:
            confirmed += 1
print('RESULT: CONFIRMED %d vectors depend on runner inputs undocumented in RUNNERS.md' % confirmed if confirmed else 'RESULT: NOT CONFIRMED')
