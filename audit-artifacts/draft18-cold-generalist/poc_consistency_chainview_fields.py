#!/usr/bin/env python3
"""PoC: ChainView fields `clock_source` and `credible_utc_interval` are declared in
conformance/schemas/chainview.schema.json, are read by the reference verifier, and decide vector verdicts,
but appear nowhere in SPEC-02 §2.2's normative 'MUST supply the following exact fields' table (nor anywhere in spec/
or vectors/RUNNERS.md). A clean-room ChainView/verifier built from prose cannot reproduce these verdicts."""
import argparse, json, os, sys, copy, glob, re
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
import build_security_suite as bss
prose = ''.join(open(f, encoding='utf-8').read() for f in glob.glob(os.path.join(args.repo, 'spec/*.md')) + [os.path.join(args.repo, 'vectors/RUNNERS.md')])
schema = json.load(open(os.path.join(args.repo, 'conformance/schemas/chainview.schema.json')))
snap = schema['$defs'][schema['$ref'].split('/')[-1]]
for f in ('clock_source', 'credible_utc_interval'):
    print(f'{f}: in chainview.schema.json snapshot properties={f in snap["properties"]} (required={f in snap.get("required", [])}); mentioned in spec/*.md or RUNNERS.md={f in prose}')
cases = json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']
flips = 0
c = next(c for c in cases if c['id'] == 'd7-a09-regtest-clock-source-on-main-refuse')
got = bss.execute_security_case(c)
c2 = copy.deepcopy(c); c2['inputs']['chain'].pop('clock_source', None)
got2 = bss.execute_security_case(c2)
print(f"{c['id']}: expected {c['expected_verdict']}/{c.get('expected_refusal')} ref={got}; without clock_source -> {got2}")
flips += got != got2
# credible_utc_interval: find an ADMIT origin_status case that carries it
for c in cases:
    ch = c['inputs'].get('chain')
    if c['runner'] == 'origin_status' and c['expected_verdict'].startswith('ADMIT') and isinstance(ch, dict) and 'credible_utc_interval' in ch:
        got = bss.execute_security_case(c)
        c2 = copy.deepcopy(c); c2['inputs']['chain'].pop('credible_utc_interval')
        got2 = bss.execute_security_case(c2)
        print(f"{c['id']}: expected {c['expected_verdict']} ref={got}; without credible_utc_interval -> {got2}")
        flips += got != got2
        break
n = sum(1 for f in glob.glob(os.path.join(args.repo, 'vectors/*.json')) for _ in re.finditer('credible_utc_interval', open(f).read()))
print('vector occurrences of credible_utc_interval:', n)
print('RESULT: CONFIRMED schema-only ChainView fields decide verdicts but are absent from SPEC-02 §2.2' if flips == 2 else 'RESULT: NOT CONFIRMED')
