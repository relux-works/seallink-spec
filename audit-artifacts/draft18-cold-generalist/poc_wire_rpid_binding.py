#!/usr/bin/env python3
"""PoC: SPEC-01 §4.1 rule 1 ("bind signatures.policy.rp_id against an explicit local expected_rp_id ... or for
auth-challenge/auth-upgrade without expected_rp_id, the parsed ASCII hostname of service_id. An unconfigured or
mismatched expected_rp_id MUST fail closed WIRE_SIGNATURE") contradicts SPEC-03 §5 + vectors + reference:
 (a) refusal code for a mismatched expected_rp_id on auth-challenge/upgrade is AUTH_CHALLENGE_INVALID, not WIRE_SIGNATURE;
 (b) with no expected_rp_id, rp_id need NOT equal the service_id hostname -- a registrable suffix is ADMITted."""
import argparse, json, os, sys, re
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
import build_security_suite as bss

spec01 = open(os.path.join(args.repo, 'spec/SPEC-01-wire-and-crypto.md')).read().splitlines()
for i, l in enumerate(spec01, 1):
    if 'An unconfigured or mismatched `expected_rp_id` MUST fail closed' in l:
        m = re.search(r'Every domain verifier accepting FIDO2.*?fail closed ...WIRE_SIGNATURE...', l)
        print(f'SPEC-01:{i}: ...{m.group(0) if m else l[:200]}')
spec03 = open(os.path.join(args.repo, 'spec/SPEC-03-identity-and-custody.md')).read().splitlines()
for i, l in enumerate(spec03, 1):
    if '`expected_rp_id` OR `_rp_id_matches_service`**' in l:
        m = re.search(r'for `fido2-\*`, evaluating .*?AUTH_CHALLENGE_INVALID`\)', l)
        print(f'SPEC-03:{i}: ...{m.group(0) if m else l[:200]}')
cases = {c['id']: c for c in json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']}
confirm = []
for cid, spec01_expect in [
    ('d16-b04-fido2-expected-rp-id-mismatch-refuse', ('REFUSE', 'WIRE_SIGNATURE')),
    ('d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse', ('REFUSE', 'WIRE_SIGNATURE')),
    ('d15-hw-auth-upgrade-fido2-bad-rpid-refuse', ('REFUSE', 'WIRE_SIGNATURE')),
    ('d16-b02-fido2-ed1-valid-cbor-map-admit', ('REFUSE', 'WIRE_SIGNATURE')),
    ('d16-bnd-rpid-service-port-65535-admit', ('REFUSE', 'WIRE_SIGNATURE')),
]:
    c = cases[cid]
    inp = c['inputs']
    env = inp.get('challenge') or inp.get('upgrade')
    rp = env['payload'].get('rp_id')
    svc = inp.get('service_id') or inp.get('expected_service_id')
    got = bss.execute_security_case(c)
    print(f"{cid}: service_id={svc!r} expected_rp_id={inp.get('expected_rp_id')!r} payload.rp_id={rp!r}\n"
          f"   vector expects {c['expected_verdict']}/{c.get('expected_refusal')}; reference -> {got}; SPEC-01 §4.1 literal reading -> {spec01_expect}")
    if (c['expected_verdict'], c.get('expected_refusal')) == got and got != spec01_expect:
        confirm.append(cid)
# (c) origin port: prose binds only <ascii-host> membership in expected_hosts; code/vector also bind the effective port
c = cases['d18-h01-fido2-port-mismatch-refuse']
env = c['inputs']['challenge']
origin = json.loads(bytes.fromhex(env['signatures']['sigs'][0]['client_data_hex']))['origin']
host = origin.split('://', 1)[1].split(':')[0]
exp_hosts_prose = {c['inputs']['expected_rp_id']}
prose_ok = host == env['payload']['rp_id'] and host in exp_hosts_prose
got = bss.execute_security_case(c)
print(f"d18-h01-fido2-port-mismatch-refuse: service_id={c['inputs']['service_id']!r} expected_rp_id={c['inputs']['expected_rp_id']!r} origin={origin!r}\n"
      f"   vector expects {c['expected_verdict']}/{c.get('expected_refusal')}; reference -> {got}; SPEC-01 §4.1 rule 3 (host-only expected_hosts membership) -> {'ACCEPT' if prose_ok else 'REFUSE'}")
spec_txt = ''.join(open(os.path.join(args.repo, 'spec', f), encoding='utf-8').read() for f in os.listdir(os.path.join(args.repo, 'spec')))
print('   any spec/*.md text binding the origin *port* to service_id/expected host:', 'effective port' in spec_txt)
if got == ('REFUSE', 'WIRE_SIGNATURE') and prose_ok and 'effective port' not in spec_txt:
    confirm.append(c['id'])
print('RESULT: CONFIRMED SPEC-01 §4.1 rule-1 rp_id binding (exact host / WIRE_SIGNATURE) disagrees with SPEC-03 §5 + vectors + reference (suffix match / AUTH_CHALLENGE_INVALID / unspecified origin-port binding) on', len(confirm), 'vectors' if confirm else 'RESULT: NOT CONFIRMED')
