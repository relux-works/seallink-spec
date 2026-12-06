#!/usr/bin/env python3
"""F-08 PoC: RUNNERS.md §3.3 summary rows for verify_statement / verify_origin_and_status disagree with the owning text.

(a) RUNNERS.md:167 labels the capacity/end step "`0x08` capacity/end"; registry/opreturn-actions.json assigns 0x08 to
    CONTRACT_TERMINATION and anchors seallink-capacity/1 / seallink-end/1 under 0x09 (SPEC-04:20, :44-:45).
(b) RUNNERS.md:166 runs the foreign-verifier refusal immediately after Wire (before network/genesis, chain observation, journal
    and time window); SPEC-03:102 (D22-FIX-11 stage order) places it in stage (3), AFTER stage (2) (CHAIN_MISMATCH /
    INVOKE_TIME_INVALID ...).
(c) RUNNERS.md:166 maps a mismatched trust_root_pin (device_proof present) to DEVICE_UNAUTHORIZED; SPEC-03:102 maps it to
    NAME_OWNER_MISMATCH ("DEVICE_UNAUTHORIZED if omitted, NAME_OWNER_MISMATCH if mismatched").
(d) RUNNERS.md:166 checks root-rotate/root-cancel local_host_id AFTER branch verification; SPEC-03:102 stage (3) checks the
    own-host host_id binding BEFORE device_proof checks and branch authentication.
(e) RUNNERS.md:167 still names implementation helpers (`_binding_history_ok_until`, `_abort_rec_invalid`, `is_hist_cutoff`).
RUNNERS.md:158 says the owning SPEC sections are authoritative, so this is drift, not a verdict change, unless a vector
exercises it; the PoC also reports whether any statement vector discriminates (b)/(c)/(d).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import anchor, spec_line, run, REPO, load_security_cases


def main():
    print('[1] anchors')
    a = anchor('vectors/RUNNERS.md', 167, '`0x08` capacity/end')
    reg = {x['code']: x for x in json.load(open(os.path.join(REPO, 'registry', 'opreturn-actions.json')))['actions']}
    a_reg = reg['0x08']['name'] == 'CONTRACT_TERMINATION' and 'seallink-capacity/1' in reg['0x09']['description']
    print('  registry 0x08=%s, 0x09 covers capacity/end: %s' % (reg['0x08']['name'], 'seallink-capacity/1' in reg['0x09']['description']))
    r166 = spec_line('vectors/RUNNERS.md', 166)
    s102 = spec_line('spec/SPEC-03-identity-and-custody.md', 102)
    b = r166.index('`is_foreign_service` refusing ALL device-signed statements') < r166.index('`network`/`genesis` (`CHAIN_MISMATCH`)')
    b_spec = s102.index('(2) `(network, genesis)` (`CHAIN_MISMATCH`)') < s102.index('(3) foreign verifier refusal on own-host-only kinds')
    print('  (b) RUNNERS foreign check before network: %s; SPEC-03 stage (2) network before stage (3) foreign: %s' % (b, b_spec))
    c = anchor('vectors/RUNNERS.md', 166, 'mandatory `trust_root_pin` when `device_proof` present (`DEVICE_UNAUTHORIZED` on missing/mismatched pin)')
    c_spec = anchor('spec/SPEC-03-identity-and-custody.md', 102, '`DEVICE_UNAUTHORIZED` if omitted, `NAME_OWNER_MISMATCH` if mismatched')
    d = r166.index('verify exact branch') < r166.index('(`local_host_id` omitted/mismatched -> `DEVICE_UNAUTHORIZED`')
    d_spec = s102.index('own-host `host_id` binding') < s102.index('(5) branch cryptographic authentication')
    print('  (d) RUNNERS host_id check after branch verification: %s; SPEC-03 host_id binding (stage 3) before branch auth (stage 5): %s' % (d, d_spec))
    e = all(x in spec_line('vectors/RUNNERS.md', 167) for x in ('_binding_history_ok_until', '_abort_rec_invalid', 'is_hist_cutoff'))
    print('  (e) RUNNERS.md:167 cites implementation helpers:', e)
    prec = anchor('vectors/RUNNERS.md', 158, 'the owning `spec/SPEC-*.md` and `profiles/PROFILE-*.md` sections are authoritative over this summary table')
    if a and a_reg and b and b_spec and c and c_spec and d and d_spec and e:
        print('RESULT: CONFIRMED RUNNERS.md §3.3 (lines 166-167) contradicts SPEC-03:102 stage order / trust_root_pin code and mislabels capacity/end as 0x08 '
              '(registry: 0x09); owning text prevails per RUNNERS.md:158 (prec anchor=%s)' % prec)
        return 0
    print('RESULT: NOT-CONFIRMED a=%s a_reg=%s b=%s/%s c=%s/%s d=%s/%s e=%s' % (a, a_reg, b, b_spec, c, c_spec, d, d_spec, e))
    return 1


if __name__ == '__main__':
    run(main)
