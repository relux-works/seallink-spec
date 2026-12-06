#!/usr/bin/env python3
"""F-09 PoC: `init_verifier` vectors pin ORIGIN_UNVERIFIED for LedgerBindingProfile / enabled_modules validation failures,
but the corpus defines ORIGIN_UNVERIFIED only for malformed trusted_origin_issuer_pins (RUNNERS.md:196) and maps profile defects
to CHAIN_MISMATCH (SPEC-02:38 "Registered LedgerBindingProfile requirement (fail-closed CHAIN_MISMATCH)"); no text gives a code
for a zero/invalid profile parameter or an enabled_modules set without "core".
Lists every init_verifier REFUSE case whose trusted_origin_issuer_pins are absent (so the pin rule cannot fire).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run


def main():
    print('[1] anchors')
    ok = all([
        anchor('vectors/RUNNERS.md', 196, '`trusted_origin_issuer_pins` MUST be closed `ActorRegistrationPin` `{name, registration, valid_from_height?}` objects — bare strings or missing `registration` -> `REFUSE / ORIGIN_UNVERIFIED`'),
        anchor('spec/SPEC-02-ledger-and-names.md', 38, '**Registered `LedgerBindingProfile` requirement (fail-closed `CHAIN_MISMATCH`):**'),
        anchor('spec/SPEC-02-ledger-and-names.md', 38, 'capped at `<= D - 1000` on production networks'),
    ])
    rows = []
    for c in iter_security_cases():
        if c['runner'] != 'init_verifier' or c['expected_verdict'] != 'REFUSE':
            continue
        i = c['inputs']
        if 'trusted_origin_issuer_pins' in i:
            continue
        why = 'binding_profile=%s' % {k: v for k, v in (i.get('binding_profile') or {}).items() if k in ('network', 'is_regtest', 'name_expiry_blocks', 'recency_window_blocks', 'voluntary_rebind_max_delay_blocks', 'max_name_history_entries')} if 'binding_profile' in i else 'enabled_modules=%s' % i.get('enabled_modules')
        rows.append((c['id'], c['expected_refusal'], why))
    for r in rows:
        print('   ', r)
    if ok and rows and all(r[1] == 'ORIGIN_UNVERIFIED' for r in rows):
        print('RESULT: CONFIRMED %d init_verifier vectors without issuer pins pin ORIGIN_UNVERIFIED for profile/module validation failures; '
              'the corpus defines that code only for malformed pins and routes profile defects to CHAIN_MISMATCH (SPEC-02:38)' % len(rows))
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s rows=%s' % (ok, rows))
    return 1


if __name__ == '__main__':
    run(main)
