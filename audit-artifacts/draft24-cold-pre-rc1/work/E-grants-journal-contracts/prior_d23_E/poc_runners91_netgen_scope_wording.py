"""E-NEW (draft.23 wording): RUNNERS:91 "omitted chain_scope ALWAYS defaults unconditionally to the pins" vs the
JournalSeed's alternative `network`/`genesis` scope encoding that canonical rows rely on.

RUNNERS:91 (draft.23): "optional `network` & `genesis` or `chain_scope` (`null` or `[network, genesis]`; **when
  `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults unconditionally to the verifier's `(pinned_network,
  pinned_genesis)`** — only an explicit `"chain_scope": null` creates an unbound journal ...)"
SPEC-06:215 (4)(1) bound scope must match the verifier -> CHAIN_MISMATCH; (2) journal (network, genesis) mismatch ->
  JOURNAL_LOST.
Two invocation rows carry a seed with `network`/`genesis` on a foreign chain and NO `chain_scope`, and expect
CHAIN_MISMATCH (the invocation, chain and grants are all on the pins, so Step 5 continuity is the only source):
  * reading L (literal "ALWAYS ... unconditionally"): chain_scope := pins; the seed's network/genesis can then only be the
    store's partition, compared at (2) -> JOURNAL_LOST (or ignored -> continuity passes);
  * reading A ("network & genesis" is the alternative encoding of the scope): scope := (network, genesis) -> (4)(1)
    CHAIN_MISMATCH.
RESULT: CONFIRMED iff the literal reading mispredicts at least one canonical row that reading A reproduces.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, R, PIN


def main():
    quote(R, 'optional `network` & `genesis` or `chain_scope`')
    quote(R, '**when `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults unconditionally to the verifier\'s `(pinned_network, pinned_genesis)`**')
    mis = []
    n = 0
    for cid, c in security_cases().items():
        i = c['inputs']
        j = i.get('journal')
        if not isinstance(j, dict) or 'chain_scope' in j or not ('network' in j or 'genesis' in j):
            continue
        n += 1
        netgen = (j.get('network', PIN[0]), j.get('genesis', PIN[1]))
        want = (c['expected_verdict'], c['expected_refusal'])
        a = 'CHAIN_MISMATCH' if netgen != PIN else 'passes (1)'
        lit = 'JOURNAL_LOST or passes' if netgen != PIN else 'passes (1)'
        others_on_pins = True
        inv = (i.get('invocation') or {}).get('payload') if isinstance(i.get('invocation'), dict) else None
        if inv:
            others_on_pins = (inv['network'], inv['genesis']) == PIN and (i['chain']['network'], i['chain']['genesis']) == PIN
        print(f'  {c["runner"]:14s} {cid}: seed network/genesis={netgen[0]}/{netgen[1][:10]} -> reading A: {a}; literal reading: {lit}; '
              f'vector {want}; invocation+chain on pins={others_on_pins}')
        if netgen != PIN and want[1] == 'CHAIN_MISMATCH' and others_on_pins and inv:
            mis.append(cid)
    print(f'  seeds using network/genesis without chain_scope: {n}; rows whose CHAIN_MISMATCH needs reading A: {mis}')
    finish(bool(mis), f'{len(mis)} canonical rows need "network/genesis = scope", which the draft.23 "ALWAYS defaults unconditionally" '
                      f'wording contradicts: {mis}' if mis else 'no row depends on the network/genesis encoding')


run(main)
