"""E-NEW: JournalSeed with omitted chain_scope is "bound by default" for some vectors and "unbound" for others.

RUNNERS §2.2: JournalSeed `network`/`genesis`/`chain_scope` are optional and default to the verifier's (pinned_network,
pinned_genesis).  SPEC-06 §6(4) check_continuity(): (1) bound scope must match the verifier; an UNBOUND (null) scope binds ONLY
if pos == 0, witness_pos == 0, no explicit witness_commitment is set and any external_witness.{network, genesis} matches,
else CHAIN_MISMATCH; (2) witness/store readable and matching journal_id & (network, genesis), else JOURNAL_LOST; ...
(4) ... Intact / Pending, else JOURNAL_LOST.

Model check over the vectors (text-only evaluation of check_continuity on the seed):
  reading A ("omitted => bound to the verifier pins", RUNNERS §2.2):
      d19-mc1-inv-unbound-journal-ew-wrong-net/-gen (external_witness on another network/genesis) -> JOURNAL_LOST,
      but both vectors expect CHAIN_MISMATCH.
  reading B ("omitted => unbound", what those two vectors' notes say):
      d19-mc1-cont-unbound-witness-commitment-defaults-main (explicit witness_commitment) -> CHAIN_MISMATCH but expects ADMIT,
      and every other omitted-scope seed with pos/initial_entries > 0 would refuse CHAIN_MISMATCH at bind time.
No single text-derivable rule reproduces all of them.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run
from slcrypto import h_tag, jcs

S6 = 'spec/SPEC-06-grants-and-delegation.md'
R = 'vectors/RUNNERS.md'
PIN = ('main', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770')  # RUNNERS §2 defaults


def c0(jid, net, gen):
    return h_tag('seallink-journal-init/1', jcs({'genesis': gen, 'journal_id': jid, 'network': net})).hex()


def continuity(seed, reading):
    """Text-only check_continuity() on a JournalSeed with no initial_entries (pos 0) and default write_token 1."""
    explicit = 'chain_scope' in seed or 'network' in seed or 'genesis' in seed
    if 'chain_scope' in seed:
        scope = tuple(seed['chain_scope']) if seed['chain_scope'] is not None else None
    elif 'network' in seed or 'genesis' in seed:
        scope = (seed.get('network', PIN[0]), seed.get('genesis', PIN[1]))
    else:
        scope = PIN if reading == 'A' else None
    ew = seed.get('external_witness')
    pos = seed.get('pos', len(seed.get('initial_entries') or []))
    wpos = seed.get('witness_pos', 0)
    # (1) bind_chain
    if scope is None:
        ok = pos == 0 and wpos == 0 and 'witness_commitment' not in seed and \
            (ew is None or all(ew.get(k) in (None, v) for k, v in zip(('network', 'genesis'), PIN)))
        if not ok:
            return ('REFUSE', 'CHAIN_MISMATCH')
        scope = PIN
    elif scope != PIN:
        return ('REFUSE', 'CHAIN_MISMATCH')
    jid = seed['journal_id']
    # (2) readability, journal_id, (network, genesis)
    if not seed.get('witness_readable', True) or not seed.get('store_readable', True) or \
            seed.get('witness_journal_id', jid) != jid:
        return ('REFUSE', 'JOURNAL_LOST')
    if ew is not None:
        if ew.get('journal_id', jid) != jid or any(ew.get(k) not in (None, v) for k, v in zip(('network', 'genesis'), scope)):
            return ('REFUSE', 'JOURNAL_LOST')
    # (3) write token
    if not seed.get('write_token_active', True) or (ew is not None and ew.get('active_write_token', 1) != seed.get('write_token', 1)):
        return ('REFUSE', 'JOURNAL_FENCED')
    # (4) position / commitment (no entries in the probes we evaluate here)
    head = c0(jid, *scope)
    if ew is not None:
        if ew.get('pos', 0) > pos:
            return ('REFUSE', 'JOURNAL_FENCED')
        if ew.get('pos', 0) != pos or ew.get('commitment', head) != head:
            return ('REFUSE', 'JOURNAL_LOST')
    if wpos != pos or seed.get('witness_commitment', head) != head:
        return ('REFUSE', 'JOURNAL_LOST')
    return ('ADMIT', None)


def main():
    print('Normative text:')
    quote(R, 'optional `network` & `genesis` or `chain_scope` (`null` or `[network, genesis]`; defaults to verifier `(pinned_network, pinned_genesis)`)')
    quote(S6, 'if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches `(network, genesis)` -> else **`CHAIN_MISMATCH`**')
    quote(S6, '(2) witness readable, local store readable, matching `journal_id` & `(network, genesis)` -> else `JOURNAL_LOST`')
    quote(S6, 'omitting `chain_scope` fails closed `JOURNAL_LOST`')
    quote(S6, '5. **Journal continuity (`§6`):** Check `(network, genesis)` partition match (`CHAIN_MISMATCH`), then witness readability, local store readability, and `journal_id` match (`JOURNAL_LOST`)')
    cs = security_cases()
    probes = ['d19-mc1-inv-unbound-journal-ew-wrong-net', 'd19-mc1-inv-unbound-journal-ew-wrong-gen',
              'd19-mc1-cont-unbound-witness-commitment-defaults-main', 'd19-mc1-cont-ew-wrong-net', 'd19-mc1-cont-ew-wrong-gen']
    fails = {'A': [], 'B': []}
    for cid in probes:
        c = cs[cid]
        seed = c['inputs']['journal']
        inv = c['inputs'].get('invocation')
        if inv:  # sanity: the invocation itself is on the pinned chain, so Step 5 is the first possible refusal
            p = inv['payload']; ch = c['inputs']['chain']
            assert (p['network'], p['genesis']) == PIN == (ch['network'], ch['genesis'])
        want = (c['expected_verdict'], c['expected_refusal'])
        res = {r: continuity(seed, r) for r in ('A', 'B')}
        for r in res:
            if res[r] != want:
                fails[r].append(cid)
        keys = {k: (v if not isinstance(v, (dict, str)) or k == 'chain_scope' else ('{..}' if isinstance(v, dict) else v[:8])) for k, v in seed.items()}
        print(f'  {c["runner"]:11s} {cid}: seed={keys} ew={ {k: (v[:8] if isinstance(v, str) else v) for k, v in (seed.get("external_witness") or {}).items()} }')
        print(f'      reading A (omitted=>bound) -> {res["A"]}; reading B (omitted=>unbound) -> {res["B"]}; vector -> {want}')
    # Breadth: omitted-scope seeds whose bind would fail under reading B (pos>0 / entries / witness_pos>0 / explicit witness_commitment)
    broken_b = []
    def seeds(c):
        i = c['inputs']
        if isinstance(i.get('journal'), dict):
            yield i['journal'], (c['expected_verdict'], c['expected_refusal'])
        for s in i.get('steps') or []:
            if isinstance(s, dict) and isinstance(s.get('journal'), dict):
                yield s['journal'], (s.get('want_verdict'), s.get('want_refusal'))
    for cid, c in cs.items():
        for seed, want in seeds(c):
            if any(k in seed for k in ('chain_scope', 'network', 'genesis')):
                continue
            if (seed.get('initial_entries') or seed.get('pos', 0) > 0 or seed.get('witness_pos', 0) > 0 or 'witness_commitment' in seed) \
                    and want[1] != 'CHAIN_MISMATCH':
                broken_b.append(cid)
    print(f'  omitted-scope seeds that reading B would refuse CHAIN_MISMATCH at bind time although the vector expects otherwise: {len(broken_b)}')
    print(f'  reading A fails: {fails["A"]}')
    print(f'  reading B fails: {fails["B"]} (+{len(broken_b)} seeds corpus-wide)')
    finish(bool(fails['A']) and bool(fails['B']),
           f'no reading of the omitted-chain_scope default reproduces the vectors: "bound" fails {fails["A"]}, "unbound" fails {fails["B"]} and {len(broken_b)} other seeds')


run(main)
