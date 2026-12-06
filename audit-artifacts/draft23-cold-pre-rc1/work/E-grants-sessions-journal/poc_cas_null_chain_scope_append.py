"""E-NEW (draft.23): `d19-mc1-cas-null-chain-scope-lost` contradicts the D23 chain_scope text that fixed BLK-4.

draft.23 text:
  SPEC-06:204  "a persisted non-empty journal (`pos > 0` or `witness_pos > 0` or `witness_commitment` set) lacking
               `chain_scope` fails closed `JOURNAL_LOST` on restart/continuity, whereas an explicit empty unbound
               `chain_scope = null` binds per rule (4)(1) below"
  SPEC-06:215  (4)(1) "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`,
               no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches
               `(network, genesis)` -> else **`CHAIN_MISMATCH`**"; (2) readable / journal_id / (network, genesis)
               -> `JOURNAL_LOST`; (3) write_token & recovery wait -> `JOURNAL_FENCED`; (4) CAS position/commitment.
  SPEC-06:213  "Every `append` MUST execute `check_continuity()` unconditionally"
  RUNNERS:91   omitted JournalSeed `chain_scope` -> verifier pins; "only an explicit `"chain_scope": null` creates an
               unbound journal tested under `SPEC-06 §6(4)(1)`"
  CHANGELOG D23-FIX-09 (informative claim): "`FencedJournal.bind_chain` optional witness scope".

Method: a text-only model of check_continuity() + append (SPEC-06 §6(2)-(4), RUNNERS §2.2 / journal_cas_fence) is run
over every `continuity` and `journal_cas_fence` vector, the explicit-null `invocation` / `name_resolve` seeds, and the
`invocation` rows whose `external_witness` omits network/genesis. The four points the text leaves open are varied:
  b: does external_witness.commitment count as "explicit witness_commitment" in (4)(1)?
  c: does an ABSENT external_witness.{network, genesis} satisfy "any ... matches" in (4)(1)?  (D23-FIX-09 "optional")
  d: does the SPEC-06:204 "non-empty + lacking chain_scope -> JOURNAL_LOST" rule also apply to an explicit null
     (and is it evaluated before or after (4)(1))?
  e: does (4)(2) "(network, genesis)" matching require the external witness to CARRY network/genesis?
RESULT: CONFIRMED iff no combination reproduces every evaluated row and, under the literal reading
(b=no, c=yes, d=no, e=no), the null-scope row is the only miss.
"""
import itertools, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R, PIN, CL
from slcrypto import h_tag, jcs
import slschema
from jsonschema import Draft202012Validator

W = 7200
_V = None


def entry_validator():
    global _V
    if _V is None:
        reg = slschema.registry('.')
        import json
        inv = json.load(open('schemas/invocation.schema.json'))
        _V = Draft202012Validator({'$ref': inv['$id'] + '#/$defs/JournalEntry'}, registry=reg)
    return _V


def c0(jid, scope):
    return h_tag('seallink-journal-init/1', jcs({'genesis': scope[1], 'journal_id': jid, 'network': scope[0]}))


def full_entries(jid, scope, ents):
    out, h = [], c0(jid, scope)
    for n, e in enumerate(ents, 1):
        fe = dict(e) if 'type' in e else {'type': 'seallink-journal-entry/1', 'journal_id': jid, 'pos': n,
                                          'prev_commitment': h.hex(), 'kind': e['kind'], 'body': e['body']}
        out.append(fe)
        h = h_tag('seallink-journal-step/1', h + jcs(fe))
    return out, h


def recovery_cleared(entries):
    rec = [e['body'] for e in entries if e['kind'] == 'recovery']
    if not rec:
        return True
    r = rec[-1]
    if r['boundary_header_time'] > r['fenced_at'] + W:
        return True
    after = entries[max(i for i, e in enumerate(entries) if e['kind'] == 'recovery') + 1:]
    return any(e['kind'] == 'boundary' and e['body'].get('header_time', 0) > r['fenced_at'] + W for e in after)


def continuity(seed, ew, rd):
    """Returns (code_or_None, bound_scope, entries, head). rd = dict(b, c, d, d_pos, e)."""
    jid = seed['journal_id']
    ents = seed.get('initial_entries') or []
    if 'chain_scope' in seed:
        scope = 'NULL' if seed['chain_scope'] is None else tuple(seed['chain_scope'])
    elif 'network' in seed or 'genesis' in seed:
        scope = (seed.get('network', PIN[0]), seed.get('genesis', PIN[1]))
    else:
        scope = PIN                                     # RUNNERS:91 default
    pos = seed.get('pos', len(ents))
    wpos = seed.get('witness_pos')
    wc_explicit = 'witness_commitment' in seed or (rd['b'] and isinstance(ew, dict) and 'commitment' in ew)
    empty = pos == 0 and not wpos and not wc_explicit
    if rd['d'] and rd['d_pos'] == 'before' and scope == 'NULL' and not empty:
        return 'JOURNAL_LOST', None, None, None
    # (1) bind_chain
    if scope == 'NULL':
        ew_ok = True
        if isinstance(ew, dict):
            for k, v in zip(('network', 'genesis'), PIN):
                if k in ew:
                    ew_ok &= ew[k] == v
                elif not rd['c']:
                    ew_ok = False
        if not (pos == 0 and not wpos and not wc_explicit and ew_ok):
            return 'CHAIN_MISMATCH', None, None, None
        if rd['d'] and rd['d_pos'] == 'after' and not empty:
            return 'JOURNAL_LOST', None, None, None
        scope = PIN
    elif scope != PIN:
        return 'CHAIN_MISMATCH', None, None, None
    # (2) readability, journal_id, (network, genesis)
    if not seed.get('witness_readable', True) or not seed.get('store_readable', True):
        return 'JOURNAL_LOST', scope, None, None
    if seed.get('witness_journal_id', jid) != jid or pos != len(ents):
        return 'JOURNAL_LOST', scope, None, None
    if isinstance(ew, dict):
        if ew.get('journal_id', jid) != jid:
            return 'JOURNAL_LOST', scope, None, None
        for k, v in zip(('network', 'genesis'), scope):
            if (k in ew and ew[k] != v) or (k not in ew and rd['e']):
                return 'JOURNAL_LOST', scope, None, None
    fents, head = full_entries(jid, scope, ents)
    # (3) write token + attended-recovery wait (SPEC-06:215(3) / :216 rule)
    if not seed.get('write_token_active', True):
        return 'JOURNAL_FENCED', scope, fents, head
    if isinstance(ew, dict) and ew.get('active_write_token', 1) != seed.get('write_token', 1):
        return 'JOURNAL_FENCED', scope, fents, head
    if not recovery_cleared(fents):
        return 'JOURNAL_FENCED', scope, fents, head
    # (4) position / commitment
    if isinstance(ew, dict):
        if ew.get('pos', 0) > pos:
            return 'JOURNAL_FENCED', scope, fents, head
        wp, wcm = ew.get('pos', 0), ew.get('commitment')
    else:
        wp, wcm = (wpos if wpos is not None else pos), seed.get('witness_commitment')
    if wp == pos:
        if wcm is not None and wcm != head.hex():
            return 'JOURNAL_LOST', scope, fents, head
    elif wp + 1 == pos:
        if wcm is not None and fents[-1]['prev_commitment'] != wcm:
            return 'JOURNAL_LOST', scope, fents, head
    else:
        return 'JOURNAL_LOST', scope, fents, head
    return None, scope, fents, head


def cas_fence(inp, rd):
    seed = dict(inp)
    ew = inp.get('external_witness')
    if inp.get('use_closure_helper'):
        subj = inp['append_body'].get('subject')
        for e in inp.get('initial_entries') or []:
            if e.get('kind') == 'closure' and e['body'].get('subject') == subj and \
                    subj.get('subject_kind') not in ('role', 'log_seal'):
                return ('ADMIT', None)              # SPEC-06:212 idempotent 0-write no-op, before any CAS write
    code, scope, fents, head = continuity(seed, ew, rd)
    if code:
        return ('REFUSE', code)
    kind = 'closure' if inp.get('use_closure_helper') else inp['append_kind']
    fe = {'type': 'seallink-journal-entry/1', 'journal_id': inp['journal_id'], 'pos': len(fents) + 1,
          'prev_commitment': head.hex(), 'kind': kind, 'body': inp['append_body']}
    if list(entry_validator().iter_errors(fe)):
        return ('REFUSE', 'WIRE_MEMBER')             # SPEC-06 §6(3): continuity -> validate wire bytes
    if inp.get('replica_b_advance'):
        return ('REFUSE', 'JOURNAL_FENCED')          # B's new write_token supersedes A's
    return ('ADMIT', None)


def evaluate(cs, rd):
    res = {}
    for cid, c in cs.items():
        r, i = c['runner'], c['inputs']
        want = (c['expected_verdict'], c['expected_refusal'])
        if r == 'journal_cas_fence':
            res[cid] = (cas_fence(i, rd), want)
        elif r == 'continuity':
            code = continuity(i['journal'], i['journal'].get('external_witness'), rd)[0]
            res[cid] = ((('REFUSE', code) if code else ('ADMIT', None)), want)
        elif r in ('invocation', 'name_resolve') and isinstance(i.get('journal'), dict) and \
                (i['journal'].get('chain_scope', 0) is None or
                 (isinstance(i.get('external_witness'), dict) and 'network' not in i['external_witness'])):
            j = dict(i['journal'])
            ew = i.get('external_witness', j.get('external_witness'))
            if 'write_token' in i:
                j['write_token'] = i['write_token']
            code = continuity(j, ew, rd)[0]
            if code is None:   # continuity passed: the next refusal is the injected write fault (RUNNERS §2.2)
                code = {'fence': 'JOURNAL_FENCED', 'drift': 'JOURNAL_LOST', 'value_err': 'WIRE_SIZE',
                        'oversized_entry': 'WIRE_SIZE'}.get(i.get('write_race'), 'PASSES_STEP_5')
            res[cid] = (('REFUSE', code), want)
    return res


def main():
    print('Normative text:')
    quote(S6, 'lacking `chain_scope` fails closed `JOURNAL_LOST` on restart/continuity, whereas an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below')
    quote(S6, 'if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches `(network, genesis)` -> else **`CHAIN_MISMATCH`**')
    quote(S6, 'Every `append` MUST execute `check_continuity()` unconditionally')
    quote(R, 'only an explicit `"chain_scope": null` creates an unbound journal tested under `SPEC-06 §6(4)(1)`')
    quote(CL, '`FencedJournal.bind_chain` optional witness scope')
    cs = security_cases()
    lit = dict(b=False, c=True, d=False, d_pos='before', e=False)
    base = evaluate(cs, lit)
    print(f'Evaluated rows: {len(base)} (continuity, journal_cas_fence, explicit-null invocation/name_resolve seeds, '
          f'invocation rows whose external_witness omits network/genesis)')
    miss_lit = sorted(k for k, (got, want) in base.items() if got != want)
    for k in sorted(base):
        got, want = base[k]
        if k in miss_lit or 'null' in k or 'unbound' in k or 'bind-chain' in k or 'value-error' in k:
            print(f'  {cs[k]["runner"]:17s} {k}: literal-text model -> {got}; vector -> {want}{"   <-- MISMATCH" if got != want else ""}')
    print(f'Literal reading (b=no, c=yes, d=no, e=no): {len(miss_lit)} mismatch(es): {miss_lit}')
    any_full = []
    for b, c, d, dpos, e in itertools.product((False, True), (True, False), (False, True), ('before', 'after'), (False, True)):
        if not d and dpos == 'after':
            continue
        rd = dict(b=b, c=c, d=d, d_pos=dpos, e=e)
        m = sorted(k for k, (got, want) in evaluate(cs, rd).items() if got != want)
        print(f'  reading b={b!s:5} c={c!s:5} d={d!s:5}/{dpos:6} e={e!s:5}: {len(m):2d} mismatch(es) {m[:4]}{" ..." if len(m) > 4 else ""}')
        if not m:
            any_full.append(rd)
    ok = (not any_full) and miss_lit == ['d19-mc1-cas-null-chain-scope-lost']
    finish(ok, 'no reading of SPEC-06 §6(1)/(4)(1) reproduces every journal-scope row; under the literal draft.23 text the only miss is '
               'd19-mc1-cas-null-chain-scope-lost (explicit null scope, empty journal, scope-less external witness: text -> ADMIT, '
               'vector/NDJSON -> REFUSE JOURNAL_LOST)' if ok else
           f'a consistent reading exists or the literal reading misses other rows: full={any_full} literal={miss_lit}')


run(main)
