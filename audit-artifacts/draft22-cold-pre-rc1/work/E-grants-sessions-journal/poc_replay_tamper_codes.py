"""E-NEW: three replay_journal_tamper rows expect JOURNAL_LOST where the text gives another code or no rule at all.

SPEC-06 §6(1): "Every entry_n MUST pass full SPEC-01 §7 wire validation BOTH before appending/mutating state AND on every
replayed entry (... -> WIRE_MEMBER)"; SPEC-01 §7 Step 6 refuses a missing/unknown `type` with WIRE_TYPE.
SPEC-06 §6(6): JOURNAL_LOST is reserved for a missing scope / witness head and witness/store divergence.
RUNNERS §4.6 lists a `session_token_map` input for replay_journal_tamper without any semantics (schema: bare Hex64 map).

For every replay_journal_tamper vector this PoC recomputes c(0..n) from the entries, compares with the witness head, validates each
entry against the closed seallink-journal-entry/1 schema, and derives the text outcome:
  * d10-l9-replay-tampered-uncertain-nonzero-released-refuse: hash chain intact and equal to the witness head, but entry 2 has
    no `type`, no `journal_id`, `receipt_content_addr` instead of `receipt_sha256`, and released != "0" on an uncertain line ->
    text: WIRE_TYPE (Step 6; WIRE_MEMBER at Step 8 at the latest) ; vector: JOURNAL_LOST.
  * d19-mc6-replay-session-token-map-{closed,seen-tok}-refuse: chain intact, witness equal, every entry schema-valid -> the only
    possible source of JOURNAL_LOST is the undefined `session_token_map` input.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run, load_json, ROOT
from slcrypto import h_tag, jcs
import slschema

S6 = 'spec/SPEC-06-grants-and-delegation.md'; S1 = 'spec/SPEC-01-wire-and-crypto.md'; R = 'vectors/RUNNERS.md'
G = '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'


def main():
    print('Normative text:')
    quote(S6, 'Every `entry_n` MUST pass full `SPEC-01 §7` wire validation **BOTH before appending/mutating state AND on every replayed entry**')
    quote(S6, 'missing scope or witness head MUST fail closed with `JOURNAL_LOST`, and any divergence MUST return `JOURNAL_FENCED` or `JOURNAL_LOST`')
    quote(S6, 'Every replayed entry is wire- and schema-validated before mutating reconstructed state')
    quote(S1, 'Unknown, missing, or unregistered `type` values MUST refuse immediately (`WIRE_TYPE`)')
    row = line(R, find(R, '| `replay_journal_tamper` |'))
    print('  RUNNERS §4.6 replay_journal_tamper lists session_token_map:', '`session_token_map`' in row,
          '| defines what it does:', any(w in row for w in ('session_token_map` (', 'session_token_map` ->', 'session_token_map` maps')))
    sch = load_json('schemas/runner-contract.schema.json')
    def find_prop(o, name):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == name and isinstance(v, dict) and 'additionalProperties' in v:
                    return v
                r = find_prop(v, name)
                if r:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = find_prop(v, name)
                if r:
                    return r
    print('  runner-contract session_token_map:', find_prop(sch, 'session_token_map'))
    v = slschema.validator_for_type('seallink-journal-entry/1', ROOT)
    bad = []
    for cid, c in security_cases().items():
        if c['runner'] != 'replay_journal_tamper':
            continue
        i = c['inputs']
        net, gen = (i['chain_scope'] if i.get('chain_scope') else (i.get('network', 'main'), i.get('genesis', G)))
        cc = h_tag('seallink-journal-init/1', jcs({'genesis': gen, 'journal_id': i['journal_id'], 'network': net}))
        links_ok, type_missing, schema_bad = True, [], []
        for n, e in enumerate(i['entries'], 1):
            if e.get('pos') != n or e.get('prev_commitment') != cc.hex():
                links_ok = False
            if 'type' not in e:
                type_missing.append(n)
            if list(v.iter_errors(e)):
                schema_bad.append(n)
            cc = h_tag('seallink-journal-step/1', cc + jcs(e))
        wit = i.get('witness_commitment')
        intact = links_ok and wit == cc.hex() and i.get('witness_pos') == len(i['entries'])
        if not links_ok or (wit is not None and wit != cc.hex()):
            derived = 'JOURNAL_LOST'
        elif wit is None and i.get('require_witness', True):
            derived = 'JOURNAL_LOST'
        elif i.get('write_token_active') is False:
            derived = 'JOURNAL_FENCED'
        elif type_missing:
            derived = 'WIRE_TYPE'
        elif schema_bad:
            derived = 'WIRE_MEMBER'
        elif 'session_token_map' in i:
            derived = 'UNDEFINED (session_token_map semantics)'
        else:
            derived = 'ADMIT'
        want = c['expected_refusal'] or c['expected_verdict']
        print(f'  {cid}: chain+witness intact={intact} entries missing type={type_missing} schema-invalid={schema_bad} '
              f'session_token_map={"session_token_map" in i} -> text {derived} ; vector {want}')
        if derived != want:
            bad.append(cid)
    finish(len(bad) >= 1, f'{len(bad)} replay_journal_tamper rows not derivable: {bad}')


run(main)
