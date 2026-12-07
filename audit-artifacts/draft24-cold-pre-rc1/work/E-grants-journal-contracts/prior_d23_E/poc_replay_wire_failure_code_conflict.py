"""Regression of draft.22 H-6 (slice-E E-03) + residual: two codes for a replayed entry that fails wire/schema validation.

draft.23 text:
  SPEC-06:212 "Every `entry_n` MUST pass full `SPEC-01 §7` wire validation **BOTH before appending/mutating state AND on
              every replayed entry** (enforcing required body keys even when optional JSON Schema validation is disabled
              -> `WIRE_MEMBER`, `D20-FIX-24`)"
  SPEC-06:220 "**any persisted entry failing wire, schema, hash-chain, or semantic-replay invariants during restart
              reconstruction MUST fail closed with `JOURNAL_LOST`** ... and any caller-supplied `session_token_map` ...
              MUST NOT contradict a closed session or rebind an already-seen/superseded `token_sha256` (`JOURNAL_LOST`)"
  SPEC-01 §7 Step 8: closed-schema failure -> WIRE_MEMBER.
Checks over the 6 replay_journal_tamper vectors (hash chain recomputed with SPEC-06 §6(1) c(0)/c(n) under the RUNNERS
default pins, every entry validated against schemas/invocation.schema.json#/$defs/JournalEntry):
  (1) H-6 rows: d19-mc6-replay-session-token-map-{closed,seen-tok}-refuse now derive JOURNAL_LOST from the defined
      session_token_map rule (chain intact, head == witness, entries schema-valid);
  (2) d10-l9-replay-tampered-uncertain-nonzero-released-refuse: its replayed settlement entry fails the closed
      JournalEntry schema -> SPEC-06:212 gives WIRE_MEMBER, SPEC-06:220 gives JOURNAL_LOST; the vector pins JOURNAL_LOST.
RESULT: CONFIRMED iff (2) holds (the corpus gives two codes for the same replay condition).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R, PIN
from slcrypto import h_tag, jcs
import slschema
from jsonschema import Draft202012Validator


def main():
    print('Normative text:')
    quote(S6, 'Every `entry_n` MUST pass full `SPEC-01 §7` wire validation **BOTH before appending/mutating state AND on every replayed entry** (enforcing required body keys even when optional JSON Schema validation is disabled -> `WIRE_MEMBER`')
    quote(S6, '**any persisted entry failing wire, schema, hash-chain, or semantic-replay invariants during restart reconstruction MUST fail closed with `JOURNAL_LOST`**')
    quote(S6, 'MUST NOT contradict a closed session or rebind an already-seen/superseded `token_sha256` (`JOURNAL_LOST`)')
    quote(R, 'whose replay MUST refuse `JOURNAL_LOST` if it targets a closed session or rebinds an already-seen/superseded `token_sha256`')
    reg = slschema.registry('.')
    inv = json.load(open('schemas/invocation.schema.json'))
    v = Draft202012Validator({'$ref': inv['$id'] + '#/$defs/JournalEntry'}, registry=reg)
    cs = {k: c for k, c in security_cases().items() if c['runner'] == 'replay_journal_tamper'}
    conflict = []
    stm_ok = []
    for cid, c in cs.items():
        i = c['inputs']
        scope = tuple(i['chain_scope']) if i.get('chain_scope') else PIN
        h = h_tag('seallink-journal-init/1', jcs({'genesis': scope[1], 'journal_id': i['journal_id'], 'network': scope[0]}))
        intact = True
        bad = []
        for e in i['entries']:
            intact &= e.get('prev_commitment') == h.hex()
            h = h_tag('seallink-journal-step/1', h + jcs(e))
            errs = list(v.iter_errors(e))
            if errs:
                # keep only the messages of the oneOf branch matching this entry's kind
                ctx = sorted({x.message[:110] for er in errs for x in (er.context or [er])
                              if (x.validator == 'additionalProperties' and 'body' not in list(x.absolute_path)[:1] and list(x.absolute_path) == [])
                              or ('settlements' in list(x.absolute_path))})
                bad.append((e['pos'], e['kind'], ctx))
        head_ok = h.hex() == i.get('witness_commitment')
        print(f'  {cid}: want={c["expected_verdict"]}/{c["expected_refusal"]} chain_intact={intact} head==witness={head_ok} '
              f'schema-invalid entries={bad}')
        if bad and intact and head_ok and c['expected_refusal'] == 'JOURNAL_LOST':
            conflict.append(cid)
        if 'session_token_map' in i and intact and head_ok and not bad:
            stm_ok.append(cid)
    print(f'  session_token_map rows (chain intact, schema-valid) now derived from SPEC-06:220 -> JOURNAL_LOST: {stm_ok}')
    print(f'  rows whose only defect class is replay wire/schema failure (SPEC-06:212 -> WIRE_MEMBER vs :220 -> JOURNAL_LOST): {conflict}')
    print('  note: RUNNERS:256 does not state the default for an omitted `chain_scope` on this runner; the recomputed chains '
          'show the vectors assume the RUNNERS §2 pins (SPEC-06:220 alone would make every omitted-scope row "missing scope -> JOURNAL_LOST")')
    finish(bool(conflict), f'{len(conflict)} canonical replay row(s) pin JOURNAL_LOST for a schema-invalid replayed entry while SPEC-06:212 '
                           f'maps the same failure to WIRE_MEMBER: {conflict}; session_token_map rows derivable: {len(stm_ok)}/2' if conflict
           else 'no replay row depends on the wire-failure code; H-6 fixed')


run(main)
