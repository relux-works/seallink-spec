"""D23-FIX-08 / D23-FIX-09: `op = "close"` clock rules (SPEC-06 §5) have no discriminating vector.

draft.23 text:
  SPEC-06:182 step 2 "wall-clock window **`iat <= decision_now < exp <= decision_now + 3600`** (`SESSION_INVALID`, with
              `op == "close"` exempt from the `exp <= decision_now + 3600` ceiling!)"
  SPEC-06:189 `op = "close"` "(exempt from the `exp <= decision_now + 3600` upper bound)"
  SPEC-06:188 `op = "extend"` "enforces `iat <= decision_now < new_exp <= decision_now + 3600`"
  CHANGELOG D23-FIX-08 "`op="close"` `+3600` exemption"; D23-FIX-09 "`op="close"` clock bounds" (informative claims).
The PoC enumerates every `session_open` step (session_lifecycle and multi_step_journal) and classifies it against the
window with decision_now = rebracket_tip.now, else chain.now (SPEC-06:177).
RESULT: CONFIRMED iff no vector exercises (i) a close with exp > decision_now + 3600 (the exemption), or (ii) a close
outside iat <= decision_now < exp, or (iii) an extend with new_exp > decision_now + 3600.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, CL


def main():
    print('Normative text / claims:')
    quote(S6, 'with `op == "close"` exempt from the `exp <= decision_now + 3600` ceiling!')
    quote(S6, '(exempt from the `exp <= decision_now + 3600` upper bound)')
    quote(S6, 'enforces `iat <= decision_now < new_exp <= decision_now + 3600`')
    quote(CL, '`op="close"` `+3600` exemption')
    quote(CL, '`op="close"` clock bounds')
    cnt = {'close_exempt': [], 'close_out_of_window': [], 'close_in_window': [], 'extend_over_3600': [], 'open_over_3600': []}
    for cid, c in security_cases().items():
        if c['runner'] not in ('session_lifecycle', 'multi_step_journal'):
            continue
        for s in c['inputs'].get('steps', []):
            if s.get('kind') != 'session_open':
                continue
            p = s['session_open']['payload']
            ch = s.get('chain') or c['inputs'].get('chain') or {}
            now = (ch.get('rebracket_tip') or {}).get('now', ch.get('now'))
            if now is None:
                continue
            tag = (cid, p['op'], p['iat'] - now, p['exp'] - now, s.get('want_verdict'), s.get('want_refusal'))
            if p['op'] == 'close':
                if not (p['iat'] <= now < p['exp']):
                    cnt['close_out_of_window'].append(tag)
                elif p['exp'] > now + 3600:
                    cnt['close_exempt'].append(tag)
                else:
                    cnt['close_in_window'].append(tag)
            elif p['exp'] > now + 3600:
                cnt['extend_over_3600' if p['op'] == 'extend' else 'open_over_3600'].append(tag)
    for k, v in cnt.items():
        print(f'  {k:20s}: {len(v)} {v}')
    gaps = [k for k in ('close_exempt', 'close_out_of_window', 'extend_over_3600') if not cnt[k]]
    finish(bool(gaps), f'no vector for {gaps}; the only close steps are in-window with exp <= now+3600 '
                       f'({len(cnt["close_in_window"])}), so the D23-FIX-08/09 close-clock rules are unpinned by the canonical NDJSON'
           if gaps else 'all close/extend clock branches have vectors')


run(main)
