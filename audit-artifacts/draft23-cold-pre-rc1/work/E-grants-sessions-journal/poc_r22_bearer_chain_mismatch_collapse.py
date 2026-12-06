"""Regression of draft.22 H-9 (slice-E E-04) on draft.23 + residual scope of the D23-B08 collapse rule.

draft.23 SPEC-06:190 (per-use): "... backing-grant liveness/closure/window/seal/stop-coin/anchor/`0x0b`/role-rotation/
  origin/missing-contract failures — as well as a `(network, genesis)` mismatch on an embedded `contract_env` or
  `parent_grant_env` presented inside an already-bound bearer session, `D23-B08` — collapse to **`SESSION_INVALID`**,
  while session-level chain-observation and journal-scope `CHAIN_MISMATCH`, ... propagate verbatim"
RUNNERS:259 (bearer_session): "foreign-chain embedded `contract_env` / `parent_grant_env` collapse to `SESSION_INVALID`".
Checks:
  (1) the three draft.22 H-9 rows have exactly one foreign-chain object (contract_env or parent_grant_env) and expect
      SESSION_INVALID -> derivable from the new text (H-9 fixed);
  (2) residual: the rule names contract_env and parent_grant_env only; a foreign-chain `grant_env` (the backing grant) or
      `framework_contract_env` at per-use is in neither the collapse list nor the verbatim list, and no vector exercises it.
RESULT: CONFIRMED iff any of the three H-9 rows is still not derivable (H-9 NOT fixed). The residual (2) is printed only.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R, PIN

ROWS = ['d19-mc6-bs-contract-network-mismatch-refuse', 'd19-mc6-bs-contract-genesis-mismatch-refuse',
        'd19-mc6-bs-parent-genesis-mismatch-refuse']


def chain_of(obj):
    if not isinstance(obj, dict):
        return None
    p = obj.get('payload', obj)
    if isinstance(p, dict) and 'network' in p:
        return (p.get('network'), p.get('genesis'))
    return None


def main():
    print('Normative text (draft.23):')
    quote(S6, 'as well as a `(network, genesis)` mismatch on an embedded `contract_env` or `parent_grant_env` presented inside an already-bound bearer session, `D23-B08` — collapse to **`SESSION_INVALID`**')
    quote(S6, 'while session-level chain-observation and journal-scope `CHAIN_MISMATCH`')
    quote(R, 'while foreign-chain embedded `contract_env` / `parent_grant_env` collapse to `SESSION_INVALID`')
    cs = security_cases()
    bad = []
    for cid in ROWS:
        c = cs[cid]
        i = c['inputs']
        foreign = {k: chain_of(i.get(k)) for k in ('grant_env', 'parent_grant_env', 'contract_env', 'framework_contract_env')
                   if chain_of(i.get(k)) not in (None, PIN)}
        on_pins = (i['chain']['network'], i['chain']['genesis']) == PIN and chain_of(i.get('grant_env')) == PIN
        derivable = c['expected_refusal'] == 'SESSION_INVALID' and set(foreign) <= {'contract_env', 'parent_grant_env'} and len(foreign) == 1 and on_pins
        print(f'  {cid}: foreign objects={foreign} chain+grant on pins={on_pins} -> vector {c["expected_verdict"]}/{c["expected_refusal"]} '
              f'-> {"derivable (D23-B08 collapse)" if derivable else "NOT derivable"}')
        if not derivable:
            bad.append(cid)
    # residual coverage scan: per-use bearer uses with a foreign grant_env / framework_contract_env
    resid = []
    for cid, c in cs.items():
        if c['runner'] not in ('bearer_session', 'session_lifecycle'):
            continue
        holders = [c['inputs']] + [s for s in c['inputs'].get('steps', []) if isinstance(s, dict) and s.get('kind') == 'bearer_session']
        for h in holders:
            for k in ('grant_env', 'framework_contract_env'):
                ch = chain_of(h.get(k))
                if ch not in (None, PIN):
                    resid.append((cid, k))
    print(f'  residual: per-use vectors with a foreign-chain grant_env or framework_contract_env: {len(resid)} {resid}')
    print('  residual: SPEC-06:190 places neither case in the collapse list nor in the verbatim list (CHAIN_MISMATCH '
          'verbatim only for "session-level chain-observation and journal-scope")')
    finish(bool(bad), f'H-9 rows still not derivable: {bad}' if bad else
           'H-9 fixed: all 3 rows derive SESSION_INVALID from the D23-B08 clause; residual: foreign grant_env/framework_contract_env '
           f'at per-use unassigned by text, {len(resid)} vectors')


run(main)
