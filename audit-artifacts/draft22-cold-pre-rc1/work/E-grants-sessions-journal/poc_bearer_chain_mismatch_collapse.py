"""E-NEW: per-use bearer-session refusal code for a presented object on the wrong (network, genesis) is not derivable.

SPEC-06 §5.2 lists the per-use failures that collapse to SESSION_INVALID ("backing-grant liveness/closure/window/seal/stop-coin/
anchor/0x0b/role-rotation/origin/missing-contract failures") and the codes that "propagate verbatim", which include
CHAIN_MISMATCH. The same defect is CHAIN_MISMATCH everywhere else: SPEC-06 §4 Step 3a ("enforcing local (network, genesis)
match on every presented object (CHAIN_MISMATCH)") and §5.1 step 3 for session open (vector d8-mk-2a-session-open-wrong-net-grant).
Three per-use vectors whose only defect is a presented contract / parent grant on another network or genesis expect
SESSION_INVALID instead. A clean-room reader following the verbatim-propagation list derives CHAIN_MISMATCH.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run
from slcrypto import object_id

S6 = 'spec/SPEC-06-grants-and-delegation.md'
PIN = ('main', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770')


def main():
    print('Normative text:')
    quote(S6, 'where backing-grant liveness/closure/window/seal/stop-coin/anchor/`0x0b`/role-rotation/origin/missing-contract failures collapse to **`SESSION_INVALID`**')
    quote(S6, '`CHAIN_CLOCK_ERROR`, `CHAIN_MISMATCH`, `JOURNAL_*`, `GRANT_EXECUTOR_MISMATCH`')
    quote(S6, 'enforcing local `(network, genesis)` match on every presented object (`CHAIN_MISMATCH`)')
    quote(S6, '3. Presented backing grant(s) wire & chain-pin validation (`WIRE_*` / `CHAIN_MISMATCH`)')
    quote(S6, '**require** `contract_env` (parsing raw `bytes` before inspecting `machine_clause_indices` / `config_sha256` -> `SESSION_INVALID` if omitted/invalid)')
    cs = security_cases()
    so_case = cs['d8-mk-2a-session-open-wrong-net-grant']
    so = [s for s in so_case['inputs']['steps'] if s['kind'] == 'session_open'][-1]
    print(f'  session-open analogue d8-mk-2a-session-open-wrong-net-grant step {so["label"]} -> {so["want_verdict"]}/{so["want_refusal"]}')
    rows = []
    for cid in ('d19-mc6-bs-contract-network-mismatch-refuse', 'd19-mc6-bs-contract-genesis-mismatch-refuse', 'd19-mc6-bs-parent-genesis-mismatch-refuse'):
        c = cs[cid]; i = c['inputs']
        g = i['grant_env']['payload']
        if 'contract_env' in i:
            o = i['contract_env']; what = 'contract_env'
            id_ok = object_id(o) == g['contract_id']
        else:
            o = i['parent_grant_env']['payload']; what = 'parent_grant_env'
            id_ok = object_id(o) == g['parent']['grant_id']
        pin_ok = (o['network'], o['genesis']) == PIN
        chain_ok = (i['chain']['network'], i['chain']['genesis']) == PIN and (g['network'], g['genesis']) == PIN
        rows.append((cid, what, pin_ok, id_ok, chain_ok, c['expected_refusal']))
        print(f'  {cid}: {what} (network, genesis) = ({o["network"]}, {o["genesis"][:12]}..) pinned-match={pin_ok}; '
              f'object_id binds to the leaf grant={id_ok}; chain & leaf grant on pin={chain_ok} -> vector {c["expected_verdict"]}/{c["expected_refusal"]}')
    only_pin_defect = [r for r in rows if not r[2] and r[3] and r[4]]
    finish(len(only_pin_defect) == 3 and all(r[5] == 'SESSION_INVALID' for r in rows) and so['want_refusal'] == 'CHAIN_MISMATCH',
           '3 per-use vectors whose sole defect is a foreign-chain contract/parent grant expect SESSION_INVALID, while SPEC-06 §5.2 lists CHAIN_MISMATCH as propagating verbatim and §4/§5.1 map the same defect to CHAIN_MISMATCH')


run(main)
