"""Re-check of draft.21 MEDIUM E3-07 / M-15 (verify_statement stage order) and E3-08 (code for missing trust_root_pin).

draft.22 (D22-FIX-11) adds an explicit 5-stage order to SPEC-03 §3.1 and a DEVICE_UNAUTHORIZED code for an omitted
trust_root_pin when device_proof is present.  This PoC
  (1) confirms the new SPEC-03 stage order and code exist (draft.21 gaps closed in SPEC-03);
  (2) diffs it against the RUNNERS §3.3 verify_statement row, which still orders/codes three points differently:
        a. foreign-verifier refusal: SPEC stage 3 (after network/genesis, chain, journal, time) vs RUNNERS first (before CHAIN_MISMATCH);
        b. root-cancel/root-rotate local_host_id binding: SPEC stage 3 (before any authentication) vs RUNNERS after branch auth;
        c. device_proof + MISMATCHED trust_root_pin: SPEC NAME_OWNER_MISMATCH vs RUNNERS DEVICE_UNAUTHORIZED;
  (3) shows no statement / cert_entry_proof vector combines the defects that would discriminate a/b/c (so the canonical
      outcomes are unaffected; RUNNERS:158 makes SPEC authoritative);
  (4) shows the stage of the live 0x0b / role-closure check relative to branch authentication is still not stated (only
      its persistence is ordered), so a wire-valid stranger-signed statement for a 0x0b-broken issuer has two text-supported
      codes (CRED_ISSUER_CLOSED vs WIRE_SIGNATURE) and no vector.
CONFIRMED = residual ordering defects remain (a-c divergence + 0x0b stage); the draft.21-specific gaps are reported in the output.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run

S3 = 'spec/SPEC-03-identity-and-custody.md'
R = 'vectors/RUNNERS.md'
PIN = ('main', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770')


def main():
    print('(1) draft.22 SPEC-03 stage order and code:')
    quote(S3, '`verify_statement` evaluates checks in exact stage order: (1) wire/schema (`SPEC-01 §7`); (2) `(network, genesis)` (`CHAIN_MISMATCH`), chain observation (`risk_class = 1`), journal continuity, and `[not_before, not_after)` (`INVOKE_TIME_INVALID`); (3) foreign verifier refusal on own-host-only kinds')
    quote(S3, 'and own-host `host_id` binding (mandatory fail-closed on `root-cancel`, `DEVICE_UNAUTHORIZED`)')
    quote(S3, 'or omitted `trust_root_pin` (`DEVICE_UNAUTHORIZED`), and `trust_root_pin != issuer` (`NAME_OWNER_MISMATCH`)')
    quote(S3, '(5) branch cryptographic authentication strictly **before** persisting any `0x0b` role closure, origin closure, `manifest-head`, or `statement-head`!')
    print('(2) RUNNERS §3.3 verify_statement row:')
    n = find(R, '| **`verify_statement` (`SPEC-03 §3`)** |')
    row = line(R, n)
    i_foreign = row.find('`is_foreign_service` refusing ALL device-signed')
    i_chain = row.find('`network`/`genesis` (`CHAIN_MISMATCH`)')
    i_branch = row.find('verify exact branch')
    i_local = row.find('`local_host_id` omitted/mismatched -> `DEVICE_UNAUTHORIZED`')
    pin_code = 'DEVICE_UNAUTHORIZED` on missing/mismatched pin' in row
    print(f'  [{R}:{n}] foreign@{i_foreign} < network/genesis@{i_chain}: {0 <= i_foreign < i_chain}; branch-auth@{i_branch} < local_host_id@{i_local}: {0 <= i_branch < i_local}; mismatched pin -> DEVICE_UNAUTHORIZED: {pin_code}')
    quote(R, '*(Normative precedence: the owning `spec/SPEC-*.md` and `profiles/PROFILE-*.md` sections are authoritative over this summary table.)*')
    div = [x for x, ok in (('a: foreign before CHAIN_MISMATCH', 0 <= i_foreign < i_chain), ('b: local_host_id after branch auth', 0 <= i_branch < i_local),
                           ('c: mismatched pin -> DEVICE_UNAUTHORIZED', pin_code)) if ok]
    print('  RUNNERS-vs-SPEC divergences:', div)
    print('(3) vectors that would discriminate a/b/c:')
    disc = []
    for cid, c in security_cases().items():
        if c['runner'] not in ('statement', 'cert_entry_proof'):
            continue
        i = c['inputs']; p = (i.get('statement') or {}).get('payload'); ch = i.get('chain') or {}
        if not isinstance(p, dict) or 'not_before' not in p or 'now' not in ch:
            continue
        netok = (p['network'], p['genesis']) == (i.get('pinned_network', PIN[0]), i.get('pinned_genesis', PIN[1]))
        timeok = p['not_before'] <= ch['now'] < p['not_after']
        foreign = bool(i.get('is_foreign_service'))
        if foreign and (not netok or not timeok):
            disc.append((cid, 'a'))
        if 'device_proof' in i and i.get('trust_root_pin') not in (None, p['issuer']):
            disc.append((cid, 'c'))
        if p.get('statement_kind') in ('root-cancel', 'root-rotate') and 'local_host_id' in i and i['local_host_id'] != p['subject']['host_id'] \
                and c['expected_refusal'] not in ('DEVICE_UNAUTHORIZED',):
            disc.append((cid, 'b'))
    print('  discriminating vectors:', disc or 'none (canonical rows consistent with both orders)')
    print('(4) stage of the live 0x0b / durable role-closure check:')
    stage_text = line(S3, find(S3, '`verify_statement` evaluates checks in exact stage order'))
    seg = stage_text.split('`verify_statement` evaluates checks in exact stage order:')[1].split('`root-rotate`, `root-cancel`, `migration-accept`, `migration-fence`, and ward')[0]
    placed = ('CRED_ISSUER_CLOSED' in seg) or ('0x0b` compromise' in seg)
    print(f'  0x0b/CRED_ISSUER_CLOSED evaluation placed in the 5-stage list (beyond "before persisting"): {placed}')
    from slcrypto import verify_signature_set
    wire_valid = []
    for cid, c in security_cases().items():
        if c['runner'] != 'multi_step_journal':
            continue
        for s in c['inputs'].get('steps', []):
            if s.get('kind') == 'statement' and s.get('want_refusal') == 'WIRE_SIGNATURE':
                env = s['statement']
                pol = env['signatures']['policy']
                ok = verify_signature_set(env) if pol.get('alg', 'bip340') == 'bip340' else None
                print(f'  {cid}/{s["label"]}: BIP-340 SignatureSet self-consistent={ok} (False => decided at SPEC-01 §7 Step 9b, never reaches the 0x0b check)')
                if ok:
                    wire_valid.append(cid)
    print('  wire-valid stranger-signed statement vectors (the case that would pin the 0x0b-vs-auth stage):', wire_valid or 'none')
    finish(bool(div) and not disc and not placed and not wire_valid,
           f'SPEC-03 now orders verify_statement (draft.21 gaps closed) but RUNNERS §3.3 diverges on {len(div)} points ({"; ".join(div)}), no vector discriminates them, and the 0x0b check stage vs branch auth is still unstated')


run(main)
