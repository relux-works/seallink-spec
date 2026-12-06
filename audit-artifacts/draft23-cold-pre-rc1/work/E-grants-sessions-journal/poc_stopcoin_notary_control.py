"""Lead request: test the clean-room Rust team's hypothesis on d10-b2-bearer-depth2-stop-coin-spent-refuse (session_lifecycle).

Hypothesis (Rust, step `open-d2` -> SEAL_UNAVAILABLE): SPEC-06 §3.4 requires the depth-2 stop coin to be "controlled by a pinned
notary", but the admission order gives no algorithm to establish that control; in the fixture the stop coin matches the issuer-
signed range key while the notary's owner key differs and its link.notary does not commit that key -> the canonical ADMIT is
underdetermined or contradicted.

Test, text only:
  (1) the corpus attaches no verifier check / refusal code to "notary control" of a stop key; the only normative stop-coin checks
      are liveness at depth (SPEC-06 §4 Step 9 -> SEAL_UNAVAILABLE / GRANT_ROW_STOPPED; §5.2 per-use live stop_outpoint), via the
      SPEC-02 §6.1 seal state table (confirmed at depth, trailing script == compiled ScriptPolicy, unspent);
  (2) registry/key-roles.json separates the roles: link.notary keys are BIP-340 x-only and forbidden from chain transactions,
      name_owner keys may not do stop-coin spends, the stop key is a distinct compressed-ECDSA P2WPKH role published ONLY in the
      parent grant's stop_script_policy ("Notary-owned" is a derivation recommendation) -> a check "stop key == notary owner key"
      or "link.notary commits the stop key" would contradict the registry;
  (3) evaluate the fixture's stop coin with the SPEC-02 §6.1 table at every step.
CONFIRMED = the hypothesis holds (row underdetermined/contradicted); NOT-CONFIRMED = the canonical outcome is derivable.
"""
import hashlib, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, load_json, ROOT

CID = 'd10-b2-bearer-depth2-stop-coin-spent-refuse'
S6 = 'spec/SPEC-06-grants-and-delegation.md'; S2 = 'spec/SPEC-02-ledger-and-names.md'


def hash160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).hexdigest()


def seal_state(chain, txid, vout, pk, required_depth):
    """SPEC-02 §6.1 three-valued state for a row stop coin with P2WPKH ScriptPolicy {kind: key, pk}."""
    t = (chain.get('txs') or {}).get(txid)
    if not t or t.get('confirmed_height') is None or (chain.get('blocks') or {}).get(t.get('block_hash')) != t['confirmed_height']:
        return 'unavailable'
    if chain['tip_height'] - t['confirmed_height'] + 1 < required_depth:
        return 'unavailable'
    o = (t.get('outputs') or {}).get(str(vout))
    if not o or o.get('script_pubkey_hex') != '0014' + hash160(bytes.fromhex(pk)):
        return 'unavailable'
    if o.get('spent_by_txid') or o.get('absent_from_utxo'):
        return 'revoked'
    return 'unspent'


def main():
    print('(1) normative stop-coin checks:')
    quote(S6, 'verifiers check strictly `SPEC-02 §6.1` UTXO confirmation, `scriptPubKey == compile(stop_script_policy)`, and live unspent status at depth `>= max(root_grant.min_depth, operator_min_depth)` without requiring any off-chain notary-to-stop-key signature binding')
    0 and quote(S6, '`"optional_stop"`: range specifies confirmed stop coins (`stop_txid`, `stop_first`, `stop_script_policy`) controlled by a pinned notary (`notary_name` + `notaries[]`), evaluated at depth `>= max(root_grant.min_depth, operator_min_depth)`')
    quote(S6, 'stop coin live at `>= max(root.min_depth, operator_min_depth)` per `SPEC-02 §6.1` liveness against `stop_script_policy` (`SEAL_UNAVAILABLE` / `GRANT_ROW_STOPPED`)')
    quote(S6, 'verify parent live seal, height/calendar window, anchor, live `stop_outpoint`')
    quote(S2, 'Every standard revocable seal (grant seal, contract seal, credential seal, active guardian slot seal, device seal, member seal, auth seal, row stop coin) follows this deterministic state table')
    quote(S2, 'Creation tx confirmed at `>= effective_depth`, trailing script matches compiled `ScriptPolicy`, UTXO unspent at tip and no valid spend in mempool.')
    files = [f'spec/SPEC-0{i}' for i in range(8)]
    import glob
    corpus = sorted(glob.glob(os.path.join(ROOT, 'spec', 'SPEC-0*.md'))) + [os.path.join(ROOT, p) for p in (
        'vectors/RUNNERS.md', 'CONFORMANCE.md', 'profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-mail-v1.md', 'profiles/PROFILE-artifact-v1.md')] + \
        sorted(glob.glob(os.path.join(ROOT, 'registry', '*.json'))) + sorted(glob.glob(os.path.join(ROOT, 'schemas', '*.json')))
    binders = []
    for f in corpus:
        for n, l in enumerate(open(f, encoding='utf-8'), 1):
            if 'stop' in l and re.search(r'stop_script_policy|stop coin|stop_coin', l) and \
                    re.search(r'(link\.notary|owner_policy|notary[^"]{0,40}(key|pk)|match(es)?[^.]{0,60}notary)', l) and \
                    'without requiring any off-chain notary-to-stop-key signature binding' not in l:   # draft.23 D23-FIX-12 sentence explicitly negates a binding
                binders.append(f'{os.path.relpath(f, ROOT)}:{n}')
    print('  corpus lines binding a stop key to the notary\'s link.notary / owner_policy / key:', binders or 'none')
    print('(2) key-role separation (registry/key-roles.json):')
    roles = {r['role']: r for r in load_json('registry/key-roles.json')['roles']}
    for r in ('notary', 'name_owner', 'stop_coin'):
        x = roles[r]
        print(f'  {r:10s}: scheme={x["scheme"]!r} encoding={x["pubkey_encoding"]} published_in={x["published_in"]!r} '
              f'allowed={x["allowed_operations"]} forbidden={x["forbidden_operations"]} derivation={x["derivation_recommendation"]!r}')
    contradiction = ('chain_transactions' in roles['notary']['forbidden_operations'] and roles['notary']['pubkey_encoding'] != roles['stop_coin']['pubkey_encoding']
                     and not any('stop' in op.lower() for op in roles['name_owner']['allowed_operations']))
    print('  a "stop key == link.notary / owner key" check would contradict the registry:', contradiction)
    print('(3) fixture evaluation:')
    c = security_cases()[CID]
    i = c['inputs']
    s0 = i['steps'][0]
    gs = s0['bundle']['grants'] if isinstance(s0['bundle']['grants'], list) else list(s0['bundle']['grants'].values())
    parent = [g['payload'] for g in gs if 'delegate' in g['payload']][0]
    child = [g['payload'] for g in gs if 'parent' in g['payload']][0]
    grp = parent['delegate']['groups'][0]; rng = grp['ranges'][0]
    req = max(parent.get('min_depth', 1), i['executor_cfg'].get('operator_min_depth', 1))
    ordinal = child['parent']['ordinal']; vout = rng['stop_first'] + (ordinal - 1)
    print(f'  notary_mode={grp["template"]["notary_mode"]} notary_name={grp["template"]["notary_name"]} notaries={[n["name"] for n in parent["delegate"]["notaries"]]}')
    print(f'  stop outpoint=({rng["stop_txid"][:16]}..,{vout}) stop key={rng["stop_script_policy"]["pk"][:18]}.. notary owner key={parent["delegate"]["notaries"][0]["owner_policy"]["pk"][:18]}.. required_depth={req}')
    nm = s0['chain']['names']['id/notary-1']['updates'][-1]['output_script_hex']
    m = re.search(rb'"notary":"([0-9a-f]{64})"', bytes.fromhex(nm))
    print(f'  id/notary-1 link.notary (x-only, BIP-340) = {m.group(1).decode()[:18] if m else None}.. vs stop key x-coord {rng["stop_script_policy"]["pk"][2:20]}..')
    derived = []
    for k, s in enumerate(i['steps']):
        st = seal_state(s['chain'], rng['stop_txid'], vout, rng['stop_script_policy']['pk'], req)
        derived.append(st)
        print(f'  step {k} {s["label"]}: stop coin state (SPEC-02 §6.1) = {st}; vector want {s["want_verdict"]}/{s["want_refusal"]}')
    consistent = derived[0] == 'unspent' and i['steps'][0]['want_verdict'] == 'ADMIT' and derived[2] == 'revoked' and i['steps'][2]['want_refusal'] == 'SESSION_INVALID'
    finish(bool(binders) or not consistent,
           'hypothesis NOT supported: the corpus defines no notary-control check for stop keys (only SPEC-06 Step 9 / §5.2 liveness via the SPEC-02 §6.1 table), '
           'such a check would contradict registry/key-roles.json role separation, and the fixture stop coin is unspent at depth with a matching P2WPKH script at open-d2 '
           '-> canonical open-d2 ADMIT (and stop-spent SESSION_INVALID) is derivable')


run(main)
