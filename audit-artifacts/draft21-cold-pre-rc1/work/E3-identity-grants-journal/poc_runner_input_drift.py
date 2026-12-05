"""E3-F8: RUNNERS §4.2/§4.3/§4.6 runner input tables drift from the closed runner-contract schema and from the vectors.
Lists (a) inputs used by vectors but absent from RUNNERS, (b) inputs RUNNERS documents that the closed schema rejects,
and derives the outcome of d20-fix23-account-upgraded-nameless-challenge-refuse when the undocumented key is ignored."""
import json, os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, ROOT, quote, finish, run
import slcrypto

E3 = ['statement', 'owner_command', 'auth_upgrade', 'auth_challenge', 'invocation', 'single_use_seal', 'bearer_session',
      'session_lifecycle', 'migration', 'federation', 'assent', 'contract_assents', 'credential', 'journal_cas_fence',
      'multi_step_journal', 'cert_entry_proof', 'set_entry', 'member_entry_proof']


def main():
    md = open(os.path.join(ROOT, 'vectors/RUNNERS.md'), encoding='utf-8').read().splitlines()
    rows = {}
    for ln, l in enumerate(md, 1):
        m = re.match(r'^\| `([a-z0-9_]+)` \| ([^|]+) \| ([^|]*) \| ([^|]*) \| (.*)\|$', l)
        if m and 170 < ln < 260:
            rows[m.group(1)] = (ln, set(re.findall(r'`([a-z0-9_]+)`', m.group(3))) | set(re.findall(r'`([a-z0-9_]+)`', m.group(4))))
    glob_keys = set()
    for ln, l in enumerate(md, 1):
        if 32 <= ln <= 60:
            m = re.match(r'^\| [^|]+ \| `([a-z0-9_.]+)`', l)
            if m:
                glob_keys.add(m.group(1).split('.')[-1])
    glob_keys |= {'enabled_modules'}  # RUNNERS §2.1
    print('  RUNNERS §2 global default keys:', sorted(glob_keys))
    sch = {}
    for a in json.load(open(os.path.join(ROOT, 'schemas/runner-contract.schema.json')))['$defs']['SecurityCase']['allOf']:
        r = a.get('if', {}).get('properties', {}).get('runner', {}).get('const')
        if r:
            sch[r] = set(a['then']['properties']['inputs'].get('properties', {}))
    use = collections.defaultdict(collections.Counter)
    cases = security_cases()
    for c in cases.values():
        for k in c['inputs']:
            use[c['runner']][k] += 1
    n_used_undoc = n_rejected = 0
    for r in E3:
        ln, doc = rows[r]
        used_undoc = {k: use[r][k] for k in sorted(sch[r] - doc - glob_keys) if use[r][k]}
        rejected = sorted(doc - sch[r])
        if used_undoc or rejected:
            print(f'  {r} (vectors/RUNNERS.md:{ln}): used-but-undocumented={used_undoc} documented-but-schema-rejected={rejected}')
        n_used_undoc += len(used_undoc); n_rejected += len(rejected)
    # Semantic impact example: auth_challenge 'account_upgraded'
    quote('vectors/RUNNERS.md', 207, '`upgraded_accounts`')
    quote('spec/SPEC-03-identity-and-custody.md', 180, '**MUST refuse nameless provisional `auth-challenge` attempts for that upgraded cell** (`AUTH_CHALLENGE_INVALID`')
    c = cases['d20-fix23-account-upgraded-nameless-challenge-refuse']
    i = c['inputs']; p = i['challenge']['payload']; seed = i['journal']['auth_nonces'][p['nonce']]; now = i['chain']['now']
    ok = dict(seed_matches=all(seed[k] == p[k] for k in ('service_id', 'issued_at', 'expires_at')) and seed.get('purpose') == 'auth-challenge' and not seed.get('used'),
              window=p['issued_at'] <= now < p['expires_at'], ttl=p['expires_at'] - p['issued_at'] <= 120,
              service_id=i['service_id'] == p['service_id'], nameless='name' not in p,
              signature=slcrypto.verify_signature_set(i['challenge']), upgraded_accounts_key='upgraded_accounts' in i,
              account_upgraded=i.get('account_upgraded'))
    print('  d20-fix23-account-upgraded-nameless-challenge-refuse:', ok, '-> vector', c['expected_verdict'], c['expected_refusal'])
    ignored_outcome = 'ADMIT (provisional key-only cell)' if all(ok[k] for k in ('seed_matches', 'window', 'ttl', 'service_id', 'nameless', 'signature')) and not ok['upgraded_accounts_key'] else 'unknown'
    print('  outcome for a runner that consumes only the RUNNERS-documented inputs:', ignored_outcome)
    finish(n_used_undoc > 0 and n_rejected > 0 and ignored_outcome.startswith('ADMIT'),
           f'{n_used_undoc} used-but-undocumented and {n_rejected} documented-but-rejected inputs across E3 runners; account_upgraded vector flips to ADMIT if the undocumented key is ignored')


run(main)
