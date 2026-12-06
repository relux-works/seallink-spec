"""E-NEW (Task 3): D22-FIX-05 "pre-auth zero-journal-mutation across all 6 remaining entrypoints" — where is the rule normative,
are the sites enumerated in normative text, and do vectors discriminate it?

Findings checked mechanically:
  (1) The general rule ("defer ALL request-triggered durable FencedJournal / CAS writes ... strictly until AFTER cryptographic
      authentication") is stated normatively in exactly one place, SPEC-07 §3, inside the MUST-list of the OPTIONAL
      Federated Screening module ("services declaring conformance to the optional ... module MUST enforce these ...").
      SPEC-06 §4/§5 (admit_and_reserve / verify_session_open) and SPEC-05 (verify_assent / verify_contract_assents /
      verify_termination) and SPEC-03 §3.1 (verify_set_entry) carry no own statement of it.
  (2) The enumeration in SPEC-07 §3 vs the six entrypoints claimed by CHANGELOG D22-FIX-05.
  (3) Per claimed entrypoint: does any vector send an UNAUTHENTICATED request and assert a journal post-condition?
      set_entry / assent / contract_assents / termination runners expose no post-condition key and MultiStepJournalStep.kind
      has no such kinds, so those four sites are not expressible at all.
  (4) Site texts still attach a durable SEAL_SPENT closure to a seal check that precedes (or is unordered against) the
      signer-key match: SPEC-06 §4 Step 5.5 (name mode), SPEC-03 §5(2) (auth challenge), SPEC-03 §6(1) (owner command).
"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run, load_json, ROOT

S7 = 'spec/SPEC-07-services-and-portability.md'; S6 = 'spec/SPEC-06-grants-and-delegation.md'
S3 = 'spec/SPEC-03-identity-and-custody.md'; S5 = 'spec/SPEC-05-contracts-and-credentials.md'; R = 'vectors/RUNNERS.md'
CORPUS = ['spec/SPEC-0%d-%s.md' % x for x in ((0, 'architecture'), (1, 'wire-and-crypto'), (2, 'ledger-and-names'), (3, 'identity-and-custody'),
                                              (4, 'origin-and-guardianship'), (5, 'contracts-and-credentials'), (6, 'grants-and-delegation'),
                                              (7, 'services-and-portability'))] + [R, 'CONFORMANCE.md', 'OPEN-QUESTIONS.md',
                                                                                     'profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-mail-v1.md', 'profiles/PROFILE-artifact-v1.md']
def named_leaf(b):
    g = (b or {}).get('grants') or []
    g = list(g.values()) if isinstance(g, dict) else g
    return any(((x.get('payload') or {}).get('recipient') or {}).get('mode') == 'name' for x in g)


CLAIMED = ['verify_set_entry', 'verify_auth_challenge', 'verify_assent', 'verify_contract_assents', 'verify_termination', 'admit_and_reserve', 'verify_session_open']


def main():
    print('(1) where the general rule is normative:')
    n70 = quote(S7, 'Across ALL verifier entrypoints (including federation disclosure, `verify_set_entry`, `verify_auth_challenge`, `verify_assent`, `verify_termination`, `admit_and_reserve`, and `verify_session_open`), verifiers MUST defer **ALL request-triggered durable `FencedJournal` / CAS writes')
    n54 = quote(S7, 'services declaring conformance to the optional v1.0 **Federated Screening & Progressive PII Disclosure** module (`CONFORMANCE.md §1.1`) MUST enforce these mandatory local-pin and verification invariants in BOTH phases')
    general = []
    pat = re.compile(r'(?i)(defer \*\*ALL request-triggered|ALL request-triggered durable|zero pre-auth journal mutation)')
    runners_rows = []
    for p in CORPUS:
        for i, l in enumerate(open(os.path.join(ROOT, p), encoding='utf-8'), 1):
            if pat.search(l):
                (runners_rows if p == R else general).append(f'{p}:{i}')
    print('  spec/profile/CONFORMANCE lines stating the general zero-pre-auth rule:', general)
    print('  (RUNNERS summary rows mentioning it for single entrypoints only:', runners_rows, ')')
    print(f'  -> the only spec-level statement is {S7}:{n70}, a bullet of the Federated Screening module MUST-list opened at line {n54}')
    own = {e: [] for e in ('SPEC-06 §4/§5', 'SPEC-05 assent/termination', 'SPEC-03 set-entry')}
    for i, l in enumerate(open(os.path.join(ROOT, S6), encoding='utf-8'), 1):
        if re.search(r'(?i)pre-auth|before .*authentication.*(journal|closure)', l) and i >= find(S6, '## 4. Deterministic Admission Order'):
            own['SPEC-06 §4/§5'].append(i)
    for i, l in enumerate(open(os.path.join(ROOT, S5), encoding='utf-8'), 1):
        if re.search(r'(?i)pre-auth', l) and ('assent' in l or 'termination' in l):
            own['SPEC-05 assent/termination'].append(i)
    print('  site-local restatements:', own)
    print('(2) enumeration vs CHANGELOG D22-FIX-05 entrypoints:')
    t70 = line(S7, n70)
    missing = [e for e in CLAIMED if f'`{e}`' not in t70]
    print('  claimed entrypoints not named in SPEC-07 §3 enumeration:', missing)
    print('(3) vectors asserting a journal post-condition after an UNAUTHENTICATED request, per claimed entrypoint:')
    rc = load_json('schemas/runner-contract.schema.json')['$defs']
    kinds = rc['MultiStepJournalStep']['properties']['kind']['enum']
    rows = {}
    for rn in ('set_entry', 'assent', 'contract_assents', 'termination'):
        r = line(R, find(R, f'| `{rn}` |'))
        rows[rn] = [k for k in ('expect_zero_writes', 'expect_zero_closures', 'expect_closures_delta', 'expect_entries_delta') if f'`{k}`' in r]
    print('  post-condition keys offered by runners:', rows, '| MultiStepJournalStep.kind has set_entry/assent/contract_assents/termination:',
          [k for k in ('set_entry', 'assent', 'contract_assents', 'termination') if k in kinds])
    cover = {}
    for cid, c in security_cases().items():
        for s in (c['inputs'].get('steps') or []) if c['runner'] in ('multi_step_journal', 'session_lifecycle') else []:
            zero = (s.get('expect_entries_delta') == 0 or s.get('expect_closures_delta') == 0 or s.get('expect_zero_writes')) and s.get('want_verdict') == 'REFUSE'
            if not zero:
                continue
            k = s.get('kind')
            if k == 'auth_challenge':
                cover.setdefault('verify_auth_challenge', []).append(cid)
            if k in ('invocation',) and s.get('want_refusal') in ('WIRE_SIGNATURE', 'AUTH_KEY_UNPINNED', 'SEAL_SPENT'):
                if named_leaf(s.get('bundle')):
                    cover.setdefault('admit_and_reserve (named recipient)', []).append(cid)
            if k == 'session_open' and s.get('want_refusal') in ('WIRE_SIGNATURE', 'AUTH_KEY_UNPINNED', 'SEAL_SPENT'):
                cover.setdefault('verify_session_open (named recipient)', []).append(cid)
        if c['runner'] == 'invocation' and (c['inputs'].get('expect_zero_writes') or c['inputs'].get('expect_zero_closures')) \
                and named_leaf(c['inputs'].get('bundle')):
            cover.setdefault('admit_and_reserve (named recipient)', []).append(cid)
    for e in ['verify_set_entry', 'verify_auth_challenge', 'verify_assent/verify_contract_assents', 'verify_termination (ward)',
              'admit_and_reserve (named recipient)', 'verify_session_open (named recipient)']:
        print(f'   {e:42s}: {cover.get(e, "none")}')
    covered = sum(1 for e in cover if cover[e])
    print('(4) site texts that still bind a durable closure to a pre-signer-match seal check:')
    quote(S6, 'verify `invocation.signatures.policy` is a `1-of-1` policy (`WIRE_SIGNATURE`) BEFORE checking `entry.seal`')
    quote(S6, 'unspent `entry.seal` at `>= operator_min_depth` -> `MANIFEST_UNAVAILABLE` / `MANIFEST_MISMATCH` / `AUTH_KEY_UNPINNED` / `SEAL_SPENT` / `SEAL_UNAVAILABLE`), verify `invocation.signatures.policy` equals the enrolled `AuthEntry` key')
    quote(S3, '`SEAL_SPENT` with durable closure if spent')
    quote(S3, "evaluated with the fenced journal (durable `SEAL_SPENT` closure) and whose `(alg, key, rp_id?)` matches the command's signing key")
    finish(len(general) == 1 and covered <= 1,
           f'the zero-pre-auth rule is normative only in the optional Federated Screening section ({S7}:{n70}); '
           f'{len(missing)} claimed entrypoint(s) unnamed there ({", ".join(missing)}); only {covered}/6 claimed entrypoints have a zero-write vector, '
           f'4 cannot express one (runner contract)')


run(main)
