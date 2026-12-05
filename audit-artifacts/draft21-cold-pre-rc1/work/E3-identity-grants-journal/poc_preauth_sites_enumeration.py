"""E3-F14: the corpus never enumerates the "5 sites" of D21-FIX-24 zero pre-auth journal mutation, and SPEC-06 §4 Step 5.5
orders the durable entry.seal evaluation BEFORE the signer==enrolled-AuthEntry-key check, so a wire-valid stranger
invocation presenting someone else's AuthEntryProof with a spent seal causes a pre-auth SEAL_SPENT closure write.
Also scans all named-recipient invocation/session-open inputs for a vector exercising that combination."""
import glob, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, ROOT, quote, finish, run

NORM = ['spec/SPEC-0*.md', 'vectors/RUNNERS.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'profiles/PROFILE-*-v1.md']


def main():
    pat = re.compile(r'(?i)(five sites|5 sites|all 5|5-site)')
    enum_hits, marker_hits = [], []
    for g in NORM:
        for f in sorted(glob.glob(os.path.join(ROOT, g))):
            for n, l in enumerate(open(f, encoding='utf-8'), 1):
                for m in pat.finditer(l):
                    enum_hits.append((os.path.relpath(f, ROOT), n, l[max(0, m.start() - 40):m.end() + 40].strip()))
                if re.search(r'(?i)zero pre-auth|without mutating the journal before|strictly \*\*after\*\* caller cryptographic authentication|only after all checks pass does the service commit', l):
                    marker_hits.append(f'{os.path.relpath(f, ROOT)}:{n}')
    print('"5 sites"/"5-site" occurrences in the normative corpus:')
    for h in enum_hits:
        print('  ', h)
    print('explicit pre-auth deferral markers:', marker_hits)
    quote('spec/SPEC-06-grants-and-delegation.md', 146, 'verify `invocation.signatures.policy` is a `1-of-1` policy (`WIRE_SIGNATURE`) BEFORE checking `entry.seal`')
    quote('spec/SPEC-06-grants-and-delegation.md', 146, 'unspent `entry.seal` at `>= operator_min_depth` -> `MANIFEST_UNAVAILABLE` / `MANIFEST_MISMATCH` / `AUTH_KEY_UNPINNED` / `SEAL_SPENT` / `SEAL_UNAVAILABLE`), verify `invocation.signatures.policy` equals the enrolled `AuthEntry` key')
    quote('spec/SPEC-02-ledger-and-names.md', 297, 'Durably write permanent `closure` entry to fenced journal (`SPEC-06 §6`) BEFORE returning refusal')
    quote('spec/SPEC-03-identity-and-custody.md', 190, 'whose `seal` is unspent at `>= operator_min_depth` evaluated with the fenced journal (durable `SEAL_SPENT` closure) and whose `(alg, key, rp_id?)` matches the command\'s signing key')
    # Is there any vector with a 1-of-1 stranger signer presenting an AuthEntryProof whose seal is spent?
    found = []
    for cid, c in security_cases().items():
        i = c['inputs']
        for inv, b, ch in ([(i.get('invocation'), i.get('bundle'), i.get('chain'))] if c['runner'] == 'invocation' else []) + \
                [(s.get('session_open') or s.get('invocation'), s.get('bundle'), s.get('chain')) for s in (i.get('steps') or []) if isinstance(s, dict)]:
            if not (isinstance(inv, dict) and isinstance(b, dict) and isinstance(ch, dict)):
                continue
            e = ((b.get('recipient_auth_proof') or {}).get('entry') or {})
            pol = (inv.get('signatures') or {}).get('policy') or {}
            if not e or len(pol.get('pks', [])) != 1 or pol.get('alg', 'bip340') != e.get('alg', 'bip340'):
                continue
            t = (ch.get('txs') or {}).get(e['seal']['txid']) or {}
            spent = bool(((t.get('outputs') or {}).get(str(e['seal']['vout'])) or {}).get('spent_by_txid'))
            if spent and pol['pks'][0] != e['key']:
                found.append(cid)
    print('vectors with stranger 1-of-1 signer + AuthEntryProof whose seal is spent:', found or 'none')
    finish(not any('pre-auth' in h[2] or 'journal' in h[2] for h in enum_hits) and not found,
           'no normative enumeration of the 5 sites (only the unrelated 0x14 "5-site" catch-up); SPEC-06 Step 5.5 permits a pre-auth SEAL_SPENT closure write and no vector covers it')


run(main)
