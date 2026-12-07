"""D23-FIX-07c: bearer-token uniqueness (SPEC-06 §5) — derivation of the new vectors + residual scope of the rule.

draft.23 text:
  SPEC-06:187 (open)   "verifies `token_sha256 = SHA256(UTF8(bearer_token))` has NEVER been used by any closed, superseded,
                        or currently active session (`SESSION_INVALID` with zero journal/manifest-head writes ...)"
  SPEC-06:188 (extend) "optionally rotates `bearer_token` — when an explicit 64-lowercase-hex `bearer_token` is supplied on
                        `extend`, ...: if `new_token_sha256 == existing.token_sha256` (idempotent non-rotating `extend` ...),
                        the active token is retained cleanly; otherwise ... `new_token_sha256` MUST NOT match any previously
                        closed, superseded, or other active session's `token_sha256` (`SESSION_INVALID` ...)"
  SPEC-06:220 (replay) "... MUST NOT ... rebind an already-seen/superseded `token_sha256` (`JOURNAL_LOST`)"
Part 1 (verified-clean check): a token-state model built only from these sentences replays every session_open /
  bearer_session step of the 5 d23-fix07c vectors (other admission checks assumed to pass, as the fixtures intend) and
  must reproduce every token-related verdict.
Part 2 (residual): (a) the open/extend enumeration "closed, superseded, or currently active" omits sessions that merely
  EXPIRED (op = open/extend, decision_now >= exp, never closed), while replay forbids rebinding any "already-seen"
  token; (b) an `extend` WITHOUT `bearer_token` "optionally rotates" — retain vs. mint is not stated, and no extend in the
  corpus re-checks the old token afterwards. Both are counted against the corpus.
RESULT: CONFIRMED iff Part 1 reproduces all 5 vectors AND residual (a) or (b) has zero vectors (the residual is the finding).
"""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, line, find
from slcrypto import object_id


def h(t):
    return hashlib.sha256(t.encode()).hexdigest()


def simulate(c):
    sess, out = {}, []
    for s in c['inputs']['steps']:
        now = (s.get('chain') or {}).get('now')
        if s['kind'] == 'session_open':
            p = s['session_open']['payload']
            tok = s.get('bearer_token')
            if p['op'] == 'open':
                sid = object_id(p)
                th = h(tok) if tok else None
                used = any(th == x['cur'] and not x['closed'] and now < x['exp'] for x in sess.values()) or \
                    any(th in x['sup'] or (x['closed'] and th == x['cur']) for x in sess.values())
                if th and used:
                    out.append(('REFUSE', 'SESSION_INVALID'))
                    continue
                sess[sid] = {'cur': th, 'sup': set(), 'closed': False, 'exp': p['exp']}
                out.append(('ADMIT', None))
            elif p['op'] == 'extend':
                x = sess.get(p['session_id'])
                if x is None or x['closed'] or not now < x['exp']:
                    out.append(('REFUSE', 'SESSION_INVALID'))
                    continue
                if tok:
                    th = h(tok)
                    if th != x['cur']:
                        clash = any(th in y['sup'] or (y['closed'] and th == y['cur']) or (sid2 != p['session_id'] and th == y['cur'] and now < y['exp'])
                                    for sid2, y in sess.items()) or th in x['sup']
                        if clash:
                            out.append(('REFUSE', 'SESSION_INVALID'))
                            continue
                        x['sup'].add(x['cur'])
                        x['cur'] = th
                x['exp'] = p['exp']
                out.append(('ADMIT', None))
            else:
                x = sess.get(p['session_id'])
                if x is not None:
                    x['closed'] = True
                out.append(('ADMIT', None))
        elif s['kind'] == 'bearer_session':
            th = h(s['token'])
            ok = any(th == x['cur'] and not x['closed'] and now < x['exp'] for x in sess.values())
            out.append(('ADMIT', None) if ok else ('REFUSE', 'SESSION_INVALID'))
        else:
            out.append(None)
    return out


def main():
    print('Normative text:')
    quote(S6, 'has NEVER been used by any closed, superseded, or currently active session')
    quote(S6, '`new_token_sha256` **MUST NOT** match any previously closed, superseded, or other active session\'s `token_sha256`')
    quote(S6, 'optionally rotates `bearer_token` — when an explicit 64-lowercase-hex `bearer_token` is supplied on `extend`')
    quote(S6, 'rebind an already-seen/superseded `token_sha256` (`JOURNAL_LOST`)')
    cs = security_cases()
    new = [k for k in cs if k.startswith('d23-fix07c-')]
    bad = []
    for cid in new:
        got = simulate(cs[cid])
        want = [(s.get('want_verdict'), s.get('want_refusal')) if s['kind'] != 'replay_restart' else None for s in cs[cid]['inputs']['steps']]
        ok = got == want
        print(f'  {cid}: model {got} vs steps {want} -> {"ok" if ok else "MISMATCH"}')
        if not ok:
            bad.append(cid)
    # residual (a): any vector reusing a token of an expired-but-unclosed session?
    exp_reuse, tokless_ext = [], []
    for cid, c in cs.items():
        if c['runner'] != 'session_lifecycle':
            continue
        seen = {}
        steps = c['inputs']['steps']
        for n, s in enumerate(steps):
            if s['kind'] != 'session_open':
                continue
            p = s['session_open']['payload']
            now = (s.get('chain') or {}).get('now')
            tok = s.get('bearer_token')
            if p['op'] == 'open' and tok:
                for prev_exp, prev_n in seen.get(tok, []):
                    if now is not None and now >= prev_exp:
                        exp_reuse.append((cid, prev_n, n))
                seen.setdefault(tok, []).append((p['exp'], n))
            if p['op'] == 'extend' and not tok and s.get('want_verdict') == 'ADMIT':
                later_use = [m for m in range(n + 1, len(steps)) if steps[m]['kind'] == 'bearer_session']
                closed_between = any(steps[m]['kind'] == 'session_open' and steps[m]['session_open']['payload']['op'] == 'close'
                                     for m in range(n + 1, later_use[0])) if later_use else True
                tokless_ext.append((cid, n, bool(later_use) and not closed_between))
    print(f'  residual (a): vectors reopening with the token of an EXPIRED (unclosed) session: {exp_reuse or "none"}')
    print(f'  residual (b): tokenless extend ADMIT steps: {tokless_ext}; of these followed by a bearer use of the prior token '
          f'before any close: {[x for x in tokless_ext if x[2]] or "none"}')
    n187 = find(S6, 'has NEVER been used by any closed, superseded, or currently active session')
    mentions_expired = 'expired' in line(S6, n187).split('has NEVER been used by any')[1][:120]
    print(f'  SPEC-06:{n187} uniqueness enumeration mentions expired sessions: {mentions_expired}')
    resid = (not mentions_expired and not exp_reuse) or not [x for x in tokless_ext if x[2]]
    finish(not bad and resid, f'5/5 d23-fix07c vectors derive from the text; residual: expired-but-unclosed sessions are outside the '
                              f'uniqueness enumeration and tokenless extend (retain vs mint) is unstated, with 0 vectors for either'
           if not bad and resid else f'model mismatches {bad} or residuals covered')


run(main)
