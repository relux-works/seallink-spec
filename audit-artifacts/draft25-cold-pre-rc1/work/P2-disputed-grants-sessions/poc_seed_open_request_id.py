#!/usr/bin/env python3
"""P2-03: S3:883 `d25m-l-bearer-extra-count-other-max0-admit` — seeded session-state op=open with request_id != session_id.

Usage: python -P -s poc_seed_open_request_id.py [<checkout>]

1. Published row through the reference (ADMIT) + shows the seed violates SPEC-06:183 (request_id and session_id are BOTH
   object_id(open.payload), hence equal, for every op="open" entry a conforming executor can persist).
2. Go peer's single-field correction (seed request_id := session_id) through the reference: still ADMIT.
3. "Strict replay" variant (FencedJournal.append refuses op=open with request_id != session_id, as Go does): published
   row -> REFUSE (reproduces Go), corrected row -> ADMIT.
4. Every canonical row seeding/appending an op=open session-state entry with request_id != session_id, under the strict
   variant: which rows flip and which keep passing only because the strict refusal code happens to equal the expected code.
5. Security probe: a forged seed with request_id == session_id == arbitrary (bound to no open payload) also ADMITs under
   BOTH readings -> the equality is not an authentication property; the journal is trusted, witness-anchored storage.
"""
import copy, json, os, re, sys
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
sys.path.insert(0, os.path.join(C, 'tools'))
try:
    import build_security_suite as b
    import seallink_ref as sl
    import seallink_verifier as sv
except Exception as e:
    print('RESULT: ERROR import', e); sys.exit(2)
SH = {'S1': 'security-conformance-01-wire-identity-origin.json', 'S2': 'security-conformance-02-logs-contracts-spv.json', 'S3': 'security-conformance-03-grants-sessions-modules.json'}
CID = 'd25m-l-bearer-extra-count-other-max0-admit'
ORIG_APPEND = sv.FencedJournal.append
FIRED = []

def strict_append(self, kind, body, **kw):
    if kind == 'session-state' and isinstance(body, dict) and body.get('op') == 'open' and body.get('request_id') != body.get('session_id'):
        FIRED.append(body.get('session_id'))
        raise ValueError('SESSION_INVALID')  # Go peer's code; SPEC-06:216 would say JOURNAL_LOST for a replayed entry
    return ORIG_APPEND(self, kind, body, **kw)

def run(case, strict=False):
    sv.FencedJournal.append = strict_append if strict else ORIG_APPEND
    try:
        return b.execute_security_case(case)
    except (ValueError, RuntimeError) as e:  # seed-load exception escaping the runner (Go: refusal during seed replay)
        return ('REFUSE', str(e))
    finally:
        sv.FencedJournal.append = ORIG_APPEND

def load_rows():
    out = {}
    for tag, f in SH.items():
        lines = {}
        p = os.path.join(C, 'vectors', f)
        for i, ln in enumerate(open(p), 1):
            mm = re.search(r'"id":\s*"([^"]+)"', ln)
            if mm and mm.group(1) not in lines: lines[mm.group(1)] = i
        for c in json.load(open(p))['cases']:
            out[c['id']] = (f'{tag}:{lines.get(c["id"])}', c)
    return out

def open_entries(inp):
    ents = []
    j = inp.get('journal') if isinstance(inp.get('journal'), dict) else {}
    for src in (j.get('initial_entries') or [], inp.get('initial_entries') or [], inp.get('entries') or []):
        for e in src:
            if e.get('kind') == 'session-state' and e['body'].get('op') == 'open': ents.append(e['body'])
    if inp.get('append_kind') == 'session-state' and inp.get('append_body', {}).get('op') == 'open': ents.append(inp['append_body'])
    return ents

def main():
    rows = load_rows()
    tag, pub = rows[CID]
    seed = pub['inputs']['journal']['initial_entries'][0]
    print(f'[1] published {tag} {CID} module={pub["module"]} runner={pub["runner"]} expected={pub["expected_verdict"]}/{pub["expected_refusal"]}')
    print(f'    seed entry kind={seed["kind"]} op={seed["body"]["op"]} request_id={seed["body"]["request_id"]} session_id={seed["body"]["session_id"]}')
    r0, s0 = run(pub), run(pub, strict=True)
    print(f'    reference -> {r0}; strict-replay (Go reading) -> {s0}')
    fix = copy.deepcopy(pub)
    fix['inputs']['journal']['initial_entries'][0]['body']['request_id'] = seed['body']['session_id']
    r1, s1 = run(fix), run(fix, strict=True)
    print(f'[2] Go single-field correction (request_id := session_id): reference -> {r1}; strict-replay -> {s1}')
    print('[3] canonical rows with an op=open session-state seed/append whose request_id != session_id, under strict replay:')
    tab = []
    for cid, (t, c) in rows.items():
        oe = open_entries(c['inputs'])
        if not oe or all(e.get('request_id') == e.get('session_id') for e in oe):
            continue
        ref = run(c); FIRED.clear(); st = run(c, strict=True); fired = bool(FIRED)
        exp = (c['expected_verdict'], c['expected_refusal'])
        verdict = 'FLIPS (row fails under strict reading)' if st != exp else ('passes by coincidence (strict id check fired first, same code)' if fired else 'unchanged')
        tab.append((t, cid, c['module'], c['runner'], exp, ref, st, verdict))
    for x in sorted(tab): print('    ', x)
    n_flip = sum(1 for x in tab if x[-1].startswith('FLIPS')); n_luck = sum(1 for x in tab if x[-1].startswith('passes by'))
    print(f'    rows: {len(tab)}; flip: {n_flip}; pass by coincidence: {n_luck}')
    # 5. forged seed: ids equal but bound to no open payload
    forged = copy.deepcopy(pub)
    fake = sl.sha256(b'p2-forged-session-not-object_id-of-any-open').hex()
    forged['inputs']['journal']['initial_entries'][0]['body']['request_id'] = fake
    forged['inputs']['journal']['initial_entries'][0]['body']['session_id'] = fake
    r2, s2 = run(forged), run(forged, strict=True)
    print(f'[4] forged seed request_id == session_id == {fake[:16]}.. (object_id of no open payload): reference -> {r2}; strict-replay -> {s2}')
    ok = (r0 == ('ADMIT', None) and s0[0] == 'REFUSE' and r1 == ('ADMIT', None) and s1 == ('ADMIT', None) and n_flip == 1
          and r2 == ('ADMIT', None) and s2 == ('ADMIT', None) and seed['body']['request_id'] != seed['body']['session_id'])
    if ok:
        print(f'RESULT: CONFIRMED S3:883 seed is unreachable (request_id != session_id, SPEC-06:183) and the reference never checks it; '
              f'strict reading flips only S3:883 while {n_luck} other rows with the same defect pass by coincident code; equality binds nothing (no security impact)')
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED'); sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        import traceback; traceback.print_exc(); print('RESULT: ERROR', e); sys.exit(2)
