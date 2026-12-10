#!/usr/bin/env python3
"""P2-04: S1:1002 + S3:833-836 — case.module = "core" but the seeded/appended `session-state` journal entries need `bearer-sessions`.

Usage: python -P -s poc_core_tag_session_seed.py [<checkout>]

1. Published rows through the reference (all match expected) and the reference's module selection for them
   (build_security_suite.execute_security_case: module "core" -> Tier1Verifier(enabled_modules=None) -> {"core"}).
2. The reference's OWN SPEC-01 §7 Step 7b gate (Tier1Verifier.verify_wire_bytes) applied to each seeded entry:
   ACTION_UNSUPPORTED under the case's modules, OK with bearer-sessions.
3. Text-faithful runner (RUNNERS.md:94 module selection + SPEC-06:216 "every replayed entry is wire-validated ...
   failure -> JOURNAL_LOST" + SPEC-01:215 Step 7b): published rows -> REFUSE/JOURNAL_LOST (= Rust peer).
   Rust's single-field correction (module := "bearer-sessions"): reference unchanged, text-faithful runner = expected.
4. Reference self-inconsistency: its `journal_entry_wire` runner DOES gate the same session-state body under core-only.
5. Sweep of all 3 shards + refusal-coverage-matrix: every row whose effective modules lack a module required by a
   gated construct in its inputs (seeds, journal entries, live appends, wire objects), and the text-faithful outcome.
"""
import copy, json, os, re, sys
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
sys.path.insert(0, os.path.join(C, 'tools'))
try:
    import build_security_suite as b
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv
except Exception as e:
    print('RESULT: ERROR import', e); sys.exit(2)
FILES = [('S1', 'security-conformance-01-wire-identity-origin.json'), ('S2', 'security-conformance-02-logs-contracts-spv.json'), ('S3', 'security-conformance-03-grants-sessions-modules.json')]
TARGETS = ['d20-fix22-own-host-session-terminate-admit', 'd25m-g-j-ss-dup-open-refuse', 'd25m-g-j-ss-open-reused-tok-refuse', 'd25m-g-j-ss-extend-closed-refuse', 'd25m-g-j-ss-extend-reused-tok-refuse']
OPT = {'bearer-sessions', 'service-migration', 'federated-screening', 'artifact-notarization', 'webauthn-fido2'}
GEN = b.GENESIS_MAIN

def eff_mods(case):  # RUNNERS.md §2.1 rules 1-3
    inp = case['inputs']
    if 'enabled_modules' in inp: return sorted(inp['enabled_modules'])
    return ['core', case['module']] if case.get('module') in OPT else ['core']

def seed_lists(inp):
    j = inp.get('journal') if isinstance(inp.get('journal'), dict) else None
    if j and j.get('initial_entries'): return j, j['initial_entries']
    if inp.get('initial_entries'): return inp, inp['initial_entries']
    if inp.get('entries'): return inp, inp['entries']
    return None, []

def full_entries(holder, ents):
    jid = holder.get('journal_id')
    cs = holder.get('chain_scope') or [holder.get('network') or 'main', holder.get('genesis') or GEN]
    out, prev = [], sl.journal_commit_init(jid, cs[0], cs[1])
    for n, e in enumerate(ents, 1):
        full = e if e.get('type') == 'seallink-journal-entry/1' else {'body': e['body'], 'journal_id': jid, 'kind': e['kind'], 'pos': n, 'prev_commitment': prev, 'type': 'seallink-journal-entry/1'}
        out.append(full); prev = sl.journal_commit_step(prev, full)
    return out, prev

def text_faithful(case, run_fn):
    """Seed entries are persisted state replayed at startup: wire-validate each (SPEC-01 §7 incl. Step 7b) -> JOURNAL_LOST on failure."""
    inp = case['inputs']
    v = sv.Tier1Verifier(enabled_modules=eff_mods(case))
    holder, ents = seed_lists(inp)
    if ents:
        fulls, _ = full_entries(holder, ents)
        for fe in fulls:
            ok, code = v.verify_wire_bytes(sl.jcs_encode(fe), max_bytes_override=65536)
            if not ok:
                return ('REFUSE', 'JOURNAL_LOST'), f'seed pos {fe["pos"]} kind={fe["kind"]}: {code}'
    if inp.get('append_kind') and isinstance(inp.get('append_body'), dict) and case['runner'] == 'journal_cas_fence':
        fe = {'body': inp['append_body'], 'journal_id': inp['journal_id'], 'kind': inp['append_kind'], 'pos': len(ents) + 1, 'prev_commitment': '00' * 32, 'type': 'seallink-journal-entry/1'}
        ok, code = v.verify_wire_bytes(sl.jcs_encode(fe), max_bytes_override=65536)
        if not ok and code == 'ACTION_UNSUPPORTED':
            return ('REFUSE', code), f'live append kind={inp["append_kind"]}: {code}'
    return run_fn(case), None

def entry_mod(kind, body):
    if kind in ('session-state', 'session-use') or (kind == 'nonce' and isinstance(body, dict) and body.get('scope') == 'session-open'): return 'bearer-sessions'
    if kind == 'migration-applied': return 'service-migration'
    return None

def needs(inp, runner):
    out = set()
    def walk(o):
        if isinstance(o, dict):
            p = o['payload'] if isinstance(o.get('payload'), dict) else o
            t = p.get('type')
            if isinstance(t, str):
                if t in sv.Tier1Verifier._TYPE_REQUIRED_MODULE: out.add(sv.Tier1Verifier._TYPE_REQUIRED_MODULE[t])
                if t == 'seallink-owner-command/1' and p.get('command') == 'approve-pii-disclosure': out.add('federated-screening')
                if t == 'seallink-statement/1' and p.get('statement_kind') in ('migration-accept', 'migration-fence'): out.add('service-migration')
                if t == 'seallink-assent/1' and p.get('target_type') == 'seallink-migration/1': out.add('service-migration')
                if t == 'seallink-cert-entry/1' and o.get('statement_kind') in ('migration-accept', 'migration-fence'): out.add('service-migration')
            if 'kind' in o and isinstance(o.get('body'), dict):
                m = entry_mod(o['kind'], o['body']);  m and out.add(m)
            for k, vv in o.items():
                if k == 'sessions' and isinstance(vv, dict) and vv: out.add('bearer-sessions')
                if k == 'migrations_applied' and vv: out.add('service-migration')
                walk(vv)
        elif isinstance(o, list):
            for vv in o: walk(vv)
    walk(inp)
    if inp.get('append_kind'):
        m = entry_mod(inp['append_kind'], inp.get('append_body'));  m and out.add(m)
    if runner == 'journal_entry_wire':
        m = entry_mod(inp.get('kind'), inp.get('body'));  m and out.add(m)
    if sv._uses_webauthn_fido2(inp): out.add('webauthn-fido2')
    return out

def main():
    allrows = []
    for tag, f in FILES:
        lines = {}
        p = os.path.join(C, 'vectors', f)
        for i, ln in enumerate(open(p), 1):
            mm = re.search(r'"id":\s*"([^"]+)"', ln)
            if mm and mm.group(1) not in lines: lines[mm.group(1)] = i
        for c in json.load(open(p))['cases']:
            allrows.append((f'{tag}:{lines.get(c["id"])}', c['id'], c, b.execute_security_case, (c['expected_verdict'], c['expected_refusal'])))
    for i, c in enumerate(json.load(open(os.path.join(C, 'vectors', 'refusal-coverage-matrix.json')))['cases']):
        allrows.append((f'M#{i}', c['code'], c, lambda cc: ('REFUSE', rm.execute_matrix_case(cc)), ('REFUSE', c['expected_refusal'])))
    byid = {r[1]: r for r in allrows}
    print('[1]+[2]+[3] disputed rows:')
    good = 0
    for cid in TARGETS:
        tag, _, c, fn, exp = byid[cid]
        ref = fn(c)
        holder, ents = seed_lists(c['inputs'])
        fulls, _ = full_entries(holder, ents)
        gate_core = [sv.Tier1Verifier(enabled_modules=eff_mods(c)).verify_wire_bytes(sl.jcs_encode(fe), max_bytes_override=65536) for fe in fulls]
        gate_bs = [sv.Tier1Verifier(enabled_modules=['core', 'bearer-sessions']).verify_wire_bytes(sl.jcs_encode(fe), max_bytes_override=65536) for fe in fulls]
        tf, why = text_faithful(c, fn)
        fix = copy.deepcopy(c); fix['module'] = 'bearer-sessions'
        ref_fix = fn(fix); tf_fix, why_fix = text_faithful(fix, fn)
        print(f'  {tag} {cid}: module={c["module"]} runner={c["runner"]} eff_modules={eff_mods(c)} expected={exp}')
        print(f'      reference={ref}; Step-7b on seed entries under eff_modules={[g[1] if not g[0] else "OK" for g in gate_core]}, with bearer-sessions={[g[1] if not g[0] else "OK" for g in gate_bs]}')
        print(f'      text-faithful runner={tf} ({why})')
        print(f'      Rust fix module:="bearer-sessions": reference={ref_fix}; text-faithful={tf_fix}')
        if ref == exp and tf == ('REFUSE', 'JOURNAL_LOST') and ref_fix == exp and tf_fix == exp: good += 1
    # 4. reference self-inconsistency: journal_entry_wire gates the same body
    body = byid['d25m-g-j-ss-dup-open-refuse'][2]['inputs']['append_body']
    jew = {'id': 'p2-jew', 'runner': 'journal_entry_wire', 'module': 'core', 'inputs': {'journal_id': sl.sha256(b'p2-jew').hex(), 'kind': 'session-state', 'body': body}}
    r_core = b.execute_security_case(jew); jew2 = copy.deepcopy(jew); jew2['module'] = 'bearer-sessions'; r_bs = b.execute_security_case(jew2)
    print(f'[4] reference journal_entry_wire runner on the S3:833 session-state body: module=core -> {r_core}; module=bearer-sessions -> {r_bs}')
    # 5. sweep
    print('[5] sweep (3 shards + matrix): rows whose effective modules lack a module needed by a gated construct in inputs')
    mism = []
    for tag, cid, c, fn, exp in allrows:
        miss = sorted(needs(c['inputs'], c.get('runner')) - set(eff_mods(c)))
        if miss: mism.append((tag, cid, c, fn, exp, miss))
    intended = unintended = 0
    for tag, cid, c, fn, exp, miss in mism:
        tf, why = text_faithful(c, fn)
        kind = 'INTENDED core-only negative' if (exp == ('REFUSE', 'ACTION_UNSUPPORTED') or 'core-only' in cid) else 'UNINTENDED (module tag defect)'
        if kind.startswith('INTENDED'): intended += 1
        else: unintended += 1
        print(f'   {tag:8s} {cid:62s} module={c.get("module"):22s} needs={miss} expected={exp} text-faithful={tf} -> {kind}')
    print(f'   total rows scanned={len(allrows)}; mismatched={len(mism)}; intended core-only negatives={intended}; unintended={unintended}')
    if good == 5 and unintended == 5 and r_core[0] == 'REFUSE' and 'ACTION_UNSUPPORTED' in str(r_core[1]) and r_bs == ('ADMIT', None):
        print('RESULT: CONFIRMED S1:1002 and S3:833-836 are tagged module=core but seed bearer-sessions journal entries; under RUNNERS.md:94 + SPEC-01:215 + SPEC-06:216 '
              'they refuse JOURNAL_LOST (Rust); reference passes only because FencedJournal seed replay is never module-gated; module:=bearer-sessions fixes all 5; no other unintended mismatches')
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED'); sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        import traceback; traceback.print_exc(); print('RESULT: ERROR', e); sys.exit(2)
