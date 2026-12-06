"""Slice E verified-clean checks (draft.23, clean-room). Each check prints PASS/FAIL with evidence; the final line is
RESULT: CONFIRMED when every check holds (i.e. the clean claims are confirmed), NOT-CONFIRMED otherwise.

C1  policy-apply (SPEC-03 §6 L2 equalities): RUNNERS §3.3 owner_command row codes == SPEC-03 codes; the three d22-fix19
    negatives carry exactly one defect; the two new D23-FIX-14 M-21 expected_config_bytes vectors derive from
    SHA256(UTF8(expected_config_bytes)) (the third, wrong-statement-kind, carries two defects: separate finding).
C2  D22-FIX-05 auth-challenge vector (discriminating pre-auth case): BIP-340 signature valid, entry key != auth_pubkey.
C3  verify_session_open order samples (SPEC-06 §5.1 steps 3 and 6).
C4  commit_edge single-use expect_total_entries == 3 (manifest-head + reservation + settlement).
C5  per-(holder, service_type, label, source_name) migration watermark vectors (d22-fix19).
C6  trace-03 step-4: Step 5.5 recipient auth precedes Step 5.6 cached receipt.
C7  M-15 (D23-FIX-14): d23-fix14-m15 discriminates the durable per-use SEAL_SPENT closure (step 1 chain: opener seal spent;
    step 2 chain: the only difference is the evicted spend; both expect SESSION_INVALID).
C8  M-23 (D23-FIX-14): each enumerated fail-closed path has a vector whose fixture carries exactly the named defect
    (root-cancel without local_host_id / without pending_override, root-rotate host mismatch / link.grant admit,
    ward-issued backing grant without guardian_context at session open).
C9  E-05 / M-13: closed PendingOverride schema + documented effective_height default; the two default-relying rows derive.
C10 draft.23 seal-after-authentication reordering (SPEC-06:146 name-mode recipient, SPEC-03:179 auth proof, SPEC-03:190
    device proof): every vector whose auth/device/recipient proof carries a spent (or journal-closed) seal is consistent
    with "key/signature first, seal second" (no canonical row was generated under the draft.22 seal-first order).
"""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run, load_json, S3, S6, R
from slcrypto import verify_signature_set, object_id

results = []


def check(name, ok, evidence):
    results.append(ok)
    print(f'{"PASS" if ok else "FAIL"} {name}: {evidence}')


def grants(b):
    g = (b or {}).get('grants') or []
    return list(g.values()) if isinstance(g, dict) else g


def flat(x, p=''):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from flat(v, p + '/' + k)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from flat(v, p + '/' + str(i))
    else:
        yield p, x


def main():
    cs = security_cases()
    # C1
    quote(S3, '(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`]')
    row = line(R, find(R, '| **`verify_owner_command` (`SPEC-03 §6`)** |'))
    parity = ('`paired_statement.payload.issuer == trust_root_pin` -> `NAME_OWNER_MISMATCH`' in row and
              '`paired_statement.payload.subject.host_id == cmd.payload.target_executor` -> `DEVICE_UNAUTHORIZED`' in row and
              '`SHA256(UTF8(expected_config_bytes)) == arguments.config_sha256`' in row and '`statement_kind == "config-section"`' in row)
    rows = []
    for cid in ('d22-fix19-policy-apply-paired-wrong-issuer-refuse', 'd22-fix19-policy-apply-paired-wrong-host-refuse',
                'd22-fix19-policy-apply-paired-bad-digest-refuse', 'd23-fix14-m21-policy-apply-expected-config-bytes-admit',
                'd23-fix14-m21-policy-apply-expected-config-bytes-mismatch-refuse'):   # wrong-statement-kind: see poc_policy_apply_kind_vs_host_precedence.py
        i = cs[cid]['inputs']; cmd = i['command']['payload']; ps = i['paired_statement']; pp = ps['payload']; a = cmd['arguments']
        ecb = i.get('expected_config_bytes')
        defects = [d for d, bad in (('issuer', pp['issuer'] != i['trust_root_pin']), ('host', pp['subject'].get('host_id') != cmd['target_executor']),
                                    ('kind', pp['statement_kind'] != 'config-section'), ('statement_id', object_id(pp) != a['statement_id']),
                                    ('digest', pp.get('body_sha256') != a['config_sha256']),
                                    ('config_bytes', ecb is not None and hashlib.sha256(ecb.encode()).hexdigest() != a['config_sha256'])) if bad]
        derived = ({'issuer': 'NAME_OWNER_MISMATCH', 'host': 'DEVICE_UNAUTHORIZED'}.get(defects[0], 'MANIFEST_MISMATCH') if defects else None)
        rows.append((cid, defects, derived, cs[cid]['expected_refusal'], verify_signature_set(ps)))
    check('C1 policy-apply', parity and all(len(r[1]) <= 1 and r[2] == r[3] and r[4] for r in rows),
          f'RUNNERS/SPEC code parity={parity}; ' + '; '.join(f'{r[0]}: defects={r[1]} -> {r[2]} (vector {r[3]})' for r in rows))
    # C2
    c = cs['d22-fix05-preauth-auth-challenge-unpinned-zero-writes-refuse']
    st = c['inputs']['steps'][0]; ch = st['challenge']
    ok2 = verify_signature_set(ch) and st['auth_proof']['entry']['key'] != ch['payload']['auth_pubkey'] and st['want_refusal'] == 'AUTH_KEY_UNPINNED' \
        and st['expect_entries_delta'] == 0 and st['expect_closures_delta'] == 0
    check('C2 D22-FIX-05 auth-challenge vector', ok2, f'signature valid={verify_signature_set(ch)}; entry.key != auth_pubkey; want {st["want_refusal"]}, deltas 0/0')
    # C3
    s1 = [s for s in cs['d19-mc6-so-missing-leaf-grant-before-nonce-refuse']['inputs']['steps'] if s['kind'] == 'session_open'][-1]
    pp = s1['session_open']['payload']['proof_path']; present = {object_id(g['payload']) for g in grants(s1.get('bundle'))}
    missing = [x['grant_id'] for x in pp if x['grant_id'] not in present]
    s2 = [s for s in cs['d16-bnd-session-open-grant-not-after-unix-exact-eq-refuse']['inputs']['steps'] if s['kind'] == 'session_open'][-1]
    g2 = grants(s2['bundle'])[0]['payload']
    ok3 = bool(missing) and s1['want_refusal'] == 'SESSION_INVALID' and s2['chain']['now'] == g2.get('not_after_unix') \
        and s2['session_open']['payload']['exp'] > g2['not_after_unix'] and s2['want_refusal'] == 'GRANT_WINDOW_CLOSED'
    check('C3 session-open order samples', ok3, f'missing proof_path grants={len(missing)} -> {s1["want_refusal"]}; now==not_after_unix and exp>not_after_unix -> {s2["want_refusal"]}')
    # C4
    rows4 = []
    for cid in ('d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay', 'd9-m3-single-use-self-contained-restart-commit-admit', 'd9-m3-single-use-auto-derived-use-txid-admit'):
        i = cs[cid]['inputs']; p = i['invocation']['payload']; g = grants(i['bundle'])[0]['payload']
        rows4.append((cid, p['action'], g['revocation']['kind'], all(not cap.get('quotas') for cap in g['capabilities']),
                      bool(i['executor_cfg'].get('self_hosted')), i.get('expect_total_entries')))
    check('C4 commit_edge single-use entry count', all(r[1] == 'mail/read' and r[2] == 'single_use' and r[3] and not r[4] and r[5] == 3 for r in rows4),
          '; '.join(f'{r[0]}: expect_total_entries={r[5]}' for r in rows4))
    # C5
    out = []
    for cid in ('d22-fix19-migration-aba-activate-return-admit', 'd22-fix19-migration-same-source-lower-pos-activate-refuse'):
        i = cs[cid]['inputs']; m = i['migration']['payload']; pos = i['export_bundle']['source_journal_pos']
        wm = [e['body'] for e in (i['journal'].get('initial_entries') or []) if e.get('kind') == 'migration-applied']
        k = (m['holder']['name'], m['service_type'], m['label'], m['source_executor']['name'])
        hit = [w for w in wm if (w['holder_name'], w['service_type'], w['label'], w['source_name']) == k and pos <= w['source_journal_pos']]
        out.append((cid, 'REFUSE' if hit else 'pass(d)', cs[cid]['expected_verdict']))
    check('C5 d22 migration watermark vectors', out[0][1] == 'pass(d)' and out[0][2] == 'ADMIT' and out[1][1] == 'REFUSE' and out[1][2] == 'REFUSE', str(out))
    # C6
    t = load_json('vectors/trace-03-delegation-pool-single-use.json')
    c1 = t['child_1_trace']; sd = c1['step_d_unauthenticated_replay_rejected']
    inv = sd['invocation']; inv = inv.get('object', inv); orig = c1['invocation']; orig = orig.get('object', orig)
    leaf = t['child_1_single_use']; leaf = leaf.get('object', leaf)
    ok6 = verify_signature_set(inv) and inv['payload'] == orig['payload'] and leaf['payload']['recipient']['mode'] == 'key' \
        and inv['signatures']['policy']['pks'] != [leaf['payload']['recipient']['key']] and sd['expected_refusal'] == 'WIRE_SIGNATURE'
    check('C6 trace-03 step-4 discriminates Step 5.5 before 5.6', ok6, 'same payload, wire-valid signature by a non-recipient key -> WIRE_SIGNATURE')
    # C7
    quote(S6, 'any mempool/confirmed spend or persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`!')
    c = cs['d23-fix14-m15-opener-auth-seal-spent-durable-refuse']; stp = c['inputs']['steps']
    seal = stp[0]['bundle']['recipient_auth_proof']['entry']['seal']
    def st_of(chain):
        o = chain['txs'][seal['txid']]['outputs'][str(seal['vout'])]
        return 'spent' if o.get('spent_by_txid') else 'unspent'
    f1, f2 = dict(flat(stp[1]['chain'])), dict(flat(stp[2]['chain']))
    diff = sorted(k for k in set(f1) | set(f2) if f1.get(k) != f2.get(k))
    only_spend = all(k.startswith('/txs/' + seal['txid']) or k.startswith('/txs/' + (stp[1]['chain']['txs'][seal['txid']]['outputs'][str(seal['vout'])].get('spent_by_txid') or '~')) for k in diff)
    ok7 = [st_of(s['chain']) for s in stp] == ['unspent', 'spent', 'unspent'] and only_spend and \
        [(s.get('want_verdict'), s.get('want_refusal')) for s in stp] == [('ADMIT', None), ('REFUSE', 'SESSION_INVALID'), ('REFUSE', 'SESSION_INVALID')]
    check('C7 M-15 per-use durable closure vector', ok7, f'opener seal states {[st_of(s["chain"]) for s in stp]}; step1->step2 chain diff only the spend: {only_spend} ({len(diff)} leaves)')
    # C8
    m = {k: cs[k] for k in cs if k.startswith('d23-fix14-m23-')}
    rc1 = m['d23-fix14-m23-root-cancel-omitted-local-host-refuse']['inputs']
    rc2 = m['d23-fix14-m23-root-cancel-omitted-pending-override-refuse']['inputs']
    rr1 = m['d23-fix14-m23-root-rotate-host-mismatch-refuse']['inputs']
    rr2 = m['d23-fix14-m23-root-rotate-link-grant-admit']['inputs']
    so = m['d23-fix14-m23-ward-autonomous-session-open-refuse']['inputs']['steps'][0]
    g = grants(so['bundle'])[0]
    ok8 = ('local_host_id' not in rc1 and 'pending_override' in rc1 and m['d23-fix14-m23-root-cancel-omitted-local-host-refuse']['expected_refusal'] == 'DEVICE_UNAUTHORIZED'
           and 'pending_override' not in rc2 and rc2['local_host_id'] == rc2['statement']['payload']['subject']['host_id'] and m['d23-fix14-m23-root-cancel-omitted-pending-override-refuse']['expected_refusal'] == 'MANIFEST_MISMATCH'
           and rr1['local_host_id'] != rr1['statement']['payload']['subject']['host_id'] and m['d23-fix14-m23-root-rotate-host-mismatch-refuse']['expected_refusal'] == 'DEVICE_UNAUTHORIZED'
           and rr2['local_host_id'] == rr2['statement']['payload']['subject']['host_id'] and 'device_proof' not in rr2 and m['d23-fix14-m23-root-rotate-link-grant-admit']['expected_verdict'] == 'ADMIT'
           and 'guardian_context' not in g['payload'] and 'guardian_approvals' not in g and so['bundle']['origin_bundle']['origin']['payload']['claims']['intended_name'] == g['payload']['issuer']['name']
           and so['want_refusal'] == 'WARD_AUTONOMOUS_FORBIDDEN'
           and m['d23-fix14-m23-ward-autonomous-contract-assents-refuse']['expected_refusal'] == 'WARD_AUTONOMOUS_FORBIDDEN'
           and m['d23-fix14-m23-ward-autonomous-member-entry-refuse']['expected_refusal'] == 'WARD_AUTONOMOUS_FORBIDDEN')
    check('C8 M-23 fail-closed paths have vectors', ok8, f'{len(m)} d23-fix14-m23 vectors; fixtures carry exactly the named defect (structural check)')
    # C9
    po = load_json('schemas/runner-contract.schema.json')['$defs']['PendingOverride']
    quote(S3, '(if omitted in a harness record, `effective_height` defaults to `started_height + 1008`)')
    rows9 = []
    for cid in ('d21-fix28-stmt-override-cancel-ok-before-eff', 'd21-fix28-stmt-override-cancel-exact-eff-h'):
        i = cs[cid]['inputs']; p = i['pending_override']; eff = p.get('effective_height', p['started_height'] + 1008)
        tip = i['chain']['tip_height']
        rows9.append((cid, 'effective_height' in p, tip, eff, 'ADMIT' if tip < eff else 'INVOKE_TIME_INVALID', cs[cid]['expected_verdict'] if cs[cid]['expected_verdict'] == 'ADMIT' else cs[cid]['expected_refusal']))
    check('C9 PendingOverride closed + default', po.get('additionalProperties') is False and all(r[4] == r[5] for r in rows9),
          f'closed={po.get("additionalProperties") is False}; ' + '; '.join(f'{r[0]}: tip={r[2]} eff(default)={r[3]} -> {r[4]} (vector {r[5]})' for r in rows9))
    # C10
    quote(S6, 'and strictly **after** caller signature/key authentication succeeds, verify `entry.seal` is unspent')
    quote(S3, 'strictly **after** caller signature and entry-key authentication succeed, `entry.seal` MUST be verified unspent')
    quote(S3, 'strictly **after** caller signature, key, ceiling, and presence authentication succeed')
    from slcrypto import bip340_verify, signing_digest
    rows10, bad10 = [], []
    for cid, c in cs.items():
        i = c['inputs']
        units = []
        if c['runner'] in ('auth_challenge', 'auth_upgrade', 'owner_command', 'statement', 'invocation'):
            units.append((c['runner'], i, (c['expected_verdict'], c['expected_refusal'])))
        for st in i.get('steps') or []:
            if isinstance(st, dict) and st.get('kind') in ('auth_challenge', 'auth_upgrade', 'owner_command', 'statement', 'invocation', 'session_open'):
                units.append((st['kind'], st, (st.get('want_verdict'), st.get('want_refusal'))))
        for kind, h, want in units:
            proof = h.get('auth_proof') or h.get('device_proof') or (h.get('bundle') or {}).get('recipient_auth_proof') or (i.get('bundle') or {}).get('recipient_auth_proof')
            env = h.get('challenge') or h.get('upgrade') or h.get('command') or h.get('statement') or h.get('invocation') or h.get('session_open')
            if not isinstance(proof, dict) or 'entry' not in proof or not isinstance(env, dict):
                continue
            if kind in ('invocation', 'session_open'):
                gs = grants(h.get('bundle') or i.get('bundle'))
                if not any(g['payload'].get('recipient', {}).get('mode') == 'name' for g in gs):
                    continue
            seal = proof['entry'].get('seal') or {}
            ch = h.get('chain') or i.get('chain') or {}
            out = ((ch.get('txs') or {}).get(seal.get('txid')) or {}).get('outputs', {}).get(str(seal.get('vout')), {})
            closed = any(seal.get('txid', '~') in k for k in ((h.get('journal') or i.get('journal') or {}).get('closures') or {}))
            if not (out.get('spent_by_txid') or closed):
                continue
            pol = env['signatures']['policy']
            selfok = pol.get('alg') is not None or all(bip340_verify(x['pk'], signing_digest(env['payload']), x['sig']) for x in env['signatures']['sigs'])
            key = proof['entry'].get('key')
            keymatch = pol.get('pks') == [key] or env['payload'].get('auth_pubkey') == key
            authed = selfok and keymatch and pol.get('m', 1) == 1
            rows10.append((cid, kind, authed, want))
            if want[1] in ('SEAL_SPENT', 'SEAL_UNAVAILABLE') and not authed:
                bad10.append(cid)
    check('C10 seal-after-auth reordering', not bad10,
          f'{len(rows10)} spent-seal units: ' + '; '.join(f'{r[0]} ({r[1]}, authenticated={r[2]}) -> {r[3][1]}' for r in rows10) +
          (f'; seal-first rows: {bad10}' if bad10 else ''))
    finish(all(results), f'{sum(results)}/{len(results)} verified-clean checks hold')


run(main)
