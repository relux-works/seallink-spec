"""Slice E verified-clean checks (draft.22). Each check prints PASS/FAIL with evidence; final line RESULT: CONFIRMED when every
check holds (i.e. the clean claims are confirmed), NOT-CONFIRMED otherwise.

C1  policy-apply (SPEC-03 §6 L2 equalities, Task 4): RUNNERS §3.3 owner_command row codes == SPEC-03 codes; the three
    d22-fix19 negatives each carry exactly one defect (valid signatures, bound statement_id) -> derivable first refusal.
C2  D22-FIX-05 auth-challenge vector: challenge BIP-340 signature valid, AuthEntryProof entry key != auth_pubkey (entry mismatch
    -> AUTH_KEY_UNPINNED is listed before the seal check in SPEC-03 §5(2) and RUNNERS §3.3) -> 0 writes derivable.
C3  verify_session_open order samples (SPEC-06 §5.1): missing depth-2 leaf grant -> SESSION_INVALID before nonce replay (step 3);
    now == grant.not_after_unix -> GRANT_WINDOW_CLOSED (step 6 §4) before (a) exp <= not_after_unix (SESSION_INVALID).
C4  commit_edge single-use expect_total_entries == 3: quota-free single-use mail/read on a non-self-hosted mail executor ->
    holder manifest provider binding (SPEC-06 §1.3) records one manifest-head (SPEC-03 §3.2) + 1 reservation + 1 settlement
    (SPEC-06 §2.2(3), SPEC-02 §6.2 "ONE settlement") = 3.
C5  draft.22 migration vectors d22-fix19-migration-aba-activate-return-admit / -same-source-lower-pos-activate-refuse follow the
    per-(holder, service_type, label, source_name) watermark.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run
from slcrypto import verify_signature_set, object_id

S3 = 'spec/SPEC-03-identity-and-custody.md'; S6 = 'spec/SPEC-06-grants-and-delegation.md'; R = 'vectors/RUNNERS.md'
results = []


def check(name, ok, evidence):
    results.append(ok)
    print(f'{"PASS" if ok else "FAIL"} {name}: {evidence}')


def grants(b):
    g = (b or {}).get('grants') or []
    return list(g.values()) if isinstance(g, dict) else g


def main():
    cs = security_cases()
    # C1
    quote(S3, '(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`]')
    row = line(R, find(R, '| **`verify_owner_command` (`SPEC-03 §6`)** |'))
    parity = ('`paired_statement.payload.issuer == trust_root_pin` -> `NAME_OWNER_MISMATCH`' in row and
              '`paired_statement.payload.subject.host_id == cmd.payload.target_executor` -> `DEVICE_UNAUTHORIZED`' in row and
              '`paired_statement.payload.body_sha256 == arguments.config_sha256`' in row)
    rows = []
    for cid in ('d22-fix19-policy-apply-paired-wrong-issuer-refuse', 'd22-fix19-policy-apply-paired-wrong-host-refuse', 'd22-fix19-policy-apply-paired-bad-digest-refuse'):
        i = cs[cid]['inputs']; cmd = i['command']['payload']; ps = i['paired_statement']; pp = ps['payload']; a = cmd['arguments']
        defects = [d for d, bad in (('issuer', pp['issuer'] != i['trust_root_pin']), ('host', pp['subject']['host_id'] != cmd['target_executor']),
                                    ('kind', pp['statement_kind'] != 'config-section'), ('statement_id', object_id(pp) != a['statement_id']),
                                    ('digest', pp.get('body_sha256') != a['config_sha256'])) if bad]
        derived = {'issuer': 'NAME_OWNER_MISMATCH', 'host': 'DEVICE_UNAUTHORIZED'}.get(defects[0], 'MANIFEST_MISMATCH') if defects else None
        sigs = verify_signature_set(i['command']) and verify_signature_set(ps)
        rows.append((cid, defects, derived, cs[cid]['expected_refusal'], sigs))
    check('C1 policy-apply', parity and all(len(r[1]) == 1 and r[2] == r[3] and r[4] for r in rows),
          f'RUNNERS/SPEC code parity={parity}; ' + '; '.join(f'{r[0]}: defects={r[1]} -> {r[2]} (vector {r[3]}, sigs ok={r[4]})' for r in rows))
    # C2
    c = cs['d22-fix05-preauth-auth-challenge-unpinned-zero-writes-refuse']
    st = c['inputs']['steps'][0]
    ch = st['challenge']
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
    check('C3 session-open order samples', ok3, f'missing proof_path grants={len(missing)} -> {s1["want_refusal"]}; now==not_after_unix={s2["chain"]["now"]} and exp>{g2.get("not_after_unix")} -> {s2["want_refusal"]}')
    # C4
    rows4 = []
    for cid in ('d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay', 'd9-m3-single-use-self-contained-restart-commit-admit', 'd9-m3-single-use-auto-derived-use-txid-admit'):
        i = cs[cid]['inputs']; p = i['invocation']['payload']; g = grants(i['bundle'])[0]['payload']
        quota_free = all(not cap.get('quotas') for cap in g['capabilities'])
        rows4.append((cid, p['action'], p['target'], g['revocation']['kind'], quota_free, bool(i['executor_cfg'].get('self_hosted')), i.get('expect_total_entries')))
    ok4 = all(r[1] == 'mail/read' and r[2].startswith('mailbox:') and r[3] == 'single_use' and r[4] and not r[5] and r[6] == 3 for r in rows4)
    check('C4 commit_edge single-use entry count', ok4, '; '.join(f'{r[0]}: {r[1]} {r[2]} {r[3]} quota-free={r[4]} self_hosted={r[5]} expect_total_entries={r[6]}' for r in rows4))
    # C5
    out = []
    for cid in ('d22-fix19-migration-aba-activate-return-admit', 'd22-fix19-migration-same-source-lower-pos-activate-refuse'):
        i = cs[cid]['inputs']; m = i['migration']['payload']; pos = i['export_bundle']['source_journal_pos']
        wm = [e['body'] for e in (i['journal'].get('initial_entries') or []) if e.get('kind') == 'migration-applied']
        k = (m['holder']['name'], m['service_type'], m['label'], m['source_executor']['name'])
        hit = [w for w in wm if (w['holder_name'], w['service_type'], w['label'], w['source_name']) == k and pos <= w['source_journal_pos']]
        out.append((cid, k[3], pos, [(w['source_name'], w['source_journal_pos']) for w in wm], 'REFUSE' if hit else 'pass(d)', cs[cid]['expected_verdict']))
    check('C5 d22 migration watermark vectors', out[0][4] == 'pass(d)' and out[0][5] == 'ADMIT' and out[1][4] == 'REFUSE' and out[1][5] == 'REFUSE',
          '; '.join(f'{o[0]}: source={o[1]} pos={o[2]} watermarks={o[3]} -> {o[4]} (vector {o[5]})' for o in out))
    # C6 trace-03 step-4: replay of the SAME payload, self-consistently signed by a different key, against a key-mode recipient
    from ecommon import load_json
    t = load_json('vectors/trace-03-delegation-pool-single-use.json')
    c1 = t['child_1_trace']; sd = c1['step_d_unauthenticated_replay_rejected']
    inv = sd['invocation']; inv = inv.get('object', inv); orig = c1['invocation']; orig = orig.get('object', orig)
    leaf = t['child_1_single_use']; leaf = leaf.get('object', leaf)
    ok6 = verify_signature_set(inv) and inv['payload'] == orig['payload'] and leaf['payload']['recipient']['mode'] == 'key' \
        and inv['signatures']['policy']['pks'] != [leaf['payload']['recipient']['key']] and sd['expected_refusal'] == 'WIRE_SIGNATURE'
    check('C6 trace-03 step-4 discriminates Step 5.5 before 5.6', ok6,
          'same payload (same invocation_id, cached receipt exists), wire-valid signature by a non-recipient key -> Step 5.5 WIRE_SIGNATURE precedes Step 5.6 cached-receipt ADMIT')
    finish(all(results), f'{sum(results)}/{len(results)} verified-clean checks hold')


run(main)
