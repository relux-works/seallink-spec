"""E3 verified-clean checks: text-only derivations of D21 items that DO reproduce the vector outcome.
Prints PASS/FAIL per check; RESULT: CONFIRMED iff every clean check holds."""
import copy, hashlib, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, ROOT, line, quote, finish, run
import slcrypto as S
import slschema

results = []


def check(name, ok, detail=''):
    results.append(ok)
    print(f'[{"PASS" if ok else "FAIL"}] {name} {detail}')


def main():
    cs = security_cases()
    # C1 D21-FIX-16 single_use + delegate schema ban, isolated
    g = cs['d21-fix16-grant-single-use-with-delegate-wire-member']['inputs']['object']
    g2 = copy.deepcopy(g); del g2['payload']['delegate']
    quote('spec/SPEC-06-grants-and-delegation.md', 45, 'Setting `revocation.kind = "single_use"` on any grant that carries `delegate` is **STRICTLY FORBIDDEN** (`WIRE_MEMBER`, `D21-FIX-16`)')
    quote('spec/SPEC-06-grants-and-delegation.md', 94, 'A grant carrying `delegate` MUST NOT use `revocation.kind = "single_use"` (`WIRE_MEMBER`, `D21-FIX-16`)')
    check('C1 D21-FIX-16 vector isolated (fails Step 8; schema-valid once delegate removed)', bool(slschema.errors('seallink-grant/1', g)) and not slschema.errors('seallink-grant/1', g2))
    # C2 member-entry 8192 cap consistent
    ot = slschema.object_types(ROOT)['seallink-member-entry/1']['max_bytes']
    check('C2 seallink-member-entry/1 cap', ot == 8192 and '`8192` for `seallink-member-entry/1`' in line('spec/SPEC-01-wire-and-crypto.md', 211)
          and '8192' in line('spec/SPEC-01-wire-and-crypto.md', 17), f'(registry={ot}, SPEC-01:17, SPEC-01:211)')
    # C3 .e5 / +e5 -> Step 2c token -> WIRE_NUMBER
    l202 = line('spec/SPEC-01-wire-and-crypto.md', 202)
    ok = '`.e5`' in l202 and '`+e5`' in l202
    for cid in ('d21-fix31-wire-numeric-dot-e5-wire-number', 'd21-fix31-wire-numeric-plus-e5-wire-number'):
        raw = bytes.fromhex(cs[cid]['inputs']['raw_bytes_hex']).decode()
        tok = re.search(r':([0-9+\-.eE]+)\}', raw).group(1)
        json.loads(raw.replace(tok, '0'))  # valid after replacement -> whole-tree precedence -> Step 4c
        ok = ok and cs[cid]['expected_refusal'] == 'WIRE_NUMBER' and any(ch.isdigit() for ch in tok)
    check('C3 .e5/+e5 tokens listed in SPEC-01:202 and vectors expect WIRE_NUMBER', ok)
    # C4 payload.type no-fallback -> WIRE_TYPE
    raw = bytes.fromhex(cs['d21-fix31-wire-missing-payload-type-wire-type']['inputs']['raw_bytes_hex'])
    o = json.loads(raw)
    check('C4 payload.type (SPEC-01:210) vector canonical, root.type present, payload.type absent', S.jcs(o) == raw and 'type' in o and 'type' not in o['payload']
          and 'with NO fallback to root `"type"`' in line('spec/SPEC-01-wire-and-crypto.md', 210))
    # C5 SEAL_SPENT closing vs non-closing consistent across SPEC-02 / SPEC-06 / registry
    reg = {r['code']: r for r in json.load(open(os.path.join(ROOT, 'registry/refusal-codes.json')))['codes']}
    check('C5 SEAL_SPENT non-closing anti-DoS consistent', 'The **sole** non-closing `SEAL_SPENT` case' in line('spec/SPEC-02-ledger-and-names.md', 313)
          and '(except foreign `0x11` anti-DoS)' in line('spec/SPEC-06-grants-and-delegation.md', 164)
          and 'EXCEPT on the anti-DoS' in reg['SEAL_SPENT']['description'] and reg['SEAL_SPENT']['creates_closure'] is True
          and cs['branch-su-seal-wrong-use-txid-or-commit']['expected_refusal'] == 'SEAL_SPENT'
          and cs['d8-g7-05-foreign-0x11-does-not-close-single-use-grant']['expected_verdict'] == 'ADMIT')
    # C6 verify_credential Risk Class 1
    ok = True
    for cid, want in (('d21-fix25-credential-risk-class1-3600s-admit', None), ('d21-fix25-credential-risk-class1-3601s-refuse', 'CHAIN_TIP_STALE')):
        ch = cs[cid]['inputs']['chain']
        age = max(ch['now'] - ch['tip_header_time'], ch['now'] - ch['tip_first_sight'])
        ok = ok and ((age <= 3600) == (want is None)) and cs[cid]['expected_refusal'] == want
    check('C6 credential tip_age<=3600 (SPEC-02:183/186, SPEC-05:118, RUNNERS:75)', ok and '`risk_class` | **`1`** (`3600s`, per `SPEC-02 §4` and `D21-FIX-25`)' in line('vectors/RUNNERS.md', 75))
    # C7 anchor_time without anchor_height
    i = cs['d21-fix25-assent-anchor-time-without-anchor-height-refuse']['inputs']
    check('C7 anchor_time w/o anchor_height -> CHAIN_FRAME_INVALID (SPEC-05:43,46)', 'anchor_time' in i and 'anchor_height' not in i
          and '**`anchor_time` without `anchor_height`** MUST refuse **`CHAIN_FRAME_INVALID`**' in line('spec/SPEC-05-contracts-and-credentials.md', 46))
    # C8 signer_class partitioning consistent + vector
    js = json.load(open(os.path.join(ROOT, 'schemas/invocation.schema.json')))['$defs']['JournalEntry']['oneOf']
    sh = [a for a in js if a['properties']['kind'].get('const') == 'statement-head'][0]['properties']['body']
    st = cs['d20-dec9-statement-head-signer-class-device-cannot-dos-role-admit']['inputs']['steps']
    p0, p1 = st[0]['statement']['payload'], st[1]['statement']['payload']
    sk = lambda p: hashlib.sha256(S.jcs({'scope': {'host_id': p['subject']['host_id'], 'section': p['subject']['section']}, 'statement_kind': p['statement_kind']})).hexdigest()
    check('C8 signer_class role/device partition (SPEC-03:102, SPEC-06:212, schema enum) and DoS vector', sh['properties']['signer_class']['enum'] == ['role', 'device']
          and 'signer_class' in sh['required'] and sk(p0) == sk(p1) and p0['seq'] == 2**53 - 1 and p1['seq'] == 1
          and 'device_proof' in st[0] and 'device_proof' not in st[1] and all(s['want_verdict'] == 'ADMIT' for s in st))
    # C9 migration-applied 8 fields consistent
    ma = [a for a in js if a['properties']['kind'].get('const') == 'migration-applied'][0]['properties']['body']['required']
    want8 = ['migration_id', 'holder_name', 'service_type', 'label', 'source_name', 'source_journal_pos', 'inventory_sha256', 'recorded_at']
    check('C9 migration-applied 8 fields (SPEC-06:212, SPEC-07:45, schema)', sorted(ma) == sorted(want8)
          and '`(' + ', '.join(want8) + ')`' in line('spec/SPEC-06-grants-and-delegation.md', 212)
          and '`{' + ', '.join(want8) + '}`' in line('spec/SPEC-07-services-and-portability.md', 45))
    # C10 root-rotate junk device_proof
    c = cs['d21-fix23-statement-junk-device-proof-root-rotate-refuse']
    check('C10 root-rotate + device_proof={} -> DEVICE_UNAUTHORIZED (SPEC-03:102,114, RUNNERS:163)', c['inputs']['device_proof'] == {} and c['expected_refusal'] == 'DEVICE_UNAUTHORIZED'
          and 'MUST refuse **`DEVICE_UNAUTHORIZED`** unconditionally whenever `device_proof` is present (even `{}`)' in line('spec/SPEC-03-identity-and-custody.md', 102))
    # C11 foreign + device statement
    c = cs['d21-fix28-stmt-foreign-service-device-proof-refuse']
    check('C11 foreign device-signed statement -> DEVICE_UNAUTHORIZED (SPEC-03:103)', c['inputs']['is_foreign_service'] is True and 'entry' in c['inputs']['device_proof'] and c['expected_refusal'] == 'DEVICE_UNAUTHORIZED')
    # C12 pending_override arithmetic (given a pending_override)
    ok = True
    for cid, c in cs.items():
        if not cid.startswith('d21-fix28-stmt-override-cancel'):
            continue
        po = c['inputs']['pending_override']; subj = c['inputs']['statement']['payload']['subject']; tip = c['inputs']['chain']['tip_height']
        if po['started_height'] < 0 or po['override_id'] != subj['override_id'] or po['host_id'] != subj['host_id'] or po.get('effective_height', po['started_height'] + 1008) != po['started_height'] + 1008:
            d = 'MANIFEST_MISMATCH'
        elif tip >= po['started_height'] + 1008:
            d = 'INVOKE_TIME_INVALID'
        else:
            d = None
        ok = ok and d == c['expected_refusal']
    check('C12 root-cancel pending_override checks (SPEC-03:196) for the 6 override-cancel vectors', ok)
    # C13 policy-apply missing paired statement
    check('C13 policy-apply w/o paired statement -> MANIFEST_UNAVAILABLE (SPEC-03:193)', cs['d21-fix19-policy-apply-missing-paired-statement-refuse']['expected_refusal'] == 'MANIFEST_UNAVAILABLE'
          and 'omitting the paired `config-section` statement MUST refuse fail-closed [`MANIFEST_UNAVAILABLE`]' in line('spec/SPEC-03-identity-and-custody.md', 193))
    # C14 federation forged grant is wire-level
    c = cs['d21-fix28-fed-forged-grant-sig-refuse']
    check('C14 federation forged grant: BIP-340 invalid -> Step 9b.4 WIRE_SIGNATURE, zero writes', S.verify_signature_set(c['inputs']['grant']) is False
          and c['inputs'].get('expect_zero_writes') is True and c['expected_refusal'] == 'WIRE_SIGNATURE')
    # C15 bearer raw body digest
    c = cs['d21-fix24-bearer-raw-body-digest-mismatch-refuse']
    b = bytes.fromhex(c['inputs']['raw_body_hex'])
    check('C15 bearer mail/send raw body digest mismatch -> INVOKE_CONSTRAINT_FAILED (SPEC-06:194)', hashlib.sha256(b).hexdigest() != c['inputs']['arguments']['body_sha256']
          and str(len(b)) == c['inputs']['arguments']['size_bytes'] and c['expected_refusal'] == 'INVOKE_CONSTRAINT_FAILED')
    # C16 migration equal pos same source
    c = cs['d21-fix28-bnd-migration-activate-eq-journal-pos-refuse']
    w = c['inputs']['journal']['initial_entries'][0]['body']; m = c['inputs']['migration']['payload']
    check('C16 same source_name & source_journal_pos == watermark -> SERVICE_MIGRATION_INVALID (SPEC-07:43)', w['source_name'] == m['source_executor']['name']
          and c['inputs']['export_bundle']['source_journal_pos'] <= w['source_journal_pos'] and c['expected_refusal'] == 'SERVICE_MIGRATION_INVALID')
    # C17 owner-command durable nonce replay
    c = cs['d14-b11-owner-command-durable-nonce-replay-across-restart']
    s = c['inputs']['steps']
    check('C17 owner-command replay after restart -> INVOKE_REPLAY (SPEC-03:190)', s[0]['command'] == s[2]['command'] and s[2]['want_refusal'] == 'INVOKE_REPLAY' and s[2].get('expect_entries_delta') == 0)
    # C18 statement idempotent re-verify writes 0
    c = cs['d19-mc6-stmt-idempotent-reverify-zero-writes-admit']
    s = c['inputs']['steps']
    check('C18 statement-head idempotent (SPEC-03:102 "skipping redundant writes")', s[0]['statement'] == s[1]['statement'] and s[0].get('expect_entries_delta') == 1 and s[1].get('expect_entries_delta') == 0)
    finish(all(results), f'{sum(results)}/{len(results)} clean checks hold')


run(main)
