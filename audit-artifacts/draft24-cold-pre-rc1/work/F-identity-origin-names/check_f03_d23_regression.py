"""Supporting evidence for F-03 (and F-01/F-02 baselines): replay the same scenarios on the draft.23 reference.
Extracts tag 945e99c (tools, registry, schemas, conformance/schemas, spec, profiles) with read-only `git archive` into the
session scratchpad (never into the repo) and runs build_security_suite.execute_security_case from that tree.
Run from the repo root: <venv-python> -P -s .../check_f03_d23_regression.py
"""
import copy, hashlib, json, os, subprocess, sys
SCR = '/tmp/claude-1001/s/511564478008/scratchpad/F_d23tree'
if not os.path.isdir(os.path.join(SCR, 'tools')):
    os.makedirs(SCR, exist_ok=True)
    arc = subprocess.run(['git', 'archive', '945e99c', 'tools', 'registry', 'schemas', 'conformance/schemas', 'spec', 'profiles',
                          'CONFORMANCE.md', 'OPEN-QUESTIONS.md'], capture_output=True, check=True).stdout
    subprocess.run(['tar', '-x', '-C', SCR], input=arc, check=True)
if not os.path.exists(os.path.join(SCR, 'sc23.json')):
    with open(os.path.join(SCR, 'sc23.json'), 'wb') as fh:
        fh.write(subprocess.run(['git', 'show', '945e99c:vectors/security-conformance.json'], capture_output=True, check=True).stdout)
os.chdir(SCR); sys.path.insert(0, os.path.join(SCR, 'tools')); os.environ['SEALLINK_ROOT'] = SCR
import build_security_suite as bss  # noqa: E402
want = {'d19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit', 'd11-0x13-0x0c-intercept-phase3-wins-no-burn',
        'd11-0x13-first-error-height-at-exact-deadline-isolated-admit', 'd19-mc3-b2inv-idx0-authorship-guard-rejected'}
cs = {c['id']: c for c in json.load(open('sc23.json'))['cases'] if c['id'] in want}
def run(c):
    try:
        return bss.execute_security_case(c)
    except Exception as e:  # noqa: BLE001
        return ('EXC', str(e)[:100])
def h32(s):
    return hashlib.sha256(s.encode()).hexdigest()
A = 'd19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit'
for cap in (16384, 3, 2):
    c = copy.deepcopy(cs[A]); c['inputs']['max_history_steps'] = cap
    print('draft.23 reference', A, 'max_history_steps', cap, '->', run(c))
B = 'd11-0x13-0x0c-intercept-phase3-wins-no-burn'
def build_b(extra):
    c = copy.deepcopy(cs[B]); ch = c['inputs']['chain']; b2 = ch['names']['id/alice-v2']['updates']; last = b2[-1]; prev = last['txid']
    for i in range(extra):
        txid = h32('f03-b2-spam-%d' % i); bh = h32('f03-b2-spam-block-%d' % i); hgt = last['confirmed_height'] + 1 + i
        ch['blocks'][bh] = hgt
        b2.append({'block_hash': bh, 'block_time': last.get('block_time', 0) + 1 + i, 'confirmed_height': hgt, 'op': 'NAME_UPDATE',
                   'output_script_hex': last['output_script_hex'], 'owner_policy': last['owner_policy'],
                   'prev_input': {'sighash_bytes': [1], 'txid': prev, 'vout': 0, 'witness_policy': last['owner_policy']},
                   'txid': txid, 'vout': 0})
        prev = txid
    return c
for extra, cap in ((0, 16384), (2, 4), (2, 3)):
    c = build_b(extra); c['inputs']['max_history_steps'] = cap
    print('draft.23 reference', B, '+%d B_2 updates' % extra, 'max_history_steps', cap, '->', run(c))
for cid in ('d11-0x13-first-error-height-at-exact-deadline-isolated-admit', 'd19-mc3-b2inv-idx0-authorship-guard-rejected'):
    print('draft.23 reference', cid, 'expected', (cs[cid].get('expected_verdict'), cs[cid].get('expected_refusal')), '->', run(copy.deepcopy(cs[cid])))
