"""F-03 PoC: the 16,384-entry history cap, applied (D24-FIX-09) to every automaton lineage walk, lets the holder of a
hot B_1 owner key permanently disable 0x0c emergency recovery (ORIGIN_STATUS_INCOMPLETE), contradicting SPEC-04:213
("MUST NEVER block maturation/promotion of a valid 0x0c recovery") and SPEC-04:247 ("a compromised hot B_1 key can
NEVER ... brick 0x0c emergency recovery").

The cap is simulated with the spec-sanctioned harness override `max_history_steps` (SPEC-02:38: "strictly a
conformance test-harness override for testing the entry ceiling without serializing 16,385-update JSON fixtures").
  (a) d19-dec3b...: the hostile B_1 already has 3 confirmed updates in [h_bind, deadline-1]; cap 3 -> recovery promotes,
      cap 2 (B_1 one entry over the cap, every other lineage within it) -> ORIGIN_STATUS_INCOMPLETE.
  (b) d11-0x13-0x0c-intercept-phase3-wins-no-burn: attacker (hot B_1 key) consents a 0x13 to an attacker-owned B_2 that
      it previously filled with extra self-updates; the disposer+arbiter 0x0c intercept that normally wins
      (expect_active_name = id/alice-rec) is never reached: the automaton stops at h_13 with ORIGIN_STATUS_INCOMPLETE.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402


def h32(s):
    return hashlib.sha256(s.encode()).hexdigest()


def count_le(ups, h):
    return sum(1 for u in ups if u.get('confirmed_height') is not None and u['confirmed_height'] <= h)


try:
    spec04 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().split('\n')
    spec02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().split('\n')
    t213 = 'MUST **NEVER** block maturation/promotion of a valid `0x0c` recovery' in spec04[212]
    t247 = 'brick `0x0c` emergency recovery' in spec04[246]
    t258 = 'apply the consensus `max_name_history_entries = 16384` prefix bound consistently across every lineage walk' in spec04[257]
    t38 = 'strictly a conformance test-harness override for testing the entry ceiling' in spec02[37]
    print('SPEC-04:213 anti-bricking guarantee:', t213, '| SPEC-04:247 hot-key guarantee:', t247,
          '| SPEC-04:258 cap on every lineage walk:', t258, '| SPEC-02:38 harness override:', t38)

    # (a) B_1 over the cap inside the pending 0x0c window
    A = 'd19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit'
    ca = F.case(A)
    ups_b1 = ca['inputs']['chain']['names']['id/alice-v1']['updates']
    other_max = max(len(v['updates']) for n, v in ca['inputs']['chain']['names'].items() if n != 'id/alice-v1')
    print('(a) %s expected %s, B_1 updates=%d, other lineages max=%d' % (A, F.expected(ca), len(ups_b1), other_max))
    res_a = {}
    for cap in (16384, len(ups_b1), len(ups_b1) - 1):
        c = F.case(A)
        c['inputs']['max_history_steps'] = cap
        res_a[cap] = F.run(c)
        print('    max_history_steps=%-5d -> %s' % (cap, res_a[cap]))

    # (b) attacker-owned B_2 over the cap at h_13 blocks the 0x0c intercept
    B = 'd11-0x13-0x0c-intercept-phase3-wins-no-burn'

    def build_b(extra):
        c = F.case(B)
        ch = c['inputs']['chain']
        b2 = ch['names']['id/alice-v2']['updates']
        last = b2[-1]
        h13 = [u['confirmed_height'] for u in ch['names']['id/alice-v1']['updates']
               if (u.get('opreturn_hex') or '').startswith('6a05534c4e4b13')][0]
        prev_txid = last['txid']
        for i in range(extra):
            txid = h32('f03-b2-spam-%d' % i)
            bh = h32('f03-b2-spam-block-%d' % i)
            hgt = last['confirmed_height'] + 1 + i
            assert hgt < h13
            ch['blocks'][bh] = hgt
            b2.append({
                'block_hash': bh, 'block_time': last.get('block_time', 0) + 1 + i, 'confirmed_height': hgt,
                'op': 'NAME_UPDATE', 'output_script_hex': last['output_script_hex'],
                'owner_policy': last['owner_policy'],
                'prev_input': {'sighash_bytes': [1], 'txid': prev_txid, 'vout': 0, 'witness_policy': last['owner_policy']},
                'txid': txid, 'vout': 0,
            })
            prev_txid = txid
        return c, h13

    c0, h13 = build_b(0)
    b2_n = count_le(c0['inputs']['chain']['names']['id/alice-v2']['updates'], h13)
    others = {n: len(v['updates']) for n, v in c0['inputs']['chain']['names'].items() if n != 'id/alice-v2'}
    print('(b) %s expected %s expect_active=%s, h_13=%d, B_2 entries<=h_13=%d, others=%s'
          % (B, F.expected(c0), c0['inputs'].get('expect_active_name'), h13, b2_n, others))
    res_b = {}
    for extra, cap in ((0, 16384), (2, 16384), (2, 4), (2, 3)):
        c, _ = build_b(extra)
        c['inputs']['max_history_steps'] = cap
        n_b2 = count_le(c['inputs']['chain']['names']['id/alice-v2']['updates'], h13)
        res_b[(extra, cap)] = F.run(c)
        print('    +%d B_2 self-updates (B_2 entries<=h_13=%d), max_history_steps=%-5d -> %s'
              % (extra, n_b2, cap, res_b[(extra, cap)]))

    confirmed = (
        t213 and t247 and t258 and t38
        and res_a[16384] == ('ADMIT_AUTONOMOUS', None) and res_a[len(ups_b1)] == ('ADMIT_AUTONOMOUS', None)
        and res_a[len(ups_b1) - 1] == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
        and res_b[(0, 16384)] == ('ADMIT_AUTONOMOUS', None) and res_b[(2, 16384)] == ('ADMIT_AUTONOMOUS', None)
        and res_b[(2, 4)] == ('ADMIT_AUTONOMOUS', None) and res_b[(2, 3)] == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
    )
    F.finish(confirmed, 'a lineage pushed one entry past max_name_history_entries (B_1 itself, or an attacker-owned '
             'B_2 named by a hot-key 0x13) turns a promoting/intercepting 0x0c recovery into permanent '
             'ORIGIN_STATUS_INCOMPLETE' if confirmed else 'cap does not block recovery')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
