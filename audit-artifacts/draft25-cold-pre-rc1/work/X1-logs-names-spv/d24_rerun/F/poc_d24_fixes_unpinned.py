"""F-06 PoC: six draft.24 slice-F reference fixes are pinned by ZERO canonical rows.

For each fix, mutcheck.py loads an in-memory copy of tools/seallink_verifier.py with only that fix reverted (no file is
written) and replays every slice-F case of the runners that reach the code; it reports rows whose verdict changes.
  f02   D24-FIX-08 / R23-3 F-02  post-journal verify_ward_approvals re-run (admit_and_reserve / session open)
  f03   D24-FIX-08 / R23-3 F-03  b2_reg completeness before resolving any H while pending_reb (0x0c intercept)
  f15   D24-FIX-08 / R23-3 F-15  monotonic calendar-majority latch when block_time at H is missing
  f16   D24-FIX-09 / R23-3 F-16  unknown pre-trigger SPK -> ORIGIN_STATUS_INCOMPLETE at emancipation
  f17   D24-FIX-09 / R23-3 F-17  ward active-binding custody/expiry/alien-origin check + live owner_policy
  f20_3 D24-FIX-09 / R23-3 F-20#3 guardian link.grant policy-key overlap -> GUARDIAN_INACTIVE
Runtime: ~10-15 min (about 4,000 reference executions). Exit 0 iff every mutation flips 0 rows.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
PLAN = [
    ('f02', 'invocation,session_lifecycle,bearer_session'),
    ('f03', 'origin_status'),
    ('f15', 'origin_status'),
    ('f16', 'origin_status'),
    ('f17', 'origin_status,assent,statement,termination,invocation,session_lifecycle,bearer_session'),
    ('f20_3', 'origin_status,assent,statement,termination,invocation,session_lifecycle,bearer_session,federation,migration'),
]
try:
    results = {}
    for name, runners in PLAN:
        out = subprocess.run([PY, '-P', '-s', os.path.join(HERE, 'mutcheck.py'), name, runners],
                             capture_output=True, text=True, check=True).stdout
        print(out.strip())
        m = re.search(r'cases=(\d+) flipped=(\d+)', out)
        results[name] = (int(m.group(1)), int(m.group(2)))
    confirmed = all(n > 0 and f == 0 for n, f in results.values())
    print('RESULT: %s %s' % ('CONFIRMED' if confirmed else 'NOT-CONFIRMED',
                             'reverting any one of %d draft.24 fixes flips 0 canonical rows: %s'
                             % (len(results), ', '.join('%s=%d/%d' % (k, v[1], v[0]) for k, v in results.items()))))
    sys.exit(0 if confirmed else 1)
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
