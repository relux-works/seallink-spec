"""Rule-pinning check: load an in-memory copy of tools/seallink_verifier.py with ONE fix reverted (no file is modified),
run the slice-F vector cases of the given runners, and list every case whose verdict flips vs. its expected outcome.
Zero flips => no canonical row pins that draft.24 fix.

Usage (repo root): <venv-python> -P -s .../mutcheck.py <mutation-name> [runner,runner,...]
"""
import gzip
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get('X1_REPO') or '/home/agent/seallink-spec-d25-cold-1fd89b-x1'  # X1 rerun
os.chdir(REPO)
sys.path.insert(0, os.path.join(REPO, 'tools'))

MUTATIONS = {
    # D24-FIX-08 (F-02): drop the post-journal verify_ward_approvals re-run in _verify_backing_grant_chain
    'f02': [(
        """            ok_wa_j, werr_j, ward_details = self.verify_ward_approvals(
                root_grant, wstate_j, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
            )
            if not ok_wa_j:
                return False, VerifierResult("REFUSE", werr_j), {}
            wstate = wstate_j""",
        """            wstate = wstate_j""")],
    # D24-FIX-08 (F-03): drop the b2_reg completeness check before resolving H while pending_reb is active (X1 rerun: d25 anchor adds check_cap=False)
    'f03': [(
        """                if not self._binding_history_ok_until(nrec_rb2, b2_chk_h, check_cap=False):
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                b2_ni_chk = _get_name_index(pending_reb["b2_name"], pending_reb["b2_reg"])
                if _has_in_range(b2_ni_chk["unavail_hs"], 0, b2_chk_h):
                    return None, "ORIGIN_STATUS_INCOMPLETE\"""",
        """                pass""")],
    # D24-FIX-09 (F-16): drop the unknown pre-trigger SPK fail-closed at Phase-1 emancipation
    'f16': [(
        """                if cap_at_h or maj_at_h:
                    if unknown_pre_trigger_spk:
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""",
        """                if cap_at_h or maj_at_h:
                    if False:
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""")],
    # D24-FIX-09 (F-20 #3): drop the guardian link.grant policy-key overlap refusal
    'f20_3': [(
        """                if not gpol_pks.isdisjoint(seen_guardian_policy_pks):
                    return False, "GUARDIAN_INACTIVE", {}""",
        """                pass""")],
    # D24-FIX-09 (F-17): drop the ward active-binding custody/expiry/alien-origin check
    'f17': [(
        """        if isinstance(final_active_nrec, dict):
            cust_pol_w, cust_err_w = self._verify_active_binding_custody_and_owner(""",
        """        if False:
            cust_pol_w, cust_err_w = self._verify_active_binding_custody_and_owner(""")],
    # D24-FIX-08 (F-15): drop the monotonic majority latch when block_time at H is missing
    'f15': [(
        """                    elif maj_reached or bool(bisect.bisect_right(_maj_reached_hs, H)):
                        maj_reached = True
                        maj_at_h = True""",
        """                    elif False:
                        maj_reached = True
                        maj_at_h = True""")],
    # Text-literal SPEC-04:259: fail closed on missing block_time at H whenever majority is reached/straddling at tip,
    # without the reference's unstated `and not cap_at_h` capacity exception
    'p1_capexc': [(
        """                    elif (majority_cutoff_reached or majority_boundary_err is not None) and not cap_at_h:
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""",
        """                    elif (majority_cutoff_reached or majority_boundary_err is not None):
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""")],
    # Text-literal SPEC-04:259 restricted to "reached/straddling at tip" (credible interval and tip MTP PRESENT),
    # without the reference's `and not cap_at_h` exception and without treating a missing interval as straddling
    'p1_capexc2': [(
        """                    elif (majority_cutoff_reached or majority_boundary_err is not None) and not cap_at_h:
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""",
        """                    elif (majority_cutoff_reached or (majority_boundary_err is not None and isinstance(chain.raw.get("credible_utc_interval"), list) and chain.raw.get("tip_median_time_past") is not None)):
                        return None, "ORIGIN_STATUS_INCOMPLETE\"""")],
    # Text-literal SPEC-04:217: an omitted cancel_block_time (opening present) fails closed even when the 0x10 is
    # already locked out by a confirmed capacity/1 (reference short-circuits to lockout)
    'bt_cap': [(
        """                            if cancel_bt_missing:
                                if not locked_by_cap:
                                    return "INCOMPLETE\"""",
        """                            if cancel_bt_missing:
                                if True:
                                    return "INCOMPLETE\"""")],
}


def load_patched(name):
    path = os.path.join(REPO, 'tools', 'seallink_verifier.py')
    src = open(path, encoding='utf-8').read()
    for old, new in MUTATIONS[name]:
        n = src.count(old)
        assert n == 1, f'mutation {name}: anchor occurs {n} times'
        src = src.replace(old, new)
    mod = types.ModuleType('seallink_verifier')
    mod.__file__ = path
    sys.modules['seallink_verifier'] = mod
    exec(compile(src, path, 'exec'), mod.__dict__)
    return mod


def main():
    name = sys.argv[1]
    runners = set(sys.argv[2].split(',')) if len(sys.argv) > 2 else None
    load_patched(name)
    import build_security_suite as bss  # noqa: E402  (binds to the patched module)
    cases = []  # X1 rerun: draft.25 shards
    for _sh in ('security-conformance-01-wire-identity-origin.json', 'security-conformance-02-logs-contracts-spv.json', 'security-conformance-03-grants-sessions-modules.json'):
        cases.extend(json.load(open(os.path.join(REPO, 'vectors', _sh)))['cases'])
    flips, n = [], 0
    for c in cases:
        if runners and c['runner'] not in runners:
            continue
        n += 1
        if c.get('module') == 'core' and 'enabled_modules' not in c.get('inputs', {}):  # X1 rerun: as speclint
            c = {**c, 'inputs': {**c['inputs'], 'enabled_modules': ['core']}}
        try:
            got = bss.execute_security_case(c)
        except Exception as e:  # noqa: BLE001
            got = ('EXC', type(e).__name__)
        exp = (c.get('expected_verdict'), c.get('expected_refusal'))
        if (got[0], got[1]) != exp:
            flips.append((c['id'], exp, got))
    print(f'mutation={name} runners={sorted(runners) if runners else "ALL"} cases={n} flipped={len(flips)}')
    for f in flips:
        print('  FLIP', f)


if __name__ == '__main__':
    main()
