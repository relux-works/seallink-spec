#!/usr/bin/env python3
"""X1 fix-neutralization mutants for draft.25 (in-memory text patches of tools/seallink_verifier.py; no file is touched).

Child usage:  python -P -s x1mut.py child <checkout> <mutant|baseline> <caseset>
  caseset: log | name | all-slice  (+ the 4 traces always) -> prints one JSON line {mutant, caseset, n, sha256, rows}
Rows are computed exactly like speclint --vectors-only NDJSON rows (suite, id, ok, verdict, refusal_code).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MUTANTS: dict[str, dict] = {
    "f04_no_log_id_recompute_pre_tea": {
        "fix": "D25-FIX-04 FORK #1 log_id recompute for pre-TEA epochs at seq>=2 (pred_dr plumbing kept)",
        "sets": ["log"],
        "patches": [(
            '        if log_id != exp_lid:\n            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")\n\n        # D20-DEC-2 / D21-FIX-04: Propagate',
            '        if log_id != exp_lid and not (_allow_pre_tea_ancestor and p["seq"] != 1):\n            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")\n\n        # D20-DEC-2 / D21-FIX-04: Propagate',
        )],
    },
    "f04_pre_tea_local_root_height": {
        "fix": "D25-FIX-04 0x0b(log_seal) freeze for pre-TEA items evaluated at TEA.log_root_height (mutant: item's own height)",
        "sets": ["log"],
        "patches": [(
            '                _verified_log_root_height=head_log_root_h,\n                _verified_ancestor_lids=frozenset(valid_lids),\n                _step_budget=budget, _verified_nodes=verified_0x14_nodes,\n                _allow_historical_below_head=True,\n                _allow_pre_tea_ancestor=is_pre_tea_item,',
            '                _verified_log_root_height=None if is_pre_tea_item else head_log_root_h,\n                _verified_ancestor_lids=frozenset(valid_lids),\n                _step_budget=budget, _verified_nodes=verified_0x14_nodes,\n                _allow_historical_below_head=True,\n                _allow_pre_tea_ancestor=is_pre_tea_item,',
        )],
    },
    "f04_no_issuer_role_precheck": {
        "fix": "D25-FIX-04 (cp.issuer, cp.role) == (pin, expected_role) pre-check before pre-TEA branching",
        "sets": ["log"],
        "patches": [(
            '                or cp_p_pre.get("role") != role\n                or not isinstance(cp_p_pre.get("issuer"), dict)\n                or not _same_actor_reg(cp_p_pre["issuer"], issuer_pin)\n',
            '',
        )],
    },
    "f05_no_superfluous_proof_check": {
        "fix": "D25-FIX-05 (C-08) superfluous head_inclusion/consistency proof rejection",
        "sets": ["log"],
        "patches": [(
            '        if not _skip_uncommitted_head_jump and (\n            (head_inclusion_proof is not None and not consumed_hip)',
            '        if False and not _skip_uncommitted_head_jump and (\n            (head_inclusion_proof is not None and not consumed_hip)',
        )],
    },
    "f05_fraud_no_same_seq_equivocation": {
        "fix": "D25-FIX-05 (SPEC-05:189) same-seq equivocation vs persisted head inside verify_log_fraud",
        "sets": ["log"],
        "patches": [(
            '                if cp_p["seq"] == ex_f["max_seq"] and sl.checkpoint_state_id(cp_p) != ex_f_sid:\n                    return None, "LOG_COMPROMISED"',
            '                if False:\n                    return None, "LOG_COMPROMISED"',
        )],
    },
    "f05_no_tea_lrh_crosscheck": {
        "fix": "D25-FIX-05 (B07) TEA.log_root_height cross-check in verify_log_checkpoint (single site)",
        "sets": ["log"],
        "patches": [(
            '            if cp_log_root_h is not None and cp_log_root_h != tea_lrh_v:\n                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")\n            cp_log_root_h = tea_lrh_v',
            '            cp_log_root_h = tea_lrh_v',
        )],
    },
    "f06_structured_no_handover_first": {
        "fix": "D25-FIX-06 (C-04) handover-fields-first precedence on structured Mode 4",
        "sets": ["log"],
        "patches": [(
            '                    if pp_c["terminal"] is True and "handover_next_policy" not in pp_c:\n                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")\n                    # Authenticate cp_next tx',
            '                    # Authenticate cp_next tx',
        )],
    },
    "f06_structured_no_zombie_seq": {
        "fix": "D25-FIX-06 (C-04) structured L1_zombie requires seq > cp_prev.seq",
        "sets": ["log"],
        "patches": [(
            '                    if pp_c["terminal"] is True and np_c["seq"] <= pp_c["seq"]:\n                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")\n',
            '',
        )],
    },
    "f10_cap_ignored_in_automaton": {
        "fix": "D25-FIX-10 FORK #3 over-cap semantics (b2 inert / B_1 veto forfeit): _binding_history_over_cap -> False",
        "sets": ["name"],
        "patches": [(
            '        """Return True iff confirmed updates with confirmed_height <= cutoff_h exceed max_history_steps (D25-FIX-10 / FORK #3)."""\n',
            '        """Return True iff confirmed updates with confirmed_height <= cutoff_h exceed max_history_steps (D25-FIX-10 / FORK #3)."""\n        return False  # X1-MUTANT\n',
        )],
    },
    "f10_b1_keeps_veto_under_0x13": {
        "fix": "D25-FIX-10 FORK #3: B_1 0x10 veto forfeiture under pending 0x13 (mutant = text-literal SPEC-04:256(b), causal)",
        "sets": ["name"],
        "patches": [(
            '                if not self._binding_history_over_cap(nrec_rb1, win_end_r):\n                    rb_cancel_sources.append(act_ni)',
            '                if True:\n                    rb_cancel_sources.append(act_ni)',
        )],
    },
    "f10_b1_keeps_veto_under_0x0c": {
        "fix": "D25-FIX-10 FORK #3 (ii): over-cap B_1 forfeits 0x10 veto during pending 0x0c (mutant: veto kept, no INCOMPLETE)",
        "sets": ["name"],
        "patches": [
            ('                if not self._binding_history_over_cap(nrec_pr, win_end):\n', '                if True:\n'),
            ('            if self._binding_history_over_cap(nrec_c, h_q):\n                return "NONE"\n', ''),
        ],
    },
    "f11_no_prev_input_chaining_classify": {
        "fix": "D25-FIX-11 (B08) prev_input chaining before authorship classification",
        "sets": ["name", "log"],
        "patches": [(
            '        if idx > 0 and u.get("op") == "NAME_UPDATE":\n            pinp_chk = u.get("prev_input")',
            '        if False and idx > 0 and u.get("op") == "NAME_UPDATE":\n            pinp_chk = u.get("prev_input")',
        )],
    },
    "f11_0b_scan_no_prev_input": {
        "fix": "D25-FIX-11 prev_input chaining inside _scan_confirmed_0x0b_breaks prefix",
        "sets": ["log"],
        "patches": [(
            '            if idx >= 1:\n                pinp_l = u.get("prev_input")',
            '            if False:\n                pinp_l = u.get("prev_input")',
        )],
    },
    "f11_count_all_updates": {
        "fix": "D25-FIX-11 (H05) historical cap counts only updates <= at_height (mutant: whole lineage)",
        "sets": ["name"],
        "patches": [(
            '            if require_history and upds_le_at > self.max_history_steps:',
            '            if require_history and len(updates) > self.max_history_steps:',
        )],
    },
    "f11_p2pkh_theft_not_hseg_stop": {
        "fix": "D25-FIX-11 (F-09A/B) unsupported_script theft as h_seg stop (resolve_name + 0x0b scan)",
        "sets": ["name", "log"],
        "patches": [
            ('            if cls_u["status"] in ("ok", "script_unsupported") and cls_u.get("custody_broken"):',
             '            if cls_u["status"] == "ok" and cls_u.get("custody_broken"):'),
            ('                    if cls_brk["status"] in ("ok", "script_unsupported") and cls_brk.get("custody_broken"):',
             '                    if cls_brk["status"] == "ok" and cls_brk.get("custody_broken"):'),
        ],
    },
    "f12_no_cursor_last_block_hash": {
        "fix": "D25-FIX-12 (F-10) same-height continuation bound to expected_cursor.last_block_hash",
        "sets": ["name"],
        "patches": [(
            '            if prev_h_u in header_hashes_by_h and header_hashes_by_h[prev_h_u] != prev_bhash_u:\n                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")\n',
            '',
        )],
    },
    "f11_b08_full_revert": {
        "fix": "D25-FIX-11 (B08) full revert: missing/mismatched prev_input -> 'no' (custody break) in _owner_authorship_status AND no pre-classification check",
        "sets": ["name", "log"],
        "patches": [
            ('        if idx > 0 and u.get("op") == "NAME_UPDATE":\n            pinp_chk = u.get("prev_input")',
             '        if False and idx > 0 and u.get("op") == "NAME_UPDATE":\n            pinp_chk = u.get("prev_input")'),
            ('        pinp = upd.get("prev_input")\n        if not isinstance(pinp, dict):\n            return "unavailable"\n        if pinp.get("txid") != prev_upd.get("txid") or pinp.get("vout") != prev_upd.get("vout"):\n            return "unavailable"',
             '        pinp = upd.get("prev_input")\n        if not isinstance(pinp, dict):\n            return "no"\n        if pinp.get("txid") != prev_upd.get("txid") or pinp.get("vout") != prev_upd.get("vout"):\n            return "no"'),
        ],
    },
}


def caseset_pred(name: str, X):  # noqa: ANN001
    if name == "log":
        return X.is_log_case
    if name == "name":
        return lambda c: c["runner"] in ("origin_status", "name_resolve", "tier2_name_history")
    raise SystemExit(f"unknown caseset {name}")


def trace_rows() -> list[str]:
    import speclint  # noqa: E402
    vec = {t: json.load(open(os.path.join("vectors", t))) for t in (
        "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json")}
    rc = json.load(open("registry/refusal-codes.json"))
    codes = {e["code"] if isinstance(e, dict) else e for e in rc["codes"]}
    rows: list[dict] = []
    errs: list[str] = []
    speclint.execute_traces_and_matrix(vec, codes, True, errs, include_mutation_tests=False, ndjson_rows=rows, single_suite_mode=True)
    return [json.dumps(r, sort_keys=True) for r in rows]


def child(repo: str, mutant: str, caseset: str) -> None:
    import x1lib as X
    patches = None if mutant == "baseline" else MUTANTS[mutant]["patches"]
    X.init(repo, patches)
    cs = X.load_cases(caseset_pred(caseset, X))
    rows = [X.row(c) for c in cs] + trace_rows()
    blob = "\n".join(rows) + "\n"
    print(json.dumps({"mutant": mutant, "caseset": caseset, "n": len(rows), "sha256": hashlib.sha256(blob.encode()).hexdigest(),
                      "applied": len(X.MUTANT_APPLIED), "rows": rows}))


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "child":
        child(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(__doc__)
