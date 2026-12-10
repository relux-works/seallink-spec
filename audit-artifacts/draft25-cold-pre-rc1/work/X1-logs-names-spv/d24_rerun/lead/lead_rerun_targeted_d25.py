#!/usr/bin/env python3
"""Re-run of the draft.24 lead PoCs against draft.25 with TARGETED case execution (no full speclint, per brief):
  poc_mode4_bindings_unpinned.py      : delete one Mode-4 raw L1_zombie binding line (role / prev_log_outpoint / seq)
  poc_d24_hardening_unpinned_by_vectors.py : P1 _cp_vout1_lawful -> True, P2 _backing_grant_preauth_ok -> True,
                                             P3 _validate_transport_endpoint -> True
For each mutant the vectors-only rows of the affected domain are recomputed (log mutants: 629 log cases; P2/P3: all
3,307 security-shard cases) plus the 4 traces, and compared with the unmutated reference, and (P1-P3) the reference's own
self_test() is run on the mutant (the d24 PoC's second criterion).
RESULT: CONFIRMED if >= 1 mutant leaves every affected row byte-identical.
Usage: python -P -s lead_rerun_targeted_d25.py [checkout]
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
X1 = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, X1)

LEAD = {
    "m4_del_role": ("log", [('                            or np_r["role"] != pp_c["role"]\n                            or np_r["log_id"] != pp_c["log_id"]\n', '                            or np_r["log_id"] != pp_c["log_id"]\n')]),
    "m4_del_prev_log_outpoint": ("log", [('                            or np_r["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": exp_vout_r}\n                            or np_r["seq"] <= pp_c["seq"]\n', '                            or np_r["seq"] <= pp_c["seq"]\n')]),
    "m4_del_seq_increase": ("log", [('                            or np_r["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": exp_vout_r}\n                            or np_r["seq"] <= pp_c["seq"]\n', '                            or np_r["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": exp_vout_r}\n')]),
    "P1_cp_vout1_lawful_true": ("log", [('                """Verify vout 1 output legality matching live verify_log_checkpoint (D22-FIX-02)."""\n', '                """Verify vout 1 output legality matching live verify_log_checkpoint (D22-FIX-02)."""\n                return True  # X1-MUTANT\n')]),
    "P2_backing_grant_preauth_true": ("all", [('        """Read-only pre-check that root_grant is genuinely authenticated by its issuer (or ward guardians) and targets executor_cfg (D24-FIX-12 / F-27)."""\n', '        """Read-only pre-check that root_grant is genuinely authenticated by its issuer (or ward guardians) and targets executor_cfg (D24-FIX-12 / F-27)."""\n        return True  # X1-MUTANT\n')]),
    "P3_transport_endpoint_true": ("all", [('    """Enforce strict RFC 3986 / WHATWG SSRF & dangerous-scheme policy on TransportBindingSubject.endpoint & Card.transports[].address (SPEC-01 §7 Step 9b.2, D24-FIX-13 F-09, D25-FIX-13 H03)."""\n', '    """Enforce strict RFC 3986 / WHATWG SSRF & dangerous-scheme policy on TransportBindingSubject.endpoint & Card.transports[].address (SPEC-01 §7 Step 9b.2, D24-FIX-13 F-09, D25-FIX-13 H03)."""\n    return True  # X1-MUTANT\n')]),
}


def child(repo: str, name: str, cs: str, selftest: bool) -> None:
    import x1lib as X
    import x1mut
    X.init(repo, None if name == "baseline" else LEAD[name][1])
    pred = (lambda c: True) if cs == "all" else x1mut.caseset_pred(cs, X)
    rows = [X.row(c) for c in X.load_cases(pred)] + x1mut.trace_rows()
    st = None
    if selftest:
        try:
            X.sv.self_test()
            st = "pass"
        except BaseException as e:  # noqa: BLE001
            st = f"FAIL {type(e).__name__}"
    blob = "\n".join(rows) + "\n"
    print(json.dumps({"n": len(rows), "sha256": hashlib.sha256(blob.encode()).hexdigest(), "rows": rows, "self_test": st, "applied": len(X.MUTANT_APPLIED)}))


def run(repo: str, name: str, cs: str, selftest: bool = False) -> dict:
    p = subprocess.run([sys.executable, "-P", "-s", os.path.abspath(__file__), "child", repo, name, cs, "1" if selftest else "0"],
                       capture_output=True, text=True, timeout=7200)
    if p.returncode != 0:
        raise RuntimeError(f"{name}/{cs}: {p.stderr[-600:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def main() -> int:
    repo = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-x1"
    base = {cs: run(repo, "baseline", cs) for cs in ("log", "all")}
    for cs, b in base.items():
        print(f"baseline {cs}: {b['n']} rows sha256={b['sha256'][:16]}")
    surv = []
    for name, (cs, patches) in LEAD.items():
        r = run(repo, name, cs, selftest=name.startswith("P"))
        assert r["applied"] == len(patches), name
        flips = [(json.loads(a)["id"], json.loads(a)["verdict"], json.loads(b)["verdict"], json.loads(b)["refusal_code"])
                 for a, b in zip(base[cs]["rows"], r["rows"]) if a != b]
        st = f" self_test={r['self_test']}" if r["self_test"] else ""
        print(f"[{name}] set={cs} identical={not flips} flipped={len(flips)} {flips[:3]}{st}")
        if not flips:
            surv.append(name)
    if surv:
        print(f"RESULT: CONFIRMED draft.24 lead mutants still invisible to the portable vectors on draft.25: {surv}")
        return 0
    print("RESULT: NOT-CONFIRMED every draft.24 lead mutant now changes >= 1 portable row on draft.25")
    return 1


if __name__ == "__main__":
    if len(sys.argv) >= 6 and sys.argv[1] == "child":
        child(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5] == "1")
        sys.exit(0)
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
