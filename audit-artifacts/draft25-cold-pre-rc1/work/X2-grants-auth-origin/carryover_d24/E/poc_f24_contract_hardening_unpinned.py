"""E-09: the D24-FIX-11 / F-24 termination & verdict hardening is not pinned by any vector.

Normative text (draft.24): SPEC-05:71 (arbiter/moderator keys disjoint from every party key AND every ward party's guardian
`link.grant` keys; termination under a named party's LIVE rotated `link.grant`, refusing retired keys) and SPEC-05:85
(`verify_verdict`: moderator_key disjoint from every party signing key -> WIRE_SIGNATURE).

Method (in-memory only, the checkout is never modified): load tools/seallink_verifier.py with ONE predicate neutralized,
register it as `seallink_verifier`, then (1) run every published `verdict` and `termination` security case through
build_security_suite.execute_security_case, and (2) re-run the R23-3 red-team PoC poc_24 (copied to redteam_r23_3/) with
soft assertions to show the exploit outcome flips back.
  V1 verify_verdict  `if mod["moderator_key"] in all_party_pks_v: return WIRE_SIGNATURE`       -> disabled
  V2 verify_termination NEW-S4-03 live-rotated `link.grant` termination branch                    -> disabled
  V3 verify_termination ward-guardian key exclusion from arbiter/moderator (loop over ward parties)-> disabled
CONFIRMED if, for every variant, all published verdict/termination cases still match their expectations while the
red-team probe shows the hardened behaviour is gone (V1, V2) - i.e. a Go/Rust build omitting it qualifies 100%.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VARIANTS = {
    # X2 draft.25 adapter: D25-FIX-09 moved the V1/V3 checks into _check_neutral_policy_disjoint_from_parties (same
    # predicates, plus dormant {"p": H} pins). V1 = the verify_verdict call-site refusal; V3 = the helper's ward-guardian loop.
    "V1": ('        if disj_err_v:\n            return VerifierResult("REFUSE", disj_err_v)\n',
           '        if False:  # AUDIT-NEUTRALIZED V1\n            return VerifierResult("REFUSE", disj_err_v)\n'),
    "V2": ('                    if "name_pin" not in pt or "ward_origin_id" in pt:\n                        continue\n                    npin_rot = pt["name_pin"]\n',
           '                    if True:  # AUDIT-NEUTRALIZED V2\n                        continue\n                    npin_rot = pt["name_pin"]\n'),
    "V3": ('        for pt_w in c_res.get("parties", []):\n            if "ward_origin_id" not in pt_w:\n',
           '        for pt_w in []:  # AUDIT-NEUTRALIZED V3\n            if "ward_origin_id" not in pt_w:\n'),
    # X2 draft.25 addition (diagnostic only, not part of the original RESULT rule): V3T = the termination-arbiter call site only
    "V3T": ('                if disj_err_a:\n                    return VerifierResult("REFUSE", disj_err_a)\n',
            '                if False:  # AUDIT-NEUTRALIZED V3T\n                    return VerifierResult("REFUSE", disj_err_a)\n'),
}


def child(variant: str) -> None:
    import types
    sys.path.insert(0, os.path.join(os.getcwd(), "tools"))
    src = open("tools/seallink_verifier.py", encoding="utf-8").read()
    if variant != "NONE":
        old, new = VARIANTS[variant]
        assert src.count(old) == 1, f"anchor for {variant} not unique/found"
        src = src.replace(old, new)
    mod = types.ModuleType("seallink_verifier")
    mod.__file__ = os.path.abspath("tools/seallink_verifier.py")
    sys.modules["seallink_verifier"] = mod
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)
    import build_security_suite as bss  # noqa: E402  (binds the patched module)
    d = json.load(open("vectors/security-conformance.json", encoding="utf-8"))  # X2 compat: merged 3 shards
    n, mism = 0, []
    for c in d["cases"]:
        if c["runner"] not in ("verdict", "termination"):
            continue
        n += 1
        got = bss.execute_security_case(c)
        if got != (c["expected_verdict"], c["expected_refusal"]):
            mism.append((c["id"], got))
    # red-team probe under the same patched module
    probe = {}
    rt = os.path.join(HERE, "redteam_r23_3", "poc_24_contract_self_party_arbiter_and_termination.py")
    import io
    import contextlib
    buf = io.StringIO()
    g = {"__name__": "__main__", "__file__": rt, "__SOFT_FAILS": []}
    import ast
    tree = ast.parse(open(rt).read())

    class T(ast.NodeTransformer):
        def visit_Assert(self, node):  # soft asserts: keep running, outcomes are printed by the PoC itself
            return ast.Pass()
    tree = ast.fix_missing_locations(T().visit(tree))
    with contextlib.redirect_stdout(buf):
        try:
            exec(compile(tree, rt, "exec"), g)
        except SystemExit:
            pass
    for ln in buf.getvalue().splitlines():
        if ln.startswith("H4-06(3) verify_verdict party-as-moderator") or ln.startswith("NEW-S4-03 verify_termination after rotation (LIVE K_new)"):
            probe[ln.split(":")[0].strip()] = ln.split(":", 1)[1].strip()
    print(json.dumps({"variant": variant, "cases": n, "mismatches": mism, "probe": probe}))


def main() -> None:
    if len(sys.argv) > 2 and sys.argv[1] == "--child":
        child(sys.argv[2])
        return
    py = sys.executable
    res = {}
    for v in ("NONE", "V1", "V2", "V3", "V3T"):
        p = subprocess.run([py, "-P", "-s", "-B", os.path.abspath(__file__), "--child", v], capture_output=True, text=True, timeout=3600)
        line = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
        if not line:
            print(p.stdout[-2000:], p.stderr[-2000:])
            print("RESULT: NOT-CONFIRMED child run failed")
            sys.exit(2)
        res[v] = json.loads(line[-1])
        print(f"{v}: {res[v]['cases']} verdict/termination cases, mismatches={res[v]['mismatches']}, red-team probe={res[v]['probe']}")
    base_probe = res["NONE"]["probe"]
    ok = (all(not res[v]["mismatches"] for v in ("NONE", "V1", "V2", "V3"))
          and "REFUSE WIRE_SIGNATURE" in base_probe.get("H4-06(3) verify_verdict party-as-moderator", "")
          and "ADMIT" in res["V1"]["probe"].get("H4-06(3) verify_verdict party-as-moderator", "")
          and "ADMIT" in base_probe.get("NEW-S4-03 verify_termination after rotation (LIVE K_new)", "")
          and "REFUSE" in res["V2"]["probe"].get("NEW-S4-03 verify_termination after rotation (LIVE K_new)", ""))
    print("RESULT: " + ("CONFIRMED" if ok else "NOT-CONFIRMED") + (
        " neutralizing the D24-FIX-11 verdict moderator-disjointness (V1), live-rotated-key termination (V2) or ward-guardian "
        "arbiter exclusion (V3) leaves every published verdict/termination case passing, while the red-team probe shows the "
        "V1/V2 behaviour flips: no vector pins these SPEC-05:71/:85 MUSTs" if ok else " see output"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error")
        sys.exit(2)
