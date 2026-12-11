"""C-SBUG028-ROWS (verification, expected REFUTED = rows are sound): the two D27 SBUG-028 rows really pin the new rule.

For each row (missing / empty proof_path on a depth-1 seal-mode session seed) re-seed the SAME session with the
valid persisted proof_path of the base fixture ([{grant_id, issuance_txid}] taken from the base invocation's
proof_path) -> must ADMIT; with a wrong-length (2-entry) or wrong-ID path -> must REFUSE SESSION_INVALID (SPEC-06:191
"absent, empty, or mismatched in length/IDs"). Also replays the draft.26 behaviour (conditional check) via a mutant to
show the rows would have ADMITted before the fix (i.e. they discriminate D27-FIX-04.2).
CONFIRMED iff a row is non-discriminating or a control deviates from the prose.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

D26_COND = ("""        if not isinstance(proof_path, list) or len(proof_path) != len(exp_chain) or any(""",
            """        if (isinstance(proof_path, list) and proof_path) and (len(proof_path) != len(exp_chain) or any(""")
D26_COND2 = ("""            for pe, (e_gid, e_env, allow_b, e_nrec, e_row_op) in zip(proof_path, exp_chain)
        ):
            return fail""", """            for pe, (e_gid, e_env, allow_b, e_nrec, e_row_op) in zip(proof_path, exp_chain)
        )):
            return fail""")


def scenario() -> dict:
    import build_refusal_matrix as rm

    good_pp = copy.deepcopy(rm._base_invocation_fixture()["invocation"]["payload"]["proof_path"])
    out = {}
    for rid in ("d27-sbug028-bearer-session-missing-proof-path-refuse", "d27-sbug028-bearer-session-empty-proof-path-refuse"):
        c = C.load_case(rid, 3)
        out[rid] = list(C.run(c))
        (tok_h, sess), = c["inputs"]["journal"]["sessions"].items()
        for tag, pp in (("valid", good_pp), ("len2", good_pp + good_pp), ("wrong_id", [dict(good_pp[0], grant_id="11" * 32)])):
            cc = copy.deepcopy(c)
            cc["inputs"]["journal"]["sessions"][tok_h]["proof_path"] = copy.deepcopy(pp)
            out[f"{rid}::{tag}"] = list(C.run(cc))
    return out


if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        if var == "draft26_conditional":
            C.install_mutant([D26_COND, D26_COND2])
        print("VARIANT_JSON " + json.dumps(scenario()))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), ["reference", "draft26_conditional"])
    bad = []
    for k, v in res["reference"].items():
        exp = ["ADMIT", None] if k.endswith("::valid") else ["REFUSE", "SESSION_INVALID"]
        print(f"reference {k:72s} {v}  (prose {exp})  | draft26-style {res['draft26_conditional'][k]}")
        if v != exp:
            bad.append(k)
    for rid in ("d27-sbug028-bearer-session-missing-proof-path-refuse", "d27-sbug028-bearer-session-empty-proof-path-refuse"):
        if res["draft26_conditional"][rid] == res["reference"][rid]:
            bad.append(rid + " (non-discriminating vs draft.26 behaviour)")
    C.result(bool(bad), "deviations: " + repr(bad))
