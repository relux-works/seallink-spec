"""C-SBUG010-TX13: cap (i) vs "missing tx13 MUST fail closed" ordering is code-only.

SPEC-04:241 (preamble of the inertness list): "... a 0x13 frame is completely inert ... if ANY of the following hold
(while missing tx13, missing referenced offer_tx without positive absence proof, or - strictly *after* all pre-b2_reg
checks pass - missing b2_reg ... MUST fail closed ORIGIN_STATUS_INCOMPLETE)". Only the b2_reg clause is gated on the
pre-b2_reg checks; "missing tx13" is stated unconditionally.
SPEC-04:242 (i) (D27-FIX-04.3): the >= 16 cap is "evaluated strictly BEFORE (ii)-(vi) and BEFORE inspecting T_offer or
b2_reg" -- tx13 availability is not mentioned.

Variant of row d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit: the 17th (capped) 0x13 is visible in
names[id/alice-v1].updates[] but its full tx13 is absent from chain.txs.
  reference           -> ADMIT_AUTONOMOUS (cap short-circuits before tx13 availability)
  cap removed         -> ORIGIN_STATUS_INCOMPLETE (missing tx13 fail-closed)
  pre-cap (16th) tx13 missing -> ORIGIN_STATUS_INCOMPLETE in both
CONFIRMED iff reference ADMITs the capped-missing-tx13 case while the literal preamble demands fail-closed.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

RID = "d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit"


def scenario() -> dict:
    row = C.load_case(RID, 1)
    c = copy.deepcopy(row)
    ch = c["inputs"]["chain"]
    u17 = ch["names"]["id/alice-v1"]["updates"][-1]
    ch["txs"].pop(u17["txid"])
    e = copy.deepcopy(row)
    che = e["inputs"]["chain"]
    u13s = [x for x in che["names"]["id/alice-v1"]["updates"] if str(x.get("opreturn_hex", "")).startswith("6a05534c4e4b13")]
    che["txs"].pop(u13s[-2]["txid"])
    return {"capped_17th_tx13_missing": list(C.run(c)), "precap_16th_tx13_missing": list(C.run(e))}


if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        if var == "cap_removed":
            import poc_c_sbug010_row_nondiscriminating as P

            C.install_mutant(P.CAP_OFF)
        print("VARIANT_JSON " + json.dumps(scenario()))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), ["reference", "cap_removed"])
    for k, v in res.items():
        print(f"{k:12s} {v}")
    ok = res["reference"]["capped_17th_tx13_missing"] == ["ADMIT_AUTONOMOUS", None] and res["reference"]["precap_16th_tx13_missing"] == ["REFUSE", "ORIGIN_STATUS_INCOMPLETE"]
    C.result(ok, "literal SPEC-04:241 preamble -> ORIGIN_STATUS_INCOMPLETE for any missing tx13; reference ADMITs once capped")
