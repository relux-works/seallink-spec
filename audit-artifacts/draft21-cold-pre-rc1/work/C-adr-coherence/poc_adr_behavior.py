#!/usr/bin/env python3
"""Slice C behavioural corroboration (reference verifier, tools/; slice C may read tools/).

Each check derives a scenario from a published vector, runs it through the reference executor
(tools/build_security_suite.execute_security_case) and compares the outcome with what the ADR sentence
would require. The findings themselves are anchored in normative text (see check_adr_claims.py); this
script shows the divergence is behavioural, not just wording.

  C-01  ADR-033:28 "fail-closed if presented_manifests is None" -- vector d16-mut-session-executor-ref-all-refusal-paths,
        steps open + use-ok, presented manifests moved into chain.manifests, presented_manifests=None.
        Spec (SPEC-06:190, SPEC-03 §4, RUNNERS.md:117): ADMIT. ADR: fail closed.
        Control: same without the manifests anywhere -> MANIFEST_UNAVAILABLE.
  C-11/C-12  ADR-019:29 / ADR-020:33 "State-4 adults never need the majority_unix opening (except the 0x10 rule)" --
        4 published ADMIT_AUTONOMOUS calendar-majority vectors (no capacity/1, no 0x10) with the opening withheld.
        Spec (SPEC-04:40,177): the exemption covers capacity/1 paths only -> T is still needed. ADR: still ADMIT.
  C-14  ADR-022:30 "accepting only link.grant ..." at foreign verifiers -- vector d17-mut-stmt-foreign-own-host-kind-refuse
        (link.grant-signed config-section): ADMIT at a local verifier, DEVICE_UNAUTHORIZED at a foreign one.
        Spec (SPEC-03:103): own-host-only kinds are refused at foreign verifiers even when link.grant-signed. ADR: accepted.

Run from repo root with the venv python. Ends with one RESULT line. Exit: 0 all confirmed, 1 otherwise, 2 error.
Usage: poc_adr_behavior.py [--only C-01,C-11,C-14]
"""
import copy
import json
import os
import sys

sys.dont_write_bytecode = True  # never write .pyc files into the audited tree


def main():
    sys.path.insert(0, os.path.join(os.getcwd(), "tools"))
    import build_security_suite as bss  # noqa: E402

    sel = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else {"C-01", "C-11", "C-14"}
    with open("vectors/security-conformance.json", encoding="utf-8") as f:
        cases = {c["id"]: c for c in json.load(f)["cases"]}
    results = {}

    if "C-01" in sel:
        base = cases["d16-mut-session-executor-ref-all-refusal-paths"]

        def derived(merge_into_chain):
            c = copy.deepcopy(base)
            steps = c["inputs"]["steps"][:2]
            st = steps[1]
            assert st["label"] == "use-ok" and st["want_verdict"] == "ADMIT"
            pres = st.pop("manifests")
            if merge_into_chain:
                st["chain"].setdefault("manifests", {}).update(pres)
            else:
                st["want_verdict"], st["want_refusal"] = "REFUSE", "MANIFEST_UNAVAILABLE"
            assert "manifests" not in c["inputs"]
            c["inputs"]["steps"] = steps
            return c

        b = bss.execute_security_case(copy.deepcopy(base))
        n = bss.execute_security_case(derived(True))
        k = bss.execute_security_case(derived(False))
        print(f"[C-01] published case {base['id']}: {b}")
        print(f"[C-01] presented_manifests=None, manifests in chain.manifests -> step verdict matched ADMIT: {n == ('ADMIT', None)}")
        print(f"[C-01] control: presented_manifests=None, manifests nowhere -> step matched REFUSE MANIFEST_UNAVAILABLE: {k == ('ADMIT', None)}")
        results["C-01"] = b == n == k == ("ADMIT", None)

    if "C-11" in sel:
        ok = True
        for cid in ("d10-h5-post-majority-0x0c-handover-admits-autonomous", "d7-bnd-emancipation-handover-seq2-2-updates-autonomous",
                    "d11-bnd-p2maj-exact-boundary-admit", "d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit"):
            c = cases[cid]
            ob = c["inputs"]["origin_bundle"]
            assert "capacity_record" not in ob and "534c4e4b10" not in json.dumps(c["inputs"]["chain"])
            base_r = bss.execute_security_case(copy.deepcopy(c))
            c2 = copy.deepcopy(c)
            c2["inputs"]["origin_bundle"].pop("opened_majority_unix", None)
            c2["inputs"]["origin_bundle"].pop("majority_salt_hex", None)
            mod_r = bss.execute_security_case(c2)
            print(f"[C-11] {cid}: expected {c['expected_verdict']}; reference with opening {base_r}; opening withheld {mod_r}")
            ok &= base_r == (c["expected_verdict"], None) and mod_r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
        results["C-11"] = ok

    if "C-14" in sel:
        c = cases["d17-mut-stmt-foreign-own-host-kind-refuse"]
        r_foreign = bss.execute_security_case(copy.deepcopy(c))
        c2 = copy.deepcopy(c)
        c2["inputs"]["is_foreign_service"] = False
        r_local = bss.execute_security_case(c2)
        print(f"[C-14] {c['id']}: foreign verifier {r_foreign} (expected {c['expected_verdict']} {c['expected_refusal']}); local verifier {r_local}")
        results["C-14"] = r_foreign == ("REFUSE", "DEVICE_UNAUTHORIZED") and r_local == ("ADMIT", None)

    for k_, v in sorted(results.items()):
        print(f"   {k_}: {'CONFIRMED' if v else 'NOT-CONFIRMED'}")
    if results and all(results.values()):
        print(f"RESULT: CONFIRMED reference behaviour contradicts the ADR sentences for {sorted(results)}")
        return 0
    print(f"RESULT: NOT-CONFIRMED {sorted(k_ for k_, v in results.items() if not v)}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"ERROR: {type(e).__name__}: {e}")
        print("RESULT: NOT-CONFIRMED error while running PoC")
        sys.exit(2)
