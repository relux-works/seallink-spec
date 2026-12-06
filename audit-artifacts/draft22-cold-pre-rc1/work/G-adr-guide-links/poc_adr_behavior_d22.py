#!/usr/bin/env python3
"""Slice G behavioural re-check on SealLink v1.0.0-draft.22 (supersedes the draft.21 slice-C poc_adr_behavior.py).

Why a new script: the draft.21 PoC never reads decisions/ at all. It only checks that the reference executor behaves
as the SPEC says (ADMIT / ORIGIN_STATUS_INCOMPLETE / DEVICE_UNAUTHORIZED) and hard-codes, in its docstring, the
draft.21 ADR sentences that said otherwise. On draft.22 the reference still behaves per spec, so it still prints
CONFIRMED although the ADR sentences were rewritten. This script pairs every behavioural observation with the
CURRENT ADR sentence (exact substring on the cited line) and the outcome that sentence implies, and reports a
divergence only when the CURRENT text and the observed reference behaviour disagree.

  C-01  ADR-033:28 now: `presented_manifests = None` defaults to `{}` and falls back to `chain.manifests`/cache
        -> implies ADMIT when the manifests are only in chain.manifests.
  C-11  ADR-019:29 / ADR-020:33 now: calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T`
        -> implies NOT ADMIT when the opening is withheld (no capacity/1, no 0x10).
  C-14  ADR-022:30 now: foreign verifiers refuse own-host-only kinds even when link.grant-signed with DEVICE_UNAUTHORIZED.
  G-D02  ADR-027:31 now: "Tip `NAME_EXPIRED` is enforced on terminal pages" -> implies no tip-expiry refusal on a
        non-terminal page (`has_more == true`). Published vector d14-b08-tier2-post-fu-bridging-exact-expiry-refuse is a
        `has_more == true` page that MUST refuse NAME_EXPIRED (PROFILE-artifact-v1.md:70 "on **every** page").

Uses tools/build_security_suite.execute_security_case (slice G is not clean-room); never writes bytecode.
Run from repo root:  <venv-python> -B audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/poc_adr_behavior_d22.py [--only C-01,C-11,C-14,G-D02]
Ends with one RESULT line: CONFIRMED (exit 0) if at least one CURRENT ADR sentence contradicts reference behaviour,
NOT-CONFIRMED (exit 1) otherwise, exit 2 on error.
"""
import copy
import glob
import json
import os
import sys

sys.dont_write_bytecode = True  # never write .pyc files into the audited tree


def adr_line(n, ln):
    with open(glob.glob(f"decisions/ADR-{n:03d}-*.md")[0], encoding="utf-8") as f:
        return f.read().split("\n")[ln - 1]


def main():
    sys.path.insert(0, os.path.join(os.getcwd(), "tools"))
    import build_security_suite as bss  # noqa: E402

    sel = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else {"C-01", "C-11", "C-14", "G-D02"}
    with open("vectors/security-conformance.json", encoding="utf-8") as f:
        cases = {c["id"]: c for c in json.load(f)["cases"]}
    diverge = {}

    if "C-01" in sel:
        q = "(`presented_manifests = None` defaults to `{}` and falls back to `chain.manifests`/cache; explicit inline keys fail closed)"
        present = q in adr_line(33, 28)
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
            c["inputs"]["steps"] = steps
            return c

        n = bss.execute_security_case(derived(True))
        k = bss.execute_security_case(derived(False))
        # multi-step cases return ('ADMIT', None) when every step matched its want_* outcome
        observed_admit = n == ("ADMIT", None)
        print(f"[C-01] current ADR-033:28 quote present: {present}; implies ADMIT with manifests only in chain.manifests")
        print(f"[C-01] reference: presented_manifests=None + chain.manifests -> step ADMIT matched: {observed_admit}; "
              f"control (manifests nowhere) -> REFUSE MANIFEST_UNAVAILABLE matched: {k == ('ADMIT', None)}")
        diverge["C-01"] = not (present and observed_admit)

    if "C-11" in sel:
        q = "calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T` (`block_times[h_promo] >= T`)"
        present = q in adr_line(19, 29) and q in adr_line(20, 33)
        agree = True
        for cid in ("d10-h5-post-majority-0x0c-handover-admits-autonomous", "d7-bnd-emancipation-handover-seq2-2-updates-autonomous",
                    "d11-bnd-p2maj-exact-boundary-admit", "d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit"):
            c = cases[cid]
            ob = c["inputs"]["origin_bundle"]
            assert "capacity_record" not in ob and "534c4e4b10" not in json.dumps(c["inputs"]["chain"])
            c2 = copy.deepcopy(c)
            c2["inputs"]["origin_bundle"].pop("opened_majority_unix", None)
            c2["inputs"]["origin_bundle"].pop("majority_salt_hex", None)
            r = bss.execute_security_case(c2)
            print(f"[C-11] {cid}: published {c['expected_verdict']}; opening withheld -> reference {r}")
            agree &= r[0] != "ADMIT" and not r[0].startswith("ADMIT")
        print(f"[C-11] current ADR-019:29 + ADR-020:33 quote present: {present}; implies NOT ADMIT when T is withheld; reference agrees: {agree}")
        diverge["C-11"] = not (present and agree)

    if "C-14" in sel:
        q = "AND ALL own-host-only `statement_kind ∈ {\"config-section\", \"root-rotate\", \"root-cancel\"}` (even when `link.grant`-signed) with `DEVICE_UNAUTHORIZED`**"
        present = q in adr_line(22, 30)
        c = cases["d17-mut-stmt-foreign-own-host-kind-refuse"]
        r_foreign = bss.execute_security_case(copy.deepcopy(c))
        print(f"[C-14] current ADR-022:30 quote present: {present}; implies REFUSE DEVICE_UNAUTHORIZED at a foreign verifier; reference {r_foreign}")
        diverge["C-14"] = not (present and r_foreign == ("REFUSE", "DEVICE_UNAUTHORIZED"))

    if "G-D02" in sel:
        q = "Tip `NAME_EXPIRED` is enforced on terminal pages,"
        present = q in adr_line(27, 31)
        out = []
        contradicted = False
        for cid in ("d14-b08-tier2-post-fu-bridging-exact-expiry-refuse", "d17-dec5-tier2-terminal-page-unconditional-expiry-refuse"):
            c = cases[cid]
            page = c["inputs"].get("page", {})
            r = bss.execute_security_case(copy.deepcopy(c))
            hm = page.get("has_more")
            out.append(f"{cid}: page.has_more={hm}, published {c['expected_verdict']} {c.get('expected_refusal')}, reference {r}")
            if hm is True and r == ("REFUSE", "NAME_EXPIRED") and c.get("expected_refusal") == "NAME_EXPIRED":
                contradicted = True
        for o in out:
            print(f"[G-D02] {o}")
        print(f"[G-D02] current ADR-027:31 quote present: {present}; ADR scopes tip NAME_EXPIRED to terminal pages; "
              f"a non-terminal page refusing NAME_EXPIRED exists: {contradicted}")
        diverge["G-D02"] = present and contradicted

    for k_, v in sorted(diverge.items()):
        print(f"   {k_}: {'CURRENT ADR SENTENCE CONTRADICTS BEHAVIOUR' if v else 'current ADR sentence agrees with reference behaviour'}")
    bad = sorted(k_ for k_, v in diverge.items() if v)
    ok = sorted(k_ for k_, v in diverge.items() if not v)
    if bad:
        print(f"RESULT: CONFIRMED current ADR text contradicts reference/vector behaviour for {bad}; agrees for {ok}")
        return 0
    print(f"RESULT: NOT-CONFIRMED current ADR sentences agree with reference behaviour for {ok}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error while running PoC: {type(e).__name__}: {e}")
        sys.exit(2)
