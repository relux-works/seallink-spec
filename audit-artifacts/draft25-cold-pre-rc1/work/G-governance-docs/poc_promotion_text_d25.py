#!/usr/bin/env python3
"""Item 8 (draft.25): rcN -> v1.0.0 promotion policy text vs §4.1 normalization, SPEC-00 §5.1, and the gate.
 (a) CONFORMANCE.md:70 exception (1) permits label-only diffs on the 41 pinned files (which include vectors/RUNNERS.md),
     yet the same paragraph says "Zero changes are permitted anywhere under `vectors/**`". §4.1 item 4 forces RUNNERS.md
     lines 1 and 3 to carry the target tag, so promotion MUST change vectors/RUNNERS.md (shown by applying the clean-room
     §4.1 rule to HEAD's RUNNERS.md relabelled as an rc).
 (b) SPEC-00:121 still carries the draft.24 errata carve-out ("strictly non-normative editorial errata outside the 41
     normative files and `vectors/` may land only if all hashes ... remain byte-identical"), which CONFORMANCE.md:70
     (whole-tree allowlist: zero changes to decisions/**, tools/**, .github/**, GUIDE-01 prose) now forbids.
 (c) GUIDE-01: text lists the header bump as an allowed exception; the gate (white-box) requires it.
 (d) Evidence / Maturity transition rule (D25-FIX-02): present in CONFORMANCE.md:70 only; SPEC-00 §5.1(4) unchanged
     ("independently tracks"); 11/11 headers still `prose`/`vectors`; no tool checks the header value (white-box grep).
Usage: python -I poc_promotion_text_d25.py [<checkout>]. RESULT CONFIRMED if (a) or (b) holds."""
import os, re, subprocess, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
os.chdir(ROOT)
def L(p): return open(p, encoding="utf-8").read().split("\n")
def find(lines, needle):
    return [i for i, l in enumerate(lines, 1) if needle in l]
res = {}
try:
    C = L("CONFORMANCE.md"); S0 = L("spec/SPEC-00-architecture.md"); R = L("vectors/RUNNERS.md")
    p = find(C, "Promotion & Change Policy")[0]; t = C[p - 1]
    exc1 = "(1) exact release-label metadata-only diffs across the 41 pinned normative files" in t
    zero_vec = "Zero changes are permitted anywhere under `vectors/**`" in t
    item1 = [l for l in C if l.strip().startswith("`CONFORMANCE.md`, `OPEN-QUESTIONS.md`")][0]
    runners_pinned = "`vectors/RUNNERS.md`" in item1
    print(f"(a) CONFORMANCE.md:{p} exception (1) for the 41 pinned files: {exc1}; vectors/RUNNERS.md is one of the 41 (§4.1 item 1): {runners_pinned}")
    print(f"    CONFORMANCE.md:{p} 'Zero changes are permitted anywhere under `vectors/**`': {zero_vec}")
    print(f"    vectors/RUNNERS.md:1 = {R[0]!r}; :3 = {R[2]!r}")
    # simulate rc1 -> v1.0.0 with the §4.1 RUNNERS rule (clean-room)
    rc_text = "\n".join(R).replace("(`v1.0.0-draft.25`)", "(`v1.0.0-rc1`)").replace("- **Version:** `1.0.0-draft.25`", "- **Version:** `1.0.0-rc1`")
    def norm_runners(text, bare):
        a, b = f"(`v{bare}`)", f"- **Version:** `{bare}`"
        return (text.count(a), text.count(b))
    cnt_unchanged = norm_runners(rc_text, "1.0.0")
    fin_text = rc_text.replace("(`v1.0.0-rc1`)", "(`v1.0.0`)").replace("- **Version:** `1.0.0-rc1`", "- **Version:** `1.0.0`")
    cnt_bumped = norm_runners(fin_text, "1.0.0")
    print(f"    §4.1 item 4 on an UNCHANGED rc1 RUNNERS.md at tag v1.0.0: label counts {cnt_unchanged} (count==1 required -> digest fails closed)")
    print(f"    §4.1 item 4 on a relabelled RUNNERS.md at tag v1.0.0: label counts {cnt_bumped}; bytes differ from rc1: {fin_text != rc_text}")
    res["a"] = exc1 and zero_vec and runners_pinned and cnt_unchanged == (0, 0) and cnt_bumped == (1, 1)
    # (b) SPEC-00 errata carve-out vs whole-tree allowlist
    s = find(S0, "Release Freeze (`v1.0.0-rc1` -> `v1.0.0`)")[0]; st = S0[s - 1]
    carve = "strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical" in st
    forb = [x for x in ["`decisions/**`", "`tools/**`", "`.github/**`", "`ALLOWED_SIGNERS`", "(zero prose edits)"] if x in t]
    only = "(4) non-normative `README.md` / `CHANGELOG.md` ONLY" in t
    s0_lists_allowlist = any(k in st for k in ["decisions/**", "whole-tree", "README.md", "GUIDE-01"])
    old = subprocess.run(["git", "show", "58ab5b5:CONFORMANCE.md"], capture_output=True, text=True).stdout
    old_may = "Strictly non-normative editorial errata (informative guides, ADRs, CI maintenance outside the 41 normative files and `vectors/`) MAY land before `v1.0.0`" in old
    print(f"(b) SPEC-00:{s} errata carve-out present: {carve}; SPEC-00:{s} mentions the whole-tree allowlist / decisions/** / README / GUIDE-01: {s0_lists_allowlist}")
    print(f"    CONFORMANCE.md:{p} forbids {forb}; non-normative exceptions limited to README/CHANGELOG: {only}")
    print(f"    draft.24 CONFORMANCE.md:70 had the matching 'MAY land' errata clause (removed in draft.25): {old_may}")
    res["b"] = carve and only and len(forb) >= 3 and not s0_lists_allowlist
    # (c) GUIDE-01
    guide_txt = "(2) exact single `` - **Version:** `<bare>` `` header-line bump on `guides/GUIDE-01-custody-and-signers.md` (zero prose edits)" in t
    req_words = bool(re.search(r"GUIDE-01[^.;]*(MUST|REQUIRED)", t))
    g = open("tools/verify_rc1_gate.py", encoding="utf-8").read()
    gate_req = "version mismatch in {label}: found" in g and "_normalize_guide01_version(g_cur_bytes, tag[1:], tag)" in g
    print(f"(c) CONFORMANCE.md:{p} lists the GUIDE-01 bump as an allowed exception: {guide_txt}; states it is REQUIRED: {req_words}; gate (white-box) refuses an un-bumped GUIDE-01: {gate_req}")
    res["c"] = guide_txt and not req_words and gate_req
    # (d) maturity transition rule
    mrule = "MUST be set to `dual-impl` at `v1.0.0-rc1`" in t
    s0m = find(S0, "Each specification document independently tracks its empirical maturity")
    s0rule = any("dual-impl` at `v1.0.0-rc1" in l or "MUST be set to `dual-impl`" in l for l in S0)
    mats = {}
    for f in sorted(os.listdir("spec")) + ["../profiles/PROFILE-agent-v1.md", "../profiles/PROFILE-artifact-v1.md", "../profiles/PROFILE-mail-v1.md"]:
        pth = os.path.normpath(os.path.join("spec", f))
        m = re.search(r"^- \*\*Evidence / Maturity:\*\* `([^`]+)`", open(pth, encoding="utf-8").read(), re.M)
        if m: mats[pth] = m.group(1)
    enforce = [f for f in ["tools/verify_rc1_gate.py", "tools/speclint.py"] if re.search(r"Maturity[^\n]{0,80}dual-impl|dual-impl[^\n]{0,80}Maturity", open(f, encoding="utf-8").read())]
    print(f"(d) CONFORMANCE.md:{p} maturity transition rule: {mrule}; SPEC-00:{s0m} 'independently tracks' unchanged, SPEC-00 states the rule: {s0rule}")
    print(f"    current headers: {sorted(set(mats.values()))} on {len(mats)} files; tools checking header value == dual-impl: {enforce or 'none'} (speclint only checks presence)")
    res["d"] = mrule and not s0rule and not enforce
    for k, v in res.items(): print(f"[{k}] {'HOLDS' if v else 'not reproduced'}")
    if res["a"] or res["b"]:
        print(f"RESULT: CONFIRMED promotion text conflicts: {', '.join(k for k, v in res.items() if v)} — CONFORMANCE.md:{p} freezes all of vectors/** while §4.1 forces RUNNERS.md labels to change; SPEC-00:{s} keeps an errata carve-out the draft.25 whole-tree allowlist forbids")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED"); sys.exit(1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
