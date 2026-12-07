#!/usr/bin/env python3
"""G-0x PoC: draft.24 (D24-FIX-12 / F-42, M-11) changed the agent/session quota debits in
registry/constraints.json (:75 count, :87 duration) and profiles/PROFILE-agent-v1.md:106 (checkpoint now debits 1
start; halt debits 0 on count AND duration, missing max_wall_sec on halt admits), but left spec/SPEC-06:69
unchanged ("`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` ONLY when unit == starts ...;
`seallink/duration` -> max_duration_sec -> max_wall_sec, failing closed if absent"). Models both normative
readings on the canonical multi-step vector d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered.
Clean-room (corpus + vectors only). Exit 0 CONFIRMED / 1 / 2."""
import json, subprocess, sys
def L(p, rev=None):
    t = subprocess.run(["git", "show", f"{rev}:{p}"], capture_output=True, text=True).stdout if rev else open(p, encoding="utf-8").read()
    return t.split("\n")
def main():
    s69, s69_23 = L("spec/SPEC-06-grants-and-delegation.md")[68], L("spec/SPEC-06-grants-and-delegation.md", "945e99c")[68]
    spec_count = "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == \"starts\"`, else `1`" in s69
    spec_dur = "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent" in s69
    reg = json.load(open("registry/constraints.json")); reg23 = json.loads("\n".join(L("registry/constraints.json", "945e99c")))
    def formula(r, kind):
        for k in r["standard_quota_kinds"]:
            if k.get("kind") == kind: return k.get("reserve_formula", "")
        return ""
    f_count, f_dur = formula(reg, "seallink/count"), formula(reg, "seallink/duration")
    f_count23, f_dur23 = formula(reg23, "seallink/count"), formula(reg23, "seallink/duration")
    prof = L("profiles/PROFILE-agent-v1.md")[105]
    prof_ok = "`op = \"checkpoint\"`) reserve `1` unit" in prof and "`op = \"halt\"` reserves **`0`** units on BOTH `seallink/count`" in prof
    print(f"SPEC-06:69 (draft.24) count rule 'checkpoint/halt -> 0 when starts': {spec_count}; duration 'failing closed if absent' (no halt exception): {spec_dur}; both clauses byte-identical in draft.23 SPEC-06:69 (line edited elsewhere in draft.24): {all(c in s69_23 for c in ['`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == \"starts\"`, else `1`', '`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent'])}")
    print(f"registry/constraints.json seallink/count reserve_formula: {f_count!r}\n    (draft.23: {f_count23!r})")
    print(f"registry/constraints.json seallink/duration reserve_formula: {f_dur[:160]!r}\n    (draft.23: {f_dur23[:120]!r})")
    print(f"PROFILE-agent-v1.md:106 checkpoint debits 1, halt 0 on count AND duration: {prof_ok}")
    # ---- models: returns (verdict, refusal) per step given quotas {duration: max 100 s, starts: max 2}
    def run(model, steps):
        used = {"dur": 0, "starts": 0}; out = []
        for op, wall in steps:
            if model == "SPEC-06:69":
                dc = 0 if op in ("checkpoint", "halt") else 1
                if wall is None: out.append(("REFUSE", "QUOTA_EXCEEDED")); continue
                dd = int(wall)
            else:  # registry/constraints.json + PROFILE-agent-v1.md:106
                dc = 0 if op == "halt" else 1
                if op == "halt": dd = 0
                elif wall is None: out.append(("REFUSE", "QUOTA_EXCEEDED")); continue
                else: dd = int(wall)
            if used["starts"] + dc > 2 or used["dur"] + dd > 100: out.append(("REFUSE", "QUOTA_EXCEEDED")); continue
            used["starts"] += dc; used["dur"] += dd; out.append(("ADMIT", None))
        return out
    case = None
    for line in open("vectors/security-conformance.json", encoding="utf-8"):
        if '"id":"d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered"' in line:
            case = json.loads(line.strip().rstrip(",")); break
    steps, want = [], []
    for s in case["inputs"]["steps"]:
        a = s["invocation"]["payload"]["arguments"]
        steps.append((a["op"], a.get("max_wall_sec"))); want.append((s.get("want_verdict"), s.get("want_refusal")))
    qs = case["inputs"]["steps"][0]["bundle"]["grants"][0]["payload"]["capabilities"][0]["quotas"]
    print(f"vector quotas: {[(q['kind'], q['unit'], q['max']) for q in qs]}; steps: {steps}")
    r_spec, r_reg = run("SPEC-06:69", steps), run("registry", steps)
    for i, (st, w, a, b) in enumerate(zip(steps, want, r_spec, r_reg)):
        print(f"  step {i} {st}: vector wants {w} | SPEC-06:69 -> {a} | registry+PROFILE -> {b}")
    disc = [i for i, (w, a) in enumerate(zip(want, r_spec)) if (w[0], w[1]) != a]
    reg_ok = all((w[0], w[1]) == b for w, b in zip(want, r_reg))
    if spec_count and spec_dur and prof_ok and "op') == 'halt'" in f_count and disc and reg_ok:
        print(f"RESULT: CONFIRMED SPEC-06:69 (debit clauses unchanged since draft.23) contradicts registry/constraints.json:75/:87 and PROFILE-agent-v1.md:106 (changed in draft.24); following SPEC-06:69 fails canonical vector d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered at step(s) {disc} (halt without max_wall_sec -> QUOTA_EXCEEDED instead of ADMIT), while the registry/profile reading reproduces all {len(want)} expected step outcomes")
        return 0
    print("RESULT: NOT-CONFIRMED"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
