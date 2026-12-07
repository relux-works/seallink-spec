#!/usr/bin/env python3
"""G-0x PoC: draft.24 (D24-FIX-12 / F-30) changed the statement-head anti-rollback rule in SPEC-03:102 to a
cross-class rule (device seq >= max(prev_device_seq, prev_role_seq); role equal-seq must equal the latest committed
head across BOTH classes). The normative runner contract (vectors/RUNNERS.md:178, :217) and the closed schema
description (schemas/invocation.schema.json statement-head body) still state the draft.23 per-signer_class rule, and
no vector discriminates the two. Pure model + vector scan; no implementation code. Run from repo root.
Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
import hashlib, json, re, subprocess, sys
def line(path, n): return open(path, encoding="utf-8").read().split("\n")[n - 1]
def git_line(rev, path, needle):
    for i, l in enumerate(subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True).stdout.split("\n"), 1):
        if needle in l: return i, l
    return None, ""
def main():
    s03 = line("spec/SPEC-03-identity-and-custody.md", 102)
    new_rule = "a **`device`** statement MUST satisfy `seq >= max(prev_device_seq, prev_role_seq)`" in s03
    role_eq = "at equal `seq`, `statement_id` MUST equal the latest committed head" in s03
    keyed = "per **`(issuer.name, issuer.registration, statement_kind, scope_key)`** tracking per-class heads" in s03
    r178 = line("vectors/RUNNERS.md", 178); r217 = line("vectors/RUNNERS.md", 217)
    run178 = "`statement-head` monotonic `seq` per `(issuer, statement_kind, signer_class, scope_key)`" in r178
    run217 = "`statement-head` monotonic `seq` per `signer_class`" in r217
    sch = json.load(open("schemas/invocation.schema.json", encoding="utf-8"))
    desc = json.dumps(sch)
    schema_old = "Monotonic anti-rollback statement sequence watermark per (issuer_name, issuer_registration, statement_kind, signer_class, scope_key)" in desc
    g01 = "`statement-head` monotonicity is scoped per `(issuer, statement_kind, signer_class, scope_key)`" in open("guides/GUIDE-01-custody-and-signers.md", encoding="utf-8").read()
    i23, l23 = git_line("945e99c", "spec/SPEC-03-identity-and-custody.md", "statement-head")
    d23_perclass = "issuer.registration, statement_kind, signer_class, scope_key)`" in l23
    print(f"SPEC-03:102 (draft.24) cross-class device rule: {new_rule}; role equal-seq-vs-latest-head rule: {role_eq}; key without signer_class: {keyed}")
    print(f"SPEC-03:{i23} (draft.23) per-signer_class key: {d23_perclass}")
    print(f"RUNNERS.md:178 per-(issuer,kind,signer_class,scope) monotonic seq: {run178}; RUNNERS.md:217 'per signer_class': {run217}")
    print(f"schemas/invocation.schema.json statement-head description per (..., signer_class, ...): {schema_old}; GUIDE-01:101 same wording: {g01}")
    # ---- models
    def runners_rule(state, cls, seq, sid):
        hw = state.get(cls)
        if hw and (seq < hw[0] or (seq == hw[0] and sid != hw[1])): return "REFUSE MANIFEST_ROLLBACK"
        state[cls] = (seq, sid); return "ADMIT"
    def spec03_rule(state, cls, seq, sid):
        pd, pr, latest = state.get("device"), state.get("role"), state.get("latest")
        if cls == "device":
            m = max([x[0] for x in (pd, pr) if x] or [0])
            if (pd or pr) and (seq < m or (seq == m and (latest is None or sid != latest[1]))): return "REFUSE MANIFEST_ROLLBACK"
        else:
            if pr and (seq < pr[0] or (seq == pr[0] and (latest is None or sid != latest[1]))): return "REFUSE MANIFEST_ROLLBACK"
        state[cls] = (seq, sid); state["latest"] = (seq, sid); return "ADMIT"
    scen = {"S1 role seq=10 committed, then device seq=5": [("role", 10, "A"), ("device", 5, "B")],
            "S2 role 5(A), device 7(B), role 5(A) re-presented": [("role", 5, "A"), ("device", 7, "B"), ("role", 5, "A")]}
    div = 0
    for k, seq in scen.items():
        a, b = {}, {}
        ra = [runners_rule(a, *x) for x in seq]; rb = [spec03_rule(b, *x) for x in seq]
        print(f"{k}: RUNNERS:178 -> {ra[-1]} | SPEC-03:102 -> {rb[-1]}")
        div += ra[-1] != rb[-1]
    # ---- vector scan: does any vector discriminate?
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    n_stmt_cases = n_multi_class = n_disc = 0
    for c in sec["cases"]:
        steps = c.get("inputs", {}).get("steps") if isinstance(c.get("inputs"), dict) else None
        if not isinstance(steps, list): continue
        st = [s for s in steps if isinstance(s, dict) and s.get("kind") == "statement" and isinstance(s.get("statement"), dict)]
        if len(st) < 2: continue
        n_stmt_cases += 1
        groups = {}
        for s in st:
            p = s["statement"].get("payload", {})
            key = (json.dumps(p.get("issuer", {}).get("name")), p.get("statement_kind"), json.dumps(p.get("subject", p.get("scope", "")), sort_keys=True)[:200])
            cls = "device" if s.get("device_proof") else "role"
            sid = hashlib.sha256(json.dumps(p, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            groups.setdefault(key, []).append((cls, int(p.get("seq", 0)), sid))
        for g in groups.values():
            if len({x[0] for x in g}) > 1: n_multi_class += 1
            a, b = {}, {}
            if [runners_rule(a, *x) for x in g] != [spec03_rule(b, *x) for x in g]: n_disc += 1
    print(f"vector scan: {len(sec['cases'])} security cases; {n_stmt_cases} cases with >=2 statement steps; {n_multi_class} same-scope groups mixing role+device; groups where the two rules diverge: {n_disc}")
    # ---- (b) sibling: migration source_journal_pos watermark (SPEC-07:43 / SPEC-06:212 6-tuple vs RUNNERS.md 4-tuple)
    s07 = open("spec/SPEC-07-services-and-portability.md", encoding="utf-8").read(); s06 = open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
    six = "`(holder_name, holder_registration, service_type, label, source_name, source_registration)`"
    four = "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos`"
    run = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    run4 = [i for i, l in enumerate(run, 1) if four in l]
    s07_23 = subprocess.run(["git", "show", "945e99c:spec/SPEC-07-services-and-portability.md"], capture_output=True, text=True).stdout
    print(f"(b) SPEC-07 6-tuple watermark: {six in s07}; SPEC-06 6-tuple: {six in s06}; draft.23 SPEC-07 had the 4-tuple: {'per-`(holder_name, service_type, label, source_name)` monotonic' in s07_23}")
    print(f"(b) RUNNERS.md lines still stating the 4-tuple: {run4}")
    mig_disc = 0; mig_cases = 0
    for c in sec["cases"]:
        blob = json.dumps(c)
        if "holder_registration" not in blob: continue
        mig_cases += 1; tuples = {}
        def w(o):
            if isinstance(o, dict):
                if "holder_name" in o and "source_name" in o:
                    tuples.setdefault((o.get("holder_name"), o.get("service_type"), o.get("label"), o.get("source_name")), set()).add((json.dumps(o.get("holder_registration"), sort_keys=True), json.dumps(o.get("source_registration"), sort_keys=True)))
                for v in o.values(): w(v)
            elif isinstance(o, list):
                for v in o: w(v)
        w(c); mig_disc += sum(1 for v in tuples.values() if len(v) > 1)
    print(f"(b) vector scan: {mig_cases} migration cases carry registrations; same 4-tuple with different registrations (would discriminate): {mig_disc}")
    adr22 = open("decisions/ADR-022-statement-model-foreign-devices-and-salted-profiles.md", encoding="utf-8").read()
    print(f"echoes: ADR-022 keeps 'signer-class-partitioned `statement-head`': {'signer-class-partitioned `statement-head`' in adr22}; ADR-032 keeps the 4-tuple: {'per-`(holder_name, service_type, label, source_name)` monotonic' in open('decisions/ADR-032-four-proof-service-migration-and-receipt-key-parity.md', encoding='utf-8').read()}")
    ok = new_rule and run178 and run217 and schema_old and div == 2 and six in s07 and bool(run4)
    if ok:
        print(f"RESULT: CONFIRMED SPEC-03:102 (draft.24) imposes a cross-class statement-head rule while RUNNERS.md:178/:217 and the invocation.schema.json statement-head description keep the draft.23 per-signer_class rule; 2/2 scenarios diverge (RUNNERS ADMIT vs SPEC-03 REFUSE MANIFEST_ROLLBACK) and {n_disc} vectors discriminate; sibling: RUNNERS.md:{run4} keeps the draft.23 4-tuple migration watermark vs the 6-tuple of SPEC-07:43/SPEC-06:212 ({mig_disc} discriminating vectors)")
        return 0
    print("RESULT: NOT-CONFIRMED anchors or divergence not reproduced"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
