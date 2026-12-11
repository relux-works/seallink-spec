#!/usr/bin/env python3
"""Slice F / claim 7: recompute every file-derivable count claimed by README.md, CHANGELOG.md (draft.27 entry),
CONFORMANCE.md, vectors/RUNNERS.md and conformance/floor.json.  (speclint run-time check counts 555/4,125/25,737
are only compared for cross-document consistency, not re-executed.)

Usage: python3 -I check_counts.py [REPO_ROOT]
Ends with RESULT: CONFIRMED if any count mismatch is found (listed), else RESULT: REFUTED.
"""
import collections
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
mismatch = []


def J(rel):
    return json.loads((ROOT / rel).read_text("utf-8"))


def check(label, got, want):
    ok = got == want
    print(f"  [{'ok' if ok else 'MISMATCH'}] {label}: measured={got!r} claimed={want!r}")
    if not ok:
        mismatch.append(f"{label}: measured={got!r} claimed={want!r}")


print("== registries / schemas")
regs = sorted(p.name for p in (ROOT / "registry").glob("*.json"))
check("registry/*.json files", len(regs), 10)
check("schemas/*.schema.json files", len(list((ROOT / "schemas").glob("*.schema.json"))), 15)
check("conformance/schemas/*.schema.json files", len(list((ROOT / "conformance/schemas").glob("*.schema.json"))), 2)
rc = J("registry/refusal-codes.json")
codes = [c["code"] for c in rc["codes"]] if "codes" in rc else None
check("refusal codes (registry)", len(codes), 90)
ot = J("registry/object-types.json")
types = [t["type"] for t in ot["types"]]
check("object types (registry)", len(types), 39)
check("object types unique", len(set(types)), 39)
kr = J("registry/key-roles.json")
roles = kr.get("roles")
check("key roles (README: 25)", len(roles), 25)
st = J("registry/service-types.json")
stypes = st.get("standard_types")
check("service types (README: 9)", len(stypes), 9)
cons = J("registry/constraints.json")
preds = cons.get("predicates")
check("constraint predicates (README: 7)", len(preds), 7)
acts = J("registry/actions.json")
check("profile actions (README: 7)", len(acts.get("actions")), 7)
check("actions carrying arg_types (CHANGELOG: all 7)", sum(1 for a in acts["actions"] if "arg_types" in a), 7)
arts = J("registry/artifact-schemes.json")
check("artifact schemes (README: 5)", len(arts.get("schemes")), 5)
loc = J("registry/locator-schemes.json")
allowed = loc.get("allowed_schemes") or loc.get("schemes")
check("forbidden locator schemes (README: 20)", len(loc.get("forbidden_schemes")), 20)
print(f"  [info] allowed locator schemes: {sorted(a['scheme'] if isinstance(a, dict) else a for a in allowed) if allowed else '?'}")

print("== SL-* rule declarations (11 SPEC/PROFILE docs, speclint declaration grammar)")
RULE_ID_RE = re.compile(r"`(SL-[A-Z]+-\d{3})`")
declared, referenced = {}, set()
docs = sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted((ROOT / "profiles").glob("PROFILE-*.md"))
for p in docs:
    for n, line in enumerate(p.read_text("utf-8").splitlines(), 1):
        ids = []
        m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|", line)
        if m:
            ids.append(m.group(1))
        for grp in re.findall(r"\(([^()\n]+?)\)", line):
            if re.search(r",\s*`(?:decided|open)`", grp):
                ids += [r for r in RULE_ID_RE.findall(grp) if r not in ids]
        for r in ids:
            declared.setdefault(r, []).append(f"{p.relative_to(ROOT)}:{n}")
        referenced.update(RULE_ID_RE.findall(line))
dups = {r: v for r, v in declared.items() if len(v) > 1}
check("unique declared SL-* rules", len(declared), 123)
check("duplicate declarations", len(dups), 0)
all_refs = set()
for p in [ROOT / x for x in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md")] + docs:
    all_refs.update(re.findall(r"\bSL-[A-Z]+-\d{3}\b", p.read_text("utf-8")))
check("SL-* IDs referenced in normative md but undeclared", sorted(all_refs - set(declared)), [])
inv = (ROOT / "archive/rule-inventory.md").read_text("utf-8")
inv_rows = {m.group(1) for m in re.finditer(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|", inv, re.M)}
check("archive/rule-inventory.md per-rule rows == declared", sorted(inv_rows ^ set(declared)), [])

print("== vector suites")
vec = sorted(p.name for p in (ROOT / "vectors").glob("*.json"))
check("vectors/*.json suites", len(vec), 11)
fl = J("conformance/floor.json")
check("floor.required_vector_suites == vectors/*.json", fl["required_vector_suites"], vec)
mat = J("vectors/refusal-coverage-matrix.json")
mcases = mat["cases"]
check("matrix cases", len(mcases), 90)
check("matrix covers every registered code exactly once", sorted(c["code"] for c in mcases), sorted(codes))
mmod = collections.Counter(c.get("module", "core") for c in mcases)
check("matrix module split", dict(sorted(mmod.items())),
      dict(sorted({"core": 85, "artifact-notarization": 2, "bearer-sessions": 1, "service-migration": 1, "federated-screening": 1}.items())))
matrix_runners = collections.Counter(c["runner"] for c in mcases)

shards = {
    "security-conformance-01-wire-identity-origin.json": (1516, 40.51),
    "security-conformance-02-logs-contracts-spv.json": (1425, 48.16),
    "security-conformance-03-grants-sessions-modules.json": (1067, 39.35),
}
mods, refuse, total, sec_runners = collections.Counter(), 0, 0, collections.Counter()
shard_mib = {}
for name, (n_claim, mib_claim) in shards.items():
    p = ROOT / "vectors" / name
    size = p.stat().st_size
    d = json.loads(p.read_text("utf-8"))
    cs = d["cases"]
    check(f"{name} cases (total_cases field {d.get('total_cases')})", len(cs), n_claim)
    mib = round(size / 1048576, 2)
    shard_mib[name] = (size, mib)
    check(f"{name} size MiB ({size} B)", mib, mib_claim)
    total += len(cs)
    for c in cs:
        mods[c.get("module", "core")] += 1
        if c.get("expected_verdict") == "REFUSE":
            refuse += 1
        sec_runners[c["runner"]] += 1
    del d, cs
check("security cases total", total, 4008)
check("security module split", dict(sorted(mods.items())), dict(sorted({"core": 3085, "artifact-notarization": 342,
      "federated-screening": 167, "bearer-sessions": 159, "service-migration": 149, "webauthn-fido2": 106}.items())))
check("security direct REFUSE cases", refuse, 2869)
check("floor.min_security_cases", fl["min_security_cases"], total)
check("floor.min_security_refuse_cases", fl["min_security_refuse_cases"], refuse)
check("floor.min_matrix_cases", fl["min_matrix_cases"], len(mcases))
check("floor.min_object_types", fl["min_object_types"], len(types))
check("floor.min_refusal_codes", fl["min_refusal_codes"], len(codes))
check("floor.min_unique_rule_ids", fl["min_unique_rule_ids"], len(declared))
check("floor.min_schemas (schemas/ only)", fl["min_schemas"], 15)
check("floor.min_normative_docs (SPEC+PROFILE)", fl["min_normative_docs"], len(docs))

# RUNNERS.md suite-inventory size bound per shard
runners_md = (ROOT / "vectors/RUNNERS.md").read_text("utf-8").splitlines()
for i, line in enumerate(runners_md, 1):
    m = re.match(r"^\| `(security-conformance-0\d-[a-z-]+\.json)` .*\(`<= (\d+) MiB`\)", line)
    if m:
        size, mib = shard_mib[m.group(1)]
        cap = int(m.group(2))
        ok = size <= cap * 1048576
        print(f"  [{'ok' if ok else 'MISMATCH'}] RUNNERS.md:{i} claims {m.group(1)} <= {cap} MiB; actual {mib} MiB ({size} B)")
        if not ok:
            mismatch.append(f"RUNNERS.md:{i}: {m.group(1)} claimed <= {cap} MiB but is {mib} MiB ({size} B)")

print("== traces / NDJSON rows")
steps = {}
for m in re.finditer(r"^- \*\*§6\.(\d) `(trace-0\d-[a-z0-9-]+\.json)` \(`(\d+)` NDJSON rows", "\n".join(runners_md), re.M):
    steps[m.group(2)] = int(m.group(3))
t1 = J("vectors/trace-01-mail-offline-revoke.json"); t2 = J("vectors/trace-02-guardian-succession-assent.json")
t3 = J("vectors/trace-03-delegation-pool-single-use.json"); t4 = J("vectors/trace-04-agent-guardian-intake.json")
# manifest consistency: trace-01/04 steps[] arrays; trace-02 = 3 assent_verdicts + 1 co-tenant + 2x2 recovery branches;
# trace-03 = 6 child_1_trace step_* + atomic_quota_rollback + 2 child_2 invocations
derived = {
    "trace-01-mail-offline-revoke.json": len(t1["steps"]),
    "trace-02-guardian-succession-assent.json": len(t2["assent_verdicts"]) + 1 + 2 * len([k for k in t2["name_recovery_positive_traces"] if k.startswith("branch_")]),
    "trace-03-delegation-pool-single-use.json": len([k for k in t3["child_1_trace"] if k.startswith("step_")]) + 1 + len([k for k in t3["child_2_issuer_revocation"] if k.endswith("_invocation")]),
    "trace-04-agent-guardian-intake.json": len(t4["steps"]),
}
print(f"  [info] RUNNERS §6 declared trace rows: {steps}; derived from trace files: {derived}")
check("trace step rows (RUNNERS §6 vs files)", derived, steps)
check("trace step rows == 4/8/9/4 (RUNNERS §7.2)", [steps[k] for k in sorted(steps)], [4, 8, 9, 4])

w = J("vectors/wire-jcs-and-hashes.json")
a = w["artifact_and_log_primitives"]


def n_items(v):
    return len(v) if isinstance(v, list) else 1


wire_rows = (len(w["jcs_positive"]) + len(w["jcs_negative"]) + len(w["jcs_html_escaping_goldens"]) + 1 + 1
             + len(w["rfc9162_consistency_proofs"]) + 2 + len(w["three_hashes_and_signatureset"]["negative_signaturesets"])
             + len([k for k in w["device_signature_algorithms"] if k != "rule"]) + len(w["ed25519_speccheck"])
             + len(w["fido2_wire_checks"]) + 1 + len(w["journal_commit_vectors"]["steps"]))
for k, v in a.items():
    if k == "rules":
        continue
    if k == "log_entry_digests":
        wire_rows += len([x for x in v if x.startswith("entry_")])
    else:
        wire_rows += n_items(v)
l = J("vectors/ledger-scripts-and-opreturn.json")
ledger_rows = (len(l["bip68_csv_golden"]) + len(l["cast_to_bool_checks"]) + 1 + len(l["merkle_batch_0x02"]["proofs"]) + 1
               + len(l["namecoin_consensus_retargets"]["mainnet_archival"])
               + sum(len(v) for v in l["namecoin_prefix_scripts"].values())
               + len(l["opreturn_criticality"]) + len(l["opreturn_frames"]) + len(l["opreturn_ignored"])
               + len(l["opreturn_negative"]) + len(l["script_policies"]) + len(l["script_policies_negative"]))
c = J("vectors/constraints-and-schemas.json")
cons_rows = sum(len(v) for k, v in c.items() if isinstance(v, list))
direct = wire_rows + ledger_rows + cons_rows
rows = direct + len(mcases) + total + sum(steps.values())
print(f"  [info] direct rows: wire={wire_rows} ledger={ledger_rows} constraints={cons_rows} -> {direct}")
check("canonical NDJSON rows (direct + matrix + security + trace steps)", rows, 4584)

print("== runners (RUNNERS.md §4 tables vs vectors)")
txt = "\n".join(runners_md)
head = re.search(r"^## 4\. Runner Execution Contracts \(`(\d+)` Security / `(\d+)` Matrix Runners\)", txt, re.M)
sub = [(m.group(1), int(m.group(2))) for m in re.finditer(r"^### (4\.\d) .*\(`(\d+)` runners\)", txt, re.M)]
tab = {}
cur = None
for line in runners_md:
    m = re.match(r"^### (4\.\d) ", line)
    if m:
        cur = m.group(1)
    elif line.startswith("## ") and cur:
        cur = None
    if cur:
        m = re.match(r"^\| `([a-z0-9_]+)` \| (Matrix|Security|Both) \|", line)
        if m:
            tab[m.group(1)] = (cur, m.group(2))
per_sub = collections.Counter(v[0] for v in tab.values())
for s, n in sub:
    check(f"RUNNERS §{s} heading runner count", per_sub[s], n)
sec_doc = sorted(k for k, v in tab.items() if v[1] in ("Security", "Both"))
mat_doc = sorted(k for k, v in tab.items() if v[1] in ("Matrix", "Both"))
check("RUNNERS §4 heading: security runners (table rows Security|Both)", len(sec_doc), int(head.group(1)))
check("RUNNERS §4 heading: matrix runners (table rows Matrix|Both)", len(mat_doc), int(head.group(2)))
check("security runners used in shards == documented Security|Both", sorted(sec_runners), sec_doc)
check("matrix runners used in matrix == documented Matrix|Both", sorted(matrix_runners), mat_doc)
inv_line = next(l for l in runners_md if l.startswith("| `refusal-coverage-matrix.json`"))
m = re.search(r"\(`(\d+)` runners;", inv_line)
check("RUNNERS §1 matrix runner count", len(matrix_runners), int(m.group(1)))
m = re.search(r"span all `(\d+)` runners", txt)
check("RUNNERS §1 shards span N runners", len(sec_runners), int(m.group(1)))

print("== floor.json vs README/CHANGELOG mutation numbers")
mk = fl["mutation_min_sites"]
check("verifier sites sum", sum(mk["verifier"].values()), 4764)
check("ref sites sum", sum(mk["ref"].values()), 1390)
check("adapter sites sum", sum(mk["adapter"].values()), 193)
check("all sites", sum(sum(v.values()) for v in mk.values()), 6347)
check("vectors_only verifier all floor", fl["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"], 84.5)
check("vectors_only ref all floor", fl["mutation_min_kill_pct"]["vectors_only"]["ref"]["all"], 29.8)
check("4048/4764 pct", round(100 * 4048 / 4764, 2), 84.97)
check("426/1390 pct", round(100 * 426 / 1390, 2), 30.65)
check("verifier per-mode kills sum (517+1177+963+1391)", 517 + 1177 + 963 + 1391, 4048)
check("ref per-mode kills sum (113+112+154+47)", 113 + 112 + 154 + 47, 426)
for mode, k, n, claimed in (("boundary", 517, 575, 89.91), ("logic", 1177, 1378, 85.41), ("wrong-code", 963, 1076, 89.50),
                            ("refusal-return", 1391, 1735, 80.17)):
    check(f"verifier {mode} pct", round(100 * k / n, 2), claimed)
    check(f"verifier {mode} >= per-mode floor {fl['mutation_min_kill_pct']['vectors_only']['verifier'][mode]}",
          100 * k / n >= fl["mutation_min_kill_pct"]["vectors_only"]["verifier"][mode], True)
for mode, k, n, claimed in (("boundary", 113, 353, 32.01), ("logic", 112, 273, 41.03), ("refusal-return", 154, 570, 27.02),
                            ("wrong-code", 47, 194, 24.23)):
    check(f"ref {mode} pct", round(100 * k / n, 2), claimed)
    check(f"ref {mode} >= per-mode floor {fl['mutation_min_kill_pct']['vectors_only']['ref'][mode]}",
          100 * k / n >= fl["mutation_min_kill_pct"]["vectors_only"]["ref"][mode], True)
check("floor min_vector_checks / min_exec_checks / min_schema_checks", (fl["min_vector_checks"], fl["min_exec_checks"], fl["min_schema_checks"]), (555, 4125, 25737))

print("\nMISMATCHES:" if mismatch else "\nMISMATCHES: none")
for x in mismatch:
    print("  -", x)
print("RESULT: CONFIRMED" if mismatch else "RESULT: REFUTED")
