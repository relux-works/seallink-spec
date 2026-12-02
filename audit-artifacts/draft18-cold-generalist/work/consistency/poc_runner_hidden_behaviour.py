#!/usr/bin/env python3
"""PoC (consistency, proposed MEDIUM): expected verdicts that cannot be derived from RUNNERS.md.

vectors/RUNNERS.md:8 promises a clean-room runner can execute 100% of vectors "strictly from spec/,
schemas/, registry/, and this document without reading any reference implementation"; ADR-037
(decisions/ADR-037-*.md, Decision 1) makes "zero Python-only opaque fixture modes" an rc1 gate.

A. journal_cas_fence (RUNNERS.md:204) is documented as a *declarative* test: Replica A is initialised from
   (journal_id, chain_scope, external_witness, write_token, initial_entries), "optionally executes
   replica_b_advance", then appends (append_kind, append_body). The executor
   (tools/build_security_suite.py:1269-1294) ignores every input except journal_id and hard-codes
   "replica B fences token 1->2 and appends; replica A appends recovery". The only case
   (d8-g7-11-concurrent-writer-cas-fenced-journal-fenced) supplies just journal_id and expects
   JOURNAL_FENCED - which, per the documented contract (no replica_b_advance => no fencing, no append
   specified), is not derivable. Shown below: a schema-valid, documented no-fence configuration is still
   refused JOURNAL_FENCED by the reference harness.
B. Inputs used by vectors, accepted by the closed runner contract, read by the executor and verdict-
   determining, but absent from RUNNERS.md (neither the runner row nor the §2 defaults table):
     init_verifier.binding_profile      (RUNNERS.md:149)  3 cases; expected ORIGIN_UNVERIFIED comes only
                                        from the harness mapping `except ValueError -> ORIGIN_UNVERIFIED`
                                        (tools/build_security_suite.py:60-61); SPEC-02 §1.2 defines no
                                        refusal for an invalid LedgerBindingProfile
     statement.expected_rp_id           (RUNNERS.md:158)  1 case
     issuer_role.require_custody_chain  (RUNNERS.md:154)  1 case
C. multi_step_journal step kinds: RUNNERS.md:201 enumerates 11 step kinds; the schema enum has 13 and the
   vectors use the undocumented kinds `log_checkpoint` and `migration`.

Fix: document A's real (fixed) scenario or make the executor honour the declared inputs and give the case
explicit replica_b_advance/append_*; add the B inputs (with semantics/defaults and the refusal for an
invalid binding profile) to RUNNERS.md; list all 13 step kinds with their per-step fields.
"""
import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def runners_rows():
    rows = {}
    for i, ln in enumerate(open("vectors/RUNNERS.md", encoding="utf-8"), 1):
        m = re.match(r"^\| `([a-z0-9_]+)` \| (Matrix|Security|Both) \| (.*?) \| (.*?) \| (.*) \|$", ln.rstrip("\n"))
        if m:
            rows[m.group(1)] = (i, ln)
    return rows


def main() -> int:
    from _common import make_validator_registry, schemas
    from jsonschema import Draft202012Validator
    import build_security_suite as bss
    import seallink_ref as sl

    reg, _ = make_validator_registry()
    rc_id = schemas()["schemas/runner-contract.schema.json"]["$id"]
    v_case = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=reg)
    rows = runners_rows()
    doc_text = open("vectors/RUNNERS.md", encoding="utf-8").read()
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    results = []

    # ---- A. journal_cas_fence
    jcf = [c for c in sec if c["runner"] == "journal_cas_fence"]
    print(f"[A] RUNNERS.md:{rows['journal_cas_fence'][0]}: {rows['journal_cas_fence'][1][:220]}...")
    print(f"[A] journal_cas_fence cases: {[(c['id'], sorted(c['inputs']), c['expected_refusal']) for c in jcf]}")
    case = copy.deepcopy(jcf[0])
    jid = case["inputs"]["journal_id"]
    gen = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    c0 = sl.journal_commit_init(jid, "main", gen)
    case["inputs"].update({
        "chain_scope": ["main", gen],
        "write_token": 1,
        "external_witness": {"journal_id": jid, "network": "main", "genesis": gen, "pos": 0,
                             "commitment": c0, "active_write_token": 1},
        "append_kind": "boundary",
        "append_body": {"block_height": 1, "block_hash": gen, "header_time": 1700000000},
    })  # documented contract: no replica_b_advance => replica A holds the active token => append should succeed
    errs = list(v_case.iter_errors(case))
    got = bss.execute_security_case(copy.deepcopy(case))
    print(f"[A] documented no-fence configuration schema-valid: {not errs}; reference harness verdict: {got}")
    a_ok = (len(jcf) == 1 and sorted(jcf[0]["inputs"]) == ["journal_id"] and not errs and got == ("REFUSE", "JOURNAL_FENCED"))
    results.append(a_ok)

    # ---- B. undocumented verdict-determining inputs
    sect2 = doc_text[doc_text.index("## 2. Explicit Verifier Defaults"):doc_text.index("### 2.1")]
    for runner, key in (("init_verifier", "binding_profile"), ("statement", "expected_rp_id"),
                        ("issuer_role", "require_custody_chain")):
        line_no, row = rows[runner]
        documented = f"`{key}`" in row or f"`{key}`" in sect2
        used = [c for c in sec if c["runner"] == runner and key in c["inputs"]]
        flips = []
        for c in used:
            c2 = copy.deepcopy(c)
            del c2["inputs"][key]
            got2 = bss.execute_security_case(c2)
            if got2 != (c["expected_verdict"], c["expected_refusal"]):
                flips.append((c["id"], (c["expected_verdict"], c["expected_refusal"]), got2))
        print(f"[B] {runner}.{key}: documented in RUNNERS.md:{line_no} row or §2 = {documented}; "
              f"used in {len(used)} cases; verdict changes when the (undocumented) input is dropped: {len(flips)}")
        for f in flips:
            print(f"      {f}")
        results.append(not documented and len(flips) > 0)

    # ---- C. multi_step_journal step kinds
    line_no, row = rows["multi_step_journal"]
    m = re.search(r"operations \((.*?)\) asserting", row)
    doc_kinds = set(re.findall(r"`([a-z_]+)`", m.group(1)))
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]
    sch_kinds = set(rc["MultiStepJournalStep"]["properties"]["kind"]["enum"])
    used = {}
    for c in sec:
        if c["runner"] == "multi_step_journal":
            for st in c["inputs"]["steps"]:
                used[st["kind"]] = used.get(st["kind"], 0) + 1
    undoc_used = {k: n for k, n in used.items() if k not in doc_kinds}
    print(f"[C] RUNNERS.md:{line_no} documents {len(doc_kinds)} step kinds; schema enum {len(sch_kinds)}; "
          f"schema-only {sorted(sch_kinds - doc_kinds)}; used-but-undocumented {undoc_used}")
    results.append(bool(undoc_used))

    if all(results):
        print("CONFIRMED: journal_cas_fence ignores its documented declarative inputs (hard-coded JOURNAL_FENCED), "
              "3 runner inputs that decide 5 verdicts are undocumented, and 2 used step kinds are undocumented")
        return 0
    print(f"NOT REPRODUCED ({results})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
