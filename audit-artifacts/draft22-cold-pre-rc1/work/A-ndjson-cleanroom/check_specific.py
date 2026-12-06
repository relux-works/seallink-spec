#!/usr/bin/env python3
"""Task 2 specific checks (clean-room: corpus text + vectors; the reference NDJSON is used only to confirm).

Prints one 'CHECK <name>: CLEAN|ISSUE ...' line per check plus details.
Usage (repo root): PY check_specific.py
"""
import collections
import gzip
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
from derive_ndjson import jcs  # noqa: E402

OUT = []


def say(s):
    OUT.append(s)


def runners_lines():
    return open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()


def block(lines, start_pat, end_pat):
    s = next(i for i, l in enumerate(lines) if l.startswith(start_pat))
    e = next(i for i, l in enumerate(lines) if i > s and l.startswith(end_pat))
    return s, e


def main():
    L = runners_lines()
    ref_rows = [json.loads(x) for x in gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read().decode().splitlines()]
    by_suite = collections.defaultdict(list)
    for r in ref_rows:
        by_suite[r["suite"]].append(r)
    wire = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    ledger = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    cons = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    matrix = json.load(open("vectors/refusal-coverage-matrix.json", encoding="utf-8"))
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    traces = {n: json.load(open("vectors/%s" % n, encoding="utf-8")) for n in (
        "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json")}
    reg_codes = {c["code"] for c in json.load(open("registry/refusal-codes.json"))["codes"]}

    # ---- (1) device_signature_algorithms order ------------------------------------------------
    ln = next(i for i, l in enumerate(L) if l.startswith("- `device_signature_algorithms`"))
    listed = re.findall(r"`(owner_command_[a-z0-9_]+)`", L[ln])
    vec_keys = sorted(k for k in wire["device_signature_algorithms"] if k != "rule")
    ref_dsa = [r["id"].split("#", 1)[1] for r in by_suite["wire-jcs-and-hashes.json"] if r["id"].startswith("device_signature_algorithms#")]
    s72 = next(i for i, l in enumerate(L) if "sorted member key order for dict sections like `device_signature_algorithms`" in l)
    ok = listed == vec_keys == ref_dsa and "skipping non-vector `\"rule\"`" in L[ln]
    say("CHECK dsa_order: %s  RUNNERS.md:%d lists %s (sorted=%s); RUNNERS.md:%d 'sorted member key order'; vector keys sorted=%s; reference order=%s" % (
        "CLEAN" if ok else "ISSUE", ln + 1, listed, listed == sorted(listed), s72 + 1, vec_keys, ref_dsa))

    # ---- (2) log_entry_digests row count / skip rule -------------------------------------------
    ln = next(i for i, l in enumerate(L) if "`log_entry_digests`" in l and l.strip().startswith("- `log_entry_digests`"))
    led = wire["artifact_and_log_primitives"]["log_entry_digests"]
    rule_text = L[ln].strip()
    stated = "for `entry_*` members only" in rule_text and "skipping non-vector `\"input_content_addr\"`" in rule_text
    ref_led = [r["id"] for r in by_suite["wire-jcs-and-hashes.json"] if r["id"].startswith("artifact_and_log_primitives.log_entry_digests#")]
    want = ["artifact_and_log_primitives.log_entry_digests#" + k for k in sorted(led) if k.startswith("entry_")]
    say("CHECK log_entry_digests: %s  RUNNERS.md:%d %r; vector keys=%s; RUNNERS rows=%d; reference rows=%d %s" % (
        "CLEAN" if stated and ref_led == want else "ISSUE", ln + 1, rule_text, sorted(led), len(want), len(ref_led), ref_led == want))

    # ---- (3) claim_obj_golden#0 ----------------------------------------------------------------
    ln = next(i for i, l in enumerate(L) if l.startswith("- `claim_obj_golden`"))
    cog = wire["claim_obj_golden"]
    jcs_ok = jcs(cog["claim_obj"]) == cog["canonical_jcs"]
    oid_ok = hashlib.sha256(cog["canonical_jcs"].encode()).hexdigest() == cog["object_id"]
    key_ok = re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", cog["claim_obj"]["key"]) is not None and set(cog["claim_obj"]) == {"key", "value"}
    ref_c = [r for r in by_suite["wire-jcs-and-hashes.json"] if r["id"] == "claim_obj_golden#0"]
    say("CHECK claim_obj_golden: %s  RUNNERS.md:%d %r; JCS(claim_obj)==canonical_jcs:%s; SHA256(canonical_jcs)==object_id (SPEC-01 SL-WIRE-011 unsigned object):%s; ClaimObject key grammar (SPEC-01:148):%s; reference row=%s" % (
        "CLEAN" if jcs_ok and oid_ok and key_ok and len(ref_c) == 1 and ref_c[0]["verdict"] == "PASS" else "ISSUE",
        ln + 1, L[ln].strip()[:120], jcs_ok, oid_ok, key_ok, jcs(ref_c[0]) if ref_c else None))
    say("      note: vector carries no expected field; PASS = 'golden reproduced' (RUNNERS.md:%d); object_id is recomputable from SPEC-01 alone" % (ln + 1))

    # ---- (4) trace-02 step-5 / step-7 ----------------------------------------------------------
    t2 = traces["trace-02-guardian-succession-assent.json"]["name_recovery_positive_traces"]
    ba, bb = t2["branch_a_timely_0x10_cancel_restores_b1"], t2["branch_b_post_delay_recovery_promotes_b3"]
    l5 = next(i for i, l in enumerate(L) if "`trace-02#step-5`" in l and "verify_origin_and_status" in l)
    l7 = next(i for i, l in enumerate(L) if "`trace-02#step-7`" in l and "verify_origin_and_status" in l)
    ref5 = next(r for r in ref_rows if r["id"] == "trace-02#step-5")
    ref7 = next(r for r in ref_rows if r["id"] == "trace-02#step-7")
    ok = (ba.get("expected_verdict") == "ADMIT_WARD" == bb.get("expected_verdict") and "asserting `expected_verdict`" in L[l5]
          and "asserting `expected_verdict`" in L[l7] and ref5["verdict"] == ref7["verdict"] == "ADMIT_WARD")
    say("CHECK trace02_step5_7_pinned: %s  vector branch_a.expected_verdict=%r branch_b.expected_verdict=%r; RUNNERS.md:%d/%d assert expected_verdict; reference=%s/%s" % (
        "CLEAN" if ok else "ISSUE", ba.get("expected_verdict"), bb.get("expected_verdict"), l5 + 1, l7 + 1, ref5["verdict"], ref7["verdict"]))

    # ---- (5) trace step counts and id format ---------------------------------------------------
    counts = {
        "trace-01-mail-offline-revoke.json": len(traces["trace-01-mail-offline-revoke.json"]["steps"]),
        "trace-02-guardian-succession-assent.json": 3 + 1 + 4,  # assent_verdicts[0..2], co_tenant, 4 recovery rows (§6.2 manifest)
        "trace-03-delegation-pool-single-use.json": 6 + 1 + 2,  # child_1 a..f, atomic rollback, child_2 x2 (§6.3 manifest)
        "trace-04-agent-guardian-intake.json": len(traces["trace-04-agent-guardian-intake.json"]["steps"]),
    }
    assert len(traces["trace-02-guardian-succession-assent.json"]["assent_verdicts"]) == 3
    c1 = traces["trace-03-delegation-pool-single-use.json"]["child_1_trace"]
    assert len([k for k in c1 if k.startswith("step_")]) == 6
    stated = {}
    for i, l in enumerate(L):
        m = re.search(r"`(trace-0\d)-[a-z0-9-]+\.json` \(`(\d+)` NDJSON rows: `trace-0\d#step-1\.\.(\d+)`\)", l)
        if m:
            stated[m.group(1)] = (int(m.group(2)), int(m.group(3)), i + 1)
    s393 = next(i for i, l in enumerate(L) if "trace-01#step-1..4`, `trace-02#step-1..8`, `trace-03#step-1..9`, `trace-04#step-1..4`" in l)
    bad = []
    for suite, n in counts.items():
        tid = suite[:8]
        ids = [r["id"] for r in by_suite[suite]]
        want = ["%s#step-%d" % (tid, k) for k in range(1, n + 1)]
        if ids != want or stated.get(tid, (None, None))[:2] != (n, n):
            bad.append((suite, n, stated.get(tid), ids))
    say("CHECK trace_step_counts_ids: %s  derived counts=%s; RUNNERS §6 stated=%s; RUNNERS.md:%d states 4/8/9/4; reference ids contiguous '<trace-0N>#step-<n>' %s" % (
        "CLEAN" if not bad else "ISSUE", list(counts.values()), {k: v[:2] for k, v in stated.items()}, s393 + 1, "ok" if not bad else bad))

    # ---- (6) matrix id = case["code"] ----------------------------------------------------------
    mrows = by_suite["refusal-coverage-matrix.json"]
    ok = ([r["id"] for r in mrows] == [c["code"] for c in matrix["cases"]]
          and all(r["verdict"] == "REFUSE" and r["refusal_code"] == c["expected_refusal"] == c["code"] for r, c in zip(mrows, matrix["cases"]))
          and len({c["code"] for c in matrix["cases"]}) == len(matrix["cases"]) == 90 and {c["code"] for c in matrix["cases"]} == reg_codes)
    say("CHECK matrix_id_is_code: %s  90 rows, id==case.code in array order, verdict REFUSE, refusal_code==expected_refusal==code, codes unique and == registry (90)" % ("CLEAN" if ok else "ISSUE"))

    # ---- (7) FAIL only for predicate_matches with expected false -------------------------------
    fails = [r["id"] for r in ref_rows if r["verdict"] == "FAIL"]
    want = ["predicate_matches#" + it["id"] for it in cons["predicate_matches"] if it["expected"] is False]
    say("CHECK fail_only_predicate_matches_false: %s  reference FAIL rows=%d, predicate_matches expected=false=%d, equal=%s" % (
        "CLEAN" if fails == want else "ISSUE", len(fails), len(want), fails == want))

    # ---- (8) direct-suite section names (RUNNERS §5.1-§5.3 vs vectors) -------------------------
    def documented(start, end):
        s, e = block(L, start, end)
        top, nested = {}, {}
        cur = None
        for i in range(s, e):
            l = L[i]
            m = re.match(r"^- `([A-Za-z0-9_.]+)(\[\])?`", l)
            if m:
                cur = m.group(1)
                top[cur] = i + 1
                for t in re.findall(r"`([A-Za-z0-9_]+)\[\]`", l[m.end():]):
                    nested.setdefault(cur, {})[t] = i + 1
                continue
            m = re.match(r"^  - `([A-Za-z0-9_]+)(\[\])?`", l)
            if m and cur:
                nested.setdefault(cur, {})[m.group(1)] = i + 1
        return top, nested

    meta = {"description", "suite", "version"}
    issues = []
    for (start, end, doc, name) in (("### 5.1", "### 5.2", wire, "wire-jcs-and-hashes.json"),
                                    ("### 5.2", "### 5.3", ledger, "ledger-scripts-and-opreturn.json"),
                                    ("### 5.3", "---", cons, "constraints-and-schemas.json")):
        top, nested = documented(start, end)
        # dotted top names (e.g. namecoin_consensus_retargets.mainnet_archival) -> (parent, child)
        top_parents = {}
        for t, lno in top.items():
            if "." in t:
                p, c = t.split(".", 1)
                top_parents.setdefault(p, lno)
                nested.setdefault(p, {})[c] = lno
            else:
                top_parents[t] = lno
        vec_top = set(doc) - meta
        doc_absent = sorted(t for t in top_parents if t not in doc)
        undocumented = sorted(t for t in vec_top if t not in top_parents)
        say("  %s: documented top sections=%d, vector top sections=%d, documented-but-absent=%s, present-but-undocumented=%s" % (
            name, len(top_parents), len(vec_top), doc_absent, undocumented))
        for p, kids in sorted(nested.items()):
            if p not in doc or not isinstance(doc[p], dict):
                continue
            vk = set(doc[p])
            absent = sorted(k for k in kids if k not in vk)
            undoc = sorted(k for k in vk if k not in kids)
            if absent or undoc:
                say("    %s.%s: documented-but-absent=%s (RUNNERS.md:%s), present-without-own-bullet=%s" % (
                    name, p, absent, [kids[a] for a in absent], undoc))
            if absent:
                issues.append((name, p, absent, [kids[a] for a in absent]))
        if doc_absent or undocumented:
            issues.append((name, doc_absent, undocumented))
    aux = [i + 1 for i, l in enumerate(L) if "mainnet_auxpow_archival" in l]
    say("  draft.21 L-3 'mainnet_auxpow_archival' mentions in RUNNERS: %s" % (aux or "none"))
    say("CHECK direct_section_names: %s  %s" % ("CLEAN" if not issues else "ISSUE", issues or "all documented sections exist and all vector sections documented"))

    # ---- (9) verdict determinacy for security & matrix -----------------------------------------
    enum = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "REFUSE", "UNCERTAIN"}
    undet = []
    for c in sec["cases"]:
        v, r = c.get("expected_verdict", "<missing>"), c.get("expected_refusal", "<missing>")
        if v not in enum or ("expected_refusal" not in c):
            undet.append((c["id"], "missing/unknown expected field", v, r))
        elif v == "REFUSE" and (r not in reg_codes):
            undet.append((c["id"], "REFUSE without registered code", v, r))
        elif v != "REFUSE" and r is not None:
            undet.append((c["id"], "non-REFUSE with non-null refusal", v, r))
        elif c["runner"] in ("session_lifecycle", "multi_step_journal", "sibling_rows_replay", "restart_recovery") and v != "ADMIT":
            undet.append((c["id"], "step-array runner top-level != ADMIT (RUNNERS.md:179)", v, r))
    for c in matrix["cases"]:
        if c.get("expected_refusal") not in reg_codes or "expected_verdict" in c:
            undet.append((c["code"], "matrix case not a single registered refusal", c.get("expected_verdict"), c.get("expected_refusal")))
    vc = collections.Counter(c["expected_verdict"] for c in sec["cases"])
    say("CHECK verdict_determinacy: %s  security cases=%d %s; matrix cases=%d; undetermined=%d %s" % (
        "CLEAN" if not undet else "ISSUE", len(sec["cases"]), dict(vc), len(matrix["cases"]), len(undet), undet[:10]))
    say("      security doc total_cases field=%s, len(cases)=%d; ids unique=%s; max id len=%d" % (
        sec.get("total_cases"), len(sec["cases"]), len({c['id'] for c in sec['cases']}) == len(sec["cases"]), max(len(c["id"]) for c in sec["cases"])))

    # ---- (10) (suite,id) uniqueness + per-suite counts ------------------------------------------
    keys = [(r["suite"], r["id"]) for r in ref_rows]
    dup = [k for k, n in collections.Counter(keys).items() if n > 1]
    say("CHECK row_key_uniqueness: %s  %d rows, %d duplicate (suite,id) keys; per-suite=%s" % (
        "CLEAN" if not dup else "ISSUE", len(keys), len(dup), {s: len(v) for s, v in by_suite.items()}))
    sys.stdout.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
