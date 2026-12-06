#!/usr/bin/env python3
"""Verified-clean checks for slice B (draft.23). Each line prints PASS/FAIL with the measured numbers.
Clean-room: RUNNERS, schemas, SPEC/PROFILE text, vectors. Run from repo root with the venv python (-P -s)
after b_s4_inventory.py, b_def_usage.py, b_validate_vectors.py.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
res = []


def check(name, ok, detail):
    res.append(bool(ok))
    print("%s  %-62s %s" % ("PASS" if ok else "FAIL", name, detail))


def closed_everywhere(node):
    """True iff every object-typed subschema with properties is closed (additionalProperties false) or a typed map."""
    bad = []

    def walk(n, p):
        if isinstance(n, dict):
            if "properties" in n and n.get("additionalProperties") is not False and n.get("unevaluatedProperties") is not False:
                bad.append(p)
            if n.get("type") == "object" and "properties" not in n and "additionalProperties" not in n and "$ref" not in n \
                    and "oneOf" not in n and "anyOf" not in n and "propertyNames" not in n and n.get("maxProperties") != 0:
                bad.append(p + "(open)")
            for k, v in n.items():
                walk(v, p + "/" + k)
        elif isinstance(n, list):
            for i, v in enumerate(n):
                walk(v, p + "/%d" % i)
    walk(node, "")
    return bad


def main():
    rc = B.load(B.RC_SCHEMA)
    D = rc["$defs"]
    inv = json.load(open(os.path.join(HERE, "b_s4_inventory.json"), encoding="utf-8"))
    t = inv["totals"]
    check("§4 top-level key parity (58 branches, both suites)",
          not any(t.get(k) for k in ("omitted_used_undocumented", "phantom_documented_rejected_by_schema", "schema_allows_undocumented",
                                     "md_required_not_schema_required", "schema_required_not_md_required", "md_required_absent_in_vectors")),
          "totals=%s" % t)
    rn = inv["runner_names"]
    check("runner-name sets (43 security / 15 matrix)", rn["security"]["md"] == rn["security"]["schema_enum"] == rn["security"]["schema_branches"] == rn["security"]["vectors"] == 43
          and rn["matrix"]["md"] == rn["matrix"]["schema_enum"] == rn["matrix"]["vectors"] == 15, "sec=%d mat=%d" % (rn["security"]["md"], rn["matrix"]["md"]))
    v = json.load(open(os.path.join(HERE, "b_validate_vectors.json"), encoding="utf-8"))
    check("Draft 2020-12 validation of all runner cases + traces + fixtures",
          not v["metaschema_failures"] and not v["refs_unresolved"] and not v["matrix_case_errors"] and not v["matrix_root_errors"]
          and not v["security_case_errors"] and not v["security_envelope_errors"] and v["security_rejected_by_matrix_branch"]
          and all(not x["invalid"] for x in v["trace_states"].values())
          and not v["negative_chainview_fixtures"]["unexpectedly_valid"] and not v["negative_schema_fixtures"]["unexpectedly_valid"],
          "schemas=%d refs=%d matrix=%d security=%d (total_cases=%d) trace-states=%s ncv=%d nsf=%d" % (
              v["schema_files"], v["refs_total"], v["matrix_cases"], v["security_cases"], v["security_total_cases_field"],
              {k: x["count"] for k, x in v["trace_states"].items()}, v["negative_chainview_fixtures"]["count"], v["negative_schema_fixtures"]["count"]))
    for name in ("JournalSeed", "LogCtx"):
        b = closed_everywhere(D[name])
        check("%s closed (no open object placeholders)" % name, not b and D[name].get("additionalProperties") is False, "open=%s" % b)
    cv = B.load(B.CV_SCHEMA)
    b = closed_everywhere(cv["$defs"])
    check("ChainView schema closed (all object defs)", not b, "open=%s" % b)
    pa = B.load("schemas/profile-artifact.schema.json")["$defs"]["NameHistoryCursor"]
    check("NameHistoryCursor closed + custody_broken mandatory boolean (D23-FIX-07a)",
          pa.get("additionalProperties") is False and "custody_broken" in pa["required"] and pa["properties"]["custody_broken"] == {"type": "boolean"},
          "required=%d members" % len(pa["required"]))
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read()
    check("NameHistoryCursor prose lists custody_broken (PROFILE-artifact §2)", "registration_height, entries_seen, writer_verified, tip_value_validated, custody_broken}" in prof, "")
    row = D["CanonicalNdjsonRow"]
    check("CanonicalNdjsonRow 5 closed members (prior L-1)", sorted(row["properties"]) == ["id", "ok", "refusal_code", "suite", "verdict"] and row["additionalProperties"] is False, sorted(row["properties"]))
    ew = D["ExternalWitness"]
    check("ExternalWitness required {journal_id,pos,active_write_token}, 6 members (prior B-07 D3)", ew["required"] == ["journal_id", "pos", "active_write_token"] and len(ew["properties"]) == 6, "")
    sec = B.load(B.SEC)["cases"]
    lf = sum(1 for c in sec if c["runner"] == "log_fraud" and "trusted_origin_issuer_pins" in c["inputs"])
    me = sum(1 for c in sec if c["runner"] == "member_entry_proof" and "trusted_origin_issuer_pins" in c["inputs"])
    br = B.schema_runner_branches(rc, "SecurityCase")
    L = "\n".join(B.runners_lines())
    check("D23-FIX-11 trusted_origin_issuer_pins on log_fraud & member_entry_proof (RUNNERS/schema/vectors)",
          "trusted_origin_issuer_pins" in br["log_fraud"]["properties"] and "trusted_origin_issuer_pins" in br["member_entry_proof"]["properties"] and lf and me,
          "vectors: log_fraud %d/174, member_entry_proof %d/11" % (lf, me))
    check("D23-FIX-11 ExecutorCfg.trusted_epoch_anchor naming (RUNNERS/schema/vectors)",
          "`trusted_epoch_anchor` (`TrustedEpochAnchor`, local verifier policy only!)" in L and "trusted_epoch_anchor" in D["ExecutorCfg"]["properties"],
          "vector uses: %d" % sum(1 for c in sec if isinstance(c["inputs"].get("executor_cfg"), dict) and "trusted_epoch_anchor" in c["inputs"]["executor_cfg"]))
    # H-10 nine documented mappings agree with the vectors
    want = {("migration", "chain", "null"): "SERVICE_MIGRATION_INVALID", ("federation", "chain", "null"): "CHAIN_UNHEALTHY",
            ("migration", "mode", "str"): "SERVICE_MIGRATION_INVALID", ("federation", "policy", "str"): "FEDERATION_POLICY_DENIED"}
    got = {}
    for c in sec:
        inp = c["inputs"]
        for (r, k, kind), code in want.items():
            if c["runner"] == r and k in inp and ((kind == "null" and inp[k] is None) or (kind == "str" and isinstance(inp[k], str) and (k != "mode" or inp[k] not in ("stage", "activate")))):
                got[(r, k, kind)] = c["expected_refusal"]
        b = inp.get("bundle") if isinstance(inp.get("bundle"), dict) else {}
        if isinstance(b.get("manifests"), str):
            got[("bundle", "manifests", "str")] = c["expected_refusal"]
        if isinstance(b.get("notary_act"), str):
            got[("bundle", "notary_act", "str")] = c["expected_refusal"]
        ob = inp.get("origin_bundle") if isinstance(inp.get("origin_bundle"), dict) else {}
        for k in ("card", "roster_records", "recovery_bindings"):
            if isinstance(ob.get(k), str):
                got[("origin_bundle", k, "str")] = c["expected_refusal"]
    want.update({("bundle", "manifests", "str"): "WIRE_JSON", ("bundle", "notary_act", "str"): "NOTARY_REQUIRED",
                 ("origin_bundle", "card", "str"): "ORIGIN_UNVERIFIED", ("origin_bundle", "roster_records", "str"): "ORIGIN_STATUS_INCOMPLETE",
                 ("origin_bundle", "recovery_bindings", "str"): "ORIGIN_STATUS_INCOMPLETE"})
    check("H-10 table: 9 documented malformed-input mappings match the 9 prior rows", got == want, "%d/%d" % (sum(1 for k in want if got.get(k) == want[k]), len(want)))
    iv = [c["expected_refusal"] for c in sec if c["runner"] == "init_verifier" and c["expected_verdict"] == "REFUSE"]
    check("M-20 init_verifier: every refusal is ORIGIN_UNVERIFIED as RUNNERS §4.2 now states", set(iv) == {"ORIGIN_UNVERIFIED"} and "maps uniformly to `REFUSE / ORIGIN_UNVERIFIED`" in L, "%d rows" % len(iv))
    ids = {c["id"] for c in sec}
    m23 = ["d23-fix14-m23-root-cancel-omitted-local-host-refuse", "d23-fix14-m23-root-cancel-omitted-pending-override-refuse",
           "d23-fix14-m23-root-rotate-link-grant-admit", "d23-fix14-m23-root-rotate-host-mismatch-refuse",
           "d23-fix14-m23-ward-autonomous-session-open-refuse", "d23-fix14-m23-ward-autonomous-member-entry-refuse"]
    cas = [c["id"] for c in sec if c["runner"] == "contract_assents" and c["expected_refusal"] == "WARD_AUTONOMOUS_FORBIDDEN"]
    check("prior B-05/M-23: 7 fail-closed paths now vectored", all(i in ids for i in m23) and cas, "%d named + contract_assents %s" % (sum(i in ids for i in m23), cas))
    print("SUMMARY: %d/%d PASS" % (sum(res), len(res)))


if __name__ == "__main__":
    main()
