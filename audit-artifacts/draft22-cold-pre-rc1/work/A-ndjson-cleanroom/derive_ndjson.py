#!/usr/bin/env python3
"""Clean-room canonical-NDJSON derivation for SealLink v1.0.0-draft.22 (slice A-ndjson-cleanroom).

Inputs (ONLY):
  * vectors/RUNNERS.md      -- suite list is parsed from §7.2 (NOT conformance/floor.json, which is not
                               one of the 41 normative files); row rules are transcribed from §5.1-§5.3,
                               §6.1-§6.4, §7.1-§7.2 (line anchors next to each rule below);
  * vectors/*.json          -- data + vector-declared expected outcomes;
  * schemas/runner-contract.schema.json and registry/refusal-codes.json are read only by --selfcheck
    (row validation), never to decide a row.
No implementation code (tools/*.py, conformance/**/*.py) was read to write this file.

Every row gets ok=true and a verdict/refusal_code taken ONLY from the vector-declared expected outcome
as RUNNERS defines it per suite.  For every row a provenance record says which vector field / RUNNERS
sentence decided it; rows decided by RUNNERS text alone (no vector field) are tagged "runners-literal".

Output: NDJSON (Restricted RFC 8785 JCS, sorted keys, LF-terminated) + sha256 + provenance JSON.

Usage (repo root):
  PY derive_ndjson.py [--out PATH] [--prov PATH] [--literal-only]
Exit code 0 on success, 2 on error.  It never reads the reference NDJSON (diff is a separate script).
"""
import argparse
import hashlib
import json
import os
import re
import sys

REPO = os.getcwd()
RUNNERS = os.path.join(REPO, "vectors", "RUNNERS.md")

PROV = []          # provenance records
ASSUMPTIONS = []   # places where the RUNNERS text had to be interpreted


# --------------------------------------------------------------------------------------------
# Restricted RFC 8785 JCS for the row alphabet (objects of strings/booleans).  SPEC-01 SL-WIRE-006:
# keys sorted by UTF-16 code units, literal UTF-8, ONLY \" and \\ escaped (\n only where permitted,
# never in a row).  Any other control char in a row string is a hard error (not representable).
# --------------------------------------------------------------------------------------------
def jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or 0xD800 <= o <= 0xDFFF:
            raise ValueError("row string not representable in Restricted JCS: %r" % s)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return jcs_str(v)
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs_str(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise TypeError("unexpected type in row: %r" % type(v))


def load_vec(name):
    with open(os.path.join(REPO, "vectors", name), "r", encoding="utf-8") as f:
        return json.load(f)


# --------------------------------------------------------------------------------------------
# Suite list: parsed from RUNNERS.md §7.2 item 1 ("Suite order: Sorted lexicographically ...").
# --------------------------------------------------------------------------------------------
def runners_suite_order():
    lines = open(RUNNERS, encoding="utf-8").read().splitlines()
    start = None
    for i, ln in enumerate(lines):
        if "**Suite order:**" in ln:
            start = i
            break
    if start is None:
        raise SystemExit("RUNNERS §7.2 'Suite order' line not found")
    suites = []
    for ln in lines[start + 1:]:
        m = re.match(r"^\s+\d+\.\s+`([^`]+\.json)`\s*$", ln)
        if m:
            suites.append(m.group(1))
            continue
        if suites:
            break
    return suites, start + 1  # 1-based line number of the "Suite order" line


DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}


class Emitter:
    def __init__(self, suite):
        self.suite = suite
        self.rows = []

    def emit(self, rid, verdict, code, source, anchor):
        if verdict != "REFUSE":
            assert code in ("", None), (rid, verdict, code)
            code = ""
        else:
            assert isinstance(code, str) and code, (rid, verdict, code)
        self.rows.append((rid, verdict, code))
        PROV.append({"suite": self.suite, "id": rid, "verdict": verdict, "refusal_code": code,
                     "source": source, "anchor": anchor})


def from_expected_valid(it, refuse_code, where):
    """verdict from item.expected_valid with the refusal code fixed by RUNNERS text."""
    ev = it["expected_valid"]
    assert isinstance(ev, bool), where
    if ev:
        return "PASS", "", "vector:expected_valid=true"
    if "expected_refusal" in it and it["expected_refusal"] != refuse_code:
        raise SystemExit("%s: vector expected_refusal %r contradicts RUNNERS code %r" % (where, it["expected_refusal"], refuse_code))
    return "REFUSE", refuse_code, "vector:expected_valid=false + RUNNERS code" + (
        " (=vector expected_refusal)" if "expected_refusal" in it else " (no vector code)")


# --------------------------------------------------------------------------------------------
# §5.1 wire-jcs-and-hashes.json   (RUNNERS.md:262-292)
# --------------------------------------------------------------------------------------------
def gen_wire(d, e):
    seen = set()
    # :264 jcs_positive[] PASS
    seen.add("jcs_positive")
    for it in d["jcs_positive"]:
        assert it.get("expected") == "VALID", it["id"]
        e.emit("jcs_positive#" + it["id"], "PASS", "", "vector:expected=VALID; RUNNERS verdict PASS", "RUNNERS.md:264")
    # :265 jcs_negative[] REFUSE / expected_refusal
    seen.add("jcs_negative")
    for it in d["jcs_negative"]:
        e.emit("jcs_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:265")
    # :266 jcs_html_escaping_goldens[] PASS
    seen.add("jcs_html_escaping_goldens")
    for it in d["jcs_html_escaping_goldens"]:
        e.emit("jcs_html_escaping_goldens#" + it["id"], "PASS", "", "runners-literal (no vector expected field)", "RUNNERS.md:266")
    # :267 clause_commitment #0 PASS
    seen.add("clause_commitment")
    e.emit("clause_commitment#0", "PASS", "", "runners-literal (golden digest)", "RUNNERS.md:267")
    # :268 claim_obj_golden #0 PASS
    seen.add("claim_obj_golden")
    e.emit("claim_obj_golden#0", "PASS", "", "runners-literal (golden JCS/object_id)", "RUNNERS.md:268")
    # :269 rfc9162_consistency_proofs[] PASS or REFUSE/CHAIN_FRAME_INVALID
    seen.add("rfc9162_consistency_proofs")
    for it in d["rfc9162_consistency_proofs"]:
        v, c, src = from_expected_valid(it, "CHAIN_FRAME_INVALID", "rfc9162_consistency_proofs#" + it["id"])
        e.emit("rfc9162_consistency_proofs#" + it["id"], v, c, src, "RUNNERS.md:269")
    # :270 three_hashes_and_signatureset #2of3_ab, #2of3_ac PASS + negative_signaturesets[] REFUSE
    seen.add("three_hashes_and_signatureset")
    th = d["three_hashes_and_signatureset"]
    assert "envelope_2of3_subset_ab" in th and "envelope_2of3_subset_ac" in th
    e.emit("three_hashes_and_signatureset#2of3_ab", "PASS", "", "runners-literal (literal id)", "RUNNERS.md:270")
    e.emit("three_hashes_and_signatureset#2of3_ac", "PASS", "", "runners-literal (literal id)", "RUNNERS.md:270")
    for it in th["negative_signaturesets"]:
        # RUNNERS :270 fixes verdict REFUSE but names no code; code = vector expected_refusal (§7.1 :370 'ok')
        e.emit("negative_signaturesets#" + it["id"], "REFUSE", it["expected_refusal"],
               "vector:expected_refusal (RUNNERS:270 gives verdict only)", "RUNNERS.md:270,370")
    # :271 device_signature_algorithms: sorted member names, skipping "rule"
    seen.add("device_signature_algorithms")
    dsa = d["device_signature_algorithms"]
    for k in sorted(k for k in dsa if k != "rule"):
        e.emit("device_signature_algorithms#" + k, "PASS", "", "runners-literal (sorted key)", "RUNNERS.md:271,390")
    # :272 ed25519_speccheck[] PASS or REFUSE/WIRE_SIGNATURE
    seen.add("ed25519_speccheck")
    for it in d["ed25519_speccheck"]:
        v, c, src = from_expected_valid(it, "WIRE_SIGNATURE", "ed25519_speccheck#" + it["id"])
        e.emit("ed25519_speccheck#" + it["id"], v, c, src, "RUNNERS.md:272")
    # :273 fido2_wire_checks[] PASS or REFUSE/WIRE_SIGNATURE
    seen.add("fido2_wire_checks")
    for it in d["fido2_wire_checks"]:
        v, c, src = from_expected_valid(it, "WIRE_SIGNATURE", "fido2_wire_checks#" + it["id"])
        e.emit("fido2_wire_checks#" + it["id"], v, c, src, "RUNNERS.md:273")
    # :274 journal_commit_vectors #init then steps[] in array order
    seen.add("journal_commit_vectors")
    jcv = d["journal_commit_vectors"]
    assert "c0" in jcv
    e.emit("journal_commit_vectors#init", "PASS", "", "runners-literal (c0)", "RUNNERS.md:274")
    for st in jcv["steps"]:
        e.emit("journal_commit_vectors#" + st["id"], "PASS", "", "runners-literal (c_after)", "RUNNERS.md:274")
    # :275-292 artifact_and_log_primitives.<subsection>#<id_or_0>
    seen.add("artifact_and_log_primitives")
    alp = d["artifact_and_log_primitives"]
    P = "artifact_and_log_primitives."
    rules = [  # (subsection, kind, verdict, code, line)
        ("artifact_target_ids", "list", "PASS", "", 276),
        ("auxpow_expected_index_goldens", "list", "PASS", "", 277),
        ("auxpow_parent_is_auxpow_reject", "single", "REFUSE", "TICKET_PROOF_INVALID", 278),
        ("ed25519_mixed_order_R_reject", "single", "REFUSE", "WIRE_SIGNATURE", 279),
        ("fsverity_sha256_linux", "list", "PASS", "", 280),
        ("loc_type_frames", "list", "PASS", "", 281),
        ("log_entry_digests", "entry_keys", "PASS", "", 282),
        ("log_id_golden", "single", "PASS", "", 283),
        ("log_id_with_predecessor", "single", "PASS", "", 284),
        ("pii_disclosure_golden", "single", "PASS", "", 285),
        ("rfc9162_checkpoints_tree", "single", "PASS", "", 286),
        ("rfc9162_consistency_proofs", "list_valid", None, "CHAIN_FRAME_INVALID", 287),
        ("salted_set_merkle_construction", "list", "PASS", "", 288),
        ("smt256_fixed_depth", "single", "PASS", "", 289),
        ("smt256_multi_leaf", "single", "PASS", "", 290),
        ("sshsig_real_keygen", "single", "PASS", "", 291),
        ("x25519_low_order_rejects", "index", "REFUSE", "WIRE_KEY", 292),
    ]
    absent = []
    for sub, kind, verdict, code, ln in rules:
        anchor = "RUNNERS.md:%d" % ln
        if sub not in alp:
            absent.append(sub)
            continue
        val = alp[sub]
        if kind == "list":
            for it in val:
                e.emit(P + sub + "#" + it["id"], verdict, code, "runners-literal", anchor)
        elif kind == "single":
            e.emit(P + sub + "#0", verdict, code, "runners-literal", anchor)
        elif kind == "entry_keys":
            # ":282 (#<sorted_key> for entry_* members only, skipping non-vector input_content_addr, PASS)"
            for k in sorted(val):
                if not k.startswith("entry_"):
                    if k != "input_content_addr":
                        ASSUMPTIONS.append("log_entry_digests: non-entry_ key %r skipped (rule names only input_content_addr)" % k)
                    continue
                e.emit(P + sub + "#" + k, verdict, code, "runners-literal (entry_* sorted key)", anchor)
        elif kind == "index":
            for i, _ in enumerate(val):
                e.emit(P + sub + "#%d" % i, verdict, code, "runners-literal (0-based index)", anchor)
        elif kind == "list_valid":
            for it in val:
                v, c, src = from_expected_valid(it, code, P + sub + "#" + it["id"])
                e.emit(P + sub + "#" + it["id"], v, c, src, anchor)
    listed = {r[0] for r in rules}
    unlisted = sorted(set(alp) - listed)
    meta = {"description", "suite", "version"}
    undocumented_top = sorted(set(d) - seen - meta)
    return {"alp_documented_absent": absent, "alp_unlisted_no_row": unlisted, "top_undocumented": undocumented_top}


# --------------------------------------------------------------------------------------------
# §5.2 ledger-scripts-and-opreturn.json   (RUNNERS.md:294-307)
# --------------------------------------------------------------------------------------------
def gen_ledger(d, e):
    seen = set()
    seen.add("bip68_csv_golden")
    for it in d["bip68_csv_golden"]:
        e.emit("bip68_csv_golden#" + it["id"], "PASS", "", "runners-literal", "RUNNERS.md:296")
    seen.add("cast_to_bool_checks")
    for it in d["cast_to_bool_checks"]:
        e.emit("cast_to_bool_checks#" + it["id"], "PASS", "", "runners-literal (PASS = expected_bool reproduced)", "RUNNERS.md:297")
    seen.add("cpfp_anchor")  # :298 emits no standalone row
    seen.add("merkle_batch_0x02")
    mb = d["merkle_batch_0x02"]
    e.emit("merkle_batch_0x02#root", "PASS", "", "runners-literal", "RUNNERS.md:299")
    for i, _ in enumerate(mb["proofs"]):
        e.emit("merkle_batch_0x02#proof-%d" % i, "PASS", "", "runners-literal", "RUNNERS.md:299")
    assert "negative_tampered_proof" in mb
    e.emit("merkle_batch_0x02#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID", "runners-literal", "RUNNERS.md:299")
    seen.add("namecoin_consensus_retargets")
    for it in d["namecoin_consensus_retargets"]["mainnet_archival"]:
        e.emit("namecoin_consensus_retargets#%s" % it["height"], "PASS", "", "runners-literal (height)", "RUNNERS.md:300")
    seen.add("namecoin_prefix_scripts")
    nps = d["namecoin_prefix_scripts"]
    for it in nps["positive"]:
        e.emit("namecoin_prefix_scripts.positive#" + it["id"], "PASS", "", "runners-literal", "RUNNERS.md:301")
    for it in nps["negative"]:
        e.emit("namecoin_prefix_scripts.negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:301")
    for it in nps["consensus_raw_positive"]:
        e.emit("namecoin_prefix_scripts.consensus_raw_positive#" + it["id"], "PASS", "", "runners-literal", "RUNNERS.md:301")
    for sec, ln in (("opreturn_criticality", 302), ("opreturn_frames", 303), ("opreturn_ignored", 304)):
        seen.add(sec)
        for it in d[sec]:
            e.emit(sec + "#" + it["id"], "PASS", "", "runners-literal", "RUNNERS.md:%d" % ln)
    seen.add("opreturn_negative")
    for it in d["opreturn_negative"]:
        e.emit("opreturn_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:305")
    seen.add("script_policies")
    for it in d["script_policies"]:
        e.emit("script_policies#" + it["id"], "PASS", "", "runners-literal", "RUNNERS.md:306")
    seen.add("script_policies_negative")
    for it in d["script_policies_negative"]:
        e.emit("script_policies_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:307")
    meta = {"description", "suite", "version"}
    return {"top_undocumented": sorted(set(d) - seen - meta),
            "nested_undocumented": sorted(set(d["namecoin_consensus_retargets"]) - {"mainnet_archival", "rule"})
            + sorted(set(nps) - {"positive", "negative", "consensus_raw_positive"})}


# --------------------------------------------------------------------------------------------
# §5.3 constraints-and-schemas.json   (RUNNERS.md:309-316)
# --------------------------------------------------------------------------------------------
def gen_constraints(d, e):
    seen = set()
    seen.add("negative_chainview_schema_fixtures")
    for it in d["negative_chainview_schema_fixtures"]:
        assert it["expected_refusal"] == "CHAIN_UNHEALTHY", it["id"]
        e.emit("negative_chainview_schema_fixtures#" + it["id"], "REFUSE", "CHAIN_UNHEALTHY", "runners-literal (=vector expected_refusal)", "RUNNERS.md:311")
    seen.add("negative_guardian_consistency_fixtures")
    for it in d["negative_guardian_consistency_fixtures"]:
        e.emit("negative_guardian_consistency_fixtures#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:312")
    seen.add("negative_schema_fixtures")
    for it in d["negative_schema_fixtures"]:
        assert it["expected_refusal"] == "WIRE_MEMBER", it["id"]
        e.emit("negative_schema_fixtures#" + it["id"], "REFUSE", "WIRE_MEMBER", "runners-literal (=vector expected_refusal)", "RUNNERS.md:313")
    seen.add("negative_semantic_fixtures")
    for it in d["negative_semantic_fixtures"]:
        if it.get("stage") == "post_wire_mechanical_check":
            assert it["expected_refusal"] == "GRANT_TEXT_FORBIDDEN"
        e.emit("negative_semantic_fixtures#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", "RUNNERS.md:314")
    seen.add("predicate_matches")
    for it in d["predicate_matches"]:
        assert isinstance(it["expected"], bool)
        if it["expected"]:
            e.emit("predicate_matches#" + it["id"], "PASS", "", "vector:expected=true", "RUNNERS.md:315")
        else:
            e.emit("predicate_matches#" + it["id"], "FAIL", "", "vector:expected=false -> FAIL", "RUNNERS.md:315")
    seen.add("predicate_narrowing")
    for it in d["predicate_narrowing"]:
        assert isinstance(it["expected"], bool)
        if it["expected"]:
            e.emit("predicate_narrowing#" + it["id"], "PASS", "", "vector:expected=true", "RUNNERS.md:316")
        else:
            e.emit("predicate_narrowing#" + it["id"], "REFUSE", "GRANT_CHILD_WIDER", "vector:expected=false + RUNNERS code", "RUNNERS.md:316")
    meta = {"description", "suite", "version"}
    return {"top_undocumented": sorted(set(d) - seen - meta)}


# --------------------------------------------------------------------------------------------
# Runner-dispatched suites (§4 :176-180, §7.2 :391-392)
# --------------------------------------------------------------------------------------------
def gen_matrix(d, e):
    for c in d["cases"]:
        # :177 "verifier verdict is REFUSE with refusal_code == expected_refusal"; :391 id = case["code"]
        e.emit(c["code"], "REFUSE", c["expected_refusal"], "vector:expected_refusal (id=code)", "RUNNERS.md:177,391")


def gen_security(d, e):
    for c in d["cases"]:
        v = c["expected_verdict"]
        r = c["expected_refusal"]
        if v == "REFUSE":
            e.emit(c["id"], v, r, "vector:expected_verdict+expected_refusal", "RUNNERS.md:178,392")
        else:
            assert r is None, c["id"]  # :178 "expected_refusal is null on non-REFUSE verdicts"
            e.emit(c["id"], v, "", "vector:expected_verdict", "RUNNERS.md:178,392")


# --------------------------------------------------------------------------------------------
# Sequential traces (§6.1-§6.4 :327-355, §7.2 :393)
# --------------------------------------------------------------------------------------------
def opt(x):
    return x if x is not None else ""


def gen_trace01(d, e):
    for n, st in enumerate(d["steps"], 1):
        rid = "trace-01#step-%d" % n
        if "invocation" in st:
            e.emit(rid, st["expected_verdict"], opt(st.get("expected_refusal")), "vector:steps[%d].expected_verdict" % (n - 1), "RUNNERS.md:330")
        else:
            assert st["expected_seal_refusal"] == "SEAL_SPENT"
            e.emit(rid, "REFUSE", "SEAL_SPENT", "RUNNERS literal REFUSE/SEAL_SPENT (=vector expected_seal_refusal)", "RUNNERS.md:331")


def gen_trace02(d, e):
    av = d["assent_verdicts"]
    for i in range(3):
        a = av[i]
        e.emit("trace-02#step-%d" % (i + 1), a["expected_verdict"], opt(a.get("expected_refusal")), "vector:assent_verdicts[%d].expected_verdict" % i, "RUNNERS.md:335")
    co = d["co_tenant_same_role_contract"]
    e.emit("trace-02#step-4", co["expected_verdict"], opt(co.get("expected_refusal")), "vector:co_tenant_same_role_contract.expected_verdict", "RUNNERS.md:336")
    nr = d["name_recovery_positive_traces"]
    ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
    bb = nr["branch_b_post_delay_recovery_promotes_b3"]
    e.emit("trace-02#step-5", ba["expected_verdict"], "", "vector:branch_a.expected_verdict", "RUNNERS.md:337")
    e.emit("trace-02#step-6", "REFUSE", ba["expected_cancelled_b2_refusal"], "vector:branch_a.expected_cancelled_b2_refusal", "RUNNERS.md:338")
    e.emit("trace-02#step-7", bb["expected_verdict"], "", "vector:branch_b.expected_verdict", "RUNNERS.md:339")
    e.emit("trace-02#step-8", "REFUSE", bb["expected_superseded_b1_refusal"], "vector:branch_b.expected_superseded_b1_refusal", "RUNNERS.md:340")


def gen_trace03(d, e):
    c1 = d["child_1_trace"]
    sa = c1["step_a_mempool_unconfirmed"]
    e.emit("trace-03#step-1", sa["expected_verdict"], opt(sa.get("expected_refusal")), "vector:step_a.expected_verdict", "RUNNERS.md:345")
    sb = c1["step_b_crash_in_effect_window"]
    e.emit("trace-03#step-2", sb["expected_verdict_after_restart"], "", "vector:step_b.expected_verdict_after_restart", "RUNNERS.md:346")
    for n, key, ln in ((3, "step_c_confirmed_execute", 347), (4, "step_d_unauthenticated_replay_rejected", 348),
                       (5, "step_e_authenticated_replay_same_invocation_id", 349), (6, "step_f_new_nonce_replay", 350)):
        s = c1[key]
        e.emit("trace-03#step-%d" % n, s["expected_verdict"], opt(s.get("expected_refusal")), "vector:%s.expected_verdict" % key, "RUNNERS.md:%d" % ln)
    aq = d["atomic_quota_rollback"]
    e.emit("trace-03#step-7", aq["expected_verdict"], opt(aq.get("expected_refusal")), "vector:atomic_quota_rollback.expected_verdict", "RUNNERS.md:351")
    c2 = d["child_2_issuer_revocation"]
    e.emit("trace-03#step-8", "REFUSE", c2["first_observation_refusal"], "vector:first_observation_refusal (verdict REFUSE from RUNNERS)", "RUNNERS.md:352")
    e.emit("trace-03#step-9", "REFUSE", c2["subsequent_request_refusal"], "vector:subsequent_request_refusal (verdict REFUSE from RUNNERS)", "RUNNERS.md:353")


def gen_trace04(d, e):
    for n, st in enumerate(d["steps"], 1):
        e.emit("trace-04#step-%d" % n, st["expected_verdict"], opt(st.get("expected_refusal")), "vector:steps[%d].expected_verdict" % (n - 1), "RUNNERS.md:355")


GEN = {
    "constraints-and-schemas.json": gen_constraints,
    "ledger-scripts-and-opreturn.json": gen_ledger,
    "refusal-coverage-matrix.json": gen_matrix,
    "security-conformance.json": gen_security,
    "trace-01-mail-offline-revoke.json": gen_trace01,
    "trace-02-guardian-succession-assent.json": gen_trace02,
    "trace-03-delegation-pool-single-use.json": gen_trace03,
    "trace-04-agent-guardian-intake.json": gen_trace04,
    "wire-jcs-and-hashes.json": gen_wire,
}


def derive():
    suites, ln = runners_suite_order()
    side = {"suite_order_source": "vectors/RUNNERS.md:%d-%d" % (ln, ln + len(suites)), "suites": suites, "sections": {}}
    if suites != sorted(suites):
        raise SystemExit("RUNNERS §7.2 suite list is not sorted")
    rows = []
    for suite in suites:
        if suite not in GEN:
            raise SystemExit("RUNNERS lists a suite this generator has no §5/§6 rule for: " + suite)
        d = load_vec(suite)
        e = Emitter(suite)
        info = GEN[suite](d, e)
        if info:
            side["sections"][suite] = info
        for idx, (rid, verdict, code) in enumerate(e.rows):
            rows.append((suite, rid, verdict, code, idx))
        del d
    # §7.2 :389 global sort key (suite, id.split("#",1)[0] if suite in DIRECT_SUITES else "", emission_index)
    rows.sort(key=lambda r: (r[0], r[1].split("#", 1)[0] if r[0] in DIRECT else "", r[4]))
    lines = [jcs({"id": rid, "ok": True, "refusal_code": code, "suite": suite, "verdict": verdict}) + "\n"
             for suite, rid, verdict, code, _ in rows]
    return lines, side


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--out", default=os.path.join(here, "derived.ndjson"))
    ap.add_argument("--prov", default=os.path.join(here, "derived_provenance.json"))
    a = ap.parse_args()
    try:
        lines, side = derive()
    except Exception as ex:  # noqa
        print("ERROR: %r" % ex)
        sys.exit(2)
    data = "".join(lines).encode("utf-8")
    with open(a.out, "wb") as f:
        f.write(data)
    from collections import Counter
    src = Counter(p["source"].split(" ")[0] for p in PROV)
    with open(a.prov, "w", encoding="utf-8") as f:
        json.dump({"side": side, "assumptions": ASSUMPTIONS, "source_counts": src, "rows": PROV}, f, indent=1, sort_keys=True)
    per_suite = Counter(json.loads(x)["suite"] for x in lines)
    print("suite order source: %s" % side["suite_order_source"])
    for s in side["suites"]:
        print("  %-45s %5d rows" % (s, per_suite[s]))
    print("section bookkeeping: %s" % json.dumps(side["sections"], sort_keys=True))
    print("assumptions: %d %s" % (len(ASSUMPTIONS), ASSUMPTIONS))
    print("row provenance classes: %s" % dict(src))
    print("derived rows: %d" % len(lines))
    print("derived sha256: %s" % hashlib.sha256(data).hexdigest())
    print("written: %s" % a.out)


if __name__ == "__main__":
    main()
