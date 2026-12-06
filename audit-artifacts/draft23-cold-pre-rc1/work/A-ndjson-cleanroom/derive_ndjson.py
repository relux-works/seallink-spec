#!/usr/bin/env python3
"""Clean-room canonical-NDJSON derivation for SealLink v1.0.0-draft.23 (slice A-ndjson-cleanroom).

Inputs (ONLY):
  * vectors/RUNNERS.md -- suite list parsed from §7.2 item 1 (NOT conformance/floor.json, which is not one of the 41
                          normative files); row rules transcribed from §4 (:183-184), §5.1-§5.3 (:268-321),
                          §6.1-§6.4 (:325-360) and §7.1-§7.2 (:364-398).  Every rule carries a RUNNERS line anchor and
                          a literal needle that MUST occur on that line (checked at run time, so a stale transcription
                          fails loudly instead of silently);
  * vectors/*.json     -- data + vector-declared expected outcomes.
No implementation code (tools/*.py, conformance/**/*.py) was read to write this file.  Adapted from the draft.22 slice-A
generator; every rule was re-checked against the draft.23 text (line numbers moved by +5/+6 in §5-§7).

Every row gets ok=true and a verdict/refusal_code taken ONLY from the vector-declared expected outcome as RUNNERS
defines it per suite.  Each row gets a provenance record:
  source  = "vector:<field>"                      verdict/code read from a vector field named by RUNNERS
          | "vector-unnamed:<field>"              code read from a vector field that RUNNERS does not name for the section
          | "runners-literal"                     verdict/code fixed by RUNNERS text alone (no vector expected field)
          | "runners-literal(=vector:<field>)"    RUNNERS fixes it AND a vector field states the same value
  interp  = optional note when the row needs an interpretive step beyond literal transcription.

Usage (repo root):  PY derive_ndjson.py [--out PATH] [--prov PATH]
Exit 0 on success, 2 on error.  It never reads the reference NDJSON (the diff is diff_vs_reference.py).
"""
import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter

REPO = os.getcwd()
RUNNERS = os.path.join(REPO, "vectors", "RUNNERS.md")
RLINES = open(RUNNERS, encoding="utf-8").read().splitlines()

PROV = []          # provenance records
ASSUMPTIONS = []   # places where the RUNNERS text had to be interpreted (non-row-specific)
ANCHOR_ERRORS = []


def anchor(line, needle):
    """Return 'RUNNERS.md:<line>' after checking that the needle occurs literally on that line."""
    txt = RLINES[line - 1] if 0 < line <= len(RLINES) else ""
    if needle not in txt:
        ANCHOR_ERRORS.append("RUNNERS.md:%d does not contain %r" % (line, needle))
    return "RUNNERS.md:%d" % line


# --------------------------------------------------------------------------------------------
# Restricted RFC 8785 JCS for the row alphabet (objects of strings/booleans).  SPEC-01 SL-WIRE-006: keys sorted by
# UTF-16 code units, literal UTF-8, ONLY \" and \\ escaped (\n is allowed only at 4 schema paths, never in a row).
# Any other control / forbidden code point in a row string is a hard error (not representable).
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
    start = None
    for i, ln in enumerate(RLINES):
        if "**Suite order:**" in ln:
            start = i
            break
    if start is None:
        raise SystemExit("RUNNERS §7.2 'Suite order' line not found")
    suites = []
    for ln in RLINES[start + 1:]:
        m = re.match(r"^\s+\d+\.\s+`([^`]+\.json)`\s*$", ln)
        if m:
            suites.append(m.group(1))
            continue
        if suites:
            break
    return suites, start + 1


DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}


class Emitter:
    def __init__(self, suite):
        self.suite = suite
        self.rows = []

    def emit(self, rid, verdict, code, source, anc, interp=None):
        if verdict != "REFUSE":
            assert code in ("", None), (rid, verdict, code)
            code = ""
        else:
            assert isinstance(code, str) and code, (rid, verdict, code)
        self.rows.append((rid, verdict, code))
        rec = {"suite": self.suite, "id": rid, "verdict": verdict, "refusal_code": code, "source": source, "anchor": anc}
        if interp:
            rec["interp"] = interp
        PROV.append(rec)


def by_expected_valid(it, refuse_code, where):
    """verdict from item.expected_valid; refusal code fixed by RUNNERS text (cross-checked with any vector code)."""
    ev = it["expected_valid"]
    assert isinstance(ev, bool), where
    if ev:
        if it.get("expected_refusal") not in (None, ""):
            raise SystemExit("%s: expected_valid=true but expected_refusal=%r" % (where, it["expected_refusal"]))
        return "PASS", "", "vector:expected_valid"
    vc = it.get("expected_refusal")
    if vc is not None and vc != refuse_code:
        raise SystemExit("%s: vector expected_refusal %r contradicts RUNNERS code %r" % (where, vc, refuse_code))
    return "REFUSE", refuse_code, "vector:expected_valid + runners-literal code" + ("(=vector:expected_refusal)" if vc else "")


# --------------------------------------------------------------------------------------------
# §5.1 wire-jcs-and-hashes.json   (RUNNERS.md:268-297)
# --------------------------------------------------------------------------------------------
def gen_wire(d, e):
    seen = set()
    seen.add("jcs_positive")
    a = anchor(270, '`id = "jcs_positive#<item.id>"`, `verdict = "PASS"`')
    for it in d["jcs_positive"]:
        assert it.get("expected") == "VALID", it["id"]
        e.emit("jcs_positive#" + it["id"], "PASS", "", "runners-literal(=vector:expected=VALID)", a)
    seen.add("jcs_negative")
    a = anchor(271, '`id = "jcs_negative#<item.id>"`, `verdict = "REFUSE"`')
    for it in d["jcs_negative"]:
        e.emit("jcs_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", a)
    seen.add("jcs_html_escaping_goldens")
    a = anchor(272, '`id = "jcs_html_escaping_goldens#<item.id>"`, `verdict = "PASS"`')
    for it in d["jcs_html_escaping_goldens"]:
        e.emit("jcs_html_escaping_goldens#" + it["id"], "PASS", "", "runners-literal", a)
    seen.add("clause_commitment")
    e.emit("clause_commitment#0", "PASS", "", "runners-literal", anchor(273, '`id = "clause_commitment#0"`, `verdict = "PASS"`'))
    seen.add("claim_obj_golden")
    e.emit("claim_obj_golden#0", "PASS", "", "runners-literal", anchor(274, '`id = "claim_obj_golden#0"`, `verdict = "PASS"`'))
    seen.add("rfc9162_consistency_proofs")
    a = anchor(275, '`id = "rfc9162_consistency_proofs#<item.id>"`, `verdict = "PASS"` or `"REFUSE"` / `"CHAIN_FRAME_INVALID"`')
    for it in d["rfc9162_consistency_proofs"]:
        v, c, src = by_expected_valid(it, "CHAIN_FRAME_INVALID", "rfc9162_consistency_proofs#" + it["id"])
        e.emit("rfc9162_consistency_proofs#" + it["id"], v, c, src, a)
    seen.add("three_hashes_and_signatureset")
    th = d["three_hashes_and_signatureset"]
    a = anchor(276, '`id = "three_hashes_and_signatureset#2of3_ab"` and `"three_hashes_and_signatureset#2of3_ac"`, `verdict = "PASS"`')
    assert "envelope_2of3_subset_ab" in th and "envelope_2of3_subset_ac" in th
    e.emit("three_hashes_and_signatureset#2of3_ab", "PASS", "", "runners-literal", a,
           interp="literal id; maps to vector member envelope_2of3_subset_ab by name similarity")
    e.emit("three_hashes_and_signatureset#2of3_ac", "PASS", "", "runners-literal", a,
           interp="literal id; maps to vector member envelope_2of3_subset_ac by name similarity")
    a = anchor(276, '`negative_signaturesets[]` (`id = "negative_signaturesets#<item.id>"`, `verdict = "REFUSE"`)')
    for it in th["negative_signaturesets"]:
        # RUNNERS :276 fixes verdict REFUSE but names no code; §7.1 :375 'ok' => code must equal vector expected_refusal
        e.emit("negative_signaturesets#" + it["id"], "REFUSE", it["expected_refusal"], "vector-unnamed:expected_refusal", a,
               interp="RUNNERS:276 gives the verdict only; code taken from vector expected_refusal via §7.1 :375")
    seen.add("device_signature_algorithms")
    dsa = d["device_signature_algorithms"]
    a = anchor(277, 'plus `*_bad_sig` cryptographic-equation negatives refusing `WIRE_SIGNATURE`, skipping non-vector `"rule"`')
    for k in sorted(k for k in dsa if k != "rule"):
        if k.endswith("_bad_sig"):
            e.emit("device_signature_algorithms#" + k, "REFUSE", "WIRE_SIGNATURE", "runners-literal (key suffix _bad_sig)", a,
                   interp="verdict by key suffix")
        else:
            e.emit("device_signature_algorithms#" + k, "PASS", "", "runners-literal (sorted key, no _bad_sig suffix)", a,
                   interp="PASS inferred from absence of the *_bad_sig suffix (no vector expected field)")
    seen.add("ed25519_speccheck")
    a = anchor(278, '`id = "ed25519_speccheck#<item.id>"`, `verdict = "PASS"` or `"REFUSE"` / `"WIRE_SIGNATURE"`')
    for it in d["ed25519_speccheck"]:
        v, c, src = by_expected_valid(it, "WIRE_SIGNATURE", "ed25519_speccheck#" + it["id"])
        e.emit("ed25519_speccheck#" + it["id"], v, c, src, a)
    seen.add("fido2_wire_checks")
    a = anchor(279, '`id = "fido2_wire_checks#<item.id>"`, `verdict = "PASS"` or `"REFUSE"` / `"WIRE_SIGNATURE"`')
    for it in d["fido2_wire_checks"]:
        v, c, src = by_expected_valid(it, "WIRE_SIGNATURE", "fido2_wire_checks#" + it["id"])
        e.emit("fido2_wire_checks#" + it["id"], v, c, src, a)
    seen.add("journal_commit_vectors")
    jcv = d["journal_commit_vectors"]
    a = anchor(280, '`id = "journal_commit_vectors#init"`')
    assert "c0" in jcv
    e.emit("journal_commit_vectors#init", "PASS", "", "runners-literal", a)
    a = anchor(280, '`steps[]` in array order (`id = "journal_commit_vectors#<step.id>"`, `verdict = "PASS"`)')
    for st in jcv["steps"]:
        e.emit("journal_commit_vectors#" + st["id"], "PASS", "", "runners-literal", a)
    seen.add("artifact_and_log_primitives")
    alp = d["artifact_and_log_primitives"]
    anchor(281, '`"artifact_and_log_primitives.<subsection>#<id_or_0>"` (skipping non-vector `"rules"` metadata)')
    P = "artifact_and_log_primitives."
    rules = [  # (subsection, kind, verdict, code, line, needle)
        ("artifact_target_ids", "list", "PASS", "", 282, "`artifact_target_ids[]` (`#<item.id>`, `PASS`)"),
        ("auxpow_expected_index_goldens", "list", "PASS", "", 283, "`auxpow_expected_index_goldens[]` (`#<item.id>`, `PASS`)"),
        ("auxpow_parent_is_auxpow_reject", "single", "REFUSE", "TICKET_PROOF_INVALID", 284, "(`#0`, `REFUSE / TICKET_PROOF_INVALID`)"),
        ("ed25519_mixed_order_R_reject", "single", "REFUSE", "WIRE_SIGNATURE", 285, "(`#0`, `REFUSE / WIRE_SIGNATURE`)"),
        ("fsverity_sha256_linux", "list", "PASS", "", 286, "`fsverity_sha256_linux[]` (`#<item.id>`, `PASS`)"),
        ("loc_type_frames", "list", "PASS", "", 287, "`loc_type_frames[]` (`#<item.id>`, `PASS`)"),
        ("log_entry_digests", "entry_keys", "PASS", "", 288, "(`#<sorted_key>` for `entry_*` members only, skipping non-vector `\"input_content_addr\"`, `PASS`)"),
        ("log_id_golden", "single", "PASS", "", 289, "`log_id_golden` (`#0`, `PASS`)"),
        ("log_id_with_predecessor", "single", "PASS", "", 290, "`log_id_with_predecessor` (`#0`, `PASS`)"),
        ("pii_disclosure_golden", "single", "PASS", "", 291, "`pii_disclosure_golden` (`#0`, `PASS`)"),
        ("rfc9162_checkpoints_tree", "single", "PASS", "", 292, "`rfc9162_checkpoints_tree` (`#0`, `PASS`)"),
        ("salted_set_merkle_construction", "list", "PASS", "", 293, "`salted_set_merkle_construction[]` (`#<item.id>`, `PASS`)"),
        ("smt256_fixed_depth", "single", "PASS", "", 294, "`smt256_fixed_depth` (`#0`, `PASS`)"),
        ("smt256_multi_leaf", "single", "PASS", "", 295, "`smt256_multi_leaf` (`#0`, `PASS`)"),
        ("sshsig_real_keygen", "single", "PASS", "", 296, "`sshsig_real_keygen` (`#0`, `PASS`)"),
        ("x25519_low_order_rejects", "index", "REFUSE", "WIRE_KEY", 297, "(`#<0-based-index>`, `REFUSE / WIRE_KEY`)"),
    ]
    absent = []
    for sub, kind, verdict, code, ln, needle in rules:
        a = anchor(ln, needle)
        if sub not in alp:
            absent.append(sub)
            continue
        val = alp[sub]
        if kind == "list":
            for it in val:
                e.emit(P + sub + "#" + it["id"], verdict, code, "runners-literal", a)
        elif kind == "single":
            e.emit(P + sub + "#0", verdict, code, "runners-literal", a)
        elif kind == "entry_keys":
            for k in sorted(val):
                if not k.startswith("entry_"):
                    if k != "input_content_addr":
                        ASSUMPTIONS.append("log_entry_digests: non-entry_ key %r skipped (rule names only input_content_addr)" % k)
                    continue
                e.emit(P + sub + "#" + k, verdict, code, "runners-literal", a)
        elif kind == "index":
            for i, _ in enumerate(val):
                e.emit(P + sub + "#%d" % i, verdict, code, "runners-literal", a)
    listed = {r[0] for r in rules}
    unlisted = sorted(set(alp) - listed - {"rules"})
    meta = {"description", "suite", "version"}
    undocumented_top = sorted(set(d) - seen - meta)
    return {"alp_documented_absent": absent, "alp_unlisted_no_row": unlisted, "top_undocumented": undocumented_top,
            "dsa_bad_sig_members_present": sorted(k for k in dsa if k.endswith("_bad_sig"))}


# --------------------------------------------------------------------------------------------
# §5.2 ledger-scripts-and-opreturn.json   (RUNNERS.md:299-312)
# --------------------------------------------------------------------------------------------
def gen_ledger(d, e):
    seen = set()
    seen.add("bip68_csv_golden")
    a = anchor(301, '`id = "bip68_csv_golden#<item.id>"`, `PASS`')
    for it in d["bip68_csv_golden"]:
        e.emit("bip68_csv_golden#" + it["id"], "PASS", "", "runners-literal", a)
    seen.add("cast_to_bool_checks")
    a = anchor(302, '`id = "cast_to_bool_checks#<item.id>"`, `PASS`')
    for it in d["cast_to_bool_checks"]:
        e.emit("cast_to_bool_checks#" + it["id"], "PASS", "", "runners-literal", a)
    seen.add("cpfp_anchor")
    anchor(303, "emits no standalone NDJSON row")
    seen.add("merkle_batch_0x02")
    mb = d["merkle_batch_0x02"]
    a = anchor(304, 'emitted in exact fixed order: root (`"merkle_batch_0x02#root"`, `PASS`), each proof in `proofs[]` (`"merkle_batch_0x02#proof-<0-based-index>"`, `PASS`), and `negative_tampered_proof` (`"merkle_batch_0x02#negative_tampered_proof"`, `REFUSE / CHAIN_FRAME_INVALID`)')
    e.emit("merkle_batch_0x02#root", "PASS", "", "runners-literal", a)
    for i, _ in enumerate(mb["proofs"]):
        e.emit("merkle_batch_0x02#proof-%d" % i, "PASS", "", "runners-literal", a)
    assert "negative_tampered_proof" in mb
    e.emit("merkle_batch_0x02#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID", "runners-literal", a)
    seen.add("namecoin_consensus_retargets")
    a = anchor(305, '`id = "namecoin_consensus_retargets#<height>"`, `PASS`')
    for it in d["namecoin_consensus_retargets"]["mainnet_archival"]:
        e.emit("namecoin_consensus_retargets#%s" % it["height"], "PASS", "", "runners-literal", a)
    seen.add("namecoin_prefix_scripts")
    nps = d["namecoin_prefix_scripts"]
    a1 = anchor(306, '`positive[]` (`id = "namecoin_prefix_scripts.positive#<item.id>"`, `PASS`)')
    a2 = anchor(306, '`negative[]` (`id = "namecoin_prefix_scripts.negative#<item.id>"`, `REFUSE / <expected_refusal>`)')
    a3 = anchor(306, '`consensus_raw_positive[]` (`id = "namecoin_prefix_scripts.consensus_raw_positive#<item.id>"`, `PASS`')
    for it in nps["positive"]:
        e.emit("namecoin_prefix_scripts.positive#" + it["id"], "PASS", "", "runners-literal", a1)
    for it in nps["negative"]:
        e.emit("namecoin_prefix_scripts.negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", a2)
    for it in nps["consensus_raw_positive"]:
        e.emit("namecoin_prefix_scripts.consensus_raw_positive#" + it["id"], "PASS", "", "runners-literal", a3)
    for sec, ln in (("opreturn_criticality", 307), ("opreturn_frames", 308), ("opreturn_ignored", 309)):
        seen.add(sec)
        a = anchor(ln, '`id = "%s#<item.id>"`, `PASS`' % sec)
        for it in d[sec]:
            e.emit(sec + "#" + it["id"], "PASS", "", "runners-literal", a)
    seen.add("opreturn_negative")
    a = anchor(310, '`id = "opreturn_negative#<item.id>"`, `REFUSE / <expected_refusal>`')
    for it in d["opreturn_negative"]:
        e.emit("opreturn_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", a)
    seen.add("script_policies")
    a = anchor(311, '`id = "script_policies#<item.id>"`, `PASS`')
    for it in d["script_policies"]:
        e.emit("script_policies#" + it["id"], "PASS", "", "runners-literal", a)
    seen.add("script_policies_negative")
    a = anchor(312, '`id = "script_policies_negative#<item.id>"`, `REFUSE / <expected_refusal>`')
    for it in d["script_policies_negative"]:
        e.emit("script_policies_negative#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", a)
    meta = {"description", "suite", "version"}
    return {"top_undocumented": sorted(set(d) - seen - meta),
            "nested_undocumented": sorted(set(d["namecoin_consensus_retargets"]) - {"mainnet_archival", "rule"})
            + sorted(set(nps) - {"positive", "negative", "consensus_raw_positive"})}


# --------------------------------------------------------------------------------------------
# §5.3 constraints-and-schemas.json   (RUNNERS.md:314-321)
# --------------------------------------------------------------------------------------------
def gen_constraints(d, e):
    seen = set()
    seen.add("negative_chainview_schema_fixtures")
    a = anchor(316, '`verdict = "REFUSE"`, `refusal_code = "CHAIN_UNHEALTHY"`')
    for it in d["negative_chainview_schema_fixtures"]:
        assert it["expected_refusal"] == "CHAIN_UNHEALTHY", it["id"]
        e.emit("negative_chainview_schema_fixtures#" + it["id"], "REFUSE", "CHAIN_UNHEALTHY", "runners-literal(=vector:expected_refusal)", a)
    seen.add("negative_guardian_consistency_fixtures")
    a = anchor(317, '`verdict = "REFUSE"`, `refusal_code = <expected_refusal>`')
    for it in d["negative_guardian_consistency_fixtures"]:
        e.emit("negative_guardian_consistency_fixtures#" + it["id"], "REFUSE", it["expected_refusal"], "vector:expected_refusal", a)
    seen.add("negative_schema_fixtures")
    a = anchor(318, '`verdict = "REFUSE"`, `refusal_code = "WIRE_MEMBER"`')
    for it in d["negative_schema_fixtures"]:
        assert it["expected_refusal"] == "WIRE_MEMBER", it["id"]
        e.emit("negative_schema_fixtures#" + it["id"], "REFUSE", "WIRE_MEMBER", "runners-literal(=vector:expected_refusal)", a)
    seen.add("negative_semantic_fixtures")
    a = anchor(319, 'MUST execute the real `SPEC-06 §4 Step 11c` mechanical-action terms-text ban check, emitting `verdict = "REFUSE"`, `refusal_code = "GRANT_TEXT_FORBIDDEN"`')
    for it in d["negative_semantic_fixtures"]:
        if it.get("stage") == "post_wire_mechanical_check":
            assert it["expected_refusal"] == "GRANT_TEXT_FORBIDDEN"
            e.emit("negative_semantic_fixtures#" + it["id"], "REFUSE", "GRANT_TEXT_FORBIDDEN", "runners-literal(=vector:expected_refusal)", a)
        else:
            e.emit("negative_semantic_fixtures#" + it["id"], "REFUSE", it["expected_refusal"], "vector-unnamed:expected_refusal", a,
                   interp="RUNNERS:319 lists the step/code families but no per-row code rule; code from vector expected_refusal")
    seen.add("predicate_matches")
    a = anchor(320, '-> `verdict = "PASS"` when `expected == true`, OR **`verdict = "FAIL"`, `refusal_code = ""`** when `expected == false`')
    for it in d["predicate_matches"]:
        assert isinstance(it["expected"], bool)
        if it["expected"]:
            e.emit("predicate_matches#" + it["id"], "PASS", "", "vector:expected", a)
        else:
            e.emit("predicate_matches#" + it["id"], "FAIL", "", "vector:expected", a)
    seen.add("predicate_narrowing")
    a = anchor(321, '`verdict = "REFUSE"`, `refusal_code = "GRANT_CHILD_WIDER"` when widened (`expected == false`)')
    for it in d["predicate_narrowing"]:
        assert isinstance(it["expected"], bool)
        if it["expected"]:
            e.emit("predicate_narrowing#" + it["id"], "PASS", "", "vector:expected", a)
        else:
            e.emit("predicate_narrowing#" + it["id"], "REFUSE", "GRANT_CHILD_WIDER", "vector:expected + runners-literal code", a)
    meta = {"description", "suite", "version"}
    return {"top_undocumented": sorted(set(d) - seen - meta)}


# --------------------------------------------------------------------------------------------
# Runner-dispatched suites (§4 :183-184, §7.2 :396-397)
# --------------------------------------------------------------------------------------------
def gen_matrix(d, e):
    a = anchor(183, "verifier verdict is `REFUSE` with `refusal_code == expected_refusal`") + "," + anchor(396, '**`id = case["code"]`**')
    for c in d["cases"]:
        e.emit(c["code"], "REFUSE", c["expected_refusal"], "vector:expected_refusal", a)


def gen_security(d, e):
    a = anchor(184, "`expected_refusal` is `null` on non-`REFUSE` verdicts") + "," + anchor(397, '**`id = case["id"]`**')
    for c in d["cases"]:
        v = c["expected_verdict"]
        r = c["expected_refusal"]
        if v == "REFUSE":
            e.emit(c["id"], v, r, "vector:expected_verdict+expected_refusal", a)
        else:
            assert r is None, c["id"]
            e.emit(c["id"], v, "", "vector:expected_verdict", a)


# --------------------------------------------------------------------------------------------
# Sequential traces (§6.1-§6.4 :332-360, §7.2 :398)
# --------------------------------------------------------------------------------------------
def opt(x):
    return x if x is not None else ""


def gen_trace01(d, e):
    for n, st in enumerate(d["steps"], 1):
        rid = "trace-01#step-%d" % n
        if "invocation" in st:
            e.emit(rid, st["expected_verdict"], opt(st.get("expected_refusal")), "vector:steps[%d].expected_verdict/expected_refusal" % (n - 1),
                   anchor(335, "assert `(expected_verdict, expected_refusal)`"))
        else:
            assert st["expected_seal_refusal"] == "SEAL_SPENT"
            e.emit(rid, "REFUSE", "SEAL_SPENT", "runners-literal(=vector:expected_seal_refusal)",
                   anchor(336, 'emit `verdict = "REFUSE"`, `refusal_code = "SEAL_SPENT"`'))


def gen_trace02(d, e):
    av = d["assent_verdicts"]
    a = anchor(340, "each item in `assent_verdicts[0..2]`")
    for i in range(3):
        x = av[i]
        e.emit("trace-02#step-%d" % (i + 1), x["expected_verdict"], opt(x.get("expected_refusal")),
               "vector:assent_verdicts[%d].expected_verdict/expected_refusal" % i, a)
    co = d["co_tenant_same_role_contract"]
    e.emit("trace-02#step-4", co["expected_verdict"], opt(co.get("expected_refusal")), "vector:co_tenant_same_role_contract.expected_verdict",
           anchor(341, "`co_tenant_same_role_contract` via `verify_contract_assents(contract, assents, None, chain)`"))
    nr = d["name_recovery_positive_traces"]
    ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
    bb = nr["branch_b_post_delay_recovery_promotes_b3"]
    a5 = anchor(342, '(asserting `expected_verdict` [`"ADMIT_WARD"`]')
    assert ba["expected_verdict"] == "ADMIT_WARD"
    e.emit("trace-02#step-5", ba["expected_verdict"], "", "vector:branch_a.expected_verdict(=runners-literal ADMIT_WARD)", a5)
    e.emit("trace-02#step-6", "REFUSE", ba["expected_cancelled_b2_refusal"], "vector:branch_a.expected_cancelled_b2_refusal",
           anchor(343, "`REFUSE / <expected_cancelled_b2_refusal>`"))
    a7 = anchor(344, '(asserting `expected_verdict` [`"ADMIT_WARD"`]')
    assert bb["expected_verdict"] == "ADMIT_WARD"
    e.emit("trace-02#step-7", bb["expected_verdict"], "", "vector:branch_b.expected_verdict(=runners-literal ADMIT_WARD)", a7)
    e.emit("trace-02#step-8", "REFUSE", bb["expected_superseded_b1_refusal"], "vector:branch_b.expected_superseded_b1_refusal",
           anchor(345, "`REFUSE / <expected_superseded_b1_refusal>`"))


def gen_trace03(d, e):
    c1 = d["child_1_trace"]
    sa = c1["step_a_mempool_unconfirmed"]
    e.emit("trace-03#step-1", sa["expected_verdict"], opt(sa.get("expected_refusal")), "vector:step_a.expected_verdict/expected_refusal",
           anchor(350, "`trace-03#step-1`: `child_1_trace.step_a_mempool_unconfirmed`"))
    sb = c1["step_b_crash_in_effect_window"]
    assert sb["expected_verdict_after_restart"] == "UNCERTAIN"
    e.emit("trace-03#step-2", sb["expected_verdict_after_restart"], "", "vector:step_b.expected_verdict_after_restart(=runners-literal UNCERTAIN)",
           anchor(351, "Emits the post-restart retry verdict (`UNCERTAIN`)"))
    # RUNNERS literal (verdict, code) per step, cross-checked with the vector fields
    lit = {3: ("step_c_confirmed_execute", 352, "(`ADMIT`, exact `journal_chain`", ("ADMIT", "")),
           4: ("step_d_unauthenticated_replay_rejected", 353, "(`REFUSE / WIRE_SIGNATURE`", ("REFUSE", "WIRE_SIGNATURE")),
           5: ("step_e_authenticated_replay_same_invocation_id", 354, "(`ADMIT`, cached receipt, 0 writes)", ("ADMIT", "")),
           6: ("step_f_new_nonce_replay", 355, "`REFUSE / INVOKE_REPLAY`", ("REFUSE", "INVOKE_REPLAY"))}
    for n in (3, 4, 5, 6):
        key, ln, needle, want = lit[n]
        s = c1[key]
        got = (s["expected_verdict"], opt(s.get("expected_refusal")))
        if got != want:
            raise SystemExit("trace-03 step-%d: vector %r contradicts RUNNERS literal %r" % (n, got, want))
        e.emit("trace-03#step-%d" % n, got[0], got[1], "runners-literal(=vector:%s.expected_verdict/expected_refusal)" % key, anchor(ln, needle))
    aq = d["atomic_quota_rollback"]
    got = (aq["expected_verdict"], opt(aq.get("expected_refusal")))
    assert got == ("REFUSE", "QUOTA_EXCEEDED"), got
    e.emit("trace-03#step-7", got[0], got[1], "runners-literal(=vector:atomic_quota_rollback.expected_verdict/expected_refusal)",
           anchor(356, "`REFUSE / QUOTA_EXCEEDED`"))
    c2 = d["child_2_issuer_revocation"]
    assert c2["first_observation_refusal"] == "SEAL_SPENT"
    e.emit("trace-03#step-8", "REFUSE", "SEAL_SPENT", "runners-literal(=vector:first_observation_refusal)", anchor(357, "`REFUSE / SEAL_SPENT`"),
           interp="RUNNERS names child_2_issuer_revocation.first_invocation; the vector's code field is first_observation_refusal")
    assert c2["subsequent_request_refusal"] == "GRANT_CLOSED"
    e.emit("trace-03#step-9", "REFUSE", "GRANT_CLOSED", "runners-literal(=vector:subsequent_request_refusal)", anchor(358, "`REFUSE / GRANT_CLOSED`"),
           interp="RUNNERS names child_2_issuer_revocation.subsequent_invocation; the vector's code field is subsequent_request_refusal")


def gen_trace04(d, e):
    a = anchor(360, "asserting `(expected_verdict, expected_refusal)`")
    for n, st in enumerate(d["steps"], 1):
        e.emit("trace-04#step-%d" % n, st["expected_verdict"], opt(st.get("expected_refusal")),
               "vector:steps[%d].expected_verdict/expected_refusal" % (n - 1), a)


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

TRACE_COUNTS = {"trace-01-mail-offline-revoke.json": (332, "(`4` NDJSON rows: `trace-01#step-1..4`)", 4),
                "trace-02-guardian-succession-assent.json": (337, "(`8` NDJSON rows: `trace-02#step-1..8`)", 8),
                "trace-03-delegation-pool-single-use.json": (346, "(`9` NDJSON rows: `trace-03#step-1..9`)", 9),
                "trace-04-agent-guardian-intake.json": (359, "(`4` NDJSON rows: `trace-04#step-1..4`)", 4)}


def derive():
    suites, ln = runners_suite_order()
    side = {"suite_order_source": "vectors/RUNNERS.md:%d-%d" % (ln, ln + len(suites)), "suites": suites, "sections": {}}
    if suites != sorted(suites):
        raise SystemExit("RUNNERS §7.2 suite list is not sorted")
    anchor(394, 'Rows are ordered stably by `(suite, id.split("#", 1)[0] if suite in DIRECT_SUITES else "", emission_index)`')
    rows = []
    for suite in suites:
        if suite not in GEN:
            raise SystemExit("RUNNERS lists a suite this generator has no §5/§6 rule for: " + suite)
        d = load_vec(suite)
        e = Emitter(suite)
        info = GEN[suite](d, e)
        if info:
            side["sections"][suite] = info
        if suite in TRACE_COUNTS:
            l, needle, cnt = TRACE_COUNTS[suite]
            anchor(l, needle)
            if len(e.rows) != cnt:
                raise SystemExit("%s: %d rows but RUNNERS says %d" % (suite, len(e.rows), cnt))
        for idx, (rid, verdict, code) in enumerate(e.rows):
            rows.append((suite, rid, verdict, code, idx))
        del d
    # §7.2 :394 global sort key (suite, id.split("#",1)[0] if suite in DIRECT_SUITES else "", emission_index)
    rows.sort(key=lambda r: (r[0], r[1].split("#", 1)[0] if r[0] in DIRECT else "", r[4]))
    keyset = Counter((r[0], r[1]) for r in rows)
    dups = [k for k, v in keyset.items() if v > 1]
    if dups:
        raise SystemExit("duplicate (suite,id): %r" % dups[:5])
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
    except SystemExit:
        raise
    except Exception as ex:  # noqa
        import traceback
        traceback.print_exc()
        print("ERROR: %r" % ex)
        sys.exit(2)
    if ANCHOR_ERRORS:
        print("ANCHOR ERRORS (transcription stale):")
        for x in ANCHOR_ERRORS:
            print("  " + x)
        sys.exit(2)
    data = "".join(lines).encode("utf-8")
    with open(a.out, "wb") as f:
        f.write(data)
    src = Counter(p["source"].split(":")[0].split("(")[0].strip() for p in PROV)
    interp = [p for p in PROV if "interp" in p]
    with open(a.prov, "w", encoding="utf-8") as f:
        json.dump({"side": side, "assumptions": ASSUMPTIONS, "source_counts": src, "rows": PROV}, f, indent=1, sort_keys=True)
    per_suite = Counter(json.loads(x)["suite"] for x in lines)
    print("suite order source: %s" % side["suite_order_source"])
    for s in side["suites"]:
        print("  %-45s %5d rows" % (s, per_suite[s]))
    print("section bookkeeping: %s" % json.dumps(side["sections"], sort_keys=True))
    print("assumptions (non-row): %d %s" % (len(ASSUMPTIONS), ASSUMPTIONS))
    print("row provenance classes: %s" % dict(sorted(src.items())))
    print("rows with an interpretive note: %d" % len(interp))
    for k, v in sorted(Counter(p["interp"] for p in interp).items()):
        print("   %3d x %s" % (v, k))
    print("anchors verified: all %d rule anchors contain their literal needle" % len({p["anchor"] for p in PROV}))
    print("derived rows: %d" % len(lines))
    print("derived sha256: %s" % hashlib.sha256(data).hexdigest())
    print("written: %s" % a.out)


if __name__ == "__main__":
    main()
