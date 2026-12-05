#!/usr/bin/env python3
"""Clean-room expected-NDJSON generator for SealLink v1.0.0-draft.21.

Implements ONLY what vectors/RUNNERS.md says:
  §5.1-§5.3  direct-suite section names, row-ID patterns and verdicts,
  §6.1-§6.4  trace step manifests (one row per executed step),
  §7.1       row schema {id, ok, refusal_code, suite, verdict}, closed verdict enum,
             refusal_code == "" iff verdict != "REFUSE",
  §7.2       suite order from conformance/floor.json["required_vector_suites"],
             global sort key (suite, id.split("#",1)[0] if direct else "", emission_index),
             matrix id = case["code"], security id = case["id"], traces "<trace>#step-<n>".
Every row's verdict/refusal_code comes from the vector's documented expected
fields, with ok = true. Serialization: Restricted RFC 8785 JCS + LF.

No implementation code (tools/*.py etc.) was read to write this file.

Where RUNNERS.md / the vector does not determine a row, the generator records an
"UNDETERMINED" note (see --strict). In --strict mode the row verdict is the
literal string "UNDETERMINED" so a byte diff exposes it; in default mode it
falls back to the most specific value the corpus text allows and records the
assumption in the side log.

--adopt-reference-quirks applies the only two behaviours of the reference NDJSON that RUNNERS.md does
not document (found by the diff; see FINDINGS A-01/A-02): device_signature_algorithms emitted in the
order ed25519, p256_low_s, ssh_ed25519, fido2_es256, fido2_eddsa (RUNNERS mandates sorted order), and
artifact_and_log_primitives.log_entry_digests#input_content_addr skipped (RUNNERS says every sorted key).

Results on v1.0.0-draft.21 (bd4e015):
  default (RUNNERS-literal)    : 3051 rows, sha256 87f6020d35d893da27390e0eae2ec6b614021a4a4a66e94fe63adb67fa5c0119
  --strict                     : 3051 rows, sha256 9e9266d7096fc159f78d2c52c9f5fbdcd3897edb821a35da79b38cb8bb56afcd
  --adopt-reference-quirks     : 3050 rows, sha256 a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738
                                 (byte-identical to the canonical reference NDJSON)

Usage (from repo root):
  python cleanroom_expected_ndjson.py [--strict] [--adopt-reference-quirks] [--out PATH] [--diff REF.ndjson] [--log PATH]
Exit code 0 always on successful generation (diff results are reported, not asserted).
"""
import argparse
import hashlib
import json
import os
import sys

REPO = os.getcwd()

UNDETERMINED_NOTES = []


# ---------------------------------------------------------------------------
# Restricted RFC 8785 JCS (only strings / booleans / ints / objects / arrays
# are needed for NDJSON rows). ECMAScript JSON.stringify string escaping:
# only '"', '\\' and U+0000..U+001F are escaped; no HTML escaping; UTF-8 output.
# ---------------------------------------------------------------------------
_SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


def jcs_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append(_SHORT.get(o, "\\u%04x" % o))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_key(k):
    # RFC 8785 sorts member names by UTF-16 code units.
    return k.encode("utf-16-be")


def jcs(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return jcs_string(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(jcs_string(k) + ":" + jcs(v[k]) for k in sorted(v, key=utf16_key)) + "}"
    raise TypeError("unsupported type in NDJSON row: %r" % type(v))


def load(rel):
    with open(os.path.join(REPO, rel), "r", encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Row emission helpers
# ---------------------------------------------------------------------------
class Emitter:
    def __init__(self, suite):
        self.suite = suite
        self.rows = []  # (id, verdict, refusal_code)

    def emit(self, rid, verdict, refusal=""):
        self.rows.append((rid, verdict, refusal if verdict == "REFUSE" else ""))


def note(suite, rid, msg):
    UNDETERMINED_NOTES.append({"suite": suite, "id": rid, "note": msg})


# ---------------------------------------------------------------------------
# §5.1 wire-jcs-and-hashes.json
# ---------------------------------------------------------------------------
ADOPT_QUIRKS = False
# Undocumented reference behaviour (NOT in RUNNERS.md), applied only with --adopt-reference-quirks
QUIRK_DSA_ORDER = ["owner_command_ed25519", "owner_command_p256_low_s", "owner_command_ssh_ed25519",
                   "owner_command_fido2_es256", "owner_command_fido2_eddsa"]
QUIRK_LED_SKIP = {"input_content_addr"}


def gen_wire(doc, e):
    for it in doc["jcs_positive"]:
        e.emit("jcs_positive#%s" % it["id"], "PASS")
    for it in doc["jcs_negative"]:
        e.emit("jcs_negative#%s" % it["id"], "REFUSE", it["expected_refusal"])
    for it in doc["jcs_html_escaping_goldens"]:
        e.emit("jcs_html_escaping_goldens#%s" % it["id"], "PASS")
    e.emit("clause_commitment#0", "PASS")
    e.emit("claim_obj_golden#0", "PASS")
    th = doc["three_hashes_and_signatureset"]
    e.emit("three_hashes_and_signatureset#2of3_ab", "PASS")
    e.emit("three_hashes_and_signatureset#2of3_ac", "PASS")
    for it in th["negative_signaturesets"]:
        e.emit("negative_signaturesets#%s" % it["id"], "REFUSE", it["expected_refusal"])
    dsa = doc["device_signature_algorithms"]
    for k in (QUIRK_DSA_ORDER if ADOPT_QUIRKS else sorted(dsa)):
        if k == "rule":  # "skipping non-vector "rule""
            continue
        e.emit("device_signature_algorithms#%s" % k, "PASS")
    for it in doc["ed25519_speccheck"]:
        if it["expected_valid"]:
            e.emit("ed25519_speccheck#%s" % it["id"], "PASS")
        else:
            e.emit("ed25519_speccheck#%s" % it["id"], "REFUSE", "WIRE_SIGNATURE")
    for it in doc["fido2_wire_checks"]:
        if it["expected_valid"]:
            e.emit("fido2_wire_checks#%s" % it["id"], "PASS")
        else:
            e.emit("fido2_wire_checks#%s" % it["id"], "REFUSE", "WIRE_SIGNATURE")
    jcv = doc["journal_commit_vectors"]
    e.emit("journal_commit_vectors#init", "PASS")
    for st in jcv["steps"]:
        e.emit("journal_commit_vectors#%s" % st["id"], "PASS")
    alp = doc["artifact_and_log_primitives"]
    P = "artifact_and_log_primitives."
    listed = {
        "artifact_target_ids": ("list", "PASS", ""),
        "auxpow_expected_index_goldens": ("list", "PASS", ""),
        "auxpow_parent_is_auxpow_reject": ("single", "REFUSE", "TICKET_PROOF_INVALID"),
        "ed25519_mixed_order_R_reject": ("single", "REFUSE", "WIRE_SIGNATURE"),
        "fsverity_sha256_linux": ("list", "PASS", ""),
        "loc_type_frames": ("list", "PASS", ""),
        "log_entry_digests": ("sorted_keys", "PASS", ""),
        "log_id_golden": ("single", "PASS", ""),
        "log_id_with_predecessor": ("single", "PASS", ""),
        "pii_disclosure_golden": ("single", "PASS", ""),
        "rfc9162_checkpoints_tree": ("single", "PASS", ""),
        "rfc9162_consistency_proofs": ("list_expected", None, None),  # "when present"
        "salted_set_merkle_construction": ("list", "PASS", ""),
        "smt256_fixed_depth": ("single", "PASS", ""),
        "smt256_multi_leaf": ("single", "PASS", ""),
        "sshsig_real_keygen": ("single", "PASS", ""),
        "x25519_low_order_rejects": ("index", "REFUSE", "WIRE_KEY"),
    }
    for sub, (kind, verdict, code) in listed.items():
        if sub not in alp:
            continue
        val = alp[sub]
        if kind == "list":
            for it in val:
                e.emit("%s%s#%s" % (P, sub, it["id"]), verdict, code)
        elif kind == "single":
            e.emit("%s%s#0" % (P, sub), verdict, code)
        elif kind == "sorted_keys":
            for k in sorted(val):
                if ADOPT_QUIRKS and k in QUIRK_LED_SKIP:
                    continue
                e.emit("%s%s#%s" % (P, sub, k), verdict, code)
        elif kind == "index":
            for i, _ in enumerate(val):
                e.emit("%s%s#%d" % (P, sub, i), verdict, code)
        elif kind == "list_expected":
            for it in val:
                exp = it.get("expected_refusal")
                if exp:
                    e.emit("%s%s#%s" % (P, sub, it["id"]), "REFUSE", exp)
                else:
                    e.emit("%s%s#%s" % (P, sub, it["id"]), "PASS")
    unlisted = sorted(set(alp) - set(listed))
    return unlisted  # e.g. "rules"


# ---------------------------------------------------------------------------
# §5.2 ledger-scripts-and-opreturn.json
# ---------------------------------------------------------------------------
def gen_ledger(doc, e):
    for it in doc["bip68_csv_golden"]:
        e.emit("bip68_csv_golden#%s" % it["id"], "PASS")
    for it in doc["cast_to_bool_checks"]:
        e.emit("cast_to_bool_checks#%s" % it["id"], "PASS")
    # cpfp_anchor: "emits no standalone NDJSON row"
    mb = doc["merkle_batch_0x02"]
    e.emit("merkle_batch_0x02#root", "PASS")
    for i, _ in enumerate(mb["proofs"]):
        e.emit("merkle_batch_0x02#proof-%d" % i, "PASS")
    e.emit("merkle_batch_0x02#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID")
    nr = doc["namecoin_consensus_retargets"]
    for it in nr["mainnet_archival"]:
        e.emit("namecoin_consensus_retargets#%s" % it["height"], "PASS")
    for it in nr.get("mainnet_auxpow_archival", []) + doc.get("mainnet_auxpow_archival", []):
        if it.get("expected_refusal"):
            e.emit("mainnet_auxpow_archival#%s" % it["id"], "REFUSE", it["expected_refusal"])
        else:
            e.emit("mainnet_auxpow_archival#%s" % it["id"], "PASS")
    nps = doc["namecoin_prefix_scripts"]
    for it in nps["positive"]:
        e.emit("namecoin_prefix_scripts.positive#%s" % it["id"], "PASS")
    for it in nps["negative"]:
        e.emit("namecoin_prefix_scripts.negative#%s" % it["id"], "REFUSE", it["expected_refusal"])
    for it in nps["consensus_raw_positive"]:
        e.emit("namecoin_prefix_scripts.consensus_raw_positive#%s" % it["id"], "PASS")
    for sec in ("opreturn_criticality", "opreturn_frames", "opreturn_ignored", "script_policies"):
        for it in doc[sec]:
            e.emit("%s#%s" % (sec, it["id"]), "PASS")
    for sec in ("opreturn_negative", "script_policies_negative"):
        for it in doc[sec]:
            e.emit("%s#%s" % (sec, it["id"]), "REFUSE", it["expected_refusal"])


# ---------------------------------------------------------------------------
# §5.3 constraints-and-schemas.json
# ---------------------------------------------------------------------------
def gen_constraints(doc, e):
    for it in doc["negative_chainview_schema_fixtures"]:
        e.emit("negative_chainview_schema_fixtures#%s" % it["id"], "REFUSE", "CHAIN_UNHEALTHY")
    for it in doc["negative_guardian_consistency_fixtures"]:
        e.emit("negative_guardian_consistency_fixtures#%s" % it["id"], "REFUSE", it["expected_refusal"])
    for it in doc["negative_schema_fixtures"]:
        e.emit("negative_schema_fixtures#%s" % it["id"], "REFUSE", "WIRE_MEMBER")
    for it in doc["negative_semantic_fixtures"]:
        e.emit("negative_semantic_fixtures#%s" % it["id"], "REFUSE", it["expected_refusal"])
    for it in doc["predicate_matches"]:
        if it["expected"] is True:
            e.emit("predicate_matches#%s" % it["id"], "PASS")
        else:
            e.emit("predicate_matches#%s" % it["id"], "FAIL")
    for it in doc["predicate_narrowing"]:
        if it["expected"] is True:
            e.emit("predicate_narrowing#%s" % it["id"], "PASS")
        else:
            e.emit("predicate_narrowing#%s" % it["id"], "REFUSE", "GRANT_CHILD_WIDER")


# ---------------------------------------------------------------------------
# §7.2 runner-dispatched suites
# ---------------------------------------------------------------------------
def gen_matrix(doc, e):
    for c in doc["cases"]:
        e.emit(c["code"], "REFUSE", c["expected_refusal"])


def gen_security(doc, e):
    for c in doc["cases"]:
        v = c["expected_verdict"]
        e.emit(c["id"], v, c["expected_refusal"] or "")


# ---------------------------------------------------------------------------
# §6 traces
# ---------------------------------------------------------------------------
def gen_trace01(doc, e, strict):
    for i, st in enumerate(doc["steps"], 1):
        rid = "trace-01#step-%d" % i
        if "invocation" in st:
            e.emit(rid, st["expected_verdict"], st.get("expected_refusal") or "")
        else:
            # "emit verdict = REFUSE, refusal_code = SEAL_SPENT" (asserting expected_seal_refusal)
            e.emit(rid, "REFUSE", "SEAL_SPENT")


def gen_trace02(doc, e, strict):
    av = doc["assent_verdicts"]
    for i in range(3):
        a = av[i]
        e.emit("trace-02#step-%d" % (i + 1), a["expected_verdict"], a.get("expected_refusal") or "")
    co = doc["co_tenant_same_role_contract"]
    e.emit("trace-02#step-4", co["expected_verdict"], co.get("expected_refusal") or "")
    nr = doc["name_recovery_positive_traces"]
    ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
    bb = nr["branch_b_post_delay_recovery_promotes_b3"]
    for rid, br in (("trace-02#step-5", ba), ("trace-02#step-7", bb)):
        if "expected_verdict" in br:
            e.emit(rid, br["expected_verdict"])
        else:
            note("trace-02-guardian-succession-assent.json", rid,
                 "RUNNERS §6.2 says 'verdict ADMIT_WARD / ADMIT_AUTONOMOUS' and the vector branch has no "
                 "expected_verdict field; the verdict cannot be derived from documented expected fields")
            if strict:
                e.emit(rid, "UNDETERMINED")
            else:
                # Fallback: corpus-text heuristic (subject is a child/ward origin) -> ADMIT_WARD.
                e.emit(rid, "ADMIT_WARD")
        if rid == "trace-02#step-5":
            e.emit("trace-02#step-6", "REFUSE", ba["expected_cancelled_b2_refusal"])
        else:
            e.emit("trace-02#step-8", "REFUSE", bb["expected_superseded_b1_refusal"])


def gen_trace03(doc, e, strict):
    c1 = doc["child_1_trace"]
    sa = c1["step_a_mempool_unconfirmed"]
    e.emit("trace-03#step-1", sa["expected_verdict"], sa.get("expected_refusal") or "")
    sb = c1["step_b_crash_in_effect_window"]
    # "Emits rb2 verdict (UNCERTAIN)"
    e.emit("trace-03#step-2", sb["expected_verdict_after_restart"])
    sc = c1["step_c_confirmed_execute"]
    e.emit("trace-03#step-3", sc["expected_verdict"], sc.get("expected_refusal") or "")
    sd = c1["step_d_unauthenticated_replay_rejected"]
    e.emit("trace-03#step-4", sd["expected_verdict"], sd.get("expected_refusal") or "")
    se = c1["step_e_authenticated_replay_same_invocation_id"]
    e.emit("trace-03#step-5", se["expected_verdict"], se.get("expected_refusal") or "")
    sf = c1["step_f_new_nonce_replay"]
    e.emit("trace-03#step-6", sf["expected_verdict"], sf.get("expected_refusal") or "")
    aq = doc["atomic_quota_rollback"]
    e.emit("trace-03#step-7", aq["expected_verdict"], aq.get("expected_refusal") or "")
    c2 = doc["child_2_issuer_revocation"]
    e.emit("trace-03#step-8", "REFUSE", c2["first_observation_refusal"])
    e.emit("trace-03#step-9", "REFUSE", c2["subsequent_request_refusal"])


def gen_trace04(doc, e, strict):
    for i, st in enumerate(doc["steps"], 1):
        e.emit("trace-04#step-%d" % i, st["expected_verdict"], st.get("expected_refusal") or "")


DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}


def generate(strict=False, sec_doc=None):
    floor = load("conformance/floor.json")
    suites = floor["required_vector_suites"]
    all_rows = []
    side = {"unlisted_sections": {}}
    for suite in suites:
        doc = sec_doc if (suite == "security-conformance.json" and sec_doc is not None) else load("vectors/" + suite)
        e = Emitter(suite)
        if suite == "wire-jcs-and-hashes.json":
            side["unlisted_sections"][suite] = gen_wire(doc, e)
        elif suite == "ledger-scripts-and-opreturn.json":
            gen_ledger(doc, e)
        elif suite == "constraints-and-schemas.json":
            gen_constraints(doc, e)
        elif suite == "refusal-coverage-matrix.json":
            gen_matrix(doc, e)
        elif suite == "security-conformance.json":
            gen_security(doc, e)
        elif suite.startswith("trace-01"):
            gen_trace01(doc, e, strict)
        elif suite.startswith("trace-02"):
            gen_trace02(doc, e, strict)
        elif suite.startswith("trace-03"):
            gen_trace03(doc, e, strict)
        elif suite.startswith("trace-04"):
            gen_trace04(doc, e, strict)
        else:
            raise SystemExit("unknown suite " + suite)
        for idx, (rid, verdict, code) in enumerate(e.rows):
            all_rows.append((suite, rid, verdict, code, idx))
    # §7.2 global sort key: (suite, id.split("#",1)[0] if suite in DIRECT else "", emission_index)
    suite_rank = {s: i for i, s in enumerate(suites)}
    all_rows.sort(key=lambda r: (suite_rank[r[0]], r[1].split("#", 1)[0] if r[0] in DIRECT else "", r[4]))
    lines = []
    for suite, rid, verdict, code, _ in all_rows:
        row = {"id": rid, "ok": True, "refusal_code": code, "suite": suite, "verdict": verdict}
        lines.append(jcs(row) + "\n")
    return lines, side


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="emit UNDETERMINED for rows the corpus does not determine")
    ap.add_argument("--out", default=None)
    ap.add_argument("--diff", default=None, help="reference NDJSON to diff against")
    ap.add_argument("--log", default=None, help="write diff log here")
    ap.add_argument("--adopt-reference-quirks", action="store_true",
                    help="apply the 2 undocumented reference behaviours found by the diff")
    a = ap.parse_args()
    global ADOPT_QUIRKS
    ADOPT_QUIRKS = a.adopt_reference_quirks
    lines, side = generate(strict=a.strict)
    data = "".join(lines).encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    if a.out:
        with open(a.out, "wb") as f:
            f.write(data)
    out = []
    out.append("mode: strict=%s adopt_reference_quirks=%s" % (a.strict, ADOPT_QUIRKS))
    out.append("generated rows: %d" % len(lines))
    out.append("generated sha256: %s" % digest)
    out.append("unlisted (no-row) subsections: %s" % json.dumps(side["unlisted_sections"]))
    out.append("undetermined notes: %d" % len(UNDETERMINED_NOTES))
    for n in UNDETERMINED_NOTES:
        out.append("  UNDETERMINED %s %s :: %s" % (n["suite"], n["id"], n["note"]))
    if a.diff:
        ref = open(a.diff, "rb").read()
        out.append("reference sha256: %s" % hashlib.sha256(ref).hexdigest())
        out.append("byte-identical: %s" % (ref == data))
        ref_lines = ref.decode("utf-8").splitlines(keepends=True)
        gen_rows = [json.loads(x) for x in lines]
        ref_rows = [json.loads(x) for x in ref_lines]
        out.append("reference rows: %d" % len(ref_rows))
        gk = [(r["suite"], r["id"]) for r in gen_rows]
        rk = [(r["suite"], r["id"]) for r in ref_rows]
        gset, rset = set(gk), set(rk)
        missing = [k for k in rk if k not in gset]
        extra = [k for k in gk if k not in rset]
        out.append("rows in reference but not generated (missing): %d" % len(missing))
        for k in missing:
            out.append("  MISSING %s %s" % k)
        out.append("rows generated but not in reference (extra): %d" % len(extra))
        for k in extra:
            out.append("  EXTRA %s %s" % k)
        gmap = {(r["suite"], r["id"]): r for r in gen_rows}
        val_diff = 0
        for r in ref_rows:
            k = (r["suite"], r["id"])
            if k in gmap and gmap[k] != r:
                val_diff += 1
                out.append("  VALUE %s %s ref=%s gen=%s" % (k[0], k[1], jcs(r), jcs(gmap[k])))
        out.append("rows with value differences: %d" % val_diff)
        # ordering diff among common keys
        common_r = [k for k in rk if k in gset]
        common_g = [k for k in gk if k in rset]
        order_diff = sum(1 for x, y in zip(common_r, common_g) if x != y)
        out.append("ordering positions differing among common rows: %d" % order_diff)
        if order_diff:
            shown = 0
            for i, (x, y) in enumerate(zip(common_r, common_g)):
                if x != y:
                    out.append("  ORDER pos=%d ref=%s gen=%s" % (i, x, y))
                    shown += 1
                    if shown >= 40:
                        break
        # first differing line
        for i, (x, y) in enumerate(zip(ref_lines, lines)):
            if x != y:
                out.append("first differing line: %d" % (i + 1))
                out.append("  ref: %s" % x.rstrip("\n"))
                out.append("  gen: %s" % y.rstrip("\n"))
                break
    text = "\n".join(out) + "\n"
    if a.log:
        with open(a.log, "w", encoding="utf-8") as f:
            f.write(text)
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
