#!/usr/bin/env python3
"""ndjson_oracle_echo.py - independent "oracle-echo" emitter for the canonical NDJSON contract
(vectors/RUNNERS.md §7, D20-DEC-10) of SealLink v1.0.0-draft.20.

It contains NO protocol logic at all: it only walks the 9 vector suites and prints, for every vector,
the row a perfect implementation would print (ok=true + the expected outcome recorded in the vector).

Two emitters:

  --mode doc       The reviewer's HONEST FIRST READING of RUNNERS.md §7 (+§5/§6), written BEFORE opening
                   tools/speclint.py. Every decision is one a clean-room Go/Rust team has to take from the
                   document alone.
  --mode resolved  The same walk after reverse-engineering tools/speclint.py. Every place where it
                   deviates from the document is tagged with a gap id G01..G12 (see GAPS below).

The script compares both outputs byte-for-byte with the reference NDJSON
(`python3 tools/speclint.py --require-jsonschema --emit-ndjson <path>`) and attributes every reference row
that the document-only emitter does not reproduce to exactly one gap.

Usage:
  python3 -B ndjson_oracle_echo.py [--repo PATH] [--reference PATH | --regenerate] [--out-dir DIR] [--list-rows]

Exit 0 + last line `CONFIRMED: ...` when (a) the document-only reading does NOT reproduce the reference bytes and
(b) the vector-echo with the undocumented conventions DOES (sha256 identical). Exit 1 + `NOT REPRODUCED: ...` otherwise.
Read-only with respect to the repository.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SUITES = [
    "constraints-and-schemas.json",
    "ledger-scripts-and-opreturn.json",
    "refusal-coverage-matrix.json",
    "security-conformance.json",
    "trace-01-mail-offline-revoke.json",
    "trace-02-guardian-succession-assent.json",
    "trace-03-delegation-pool-single-use.json",
    "trace-04-agent-guardian-intake.json",
    "wire-jcs-and-hashes.json",
]
DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}

GAPS = {
    "G01": "matrix row id: §7.2 says id = case[\"id\"], MatrixCase has no `id` member (closed schema); reference uses case[\"code\"]; §7.3 sample shows a third form `rc-wire-member`",
    "G02": "direct suites: nested objects become emitter-named pseudo-sections (`artifact_and_log_primitives.<sub>`, `namecoin_prefix_scripts.negative|positive`, hoisted `negative_signaturesets`) and rows are sorted by that pseudo-section string, not by top-level key",
    "G03": "direct suites: object-valued sections get emitter-invented row ids (`#0`, `#root`, `#proof-<i>`, `#init`, `#2of3_ab`, `#<height>`, `#entry_0x01`, hard-coded key order for device_signature_algorithms)",
    "G04": "direct suites: sections that the document lists but that emit NO row (cpfp_anchor) / first reading emitted a row the reference does not",
    "G05": "direct suites: verdict/refusal_code of vectors with boolean or implicit expectations are emitter constants (REFUSE+\"\" / GRANT_CHILD_WIDER / WIRE_SIGNATURE / WIRE_KEY / TICKET_PROOF_INVALID / CHAIN_FRAME_INVALID), nowhere in vectors or RUNNERS.md",
    "G06": "negative_chainview_schema_fixtures: vector records expected_refusal=WIRE_MEMBER, reference row hard-codes CHAIN_UNHEALTHY with ok=true",
    "G07": "negative_semantic_fixtures stage=post_wire_mechanical_check: vector records GRANT_TEXT_FORBIDDEN (RUNNERS.md §5.3: 'tests the Step 11c check'), reference row is PASS/\"\"",
    "G08": "trace-02: row set/order (8 rows: assent_verdicts x3, co-tenant, 2 rows per recovery branch) and ADMIT_WARD verdicts are defined only by speclint.py",
    "G09": "trace-03: row set/order (9 rows: step_a..f, rollback, child_2 x2; r85/r86 checks emit none) defined only by speclint.py",
    "G10": "trace-01 step 3 has no invocation/expected_verdict (seal observation step, `expected_seal_refusal`); §6.1 only describes verify_invocation steps",
    "G11": "`<trace_id>` is never defined (only the sample `trace-01#step-1` shows it is the first 8 characters of the file name)",
}


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root (tools/seallink_verifier.py); pass --repo")


def row(suite: str, rid: str, verdict: str, refusal: str | None = "") -> dict:
    return {"id": str(rid), "ok": True, "refusal_code": refusal or "", "suite": suite, "verdict": verdict}


def encode(rows: list[dict]) -> bytes:
    # §7.1: one Restricted-JCS object per line (sorted keys, no whitespace, no HTML escaping), LF terminated.
    return b"".join(
        json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n" for r in rows
    )


# --------------------------------------------------------------------------------------------------------------
# MODE "doc": first honest reading of RUNNERS.md §7.2 (frozen; written before reading tools/speclint.py)
# --------------------------------------------------------------------------------------------------------------
META = {"description", "suite", "version"}


def doc_direct(v: dict, suite: str, out: list[dict]) -> None:
    for sec in sorted(v):  # "Iterate top-level test sections in sorted key order"
        if sec in META:
            continue
        val = v[sec]
        if isinstance(val, list):  # "emitting one row per vector in exact array order"
            for i, x in enumerate(val):
                vid = x["id"] if isinstance(x, dict) and "id" in x else i  # "<vector_id_or_index>"
                if isinstance(x, dict) and x.get("expected_refusal"):
                    out.append(row(suite, f"{sec}#{vid}", "REFUSE", x["expected_refusal"]))  # "REFUSE ... on negative check"
                else:
                    out.append(row(suite, f"{sec}#{vid}", "PASS"))  # "PASS on valid/positive check"
        else:  # object-valued section: the document is silent -> one vector, index 0
            out.append(row(suite, f"{sec}#0", "PASS"))


def doc_runner(v: dict, suite: str, out: list[dict]) -> None:
    for c in v["cases"]:
        if "id" in c:
            cid = c["id"]  # §7.2: id = case["id"]
        else:
            # matrix cases have no "id"; the only hint is the §7.3 "Normative Sample Output" row `rc-wire-member`
            cid = "rc-" + c["code"].lower().replace("_", "-")
        out.append(row(suite, cid, c.get("expected_verdict", "REFUSE"), c.get("expected_refusal")))


def doc_trace(v: dict, suite: str, out: list[dict]) -> None:
    tid = suite[:8]  # sample: "trace-01#step-1"
    n = 0

    def step(verdict: str, refusal: str | None = "") -> None:
        nonlocal n
        n += 1
        out.append(row(suite, f"{tid}#step-{n}", verdict, refusal))

    if suite.startswith(("trace-01", "trace-04")):
        for s in v["steps"]:
            if "expected_verdict" in s:
                step(s["expected_verdict"], s.get("expected_refusal"))
            else:  # trace-01 step 3 only carries expected_seal_refusal (guess)
                step("REFUSE", s.get("expected_seal_refusal"))
    elif suite.startswith("trace-02"):
        # §6.2 lists: origin+name_binding, initial activation, two-stage succession, roster transition,
        # assent_verdicts[], co-tenant, both name_recovery branches
        for _ in range(4):
            step("ADMIT_WARD")
        for a in v["assent_verdicts"]:
            step(a["expected_verdict"], a.get("expected_refusal"))
        step(v["co_tenant_same_role_contract"]["expected_verdict"])
        step("ADMIT_WARD")
        step("ADMIT_WARD")
    elif suite.startswith("trace-03"):
        # §6.3 lists: r85_aggregate_budget (positive + r85_negative_parent + r86_negative_parent), child_1_trace[],
        # atomic_quota_rollback, child_2_issuer_revocation
        step("ADMIT")
        step("REFUSE", v["r85_negative_parent"]["expected_refusal"])
        step("REFUSE", v["r86_negative_parent"]["expected_refusal"])
        c1 = v["child_1_trace"]
        for k in sorted(k for k in c1 if k.startswith("step_")):
            s = c1[k]
            step(s.get("expected_verdict") or s["expected_verdict_after_restart"], s.get("expected_refusal"))
        a = v["atomic_quota_rollback"]
        step(a["expected_verdict"], a["expected_refusal"])
        c2 = v["child_2_issuer_revocation"]
        step("REFUSE", c2["first_observation_refusal"])
        step("REFUSE", c2["subsequent_request_refusal"])


def emit_doc(vectors: dict[str, dict]) -> list[dict]:
    out: list[dict] = []
    for s in SUITES:  # §7.2.1 suite order
        if s in DIRECT:
            doc_direct(vectors[s], s, out)
        elif s.startswith("trace-"):
            doc_trace(vectors[s], s, out)
        else:
            doc_runner(vectors[s], s, out)
    return out


# --------------------------------------------------------------------------------------------------------------
# MODE "resolved": what tools/speclint.py actually emits (each deviation from the document tagged Gxx)
# --------------------------------------------------------------------------------------------------------------
def emit_resolved(vectors: dict[str, dict]) -> list[dict]:
    rows: list[dict] = []
    add = lambda suite, rid, verdict, refusal="": rows.append(row(suite, rid, verdict, refusal))  # noqa: E731

    # ---- wire-jcs-and-hashes.json (insertion order = speclint execution order) ----
    s = "wire-jcs-and-hashes.json"
    v = vectors[s]
    for c in v["jcs_positive"]:
        add(s, f"jcs_positive#{c['id']}", "PASS")
    for c in v["jcs_negative"]:
        add(s, f"jcs_negative#{c['id']}", "REFUSE", c["expected_refusal"])
    add(s, "clause_commitment#0", "PASS")  # G03
    add(s, "three_hashes_and_signatureset#2of3_ab", "PASS")  # G03 (key envelope_2of3_subset_ab)
    add(s, "three_hashes_and_signatureset#2of3_ac", "PASS")  # G03
    for n in v["three_hashes_and_signatureset"]["negative_signaturesets"]:
        add(s, f"negative_signaturesets#{n['id']}", "REFUSE", n["expected_refusal"])  # G02 (hoisted sub-key)
    for k in ("owner_command_ed25519", "owner_command_p256_low_s", "owner_command_ssh_ed25519",
              "owner_command_fido2_es256", "owner_command_fido2_eddsa"):  # G03 hard-coded, non-sorted order
        if k in v["device_signature_algorithms"]:
            add(s, f"device_signature_algorithms#{k}", "PASS")
    for c in v["ed25519_speccheck"]:
        add(s, f"ed25519_speccheck#{c['id']}", *(("PASS", "") if c["expected_valid"] else ("REFUSE", "WIRE_SIGNATURE")))  # G05
    for c in v["fido2_wire_checks"]:
        add(s, f"fido2_wire_checks#{c['id']}", *(("PASS", "") if c["expected_valid"] else ("REFUSE", "WIRE_SIGNATURE")))  # G05
    for c in v["jcs_html_escaping_goldens"]:
        add(s, f"jcs_html_escaping_goldens#{c['id']}", "PASS")
    add(s, "journal_commit_vectors#init", "PASS")  # G03
    for st in v["journal_commit_vectors"]["steps"]:
        add(s, f"journal_commit_vectors#{st['id']}", "PASS")  # G03
    add(s, "claim_obj_golden#0", "PASS")  # G03
    alp = v["artifact_and_log_primitives"]
    P = "artifact_and_log_primitives."  # G02 dotted pseudo-section
    for c in alp["fsverity_sha256_linux"]:
        add(s, f"{P}fsverity_sha256_linux#{c['id']}", "PASS")
    for c in alp["artifact_target_ids"]:
        add(s, f"{P}artifact_target_ids#{c['id']}", "PASS")
    add(s, f"{P}log_id_golden#0", "PASS")
    if "log_id_with_predecessor" in alp:
        add(s, f"{P}log_id_with_predecessor#0", "PASS")
    for c in alp.get("salted_set_merkle_construction", []):
        add(s, f"{P}salted_set_merkle_construction#{c['id']}", "PASS")
    if "sshsig_real_keygen" in alp:
        add(s, f"{P}sshsig_real_keygen#0", "PASS")
    for c in alp.get("loc_type_frames", []):
        add(s, f"{P}loc_type_frames#{c['id']}", "PASS")
    for i, _ in enumerate(alp.get("x25519_low_order_rejects", [])):
        add(s, f"{P}x25519_low_order_rejects#{i}", "REFUSE", "WIRE_KEY")  # G05 (0-based index, constant code)
    if "ed25519_mixed_order_R_reject" in alp:
        add(s, f"{P}ed25519_mixed_order_R_reject#0", "REFUSE", "WIRE_SIGNATURE")  # G05
    if "auxpow_parent_is_auxpow_reject" in alp:
        add(s, f"{P}auxpow_parent_is_auxpow_reject#0", "REFUSE", "TICKET_PROOF_INVALID")  # G05
    led = alp.get("log_entry_digests")
    if isinstance(led, dict) and isinstance(led.get("input_content_addr"), str):
        for k in ("entry_0x01", "entry_0x02", "entry_0x03", "entry_0x04"):
            if k in led:
                add(s, f"{P}log_entry_digests#{k}", "PASS")  # G03
    add(s, f"{P}rfc9162_checkpoints_tree#0", "PASS")
    add(s, f"{P}smt256_fixed_depth#0", "PASS")
    if "smt256_multi_leaf" in alp:
        add(s, f"{P}smt256_multi_leaf#0", "PASS")
    for c in alp.get("auxpow_expected_index_goldens", []):
        add(s, f"{P}auxpow_expected_index_goldens#{c['id']}", "PASS")
    if "pii_disclosure_golden" in alp:
        add(s, f"{P}pii_disclosure_golden#0", "PASS")

    # ---- ledger-scripts-and-opreturn.json ----
    s = "ledger-scripts-and-opreturn.json"
    v = vectors[s]
    for c in v["script_policies"]:
        add(s, f"script_policies#{c['id']}", "PASS")
    for c in v.get("script_policies_negative", []):
        add(s, f"script_policies_negative#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in v.get("bip68_csv_golden", []):
        add(s, f"bip68_csv_golden#{c['id']}", "PASS")
    for c in v["namecoin_prefix_scripts"]["positive"]:
        add(s, f"namecoin_prefix_scripts.positive#{c['id']}", "PASS")  # G02
    for c in v["namecoin_prefix_scripts"]["negative"]:
        add(s, f"namecoin_prefix_scripts.negative#{c['id']}", "REFUSE", c["expected_refusal"])  # G02
    for c in v["opreturn_frames"]:
        add(s, f"opreturn_frames#{c['id']}", "PASS")
    for c in v["opreturn_negative"]:
        add(s, f"opreturn_negative#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in v.get("opreturn_criticality", []):
        add(s, f"opreturn_criticality#{c['id']}", "PASS")
    for c in v.get("opreturn_ignored", []):
        add(s, f"opreturn_ignored#{c['id']}", "PASS")
    for c in v.get("namecoin_consensus_retargets", {}).get("mainnet_archival", []):
        add(s, f"namecoin_consensus_retargets#{int(c['height'])}", "PASS")  # G03 (id = height)
    for c in v.get("mainnet_auxpow_archival", []):  # section not present at this tag
        add(s, f"mainnet_auxpow_archival#{c['id']}", *(("PASS", "") if c["expected_valid"] else ("REFUSE", "TICKET_PROOF_INVALID")))
    for c in v.get("cast_to_bool_checks", []):
        add(s, f"cast_to_bool_checks#{c['id']}", "PASS")  # PASS even when expected_bool == false
    add(s, "merkle_batch_0x02#root", "PASS")  # G03
    for i, _ in enumerate(v["merkle_batch_0x02"]["proofs"]):
        add(s, f"merkle_batch_0x02#proof-{i}", "PASS")  # G03
    add(s, "merkle_batch_0x02#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID")  # G03 + G05
    # cpfp_anchor: NO row (G04)

    # ---- constraints-and-schemas.json ----
    s = "constraints-and-schemas.json"
    v = vectors[s]
    for c in v["predicate_matches"]:
        add(s, f"predicate_matches#{c['id']}", "PASS" if c["expected"] else "REFUSE", "")  # G05: REFUSE with EMPTY code
    for c in v["predicate_narrowing"]:
        add(s, f"predicate_narrowing#{c['id']}", *(("PASS", "") if c["expected"] else ("REFUSE", "GRANT_CHILD_WIDER")))  # G05
    for c in v.get("negative_semantic_fixtures", []):
        if c["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
            add(s, f"negative_semantic_fixtures#{c['id']}", "PASS", "")  # G07: expected refusal never executed
        else:
            add(s, f"negative_semantic_fixtures#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in v.get("negative_guardian_consistency_fixtures", []):
        add(s, f"negative_guardian_consistency_fixtures#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in v.get("negative_schema_fixtures", []):  # emitted later, from verify_jsonschema()
        add(s, f"negative_schema_fixtures#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in v.get("negative_chainview_schema_fixtures", []):
        add(s, f"negative_chainview_schema_fixtures#{c['id']}", "REFUSE", "CHAIN_UNHEALTHY")  # G06: NOT c["expected_refusal"]

    # ---- traces ----
    s = "trace-01-mail-offline-revoke.json"
    for i, st in enumerate(vectors[s]["steps"], 1):  # G11 trace id
        if "invocation" in st:
            add(s, f"trace-01#step-{i}", st["expected_verdict"], st.get("expected_refusal"))
        else:
            add(s, f"trace-01#step-{i}", "REFUSE", st["expected_seal_refusal"])  # G10
    s = "trace-02-guardian-succession-assent.json"
    t2 = vectors[s]
    n = 0
    for a in t2["assent_verdicts"]:  # G08
        n += 1
        add(s, f"trace-02#step-{n}", a["expected_verdict"], a.get("expected_refusal"))
    n += 1
    add(s, f"trace-02#step-{n}", t2["co_tenant_same_role_contract"]["expected_verdict"])
    nr = t2["name_recovery_positive_traces"]
    for br, key in (("branch_a_timely_0x10_cancel_restores_b1", "expected_cancelled_b2_refusal"),
                    ("branch_b_post_delay_recovery_promotes_b3", "expected_superseded_b1_refusal")):
        n += 1
        add(s, f"trace-02#step-{n}", "ADMIT_WARD")  # verify_origin_and_status -> capacity == "ward"
        n += 1
        add(s, f"trace-02#step-{n}", "REFUSE", nr[br][key])
    s = "trace-03-delegation-pool-single-use.json"
    t3 = vectors[s]
    c1 = t3["child_1_trace"]  # G09
    add(s, "trace-03#step-1", c1["step_a_mempool_unconfirmed"]["expected_verdict"], c1["step_a_mempool_unconfirmed"]["expected_refusal"])
    add(s, "trace-03#step-2", c1["step_b_crash_in_effect_window"]["expected_verdict_after_restart"])
    add(s, "trace-03#step-3", c1["step_c_confirmed_execute"]["expected_verdict"])
    add(s, "trace-03#step-4", c1["step_d_unauthenticated_replay_rejected"]["expected_verdict"], c1["step_d_unauthenticated_replay_rejected"]["expected_refusal"])
    add(s, "trace-03#step-5", c1["step_e_authenticated_replay_same_invocation_id"]["expected_verdict"])
    add(s, "trace-03#step-6", c1["step_f_new_nonce_replay"]["expected_verdict"], c1["step_f_new_nonce_replay"]["expected_refusal"])
    rb = t3["atomic_quota_rollback"]
    add(s, "trace-03#step-7", rb["expected_verdict"], rb["expected_refusal"])
    c2 = t3["child_2_issuer_revocation"]
    add(s, "trace-03#step-8", "REFUSE", c2["first_observation_refusal"])
    add(s, "trace-03#step-9", "REFUSE", c2["subsequent_request_refusal"])
    s = "trace-04-agent-guardian-intake.json"
    for i, st in enumerate(vectors[s]["steps"], 1):
        add(s, f"trace-04#step-{i}", st["expected_verdict"], st.get("expected_refusal"))

    # ---- runner suites ----
    s = "refusal-coverage-matrix.json"
    for c in vectors[s]["cases"]:
        add(s, c.get("id") or c["code"], "REFUSE", c["expected_refusal"])  # G01
    s = "security-conformance.json"
    for c in vectors[s]["cases"]:
        add(s, c["id"], c["expected_verdict"], c.get("expected_refusal"))

    # speclint.py final ordering: (suite, id-prefix-before-'#' for the 3 direct suites else "", insertion index)
    indexed = list(enumerate(rows))
    indexed.sort(key=lambda p: (p[1]["suite"], p[1]["id"].split("#", 1)[0] if p[1]["suite"] in DIRECT else "", p[0]))
    return [r for _, r in indexed]


# --------------------------------------------------------------------------------------------------------------
def classify(ref_row: dict, doc_index: dict, vectors: dict) -> str | None:
    """Attribute a reference row that the document-only emitter did not reproduce to one gap id."""
    suite, rid = ref_row["suite"], ref_row["id"]
    sec = rid.split("#", 1)[0]
    if suite == "refusal-coverage-matrix.json":
        return "G01"
    if suite.startswith("trace-02"):
        return "G08"
    if suite.startswith("trace-03"):
        return "G09"
    if suite in DIRECT:
        top = vectors[suite]
        if sec == "negative_chainview_schema_fixtures":
            return "G06"
        if rid == "negative_semantic_fixtures#grant-terms-text-on-mechanical-mail":
            return "G07"
        if sec not in top or "." in sec:  # pseudo-section that is not a top-level key
            return "G02"
        if not isinstance(top[sec], list):  # object-valued top-level section
            return "G03"
        return "G05"  # same id, different verdict/refusal_code
    return None


def get_reference(repo: Path, args: argparse.Namespace) -> bytes:
    here = Path(__file__).resolve().parent
    if args.reference:
        return Path(args.reference).read_bytes()
    cached = here / "reference-speclint-emit.ndjson"
    if cached.is_file() and not args.regenerate:
        print(f"[reference] using cached copy {cached} (pass --regenerate to rebuild it with tools/speclint.py)")
        return cached.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        outp = Path(td) / "ref.ndjson"
        print("[reference] running tools/speclint.py --require-jsonschema --emit-ndjson (about 75 CPU-seconds) ...")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        pr = subprocess.run([sys.executable, "-B", str(repo / "tools" / "speclint.py"), "--require-jsonschema", "--emit-ndjson", str(outp)],
                            cwd=str(repo), env=env, capture_output=True, text=True)
        if not outp.is_file():
            raise SystemExit("speclint did not produce NDJSON:\n" + pr.stdout[-2000:] + pr.stderr[-2000:])
        print("[reference] speclint tail:", pr.stdout.strip().splitlines()[-1][:160])
        return outp.read_bytes()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--reference", help="reference NDJSON produced by speclint.py --emit-ndjson")
    ap.add_argument("--regenerate", action="store_true", help="always rebuild the reference with tools/speclint.py")
    ap.add_argument("--out-dir", help="write doc.ndjson / resolved.ndjson here (default: do not write)")
    ap.add_argument("--list-rows", action="store_true", help="print every reference row not reproduced by the document-only reading")
    args = ap.parse_args()
    repo = Path(args.repo).resolve() if args.repo else find_repo(Path(__file__).resolve())
    vectors = {s: json.loads((repo / "vectors" / s).read_text(encoding="utf-8")) for s in SUITES}
    ref = get_reference(repo, args)
    ref_rows = [json.loads(l) for l in ref.decode("utf-8").splitlines()]
    doc_rows, res_rows = emit_doc(vectors), emit_resolved(vectors)
    doc_b, res_b = encode(doc_rows), encode(res_rows)
    if args.out_dir:
        od = Path(args.out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / "doc.ndjson").write_bytes(doc_b)
        (od / "resolved.ndjson").write_bytes(res_b)

    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    print(f"reference (speclint)    : {len(ref_rows):5d} rows  sha256={sha(ref)}  final-LF={ref.endswith(bytes([10]))}  all ok=true: {all(r['ok'] for r in ref_rows)}")
    print(f"mode=doc  (RUNNERS.md)  : {len(doc_rows):5d} rows  sha256={sha(doc_b)}  byte-identical={doc_b == ref}")
    print(f"mode=resolved (speclint): {len(res_rows):5d} rows  sha256={sha(res_b)}  byte-identical={res_b == ref}")
    print()
    print(f"{'suite':44s} {'ref':>5s} {'doc':>5s} doc==ref  resolved==ref")
    by = lambda rows, s: [r for r in rows if r["suite"] == s]  # noqa: E731
    for s in SUITES:
        r, d, z = by(ref_rows, s), by(doc_rows, s), by(res_rows, s)
        print(f"{s:44s} {len(r):5d} {len(d):5d} {str(r == d):8s}  {r == z}")

    # attribute every reference row not reproduced (same suite+id+verdict+refusal) by the doc-only emitter
    doc_set = {(r["suite"], r["id"], r["verdict"], r["refusal_code"]) for r in doc_rows}
    doc_index = {(r["suite"], r["id"]): r for r in doc_rows}
    per_gap: dict[str, list[dict]] = collections.defaultdict(list)
    for r in ref_rows:
        if (r["suite"], r["id"], r["verdict"], r["refusal_code"]) not in doc_set:
            per_gap[classify(r, doc_index, vectors) or "G??"].append(r)
    ref_set = {(r["suite"], r["id"]) for r in ref_rows}
    extra_doc = [r for r in doc_rows if (r["suite"], r["id"]) not in ref_set]
    missing = sum(len(v) for v in per_gap.values())
    print()
    print(f"reference rows NOT reproduced by the document-only reading: {missing} of {len(ref_rows)}")
    for g in sorted(per_gap):
        print(f"  {g}: {len(per_gap[g]):4d} rows - {GAPS.get(g, '?')}")
        if args.list_rows:
            for r in per_gap[g]:
                d = doc_index.get((r["suite"], r["id"]))
                print(f"        ref {r['suite'][:24]:24s} {r['id']:70s} {r['verdict']}/{r['refusal_code'] or '-'}" + (f"   doc: {d['verdict']}/{d['refusal_code'] or '-'}" if d else ""))
    print(f"  rows the document-only reading emits that the reference does not (G04/G08/G09 and G01-G03 id forms): {len(extra_doc)}")
    for g in ("G04", "G10", "G11"):
        print(f"  {g}: (no divergent row after guessing) - {GAPS[g]}")
    # order check: even with the right ids, is the reference order what §7.2 describes?
    wire = [r["id"].split("#")[0] for r in by(ref_rows, "wire-jcs-and-hashes.json")]
    order = list(dict.fromkeys(wire))
    print()
    print("reference 'section' order in wire-jcs-and-hashes.json (note `negative_signaturesets`, a sub-key of")
    print("`three_hashes_and_signatureset`, sorted as if it were a top-level section):")
    print("   " + ", ".join(order[-6:]))
    samples = [
        '{"id":"jcs_negative#nonchar-fdd0","ok":true,"refusal_code":"WIRE_STRING","suite":"wire-jcs-and-hashes.json","verdict":"REFUSE"}',
        '{"id":"rc-wire-member","ok":true,"refusal_code":"WIRE_MEMBER","suite":"refusal-coverage-matrix.json","verdict":"REFUSE"}',
        '{"id":"trace-01#step-1","ok":true,"refusal_code":"","suite":"trace-01-mail-offline-revoke.json","verdict":"ADMIT"}',
    ]
    md = (repo / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    ref_lines = set(ref.decode("utf-8").splitlines())
    print()
    print("RUNNERS.md §7.3 'Normative Sample Output' rows present in the reference file:")
    absent = 0
    for sline in samples:
        in_md = sline in md
        in_ref = sline in ref_lines
        absent += (in_md and not in_ref)
        print(f"   in RUNNERS.md={in_md}  in reference NDJSON={in_ref}  {sline[:78]}...")
    refuse_empty = [r for r in ref_rows if r["verdict"] == "REFUSE" and r["refusal_code"] == ""]
    print(f"reference rows with verdict=REFUSE and refusal_code=\"\" (contradicts §7.1 field semantics): {len(refuse_empty)}")
    print()
    if doc_b != ref and res_b == ref:
        print(f"CONFIRMED: a literal reading of RUNNERS.md §7 misses {missing}/{len(ref_rows)} reference rows ({absent}/3 'normative sample' rows do not exist in the reference), "
              f"while a zero-logic echo of the vectors with {len([g for g in per_gap])}+ speclint-only conventions reproduces sha256 {sha(ref)[:16]}... byte-for-byte.")
        return 0
    print("NOT REPRODUCED: " + ("document-only reading is byte-identical to the reference" if doc_b == ref else "resolved emitter does not reproduce the reference bytes (speclint changed?)"))
    return 1


if __name__ == "__main__":
    sys.exit(main())
