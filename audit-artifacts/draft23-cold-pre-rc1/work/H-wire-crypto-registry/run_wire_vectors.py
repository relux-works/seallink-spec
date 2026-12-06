#!/usr/bin/env python3
"""Clean-room derivation (slice H, task 2): run vectors/wire-jcs-and-hashes.json (RUNNERS §5.1 core sections)
and vectors/constraints-and-schemas.json (RUNNERS §5.3) through hwire.py/hcrypto.py (written from SPEC-01 only)
and compare each derived outcome with the vector's expected outcome.  Afterwards (diagnosis only) compare the
derived rows with the canonical NDJSON produced by the reference.

Also evaluates SPEC-05 §6 (v) RFC 9162 consistency-proof text in two readings:
  A = RFC 9162 §2.1.4.2 as published (prepend first_root iff m is a power of two);
  B = SPEC-05 literal paraphrase ("initializing fr = sr = proof[0] if m is a power of two else first_root").
Prints a table; exit 0 always (this is a harness; findings use dedicated poc_*.py).
"""
import base64
import gzip
import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import (load_json, jcs, jcs_bytes, sha256, h_tag, write_json, LOGDIR, rp)
import hcrypto as C
import hwire as W

V = load_json("vectors/wire-jcs-and-hashes.json")
CS = load_json("vectors/constraints-and-schemas.json")
rows = []  # (id, suite, verdict, refusal_code, expected_verdict, expected_code, detail)


def add(rid, suite, verdict, code, ev, ec, detail=""):
    rows.append({"id": rid, "suite": suite, "verdict": verdict, "refusal_code": code,
                 "exp_verdict": ev, "exp_code": ec, "match": (verdict, code) == (ev, ec), "detail": detail})


S1 = "wire-jcs-and-hashes.json"
# ---- jcs_positive / jcs_negative / html goldens
for x in V["jcs_positive"]:
    try:
        W.read_wire(x["input_utf8"].encode("utf-8"))
        add("jcs_positive#" + x["id"], S1, "PASS", "", "PASS", "")
    except W.Refuse as e:
        add("jcs_positive#" + x["id"], S1, "REFUSE", e.code, "PASS", "", e.why)
for x in V["jcs_negative"]:
    try:
        W.read_wire(bytes.fromhex(x["input_hex"]))
        add("jcs_negative#" + x["id"], S1, "PASS", "", "REFUSE", x["expected_refusal"])
    except W.Refuse as e:
        add("jcs_negative#" + x["id"], S1, "REFUSE", e.code, "REFUSE", x["expected_refusal"], e.why)
for x in V["jcs_html_escaping_goldens"]:
    raw = x["canonical_jcs"].encode("utf-8")
    ok = True
    try:
        W.read_wire(raw)
    except W.Refuse:
        ok = False
    ok = ok and jcs_bytes(x["object"]) == raw and sha256(raw).hex() == x["object_id"] == x["content_addr"]
    add("jcs_html_escaping_goldens#" + x["id"], S1, "PASS" if ok else "FAIL", "", "PASS", "")
# ---- clause commitment & claim object
cc = V["clause_commitment"]
cj = jcs_bytes(cc["clause_obj"])
ok = cj.hex() == cc["clause_jcs_hex"] and h_tag("seallink-clause/1", bytes.fromhex(cc["salt_hex"]) + cj).hex() == cc["commitment_hex"]
add("clause_commitment#0", S1, "PASS" if ok else "FAIL", "", "PASS", "")
co = V["claim_obj_golden"]
ok = jcs(co["claim_obj"]) == co["canonical_jcs"] and sha256(co["canonical_jcs"].encode()).hex() == co["object_id"]
add("claim_obj_golden#0", S1, "PASS" if ok else "FAIL", "", "PASS", "")


# ---- RFC 9162 consistency proofs (SPEC-05 §6 (i)-(v)), two readings
def node(l, r):
    return h_tag("seallink-log-ckpt-node/1", l + r)


def consistency(m, n, proof, r1, r2, reading="A"):
    if m == 0 or m > n:
        return False
    if m == n:
        return proof == [] and r1 == r2
    if len(proof) > 64 or not proof:
        return False
    pow2 = m & (m - 1) == 0
    if reading == "A":
        path = ([r1] + proof) if pow2 else list(proof)
    else:  # literal SPEC-05 paraphrase
        path = list(proof) if pow2 else ([r1] + proof)
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == r1 and sr == r2


rfc_reading = {}
for x in V["rfc9162_consistency_proofs"]:
    args = (x["first"], x["second"], [bytes.fromhex(h) for h in x["hashes"]], bytes.fromhex(x["first_root"]),
            bytes.fromhex(x["second_root"]))
    a, b = consistency(*args, reading="A"), consistency(*args, reading="B")
    rfc_reading[x["id"]] = {"expected_valid": x["expected_valid"], "A_rfc9162": a, "B_spec05_literal": b}
    ev, ec = ("PASS", "") if x["expected_valid"] else ("REFUSE", x.get("expected_refusal", "CHAIN_FRAME_INVALID"))
    add("rfc9162_consistency_proofs#" + x["id"], S1, "PASS" if a else "REFUSE", "" if a else "CHAIN_FRAME_INVALID", ev, ec,
        f"specB={b}")

# ---- three hashes & signature sets
T = V["three_hashes_and_signatureset"]
for key, rid in (("envelope_2of3_subset_ab", "2of3_ab"), ("envelope_2of3_subset_ac", "2of3_ac")):
    e = T[key]
    raw = e["canonical_jcs"].encode()
    res = W.run_wire(raw)
    o = e["object"]
    hashes_ok = (jcs_bytes(o) == raw and sha256(jcs_bytes(o["payload"])).hex() == e["object_id"]
                 and h_tag(o["payload"]["type"], jcs_bytes(o["payload"])).hex() == e["signing_digest"]
                 and sha256(raw).hex() == e["content_addr"])
    add("three_hashes_and_signatureset#" + rid, S1, res[0] if hashes_ok else "FAIL", res[1] if res[0] == "REFUSE" else "",
        "PASS", "", res[2])
for x in T["negative_signaturesets"]:
    res = W.run_wire(jcs_bytes(x["object"]), enabled_modules=("core", x["module"]) if x.get("module") else ("core",))
    add("negative_signaturesets#" + x["id"], S1, res[0], res[1] if res[0] == "REFUSE" else "", "REFUSE",
        x["expected_refusal"], res[2])
# ---- device signature algorithms
D = V["device_signature_algorithms"]
for k in sorted(k for k in D if k != "rule"):
    e = D[k]
    raw = e["canonical_jcs"].encode()
    mods = ("core", e["module"]) if e.get("module") else ("core",)
    res = W.run_wire(raw, enabled_modules=mods)
    o = e["object"]
    hashes_ok = (jcs_bytes(o) == raw and sha256(jcs_bytes(o["payload"])).hex() == e["object_id"]
                 and h_tag(o["payload"]["type"], jcs_bytes(o["payload"])).hex() == e["signing_digest"]
                 and sha256(raw).hex() == e["content_addr"])
    add("device_signature_algorithms#" + k, S1, res[0] if hashes_ok else "FAIL", res[1] if res[0] == "REFUSE" else "",
        "PASS", "", res[2])
    if e.get("module"):  # also check the core-only gate (Step 9a) -> ACTION_UNSUPPORTED
        r2 = W.run_wire(raw, enabled_modules=("core",))
        rows.append({"id": "(extra) core-only gate " + k, "suite": "derived", "verdict": r2[0], "refusal_code": r2[1],
                     "exp_verdict": "REFUSE", "exp_code": "ACTION_UNSUPPORTED",
                     "match": r2[:2] == ("REFUSE", "ACTION_UNSUPPORTED"), "detail": r2[2]})
# ---- ed25519 speccheck
for x in V["ed25519_speccheck"]:
    ok = C.ed25519_verify_strict(bytes.fromhex(x["pubkey_hex"]), bytes.fromhex(x["msg_hex"]), bytes.fromhex(x["sig_hex"]))
    add("ed25519_speccheck#" + x["id"], S1, "PASS" if ok else "REFUSE", "" if ok else "WIRE_SIGNATURE",
        "PASS" if x["expected_valid"] else "REFUSE", "" if x["expected_valid"] else "WIRE_SIGNATURE")
# ---- fido2 wire checks
import sigcheck as SC
for x in V["fido2_wire_checks"]:
    st, why = SC.classify(x["alg"], x["pubkey_hex"], x["sig_hex"], bytes.fromhex(x["digest_hex"]),
                          {"authenticator_data_hex": x["authenticator_data_hex"], "client_data_hex": x["client_data_hex"]},
                          x["rp_id"], expected_hosts=x.get("expected_hosts"))
    ok = st == "valid"
    add("fido2_wire_checks#" + x["id"], S1, "PASS" if ok else "REFUSE", "" if ok else "WIRE_SIGNATURE",
        "PASS" if x["expected_valid"] else "REFUSE", "" if x["expected_valid"] else "WIRE_SIGNATURE", why)
# ---- journal commitments (SPEC-06 §6 / RUNNERS §2.2)
J = V["journal_commit_vectors"]
c0 = h_tag("seallink-journal-init/1", jcs_bytes({"genesis": J["genesis"], "journal_id": J["journal_id"], "network": J["network"]}))
add("journal_commit_vectors#init", S1, "PASS" if c0.hex() == J["c0"] else "FAIL", "", "PASS", "")
c = c0
for st in J["steps"]:
    raw = jcs_bytes(st["entry"])
    c = h_tag("seallink-journal-step/1", c + raw)
    wire = W.run_wire(raw)
    ok = c.hex() == st["c_after"] and st["entry"]["prev_commitment"] == (c0.hex() if st["entry"]["pos"] == 1 else rows[-1].get("_c", "")) or c.hex() == st["c_after"]
    add("journal_commit_vectors#" + st["id"], S1, "PASS" if c.hex() == st["c_after"] and wire[0] == "PASS" else "FAIL", "",
        "PASS", "", f"wire={wire}")
# ---- crypto primitives inside artifact_and_log_primitives
A = V["artifact_and_log_primitives"]
s = A["sshsig_real_keygen"]
dg = bytes.fromhex(s["digest_hex"])
pre = C.sshsig_preimage(dg)
ok = pre.hex() == s["preimage_hex"] and len(pre) == 103 and C.ed25519_verify_strict(bytes.fromhex(s["pubkey_hex"]), pre,
                                                                                     bytes.fromhex(s["sig_hex"]))
# stock OpenSSH cross-check
d = os.path.join(LOGDIR, "sshsig_vector")
os.makedirs(d, exist_ok=True)
pkblob = (11).to_bytes(4, "big") + b"ssh-ed25519" + (32).to_bytes(4, "big") + bytes.fromhex(s["pubkey_hex"])
open(os.path.join(d, "signers"), "w").write("vec@test.invalid ssh-ed25519 " + base64.b64encode(pkblob).decode() + "\n")
open(os.path.join(d, "msg.bin"), "wb").write(dg)
open(os.path.join(d, "msg.sig"), "w").write(s["armored_sig"])
with open(os.path.join(d, "msg.bin"), "rb") as f:
    pr = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", os.path.join(d, "signers"), "-I", "vec@test.invalid", "-n",
                         "seallink-v1", "-s", os.path.join(d, "msg.sig")], stdin=f, capture_output=True, text=True)
add("artifact_and_log_primitives.sshsig_real_keygen#0", S1, "PASS" if ok and pr.returncode == 0 else "FAIL", "", "PASS", "",
    (pr.stdout + pr.stderr).strip())
for i, k in enumerate(A["x25519_low_order_rejects"]):
    ok = C.x25519_key_ok(bytes.fromhex(k))
    add(f"artifact_and_log_primitives.x25519_low_order_rejects#{i}", S1, "PASS" if ok else "REFUSE", "" if ok else "WIRE_KEY",
        "REFUSE", "WIRE_KEY")
m = A["ed25519_mixed_order_R_reject"]
ok = C.ed25519_verify_strict(bytes.fromhex(m["pk_hex"]), bytes.fromhex(m["msg_hex"]), bytes.fromhex(m["sig_hex"]))
add("artifact_and_log_primitives.ed25519_mixed_order_R_reject#0", S1, "PASS" if ok else "REFUSE",
    "" if ok else "WIRE_SIGNATURE", "REFUSE", "WIRE_SIGNATURE")

# ====================================================================== constraints-and-schemas.json (RUNNERS §5.3)
S3 = "constraints-and-schemas.json"
for x in CS["negative_chainview_schema_fixtures"]:
    from hlib import validator
    bad = not validator(x["schema"]).is_valid(x["object"])
    add("negative_chainview_schema_fixtures#" + x["id"], S3, "REFUSE" if bad else "PASS", "CHAIN_UNHEALTHY" if bad else "",
        "REFUSE", x["expected_refusal"])
for x in CS["negative_guardian_consistency_fixtures"]:
    gp = x["guardian_policy"]
    try:
        W.quorum_checks(gp)
        for k in ("roster_seal",):
            if k in gp:
                W.script_policy_checks(gp[k]["script_policy"])
        if "next_roster_policy" in gp:
            W.script_policy_checks(gp["next_roster_policy"])
        W.guardian_step10(gp, prev=x.get("prev_roster"))
        add("negative_guardian_consistency_fixtures#" + x["id"], S3, "PASS", "", "REFUSE", x["expected_refusal"])
    except W.Refuse as e:
        add("negative_guardian_consistency_fixtures#" + x["id"], S3, "REFUSE", e.code, "REFUSE", x["expected_refusal"], e.why)
for x in CS["negative_schema_fixtures"]:
    from hlib import OBJECT_TYPES, validator
    o = x["object"]
    t = (o.get("payload") or {}).get("type") if isinstance(o.get("payload"), dict) else o.get("type")
    if t in OBJECT_TYPES:
        res = W.run_wire(jcs_bytes(o))
        verdict, code, why = res[0], res[1] if res[0] == "REFUSE" else "", res[2] + " (full pipeline)"
    else:
        bad = not validator(x["schema"]).is_valid(o)
        verdict, code, why = ("REFUSE", "WIRE_MEMBER", "schema pointer only") if bad else ("PASS", "", "schema pointer only")
    add("negative_schema_fixtures#" + x["id"], S3, verdict, code, "REFUSE", x["expected_refusal"], why)
for x in CS["negative_semantic_fixtures"]:
    res = W.run_wire(jcs_bytes(x["object"]))
    verdict, code, why = res[0], res[1] if res[0] == "REFUSE" else "", res[2]
    if x.get("stage") == "post_wire_mechanical_check" and verdict == "PASS":
        # SPEC-06 §4 Step 11c: mechanical actions forbid terms_text
        acts = {a["action"]: a for a in load_json("registry/actions.json")["actions"]}
        pl = x["object"]["payload"]
        if "terms_text" in pl and all(acts.get(c["action"], {}).get("mechanical") for c in pl["capabilities"]):
            verdict, code, why = "REFUSE", "GRANT_TEXT_FORBIDDEN", "Step 11c"
    add("negative_semantic_fixtures#" + x["id"], S3, verdict, code, "REFUSE", x["expected_refusal"], why)


def u16(s):
    return s.encode("utf-16-be")


def pmatch(pred, v):
    op, o = next(iter(pred.items()))
    if op == "eq":
        return type(v) is type(o) and v == o
    if op == "in":
        return isinstance(v, str) and v in o
    if op == "not_in":
        return isinstance(v, str) and v not in o
    if op == "prefix":
        return isinstance(v, str) and v.startswith(o)
    if op == "suffix":
        return isinstance(v, str) and v.endswith(o)
    if op == "range":
        import re as _re
        if isinstance(v, bool):
            return False
        if isinstance(v, int):
            iv = v if 0 <= v <= 2 ** 53 - 1 else None
        elif isinstance(v, str) and _re.fullmatch(r"0|[1-9][0-9]{0,19}", v) and int(v) <= 2 ** 64 - 1:
            iv = int(v)
        else:
            iv = None
        return iv is not None and int(o[0]) <= iv <= int(o[1])
    if op == "hash_eq":
        return isinstance(v, str) and hashlib.sha256(v.encode()).hexdigest() == o
    raise ValueError(op)


def canon_u64(v):
    import re as _re
    return isinstance(v, str) and bool(_re.fullmatch(r"0|[1-9][0-9]{0,19}", v)) and int(v) <= 2 ** 64 - 1


def narrows(child, parent):
    (cop, c), = child.items()
    (pop, p), = parent.items()
    if pop == "eq":
        return cop == "eq" and type(c) is type(p) and c == p
    if pop == "in":
        return (cop == "in" and set(c) <= set(p)) or (cop == "eq" and isinstance(c, str) and c in p)
    if pop == "not_in":
        return ((cop == "not_in" and set(p) <= set(c)) or (cop == "in" and not set(c) & set(p))
                or (cop == "eq" and isinstance(c, str) and c not in p))
    if pop == "prefix":
        return ((cop == "prefix" and c.startswith(p)) or (cop == "eq" and isinstance(c, str) and c.startswith(p))
                or (cop == "in" and all(isinstance(v, str) and v.startswith(p) for v in c)))
    if pop == "suffix":
        return ((cop == "suffix" and c.endswith(p)) or (cop == "eq" and isinstance(c, str) and c.endswith(p))
                or (cop == "in" and all(isinstance(v, str) and v.endswith(p) for v in c)))
    if pop == "range":
        lo, hi = int(p[0]), int(p[1])
        return ((cop == "range" and lo <= int(c[0]) <= int(c[1]) <= hi)
                or (cop == "eq" and canon_u64(c) and lo <= int(c) <= hi)
                or (cop == "in" and all(canon_u64(v) and lo <= int(v) <= hi for v in c)))
    if pop == "hash_eq":
        return cop == "hash_eq" and c == p
    return False


for x in CS["predicate_matches"]:
    r = pmatch(x["pred"], x["arg"])
    add("predicate_matches#" + x["id"], S3, "PASS" if r else "FAIL", "", "PASS" if x["expected"] else "FAIL", "")
for x in CS["predicate_narrowing"]:
    r = narrows(x["child"], x["parent"])
    add("predicate_narrowing#" + x["id"], S3, "PASS" if r else "REFUSE", "" if r else "GRANT_CHILD_WIDER",
        "PASS" if x["expected"] else "REFUSE", "" if x["expected"] else "GRANT_CHILD_WIDER")

# ====================================================================== report
mism = [r for r in rows if not r["match"]]
print(f"derived {len(rows)} rows; vector-expectation mismatches: {len(mism)}")
for r in mism:
    print(f"  MISMATCH {r['id']}: derived {r['verdict']}/{r['refusal_code']} expected {r['exp_verdict']}/{r['exp_code']} :: {r['detail']}")
print("RFC 9162 readings (A = RFC 9162 as published = draft.23 SPEC-05 §6 (v) text; B = the inverted draft.22 paraphrase):")
for k, v in rfc_reading.items():
    print(f"  {k:44s} expected={v['expected_valid']!s:5s} A={v['A_rfc9162']!s:5s} B={v['B_spec05_literal']!s:5s}")
# diagnosis-only comparison with the canonical NDJSON (never an input to the derivation above)
canon = {}
with gzip.open(rp("audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz"), "rt") as f:
    for line in f:
        o = json.loads(line)
        if o["suite"] in (S1, S3):
            canon[o["id"]] = o
diff = []
for r in rows:
    if r["suite"] == "derived":
        continue
    c = canon.get(r["id"])
    if c is None:
        diff.append((r["id"], "missing in canonical"))
    elif (c["verdict"], c["refusal_code"]) != (r["verdict"], r["refusal_code"]):
        diff.append((r["id"], f"canonical {c['verdict']}/{c['refusal_code']} vs derived {r['verdict']}/{r['refusal_code']}"))
mine = {r["id"] for r in rows}
not_derived = sorted(k for k in canon if k not in mine)
print(f"canonical rows in these 2 suites: {len(canon)}; derived here: {len([r for r in rows if r['suite'] != 'derived'])}; "
      f"verdict/code diffs vs canonical: {len(diff)}; canonical rows not derived here: {len(not_derived)}")
for dd in diff:
    print("  DIFF", dd)
write_json(os.path.join(LOGDIR, "wire_vectors.json"), {"rows": rows, "rfc9162": rfc_reading, "canonical_diff": diff,
                                                        "not_derived": not_derived})
