#!/usr/bin/env python3
"""PoC (sub-audit A, re-verified by the lead auditor): subject_scope_key in code != SPEC-03 §3.1 prose formula (spec/SPEC-03-identity-and-custody.md:93-101).
Prose: "config-section" -> SHA256(JCS({"host_id", "section"})) ... "root-cancel" -> SHA256(JCS({"host_id", "override_id"}))
Code (tools/seallink_verifier.py:431-454): SHA256(JCS({"scope": obj, "statement_kind": kind})), and for
root-cancel obj = {"host_id"} only (override_id dropped). Prose side: stdlib only; code side calls the repo fn."""
import hashlib, json, sys
ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[2])

def jcs(v):
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    return json.dumps(v, ensure_ascii=False)

def prose_scope_key(sp):
    k, s = sp["statement_kind"], sp["subject"]
    obj = {"config-section": lambda: {"host_id": s["host_id"], "section": s["section"]},
           "transport-binding": lambda: {"endpoint": s["endpoint"], "transport": s["transport"]},
           "identity-link": lambda: {"peer_name": s["peer"]["name"], "peer_registration": s["peer"]["registration"], "relation": s["relation"]},
           "profile-section": lambda: {"section_kind": s["section_kind"]},
           "root-cancel": lambda: {"host_id": s["host_id"], "override_id": s["override_id"]}}[k]()
    return hashlib.sha256(jcs(obj).encode()).hexdigest()

cases = {c["id"]: c for c in json.load(open(f"{ROOT}/vectors/security-conformance.json"))["cases"]}
sps = [cases[i]["inputs"]["statement"]["payload"] for i in (
    "d7-bnd-stmt-not-before-eq-now-admit", "d7-obj-statement-transport-binding-admit",
    "d13-c2-stmt-identity-link-member-of-roles-admit", "d13-c2-stmt-profile-section-public-admit")]
sps += [{"statement_kind": "root-cancel", "subject": {"host_id": "host-1", "override_id": o * 64}} for o in "ab"]  # synthetic
sys.path.insert(0, f"{ROOT}/tools")
import seallink_verifier as sv  # code side only
bad = 0
for sp in sps:
    p, c = prose_scope_key(sp), sv._statement_subject_scope_key(sp)
    bad += p != c
    print(f"{sp['statement_kind']:17s} prose={p}\n{'':17s} code ={c}  {'MISMATCH' if p != c else 'match'}")
sys.exit(1 if bad else 0)
