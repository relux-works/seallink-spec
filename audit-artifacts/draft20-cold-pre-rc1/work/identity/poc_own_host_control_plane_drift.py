#!/usr/bin/env python3
"""
IDENTITY-05 (draft.20, D20-FIX-22) — own-host control plane: the new policy-apply <-> config-section pairing and the
root-cancel override window are not implementable from prose + RUNNERS.md:
  (a) vector d20-fix22-own-host-policy-apply-ca-mismatch-refuse (config_sha256 mismatch = equality (3)) expects
      MANIFEST_MISMATCH; SPEC-03:193 mandates DEVICE_UNAUTHORIZED for equality (3);
  (b) both D20-FIX-22 vectors carry the statement under the undocumented runner key `paired_statement`; RUNNERS.md:169
      documents `l2_statement` ("policy-apply enforces 3 equalities against l2_statement") — fed under the documented
      key, the reference runner returns a different verdict for both vectors;
  (c) the pairing is optional in the reference (policy-apply with no paired statement is ADMITTED);
  (d) SPEC-03:193 compares `config_stmt.payload.subject.body_sha256`, a member the closed schema forbids
      (config-section subject = {host_id, section}; body_sha256 is a payload member);
  (e) root-cancel: SPEC-03:196 persists `start_height`, the reference reads `started_height`; a pending override
      written as the prose says makes a valid root-cancel REFUSE (MANIFEST_MISMATCH, a code the prose never assigns);
      no vector contains a root-cancel statement or a pending_override.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

S03 = open(os.path.join(REPO, "spec/SPEC-03-identity-and-custody.md"), encoding="utf-8").read().splitlines()
RUN = open(os.path.join(REPO, "vectors/RUNNERS.md"), encoding="utf-8").read().splitlines()
for path, lines, n, needle in (
    ("SPEC-03", S03, 193, "(3) `object_id(config_stmt.payload) == cmd.payload.arguments.statement_id` AND `config_stmt.payload.subject.body_sha256 == cmd.payload.arguments.config_sha256` [`DEVICE_UNAUTHORIZED`]"),
    ("SPEC-03", S03, 193, "may issue `policy-apply` (paired with an L2- or `link.grant`-signed `seallink-statement/1` with `statement_kind = \"config-section\"`"),
    ("SPEC-03", S03, 196, "persists `{override_id, host_id, proposed_trust_root, start_height, effective_height, state: \"pending\"}` durably"),
    ("RUNNERS.md", RUN, 169, "`policy-apply` enforces 3 equalities against `l2_statement` `config-section`"),
):
    assert needle in lines[n - 1], f"{path}:{n} changed"
    print(f"  {path}:{n}: ...{needle}...")
assert "paired_statement" not in "\n".join(RUN)
print("  vectors/RUNNERS.md: the string `paired_statement` occurs nowhere")
sch = json.load(open(os.path.join(REPO, "schemas/manifest.schema.json")))
cfg_alt = [alt for env in sch["$defs"]["Statement"]["oneOf"] for alt in env["properties"]["payload"].get("oneOf", [])
           if alt.get("properties", {}).get("statement_kind", {}).get("const") == "config-section"][0]
subj = cfg_alt["properties"]["subject"]
print(f"  schemas/manifest.schema.json Statement[config-section].subject: additionalProperties={subj['additionalProperties']} "
      f"properties={sorted(subj['properties'])}; payload has body_sha256={('body_sha256' in cfg_alt['properties'])}")

cases = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
by = {c["id"]: c for c in cases}
ok_v = by["d20-fix22-own-host-policy-apply-admit"]
mm_v = by["d20-fix22-own-host-policy-apply-ca-mismatch-refuse"]
r_ok = bss.execute_security_case(copy.deepcopy(ok_v))
r_mm = bss.execute_security_case(copy.deepcopy(mm_v))
assert mm_v["inputs"]["paired_statement"]["payload"]["body_sha256"] != mm_v["inputs"]["command"]["payload"]["arguments"]["config_sha256"]
assert sl.object_id(mm_v["inputs"]["paired_statement"]["payload"]) == mm_v["inputs"]["command"]["payload"]["arguments"]["statement_id"]
print(f"\n(a) {mm_v['id']}: only config_sha256 differs (equality 3); expected={mm_v['expected_refusal']} reference={r_mm[1]}; SPEC-03:193 => DEVICE_UNAUTHORIZED")


def moved(v):
    c = copy.deepcopy(v)
    c["inputs"]["l2_statement"] = c["inputs"].pop("paired_statement")
    return bss.execute_security_case(c)


r_ok_doc, r_mm_doc = moved(ok_v), moved(mm_v)
print(f"(b) statement under documented key l2_statement: {ok_v['id']} {r_ok} -> {r_ok_doc}; {mm_v['id']} {r_mm} -> {r_mm_doc}")
c = copy.deepcopy(ok_v)
c["inputs"].pop("paired_statement")
r_nopair = bss.execute_security_case(c)
print(f"(c) policy-apply with NO paired config-section statement: reference => {r_nopair}")

# (e) root-cancel with a prose-shaped pending override
tmpl_case = by["d19-fix16-statement-head-rollback-refuse"]["inputs"]["steps"][0]
chain = tmpl_case["chain"]
tp = tmpl_case["statement"]["payload"]
sk = sl.deterministic_privkey("matrix:alice-grant")
P0 = {"m": 1, "pks": [sl.xonly_pubkey(sk)]}
assert P0 == tmpl_case["statement"]["signatures"]["policy"]
ov_id = "ab" * 32
rc = sl.sign_envelope({"type": "seallink-statement/1", "network": tp["network"], "genesis": tp["genesis"], "issuer": copy.deepcopy(tp["issuer"]),
                       "statement_kind": "root-cancel", "subject": {"host_id": "h1", "override_id": ov_id}, "seq": 1,
                       "not_before": tp["not_before"], "not_after": tp["not_after"]}, [sk])
tip = chain["tip_height"]
v = sv.Tier1Verifier()
prose_ov = {"override_id": ov_id, "host_id": "h1", "proposed_trust_root": copy.deepcopy(tp["issuer"]), "start_height": tip - 10,
            "effective_height": tip - 10 + 1008, "state": "pending"}
ref_ov = dict(prose_ov)
ref_ov["started_height"] = ref_ov.pop("start_height")
r_prose = v.verify_statement(rc, sv.ChainView(copy.deepcopy(chain)), expected_policy=P0, expected_host_id="h1", pending_override=prose_ov)
r_ref = v.verify_statement(rc, sv.ChainView(copy.deepcopy(chain)), expected_policy=P0, expected_host_id="h1", pending_override=ref_ov)
late = dict(ref_ov, started_height=tip - 2000, effective_height=tip - 2000 + 1008)
r_late = v.verify_statement(rc, sv.ChainView(copy.deepcopy(chain)), expected_policy=P0, expected_host_id="h1", pending_override=late)
print(f"(e) root-cancel, override pending (tip {tip} < effective_height): prose field start_height => {r_prose.verdict} {r_prose.refusal_code}; "
      f"reference field started_height => {r_ref.verdict} {r_ref.refusal_code}; after effective_height => {r_late.verdict} {r_late.refusal_code}")
n_rc = sum(1 for c in cases if json.dumps(c["inputs"]).find('"root-cancel"') >= 0)
n_po = sum(1 for c in cases if "pending_override" in json.dumps(c["inputs"]))
print(f"    published vectors containing a root-cancel statement: {n_rc}; containing pending_override: {n_po}")

if (r_mm == ("REFUSE", "MANIFEST_MISMATCH") and r_ok == ("ADMIT", None) and (r_ok_doc != r_ok or r_mm_doc != r_mm)
        and r_nopair == ("ADMIT", None) and subj["additionalProperties"] is False and "body_sha256" not in subj["properties"]
        and r_prose.verdict == "REFUSE" and r_ref.verdict == "ADMIT" and n_rc == 0 and n_po == 0):
    print("CONFIRMED: D20-FIX-22 own-host pairing/override is pinned by a vector against SPEC-03:193 (MANIFEST_MISMATCH vs DEVICE_UNAUTHORIZED), "
          "fed through an undocumented runner key, optional in the reference, names a schema-impossible field, and the root-cancel override "
          "uses a different field name than the prose with zero vectors")
    sys.exit(0)
print("NOT REPRODUCED: own-host control plane prose, runner contract, vectors and reference agree")
sys.exit(1)
