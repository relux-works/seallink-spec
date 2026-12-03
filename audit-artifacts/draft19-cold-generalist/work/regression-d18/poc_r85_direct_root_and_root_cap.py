#!/usr/bin/env python3
"""PoC: R8.5 "whole-parent budget" semantics for a delegating ROOT invoked directly are not derivable from prose.

Part 1 - vector demands reference-only behaviour.
  SPEC-06 §4 Step 9 is "Re-delegation checks (depth 2, §3)"; for a depth-1 delegating root SPEC-06 §2.2 only says
  "caps direct own usage at max(0, root_cap - pool_max)".  With root q.max = 5 and pool.max = 10 that ceiling is 0, so a
  prose implementation refuses QUOTA_EXCEEDED.  Vector security-conformance
  `d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse` demands GRANT_CHILD_WIDER (the reference re-runs
  check_whole_parent_budget_r85 inside admit_and_reserve for depth 1) and cites rule "SL-AUTH-006", which is
  declared nowhere in spec/, profiles/ or CONFORMANCE.md (speclint's rule-ID gate only matches back-ticked IDs).
Part 2 - `root_cap(q)` is undefined.
  SPEC-06 §3.3 defines cap(g, q) as "summed across capabilities in g that share q" but never defines root_cap(q) when
  several root capabilities share q.  The reference uses MAX for the R8.5 `pool <= root_cap` bound
  (seallink_ref.check_whole_parent_budget_r85) but the MATCHED capability's own q.max for the direct-use ceiling
  (admit_and_reserve: max(0, int(q["max"]) - pool)).  Root caps A (q.max 10) + B (q.max 4), pool 8:
    sum/max readings accept the grant, a min reading refuses GRANT_CHILD_WIDER;
    direct use through B: reference ceiling 4-8 -> 0 -> QUOTA_EXCEEDED, root_cap=max reading 10-8=2 -> ADMIT.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_r85_direct_root_and_root_cap.py
"""
from __future__ import annotations

import copy
import json
import pathlib
import re
import sys
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

ok = {}
# ---------------------------------------------------------------- part 1
sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
case = next(c for c in sec if c["id"] == "d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse")
g = case["inputs"]["bundle"]["grants"][0]["payload"]
print(f"[vector] {case['id']}: rules={case['rules']} expected=({case['expected_verdict']}, {case['expected_refusal']})")
print(f"         proof_path len={len(case['inputs']['invocation']['payload']['proof_path'])}, root q.max={g['capabilities'][0]['quotas'][0]['max']}, pool.max={g['delegate']['pools'][0]['max']}")
got = bss.execute_security_case(copy.deepcopy(case))
with mock.patch.object(sl, "check_whole_parent_budget_r85", lambda *a, **k: (True, {})):
    prose_only = bss.execute_security_case(copy.deepcopy(case))
print(f"[ref] reference verdict: {got};  same pipeline without the depth-1 R8.5 re-check (prose §2.2 ceiling only): {prose_only}")
decl = set()
for p in list((ROOT / "spec").glob("*.md")) + list((ROOT / "profiles").glob("*.md")) + [ROOT / "CONFORMANCE.md"]:
    decl |= set(re.findall(r"SL-[A-Z]+-\d{3}", p.read_text()))
print(f"[rules] SL-AUTH-006 declared in spec/profiles/CONFORMANCE: {'SL-AUTH-006' in decl}")
s06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text()
step9 = next(l for l in s06.splitlines() if l.startswith("9. **Re-delegation checks"))
print(f"[spec] {step9[:120]}...")
ok["part1"] = got == ("REFUSE", "GRANT_CHILD_WIDER") and prose_only == ("REFUSE", "QUOTA_EXCEEDED") and "SL-AUTH-006" not in decl and "(depth 2" in step9

# ---------------------------------------------------------------- part 2
root_cap_defs = re.findall(r"root_cap\(q\)\s*(?:=|be|is)\b", s06)
print(f"\n[spec] definitions of root_cap(q): {root_cap_defs or 'NONE'}; cap(g, q) definition present: {'summed across capabilities in `g` that share `q`' in s06}")
fx = rm._delegation_fx()
rp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
T = "station:id/station-a:tools"
q = lambda mx, w="term": {"kind": "seallink/count", "max": mx, "resource": T, "unit": "calls", "window": w}  # noqa: E731
rp["capabilities"] = [
    {"action": "agent/tool", "quotas": [q("10")], "target": T, "where": {"tool_name": {"in": ["pytest"]}}},
    {"action": "agent/tool", "quotas": [q("4")], "target": T, "where": {"tool_name": {"in": ["lint"]}}},
]
rp["delegate"]["pools"] = [q("8")]
rp["delegate"]["groups"][0]["ranges"][0]["count"] = 4
rp["delegate"]["groups"][0]["template"]["capabilities"][0]["quotas"] = [q("2")]
r85_ref, _ = sl.check_whole_parent_budget_r85(rp["delegate"], parent_capabilities=rp["capabilities"])
caps_q = [int(c["quotas"][0]["max"]) for c in rp["capabilities"]]
print(f"[R8.5] root caps sharing q: {caps_q}, pool 8, rows*cap = 4*2 = 8 -> reference (max) accepts: {r85_ref}; "
      f"min reading accepts: {8 <= min(caps_q)}; sum reading accepts: {8 <= sum(caps_q)}")
r_env = sl.sign_envelope(rp, [fx["_keys"]["alice_gr"]["sk"]])
rgid = sl.object_id(rp)
itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": rp["genesis"], "grant_content_addr": sl.content_addr(r_env), "grant_id": rgid, "type": "seallink-issuance/1"}).hex()).hex()


def direct(tool: str):
    p = copy.deepcopy(fx["invocation"]["payload"])
    p["proof_path"] = [{"grant_id": rgid, "issuance_txid": itx}]
    p["arguments"] = dict(p["arguments"], tool_name=tool)
    inv = sl.sign_envelope(p, [fx["_keys"]["agent_req"]["sk"]])
    return bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": {
        "invocation": inv, "bundle": {"grants": [r_env]}, "chain": fx["chain"], "journal": {"journal_id": rm._h32("poc-r85-" + tool)},
        "executor_cfg": fx["executor_cfg"]}})


via_a, via_b = direct("pytest"), direct("lint")
print(f"[ref] direct use via cap A (q.max 10): {via_a}  -> ceiling max(0, 10-8)=2")
print(f"[ref] direct use via cap B (q.max 4):  {via_b}  -> reference ceiling max(0, 4-8)=0; with root_cap=max(10,4) the §2.2 ceiling would be 2 -> ADMIT")
ok["part2"] = r85_ref and not (8 <= min(caps_q)) and via_a == ("ADMIT", None) and via_b == ("REFUSE", "QUOTA_EXCEEDED") and not root_cap_defs

print(f"\nresults: {ok}")
if all(ok.values()):
    print("CONFIRMED: depth-1 delegating-root R8.5 behaviour is fixed only by a vector citing an undeclared rule (prose yields QUOTA_EXCEEDED, "
          "vector GRANT_CHILD_WIDER), and root_cap(q) is undefined - the reference itself uses MAX for validation but per-capability max for the direct ceiling")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
