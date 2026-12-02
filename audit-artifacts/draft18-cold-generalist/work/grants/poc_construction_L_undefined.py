#!/usr/bin/env python3
"""PoC: `revocation.construction = "L"` is a schema-valid, prose-listed wire value with NO normative semantics;
the reference verifier silently refuses every such grant with CHAIN_TX_CONSTRUCTION, and no vector pins it.

Evidence:
  * schemas/grant.schema.json revocation.construction enum == ["W", "L"] for BOTH revocable and single_use seals.
  * SPEC-06 §1.4 item 1: "Names `construction ("W" | "L")`" -- nowhere in spec/, profiles/, CONFORMANCE.md,
    vectors/RUNNERS.md, registry/ or decisions/ is "L" (or what differs from "W") defined.
  * tools/seallink_verifier.py::_verify_issuance_anchor_live: `rev.get("construction") != "W"` -> CHAIN_TX_CONSTRUCTION.
  * zero vectors carry construction "L".
A clean-room implementation must guess: ignore the field (ADMIT), treat it as a distinct legacy profile, or refuse
(with which code?).  A signed grant with "L" thus yields implementation-dependent verdicts.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_construction_L_undefined.py
"""
from __future__ import annotations

import copy
import glob
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_draft10_suite as bd10  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

gs = json.loads((ROOT / "schemas/grant.schema.json").read_text())
enums = [br["properties"]["construction"]["enum"] for br in gs["$defs"]["GrantPayload"]["properties"]["revocation"]["oneOf"] if "construction" in br.get("properties", {})]
print(f"[schema] grant revocation.construction enums: {enums}")

corpus_files = list((ROOT / "spec").glob("*.md")) + list((ROOT / "profiles").glob("*.md")) + [ROOT / "CONFORMANCE.md", ROOT / "vectors/RUNNERS.md"] \
    + list((ROOT / "decisions").glob("*.md")) + list((ROOT / "registry").glob("*.json"))
mentions = []
for p in corpus_files:
    for i, line in enumerate(p.read_text().splitlines(), 1):
        if "construction" in line and re.search(r'"L"|`L`', line):
            mentions.append(f"{p.relative_to(ROOT)}:{i}")
print(f"[prose] lines mentioning construction together with \"L\": {mentions}")
defn = []
for p in corpus_files:
    t = p.read_text()
    defn += re.findall(r'construction[^.\n]{0,40}"L"[^.\n]{0,40}(?:means|denotes|=|:)\s', t)
print(f"[prose] defining phrases for \"L\": {defn or 'NONE'}")
vec_hits = sum(open(f).read().count('"construction": "L"') for f in glob.glob(str(ROOT / "vectors/*.json")))
print(f"[vectors] cases using construction \"L\": {vec_hits}")

fx = rm._base_invocation_fixture()
base = bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": {
    "invocation": fx["invocation"], "bundle": fx["bundle"], "chain": fx["chain"], "journal": fx["journal"],
    "executor_cfg": fx["executor_cfg"], "actual_message_meta": fx["actual_message_meta"]}})
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["revocation"]["construction"] = "L"
bd10._reanchor(fx, gp)
v = sv.Tier1Verifier(require_jsonschema=True)
ok_w, _ = v._verify_object_wire(fx["bundle"]["grants"][0], expected_type="seallink-grant/1")
res_l = bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": {
    "invocation": fx["invocation"], "bundle": fx["bundle"], "chain": fx["chain"], "journal": fx["journal"],
    "executor_cfg": fx["executor_cfg"], "actual_message_meta": fx["actual_message_meta"]}})
print(f"[ref] base grant (construction W): {base}")
print(f"[ref] identical grant re-signed with construction L: wire-valid={ok_w} -> {res_l}")

if all("L" in e for e in enums) and not defn and vec_hits == 0 and ok_w and base == ("ADMIT", None) and res_l == ("REFUSE", "CHAIN_TX_CONSTRUCTION"):
    print("CONFIRMED: construction \"L\" is schema-valid and prose-listed but undefined; the reference refuses it "
          "(CHAIN_TX_CONSTRUCTION) with no normative basis and no vector, so clean-room verdicts on such grants are unconstrained")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
