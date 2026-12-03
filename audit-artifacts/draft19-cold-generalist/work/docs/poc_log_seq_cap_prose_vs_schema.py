#!/usr/bin/env python3
"""DOCS PoC: the hard `seq <= 4096` log cap is NOT in the schema that prose says "strictly" enforces it.

Claim
-----
spec/SPEC-05-contracts-and-credentials.md:154 (SL-CONT-012, D19-DEC-1A):
    "Every `seallink-log-checkpoint/1` MUST satisfy `1 <= seq <= 4096` (enforced strictly in
     `schemas/log.schema.json` AND on both cold and stateful verifier paths, refusing
     `CHAIN_FRAME_INVALID` / `WIRE_MEMBER` whenever `seq > 4096`)."
schemas/log.schema.json:189-192 defines `LogCheckpoint.payload.seq` as `PositiveUint53` with NO `maximum`
(the bound exists only as a `description` string).  The only schema bound is on the *local journal* head
(`schemas/invocation.schema.json:912` `max_seq.maximum = 4096`).

Consequence: SPEC-01 §7 Step 8 (closed schema -> uniform `WIRE_MEMBER`, evaluated before any chain logic) does not
refuse `seq = 4097`; the published vector `d19-dec1a-log-seq-4097-refuse` mandates `CHAIN_FRAME_INVALID`.  A
clean-room implementation that types the object from the prose (schema-enforced bound) returns `WIRE_MEMBER` at
wire ingress on every entrypoint that carries a checkpoint; one that loads the published schema returns
`CHAIN_FRAME_INVALID` (or nothing at all on pure wire validation).  Prose names both codes without saying which
applies where, and the frozen `$id` schema cannot be tightened after v1.0.0 without changing first-refusal codes.

Scenario
--------
1. Mechanically show the prose sentence and the schema node.
2. Validate the published `seq = 4097` checkpoint of case `d19-dec1a-log-seq-4097-refuse` against the release's own
   Draft 2020-12 schema `schemas/log.schema.json#/$defs/LogCheckpoint` -> VALID.
3. Run reference wire ingress (`Tier1Verifier.verify_wire_bytes`, Steps 1..9b) on its canonical bytes -> accepted.
4. Run the published case through the oracle -> (REFUSE, CHAIN_FRAME_INVALID), i.e. not the schema code.
"""
import argparse
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as sec  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

rel_spec = "spec/SPEC-05-contracts-and-credentials.md"
prose_line = None
for n, line in enumerate((ROOT / rel_spec).read_text(encoding="utf-8").splitlines(), 1):
    m = re.search(r"enforced strictly in `schemas/log\.schema\.json`", line)
    if m:
        prose_line = n
        print(f"PROSE  {rel_spec}:{n}: ...{line[max(0, m.start() - 120):m.end() + 150]}...")
schema = json.loads((ROOT / "schemas" / "log.schema.json").read_text(encoding="utf-8"))
seq_node = schema["$defs"]["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]
schema_lines = (ROOT / "schemas" / "log.schema.json").read_text(encoding="utf-8").splitlines()
seq_line = next(i for i, l in enumerate(schema_lines, 1) if l.strip().startswith('"seq": {') and "PositiveUint53" in schema_lines[i])
print(f"SCHEMA schemas/log.schema.json:{seq_line}: LogCheckpoint.payload.seq = {json.dumps(seq_node)[:230]}")
common = json.loads((ROOT / "schemas" / "common.schema.json").read_text(encoding="utf-8"))
print(f"SCHEMA common.schema.json#/$defs/PositiveUint53 = {json.dumps(common['$defs']['PositiveUint53'])}")
inv = json.loads((ROOT / "schemas" / "invocation.schema.json").read_text(encoding="utf-8"))
inv_lines = (ROOT / "schemas" / "invocation.schema.json").read_text(encoding="utf-8").splitlines()
ms_line = next(i for i, l in enumerate(inv_lines, 1) if '"max_seq": {' in l)
print(f"SCHEMA schemas/invocation.schema.json:{ms_line}: {inv_lines[ms_line - 1].strip()}  (journal log-head only)")
schema_has_bound = any(k in seq_node for k in ("maximum", "exclusiveMaximum")) or "maximum" in common["$defs"]["PositiveUint53"] and common["$defs"]["PositiveUint53"]["maximum"] <= 4096

suite = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
case = next(c for c in suite["cases"] if c["id"] == "d19-dec1a-log-seq-4097-refuse")
cp = case["inputs"]["checkpoint"]
print(f"\nVECTOR vectors/security-conformance.json case {case['id']}: payload.seq={cp['payload']['seq']} "
      f"expected=({case['expected_verdict']}, {case['expected_refusal']})")

schema_verdict = sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp, require_jsonschema=True)
print(f"Step 8 closed-schema validation of the seq=4097 checkpoint against the release schema: "
      f"{'VALID (no WIRE_MEMBER)' if schema_verdict is None else schema_verdict}")
v = sv.Tier1Verifier()
ok_wire, wire_res = v.verify_wire_bytes(sl.jcs_encode(cp))
print(f"Reference wire ingress verify_wire_bytes (SPEC-01 §7 Steps 1..9b): accepted={ok_wire}"
      f"{'' if ok_wire else ' refusal=' + str(wire_res)}")
got = sec.execute_security_case(case)
print(f"Published oracle on the full case: {got}")

if prose_line and not schema_has_bound and schema_verdict is None and ok_wire and got == ("REFUSE", "CHAIN_FRAME_INVALID"):
    print("CONFIRMED: SPEC-05 §6 says seq<=4096 is 'enforced strictly in schemas/log.schema.json' (-> WIRE_MEMBER at Step 8) "
          "but the schema has no maximum; seq=4097 is schema-valid and wire-valid, and the vector mandates CHAIN_FRAME_INVALID")
    sys.exit(0)
print("NOT REPRODUCED: schema bound present or behaviour differs")
sys.exit(1)
