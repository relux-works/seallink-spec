#!/usr/bin/env python3
"""PoC W-04: vectors/RUNNERS.md §5.1 (the clean-room contract for the wire vector suite)
does not match vectors/wire-jcs-and-hashes.json: wrong input field names for the JCS
vectors, a coverage claim (sparse-set collision tie-breaking) with no backing vector,
x25519 cases attributed to the wrong section, and a stale version header.
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_runners_wire_contract.py
"""
import json
import re
import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
from pathlib import Path

ROOT = Path.cwd()
runners = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8")
vec = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
reg_ver = json.loads((ROOT / "registry/object-types.json").read_text(encoding="utf-8"))["version"]
issues = []

m = re.search(r"- \*\*Version:\*\* `([^`]+)`", runners)
print(f"[1] RUNNERS.md version header = {m.group(1)}; registry/vector version = {reg_ver} / {vec['version']}")
if m.group(1) != reg_ver:
    issues.append("version")

pos_line = next(ln for ln in runners.splitlines() if ln.startswith("- `jcs_positive[]`"))
neg_line = next(ln for ln in runners.splitlines() if ln.startswith("- `jcs_negative[]`"))
pos_named = set(re.findall(r"`(raw_utf8|raw_hex|input_hex|input_utf8)`", pos_line))
neg_named = set(re.findall(r"`(raw_utf8|raw_hex|input_hex|input_utf8)`", neg_line))
pos_keys = {k for v in vec["jcs_positive"] for k in v if k.startswith(("raw", "input"))}
neg_keys = {k for v in vec["jcs_negative"] for k in v if k.startswith(("raw", "input"))}
print(f"[2] jcs_positive: RUNNERS names {sorted(pos_named)}, vectors use {sorted(pos_keys)}")
print(f"    jcs_negative: RUNNERS names {sorted(neg_named)}, vectors use {sorted(neg_keys)}")
if not pos_keys <= pos_named or not neg_keys <= neg_named:
    issues.append("field-names")

claim = "including indices `> 2^32` and collision tie-breaking" in runners
sizes = [(v["id"], len(v["entries"])) for v in vec["artifact_and_log_primitives"]["salted_set_merkle_construction"]]
print(f"[3] RUNNERS claims sparse-set vectors cover 'collision tie-breaking': {claim}; vector trees (id, #entries): {sizes}")
if claim and max(n for _, n in sizes) < 2:
    issues.append("collision-coverage")

spec_line = next(ln for ln in runners.splitlines() if ln.startswith("- `ed25519_speccheck`"))
in_speccheck = any("x25519" in json.dumps(v) for v in vec["ed25519_speccheck"])
elsewhere = "x25519_low_order_rejects" in vec["artifact_and_log_primitives"]
print(f"[4] RUNNERS puts x25519 low-order cases under ed25519_speccheck: {'x25519' in spec_line}; present there: {in_speccheck}; actually in artifact_and_log_primitives.x25519_low_order_rejects: {elsewhere}")
if "x25519" in spec_line and not in_speccheck:
    issues.append("x25519-location")

if len(issues) >= 3:
    print(f"CONFIRMED: RUNNERS.md §5.1 wire-suite contract diverges from the vector file ({', '.join(issues)}); a runner built only from RUNNERS.md cannot locate the JCS inputs and over-trusts coverage")
    sys.exit(0)
print("NOT REPRODUCED", issues)
sys.exit(1)
