#!/usr/bin/env python3
"""PoC (FED-01): `approve-pii-disclosure.arguments.fields_sha256` - the only thing in the L2 owner approval that binds
WHICH PII leaves the vault - has no preimage definition in any normative artifact. The verifier merely compares it with
a caller-supplied `peer_ctx.fields_sha256`, and every conformance vector fills it with an arbitrary label hash, so the
vectors cannot pin any computation either. Two conforming implementations (approver device vs vault executor) have
nothing to agree on. Run from repo root.
"""
import json, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402

norm = [p for p in list((ROOT / "spec").glob("SPEC-*.md")) + list((ROOT / "profiles").glob("PROFILE-*.md"))
        + [ROOT / "CONFORMANCE.md", ROOT / "vectors/RUNNERS.md"]]
mentions = []
for p in norm:
    for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        for m in re.finditer(r"fields_sha256", line):
            mentions.append((p.relative_to(ROOT), i, line[max(0, m.start() - 60): m.end() + 60]))
definitional = [m for m in mentions if re.search(r"fields_sha256`?\s*(=|:=|is defined|MUST equal|SHA-?256\s*\()", m[2])]
print(f"normative mentions of fields_sha256: {len(mentions)}")
for f, ln, ctx in mentions:
    print(f"  {f}:{ln}: ...{ctx}...")
print(f"mentions that define a preimage: {len(definitional)}")

sch = json.loads((ROOT / "schemas/invocation.schema.json").read_text(encoding="utf-8"))
def find(node, path=""):
    if isinstance(node, dict):
        if "fields_sha256" in node.get("properties", {}):
            yield path, node["properties"]["fields_sha256"]
        for k, v in node.items():
            yield from find(v, f"{path}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from find(v, f"{path}/{i}")
for path, d in find(sch):
    print(f"schemas/invocation.schema.json#{path}/properties/fields_sha256 = {json.dumps(d)} (no description / preimage)")

vec = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
mat = json.loads((ROOT / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))
vals = set()
def walk(n):
    if isinstance(n, dict):
        for k, v in n.items():
            if k == "fields_sha256" and isinstance(v, str): vals.add(v)
            walk(v)
    elif isinstance(n, list):
        for v in n: walk(v)
walk(vec); walk(mat)
labels = {}
for bf in sorted((ROOT / "tools").glob("build_*.py")):
    src = bf.read_text(encoding="utf-8")
    m = re.search(r'def _h32\(label: str\) -> str:\s*\n\s*return sl\.sha256\(f"([^"]*)\{label\}"', src)
    if not m:
        continue
    for lab in set(re.findall(r'_h32\(\s*f?"([^"{}]+)"\s*\)', src)):
        labels[sl.sha256(f"{m.group(1)}{lab}".encode()).hex()] = f"{bf.name}:_h32({lab!r})"
print(f"distinct fields_sha256 values in vectors: {len(vals)}")
for v in sorted(vals):
    print(f"  {v[:16]}...  derived from label: {labels.get(v, '<unrecognised>')}")

if mentions and not definitional:
    print("CONFIRMED: fields_sha256 (the approval's binding to the disclosed PII) has no normative preimage; "
          "verifiers only compare two opaque caller-supplied values and no vector pins a computation")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
