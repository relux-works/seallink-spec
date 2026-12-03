#!/usr/bin/env python3
"""Mechanical checker (docs slice): refusal codes, object types and SLNK action bytes named in
prose / ADRs / guides / README / CONFORMANCE / RUNNERS / registries / schemas vs the registries.

Reports:
  * identifiers shaped like refusal codes (speclint's REFUSAL_PREFIXES grammar) that are NOT in
    registry/refusal-codes.json, per file (speclint itself scans only spec/, profiles/ and the inventory);
  * registered refusal codes never named in spec/ or profiles/ prose (only in registries/code);
  * `seallink-*/N` strings that are neither a registered object type nor a reserved internal domain;
  * registered object types never named in spec/ or profiles/ prose;
  * action-byte mnemonics / per-document action-byte name maps vs registry/opreturn-actions.json.
Read-only census tool.
"""
import argparse
import json
import pathlib
import re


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

PREFIXES = ("ACTION_", "WIRE_", "CHAIN_", "SEAL_", "NAME_", "MANIFEST_", "AUTH_", "DEVICE_", "ORIGIN_", "WARD_",
            "GUARDIAN_", "SUBJECT_", "RECOVERY_", "CONTRACT_", "CRED_", "NOTARY_", "LOG_", "GRANT_", "INVOKE_",
            "QUOTA_", "SESSION_", "JOURNAL_", "SERVICE_", "FEDERATION_", "TICKET_", "ARTIFACT_")
CODE_RE = re.compile(r"\b((?:" + "|".join(PREFIXES) + r")[A-Z0-9_]+)\b")
TYPE_RE = re.compile(r"\b(seallink-[a-z0-9-]+/\d+)\b")

codes = {c["code"]: c for c in json.loads((ROOT / "registry/refusal-codes.json").read_text())["codes"]}
ot = json.loads((ROOT / "registry/object-types.json").read_text())
types = {t["type"]: t for t in ot["types"]}
internal = set(ot.get("reserved_internal_domains", []) if isinstance(ot.get("reserved_internal_domains"), list) else [])
if not internal:
    internal = {d.get("tag") if isinstance(d, dict) else d for d in ot.get("reserved_internal_domains", [])}
opr = json.loads((ROOT / "registry/opreturn-actions.json").read_text())
NON = {"NAME_NEW", "NAME_FIRSTUPDATE", "NAME_UPDATE"}

groups = {
    "normative prose": ["spec/*.md", "profiles/PROFILE-*.md"],
    "governance docs": ["README.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "SLIP-TEMPLATE.md", "profiles/README.md",
                        "vectors/RUNNERS.md"],
    "ADRs": ["decisions/*.md"],
    "guides/archive": ["guides/*.md", "archive/*.md"],
    "conformance evidence docs": ["conformance/*/README.md"],
    "registries": ["registry/*.json"],
    "schemas": ["schemas/*.json", "conformance/schemas/*.json"],
}
used_codes_norm = set()
used_types_norm = set()
for gname, globs in groups.items():
    print(f"\n=== {gname}")
    for g in globs:
        for path in sorted(ROOT.glob(g)):
            rel = str(path.relative_to(ROOT))
            text = path.read_text(encoding="utf-8")
            for n, line in enumerate(text.splitlines(), 1):
                for c in CODE_RE.findall(line):
                    if c.endswith("_") or c in NON:
                        continue
                    if gname == "normative prose":
                        used_codes_norm.add(c)
                    if c not in codes:
                        i = line.find(c)
                        print(f"  UNREGISTERED CODE-LIKE {c}  {rel}:{n}: …{line[max(0,i-80):i+len(c)+60]}…")
                for t in TYPE_RE.findall(line):
                    if gname == "normative prose":
                        used_types_norm.add(t)
                    if t not in types and t not in internal:
                        i = line.find(t)
                        print(f"  UNREGISTERED TYPE-LIKE {t}  {rel}:{n}: …{line[max(0,i-60):i+len(t)+40]}…")

print("\n=== registered refusal codes never named in spec/ or profiles/ prose")
print(sorted(set(codes) - used_codes_norm))
print("=== registered object types never named in spec/ or profiles/ prose")
print(sorted(set(types) - used_types_norm))
print("=== reserved internal domains", sorted(x for x in internal if x))
print("=== internal domains never named in normative prose:", sorted(x for x in internal if x and x not in used_types_norm))

# action bytes
print("\n=== registry/opreturn-actions.json keys:", list(opr.keys()))
acts = opr.get("actions") or []
print(f"actions: {len(acts)}")
for a in acts:
    print("  ", {k: a[k] for k in a if k in ("code", "byte", "name", "status", "payload_bytes", "script_bytes", "criticality",
                                             "payload_len", "payload_layout", "owning_spec")})
