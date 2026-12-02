#!/usr/bin/env python3
"""PoC (TOOL-04): the signed single-file release bundle omits normative conformance artifacts that
SL-ARCH-010 / CONFORMANCE.md make binding, while the release notes claim they are included; and the
normative runner contract still self-identifies as draft.17 because speclint's version gate skips it.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/poc_bundle_omits_normative_harness.py
"""
import importlib.util, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_bundle", ROOT / "tools/build_bundle.py")
bb = importlib.util.module_from_spec(spec); spec.loader.exec_module(bb)
bundle = bb.build_bundle("v1.0.0-draft.18")

runners = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8")
rc_schema = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))
cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
spec00 = (ROOT / "spec/SPEC-00-architecture.md").read_text(encoding="utf-8")
conf = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")
rel = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

checks = {
    "RUNNERS.md title present in bundle": runners.splitlines()[0].lstrip("# ").strip() in bundle,
    "runner-contract.schema.json $id present in bundle": rc_schema["$id"] in bundle,
    "chainview.schema.json $id present in bundle": cv_schema["$id"] in bundle,
}
normative_claims = {
    "SPEC-00 SL-ARCH-010 names chainview schema as normative SSOT": "plus `conformance/schemas/chainview.schema.json`" in spec00,
    "RUNNERS.md declares itself decided/normative": "`decided` (normative conformance harness specification)" in runners,
    "CONFORMANCE.md: runners MUST follow RUNNERS.md + runner-contract": bool(re.search(r"MUST follow `vectors/RUNNERS\.md` and `schemas/runner-contract\.schema\.json`", conf)),
    "release notes claim bundle includes RUNNERS.md": "Clean-Room Conformance Runner Contract (\\`vectors/RUNNERS.md\\`)" in rel,
    "release notes claim bundle includes runner-contract + chainview schemas": "companion conformance harness \\`runner-contract.schema.json\\`, plus \\`conformance/schemas/chainview.schema.json\\`" in rel,
}
hdr_ver = re.search(r"\*\*Version:\*\*\s*`([^`]+)`", runners).group(1)
lint_src = (ROOT / "tools/speclint.py").read_text(encoding="utf-8")
lint_checks_runners_version = bool(re.search(r"ver_check_files\s*=.*RUNNERS", lint_src))

print(f"bundle size: {len(bundle.encode())} bytes")
for k, v in checks.items():
    print(f"  [{'present' if v else 'ABSENT '}] {k}")
for k, v in normative_claims.items():
    print(f"  [{'yes' if v else 'no '}] {k}")
print(f"vectors/RUNNERS.md **Version:** = {hdr_ver!r} (release = 1.0.0-draft.18); speclint version gate covers RUNNERS.md: {lint_checks_runners_version}")

absent = [k for k, v in checks.items() if not v]
if absent and all(normative_claims.values()) and hdr_ver != "1.0.0-draft.18" and not lint_checks_runners_version:
    print(f"CONFIRMED: signed bundle omits {len(absent)} normative harness artifacts that the release notes claim it contains, "
          f"and the normative runner contract is still versioned {hdr_ver} because speclint never checks it")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
