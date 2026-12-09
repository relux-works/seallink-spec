#!/usr/bin/env python3
"""
PoC for H-S5-10 (Class II — Confirmed Spec-Only / Clean-Room Divergence, MEDIUM):
Supply-chain release gate divergences between `CONFORMANCE.md §4/§4.1` and
`tools/verify_rc1_gate.py` + `.github/workflows/{release,deploy-site}.yml`:
  1. `CONFORMANCE.md §4.1` L86 explicitly specifies `count == 1` when normalizing
     `https://seallink.org/releases/<tag>/schemas/` in `conformance/schemas/*.schema.json`.
     On the real `v1.0.0-draft.25` files, `chainview.schema.json` has 56 such `$ref` occurrences
     and `independent-verification.schema.json` has 17! A clean-room gate verifier implementing
     `CONFORMANCE.md §4.1` L86 (`count == 1`) FAILS CLOSED on the real repository, whereas
     `tools/verify_rc1_gate.py:412` succeeds ONLY via unbounded `norm.replace(...)`.
  2. `CONFORMANCE.md §4` L69 documents pinning `conformance/implementer-signers` to
     `refs/seallink/trusted-main`, omitting `ALLOWED_SIGNERS`, `verify_rc1_gate.py`,
     `speclint.py`, and `requirements-ci.txt` (which `.github/workflows/{release,deploy-site}.yml`
     DO pin in practice).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import verify_rc1_gate as gate


def main() -> int:
    tag = "v1.0.0-draft.25"
    bare = "1.0.0-draft.25"
    conf_md = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")

    # 1. Confirm CONFORMANCE.md §4.1 L86 specifies `count == 1` for conformance/schemas/*.schema.json
    assert "count == 1" in conf_md and "conformance/schemas/*.schema.json" in conf_md

    # 2. Prove a literal clean-room implementation of CONFORMANCE.md §4.1 (`count=1`) FAILS on BOTH real files!
    for rel, expected_refs in (
        ("conformance/schemas/chainview.schema.json", 56),
        ("conformance/schemas/independent-verification.schema.json", 17),
    ):
        raw = (ROOT / rel).read_bytes()
        text = raw.decode("utf-8")
        ref_prefix = f'"https://seallink.org/releases/{tag}/schemas/'
        cnt = text.count(ref_prefix)
        assert cnt == expected_refs, f"Expected {expected_refs} refs in {rel}, got {cnt}"

        # Clean-room literal CONFORMANCE.md §4.1 (count=1):
        norm_id_only = gate.SCHEMA_ID_LINE_RE.sub(r'\1<RELEASE_TAG>\3"\4', text, count=1)
        cleanroom_norm = norm_id_only.replace(ref_prefix, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/', 1)
        # Residual un-normalized release URLs remain -> clean-room fail-closed check REJECTS the repo!
        assert f"https://seallink.org/releases/{tag}/" in cleanroom_norm and bare in cleanroom_norm

        # Negative control / contrast: reference tools/verify_rc1_gate.py:412 uses unbounded replace() and SUCCEEDS!
        ref_norm = gate.normalize_normative_file(rel, raw, tag).decode("utf-8")
        assert "https://seallink.org/releases/v" not in ref_norm and bare not in ref_norm

    # 3. Confirm CONFORMANCE.md §4 omits pinning ALLOWED_SIGNERS/verify_rc1_gate.py while workflows DO pin them
    rel_yml = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    dep_yml = (ROOT / ".github/workflows/deploy-site.yml").read_text(encoding="utf-8")
    assert "refs/seallink/trusted-main:ALLOWED_SIGNERS" in rel_yml
    assert "refs/seallink/trusted-main:ALLOWED_SIGNERS" in dep_yml
    assert "refs/seallink/trusted-main:tools/${f}" in rel_yml
    sec4 = conf_md[conf_md.index("## 4. Interoperability Bar"):]
    # CONFORMANCE.md §4 mentions trusted-main for implementer-signers, NOT for ALLOWED_SIGNERS or verify_rc1_gate.py:
    assert "refs/seallink/trusted-main" in sec4
    assert "refs/seallink/trusted-main:ALLOWED_SIGNERS" not in sec4

    print("PASS H-S5-10 (Class II, MEDIUM): CONFORMANCE.md §4.1 `count == 1` breaks on real conformance/schemas (56 & 17 refs) vs verify_rc1_gate.py:412 unbounded replace(); §4 omits ALLOWED_SIGNERS/script pinning documented in workflows.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
