#!/usr/bin/env python3
"""PoC (LOW): release-infrastructure assurances are misdescribed.
 (a) .github/workflows/deploy-site.yml:35-38 copies ALLOWED_SIGNERS from the *workflow ref* checkout (the tag
     itself on workflow_call, any chosen ref on workflow_dispatch), while :61 claims "verification against
     main's ALLOWED_SIGNERS (D17-H26)".  Only release.yml anchors to origin/main; a manual dispatch has no
     main-anchored check and no `environment:` gate.
 (b) tools/build_bundle.py:244 advertises `--check` as "verify non-empty deterministic output", but
     :251-256 only checks len >= 10000.  Proof: in a temp copy, make the bundle embed a random nonce;
     two `--check` runs both pass with different digests.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_release_infra_claims.py
"""
import re, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
wf = (ROOT / ".github/workflows/deploy-site.yml").read_text().splitlines()
cp_line = next(i + 1 for i, l in enumerate(wf) if 'cp ALLOWED_SIGNERS "${RUNNER_TEMP}/ALLOWED_SIGNERS"' in l)
claim_line = next(i + 1 for i, l in enumerate(wf) if "against main's ALLOWED_SIGNERS" in l)
fetch_main = any("origin/main" in l or "fetch origin main" in l for l in wf)
print(f"(a) deploy-site.yml:{cp_line} copies ALLOWED_SIGNERS from the workflow checkout; :{claim_line} claims main's; "
      f"references origin/main anywhere: {fetch_main}; environment gate: {any('environment:' in l for l in wf)}")
tmp = Path(tempfile.mkdtemp(prefix="seallink-bundle-"))
try:
    shutil.copytree(ROOT, tmp / "r", ignore=shutil.ignore_patterns(".git", "audit-artifacts", "__pycache__"))
    p = tmp / "r/tools/build_bundle.py"; s = p.read_text()
    anchor = "    bundle = build_bundle(args.version)\n"
    assert s.count(anchor) == 1
    p.write_text(s.replace(anchor, anchor + "    import os as _o; bundle += '\\n<!-- nonce ' + _o.urandom(8).hex() + ' -->\\n'  # SABOTAGE\n"))
    outs = [subprocess.run([sys.executable, "-B", "tools/build_bundle.py", "--version", "x", "--check"], cwd=tmp / "r",
                           capture_output=True, text=True) for _ in range(2)]
finally:
    shutil.rmtree(tmp, ignore_errors=True)
digests = [re.search(r"sha256=([0-9a-f]{64})", o.stdout).group(1) for o in outs]
print(f"(b) nondeterministic bundle --check: exits {[o.returncode for o in outs]}, digests differ: {digests[0] != digests[1]}")
if not fetch_main and all(o.returncode == 0 for o in outs) and digests[0] != digests[1]:
    print("\nCONFIRMED: deploy trust anchor and bundle determinism claims are not what the code enforces.")
    sys.exit(1)
print("not reproduced")
