#!/usr/bin/env python3
"""PoC (TOOL-06): deploy-site.yml builds the site with `--archive-tags auto --verify-signers <origin/main:ALLOWED_SIGNERS>`.
tools/build_site.py::_discover_archive_tags silently `continue`s past any tag whose signature no longer verifies, so the
first deploy after the release key is rotated out of ALLOWED_SIGNERS (e.g. after a key compromise) silently removes every
"immutable" /releases/<tag>/schemas/ endpoint - the very URLs used as the schemas' `$id`s. Read-only; run from repo root.
"""
import importlib.util, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_site", ROOT / "tools/build_site.py")
bs = importlib.util.module_from_spec(spec); sys.path.insert(0, str(ROOT / "tools")); spec.loader.exec_module(bs)

real = bs._discover_archive_tags("v1.0.0-draft.18", "auto", root=ROOT, verify_signers=str(ROOT / "ALLOWED_SIGNERS"))
with tempfile.TemporaryDirectory() as d:
    key = Path(d) / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    rotated = Path(d) / "ALLOWED_SIGNERS"
    rotated.write_text(f'ivan@relux.works namespaces="git" {(key.with_suffix(".pub")).read_text().split()[0]} {(key.with_suffix(".pub")).read_text().split()[1]}\n')
    after = bs._discover_archive_tags("v1.0.0-draft.18", "auto", root=ROOT, verify_signers=str(rotated))
print(f"archived releases with current ALLOWED_SIGNERS : {len(real)} -> {real[:3]} ... {real[-2:]}")
print(f"archived releases after rotating the release key: {len(after)} (no error raised)")
if real and not after:
    print(f"CONFIRMED: after a signer-key rotation the auto archive silently drops all {len(real)} previously published /releases/<tag>/ endpoints")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
