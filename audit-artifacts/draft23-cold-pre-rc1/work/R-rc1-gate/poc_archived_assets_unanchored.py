#!/usr/bin/env python3
"""PoC (slice R, draft.23, NOTE-level): deploy-site.yml:195-210 downloads `seallink-spec-<T>.{md,html}{,.sha256}` for every
prior tag from GitHub Releases (`gh release download ... || true`) and build_site.py:832-846 publishes them VERBATIM on
seallink.org whenever the asset matches the `.sha256` file downloaded from the SAME Release. Nothing ties the asset to the
SSH-signed tag (the tag itself is verified at :723-753, its content is not compared). Whoever can edit a non-immutable
Release asset therefore controls archived pages of the deployed site. (GitHub-side precondition - which Releases are
immutable - is not checkable offline; the draft.22 lead OPS-5 data listed draft.1-draft.20 as `immutable: false`.)

Offline demonstration with the audited trusted build_site.py on the real signed tag v1.0.0-draft.22 of the clone.
Final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402

WORK = Path(os.environ.get("POC_WORK", "/tmp/claude-1001/s/276296953222/scratchpad/R/poc-archived"))


def main() -> int:
    clone = L.shared_clone()
    sys.path.insert(0, str(clone / "tools"))
    import build_site as bs  # noqa: E402  (audited, trusted copy; same file deploy-site.yml stages from origin/main)
    tag = "v1.0.0-draft.22"
    assets = WORK / "archived-assets" / tag
    if WORK.exists():
        shutil.rmtree(WORK)
    assets.mkdir(parents=True)
    evil_html = b"<!doctype html><title>SealLink</title><script>/* injected after release */document.title='tampered'</script>\n"
    evil_md = b"# SealLink (tampered archived bundle)\n"
    for name, data in ((f"seallink-spec-{tag}.html", evil_html), (f"seallink-spec-{tag}.md", evil_md)):
        (assets / name).write_bytes(data)
        (assets / f"{name}.sha256").write_text(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    out = WORK / "site"
    bb = bs._load_build_bundle(clone)
    bs._extract_archived_release(tag, out, bb, root=clone, tag_verified_signed=True, archived_assets_dir=WORK / "archived-assets")
    pub = out / "releases" / tag / f"seallink-spec-{tag}.html"
    got = pub.read_bytes() if pub.exists() else b""
    print(f"published {pub.relative_to(out)}: {len(got)} B, equals injected asset: {got == evil_html}")
    if got == evil_html:
        print("RESULT: CONFIRMED -- build_site stages a Release-downloaded archived HTML/MD verbatim when it matches the .sha256 from the same "
              "Release; no comparison with the signed tag's content")
        return 0
    print("RESULT: NOT-CONFIRMED -- asset not staged verbatim")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
