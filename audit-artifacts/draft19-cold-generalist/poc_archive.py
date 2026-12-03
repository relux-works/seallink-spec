#!/usr/bin/env python3
"""Use the tagged builder's two ordinary publication paths for the same unmodified release."""
from pathlib import Path
import hashlib
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(root / "tools"))
import build_site
import build_bundle

tag = "v1.0.0-draft.19"
with tempfile.TemporaryDirectory() as tmp:
    here = Path(tmp)
    build_site.build_site(tag, here / "current", archive_tags="none", root=root)
    build_site._extract_archived_release(tag, here / "archive", build_bundle, root=root)
    for ending in ("md", "html", "html.sha256"):
        rel = Path("releases") / tag / f"seallink-spec-{tag}.{ending}"
        a, b = here / "current" / rel, here / "archive" / rel
        print(ending, "current:", a.is_file(), "archive:", b.is_file())
        if ending == "md":
            assert a.is_file() and b.is_file() and hashlib.sha256(a.read_bytes()).digest() == hashlib.sha256(b.read_bytes()).digest()
        else:
            assert a.is_file() and not b.exists()
