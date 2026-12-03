#!/usr/bin/env python3
"""Check the historical-site build against the official historical release's asset digests."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_bundle
import build_site

TAG = "v1.0.0-draft.18"
PUBLISHED = {
    "md": "4650ef1987c6efc1362dd91e29d99c67ae6d97d16d29998a803cf6c80b8f275a",
    "html": "77b996b06d225a7cde883dbb55f8cbe1ae34f6f19bc89cfa03ac5225bdbd6fdc",
}


def main():
    subprocess.run(["git", "-c", f"gpg.ssh.allowedSignersFile={ROOT / 'ALLOWED_SIGNERS'}",
                    "verify-tag", TAG], cwd=ROOT, check=True)
    # Use a physical path so a platform-specific /var or /tmp alias cannot mask the renderer result.
    tempfile.tempdir = str(Path(tempfile.gettempdir()).resolve())
    exceptions = []

    def trace(frame, event, arg):
        if frame.f_code is build_site._extract_archived_release.__code__:
            if event == "exception":
                kind, error, _ = arg
                exceptions.append(f"{kind.__name__}: {error}")
            return trace
        return None

    with tempfile.TemporaryDirectory() as out:
        sys.settrace(trace)
        try:
            schemas, _ = build_site._extract_archived_release(TAG, Path(out), build_bundle, ROOT)
        finally:
            sys.settrace(None)
        print(f"Archiver returned normally with {len(schemas)} schema files.")
        results = {}
        for ext, prior in PUBLISHED.items():
            asset = Path(out) / "releases" / TAG / f"seallink-spec-{TAG}.{ext}"
            results[ext] = hashlib.sha256(asset.read_bytes()).hexdigest() if asset.is_file() else None
            print(f"{ext}: published={prior}, rebuilt={results[ext]}; sidecar={Path(str(asset)+'.sha256').is_file()}")
        print("Caught exceptions:", exceptions)
        assert schemas and results["md"] is not None and results["md"] != PUBLISHED["md"]
        assert results["html"] is None
        assert any("_page" in err for err in exceptions)


if __name__ == "__main__":
    main()
