"""Isolate the shared-input conflict between schema relabelling and raw trace pins.

Run with the hash-pinned Python environment. Only a temporary clone is edited.
We deliberately hold every other input, including the draft trace producer and
its spec_version, constant so a failure can be attributed to a schema digest.
"""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = "20750efe02d677e7ec7922bb781577bebe9f4c81"
ROOT = Path(__file__).resolve().parents[2]
TRACE = Path("conformance/traces-regtest")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(root, *args, check=True):
    return subprocess.run(args, cwd=root, capture_output=True, text=True, check=check)


def selfcheck(root):
    return run(root, sys.executable, "-P", "-s", str(TRACE / "run_traces_regtest.py"),
               "--self-check", check=False)


def repin(root, record):
    data = (json.dumps(record, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()
    (root / TRACE / "observed-traces.json").write_bytes(data)
    sums = root / TRACE / "SHA256SUMS"
    old = sums.read_text()
    new, count = re.subn(r"^\w{64}(  observed-traces\.json)$",
                         lambda m: digest(data) + m[1], old, flags=re.MULTILINE)
    assert count == 1
    sums.write_text(new)
    return digest(data)


def experiment(root):
    record = json.loads((root / TRACE / "observed-traces.json").read_bytes())
    schemas = sorted(path for path in record["artifact_sha256"] if path.endswith(".schema.json"))
    assert len(schemas) == 16
    all_schemas = sorted((*root.glob("schemas/*.schema.json"),
                          *root.glob("conformance/schemas/*.schema.json")))
    assert len(all_schemas) == 17
    original = {p: p.read_bytes() for p in all_schemas}
    for tag in ("v1.0.0-rc1", "v1.0.0"):
        for p, raw in original.items():
            prefix = b"https://seallink.org/releases/"
            assert prefix + b"v1.0.0-draft.22/" in raw
            p.write_bytes(raw.replace(prefix + b"v1.0.0-draft.22/", prefix + tag.encode() + b"/"))
        current = {path: digest((root / path).read_bytes()) for path in schemas}
        if tag == "v1.0.0":
            changed = sorted(p for p in schemas if record["artifact_sha256"][p] != current[p])
            assert changed == schemas
            preserved = selfcheck(root)
            assert preserved.returncode != 0 and "Stale observed-traces.json artifact_sha256" in preserved.stderr, preserved.stderr
            print("With RC evidence preserved, final trace --self-check exit", preserved.returncode)
            print("Changed independently pinned schema files:", len(changed))
        for path in schemas:
            record["artifact_sha256"][path] = current[path]
        evidence_hash = repin(root, record)
        result = selfcheck(root)
        assert result.returncode == 0, result.stderr
        print(tag, "schema-consistent evidence:", evidence_hash, "/ trace --self-check PASS")
        if tag == "v1.0.0-rc1":
            rc_hash = evidence_hash
        else:
            assert evidence_hash != rc_hash
            print("With final evidence refreshed, raw RC/final live_traces_sha256 equality:", evidence_hash == rc_hash)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sl22-promotion-trace-") as tmp:
        root = Path(tmp) / "experiment"
        run(ROOT, "git", "clone", "--quiet", "--local", "--no-checkout", str(ROOT), str(root))
        run(root, "git", "checkout", "--quiet", "--detach", BASE)
        experiment(root)
