#!/usr/bin/env python3
"""PoC R-07: rc1-gate documentation drift and gaps in the normative corpus and claims (text checks on the audited commit).
 (a) OPEN-QUESTIONS.md:21 (one of the 41 normative files) still lists the draft.21 corpus: only
     `conformance/schemas/chainview.schema.json`, no independent-verification.schema.json, and the gate checks without
     normative_content_sha256. CONFORMANCE.md:64/66 have the 41-file corpus and the dual digests.
 (b) SPEC-00:121 says any change to the normative tree "invalidates normative_tree_sha256 ... and MUST cut a new release
     candidate". The D22-FIX-14 promotion (CONFORMANCE.md:70) changes normative_tree_sha256 by design.
 (c) CHANGELOG D22-FIX-14 claims a "10-field" signing spec, but CONFORMANCE.md §4.1 and the tool use 11 fields.
 (d) None of the 41 normative files defines HOW normative_tree_sha256 / normative_content_sha256 / vectors_tree_sha256
     are computed (path set ordering, the `<rel>:<sha256>\\n` serialization, placeholder strings). Implementers must sign
     these values (CONFORMANCE.md:74) and RUNNERS.md:403 requires vectors_tree_sha256 to "match identically across Python,
     Go, and Rust". The algorithm exists only in tools/verify_rc1_gate.py, which clean-room implementers may not read.
 (e) Called without --skip-if-draft, the tool reports a draft tag as "Non-draft tag v1.0.0-draft.22 requires ...".
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402


def show(rel: str, ln: int, needle: str, width: int = 150) -> str:
    t = (L.REPO / rel).read_text(encoding="utf-8").split("\n")[ln - 1]
    i = t.find(needle)
    return f"{rel}:{ln}: …{t[max(0, i - 40):i + width]}…" if i >= 0 else f"{rel}:{ln}: <needle not found>"


def main() -> int:
    R = L.REPO
    head = subprocess.run(["git", "-C", str(R), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    checks = {}
    oq = (R / "OPEN-QUESTIONS.md").read_text(encoding="utf-8").split("\n")[20]
    checks["a"] = ("conformance/schemas/chainview.schema.json" in oq and "independent-verification.schema.json" not in oq
                   and "normative_content_sha256" not in oq and "41" not in oq)
    print(show("OPEN-QUESTIONS.md", 21, "clean-room reader corpus", 230))
    s00 = (R / "spec/SPEC-00-architecture.md").read_text(encoding="utf-8").split("\n")[120]
    checks["b"] = "invalidates `normative_tree_sha256` / `vectors_tree_sha256` and MUST cut a new release candidate" in s00 and "normative_content_sha256" not in s00
    print(show("spec/SPEC-00-architecture.md", 121, "any normative change", 200))
    print(show("CONFORMANCE.md", 70, "causing raw", 120))
    ch = (R / "CHANGELOG.md").read_text(encoding="utf-8").split("\n")[28]
    cf = (R / "CONFORMANCE.md").read_text(encoding="utf-8").split("\n")[73]
    checks["c"] = "10-field OpenSSH signing spec" in ch and "all **11** fields" in cf
    print(show("CHANGELOG.md", 29, "10-field", 80))
    print(show("CONFORMANCE.md", 74, "all **11** fields", 60))
    files = subprocess.run(["git", "-C", str(R), "ls-files"], capture_output=True, text=True).stdout.split()
    corpus = [f for f in files if f.split("/")[0] in ("spec", "schemas", "registry") or f in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md")
              or re.fullmatch(r"profiles/PROFILE-[^/]+\.md", f) or re.fullmatch(r"conformance/schemas/[^/]+\.schema\.json", f)]
    algo_hits = []
    for f in corpus:
        t = (R / f).read_text(encoding="utf-8")
        if re.search(r"(<rel>|<path>|relpath|rel_path)\s*:\s*<?(sha|hex)", t, re.I) or "RELEASE_VERSION" in t or "RELEASE_TAG" in t:
            algo_hits.append(f)
    tool = (R / "tools/verify_rc1_gate.py").read_text(encoding="utf-8")
    checks["d"] = len(corpus) == 41 and not algo_hits and 'pairs.append(f"{rel}:{_sha256_bytes' in tool and "<RELEASE_VERSION>" in tool
    print(f"41-file corpus files defining the digest serialization/placeholders: {algo_hits or 'none'}; "
          f"tool defines it at verify_rc1_gate.py:173/269/389 and placeholders at :199/:211/:231/:248/:251")
    print(show("vectors/RUNNERS.md", 403, "exact `vectors_tree_sha256`", 140))
    p = subprocess.run([L.PY, "-I", str(R / "tools/verify_rc1_gate.py"), "--tag", "v1.0.0-draft.22", "--ndjson", "/dev/null", "--root", "/nonexistent-root"],
                       capture_output=True, text=True)
    checks["e"] = "Non-draft tag v1.0.0-draft.22" in (p.stdout + p.stderr)
    print(f"tool message for a draft tag without --skip-if-draft: {(p.stdout + p.stderr).strip()[:120]}")
    print(f"audited HEAD {head}; checks: {checks}")
    if all(checks.values()):
        print("RESULT: CONFIRMED -- OQ:21 stale 40-file corpus, SPEC-00:121 contradicts label-only promotion, CHANGELOG '10-field' vs 11, "
              "digest algorithms absent from the 41-file corpus, draft tag called 'Non-draft' in the tool message")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- {checks}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
