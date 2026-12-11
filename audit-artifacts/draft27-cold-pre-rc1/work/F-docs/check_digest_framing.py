#!/usr/bin/env python3
"""Slice F / claim 2 (implementability): compute normative_tree_sha256, normative_content_sha256 and
vectors_tree_sha256 for the tag v1.0.0-draft.27 *purely from the CONFORMANCE.md §4.1 prose* (independent string
operations, no regex borrowed from tools/), then compare with the reference gate (auditor-only cross-check).

Usage: python3 -I check_digest_framing.py [REPO_ROOT]
RESULT: REFUTED  -> the prose rules are sufficient to reproduce the reference digests byte-for-byte
RESULT: CONFIRMED -> prose-derived digests differ from the reference (prose ambiguity/defect)
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
TAG = "v1.0.0-draft.27"
BARE = TAG[1:]
H = lambda b: hashlib.sha256(b).hexdigest()
conf = (ROOT / "CONFORMANCE.md").read_text("utf-8").splitlines()
i1 = next(i for i, l in enumerate(conf) if l.startswith("1. **Exact Pinned 41-File Normative Corpus"))
i2 = next(i for i, l in enumerate(conf) if l.startswith("2. **Exact Pinned 11-File Vector Corpus"))
NORM = re.findall(r"`([^`]+)`", conf[i1 + 1])
VEC = re.findall(r"`([^`]+)`", conf[i2 + 1])
assert len(NORM) == 41 and len(VEC) == 11


def frame(pairs):
    return H("".join(f"{rel}:{H(b)}\n" for rel, b in sorted(pairs)).encode("utf-8"))


def norm(rel, raw):
    t = raw.decode("utf-8")
    if rel.endswith(".md"):
        old = f"- **Version:** `{BARE}`"
        lines = t.split("\n")
        hits = [k for k, l in enumerate(lines) if l == old]
        assert len(hits) == 1, (rel, hits)
        lines[hits[0]] = "- **Version:** `<RELEASE_VERSION>`"
        if rel == "vectors/RUNNERS.md":
            assert lines[0].endswith(f"(`{TAG}`)")
            lines[0] = lines[0][: -len(f"(`{TAG}`)")] + "(`<RELEASE_TAG>`)"
        return "\n".join(lines).encode("utf-8")
    if rel.startswith("registry/"):
        old = f'"version": "{BARE}"'
        assert t.count(old) == 1, rel
        out = t.replace(old, '"version": "<RELEASE_VERSION>"')
        assert json.loads(out)["version"] == "<RELEASE_VERSION>"
        return out.encode("utf-8")
    if rel.startswith("schemas/") or rel.startswith("conformance/schemas/"):
        old_id = f'"$id": "https://seallink.org/releases/{TAG}/{rel}"'
        assert t.count(old_id) == 1, rel
        out = t.replace(old_id, f'"$id": "https://seallink.org/releases/<RELEASE_TAG>/{rel}"')
        if rel.startswith("conformance/schemas/"):
            pre = f'"https://seallink.org/releases/{TAG}/schemas/'
            n = out.count(pre)
            assert n >= 1
            out = out.replace(pre, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
            print(f"  [prose] {rel}: replaced {n} $ref prefixes")
        assert json.loads(out)["$id"].startswith("https://seallink.org/releases/<RELEASE_TAG>/")
        assert "https://seallink.org/releases/v" not in out
        return out.encode("utf-8")
    raise AssertionError(rel)


raw = {rel: (ROOT / rel).read_bytes() for rel in NORM}
tree = frame(raw.items())
content = frame((rel, norm(rel, b)) for rel, b in raw.items())
vec = frame((f"vectors/{v}" if not v.startswith("vectors/") else v, (ROOT / (v if v.startswith("vectors/") else f"vectors/{v}")).read_bytes()) for v in VEC)
print(f"[prose] normative_tree_sha256    = {tree}")
print(f"[prose] normative_content_sha256 = {content}")
print(f"[prose] vectors_tree_sha256      = {vec}")

sys.path.insert(0, str(ROOT / "tools"))
import verify_rc1_gate as g  # noqa: E402
r_tree = g.compute_normative_tree_sha256(ROOT)
r_content, _ = g.compute_normative_content_digests(ROOT, TAG)
r_vec = g.compute_vectors_digests(ROOT)[0]
print(f"[ref]   normative_tree_sha256    = {r_tree}")
print(f"[ref]   normative_content_sha256 = {r_content}")
print(f"[ref]   vectors_tree_sha256      = {r_vec}")
ok = tree == r_tree and content == r_content and (r_vec is None or vec == r_vec)
print("RESULT: REFUTED" if ok else "RESULT: CONFIRMED")
