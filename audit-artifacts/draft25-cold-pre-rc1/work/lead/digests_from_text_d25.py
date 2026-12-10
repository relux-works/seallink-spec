#!/usr/bin/env python3
"""Clean-room computation of the 4 rc1 attestation digests strictly from the
draft.25 CONFORMANCE.md §4.1 text (no tools/ import, no tools/ reading).

Implements §4.1 literally:
  item 3: manifest = concat(f"{rel}:{sha256(content)}\n" for ASCII-sorted rel); digest = sha256(manifest)
  item 4: release-label normalization, count == 1 per rule, JSON validity re-check after substitution.

Usage: python digests_from_text_d25.py <repo_root> <tag>   (tag e.g. v1.0.0-draft.25)

Also self-checks both worked examples of §4.1 (mini-golden 34687cd6..., RUNNERS line-1 d9c2c214...)
and reports any residual occurrence of the release label after normalization ("un-normalized
metadata label", which §4 says must fail closed).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

H = lambda b: hashlib.sha256(b).hexdigest()


def parse_lists_from_conformance(text: str) -> tuple[list[str], list[str]]:
    sec = text.split("#### Exact Tree-Digest Framing", 1)[1]
    item1 = sec.split("1. **Exact Pinned 41-File Normative Corpus", 1)[1].split("2. **Exact Pinned 11-File", 1)[0]
    item1 = item1.split("*(Clean-room reader allowlist", 1)[0]
    item2 = sec.split("2. **Exact Pinned 11-File Vector Corpus", 1)[1].split("3. **Tree-Digest Framing", 1)[0]
    norm = re.findall(r"`([^`]+)`", item1.split("):", 1)[1])
    vec = re.findall(r"`([^`]+)`", item2.split("):", 1)[1])
    return norm, vec


def tree_digest(pairs: list[tuple[str, bytes]]) -> tuple[str, bytes]:
    pairs = sorted(pairs, key=lambda p: p[0].encode("utf-8"))
    manifest = b"".join(f"{rel}:{H(c)}\n".encode("utf-8") for rel, c in pairs)
    return H(manifest), manifest


def _replace_once(text: str, old: str, new: str, rel: str, what: str) -> str:
    n = text.count(old)
    if n != 1:
        raise SystemExit(f"NORMALIZATION FAIL {rel}: {what}: count={n} for {old!r}")
    return text.replace(old, new)


def normalize(rel: str, raw: bytes, tag: str) -> bytes:
    assert tag.startswith("v")
    bare = tag[1:]
    text = raw.decode("utf-8")  # strict
    md_old = f"- **Version:** `{bare}`"
    md_new = "- **Version:** `<RELEASE_VERSION>`"
    if rel == "vectors/RUNNERS.md":
        # "replace BOTH the line-1 heading tag (`v<bare>`) -> (`<RELEASE_TAG>`) (preserving the backticks
        #  at the end of line 1) AND the single header line"
        lines = text.split("\n")
        old1 = f"(`v{bare}`)"
        if not lines[0].endswith(old1) or lines[0].count(old1) != 1:
            raise SystemExit(f"NORMALIZATION FAIL {rel}: line 1 {lines[0]!r}")
        lines[0] = lines[0][: -len(old1)] + "(`<RELEASE_TAG>`)"
        text = "\n".join(lines)
        text = _replace_once(text, md_old, md_new, rel, "header line")
    elif rel.endswith(".md"):
        text = _replace_once(text, md_old, md_new, rel, "header line")
    elif rel.startswith("registry/"):
        text = _replace_once(text, f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"', rel, "version")
        json.loads(text)
    elif rel.startswith("schemas/"):
        old = f"https://seallink.org/releases/v{bare}/{rel}"
        new = f"https://seallink.org/releases/<RELEASE_TAG>/{rel}"
        text = _replace_once(text, old, new, rel, "$id URL segment")
        json.loads(text)
    elif rel.startswith("conformance/schemas/"):
        old = f"https://seallink.org/releases/v{bare}/{rel}"
        new = f"https://seallink.org/releases/<RELEASE_TAG>/{rel}"
        text = _replace_once(text, old, new, rel, "root $id")
        text = text.replace(f'"https://seallink.org/releases/v{bare}/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        json.loads(text)
    else:
        raise SystemExit(f"no normalization category for {rel}")
    if "\\" in text and "\\" not in raw.decode("utf-8"):
        raise SystemExit(f"stray backslash introduced in {rel}")
    return text.encode("utf-8")


def worked_examples() -> None:
    b_in = b'{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n'
    b_norm = normalize("schemas/common.schema.json", b_in, "v0.0.0-example.1")
    a_in = b"- **Version:** `0.0.0-example.1`\n"
    a_norm = normalize("SPEC-x.md", a_in, "v0.0.0-example.1")
    assert H(b_norm) == "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0", H(b_norm)
    assert H(a_norm) == "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f", H(a_norm)
    d, manifest = tree_digest([("a.md", a_norm), ("b.json", b_norm)])
    assert d == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a", d
    r_in = b"# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n"
    r_norm = normalize("vectors/RUNNERS.md", r_in, "v0.0.0-example.1")
    assert r_norm == b"# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n- **Version:** `<RELEASE_VERSION>`\n"
    assert H(r_norm) == "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2", H(r_norm)
    print(f"worked examples OK: mini-golden -> {d}; RUNNERS line-1 -> {H(r_norm)}")


def main() -> int:
    root = Path(sys.argv[1]).resolve()
    tag = sys.argv[2]
    bare = tag[1:]
    worked_examples()
    conf = (root / "CONFORMANCE.md").read_text("utf-8")
    norm, vec = parse_lists_from_conformance(conf)
    print(f"§4.1 lists parsed: {len(norm)} normative, {len(vec)} vector files; "
          f"sorted={norm == sorted(norm, key=str.encode)}/{vec == sorted(vec, key=str.encode)}")
    assert len(norm) == 41 and len(set(norm)) == 41 and len(vec) == 11
    raw = {r: (root / r).read_bytes() for r in norm}
    ntree, _ = tree_digest(list(raw.items()))
    normed = {r: normalize(r, b, tag) for r, b in raw.items()}
    residual = {r: b.decode().count(bare) for r, b in normed.items() if bare in b.decode()}
    ncontent, _ = tree_digest(list(normed.items()))
    vraw = {r: (root / r).read_bytes() for r in vec}
    vtree, _ = tree_digest(list(vraw.items()))
    live = H((root / "conformance/traces-regtest/observed-traces.json").read_bytes())
    sums = (root / "conformance/traces-regtest/SHA256SUMS").read_text()
    sums_map = {l.split()[1].lstrip("*"): l.split()[0] for l in sums.splitlines() if l.strip()}
    print(f"normative_tree_sha256    = {ntree}")
    print(f"normative_content_sha256 = {ncontent}   (tag={tag})")
    print(f"vectors_tree_sha256      = {vtree}")
    print(f"live_traces_sha256       = {live}   (SHA256SUMS lists: {sums_map.get('observed-traces.json')})")
    print(f"residual '{bare}' occurrences after normalization: {residual if residual else 0}")
    for r in vec:
        print(f"  vector_suite_sha256 {r} = {H(vraw[r])}")
    assert sums_map.get("observed-traces.json") == live
    out = {"normative_tree_sha256": ntree, "normative_content_sha256": ncontent, "vectors_tree_sha256": vtree,
           "live_traces_sha256": live, "vector_suite_sha256": {r: H(vraw[r]) for r in vec}, "tag": tag,
           "residual_label_occurrences": residual}
    Path(__file__).with_name(f"digests_from_text_{tag}.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
