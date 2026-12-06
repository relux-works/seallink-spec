#!/usr/bin/env python3
"""Clean-room computation of the 4 rc1 attestation digests strictly from CONFORMANCE.md §4.1 text.

Does NOT import or read tools/. Implements the framing literally:
  manifest = concat(f"{rel}:{sha256(content)}\n" for rel in ASCII-sorted rels); digest = sha256(manifest)
and the release-label normalization rules of §4.1 item 4 (count == 1 per rule, JSON validity re-check).

Usage: python digests_from_text.py <repo_root> <tag>      (tag e.g. v1.0.0-draft.23)
Also self-checks the §4.1 worked mini-golden (34687cd6...).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

H = lambda b: hashlib.sha256(b).hexdigest()
import os
RUNNERS_MODE = os.environ.get("RUNNERS_MODE", "literal")

# --- §4.1 item 1, copied from the CONFORMANCE.md text (parsed live below and cross-checked) ---
def parse_lists_from_conformance(text: str) -> tuple[list[str], list[str]]:
    sec = text.split("#### Exact Tree-Digest Framing", 1)[1]
    item1 = sec.split("1. **Exact Pinned 41-File Normative Corpus", 1)[1].split("2. **Exact Pinned 9-File", 1)[0]
    item1 = item1.split("*(Clean-room reader allowlist", 1)[0]
    item2 = sec.split("2. **Exact Pinned 9-File Vector Corpus", 1)[1].split("3. **Tree-Digest Framing", 1)[0]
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
        lines = text.split("\n")
        mode = RUNNERS_MODE
        if mode == "literal":  # §4.1 text read byte-literally: `(v<bare>)` -> `(<RELEASE_TAG>)`
            if not lines[0].endswith(f"(v{bare})"):
                raise SystemExit(f"NORMALIZATION FAIL {rel}: line 1 does not end with (v{bare}): {lines[0]!r}")
            lines[0] = lines[0][: -len(f"(v{bare})")] + "(<RELEASE_TAG>)"
        elif mode == "keep-backticks":  # replace only the tag inside "(`...`)"
            assert lines[0].endswith(f"(`v{bare}`)"), lines[0]
            lines[0] = lines[0][: -len(f"(`v{bare}`)")] + "(`<RELEASE_TAG>`)"
        elif mode == "drop-backticks":  # treat the code span as the token: "(`v<bare>`)" -> "(<RELEASE_TAG>)"
            assert lines[0].endswith(f"(`v{bare}`)"), lines[0]
            lines[0] = lines[0][: -len(f"(`v{bare}`)")] + "(<RELEASE_TAG>)"
        else:
            raise SystemExit(mode)
        text = "\n".join(lines)
        text = _replace_once(text, md_old, md_new, rel, "header line")
    elif rel.endswith(".md"):
        text = _replace_once(text, md_old, md_new, rel, "header line")
    elif rel.startswith("registry/"):
        text = _replace_once(text, f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"', rel, "version")
        json.loads(text)
    elif rel.startswith("schemas/"):
        old = f'"$id": "https://seallink.org/releases/v{bare}/{rel}"'
        new = f'"$id": "https://seallink.org/releases/<RELEASE_TAG>/{rel}"'
        text = _replace_once(text, old, new, rel, "$id")
        json.loads(text)
    elif rel.startswith("conformance/schemas/"):
        old = f'"$id": "https://seallink.org/releases/v{bare}/{rel}"'
        new = f'"$id": "https://seallink.org/releases/<RELEASE_TAG>/{rel}"'
        text = _replace_once(text, old, new, rel, "$id")
        # every "$ref": "https://seallink.org/releases/v<bare>/..." segment
        text = text.replace(f'"$ref": "https://seallink.org/releases/v{bare}/', '"$ref": "https://seallink.org/releases/<RELEASE_TAG>/')
        json.loads(text)
    else:
        raise SystemExit(f"no normalization category for {rel}")
    if "\\" in text and "\\" not in raw.decode("utf-8"):
        raise SystemExit(f"stray backslash introduced in {rel}")
    return text.encode("utf-8")


def mini_golden() -> None:
    tag = "v0.0.0-example.1"
    b_in = b'{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n'
    b_norm = b_in.replace(b"/releases/v0.0.0-example.1/", b"/releases/<RELEASE_TAG>/")
    a_in = b"- **Version:** `0.0.0-example.1`\n"
    a_norm = a_in.replace(b"`0.0.0-example.1`", b"`<RELEASE_VERSION>`")
    assert H(b_norm) == "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0", H(b_norm)
    assert H(a_norm) == "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f", H(a_norm)
    d, manifest = tree_digest([("a.md", a_norm), ("b.json", b_norm)])
    assert manifest == (b"a.md:0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f\n"
                        b"b.json:667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0\n")
    assert d == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a", d
    assert b"\\" not in b_norm and b"\\" not in a_norm
    print(f"mini-golden OK: 667bcef1.. 0895f8d5.. -> {d}")


def main() -> int:
    root = Path(sys.argv[1]).resolve()
    tag = sys.argv[2]
    mini_golden()
    conf = (root / "CONFORMANCE.md").read_text("utf-8")
    norm, vec = parse_lists_from_conformance(conf)
    print(f"§4.1 lists parsed: {len(norm)} normative, {len(vec)} vector files; sorted={norm == sorted(norm, key=str.encode)}/{vec == sorted(vec, key=str.encode)}")
    assert len(norm) == 41 and len(set(norm)) == 41 and len(vec) == 9
    raw = {r: (root / r).read_bytes() for r in norm}
    ntree, _ = tree_digest(list(raw.items()))
    ncontent, _ = tree_digest([(r, normalize(r, b, tag)) for r, b in raw.items()])
    vraw = {r: (root / r).read_bytes() for r in vec}
    vtree, _ = tree_digest(list(vraw.items()))
    live = H((root / "conformance/traces-regtest/observed-traces.json").read_bytes())
    sums = (root / "conformance/traces-regtest/SHA256SUMS").read_text()
    sums_map = {l.split()[1].lstrip("*"): l.split()[0] for l in sums.splitlines() if l.strip()}
    print(f"normative_tree_sha256    = {ntree}")
    print(f"normative_content_sha256 = {ncontent}   (tag={tag})")
    print(f"vectors_tree_sha256      = {vtree}")
    print(f"live_traces_sha256       = {live}   (SHA256SUMS lists: {sums_map.get('observed-traces.json')})")
    for r in vec:
        print(f"  vector_suite_sha256 {r} = {H(vraw[r])}")
    assert sums_map.get("observed-traces.json") == live
    json.dump({"normative_tree_sha256": ntree, "normative_content_sha256": ncontent, "vectors_tree_sha256": vtree,
               "live_traces_sha256": live, "vector_suite_sha256": {r: H(vraw[r]) for r in vec}, "tag": tag},
              sys.stdout if False else open(Path(__file__).with_name(f"digests_from_text_{tag}_{RUNNERS_MODE}.json"), "w"), indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
