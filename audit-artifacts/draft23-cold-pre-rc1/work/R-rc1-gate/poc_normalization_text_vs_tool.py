#!/usr/bin/env python3
"""PoC (slice R, draft.23): CONFORMANCE.md §4.1 item 4 ("Exact Release-Label Metadata Normalization", D23-FIX-17) is not
an exact description of tools/verify_rc1_gate.normalize_normative_file, which defines the attested normative_content_sha256.

(1) REAL FILE: CONFORMANCE.md:88 says RUNNERS.md line 1 `(v<bare>)` -> `(<RELEASE_TAG>)`, but the real line 1 is
    "# SealLink Conformance Vector Runner Contract (`v1.0.0-draft.23`)" (backticks). Literal rule: count 0 (the text's own
    "count == 1" requirement fails); text-output reading "(<RELEASE_TAG>)" gives a different file digest and therefore a
    different normative_content_sha256 than the tool; only "(`<RELEASE_TAG>`)" (tool behaviour, not in the text) matches.
(2) TEXT vs ITS OWN GOLDEN: :90 writes the schema rule as `"$id": "https://...` (one space after ':'), the mini-golden input
    at :93 is `{"$id":"https://...` (no space): the literal rule matches 0 times in the golden input.
(3) LATENT both-succeed divergences on legal inputs: conformance-schema string values carrying the release URL outside
    "$ref" (normalized by the tool's blanket replace at verify_rc1_gate.py:366-368, not by the text); a Markdown file whose
    header Version line uses two spaces plus an exact mid-line mention.
(4) CODE-ONLY rejections the text does not state (verify_rc1_gate.py:326-329, :350-351, :373-374): any further occurrence of
    the bare version or of a release URL; at v1.0.0 the bare string is "1.0.0", so e.g. a registry description mentioning
    "1.0.0" makes the final gate fail closed although the text's rule normalizes it.

Run from the repo root with the venv python. Final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402


def h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    clone = L.shared_clone()
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    tag = L.BASE_TAG
    raw = (clone / "vectors/RUNNERS.md").read_bytes()
    line1 = raw.split(b"\n", 1)[0].decode()
    tool = G.normalize_normative_file("vectors/RUNNERS.md", raw, tag)
    print(f"(1) RUNNERS.md line 1 = {line1!r}")
    res = {}
    for mode in ("literal", "text-output", "keep-backticks"):
        try:
            res[mode] = h(L.text_literal_normalize("vectors/RUNNERS.md", raw, tag, runners_mode=mode))
        except Exception as exc:  # noqa: BLE001
            res[mode] = f"ERROR: {exc}"
    res["tool"] = h(tool)
    for k, v in res.items():
        print(f"    {k:15s} {v}")
    # effect on normative_content_sha256 (text-output reading vs tool) for the whole 41-file corpus
    def content_sha(mode):
        pairs = []
        for rel in G.PINNED_NORMATIVE_FILES:
            b = (clone / rel).read_bytes()
            nb = L.text_literal_normalize(rel, b, tag, runners_mode=mode)
            pairs.append(f"{rel}:{h(nb)}\n")
        return h("".join(pairs).encode())
    tool_cs = G.compute_normative_content_sha256(clone, tag)
    txt_cs = content_sha("text-output")
    kb_cs = content_sha("keep-backticks")
    print(f"    normative_content_sha256: tool={tool_cs[:16]}… text-output-reading={txt_cs[:16]}… keep-backticks={kb_cs[:16]}…")
    c1 = res["literal"].startswith("ERROR") and res["text-output"] != res["tool"] and res["keep-backticks"] == res["tool"] and txt_cs != tool_cs and kb_cs == tool_cs
    # (2) golden vs literal schema rule
    golden_in = '{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n'
    lit_pat = '"$id": "https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"'
    c2 = golden_in.count(lit_pat) == 0
    print(f"(2) literal schema rule {lit_pat[:40]}… occurs {golden_in.count(lit_pat)}x in the §4.1 mini-golden input (tool output still == golden: "
          f"{G.normalize_normative_file('schemas/common.schema.json', golden_in.encode(), 'v0.0.0-example.1') == golden_in.replace('v0.0.0-example.1', '<RELEASE_TAG>').encode()})")
    # (3a) conformance schema with the release URL in a non-$ref string value
    cs = (clone / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8")
    doc = json.loads(cs)
    url = f"https://seallink.org/releases/{tag}/schemas/common.schema.json"
    cs2 = cs.replace('"title": ', f'"$comment": "{url}",\n  "title": ', 1)
    assert json.loads(cs2) and cs2 != cs
    t_out = L.text_literal_normalize("conformance/schemas/chainview.schema.json", cs2.encode(), tag)
    try:
        g_out = G.normalize_normative_file("conformance/schemas/chainview.schema.json", cs2.encode(), tag)
        g_h = h(g_out)
    except Exception as exc:  # noqa: BLE001
        g_h = f"ERROR {exc}"
    c3a = not g_h.startswith("ERROR") and g_h != h(t_out)
    print(f"(3a) chainview schema + \"$comment\": \"{url[:48]}…\": text={h(t_out)[:16]}… tool={g_h[:16]}… (both succeed, differ: {c3a})")
    # (3b) markdown: header with two spaces + exact mid-line mention
    md = f"# X\n\n- **Version:**  `{tag[1:]}`\n\nThe header reads - **Version:** `{tag[1:]}` in releases.\n".encode()
    try:
        g_md = h(G.normalize_normative_file("spec/SPEC-00-architecture.md", md, "v1.0.0-rc1".replace("v1.0.0-rc1", tag)))
    except Exception as exc:  # noqa: BLE001
        g_md = f"ERROR {exc}"
    try:
        t_md = h(L.text_literal_normalize("spec/SPEC-00-architecture.md", md, tag))
    except Exception as exc:  # noqa: BLE001
        t_md = f"ERROR {exc}"
    print(f"(3b) md with '- **Version:**  `x`' header + mid-line mention: text={t_md[:24]} tool={g_md[:24]}  (draft tag: tool rejects leftover bare)")
    fin = "v1.0.0"
    md2 = md.decode().replace(tag[1:], "1.0.0").encode()
    try:
        g_md2 = h(G.normalize_normative_file("spec/SPEC-00-architecture.md", md2, fin))
    except Exception as exc:  # noqa: BLE001
        g_md2 = f"ERROR {exc}"
    t_md2 = h(L.text_literal_normalize("spec/SPEC-00-architecture.md", md2, fin))
    c3b = not g_md2.startswith("ERROR") and g_md2 != t_md2
    print(f"(3b') same at v1.0.0: text={t_md2[:16]}… tool={g_md2[:16]}… (both succeed, differ: {c3b})")
    # (4) code-only rejection at v1.0.0: registry description mentioning "1.0.0"
    reg = (clone / "registry/actions.json").read_text(encoding="utf-8").replace(f'"version": "{tag[1:]}"', '"version": "1.0.0"', 1)
    reg2 = reg.replace('"version": "1.0.0",', '"version": "1.0.0",\n  "x_note": "frozen at 1.0.0",', 1)
    try:
        G.normalize_normative_file("registry/actions.json", reg2.encode(), fin)
        g4 = "accepted"
    except Exception as exc:  # noqa: BLE001
        g4 = f"ERROR {exc}"
    t4 = h(L.text_literal_normalize("registry/actions.json", reg2.encode(), fin))
    c4 = g4.startswith("ERROR")
    print(f"(4) registry at v1.0.0 with another '1.0.0' string: text normalizes ({t4[:16]}…), tool: {g4[:110]}")
    if c1 and c2 and (c3a or c3b) and c4:
        print("RESULT: CONFIRMED -- §4.1 text rule for RUNNERS.md line 1 matches 0 times on the real file (text-output reading yields a "
              "different normative_content_sha256); the schema rule literal misses its own golden; legal inputs exist where text and tool "
              "both succeed with different digests, and where only the tool rejects")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- c1={c1} c2={c2} c3a={c3a} c3b={c3b} c4={c4}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
