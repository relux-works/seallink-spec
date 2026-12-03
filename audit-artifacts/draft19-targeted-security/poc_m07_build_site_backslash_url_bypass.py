#!/usr/bin/env python3
"""PoC M-07 (MEDIUM): `tools/build_site.py` Backslash Protocol-Relative Link Sanitizer Bypass
(`/\\evil.example`, `\\/evil.example`, `\\\\evil.example`) + Missing `chainview.schema.json` Headers
(D19-FIX-19).

Proves:
  1. Negative control: `//evil.example` IS stripped to plain text (`render_inline` line 139-141).
  2. Positive control: `/\\evil.example`, `\\/evil.example`, and `\\\\evil.example` bypass
     `lower_norm.startswith("//")` and emit clickable `<a href="...">` links (which browsers
     normalize to protocol-relative `https://evil.example/`!).
  3. Static check: `_headers` generator in `tools/build_site.py:1680-1700` omits
     `/conformance/schemas/*` CORS & Cache-Control rules for `chainview.schema.json`.

Refs:
  - tools/build_site.py:135-145, 1680-1700

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_site as bs


def main() -> int:
    # Negative control: //evil.example and javascript:alert(1) are rejected to plain text
    html_neg1, _ = bs.markdown_to_html("[click](//evil.example/path)", {})
    html_neg2, _ = bs.markdown_to_html("[click](javascript:alert(1))", {})
    assert "<a " not in html_neg1 and "click" in html_neg1, html_neg1
    assert "<a " not in html_neg2 and "click" in html_neg2, html_neg2
    print(f"[NEG] //evil.example and javascript: properly stripped to plain text: {html_neg1.strip()!r}")

    # Positive control 1: Backslash variants bypass `lower_norm.startswith("//")` and emit clickable <a href=...>
    for variant in (r"/\evil.example/phish", r"\/evil.example/phish", r"\\evil.example/phish"):
        rendered, _ = bs.markdown_to_html(f"[click]({variant})", {})
        assert f'<a href="{variant}">click</a>' in rendered, f"Expected bypass for {variant}, got {rendered}"
    print(r"[POS-1] Backslash protocol-relative URLs (/\evil.example, \/evil.example, \\evil.example) BYPASSED D19-FIX-19 -> clickable <a href>!")

    # Positive control 2: _headers template omits /conformance/schemas/* CORS / Cache-Control rules
    src = (REPO_ROOT / "tools/build_site.py").read_text(encoding="utf-8")
    assert "/schemas/*" in src and "/conformance/schemas/*" not in src
    print("[POS-2] build_site.py _headers rules cover /schemas/* but OMIT /conformance/schemas/* (chainview.schema.json)")

    print("PASS: M-07 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
