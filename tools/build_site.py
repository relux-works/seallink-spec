#!/usr/bin/env python3
"""
Deterministic static site & HTML specification publisher for https://seallink.org.

Zero external dependencies (Python 3.9+ stdlib). Generates a Cloudflare Pages
ready directory (`site/` by default) containing:
  - Clean technical landing page (`/index.html`)
  - Rendered HTML pages for SPEC-00..07, PROFILE-*, CONFORMANCE, OPEN-QUESTIONS,
    SLIP-TEMPLATE, CHANGELOG and all implementation guides
  - Single-page print-ready HTML edition (`/releases/<tag>/seallink-spec-<tag>.html`)
    for direct browser viewing and clean Print-to-PDF export
  - Exact single-file Markdown bundle + SHA-256 (`/releases/<tag>/seallink-spec-<tag>.md{,.sha256}`)
  - Exact live `$id` endpoints for all 22 Draft 2020-12 JSON Schemas (`20` in `schemas/` + `2` in `conformance/schemas/`):
      /releases/<tag>/schemas/<name>.schema.json (plus /schemas/<name>.schema.json)
  - All registries and executable vector suites under /releases/<tag>/{registry,vectors}/
    (vector suites exceeding Cloudflare Pages' 25 MiB per-file limit are linked and
    302-redirected to their immutable tagged GitHub raw URLs)
  - Optional SealLink Channel 2 /.well-known/ assets copied verbatim from well-known/ if present
  - Explicit `/404.html` (disables Cloudflare Pages SPA fallback so missing schema/artifact paths return HTTP 404)
  - Cloudflare Pages `_headers` (CORS, application/schema+json, immutable caching) and `_redirects`
"""

from __future__ import annotations

import argparse
import hashlib
import html
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CF_PAGES_HARD_MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB hard Cloudflare Pages per-file limit
CF_PAGES_SAFE_MAX_FILE_BYTES = 24 * 1024 * 1024  # 24 MiB threshold for externalizing large vectors
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/relux-works/seallink-spec"
NORMATIVE_REGISTRIES: tuple[str, ...] = (
    "actions.json",
    "artifact-schemes.json",
    "constraints.json",
    "crypto-algorithms.json",
    "key-roles.json",
    "locator-schemes.json",
    "modules.json",
    "object-types.json",
    "opreturn-actions.json",
    "refusal-codes.json",
    "service-types.json",
)


def _load_build_bundle(root: Path) -> Any:
    """Load trusted build_bundle.py from build_site.py's own directory FIRST (D19-FIX-19 / R181 H-15 tag isolation).

    When deploy-site.yml stages both `build_site.py` and `build_bundle.py` from `refs/seallink/trusted-main` into
    `${RUNNER_TEMP}`, this NEVER executes `tools/build_bundle.py` from the untrusted checked-out tag.
    """
    sibling_path = Path(__file__).resolve().parent / "build_bundle.py"
    mod_path = sibling_path if sibling_path.is_file() else (root / "tools" / "build_bundle.py")
    spec = importlib.util.spec_from_file_location("seallink_build_bundle", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load build_bundle.py from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================================================================
# Minimal, strict Markdown -> HTML renderer tailored to SealLink spec GFM
# ============================================================================

def _slugify(text: str) -> str:
    clean = re.sub(r"`([^`]+)`", r"\1", text)
    clean = re.sub(r"<[^>]+>", "", clean)
    s = clean.strip().lower()
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r"\s+", "-", s)
    return s


def _render_inline(text: str, rel_link_map: dict[str, str]) -> str:
    # Protect inline code spans AND rendered links with collision-free sentinels so:
    #   1. Markdown links [label](href) are parsed BEFORE single-pass HTML escaping (zero &amp;amp; double-escaping);
    #   2. Bold/italic emphasis (*...*) NEVER corrupts <a href="..."> attributes (D18-B13);
    #   3. Backticks inside link labels ([`SPEC-00`](...)) render cleanly while code spans stay literal.
    sentinel = "\x01SLTOK"
    while sentinel in text:
        sentinel += "_"
    code_spans: list[str] = []
    link_spans: list[str] = []

    def _code_sub(m: re.Match[str]) -> str:
        raw_code = m.group(2)
        # CommonMark §6.1: strip exactly one leading & one trailing space if both present and content is not all spaces.
        if len(raw_code) >= 2 and raw_code[0] == " " and raw_code[-1] == " " and raw_code.strip(" ") != "":
            raw_code = raw_code[1:-1]
        code_txt = html.escape(raw_code)
        cls = ' class="rule-id"' if re.match(r"^SL-[A-Z]+-\d{3}$", raw_code) else ""
        idx = len(code_spans)
        code_spans.append(f"<code{cls}>{code_txt}</code>")
        return f"{sentinel}C{idx}\x02"

    # CommonMark §6.1 multi-backtick code spans (e.g. `` - **Version:** `<bare>` ``) parsed cleanly alongside single-backtick spans.
    protected = re.sub(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)", _code_sub, text)

    def _escape_and_emph(raw_seg: str) -> str:
        esc = html.escape(raw_seg).replace("&lt;br&gt;", "<br>")
        esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
        esc = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", esc)
        return esc

    # Parse Markdown links [label](href) BEFORE HTML escaping/emphasis and guard with sentinel!
    def _link_sub(m: re.Match[str]) -> str:
        raw_lbl = m.group(1)
        href = m.group(2).strip()
        if sentinel in href:
            return m.group(0)
        lbl = _escape_and_emph(raw_lbl)
        base, frag = (href.split("#", 1) + [""])[:2]
        mapped_base = rel_link_map.get(base)
        if mapped_base is None and base:
            norm = base
            while norm.startswith("../"):
                norm = norm[3:]
            if norm.startswith("./"):
                norm = norm[2:]
            mapped_base = rel_link_map.get(norm)
        if mapped_base is not None:
            mapped = f"{mapped_base}#{frag}" if frag and "#" not in mapped_base else mapped_base
        else:
            mapped = href
        mapped = mapped.strip()
        lower_norm = re.sub(r"[\x00-\x20]+", "", mapped).lower()
        # D20-DEC-10 (R19-9 M-09, R19-10 M-07): Normalize backslashes before protocol-relative // & scheme checks
        # (blocks /\evil.example, \/evil.example, \\evil.example open-redirect bypasses in browsers!)
        lower_slash = lower_norm.replace("\\", "/")
        safe_href = html.escape(mapped, quote=True)
        if lower_norm.startswith("http://") or lower_norm.startswith("https://"):
            rendered = f'<a href="{safe_href}" target="_blank" rel="noopener">{lbl}</a>'
        elif lower_slash.startswith("//"):
            # D19-FIX-19 / D20-DEC-10: Reject protocol-relative links (including backslash variants /\ \/ \\)
            rendered = lbl
        else:
            # Reject any explicit URI scheme (e.g. javascript:, data:, vbscript:) before first / \ ? #
            head = re.split(r"[/?#\\]", lower_norm, maxsplit=1)[0]
            rendered = lbl if ":" in head else f'<a href="{safe_href}">{lbl}</a>'
        idx = len(link_spans)
        link_spans.append(rendered)
        return f"{sentinel}L{idx}\x02"

    with_links = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _link_sub, protected)
    chunk = _escape_and_emph(with_links)

    for idx, rendered_link in enumerate(link_spans):
        chunk = chunk.replace(f"{sentinel}L{idx}\x02", rendered_link)
    for idx, rendered_code in enumerate(code_spans):
        chunk = chunk.replace(f"{sentinel}C{idx}\x02", rendered_code)
    return chunk


def markdown_to_html(md_text: str, rel_link_map: dict[str, str]) -> tuple[str, list[tuple[int, str, str]]]:
    """Convert GFM Markdown (headings, tables, lists, blockquotes, fenced code) to semantic HTML."""
    lines = md_text.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    seen_ids: dict[str, int] = {}
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Blank line
        if not stripped:
            i += 1
            continue

        # Horizontal rule
        if re.match(r"^-{3,}$", stripped):
            out.append("<hr>")
            i += 1
            continue

        # Fenced code block
        fm = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if fm:
            marker = fm.group(1)
            lang = fm.group(2).strip()
            indent = len(line) - len(line.lstrip(" "))
            code_lines: list[str] = []
            i += 1
            while i < n:
                cs = lines[i].lstrip()
                if cs.startswith(marker[0] * len(marker)) and cs.strip(marker[0]).strip() == "":
                    i += 1
                    break
                spaces = len(lines[i]) - len(lines[i].lstrip(" "))
                code_lines.append(lines[i][min(indent, spaces):] + "\n")
                i += 1
            lang_cls = f' class="language-{html.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{lang_cls}>{html.escape(''.join(code_lines))}</code></pre>")
            continue

        # Heading (support trailing {#custom-anchor} without leaking it into visible text; deduplicate IDs)
        hm = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hm:
            lvl = len(hm.group(1))
            raw_title = hm.group(2).strip()
            custom_m = re.search(r"\s*\{#([A-Za-z0-9_-]+)\}\s*$", raw_title)
            if custom_m:
                base_hid = custom_m.group(1)
                display_title = raw_title[: custom_m.start()].rstrip()
            else:
                display_title = raw_title
                base_hid = _slugify(display_title) or "section"
            cnt = seen_ids.get(base_hid, 0) + 1
            seen_ids[base_hid] = cnt
            hid = base_hid if cnt == 1 else f"{base_hid}-{cnt}"
            if 2 <= lvl <= 3:
                toc.append((lvl, re.sub(r"`([^`]+)`", r"\1", display_title), hid))
            out.append(f'<h{lvl} id="{hid}">{_render_inline(display_title, rel_link_map)}</h{lvl}>')
            i += 1
            continue

        # Blockquote
        if stripped.startswith(">"):
            q_lines: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(lines[i].strip()[1:].lstrip())
                i += 1
            q_html = _render_inline(" ".join(q_lines), rel_link_map)
            out.append(f"<blockquote><p>{q_html}</p></blockquote>")
            continue

        # Pipe Table
        if "|" in line and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1]):
            def split_row(r: str) -> list[str]:
                r = r.strip()
                if r.startswith("|"):
                    r = r[1:]
                if r.endswith("|"):
                    r = r[:-1]
                # Split on unescaped pipes
                cells = re.split(r"(?<!\\)\|", r)
                return [c.strip().replace("\\|", "|") for c in cells]

            headers = split_row(line)
            i += 2  # skip separator row
            rows: list[list[str]] = []
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append(split_row(lines[i]))
                i += 1
            tbl = ['<div class="table-wrap"><table><thead><tr>']
            for h in headers:
                tbl.append(f"<th>{_render_inline(h, rel_link_map)}</th>")
            tbl.append("</tr></thead><tbody>")
            for row in rows:
                tbl.append("<tr>")
                for c in row:
                    tbl.append(f"<td>{_render_inline(c, rel_link_map)}</td>")
                tbl.append("</tr>")
            tbl.append("</tbody></table></div>")
            out.append("".join(tbl))
            continue

        # Unordered or Ordered list (supporting 1-level nested sub-bullets)
        if re.match(r"^\s*([-*]|\d+\.)\s+", line):
            is_ordered = bool(re.match(r"^\s*\d+\.\s+", line))
            tag = "ol" if is_ordered else "ul"
            items: list[str] = []
            while i < n and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                item_line = lines[i]
                indent = len(item_line) - len(item_line.lstrip(" "))
                text_part = re.sub(r"^\s*([-*]|\d+\.)\s+", "", item_line)
                sub_items: list[str] = []
                i += 1
                while i < n and lines[i].strip():
                    next_indent = len(lines[i]) - len(lines[i].lstrip(" "))
                    if next_indent > indent and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                        sub_txt = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i])
                        sub_items.append(f"<li>{_render_inline(sub_txt, rel_link_map)}</li>")
                        i += 1
                    elif next_indent > indent and not re.match(r"^\s*(#{1,6}\s|```|~~~|\|)", lines[i]):
                        text_part += " " + lines[i].strip()
                        i += 1
                    else:
                        break
                li_html = _render_inline(text_part, rel_link_map)
                if sub_items:
                    li_html += "<ul>" + "".join(sub_items) + "</ul>"
                items.append(f"<li>{li_html}</li>")
            out.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue

        # Paragraph
        para_lines: list[str] = []
        while i < n and lines[i].strip():
            cur = lines[i]
            if re.match(r"^(#{1,6}\s|```|~~~|>\s?|-{3,}$|\s*([-*]|\d+\.)\s)", cur.strip()):
                break
            if "|" in cur and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1]):
                break
            para_lines.append(cur.strip())
            i += 1
        out.append(f"<p>{_render_inline(' '.join(para_lines), rel_link_map)}</p>")

    return "\n".join(out), toc


# ============================================================================
# Shared CSS & HTML Shell
# ============================================================================

STYLE_CSS = """\
:root {
  --bg: #ffffff;
  --bg-alt: #f7f8fa;
  --fg: #14181f;
  --fg-muted: #525d6d;
  --border: #e2e6ec;
  --accent: #0f52ba;
  --accent-soft: #eef4fc;
  --code-bg: #f3f5f8;
  --rule-bg: #eef4fc;
  --rule-fg: #0c3d8a;
  --ok-bg: #eaf7ef;
  --ok-fg: #136f3a;
  --warn-bg: #fef6e4;
  --warn-fg: #8a5200;
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --bg-alt: #161b22;
    --fg: #e6edf3;
    --fg-muted: #8b949e;
    --border: #2a313c;
    --accent: #58a6ff;
    --accent-soft: #162436;
    --code-bg: #1c2128;
    --rule-bg: #162436;
    --rule-fg: #79c0ff;
    --ok-bg: #122b1d;
    --ok-fg: #56d364;
    --warn-bg: #2e2108;
    --warn-fg: #f0b44c;
  }
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-sans);
  font-size: 16px;
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--bg);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(8px);
}
.topbar-inner {
  max-width: 1120px;
  margin: 0 auto;
  padding: 12px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 1.05rem;
  color: var(--fg);
  letter-spacing: -0.01em;
}
.brand:hover { text-decoration: none; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
  font-family: var(--font-mono);
  background: var(--accent-soft);
  color: var(--accent);
}
.badge-ok {
  background: var(--ok-bg);
  color: var(--ok-fg);
}
.badge-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
}
.draft-banner {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--border);
  border-left: 4px solid var(--warn-fg);
  border-radius: 8px;
  padding: 12px 16px;
  margin: 0 0 24px;
  font-size: 0.92rem;
}
.adr-banner {
  background: var(--accent-soft);
  color: var(--fg);
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: 8px;
  padding: 12px 16px;
  margin: 0 0 24px;
  font-size: 0.92rem;
}
.adr-pager {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 36px;
  padding-top: 20px;
  border-top: 1px solid var(--border);
  font-size: 0.9rem;
}
.adr-pager a { font-weight: 600; }
.nav {
  display: flex;
  gap: 18px;
  font-size: 0.92rem;
  flex-wrap: wrap;
}
.nav a { color: var(--fg-muted); font-weight: 500; }
.nav a:hover { color: var(--fg); text-decoration: none; }
.container {
  max-width: 1120px;
  margin: 0 auto;
  padding: 36px 24px 72px;
}
.doc-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 240px;
  gap: 40px;
  align-items: start;
}
@media (max-width: 960px) {
  .doc-layout { grid-template-columns: minmax(0, 1fr); }
  .toc-sidebar { display: none; }
}
.toc-sidebar {
  position: sticky;
  top: 72px;
  font-size: 0.84rem;
  border-left: 1px solid var(--border);
  padding-left: 16px;
  max-height: calc(100vh - 96px);
  overflow-y: auto;
}
.toc-title {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--fg-muted);
  margin-bottom: 10px;
}
.toc-sidebar ul { list-style: none; margin: 0; padding: 0; }
.toc-sidebar li { margin: 5px 0; }
.toc-sidebar li.lvl-3 { padding-left: 12px; font-size: 0.8rem; }
.toc-sidebar a { color: var(--fg-muted); }
.toc-sidebar a:hover { color: var(--accent); }
.hero {
  padding: 20px 0 32px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 36px;
}
.hero h1 {
  font-size: clamp(1.9rem, 3.6vw, 2.75rem);
  line-height: 1.15;
  letter-spacing: -0.025em;
  margin: 10px 0 16px;
}
.hero p.lead {
  font-size: 1.12rem;
  color: var(--fg-muted);
  max-width: 780px;
  margin: 0 0 24px;
}
.btn-row { display: flex; gap: 12px; flex-wrap: wrap; }
.btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 16px;
  border-radius: 8px;
  font-size: 0.92rem;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--bg-alt);
  color: var(--fg);
}
.btn:hover { border-color: var(--accent); text-decoration: none; }
.btn-primary {
  background: var(--accent);
  color: #ffffff;
  border-color: var(--accent);
}
.btn-primary:hover { opacity: 0.92; color: #ffffff; }
.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 14px;
  margin: 28px 0 36px;
}
.metric-card {
  background: var(--bg-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
}
.metric-num {
  font-size: 1.55rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  font-family: var(--font-mono);
}
.metric-label { font-size: 0.84rem; color: var(--fg-muted); margin-top: 2px; }
.grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 16px;
  margin: 16px 0 32px;
}
.card {
  background: var(--bg-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
}
.card h3 { margin: 0 0 6px; font-size: 1.02rem; }
.card p { margin: 0; font-size: 0.92rem; color: var(--fg-muted); }
article h1 { font-size: 2rem; line-height: 1.2; letter-spacing: -0.02em; margin-top: 0; }
article h2 { font-size: 1.42rem; margin: 2.1em 0 0.7em; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
article h3 { font-size: 1.15rem; margin: 1.6em 0 0.5em; }
article h4 { font-size: 1rem; margin: 1.3em 0 0.4em; }
code {
  font-family: var(--font-mono);
  font-size: 0.88em;
  background: var(--code-bg);
  padding: 2px 5px;
  border-radius: 4px;
}
code.rule-id {
  background: var(--rule-bg);
  color: var(--rule-fg);
  font-weight: 600;
}
pre {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
  overflow-x: auto;
  line-height: 1.45;
}
pre code { background: none; padding: 0; font-size: 0.86rem; }
blockquote {
  margin: 18px 0;
  padding: 10px 16px;
  border-left: 3px solid var(--accent);
  background: var(--bg-alt);
  border-radius: 0 6px 6px 0;
}
blockquote p { margin: 0; font-size: 0.94rem; }
.table-wrap { overflow-x: auto; margin: 18px 0; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
}
th, td {
  text-align: left;
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--bg-alt);
  font-weight: 600;
  white-space: nowrap;
}
hr { border: none; border-top: 1px solid var(--border); margin: 28px 0; }
.footer {
  border-top: 1px solid var(--border);
  padding: 24px;
  text-align: center;
  font-size: 0.85rem;
  color: var(--fg-muted);
}
@media print {
  .topbar, .toc-sidebar, .btn-row, .no-print { display: none !important; }
  body { background: #fff; color: #000; font-size: 11pt; }
  .container { max-width: 100%; padding: 0; }
  .doc-layout { display: block; }
  pre, blockquote, table { page-break-inside: avoid; }
  h1, h2, h3 { page-break-after: avoid; }
}
"""


def render_page(
    title: str,
    version: str,
    body_html: str,
    toc: list[tuple[int, str, str]] | None = None,
    description: str = "SealLink Protocol Specification — sovereign identities, revocable UTXO seals, contracts, and verifiable grants.",
    inline_css: bool = False,
    show_decisions: bool = False,
) -> str:
    title = re.sub(r"`([^`]+)`", r"\1", title)
    toc_html = ""
    if toc:
        items = "\n".join(
            f'<li class="lvl-{lvl}"><a href="#{hid}">{html.escape(txt)}</a></li>'
            for lvl, txt, hid in toc
        )
        toc_html = f'<aside class="toc-sidebar"><div class="toc-title">On this page</div><ul>{items}</ul></aside>'
        main_content = f'<div class="doc-layout"><article>{body_html}</article>{toc_html}</div>'
    else:
        main_content = body_html

    css_tag = f"<style>\n{STYLE_CSS}\n</style>" if inline_css else '<link rel="stylesheet" href="/assets/style.css">'
    decisions_nav = '\n        <a href="/decisions/">Decisions</a>' if show_decisions else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — SealLink</title>
  <meta name="description" content="{html.escape(description)}">
  {css_tag}
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="/">
        <span>SealLink</span>
        <span class="badge">{html.escape(version)}</span>
      </a>
      <nav class="nav">
        <a href="/#specifications">Core Specs</a>
        <a href="/#modules">Modules</a>
        <a href="/#profiles">Profiles</a>
        <a href="/#draft-profiles">Drafts</a>{decisions_nav}
        <a href="/#schemas">Schemas</a>
        <a href="/docs/CONFORMANCE.html">Conformance</a>
        <a href="/releases/{html.escape(version)}/seallink-spec-{html.escape(version)}.html">Full HTML / PDF</a>
        <a href="https://github.com/relux-works/seallink-spec" target="_blank" rel="noopener">GitHub</a>
      </nav>
    </div>
  </header>
  <main class="container">
    {main_content}
  </main>
  <footer class="footer">
    SealLink Protocol Specification ({html.escape(version)}) &middot;
    Authors: Ivan Oparin, Alexey Grigorev &middot;
    Prose <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a> &middot;
    Schemas, Registries &amp; Tooling MIT &middot;
    <a href="https://github.com/relux-works/seallink-spec" target="_blank" rel="noopener">relux-works/seallink-spec</a>
  </footer>
</body>
</html>
"""


def _archive_link(tag: str) -> str:
    if tag == "v1.0.0-draft.17":
        return "Tag archive (no GitHub Release)"
    return (f'<a href="https://github.com/relux-works/seallink-spec/releases/tag/{html.escape(tag)}" '
            'target="_blank" rel="noopener">GitHub Release</a>')


def _signed_archive_tag(root: Path, tag: str, signers: Path) -> bool:
    """Bind the SSH signature to both the tag object and the requested name."""
    verified = subprocess.run(
        ["git", "-c", f"gpg.ssh.allowedSignersFile={signers}", "tag", "-v", "--", tag],
        cwd=root, capture_output=True,
    )
    if verified.returncode:
        return False
    signed = subprocess.run(
        ["git", "cat-file", "tag", f"refs/tags/{tag}"], cwd=root, capture_output=True,
    )
    headers = signed.stdout.partition(b"\n\n")[0].splitlines()
    return signed.returncode == 0 and b"tag " + tag.encode("ascii") in headers


def _archive_snapshot(root: Path, revision: str, dest: Path) -> None:
    """Read the exact regular files and modes without running checkout filters or tag code."""
    entries = subprocess.check_output(
        ["git", "ls-tree", "-rz", "--full-tree", revision], cwd=root, stderr=subprocess.PIPE,
    )
    dest.mkdir()
    for entry in entries.rstrip(b"\0").split(b"\0"):
        info, path = entry.split(b"\t", 1)
        mode, kind, oid = info.decode("ascii").split()
        rel = Path(path.decode("utf-8"))
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError(f"Unsupported archived object at {rel}")
        if rel.is_absolute() or ".." in rel.parts or ".git" in rel.parts:
            raise ValueError(f"Invalid archive path {rel}")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            subprocess.run(["git", "cat-file", "blob", oid], cwd=root, stdout=stream, stderr=subprocess.PIPE, check=True)
        target.chmod(int(mode, 8) & 0o777)


def _stage_archive_reader(candidate: Path, tmp: Path) -> Path:
    """Stage trusted code only. Registry loaders and the signed-slot reader use paths relative to tools/."""
    tools = Path(__file__).resolve().parent
    trusted = tmp / "tools"
    trusted.mkdir()
    for script in ("speclint", "seallink_ref", "seallink_verifier", "nc_rpc_adapter",
                   "build_security_suite", "build_refusal_matrix", "build_pqc_wire_v2_suite",
                   "build_controller_continuity_v2_suite", "build_core_authority_v2_suite",
                   "build_product_modules_v2_suite", "build_curator_interop_v2_suite",
                   "seallink_pqc", "mutation_audit"):
        shutil.copyfile(tools / f"{script}.py", trusted / f"{script}.py")
    for directory in ("registry", "schemas"):
        shutil.copytree(candidate / directory, tmp / directory)
    return trusted


def _archive_gate_passes(tag: str, all_tags: list[str], root: Path, verify_signers: str | None) -> bool:
    """Require the trusted release gate, including promotion evidence for a final archive."""
    tools = Path(__file__).resolve().parent
    gate = tools / "verify_rc1_gate.py"
    # Deployment stages a trusted ref separately from the checked-out release.
    # A local build uses the local main ref, never a candidate's own signers.
    trust = "refs/seallink/trusted-main" if verify_signers else "refs/heads/main"
    try:
        with tempfile.TemporaryDirectory(prefix="seallink-archive-gate-") as directory:
            tmp = Path(directory)
            implementers = tmp / "implementer-signers"
            implementers.write_bytes(subprocess.check_output(
                ["git", "show", f"{trust}:conformance/implementer-signers"], cwd=root, stderr=subprocess.PIPE,
            ))
            if verify_signers:
                release = Path(verify_signers).resolve()
            else:
                release = tmp / "ALLOWED_SIGNERS"
                release.write_bytes(subprocess.check_output(
                    ["git", "show", f"{trust}:ALLOWED_SIGNERS"], cwd=root, stderr=subprocess.PIPE,
                ))

            def snapshot(name: str) -> Path:
                if not _signed_archive_tag(root, name, release):
                    raise ValueError("Unsigned archive tag or incorrect embedded tag name")
                revision = f"refs/tags/{name}"
                subprocess.run(["git", "merge-base", "--is-ancestor", revision, trust],
                               cwd=root, capture_output=True, check=True)
                target = tmp / name
                _archive_snapshot(root, revision, target)
                if not (target / "conformance/independent-verification.json").is_file():
                    raise ValueError("Missing independent verification")
                return target

            candidate = snapshot(tag)
            promotion: list[str] = []
            if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
                # Only signed RC tags that are ancestors of the final may be selected, so a stray unsigned,
                # off-main or later RC tag cannot evict the release (PRERC1 M-01, RT-B H-S6-03).
                signed_rcs = [
                    t for t in all_tags
                    if t.startswith(f"{tag}-rc") and _signed_archive_tag(root, t, release)
                    and subprocess.run(["git", "merge-base", "--is-ancestor", f"refs/tags/{t}", f"refs/tags/{tag}"],
                                       cwd=root, capture_output=True).returncode == 0
                ]
                rc = subprocess.check_output(
                    [sys.executable, "-I", str(gate), "--select-rc-tag", tag], input="\n".join(signed_rcs),
                    text=True, cwd=tmp, stderr=subprocess.PIPE,
                ).strip()
                if not rc:
                    return False
                promotion = ["--promoted-from", str(snapshot(rc)), "--promoted-from-tag", rc]

            # The trusted verifier reads selected registries relative to its own
            # tools directory. Give it candidate data without importing candidate tools.
            trusted = _stage_archive_reader(candidate, tmp)
            transcript = tmp / "canonical.ndjson"
            subprocess.run(
                [sys.executable, "-I", str(trusted / "speclint.py"), "--strict", "--require-jsonschema",
                 "--vectors-only", "--emit-ndjson", str(transcript)],
                env={**os.environ, "SEALLINK_ROOT": str(candidate)}, cwd=tmp, capture_output=True, check=True,
            )
            subprocess.run(
                [sys.executable, "-I", str(gate), "--tag", tag, "--root", str(candidate),
                 "--ndjson", str(transcript), "--implementer-signers", str(implementers),
                 "--release-signers", str(release), "--require-explicit-signers", *promotion],
                cwd=tmp, capture_output=True, check=True,
            )
            return True
    except (OSError, ValueError, subprocess.CalledProcessError):
        return False


def _discover_archive_tags(
    version: str, archive_tags: str, root: Path = ROOT, verify_signers: str | None = None
) -> list[str]:
    """Return prior immutable release tags (oldest -> newest) whose schemas use /releases/<tag>/schemas/.
    A non-draft tag, listed or discovered, must pass the trusted release gate. A draft tag must be signed
    when signers are given and must be an ancestor of the trusted main ref (RT-B NB-S6-02)."""
    mode = (archive_tags or "auto").strip()
    if mode.lower() in ("none", ""):
        return []
    explicit_list = mode.lower() != "auto"
    try:
        res = subprocess.run(
            ["git", "-c", "versionsort.suffix=-", "tag", "--list", "v*", "--sort=v:refname"],
            cwd=str(root),
            check=True,
            capture_output=True,
            text=True,
        )
        repo_tags = [raw.strip() for raw in res.stdout.splitlines() if raw.strip()]
    except (OSError, subprocess.CalledProcessError):
        if not explicit_list:
            return []
        repo_tags = []
    if explicit_list:
        raw_tags = [t.strip() for t in mode.split(",") if t.strip() and t.strip() != version]
    else:
        raw_tags = repo_tags
    trust = "refs/seallink/trusted-main" if verify_signers else "refs/heads/main"
    tags: list[str] = []
    for tag in raw_tags:
        if not tag or tag == version:
            continue
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?", tag):
            if explicit_list:
                raise ValueError(f"Invalid archive tag (semver regex rejected): {tag!r}")
            continue
        draft = re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+", tag)
        if not draft:
            if not _archive_gate_passes(tag, repo_tags, root, verify_signers):
                if explicit_list:
                    raise RuntimeError(f"Archive tag {tag!r} failed the trusted release gate")
                print(f"Skipping archive {tag!r} because release verification failed", file=sys.stderr)
                continue
        else:
            if verify_signers and not _signed_archive_tag(root, tag, Path(verify_signers)):
                if explicit_list:
                    raise RuntimeError(f"Archive tag {tag!r} failed signature or embedded tag-name verification")
                continue
            on_main = subprocess.run(
                ["git", "merge-base", "--is-ancestor", f"refs/tags/{tag}", trust], cwd=str(root), capture_output=True,
            )
            if on_main.returncode != 0:
                if explicit_list:
                    raise RuntimeError(f"Archive tag {tag!r} is not an ancestor of {trust}")
                print(f"Skipping archive {tag!r} because it is not an ancestor of {trust}", file=sys.stderr)
                continue
        # Only archive tags that published versioned /releases/<tag>/schemas/ $ids
        chk = subprocess.run(
            ["git", "show", f"refs/tags/{tag}:schemas/common.schema.json"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if chk.returncode == 0 and f"/releases/{tag}/schemas/" in chk.stdout:
            tags.append(tag)
        elif explicit_list:
            raise RuntimeError(f"Explicit archive tag {tag!r} missing versioned /releases/{tag}/schemas/ $id")
    return tags


def _extract_archived_release(
    tag: str,
    out_dir: Path,
    bb: Any,
    root: Path = ROOT,
    *,
    tag_verified_signed: bool = False,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Extract immutable schemas/, conformance/schemas/, registry/, <=24 MiB vectors/, RUNNERS.md, SHA256SUMS,
    and standalone Markdown/HTML bundles rebuilt from a historical git tag (D19-FIX-19 / R188 M06, RT-B H-S6-06).

    Returns `(extracted_schemas, external_vectors)` where `external_vectors` lists
    `(filename, github_raw_url)` for any vector exceeding Cloudflare Pages' per-file limit.
    """
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?", tag):
        raise ValueError(f"Invalid archive tag: {tag!r}")
    rel_dir = (out_dir / "releases" / tag).resolve()
    extracted_schemas: list[str] = []
    external_vectors: list[tuple[str, str]] = []
    for sub in ("schemas", "conformance/schemas", "registry", "vectors"):
        ls = subprocess.run(
            ["git", "ls-tree", "--name-only", f"refs/tags/{tag}", "--", f"{sub}/"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if ls.returncode != 0:
            continue
        for rel_path in sorted(p.strip() for p in ls.stdout.splitlines() if p.strip()):
            is_allowed = rel_path.endswith(".json") or (sub == "vectors" and Path(rel_path).name == "RUNNERS.md")
            if not is_allowed:
                continue
            dest = (rel_dir / rel_path).resolve()
            if not dest.is_relative_to(rel_dir):
                raise ValueError(f"Path traversal blocked in archived release {tag}: {rel_path!r}")
            blob = subprocess.run(
                ["git", "show", f"refs/tags/{tag}:{rel_path}"],
                cwd=str(root),
                capture_output=True,
            )
            if blob.returncode != 0:
                raise RuntimeError(f"Failed to extract {tag}:{rel_path} from git")
            if sub == "vectors" and len(blob.stdout) > CF_PAGES_SAFE_MAX_FILE_BYTES:
                fname = Path(rel_path).name
                external_vectors.append((fname, f"{GITHUB_RAW_BASE}/{tag}/vectors/{fname}"))
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob.stdout)
            if sub == "schemas" and rel_path.endswith(".schema.json"):
                extracted_schemas.append(Path(rel_path).name)
    # Preserve conformance regtest SHA256SUMS if present on the historical tag
    for sum_rel in ("conformance/traces-regtest/SHA256SUMS", "conformance/p2a-regtest/SHA256SUMS"):
        s_blob = subprocess.run(["git", "show", f"refs/tags/{tag}:{sum_rel}"], cwd=str(root), capture_output=True)
        if s_blob.returncode == 0 and s_blob.stdout:
            s_dest = (rel_dir / sum_rel).resolve()
            if s_dest.is_relative_to(rel_dir):
                s_dest.parent.mkdir(parents=True, exist_ok=True)
                s_dest.write_bytes(s_blob.stdout)
    # D20-DEC-10 + D22-FIX-16: Rebuild archived standalone Markdown + HTML bundles from the verified tag tree with ZERO
    # swallowed errors. Prebuilt assets from mutable GitHub Releases are never copied: they carry no release signature
    # and would bypass the sanitizer (RT-B H-S6-06 / NB-S6-01).
    if extracted_schemas:
        md_nm = f"seallink-spec-{tag}.md"
        html_nm = f"seallink-spec-{tag}.html"
        tmp_arch = Path(tempfile.mkdtemp(prefix=f"seallink-arch-{tag}-")).resolve()
        try:
            arc = subprocess.run(["git", "archive", "--format=tar", f"refs/tags/{tag}"], cwd=str(root), capture_output=True)
            if arc.returncode != 0 or not arc.stdout:
                raise RuntimeError(f"Failed to export git archive for tag {tag}: {arc.stderr.decode('utf-8', errors='replace')}")
            with tarfile.open(fileobj=io.BytesIO(arc.stdout), mode="r:") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.issym() or member.islnk():
                        continue
                    if member.name.startswith("/") or ".." in Path(member.name).parts:
                        continue
                    allowed_prefixes = (
                        "spec/", "profiles/", "registry/", "schemas/", "conformance/",
                        "guides/", "archive/", "vectors/", "decisions/",
                    )
                    allowed_files = (
                        "CONFORMANCE.md", "OPEN-QUESTIONS.md", "SLIP-TEMPLATE.md",
                        "CHANGELOG.md", "README.md", "LICENSE.md",
                    )
                    # D21-FIX-30 (R20-6 M-04, R20-7 H5, R20-8 M-05): NEVER extract or execute tools/ from historical tags!
                    if not member.name.startswith(allowed_prefixes) and member.name not in allowed_files:
                        continue
                    m_dest = (tmp_arch / member.name).resolve()
                    if not m_dest.is_relative_to(tmp_arch):
                        continue
                    m_f = tf.extractfile(member)
                    if m_f is None:
                        continue
                    m_dest.parent.mkdir(parents=True, exist_ok=True)
                    m_dest.write_bytes(m_f.read())

            # Render both formats strictly via trusted current build_bundle + build_site sanitizers
            # (zero historical-tag code execution).
            _ = tag_verified_signed
            arch_md = bb.build_bundle(tag, root=tmp_arch, allow_historical_registries=True)
            arch_md_b = arch_md.encode("utf-8")
            arch_md_sha = hashlib.sha256(arch_md_b).hexdigest()
            (rel_dir / md_nm).write_bytes(arch_md_b)
            (rel_dir / f"{md_nm}.sha256").write_text(f"{arch_md_sha}  {md_nm}\n", encoding="utf-8")

            # Bundles flatten chapter paths. Resolve source-relative links against this tag alone.
            archive_links = {
                f"{directory}/{source.name}": f"/releases/{tag}/{directory}/{source.name}"
                for directory in ("schemas", "conformance/schemas")
                for source in (rel_dir / directory).glob("*.schema.json")
            }
            for decision in (tmp_arch / "decisions").glob("ADR-*.md"):
                rel = f"decisions/{decision.name}"
                archive_links[rel] = f"https://github.com/relux-works/seallink-spec/blob/{tag}/{rel}"
            # GUIDE-01 in draft.21 cites the owner-policy trade-off on ADR-017 line 35 under a stale filename.
            if tag == "v1.0.0-draft.21":
                cited = "decisions/ADR-017-quantum-readiness-and-cryptographic-agility.md"
                actual = "decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md"
                archive_links[cited] = archive_links[actual]
            arch_body, arch_toc = markdown_to_html(arch_md, archive_links)
            arch_banner = (
                '<div class="btn-row no-print" style="margin-bottom:12px;">'
                '<button class="btn btn-primary" onclick="window.print()" style="cursor:pointer;">Print / Save as PDF</button>'
                f'<a class="btn" href="/releases/{html.escape(tag)}/{html.escape(md_nm)}">Download Single-File Markdown</a>'
                f'<a class="btn" href="/releases/{html.escape(tag)}/{html.escape(md_nm)}.sha256">SHA-256 Checksum</a>'
                '</div>'
            )
            arch_html = render_page(
                f"SealLink Specification ({tag})",
                tag,
                arch_banner + arch_body,
                arch_toc,
                description=f"Archived standalone single-page HTML edition of the SealLink Protocol Specification ({tag}).",
                inline_css=True,
            )
            arch_html_b = arch_html.encode("utf-8")
            arch_html_sha = hashlib.sha256(arch_html_b).hexdigest()
            (rel_dir / html_nm).write_bytes(arch_html_b)
            (rel_dir / f"{html_nm}.sha256").write_text(f"{arch_html_sha}  {html_nm}\n", encoding="utf-8")
        finally:
            shutil.rmtree(tmp_arch, ignore_errors=True)

        # Mandatory postcondition: EVERY archived tag MUST have verified .md, .md.sha256, .html, and .html.sha256!
        for asset_nm in (md_nm, html_nm):
            ap = rel_dir / asset_nm
            sp = rel_dir / f"{asset_nm}.sha256"
            if not ap.is_file() or ap.stat().st_size == 0 or not sp.is_file():
                raise RuntimeError(f"Archived release postcondition failed for {tag}: missing {asset_nm} or {asset_nm}.sha256")
            exp_h = sp.read_text(encoding="utf-8").strip().split()[0]
            got_h = hashlib.sha256(ap.read_bytes()).hexdigest()
            if got_h != exp_h:
                raise RuntimeError(f"Archived release checksum mismatch for {tag}/{asset_nm}: got {got_h} != {exp_h}")
    return extracted_schemas, external_vectors


def _verify_tag_version_and_schema_ids(version: str, root: Path) -> None:
    """D19-FIX-19 (R188 H09): Enforce Tag <-> Protocol-Version <-> all 22 schema $id URLs equality for semver tags."""
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?", version):
        return
    bare_ver = version[1:]
    # 1. Verify SPEC-00..07 header Version matches bare_ver
    for sf in sorted((root / "spec").glob("SPEC-*.md")):
        m = re.search(r"^- \*\*Version:\*\*\s*`([^`]+)`", sf.read_text(encoding="utf-8"), re.MULTILINE)
        if not m or m.group(1) != bare_ver:
            raise RuntimeError(
                f"Tag/spec version mismatch in {sf.relative_to(root)}: expected {bare_ver!r} for tag {version!r}, got {m.group(1) if m else None!r}"
            )
    # 2. Verify ALL schemas/*.schema.json + conformance/schemas/*.schema.json $id match /releases/<version>/... (D22-FIX-14)
    for sch in sorted((root / "schemas").glob("*.schema.json")):
        doc = json.loads(sch.read_text(encoding="utf-8"))
        exp_id = f"https://seallink.org/releases/{version}/schemas/{sch.name}"
        if doc.get("$id") != exp_id:
            raise RuntimeError(f"Schema $id mismatch in {sch.relative_to(root)}: expected {exp_id!r}, got {doc.get('$id')!r}")
    for csch in sorted((root / "conformance" / "schemas").glob("*.schema.json")):
        cdoc = json.loads(csch.read_text(encoding="utf-8"))
        exp_cid = f"https://seallink.org/releases/{version}/conformance/schemas/{csch.name}"
        if cdoc.get("$id") != exp_cid:
            raise RuntimeError(f"Schema $id mismatch in conformance/schemas/{csch.name}: expected {exp_cid!r}, got {cdoc.get('$id')!r}")


def build_site(
    version: str,
    out_dir: Path,
    archive_tags: str = "auto",
    root: Path = ROOT,
    verify_signers: str | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version) or ".." in version:
        raise ValueError(f"Invalid version label (path-traversal / unsafe characters forbidden): {version!r}")
    root = root.resolve()
    _verify_tag_version_and_schema_ids(version, root)
    bb = _load_build_bundle(root)
    bb._assert_no_repo_symlinks(root)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Write stylesheet
    (out_dir / "assets").mkdir(parents=True, exist_ok=True)
    (out_dir / "assets" / "style.css").write_text(STYLE_CSS, encoding="utf-8")

    # 2. Collect repository artifacts
    spec_files = sorted((root / "spec").glob("SPEC-*.md"))
    profile_files = sorted((root / "profiles").glob("PROFILE-*.md"))
    draft_profiles_dir = root / "profiles" / "drafts"
    draft_profile_files = sorted(draft_profiles_dir.glob("PROFILE-*.md")) if draft_profiles_dir.is_dir() else []
    decisions_dir = root / "decisions"
    decision_readme = decisions_dir / "README.md"
    decision_files = sorted(decisions_dir.glob("ADR-*.md")) if decisions_dir.is_dir() else []
    has_decisions = decision_readme.is_file() or bool(decision_files)

    def _page(*args: Any, **kwargs: Any) -> str:
        return render_page(*args, show_decisions=has_decisions, **kwargs)
    actual_reg_names = sorted(p.name for p in (root / "registry").glob("*.json"))
    expected_reg_names = sorted(NORMATIVE_REGISTRIES)
    if actual_reg_names != expected_reg_names:
        raise RuntimeError(
            f"registry/ mismatch against 11-registry normative allowlist: actual={actual_reg_names}, expected={expected_reg_names}"
        )
    registry_files = [root / "registry" / name for name in expected_reg_names]
    for rf in registry_files:
        rdoc = json.loads(rf.read_text(encoding="utf-8"))
        if isinstance(rdoc, dict) and rdoc.get("status") == "exploratory-draft":
            raise RuntimeError(f"Exploratory draft registry forbidden inside normative registry/: {rf.name}")
    schema_files = sorted((root / "schemas").glob("*.schema.json"))
    wire_schema_files = [sf for sf in schema_files if sf.name != "runner-contract.schema.json"]
    harness_schema_files = [sf for sf in schema_files if sf.name == "runner-contract.schema.json"]
    vector_files = sorted((root / "vectors").glob("*.json"))
    guide_files = bb.guide_sources(root)
    prereq_rel = "conformance/joint-interop-v2-prereq.json"
    handoffs = {
        prereq_rel: "Joint Interop v2 Prerequisites (Digest and Shape Fixtures)",
        "conformance/joint-interop-v2-signer.json": "Joint Interop v2 Signer Handoff (Generated Signed Goldens)",
        "conformance/joint-interop-v2-evidence.json": "Joint Interop v2 Artifact Evidence (Verified Observations)",
        "conformance/joint-interop-v2-qualification.json": "Joint Interop v2 Qualification (Python and F7 Recovery)",
    }
    traces_rel = "conformance/traces-regtest/observed-traces.json"
    for required in (
        "decisions/ADR-039-lean-core-pqc-first-and-controller-continuity.md",
        "guides/GUIDE-03-curator-v2-interop.md", *handoffs, traces_rel,
    ):
        if not (root / required).is_file():
            raise RuntimeError(f"Missing current-release architecture/prerequisite artifact: {required}")
    doc_files = [
        (root / "CONFORMANCE.md", "CONFORMANCE.html"),
        (root / "OPEN-QUESTIONS.md", "OPEN-QUESTIONS.html"),
        (root / "SLIP-TEMPLATE.md", "SLIP-TEMPLATE.html"),
        (root / "CHANGELOG.md", "CHANGELOG.html"),
        (root / "archive" / "rule-inventory.md", "rule-inventory.html"),
        (root / "vectors" / "RUNNERS.md", "RUNNERS.html"),
    ] + [(guide, f"{guide.stem}.html") for guide in guide_files]

    rel_base = out_dir / "releases" / version
    (rel_base / "schemas").mkdir(parents=True, exist_ok=True)
    (rel_base / "conformance" / "schemas").mkdir(parents=True, exist_ok=True)
    (rel_base / "registry").mkdir(parents=True, exist_ok=True)
    (rel_base / "vectors").mkdir(parents=True, exist_ok=True)
    (out_dir / "schemas").mkdir(parents=True, exist_ok=True)
    (out_dir / "conformance" / "schemas").mkdir(parents=True, exist_ok=True)
    (out_dir / "registry").mkdir(parents=True, exist_ok=True)
    (out_dir / "spec").mkdir(parents=True, exist_ok=True)
    (out_dir / "profiles").mkdir(parents=True, exist_ok=True)
    if draft_profile_files:
        (out_dir / "profiles" / "drafts").mkdir(parents=True, exist_ok=True)
    if decision_readme.is_file() or decision_files:
        (out_dir / "decisions").mkdir(parents=True, exist_ok=True)
    (out_dir / "docs").mkdir(parents=True, exist_ok=True)

    # Preserve the evidence bytes used by the interoperability guide at both endpoints.
    for evidence_rel in (*handoffs, traces_rel):
        for destination in (rel_base, out_dir):
            (destination / evidence_rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / evidence_rel, destination / evidence_rel)

    # 3. Copy schemas, registries, and vectors verbatim to both /releases/<version>/... and latest aliases.
    # Vector files exceeding Cloudflare Pages' per-file size limit are externalized to immutable tagged
    # GitHub raw URLs with explicit 302 rules in _redirects so /releases/<tag>/vectors/<file> keeps working.
    external_redirects: list[tuple[str, str]] = []
    external_vector_urls: dict[str, str] = {}
    for sf in schema_files:
        shutil.copy2(sf, rel_base / "schemas" / sf.name)
        shutil.copy2(sf, out_dir / "schemas" / sf.name)
    conformance_schema_files = sorted((root / "conformance" / "schemas").glob("*.schema.json"))
    for csf in conformance_schema_files:
        shutil.copy2(csf, rel_base / "conformance" / "schemas" / csf.name)
        shutil.copy2(csf, out_dir / "conformance" / "schemas" / csf.name)
    runners_md = root / "vectors" / "RUNNERS.md"
    if runners_md.is_file():
        shutil.copy2(runners_md, rel_base / "vectors" / runners_md.name)
    for rf in registry_files:
        shutil.copy2(rf, rel_base / "registry" / rf.name)
        shutil.copy2(rf, out_dir / "registry" / rf.name)
    for vf in vector_files:
        if vf.stat().st_size > CF_PAGES_SAFE_MAX_FILE_BYTES:
            raw_url = f"{GITHUB_RAW_BASE}/{version}/vectors/{vf.name}"
            external_vector_urls[vf.name] = raw_url
            external_redirects.append((f"/releases/{version}/vectors/{vf.name}", raw_url))
        else:
            shutil.copy2(vf, rel_base / "vectors" / vf.name)

    # 3b. Preserve immutable historical /releases/<prev_tag>/{schemas,registry,vectors,seallink-spec-*.{md,html}}/ endpoints
    archived_releases: list[tuple[str, list[str], list[tuple[str, str]]]] = []
    for prev_tag in _discover_archive_tags(version, archive_tags, root=root, verify_signers=verify_signers):
        prev_schemas, prev_ext_vectors = _extract_archived_release(
            prev_tag,
            out_dir,
            bb,
            root=root,
            tag_verified_signed=bool(verify_signers),
        )
        if prev_schemas:
            archived_releases.append((prev_tag, prev_schemas, prev_ext_vectors))
            for fname, raw_url in prev_ext_vectors:
                external_redirects.append((f"/releases/{prev_tag}/vectors/{fname}", raw_url))

    # Copy optional SealLink Channel 2 /.well-known/ assets if present in repo (D20-DEC-10 / R19-10 B-07: reject symlinks!)
    wk_src = root / "well-known"
    if wk_src.exists() or wk_src.is_symlink():
        if wk_src.is_symlink():
            raise RuntimeError(f"Symlink forbidden at well-known/: {wk_src}")
        wk_root_res = wk_src.resolve()
        for wk_p in wk_src.rglob("*"):
            if wk_p.is_symlink():
                raise RuntimeError(f"Symlink forbidden inside well-known/: {wk_p}")
            if not wk_p.resolve().is_relative_to(wk_root_res):
                raise RuntimeError(f"Path traversal outside well-known/: {wk_p}")
        shutil.copytree(wk_src, out_dir / ".well-known", dirs_exist_ok=True, symlinks=False)

    # 4. Build single-file Markdown bundle + .sha256 + single-page printable HTML edition
    bundle_md = bb.build_bundle(version, root=root)
    bundle_bytes = bundle_md.encode("utf-8")
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
    md_name = f"seallink-spec-{version}.md"
    (rel_base / md_name).write_bytes(bundle_bytes)
    (rel_base / f"{md_name}.sha256").write_text(f"{bundle_sha}  {md_name}\n", encoding="utf-8")

    # Build link rewrite map for internal Markdown links
    link_map: dict[str, str] = {
        "CONFORMANCE.md": "/docs/CONFORMANCE.html",
        "OPEN-QUESTIONS.md": "/docs/OPEN-QUESTIONS.html",
        "SLIP-TEMPLATE.md": "/docs/SLIP-TEMPLATE.html",
        "CHANGELOG.md": "/docs/CHANGELOG.html",
        "LICENSE.md": "https://github.com/relux-works/seallink-spec/blob/main/LICENSE.md",
        "ALLOWED_SIGNERS": "https://github.com/relux-works/seallink-spec/blob/main/ALLOWED_SIGNERS",
        **{rel: f"/releases/{version}/{rel}" for rel in handoffs},
        "archive/rule-inventory.md": "/docs/rule-inventory.html",
        "vectors/RUNNERS.md": "/docs/RUNNERS.html",
        "conformance/floor.json": "https://github.com/relux-works/seallink-spec/blob/main/conformance/floor.json",
        "conformance/p2a-regtest/": "https://github.com/relux-works/seallink-spec/tree/main/conformance/p2a-regtest",
        traces_rel: f"/releases/{version}/{traces_rel}",
        "conformance/traces-regtest/": "https://github.com/relux-works/seallink-spec/tree/main/conformance/traces-regtest",
        "conformance/traces-regtest/run_traces_regtest.py": "https://github.com/relux-works/seallink-spec/blob/main/conformance/traces-regtest/run_traces_regtest.py",
        "conformance/schemas/": "/#schemas",
        "conformance/schemas/chainview.schema.json": f"/releases/{version}/conformance/schemas/chainview.schema.json",
        "formal/tla/": "https://github.com/relux-works/seallink-spec/tree/main/formal/tla",
        "tools/mutation_audit.py": "https://github.com/relux-works/seallink-spec/blob/main/tools/mutation_audit.py",
        "decisions/": "/decisions/",
        "decisions/README.md": "/decisions/",
        "profiles/README.md": "/#profiles",
        "profiles/drafts/README.md": "/#draft-profiles",
        "drafts/README.md": "/#draft-profiles",
        "registry/": "/#schemas",
        "registry/payment-schemes.json": "https://github.com/relux-works/seallink-spec/blob/main/profiles/drafts/registry/payment-schemes.json",
        "profiles/drafts/registry/payment-schemes.json": "https://github.com/relux-works/seallink-spec/blob/main/profiles/drafts/registry/payment-schemes.json",
        "schemas/": "/#schemas",
        "vectors/": "/#vectors",
    }
    for guide in guide_files:
        link_map[f"guides/{guide.name}"] = f"/docs/{guide.stem}.html"
        link_map[guide.name] = f"/docs/{guide.stem}.html"
    for csf in conformance_schema_files:
        link_map[f"conformance/schemas/{csf.name}"] = f"/releases/{version}/conformance/schemas/{csf.name}"
    for sf in spec_files:
        link_map[f"spec/{sf.name}"] = f"/spec/{sf.stem}.html"
        link_map[sf.name] = f"/spec/{sf.stem}.html"
    for pf in profile_files:
        link_map[f"profiles/{pf.name}"] = f"/profiles/{pf.stem}.html"
        link_map[pf.name] = f"/profiles/{pf.stem}.html"
    for df in draft_profile_files:
        link_map[f"profiles/drafts/{df.name}"] = f"/profiles/drafts/{df.stem}.html"
        link_map[f"drafts/{df.name}"] = f"/profiles/drafts/{df.stem}.html"
        link_map[df.name] = f"/profiles/drafts/{df.stem}.html"
    for adf in decision_files:
        link_map[f"decisions/{adf.name}"] = f"/decisions/{adf.stem}.html"
        link_map[adf.name] = f"/decisions/{adf.stem}.html"
    for rf in registry_files:
        link_map[f"registry/{rf.name}"] = f"/releases/{version}/registry/{rf.name}"
    for sf in schema_files:
        link_map[f"schemas/{sf.name}"] = f"/releases/{version}/schemas/{sf.name}"
    for vf in vector_files:
        link_map[f"vectors/{vf.name}"] = f"/releases/{version}/vectors/{vf.name}"

    # 5. Render individual HTML pages for specs, profiles, exploratory drafts, and docs
    for csf in conformance_schema_files:
        link_map[f"conformance/schemas/{csf.name}"] = f"/releases/{version}/conformance/schemas/{csf.name}"
    for sf in spec_files:
        title = bb.first_heading(sf)
        body, toc = markdown_to_html(sf.read_text(encoding="utf-8"), link_map)
        (out_dir / "spec" / f"{sf.stem}.html").write_text(
            _page(title, version, body, toc), encoding="utf-8"
        )
    for pf in profile_files:
        title = bb.first_heading(pf)
        body, toc = markdown_to_html(pf.read_text(encoding="utf-8"), link_map)
        (out_dir / "profiles" / f"{pf.stem}.html").write_text(
            _page(title, version, body, toc), encoding="utf-8"
        )
    draft_banner_html = (
        '<div class="draft-banner">'
        '<strong>Exploratory Draft (Non-Normative):</strong> This extension profile illustrates how a domain protocol '
        'composes over SealLink v1.0 Core and is a candidate for a post-v1.0 SLIP. It is <strong>not</strong> part '
        'of the frozen v1.0 Core conformance bar. See <a href="/#profiles">Standard Domain Profiles (v1.0 Decided)</a> '
        'or <a href="/docs/SLIP-TEMPLATE.html">SLIP Governance</a>.'
        "</div>\n"
    )
    for df in draft_profile_files:
        title = bb.first_heading(df)
        body, toc = markdown_to_html(df.read_text(encoding="utf-8"), link_map)
        (out_dir / "profiles" / "drafts" / f"{df.stem}.html").write_text(
            _page(title, version, draft_banner_html + body, toc), encoding="utf-8"
        )
    for src_path, out_name in doc_files:
        if src_path.exists():
            title = bb.first_heading(src_path)
            body, toc = markdown_to_html(src_path.read_text(encoding="utf-8"), link_map)
            (out_dir / "docs" / out_name).write_text(
                _page(title, version, body, toc), encoding="utf-8"
            )

    def _check_html_ids_and_frags(page_html: str, label: str) -> set[str]:
        all_ids = re.findall(r'\bid="([^"]+)"', page_html)
        dup_ids = sorted({x for x in all_ids if all_ids.count(x) > 1})
        if dup_ids:
            raise RuntimeError(f"Duplicate HTML IDs in {label}: {dup_ids}")
        id_set = set(all_ids)
        broken_frags = sorted({frag for frag in re.findall(r'href="#([^"]+)"', page_html) if frag not in id_set})
        if broken_frags:
            raise RuntimeError(f"Broken internal fragment links in {label}: {broken_frags}")
        return id_set

    # 5b. Render non-normative Architecture Decision Records (/decisions/ + /decisions/ADR-*.html)
    decisions_index_ids: set[str] = set()
    if decision_readme.is_file() or decision_files:
        adr_index_banner = (
            '<div class="adr-banner">'
            '<strong>Architecture Decision Records (Non-Normative):</strong> This section preserves design rationale, '
            'rejected alternatives, accepted trade-offs, and <code>v2</code>/SLIP evolution paths. '
            'It is <strong>not</strong> part of the normative release bundle; in any discrepancy, '
            '<a href="/#specifications">Core Specs</a> and <a href="/#schemas">Draft 2020-12 Schemas &amp; 11 Registries</a> '
            'prevail (<code>SL-ARCH-010</code>).'
            "</div>\n"
        )
        adr_page_banner = (
            '<div class="adr-banner no-print">'
            '<strong>Informative ADR (Non-Normative)</strong> &middot; '
            '<a href="/decisions/">All Architecture Decisions (Chapters A&ndash;F)</a> &middot; '
            'Excluded from the normative release bundle (<code>SL-ARCH-010</code>).'
            "</div>\n"
        )
        if decision_readme.is_file():
            title = bb.first_heading(decision_readme)
            body, toc = markdown_to_html(decision_readme.read_text(encoding="utf-8"), link_map)
            dec_index_html = _page(
                title,
                version,
                adr_index_banner + body,
                toc,
                description="SealLink Architecture Decision Records (ADRs) — non-normative design rationale, rejected alternatives, and v2/SLIP evolution paths.",
            )
            decisions_index_ids = _check_html_ids_and_frags(dec_index_html, "decisions/index.html")
            (out_dir / "decisions" / "index.html").write_text(dec_index_html, encoding="utf-8")

        adr_meta: list[tuple[Path, str, str]] = []
        for adf in decision_files:
            code = "-".join(adf.stem.split("-")[:2])
            adr_meta.append((adf, code, bb.first_heading(adf)))

        for idx, (adf, code, title) in enumerate(adr_meta):
            body, toc = markdown_to_html(adf.read_text(encoding="utf-8"), link_map)
            if idx > 0:
                prev_f, prev_code, _ = adr_meta[idx - 1]
                prev_html = f'<a href="/decisions/{html.escape(prev_f.stem, quote=True)}.html">&larr; {html.escape(prev_code)}</a>'
            else:
                prev_html = '<span style="color:var(--fg-muted);">Start of Registry</span>'
            if idx + 1 < len(adr_meta):
                next_f, next_code, _ = adr_meta[idx + 1]
                next_html = f'<a href="/decisions/{html.escape(next_f.stem, quote=True)}.html">{html.escape(next_code)} &rarr;</a>'
            else:
                next_html = '<span style="color:var(--fg-muted);">End of Registry</span>'
            pager_html = (
                '\n<nav class="adr-pager no-print" aria-label="ADR navigation">'
                f"<div>{prev_html}</div>"
                '<div><a href="/decisions/">All Decisions (Chapters A&ndash;F)</a></div>'
                f"<div>{next_html}</div>"
                "</nav>\n"
            )
            adr_html = _page(
                title,
                version,
                adr_page_banner + body + pager_html,
                toc,
                description=f"{title} — non-normative SealLink Architecture Decision Record.",
            )
            _check_html_ids_and_frags(adr_html, f"decisions/{adf.stem}.html")
            (out_dir / "decisions" / f"{adf.stem}.html").write_text(adr_html, encoding="utf-8")

        # Verify every /decisions/... internal link inside decisions/ resolves to a generated file
        valid_dec_files = {p.name for p in (out_dir / "decisions").glob("*.html")}
        for rendered_dec in sorted((out_dir / "decisions").glob("*.html")):
            rtxt = rendered_dec.read_text(encoding="utf-8")
            for m_href in re.findall(r'href="(/decisions/[^"]*)"', rtxt):
                d_base, d_frag = (m_href.split("#", 1) + [""])[:2]
                if d_base == "/decisions/":
                    if d_frag and d_frag not in decisions_index_ids:
                        raise RuntimeError(f"Broken /decisions/ fragment {m_href!r} in {rendered_dec.name}")
                else:
                    fname = d_base.removeprefix("/decisions/")
                    if fname not in valid_dec_files:
                        raise RuntimeError(f"Broken /decisions/ link {m_href!r} in {rendered_dec.name}")

    # ADR-039 must resolve both informative evidence links on the published site.
    adr039 = out_dir / "decisions" / "ADR-039-lean-core-pqc-first-and-controller-continuity.html"
    if not adr039.is_file():
        raise RuntimeError("Missing current-release ADR-039 rendered page")
    adr_html = adr039.read_text(encoding="utf-8")
    for rel in ("guides/GUIDE-03-curator-v2-interop.md", prereq_rel):
        target = link_map.get(rel)
        if target is None or f'href="{target}"' not in adr_html or not (out_dir / target.lstrip("/")).is_file():
            raise RuntimeError(f"Broken ADR-039 published evidence link: {rel}")

    # All handoffs and the live record must be byte-exact and reachable from GUIDE-03.
    guide03 = (out_dir / "docs" / "GUIDE-03-curator-v2-interop.html").read_text(encoding="utf-8")
    for handoff_rel in (*handoffs, traces_rel):
        for published in (rel_base / handoff_rel, out_dir / handoff_rel):
            if published.read_bytes() != (root / handoff_rel).read_bytes():
                raise RuntimeError(f"Published interop handoff differs from generated bytes: {published}")
        for url in (link_map[handoff_rel], f"https://seallink.org/{handoff_rel}"):
            if f'href="{url}"' not in guide03:
                raise RuntimeError(f"Broken GUIDE-03 published handoff link: {url}")

    # Full single-page HTML edition (with Print-to-PDF button & canonical release checksum link)
    full_body, full_toc = markdown_to_html(bundle_md, link_map)
    print_banner = (
        '<div class="btn-row no-print" style="margin-bottom:12px;">'
        '<button class="btn btn-primary" onclick="window.print()" style="cursor:pointer;">Print / Save as PDF</button>'
        f'<a class="btn" href="/releases/{html.escape(version)}/{html.escape(md_name)}">Download Single-File Markdown</a>'
        f'<a class="btn" href="/releases/{html.escape(version)}/{html.escape(md_name)}.sha256">SHA-256 Checksum</a>'
        f'<a class="btn" href="https://github.com/relux-works/seallink-spec/releases/tag/{html.escape(version)}" target="_blank" rel="noopener">GitHub Release Assets</a>'
        "</div>"
        '<p class="no-print" style="font-size:0.84rem;color:var(--fg-muted);margin:0 0 24px;">'
        'Note: For byte-exact SHA-256 verification of the standalone HTML bundle, download the signed GitHub Release asset (web proxies may inject scripts on HTML pages).'
        "</p>"
    )
    html_name = f"seallink-spec-{version}.html"
    full_html = _page(
        f"Complete Specification ({version})",
        version,
        print_banner + full_body,
        full_toc,
        inline_css=True,
    )
    # Self-check: verify zero duplicate element IDs and zero broken internal #fragment links
    _check_html_ids_and_frags(full_html, html_name)
    full_html_bytes = full_html.encode("utf-8")
    full_html_sha = hashlib.sha256(full_html_bytes).hexdigest()
    (rel_base / html_name).write_bytes(full_html_bytes)
    (rel_base / f"{html_name}.sha256").write_text(f"{full_html_sha}  {html_name}\n", encoding="utf-8")

    guide_nav = "\n".join(
        f'<li><a href="/docs/{html.escape(guide.stem, quote=True)}.html">{html.escape(bb.first_heading(guide))}</a></li>'
        for guide in guide_files
    )
    handoff_nav = "\n".join(
        f'<li><a href="/releases/{html.escape(version)}/{rel}">{html.escape(title)}</a></li>'
        for rel, title in handoffs.items()
    )
    trace_nav = f'<li><a href="/releases/{html.escape(version)}/{traces_rel}">Namecoin Core 28 evidence for Traces 01–11</a></li>'

    # 6. Build landing page `/index.html`
    reg_obj = json.loads((root / "registry" / "object-types.json").read_text(encoding="utf-8"))
    reg_ref = json.loads((root / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    reg_ref_codes = {c["code"] for c in reg_ref["codes"] if isinstance(c, dict) and isinstance(c.get("code"), str)}
    matrix_path = root / "vectors" / "refusal-coverage-matrix.json"
    executed_ref_codes: set[str] = set()
    if matrix_path.is_file():
        mat_doc = json.loads(matrix_path.read_text(encoding="utf-8"))
        for mc in mat_doc.get("cases", []):
            if isinstance(mc, dict):
                mc_code = mc.get("expected_refusal") or mc.get("expected_refusal_code") or mc.get("code")
                if mc_code in reg_ref_codes:
                    executed_ref_codes.add(mc_code)
    spec_rows = []
    for csf in conformance_schema_files:
        link_map[f"conformance/schemas/{csf.name}"] = f"/releases/{version}/conformance/schemas/{csf.name}"
    for sf in spec_files:
        txt = sf.read_text(encoding="utf-8")
        title = bb.first_heading(sf)
        m_mat = re.search(r"\*\*Evidence / Maturity:\*\*\s*`([^`]+)`", txt)
        mat = m_mat.group(1) if m_mat else "prose"
        code_name, desc = title.split(": ", 1) if ": " in title else (sf.stem, title)
        spec_rows.append(
            f'<tr><td><a href="/spec/{html.escape(sf.stem, quote=True)}.html"><strong>{html.escape(code_name)}</strong></a></td>'
            f'<td>{html.escape(desc)}</td>'
            f'<td><span class="badge badge-ok">{html.escape(mat)}</span></td></tr>'
        )

    profile_cards = []
    for pf in profile_files:
        title = bb.first_heading(pf)
        code_name, desc = title.split(": ", 1) if ": " in title else (pf.stem, title)
        profile_cards.append(
            f'<div class="card"><div style="margin-bottom:6px;"><span class="badge badge-ok">v1.0 decided &middot; vectors</span></div>'
            f'<h3><a href="/profiles/{html.escape(pf.stem, quote=True)}.html">{html.escape(code_name)}</a></h3>'
            f"<p>{html.escape(desc)}</p></div>"
        )

    optional_modules_rows = [
        (
            "<code>bearer-sessions</code>",
            '<a href="/spec/SPEC-06-grants-and-delegation.html#5-bearer-sessions-for-non-signing-clients-seallink-session-open1">SPEC-06 &sect;5</a>',
            "Short-lived (&le; 3600s) CSPRNG bearer sessions (<code>seallink-session-open/1</code>) with mandatory live backing-grant, seal, contract &amp; quota recheck on every use.",
            '<span class="badge badge-ok">v1.0 decided &middot; vectors</span>',
        ),
        (
            "<code>service-migration</code>",
            '<a href="/spec/SPEC-07-services-and-portability.html#2-replaceable-services-and-exclusive-cut-over-seallink-migration1">SPEC-07 &sect;2</a>',
            "Four-step exclusive provider cut-over (<code>seallink-migration/1</code>, <code>migration-fence</code>, confirmed predecessor seal spend, <code>migration-accept</code>, zero-secret inventory).",
            '<span class="badge badge-ok">v1.0 decided &middot; vectors</span>',
        ),
        (
            "<code>federated-screening</code>",
            '<a href="/spec/SPEC-07-services-and-portability.html#3-federated-screening-and-progressive-pii-disclosure">SPEC-07 &sect;3</a>',
            "Two-phase zero-PII screening &amp; L2 presence-gated Contour A single-hop direct PII disclosure (<code>approve-pii-disclosure</code>).",
            '<span class="badge badge-ok">v1.0 decided &middot; vectors</span>',
        ),
        (
            "<code>artifact-notarization</code>",
            '<a href="/profiles/PROFILE-artifact-v1.html">PROFILE-artifact-v1</a>',
            "Decentralized OS/software/content release Gatekeeper (<code>seallink-ticket/1</code>, <code>fsverity-sha256</code>, <code>m-of-n</code> notary quorum) &amp; consensus-exact Namecoin Tier-2 SPV (<code>seallink-tier2-name-history/1</code>).",
            '<span class="badge badge-ok">v1.0 decided &middot; vectors</span>',
        ),
        (
            "<code>webauthn-fido2</code>",
            '<a href="/spec/SPEC-01-wire-and-crypto.html">SPEC-01 &sect;4.1</a> &middot; <a href="/docs/CONFORMANCE.html">CONFORMANCE &sect;1.1</a>',
            "WebAuthn / CTAP2 authenticator-asserted signatures (<code>fido2-es256</code>, <code>fido2-eddsa</code>, <code>rp_id</code>, <code>presence &isin; {&quot;up&quot;, &quot;uv&quot;}</code>) with strict I-JSON <code>clientDataJSON</code>, unconditional <code>UP = 1</code>, <code>AT = 0</code>, and <code>https://</code> origin / allowlist enforcement.",
            '<span class="badge badge-ok">v1.0 decided &middot; vectors</span>',
        ),
        (
            "<code>zk-presentations</code> <em>(planned)</em>",
            '<a href="/spec/SPEC-01-wire-and-crypto.html#5-salted-selective-disclosure-commitments">SPEC-01 &sect;5</a> &middot; <a href="/docs/OPEN-QUESTIONS.html">OPEN-QUESTIONS</a>',
            "Unlinkable zero-knowledge &amp; BBS+ selective-disclosure presentations layered cleanly atop v1.0 credentials and origins (future Optional Module SLIP).",
            '<span class="badge badge-warn">planned SLIP</span>',
        ),
        (
            "<code>pqc-and-national-crypto</code> <em>(planned)</em>",
            f'<a href="/releases/{html.escape(version)}/registry/crypto-algorithms.json">crypto-algorithms.json</a>',
            "Equal-footing opt-in cryptographic modules for post-quantum (<code>ml-dsa-65</code>, <code>bip340+ml-dsa-65</code>) and national suites (GOST, SM2, Brainpool).",
            '<span class="badge badge-warn">reserved slots</span>',
        ),
        (
            "<code>reversible-capacity</code> <em>(planned)</em>",
            '<a href="/spec/SPEC-04-origin-and-guardianship.html">SPEC-04 &sect;7</a> &middot; <a href="/docs/OPEN-QUESTIONS.html">OPEN-QUESTIONS</a>',
            "Reversible adult legal capacity (conservatorship &amp; restoration) via forward-only <code>status_seal</code> / <code>0x15..0x1f</code> extension SLIP.",
            '<span class="badge badge-warn">planned SLIP</span>',
        ),
    ]
    module_rows_html = "\n".join(
        f"<tr><td><strong>{m_tag}</strong></td><td>{m_spec}</td><td>{m_desc}</td><td>{m_badge}</td></tr>"
        for m_tag, m_spec, m_desc, m_badge in optional_modules_rows
    )

    draft_profile_cards = []
    for df in draft_profile_files:
        title = bb.first_heading(df)
        code_name, desc = title.split(": ", 1) if ": " in title else (df.stem, title)
        draft_profile_cards.append(
            f'<div class="card"><div style="margin-bottom:6px;"><span class="badge badge-warn">exploratory-draft &middot; non-normative</span></div>'
            f'<h3><a href="/profiles/drafts/{html.escape(df.stem, quote=True)}.html">{html.escape(code_name)}</a></h3>'
            f"<p>{html.escape(desc)}</p></div>"
        )

    schema_links = "\n".join(
        f'<li><a href="/releases/{html.escape(version, quote=True)}/schemas/{html.escape(sf.name, quote=True)}"><code>{html.escape(sf.name)}</code></a> '
        f'<span style="color:var(--fg-muted);font-size:0.84rem;">(<code>$id</code> live)</span></li>'
        for sf in wire_schema_files
    )
    harness_schema_links = "\n".join(
        f'<li><a href="/releases/{html.escape(version, quote=True)}/schemas/{html.escape(sf.name, quote=True)}"><code>{html.escape(sf.name)}</code></a> '
        f'<span style="color:var(--fg-muted);font-size:0.84rem;">(conformance harness contract, <code>$id</code> live)</span></li>'
        for sf in harness_schema_files
    )
    registry_links = "\n".join(
        f'<li><a href="/releases/{html.escape(version, quote=True)}/registry/{html.escape(rf.name, quote=True)}"><code>{html.escape(rf.name)}</code></a></li>'
        for rf in registry_files
    )
    vector_rows = []
    for vf in vector_files:
        raw = vf.read_bytes()
        meta = json.loads(raw.decode("utf-8"))
        sha = hashlib.sha256(raw).hexdigest()
        if vf.name in external_vector_urls:
            v_link = (
                f'<a href="{html.escape(external_vector_urls[vf.name], quote=True)}" target="_blank" rel="noopener">'
                f'<code>{html.escape(vf.name)}</code></a> '
                f'<span style="color:var(--fg-muted);font-size:0.84rem;">(GitHub raw)</span>'
            )
        else:
            v_link = f'<a href="/releases/{html.escape(version, quote=True)}/vectors/{html.escape(vf.name, quote=True)}"><code>{html.escape(vf.name)}</code></a>'
        vector_rows.append(
            f"<tr><td>{v_link}</td>"
            f"<td>{len(raw):,} B</td>"
            f"<td><code>{sha[:16]}…</code></td>"
            f'<td>{html.escape(meta.get("description", ""))}</td></tr>'
        )

    index_body = f"""
<section class="hero">
  <span class="badge">Protocol Specification &middot; {html.escape(version)}</span>
  <h1>Sovereign identity, contracts, and UTXO-revocable grants.</h1>
  <p class="lead">
    SealLink is an open protocol enabling people, organizations, and autonomous software agents to register
    sovereign identities, verifiable credentials, bilateral contracts, and fine-grained powers of attorney
    that any verifier can validate independently on its own ledger node — even when the issuer is offline.
  </p>
  <div class="btn-row">
    <a class="btn btn-primary" href="/spec/SPEC-00-architecture.html">Read SPEC-00 Architecture</a>
    <a class="btn" href="/spec/SPEC-00-architecture.html#why-seallink">Why SealLink? &rarr;</a>
    {f'<a class="btn" href="/decisions/">Decisions ({len(decision_files)} ADRs)</a>' if decision_files else ""}
    <a class="btn" href="/releases/{html.escape(version)}/seallink-spec-{html.escape(version)}.html">Full Single-Page HTML / PDF</a>
    <a class="btn" href="/releases/{html.escape(version)}/{html.escape(md_name)}">Single-File Markdown</a>
    <a class="btn" href="https://github.com/relux-works/seallink-spec" target="_blank" rel="noopener">Source on GitHub</a>
  </div>
</section>

<section class="metrics">
  <div class="metric-card"><div class="metric-num">{len(spec_files)} + {len(profile_files)}</div><div class="metric-label">Core Specs &amp; Standard Profiles</div></div>
  <div class="metric-card"><div class="metric-num">{len(reg_obj["types"])}</div><div class="metric-label">Canonical Object Types</div></div>
  <div class="metric-card"><div class="metric-num">{len(executed_ref_codes)}/{len(reg_ref_codes)}</div><div class="metric-label">Refusal Codes Executed in CI</div></div>
  <div class="metric-card"><div class="metric-num">{len(wire_schema_files)}</div><div class="metric-label">Draft 2020-12 Wire Schemas</div></div>
  <div class="metric-card"><div class="metric-num">{len(vector_files)}</div><div class="metric-label">Executable Vector Suites</div></div>
</section>

<h2 id="specifications">1. Normative Core Specifications</h2>
<div class="table-wrap">
  <table>
    <thead><tr><th>Document</th><th>Scope</th><th>Maturity</th></tr></thead>
    <tbody>
      {"".join(spec_rows)}
    </tbody>
  </table>
</div>

<h2 id="modules">2. Optional Conformance Modules</h2>
<p style="color:var(--fg-muted);">
  Independently declarable v1.0 conformance modules (<a href="/docs/CONFORMANCE.html"><code>CONFORMANCE.md &sect;1.1</code></a>, fail-closed <code>ACTION_UNSUPPORTED</code> when disabled) plus reserved post-v1.0 SLIP extension slots.
</p>
<div class="table-wrap">
  <table>
    <thead><tr><th>Module Tag</th><th>Specification</th><th>Scope</th><th>Status</th></tr></thead>
    <tbody>
      {module_rows_html}
    </tbody>
  </table>
</div>

<h2 id="profiles">3. Standard Domain Profiles (v1.0 Decided)</h2>
<p style="color:var(--fg-muted);">
  Normative, Draft 2020-12 schema-validated, and vector-verified domain profiles bundled in SealLink v1.0 releases.
</p>
<div class="grid-2">
  {"".join(profile_cards)}
</div>
{f'''
<h2 id="draft-profiles">4. Draft &amp; Exploratory Extension Profiles (Non-Normative)</h2>
<p style="color:var(--fg-muted);">
  Exploratory design blueprints illustrating real-world protocols built cleanly over SealLink v1.0 Core (candidates for post-v1.0 SLIPs; <strong>not</strong> part of v1.0 Core conformance).
</p>
<div class="grid-2">
  {"".join(draft_profile_cards)}
</div>
''' if draft_profile_cards else ""}
{f'''
<h2 id="decisions">5. Architecture Decision Records (Non-Normative)</h2>
<p style="color:var(--fg-muted);">
  Design decisions across the protocol drafts, independent audits and clean-room implementations — documenting what was chosen, what was rejected, accepted trade-offs, and <code>v2</code>/SLIP paths (<strong>excluded</strong> from normative release bundles).
</p>
<div class="grid-2">
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter A &middot; ADR-001&ndash;ADR-008</span></div>
    <h3><a href="/decisions/#chapter-a-architecture-l1-ledger-and-threat-model">Architecture, L1 Ledger &amp; Threat Model</a></h3>
    <p>Namecoin v1 &amp; multi-chain isolation, institutional neutrality, 3-valued verdicts, UTXO seals, Witness Profile W, TRUC/P2A, forward-only opcodes, SSRF locators, and salted SHA-256 vs. ZK.</p>
  </div>
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter B &middot; ADR-009&ndash;ADR-015</span></div>
    <h3><a href="/decisions/#chapter-b-wire-format-cryptography-and-schemas">Wire Format, Cryptography &amp; Schemas</a></h3>
    <p>Restricted JCS, 3 separated object hashes (<code>id</code>, BIP-340 tagged <code>digest</code>, <code>content_addr</code>), 4 Core <code>mti_v1</code> algorithms + optional <code>webauthn-fido2</code>, strict key-role separation, portable 3-stage pipeline, 10 SSOT registries, and 7-predicate algebra.</p>
  </div>
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter C &middot; ADR-016&ndash;ADR-023</span></div>
    <h3><a href="/decisions/#chapter-c-identity-manifests-and-guardianship-spec-03-and-spec-04">Identity, Manifests &amp; Guardianship</a></h3>
    <p>Unified sparse masked Merkle sets, 520B <code>name_value</code> budget, <code>sets.auth</code> &amp; zero-authority Nostr, Core guardianship &amp; one-way capacity, two-stage succession, 78B <code>0x0c</code> &amp; 82B <code>0x13</code> rebind, and policy-scoped <code>0x0b</code>.</p>
  </div>
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter D &middot; ADR-024&ndash;ADR-028</span></div>
    <h3><a href="/decisions/#chapter-d-contracts-attestations-0x14-logs-and-tier-2-spv-spec-05-and-artifact">Contracts, Attestations, 0x14 Logs &amp; Tier-2 SPV</a></h3>
    <p>Separate attestation types &amp; evidentiary rulings, script-derived termination, 3-mode <code>0x14</code> fraud &amp; transitive RBF state ID, mandatory SPV checkpoint, and content-agnostic <code>release/1</code> Gatekeeper.</p>
  </div>
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter E &middot; ADR-029&ndash;ADR-033</span></div>
    <h3><a href="/decisions/#chapter-e-grants-delegation-quotas-journal-and-services-spec-06-and-spec-07">Grants, Delegation, Quotas, Journal &amp; Services</a></h3>
    <p>Depth-2 <code>row</code> coins &amp; <code>R8.5</code>/<code>R8.6</code> pools, two-phase execution &amp; 1-to-1 receipts, normative fenced journal &amp; <code>record_head</code>, four-proof migration, Contour A screening, and bearer sessions.</p>
  </div>
  <div class="card">
    <div style="margin-bottom:6px;"><span class="badge">Chapter F &middot; ADR-034&ndash;ADR-038</span></div>
    <h3><a href="/decisions/#chapter-f-profiles-modularity-operations-and-conformance">Profiles, Modularity, Operations &amp; Conformance</a></h3>
    <p>5 isolated optional modules vs. 12 exploratory drafts, bounded stateless walk ceilings, canonical key specs, 4-stage maturity &amp; read-only cold observer, and triple-file 100% AST mutation audits.</p>
  </div>
</div>
<div class="btn-row" style="margin-bottom:32px;">
  <a class="btn btn-primary" href="/decisions/">Browse All {len(decision_files)} Architecture Decision Records &rarr;</a>
</div>
''' if decision_files else ""}

<h2 id="schemas">Live JSON Schemas (Draft 2020-12) &amp; Registries</h2>
<p style="color:var(--fg-muted);">
  Every schema below is served at its canonical <code>$id</code> URI under
  <code>https://seallink.org/releases/{html.escape(version)}/schemas/</code> with CORS enabled and immutable caching.
</p>
<div class="grid-2">
  <div class="card">
    <h3>Normative Wire JSON Schemas ({len(wire_schema_files)})</h3>
    <ul style="margin:8px 0 0;padding-left:20px;">{schema_links}</ul>
    {f'<h3 style="margin-top:20px;">Conformance Harness Schema</h3><ul style="margin:8px 0 0;padding-left:20px;">{harness_schema_links}</ul>' if harness_schema_links else ''}
  </div>
  <div class="card">
    <h3>Machine-Readable Registries ({len(registry_files)})</h3>
    <ul style="margin:8px 0 0;padding-left:20px;">{registry_links}</ul>
    <h3 style="margin-top:20px;">Governance &amp; Guides</h3>
    <ul style="margin:8px 0 0;padding-left:20px;">
      <li><a href="/docs/CONFORMANCE.html">Conformance Requirements</a></li>
      <li><a href="/docs/OPEN-QUESTIONS.html">Open Questions &amp; Provisional Constants</a></li>
      <li><a href="/docs/SLIP-TEMPLATE.html">SLIP Extension Template</a></li>
      {f'<li><a href="/decisions/">Architecture Decision Records ({len(decision_files)} ADRs, Non-Normative)</a></li>' if decision_files else ""}
      {guide_nav}
      {handoff_nav}
      {trace_nav}
      <li><a href="/docs/CHANGELOG.html">Changelog</a></li>
    </ul>
  </div>
</div>

<h2 id="vectors">Executable Conformance Vectors</h2>
<div class="table-wrap">
  <table>
    <thead><tr><th>Suite</th><th>Size</th><th>SHA-256</th><th>Coverage</th></tr></thead>
    <tbody>
      {"".join(vector_rows)}
    </tbody>
  </table>
</div>

<h2 id="release-artifacts">Release Checksums</h2>
<pre><code>{bundle_sha}  {html.escape(md_name)}
{full_html_sha}  {html.escape(html_name)}</code></pre>
"""
    if archived_releases:
        arch_rows = "\n".join(
            f'<tr><td><a href="/releases/{html.escape(t)}/"><code>{html.escape(t)}</code></a></td>'
            f'<td><a href="/releases/{html.escape(t)}/schemas/common.schema.json"><code>/releases/{html.escape(t)}/schemas/…</code></a> ({len(sfiles)} schemas)</td>'
            f'<td><a href="/releases/{html.escape(t)}/registry/object-types.json"><code>/releases/{html.escape(t)}/registry/…</code></a></td>'
            f'<td>{_archive_link(t)}</td></tr>'
            for t, sfiles, _ in reversed(archived_releases)
        )
        index_body += (
            '\n<h2 id="archived-releases">Archived Immutable Releases</h2>\n'
            '<p style="color:var(--fg-muted);">Previously published release <code>$id</code> schema, registry, and vector endpoints remain preserved verbatim:</p>\n'
            '<div class="table-wrap"><table>'
            '<thead><tr><th>Tag</th><th>Schemas</th><th>Registries</th><th>Release</th></tr></thead>'
            f'<tbody>{arch_rows}</tbody></table></div>\n'
        )
    index_html = _page("SealLink Protocol Specification", version, index_body)
    _check_html_ids_and_frags(index_html, "index.html")
    if decisions_index_ids:
        for d_frag in re.findall(r'href="/decisions/#([^"]+)"', index_html):
            if d_frag not in decisions_index_ids:
                raise RuntimeError(f"Broken /decisions/ fragment link on index.html: #{d_frag}")
    (out_dir / "index.html").write_text(index_html, encoding="utf-8")

    # 6b. Emit per-release index pages (/releases/<version>/index.html, /releases/<prev_tag>/index.html, /releases/index.html)
    cur_rel_body = (
        '<section class="hero">'
        f'<span class="badge">Immutable Release {html.escape(version)}</span>'
        f'<h1>SealLink Release {html.escape(version)}</h1>'
        '<p class="lead">Canonical immutable schemas, registries, conformance vectors, and standalone specification bundles for this release.</p>'
        '<div class="btn-row">'
        f'<a class="btn btn-primary" href="/releases/{html.escape(version)}/{html.escape(html_name)}">Full HTML / PDF</a>'
        f'<a class="btn" href="/releases/{html.escape(version)}/{html.escape(md_name)}">Single-File Markdown</a>'
        f'<a class="btn" href="https://github.com/relux-works/seallink-spec/releases/tag/{html.escape(version)}" target="_blank" rel="noopener">GitHub Release</a>'
        '</div></section>\n'
        f'<h2>Normative Wire Schemas ({len(wire_schema_files)})</h2><ul>{schema_links}</ul>\n'
        + (f'<h2>Conformance Harness Schema</h2><ul>{harness_schema_links}</ul>\n' if harness_schema_links else '')
        + f'<h2>Registries ({len(registry_files)})</h2><ul>{registry_links}</ul>\n'
        f'<h2>Conformance Vectors ({len(vector_files)})</h2><div class="table-wrap"><table>'
        f'<thead><tr><th>Suite</th><th>Size</th><th>SHA-256</th><th>Summary</th></tr></thead><tbody>{"".join(vector_rows)}</tbody></table></div>\n'
        f'<h2>Release Checksums</h2><pre><code>{bundle_sha}  {html.escape(md_name)}\n{full_html_sha}  {html.escape(html_name)}</code></pre>\n'
    )
    (rel_base / "index.html").write_text(
        _page(f"SealLink {version}", version, cur_rel_body), encoding="utf-8"
    )
    # 6c. Emit browsable schema directory index pages (/releases/<ver>/schemas/index.html, /schemas/index.html, archived)
    schemas_idx_body = (
        '<section class="hero">'
        f'<span class="badge">JSON Schemas &middot; {html.escape(version)}</span>'
        f'<h1>Draft 2020-12 JSON Schemas ({len(wire_schema_files)} wire{f" + {len(harness_schema_files)} runner-contract" if harness_schema_files else ""})</h1>'
        f'<p class="lead">Canonical live <code>$id</code> endpoints under <code>https://seallink.org/releases/{html.escape(version)}/schemas/</code>.</p>'
        '<div class="btn-row">'
        f'<a class="btn btn-primary" href="/releases/{html.escape(version)}/">Release {html.escape(version)}</a>'
        '<a class="btn" href="/">Home</a>'
        '</div></section>\n'
        f'<h2>Normative Wire Schemas ({len(wire_schema_files)})</h2><ul>{schema_links}</ul>\n'
        + (f'<h2>Conformance Harness Schema</h2><ul>{harness_schema_links}</ul>\n' if harness_schema_links else '')
    )
    (rel_base / "schemas" / "index.html").write_text(
        _page(f"SealLink Schemas ({version})", version, schemas_idx_body), encoding="utf-8"
    )
    (out_dir / "schemas" / "index.html").write_text(
        _page(f"SealLink Schemas ({version})", version, schemas_idx_body), encoding="utf-8"
    )
    for prev_tag, prev_schemas, prev_ext_vectors in archived_releases:
        pdir = out_dir / "releases" / prev_tag
        ps_links = "".join(
            f'<li><a href="/releases/{html.escape(prev_tag)}/schemas/{html.escape(s)}"><code>{html.escape(s)}</code></a></li>'
            for s in prev_schemas
        )
        if (pdir / "schemas").is_dir():
            ps_idx_body = (
                '<section class="hero">'
                f'<span class="badge">Archived Schemas &middot; {html.escape(prev_tag)}</span>'
                f'<h1>Draft 2020-12 JSON Schemas ({len(prev_schemas)})</h1>'
                f'<p class="lead">Preserved immutable <code>$id</code> endpoints for release <code>{html.escape(prev_tag)}</code>.</p>'
                '<div class="btn-row">'
                f'<a class="btn btn-primary" href="/releases/{html.escape(prev_tag)}/">Release {html.escape(prev_tag)}</a>'
                f'<a class="btn" href="/releases/{html.escape(version)}/schemas/">Latest ({html.escape(version)})</a>'
                '</div></section>\n'
                f'<ul>{ps_links}</ul>\n'
            )
            (pdir / "schemas" / "index.html").write_text(
                _page(f"SealLink Schemas ({prev_tag})", version, ps_idx_body), encoding="utf-8"
            )
        pr_files = sorted((pdir / "registry").glob("*.json")) if (pdir / "registry").is_dir() else []
        pr_links = "".join(
            f'<li><a href="/releases/{html.escape(prev_tag)}/registry/{html.escape(f.name)}"><code>{html.escape(f.name)}</code></a></li>'
            for f in pr_files
        )
        pv_files = sorted((pdir / "vectors").glob("*.json")) if (pdir / "vectors").is_dir() else []
        pv_items: list[tuple[str, str]] = [
            (
                f.name,
                f'<li><a href="/releases/{html.escape(prev_tag)}/vectors/{html.escape(f.name)}"><code>{html.escape(f.name)}</code></a></li>',
            )
            for f in pv_files
        ] + [
            (
                fname,
                f'<li><a href="{html.escape(raw_url)}" target="_blank" rel="noopener"><code>{html.escape(fname)}</code></a> '
                f'<span style="color:var(--fg-muted);font-size:0.84rem;">(GitHub raw)</span></li>',
            )
            for fname, raw_url in prev_ext_vectors
        ]
        pv_items.sort(key=lambda pair: pair[0])
        pv_links = "".join(item for _, item in pv_items)
        prev_md_f = pdir / f"seallink-spec-{prev_tag}.md"
        prev_html_f = pdir / f"seallink-spec-{prev_tag}.html"
        prev_runners_f = pdir / "vectors" / "RUNNERS.md"
        prev_btns = [
            f'<a class="btn btn-primary" href="/releases/{html.escape(version)}/">Latest ({html.escape(version)})</a>',
        ]
        if prev_html_f.is_file():
            prev_btns.append(f'<a class="btn" href="/releases/{html.escape(prev_tag)}/{html.escape(prev_html_f.name)}">Full HTML / PDF</a>')
        if prev_md_f.is_file():
            prev_btns.append(f'<a class="btn" href="/releases/{html.escape(prev_tag)}/{html.escape(prev_md_f.name)}">Single-File Markdown</a>')
        if prev_runners_f.is_file():
            prev_btns.append(f'<a class="btn" href="/releases/{html.escape(prev_tag)}/vectors/RUNNERS.md">RUNNERS.md</a>')
        prev_btns.append(_archive_link(prev_tag))
        prev_body = (
            '<section class="hero">'
            f'<span class="badge">Archive {html.escape(prev_tag)}</span>'
            f'<h1>SealLink {html.escape(prev_tag)}</h1>'
            '<p class="lead">Preserved immutable schemas, registries, conformance vectors, RUNNERS.md, SHA256SUMS, and standalone specification bundles for this historical release.</p>'
            f'<div class="btn-row">{"".join(prev_btns)}</div></section>\n'
            f'<h2>Schemas ({len(prev_schemas)})</h2><ul>{ps_links}</ul>\n'
            f'<h2>Registries ({len(pr_files)})</h2><ul>{pr_links}</ul>\n'
            f'<h2>Conformance Vectors ({len(pv_items)})</h2><ul>{pv_links}</ul>\n'
        )
        (pdir / "index.html").write_text(
            _page(f"SealLink {prev_tag}", version, prev_body), encoding="utf-8"
        )
    all_rel_rows = [
        f'<tr><td><a href="/releases/{html.escape(version)}/"><code>{html.escape(version)}</code></a> (current)</td>'
        f'<td>{len(wire_schema_files)} wire{f" + {len(harness_schema_files)} harness" if harness_schema_files else ""} schemas</td>'
        f'<td><a href="https://github.com/relux-works/seallink-spec/releases/tag/{html.escape(version)}" target="_blank" rel="noopener">GitHub Release</a></td></tr>'
    ] + [
        f'<tr><td><a href="/releases/{html.escape(t)}/"><code>{html.escape(t)}</code></a></td>'
        f'<td>{len(sfiles)} schemas</td>'
        f'<td>{_archive_link(t)}</td></tr>'
        for t, sfiles, _ in reversed(archived_releases)
    ]
    rel_idx_body = (
        '<section class="hero"><span class="badge">Releases</span>'
        '<h1>SealLink Specification Releases</h1>'
        '<p class="lead">Immutable published specification releases and preserved historical <code>$id</code> endpoints.</p></section>\n'
        '<div class="table-wrap"><table><thead><tr><th>Tag</th><th>Schemas</th><th>GitHub</th></tr></thead>'
        f'<tbody>{"".join(all_rel_rows)}</tbody></table></div>\n'
    )
    (out_dir / "releases" / "index.html").write_text(
        _page("SealLink Releases", version, rel_idx_body), encoding="utf-8"
    )

    # 7. Cloudflare Pages _headers:
    # - NEVER put wildcard Content-Type overrides on /releases/*, /schemas/*, /registry/*, or /vectors/*,
    #   so 404.html ALWAYS serves text/html; charset=utf-8 for nonexistent paths.
    # - Emit exact per-file Content-Type: application/schema+json; charset=utf-8 ONLY for existing
    #   *.schema.json files, staying strictly within Cloudflare Pages' 100-rule limit.
    header_blocks: list[str] = [
        "/*\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n  Content-Security-Policy: default-src 'self'; script-src 'unsafe-hashes' 'sha256-MguIPR6qNR8D3B+eAlK+bIRTZe8t3wkOY4B/56Me9FU='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "/releases/*\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=31536000, immutable",
        "/releases/index.html\n  Cache-Control: public, max-age=300",
        "/schemas/*\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=300",
        "/conformance/schemas/*\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=300",
        "/registry/*\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=300",
        "/.well-known/seallink/*\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=31536000, immutable",
    ]
    for handoff_rel in (*handoffs, traces_rel):
        header_blocks.append(
            f"/releases/{version}/{handoff_rel}\n  Content-Type: application/json; charset=utf-8"
        )
        header_blocks.append(
            f"/{handoff_rel}\n  Content-Type: application/json; charset=utf-8\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=300"
        )
    if (out_dir / ".well-known" / "nostr.json").is_file():
        header_blocks.append(
            "/.well-known/nostr.json\n  Content-Type: application/json; charset=utf-8\n  Access-Control-Allow-Origin: *\n  Cache-Control: public, max-age=300"
        )
    for sf in schema_files:
        header_blocks.append(
            f"/releases/{version}/schemas/{sf.name}\n  Content-Type: application/schema+json; charset=utf-8"
        )
    for sf in schema_files:
        header_blocks.append(
            f"/schemas/{sf.name}\n  Content-Type: application/schema+json; charset=utf-8"
        )
    # D19-FIX-19 + D22-FIX-14: Emit exact application/schema+json Content-Type for all conformance/schemas/*.schema.json!
    for csf in conformance_schema_files:
        header_blocks.append(
            f"/releases/{version}/conformance/schemas/{csf.name}\n  Content-Type: application/schema+json; charset=utf-8"
        )
        header_blocks.append(
            f"/conformance/schemas/{csf.name}\n  Content-Type: application/schema+json; charset=utf-8"
        )
    # Add exact application/schema+json rules for newest archived releases while staying <= 95 rules (< 100 CF limit)
    for prev_tag, prev_schemas, _ in reversed(archived_releases):
        prev_cs_dir = out_dir / "releases" / prev_tag / "conformance" / "schemas"
        prev_cs_names = sorted(p.name for p in prev_cs_dir.glob("*.schema.json")) if prev_cs_dir.is_dir() else []
        need_rules = len(prev_schemas) + len(prev_cs_names)
        if len(header_blocks) + need_rules <= 95:
            for sname in prev_schemas:
                header_blocks.append(
                    f"/releases/{prev_tag}/schemas/{sname}\n  Content-Type: application/schema+json; charset=utf-8"
                )
            for csname in prev_cs_names:
                header_blocks.append(
                    f"/releases/{prev_tag}/conformance/schemas/{csname}\n  Content-Type: application/schema+json; charset=utf-8"
                )
    if len(header_blocks) > 100:
        raise RuntimeError(f"Cloudflare Pages _headers exceeds 100-rule limit ({len(header_blocks)})")
    headers_txt = "\n\n".join(header_blocks) + "\n"
    (out_dir / "_headers").write_text(headers_txt, encoding="utf-8")

    # 8. Also write explicit 404.html (prevents Cloudflare Pages SPA 200 fallback on missing paths),
    # _redirects (canonicalize www -> apex + 302 redirects for >24 MiB vectors), and robots.txt
    not_found_body = (
        '<section class="hero">'
        '<span class="badge">HTTP 404</span>'
        '<h1>Resource Not Found</h1>'
        '<p class="lead">The requested SealLink specification document, schema, registry, or vector artifact does not exist at this path.</p>'
        '<div class="btn-row">'
        '<a class="btn btn-primary" href="/">Return to SealLink Home</a>'
        f'<a class="btn" href="/releases/{html.escape(version)}/seallink-spec-{html.escape(version)}.html">Current Specification ({html.escape(version)})</a>'
        '</div>'
        '</section>'
    )
    (out_dir / "404.html").write_text(
        _page("404 Not Found", version, not_found_body), encoding="utf-8"
    )
    redirect_lines = ["https://www.seallink.org/* https://seallink.org/:splat 301"]
    for site_path, raw_url in external_redirects:
        redirect_lines.append(f"{site_path} {raw_url} 302")
    (out_dir / "_redirects").write_text("\n".join(redirect_lines) + "\n", encoding="utf-8")
    (out_dir / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")

    # 9. Pre-flight check: enforce Cloudflare Pages hard 25 MiB per-file asset ceiling
    file_count = 0
    max_file_bytes = 0
    max_file_rel = ""
    for p in out_dir.rglob("*"):
        if not p.is_file():
            continue
        file_count += 1
        sz = p.stat().st_size
        if sz > max_file_bytes:
            max_file_bytes = sz
            max_file_rel = str(p.relative_to(out_dir))
        if sz >= CF_PAGES_HARD_MAX_FILE_BYTES:
            raise RuntimeError(
                f"Cloudflare Pages asset {p.relative_to(out_dir)} is {sz:,} bytes "
                f"(>= {CF_PAGES_HARD_MAX_FILE_BYTES:,} byte 25 MiB limit)"
            )

    return {
        "version": version,
        "out_dir": str(out_dir),
        "files": file_count,
        "bundle_sha256": bundle_sha,
        "archived_releases": [t for t, _, _ in archived_releases],
        "header_rules": len(header_blocks),
        "externalized_vectors": len(external_redirects),
        "max_file_bytes": max_file_bytes,
        "max_file_rel": max_file_rel,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static website & live schema host for seallink.org.")
    parser.add_argument("--version", default="v1.0.0-draft.29", help="Release version label (e.g. v1.0.0-draft.29)")
    parser.add_argument("--root", default=str(ROOT), help="Repository root containing spec/, schemas/, registry/, vectors/, tools/")
    parser.add_argument("--out", default=None, help="Output directory for generated static site (default: <root>/site)")
    parser.add_argument(
        "--archive-tags",
        default="auto",
        help="Historical tags to preserve under /releases/<tag>/. Auto discovers tags; 'none' disables archives; "
             "a comma-separated list selects tags explicitly. Every non-draft tag must pass the release gate, "
             "and every draft tag must be an ancestor of the trusted main ref.",
    )
    parser.add_argument(
        "--verify-signers",
        default=None,
        help="Optional ALLOWED_SIGNERS file used to fail-closed verify archived git tags via git tag -v",
    )
    args = parser.parse_args()

    repo_root = Path(args.root).resolve()
    out_dir = Path(args.out) if args.out else (repo_root / "site")
    info = build_site(
        args.version,
        out_dir,
        archive_tags=args.archive_tags,
        root=repo_root,
        verify_signers=args.verify_signers,
    )
    print(
        f"Built seallink.org static site ({info['files']} files, version={info['version']}, "
        f"archived={len(info['archived_releases'])}, header_rules={info['header_rules']}, "
        f"externalized_vectors={info['externalized_vectors']}, "
        f"max_file={info['max_file_bytes']:,} B [{info['max_file_rel']}], "
        f"bundle_sha256={info['bundle_sha256']}) -> {info['out_dir']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
