#!/usr/bin/env python3
"""
Deterministic single-file Markdown bundle builder for the SealLink Specification.

Compiles the complete modular specification (SPEC-00..07, standard profiles,
conformance & open questions, SLIP template, machine-readable registries,
JSON Schemas, informative guides, and rule inventory) into one self-contained
Markdown document suitable for archival, offline reading, and LLM/agent ingestion.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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


def shift_headings(markdown: str, shift: int = 1) -> str:
    """Shift Markdown ATX headings outside fenced code blocks by `shift` levels (capped at 6)."""
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in markdown.splitlines():
        stripped = line.lstrip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and stripped[len(marker):].strip() == "":
                in_fence = False
            out.append(line)
            continue

        if not in_fence:
            h_match = re.match(r"^(#{1,6})(\s+.*)$", line)
            if h_match:
                level = min(6, len(h_match.group(1)) + shift)
                out.append("#" * level + h_match.group(2))
                continue

        out.append(line)

    return "\n".join(out).rstrip() + "\n"


def first_heading(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return path.name


def github_anchor(heading: str) -> str:
    m_custom = re.search(r"\s*\{#([A-Za-z0-9_-]+)\}\s*$", heading)
    if m_custom:
        return m_custom.group(1)
    s = heading.strip().lower()
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r"\s+", "-", s)
    return s


def _normative_registry_files(root: Path = ROOT, *, allow_historical: bool = False) -> list[Path]:
    reg_dir = root / "registry"
    actual = sorted(p.name for p in reg_dir.glob("*.json"))
    expected = sorted(NORMATIVE_REGISTRIES)
    if not allow_historical and actual != expected:
        raise RuntimeError(
            f"registry/ mismatch against 11-registry normative allowlist: actual={actual}, expected={expected}"
        )
    files: list[Path] = []
    for name in (actual if allow_historical else expected):
        p = reg_dir / name
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not allow_historical and isinstance(doc, dict) and doc.get("status") == "exploratory-draft":
            raise RuntimeError(f"Exploratory draft registry forbidden inside normative registry/: {name}")
        files.append(p)
    return files


def _assert_no_repo_symlinks(root: Path) -> None:
    """D21-FIX-30 (R20-6 M-04): Reject symlinks across ALL repository content trees before reading or publishing."""
    root_res = root.resolve()
    wk = root / "well-known"
    if wk.exists() or wk.is_symlink():
        if wk.is_symlink():
            raise RuntimeError(f"Symlink forbidden at well-known/: {wk}")
        wk_res = wk.resolve()
        for p in sorted(wk.rglob("*")):
            if p.is_symlink():
                raise RuntimeError(f"Symlink forbidden inside well-known/: {p}")
            if not p.resolve().is_relative_to(wk_res):
                raise RuntimeError(f"Path traversal outside well-known/: {p}")
    for sub in ("spec", "profiles", "registry", "schemas", "conformance", "guides", "archive", "vectors", "decisions"):
        d = root / sub
        if d.is_symlink():
            raise RuntimeError(f"Symlink forbidden at repository directory {sub}/: {d}")
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_symlink():
                    raise RuntimeError(f"Symlink forbidden inside repository content {sub}/: {p}")
                if not p.resolve().is_relative_to(root_res):
                    raise RuntimeError(f"Path traversal outside repository root in {sub}/: {p}")
    for fname in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "SLIP-TEMPLATE.md", "CHANGELOG.md", "README.md", "LICENSE.md", "ALLOWED_SIGNERS"):
        fp = root / fname
        if fp.is_symlink():
            raise RuntimeError(f"Symlink forbidden at repository file {fname}: {fp}")
        if fp.exists() and not fp.resolve().is_relative_to(root_res):
            raise RuntimeError(f"Path traversal outside repository root at {fname}: {fp}")


def guide_sources(root: Path) -> list[Path]:
    return sorted(p for p in (root / "guides").glob("GUIDE-*.md") if not p.is_symlink() and p.is_file())


def build_bundle(version: str, root: Path = ROOT, *, allow_historical_registries: bool = False) -> str:
    root = root.resolve()
    _assert_no_repo_symlinks(root)
    spec_files = sorted((root / "spec").glob("SPEC-*.md"))
    profile_files = sorted((root / "profiles").glob("PROFILE-*.md"))
    governance_files = [
        p for p in (root / "CONFORMANCE.md", root / "OPEN-QUESTIONS.md", root / "SLIP-TEMPLATE.md")
        if p.exists()
    ]
    registry_files = _normative_registry_files(root, allow_historical=allow_historical_registries)
    wire_schema_files = sorted(p for p in (root / "schemas").glob("*.schema.json") if p.name != "runner-contract.schema.json")
    # D19-FIX-19 + D22-FIX-14: Dynamically include companion conformance schemas (runner-contract + conformance/schemas/*.schema.json)!
    conformance_schema_files = [
        p
        for p in (
            [root / "schemas" / "runner-contract.schema.json"]
            + sorted((root / "conformance" / "schemas").glob("*.schema.json"))
        )
        if p.is_file()
    ]
    schema_files = wire_schema_files + conformance_schema_files
    runners_file = root / "vectors" / "RUNNERS.md"
    guide_files = guide_sources(root)
    inventory_file = root / "archive" / "rule-inventory.md"
    vector_files = sorted((root / "vectors").glob("*.json"))
    # Current-release bundles must retain all v2 schemas and suites; archived releases keep
    # their original corpus through the existing explicit historical build path.
    if not allow_historical_registries:
        for required in ("schemas/wire-v2.schema.json", "schemas/name-value-v2.schema.json",
                         "vectors/pqc-wire-v2.json", "vectors/controller-continuity-v2.json",
                         "schemas/core-v2.schema.json", "vectors/core-authority-v2.json",
                         "schemas/notarization-v2.schema.json", "schemas/modules-v2.schema.json",
                         "vectors/product-modules-v2.json", "vectors/curator-interop-v2.json",
                         "guides/GUIDE-01-custody-and-signers.md", "guides/GUIDE-02-protocol-scenarios.md",
                         "guides/GUIDE-03-curator-v2-interop.md"):
            if not (root / required).is_file():
                raise RuntimeError(f"Missing current-release bundle artifact: {required}")
        if len(schema_files) != 22:
            raise RuntimeError(f"Current-release bundle requires exactly 22 schemas, found {len(schema_files)}")
        if len(vector_files) != 16:
            raise RuntimeError(f"Current-release bundle requires exactly 16 vector suites, found {len(vector_files)}")

    parts: list[str] = []

    # Title & front matter
    parts.append(f"# SealLink Protocol Specification ({version})\n")
    parts.append(
        "> **Single-File Release Bundle** — compiled deterministically from the modular "
        "`relux-works/seallink-spec` repository.\n"
        "> **Authors:** Ivan Oparin, Alexey Grigorev  \n"
        "> **License:** Prose under CC BY 4.0; registries, schemas, vectors, and tooling under MIT.\n"
    )

    # Table of Contents (bold part labels avoid duplicate heading anchors with Part I..VI body sections)
    toc: list[str] = ["## Table of Contents\n"]
    toc.append("**Part I — Normative Core Specifications**")
    for p in spec_files:
        title = first_heading(p)
        toc.append(f"- [{title}](#{github_anchor(title)}) (`{p.relative_to(root)}`)")

    if profile_files:
        toc.append("\n**Part II — Standard Profiles**")
        for p in profile_files:
            title = first_heading(p)
            toc.append(f"- [{title}](#{github_anchor(title)}) (`{p.relative_to(root)}`)")

    if governance_files:
        toc.append("\n**Part III — Conformance, Open Questions, and SLIP Governance**")
        for p in governance_files:
            title = first_heading(p)
            toc.append(f"- [{title}](#{github_anchor(title)}) (`{p.relative_to(root)}`)")

    toc.append("\n**Part IV — Machine-Readable Registries (Normative SSOT)**")
    for p in registry_files:
        heading = f"Registry: {p.name}"
        toc.append(f"- [{heading}](#{github_anchor(heading)}) (`{p.relative_to(root)}`)")

    toc.append("\n**Part V — Formal Wire & Conformance JSON Schemas (Normative SSOT)**")
    for p in schema_files:
        heading = f"Schema: {p.name}"
        toc.append(f"- [{heading}](#{github_anchor(heading)}) (`{p.relative_to(root)}`)")

    if guide_files or runners_file.is_file():
        toc.append("\n**Part VI — Informative Implementation Guides & Conformance Runner Contract**")
        for p in guide_files:
            title = first_heading(p)
            toc.append(f"- [{title}](#{github_anchor(title)}) (`{p.relative_to(root)}`)")
        if runners_file.is_file():
            title = first_heading(runners_file)
            toc.append(f"- [{title}](#{github_anchor(title)}) (`{runners_file.relative_to(root)}`)")

    if inventory_file.exists():
        title = first_heading(inventory_file)
        toc.append("\n**Appendix A — Migration Traceability**")
        toc.append(f"- [{title}](#{github_anchor(title)}) (`{inventory_file.relative_to(root)}`)")

    if vector_files:
        toc.append("\n**Appendix B — Conformance Vector Manifest**")
        toc.append("- [Conformance Vector Manifest](#conformance-vector-manifest) (`vectors/*.json`)")

    parts.append("\n".join(toc) + "\n")

    # Part I: Core Specs
    parts.append("---\n\n## Part I — Normative Core Specifications\n")
    for p in spec_files:
        parts.append("---\n")
        parts.append(shift_headings(p.read_text(encoding="utf-8"), shift=1))

    # Part II: Profiles
    if profile_files:
        parts.append("---\n\n## Part II — Standard Profiles\n")
        for p in profile_files:
            parts.append("---\n")
            parts.append(shift_headings(p.read_text(encoding="utf-8"), shift=1))

    # Part III: Governance
    if governance_files:
        parts.append("---\n\n## Part III — Conformance, Open Questions, and SLIP Governance\n")
        for p in governance_files:
            parts.append("---\n")
            parts.append(shift_headings(p.read_text(encoding="utf-8"), shift=1))

    # Part IV: Registries
    parts.append("---\n\n## Part IV — Machine-Readable Registries (Normative SSOT)\n")
    for p in registry_files:
        parsed = json.loads(p.read_text(encoding="utf-8"))
        pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
        parts.append(f"### Registry: {p.name}\n\n*Source:* `{p.relative_to(root)}`\n\n```json\n{pretty}\n```\n")

    # Part V: Schemas
    parts.append("---\n\n## Part V — Formal Wire & Conformance JSON Schemas (Normative SSOT)\n")
    for p in schema_files:
        parsed = json.loads(p.read_text(encoding="utf-8"))
        pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
        parts.append(f"### Schema: {p.name}\n\n*Source:* `{p.relative_to(root)}`\n\n```json\n{pretty}\n```\n")

    # Part VI: Guides & Runner Contract
    if guide_files or runners_file.is_file():
        parts.append("---\n\n## Part VI — Informative Implementation Guides & Conformance Runner Contract\n")
        for p in guide_files:
            parts.append("---\n")
            parts.append(shift_headings(p.read_text(encoding="utf-8"), shift=1))
        if runners_file.is_file():
            parts.append("---\n")
            parts.append(shift_headings(runners_file.read_text(encoding="utf-8"), shift=1))

    # Appendix A: Rule Inventory
    if inventory_file.exists():
        parts.append("---\n\n## Appendix A — Migration Traceability\n")
        parts.append(shift_headings(inventory_file.read_text(encoding="utf-8"), shift=1))

    # Appendix B: Vector Manifest (hashes & descriptions of machine-verified vectors/)
    if vector_files:
        parts.append("---\n\n## Appendix B — Conformance Vector Manifest\n")
        parts.append("### Conformance Vector Manifest\n")
        parts.append("Full machine-verifiable JSON vector files live under `vectors/` in the tagged repository.\n")
        parts.append("| File | Bytes | SHA-256 | Suite Description |")
        parts.append("| --- | ---: | --- | --- |")
        for vf in vector_files:
            raw = vf.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            meta = json.loads(raw.decode("utf-8"))
            desc = meta.get("description", "")
            parts.append(f"| `vectors/{vf.name}` | {len(raw)} | `{sha}` | {desc} |")
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build single-file SealLink specification Markdown bundle.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root directory")
    parser.add_argument("--version", default="v1.0.0-draft.29", help="Release version label (e.g. v1.0.0-draft.29)")
    parser.add_argument("--out", help="Output path for bundled Markdown file")
    parser.add_argument("--sha256-out", help="Optional path to write SHA-256 checksum file")
    parser.add_argument("--check", action="store_true", help="Build twice independently in memory and verify non-empty byte-identical SHA-256 determinism (D19-FIX-19)")
    args = parser.parse_args()

    bundle = build_bundle(args.version, root=args.root)
    bundle_bytes = bundle.encode("utf-8")
    digest = hashlib.sha256(bundle_bytes).hexdigest()

    if args.check:
        if len(bundle_bytes) < 10000:
            print(f"ERROR: Bundle unexpectedly small ({len(bundle_bytes)} bytes)", file=sys.stderr)
            return 1
        bundle_2 = build_bundle(args.version, root=args.root).encode("utf-8")
        digest_2 = hashlib.sha256(bundle_2).hexdigest()
        if bundle_2 != bundle_bytes or digest_2 != digest:
            print(f"ERROR: Non-deterministic bundle build detected ({digest} != {digest_2})", file=sys.stderr)
            return 1
        print(f"OK: bundle determinism check passed (2 independent builds identical: {len(bundle_bytes)} bytes, sha256={digest})")
        return 0

    if not args.out:
        print("ERROR: --out is required unless --check is specified", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bundle_bytes)

    if args.sha256_out:
        sha_path = Path(args.sha256_out)
        sha_path.parent.mkdir(parents=True, exist_ok=True)
        sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8")

    print(f"Wrote {out_path} ({len(bundle_bytes)} bytes, sha256={digest})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
