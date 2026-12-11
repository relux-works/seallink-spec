#!/usr/bin/env python3
"""D-11 PoC (Class II, LOW): contradictory RC -> final freeze rules (SPEC-00 §5.1(5) vs CONFORMANCE.md §4 promotion policy).

SPEC-00 §5.1(5) (spec/SPEC-00-architecture.md:121) — "(strictly non-normative editorial errata outside the 41 normative
files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical)".
CONFORMANCE.md §4 (CONFORMANCE.md:70) — whole-tree allowlist: only release labels in the 41 files, the GUIDE-01 Version
line ("zero prose edits"), a fresh independent-verification.json and "non-normative `README.md` / `CHANGELOG.md` ONLY";
"Zero changes are permitted anywhere under ... `tools/**` ... `decisions/**` ... `.github/**`" and "Any change outside
this allowlist **MUST** increment to a new release candidate".

(1) Reference: tools/verify_rc1_gate.py verify_promoted_from() (whole-tree allowlist, :1158-1375; exact-path
    `_PROMO_NON_NORMATIVE_ALLOWLIST` :113 / :1319) REFUSES every candidate final below.
(2) Spec-literal models ADMIT them:
    M1 = SPEC-00 §5.1(5) literal: any file outside the 41 normative files and vectors/ may change iff every release
         hash (normative_content_sha256, vectors_tree_sha256, live_traces_sha256 + SHA256SUMS-listed evidence,
         canonical NDJSON/total_cases) and live regtest evidence stay byte-identical;
    M2 = CONFORMANCE §4 item (4) read by basename ("non-normative `README.md`"), for README.md files under
         directories that no explicit zero-change list mentions (profiles/README.md, profiles/drafts/README.md).
Exit 0 iff the contradiction reproduces (reference refuses AND a spec-literal model admits) with a clean control.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO / "tools"))
import verify_rc1_gate as G  # noqa: E402

SCRATCH = Path(os.environ.get("POC_SCRATCH", "/tmp/claude-1001/s/814118744197/scratchpad/gate"))
RC_TAG, FIN_TAG = "v1.0.0-rc1", "v1.0.0"
NONNORM = (
    "README.md", "CHANGELOG.md", "profiles/README.md", "profiles/drafts/README.md", "profiles/drafts/PROFILE-ssh-v1.md",
    "decisions/README.md", "decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md",
    "conformance/traces-regtest/README.md", ".github/workflows/release.yml",
)


def build_tree(dst: Path, dst_tag: str) -> Path:
    """Synthetic gate-valid tree (mirror of verify_rc1_gate.run_self_test §3d) + real non-normative files."""
    src = REPO
    src_bare = G.MD_VERSION_LINE_RE.search((src / "CONFORMANCE.md").read_text(encoding="utf-8")).group(2)
    src_tag, dst_bare = f"v{src_bare}", dst_tag[1:]
    for rel in G.PINNED_NORMATIVE_FILES:
        t = (src / rel).read_text(encoding="utf-8")
        if rel.endswith(".md"):
            t = G.MD_VERSION_LINE_RE.sub(rf"\g<1>{dst_bare}\g<3>", t, count=1)
            if rel == "vectors/RUNNERS.md":
                ls = t.splitlines(keepends=True)
                ls[0] = G.RUNNERS_TITLE_RE.sub(rf"\g<1>{dst_tag}\g<3>", ls[0].rstrip("\r\n"), count=1) + "\n"
                t = "".join(ls)
        elif rel.startswith("registry/"):
            t = G.REG_VERSION_LINE_RE.sub(lambda m: f"{m.group(1)}{dst_bare}{m.group(3)}" if m.group(2) == src_bare else m.group(0), t)
        elif rel.endswith(".schema.json"):
            t = G.SCHEMA_ID_LINE_RE.sub(rf'\g<1>{dst_tag}\g<3>"\g<4>', t, count=1)
            if rel.startswith("conformance/schemas/"):
                t = t.replace(f'"https://seallink.org/releases/{src_tag}/schemas/', f'"https://seallink.org/releases/{dst_tag}/schemas/')
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(t.encode("utf-8"))
    for mrel in G.PINNED_MATURITY_DOCS:
        p = dst / mrel
        p.write_bytes(G.MD_MATURITY_LINE_RE.sub(lambda m: m.group(1) + "dual-impl" + m.group(3) + m.group(0)[m.end(3) - m.start(0):], p.read_text(encoding="utf-8"), count=1).encode("utf-8"))
    g1 = dst / "guides/GUIDE-01-custody-and-signers.md"
    g1.parent.mkdir(parents=True, exist_ok=True)
    g1.write_text(G.MD_VERSION_LINE_RE.sub(rf"\g<1>{dst_bare}\g<3>", (src / "guides/GUIDE-01-custody-and-signers.md").read_text(encoding="utf-8"), count=1), encoding="utf-8")
    copies = [f"vectors/{v}" for v in G.PINNED_VECTOR_SUITES] + [
        "conformance/traces-regtest/SHA256SUMS", "conformance/traces-regtest/observed-traces.json",
        "conformance/traces-regtest/trace-07-tier2-spv-fixture.json", "conformance/traces-regtest/run_traces_regtest.py",
        "conformance/floor.json", "tools/requirements-ci.txt", *NONNORM,
    ] + [p.relative_to(src).as_posix() for p in sorted((src / "conformance/p2a-regtest").rglob("*")) if p.is_file()] + [
        p.relative_to(src).as_posix() for p in sorted((src / "tools").glob("*.py"))
    ]
    for rel in copies:
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, p)
    return dst


def hashes(root: Path, tag: str) -> dict:
    vt, suites = G.compute_vectors_digests(root)
    sums = (root / "conformance/traces-regtest/SHA256SUMS").read_bytes()
    listed = {ln.split()[1]: (root / "conformance/traces-regtest" / ln.split()[1]).read_bytes() for ln in sums.decode().splitlines() if ln.strip()}
    p2a = {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted((root / "conformance/p2a-regtest").rglob("*")) if p.is_file()}
    return {
        "normative_content_sha256": G.compute_normative_content_sha256(root, tag),
        "vectors_tree_sha256": vt, "vector_suite_sha256": suites,
        "live_traces_sha256": G._sha256_bytes((root / "conformance/traces-regtest/observed-traces.json").read_bytes()),
        "regtest_evidence": (sums, listed, p2a),
        # canonical_ndjson_sha256 / total_cases are produced by trusted refs/heads/main tools over the (identical) vectors.
    }


GUIDE01 = "guides/GUIDE-01-custody-and-signers.md"


def _changed_outside(rc: Path, fin: Path) -> list[str]:
    """Files outside the 41 normative files / vectors/ whose bytes differ (GUIDE-01 compared modulo its single
    `- **Version:**` line, whose bump BOTH documents allow)."""
    out = []
    for p in sorted(fin.rglob("*")):
        r = p.relative_to(fin).as_posix()
        if not p.is_file() or r in G.PINNED_NORMATIVE_FILES or r.startswith("vectors/") or not (rc / r).is_file():
            continue
        a, b = (rc / r).read_bytes(), p.read_bytes()
        if r == GUIDE01:
            a = G.MD_VERSION_LINE_RE.sub(r"\1X\3", a.decode(), count=1).encode()
            b = G.MD_VERSION_LINE_RE.sub(r"\1X\3", b.decode(), count=1).encode()
        if a != b:
            out.append(r)
    return out


def model_spec00(rc: Path, fin: Path) -> tuple[bool, list[str]]:
    """M1: SPEC-00 §5.1(5) literal — label-only diffs in the 41 files (normative_content_sha256 identical) and
    byte-identical hashes / live regtest evidence; anything outside the 41 normative files and vectors/ is
    'strictly non-normative editorial errata' that may land. Returns (admit, changed_outside)."""
    hr, hf = hashes(rc, RC_TAG), hashes(fin, FIN_TAG)
    return all(hr[k] == hf[k] for k in hr), _changed_outside(rc, fin)


def model_basename_readme(rc: Path, fin: Path) -> bool:
    """M2: CONFORMANCE §4 item (4) read as basename `README.md` / `CHANGELOG.md` (for dirs not named by any explicit
    zero-change list), all other promotion rules unchanged."""
    zero_change_prefixes = ("vectors/", "conformance/p2a-regtest/", "conformance/traces-regtest/", "tools/", "decisions/", ".github/")
    if not model_spec00(rc, fin)[0]:
        return False
    return all(Path(r).name in ("README.md", "CHANGELOG.md") and not r.startswith(zero_change_prefixes) for r in _changed_outside(rc, fin))


def ref_verdict(rc: Path, fin: Path) -> tuple[str, str]:
    try:
        G.verify_promoted_from(root=fin, tag=FIN_TAG, rc_root=rc, rc_tag=RC_TAG, require_rc_manifest=False)
        return "PASS", ""
    except RuntimeError as exc:
        return "REFUSE", str(exc)[:150]


def quote(path: str, needle: str) -> str:
    for i, ln in enumerate((REPO / path).read_text(encoding="utf-8").splitlines(), 1):
        if needle in ln:
            return f"{path}:{i}"
    return ""


def main() -> int:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    w = Path(tempfile.mkdtemp(prefix="d11-", dir=SCRATCH))
    lines: list[str] = []
    ok = True

    def chk(label: str, got, want) -> None:
        nonlocal ok
        ok &= got == want
        lines.append(f"  [{'PASS' if got == want else 'FAIL'}] {label}: got={got} want={want}")

    try:
        a1 = quote("spec/SPEC-00-architecture.md", "strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical")
        a2 = quote("CONFORMANCE.md", "(4) non-normative `README.md` / `CHANGELOG.md` ONLY. Zero changes are permitted anywhere under")
        chk("SPEC-00 errata clause present", bool(a1), True)
        chk("CONFORMANCE whole-tree allowlist present", bool(a2), True)
        lines.append(f"      anchors: {a1} vs {a2}")
        rc = build_tree(w / "rc1", RC_TAG)
        fin0 = build_tree(w / "v1", FIN_TAG)
        v, _ = ref_verdict(rc, fin0)
        chk("control: clean label-only promotion rc1 -> v1.0.0 (reference)", v, "PASS")

        def edit(rel: str, mut) -> Path:
            fin = w / f"v1-{len(list(w.iterdir()))}"
            shutil.copytree(fin0, fin)
            p = fin / rel
            p.write_bytes(mut(p.read_bytes()))
            return fin

        cases = [
            ("(a) tools/speclint.py comment-only typo fix", "tools/speclint.py",
             lambda b: b.replace(b"#!/usr/bin/env python3\n", b"#!/usr/bin/env python3\n# errata: fix typo in module comment\n", 1), "M1"),
            ("(b) decisions/ADR-031 typo fix", "decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md",
             lambda b: b.replace(b"Considered Alternatives", b"Considered alternatives", 1), "M1"),
            ("(c) profiles/drafts/PROFILE-ssh-v1.md (non-normative draft) typo fix", "profiles/drafts/PROFILE-ssh-v1.md",
             lambda b: b + b"\n<!-- errata: typo -->\n", "M1"),
            ("(d) guides/GUIDE-01 prose errata (outside the 41 files)", "guides/GUIDE-01-custody-and-signers.md",
             lambda b: b + b"\nErrata: clarified wording.\n", "M1"),
            ("(e) profiles/README.md edit (basename README.md reading)", "profiles/README.md",
             lambda b: b + b"\nErrata.\n", "M1+M2"),
            ("(f) functional tools/build_site.py change with identical hashes", "tools/build_site.py",
             lambda b: b + b"\n_INJECTED_AFTER_QUALIFICATION = True\n", "M1"),
        ]
        for label, rel, mut, models in cases:
            fin = edit(rel, mut)
            v_ref, why = ref_verdict(rc, fin)
            same, changed = model_spec00(rc, fin)
            chk(f"{label}: harness sanity — only the edited file differs outside the 41 files/vectors", changed, [rel])
            chk(f"{label}: reference verify_promoted_from", v_ref, "REFUSE")
            lines.append(f"      ref: {why}")
            chk(f"{label}: SPEC-00 §5.1(5) literal model (all release hashes + regtest evidence identical={same})", "ADMIT" if same else "REFUSE", "ADMIT")
            if "M2" in models:
                chk(f"{label}: CONFORMANCE (4) basename-README model", "ADMIT" if model_basename_readme(rc, fin) else "REFUSE", "ADMIT")
            shutil.rmtree(fin)
        lines.append("  - reference follows the stricter CONFORMANCE rule (tools/verify_rc1_gate.py:113, :1276-1334 incl. GUIDE-01 :1293-1306); SPEC-00:121 grants a")
        lines.append("    different (hash-only) allowance for everything outside the 41 files + vectors/, incl. tools/**, decisions/**, guides/**,")
        lines.append("    .github/** — two normative MUST-level release-freeze allowlists disagree (SL-ARCH-010, SPEC-00:113 -> defective release).")
    except Exception as exc:
        print(f"== D-11\n  [ERROR] harness failure: {type(exc).__name__}: {exc}")
        shutil.rmtree(w, ignore_errors=True)
        return 2
    shutil.rmtree(w, ignore_errors=True)
    print("== D-11")
    for ln in lines:
        print(ln)
    print(f"RESULT D-11: {'CLASS II LOW CONFIRMED' if ok else 'NOT REPRODUCED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
