#!/usr/bin/env python3
"""
Unified non-draft (RC / Final) independent dual-implementation conformance gate (D21-FIX-30, D22-FIX-14, D22-FIX-15).

Invoked identically by BOTH `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml`
for every non-draft tag (`! ^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$`), eliminating workflow drift.

Enforces fail-closed verification of `conformance/independent-verification.json` against
`conformance/schemas/independent-verification.schema.json`:
  1. Exact `tag` match against the verified semver release tag.
  2. Dual cycle-free normative digests over the exact 41-file clean-room normative corpus
     (`spec/`, `schemas/`, `registry/`, decided `profiles/PROFILE-*.md` [excluding `profiles/drafts/`],
     dynamically enumerated `conformance/schemas/*.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`,
     `vectors/RUNNERS.md`), strictly excluding `conformance/independent-verification.json` and rejecting symlinks:
       - `normative_tree_sha256`: raw byte-exact SHA-256 over all 41 normative files;
       - `normative_content_sha256`: release-label-normalized SHA-256 normalizing ONLY exact release-label
         metadata fields across all 41 files (enabling zero-diff `v1.0.0-rcN -> v1.0.0` promotion audits via
         `--promoted-from`).
  3. Exact `vectors_tree_sha256` and per-file `vector_suite_sha256` over sorted `vectors/*.json`.
  4. Exact `live_traces_sha256` over `conformance/traces-regtest/observed-traces.json`.
  5. Live Python canonical NDJSON non-empty (`py_total > 0`) and byte-exact `canonical_ndjson_sha256`
     + `total_cases` parity across BOTH independent clean-room implementations (`go` AND `rust`).
  6. Exact 40-lowercase-hex `repo_commit` (`^[0-9a-f]{40}$`) and non-empty `toolchain` for both `go` and `rust`.
  7. Detached SSH implementer attestations verified via `ssh-keygen -Y verify` under namespace
     `seallink-rc-attestation-v1` against `conformance/implementer-signers`, strictly enforcing:
       - key separation from release tag signers in `ALLOWED_SIGNERS`;
       - distinct principals (`verified_principals["go"] != verified_principals["rust"]`); AND
       - disjoint SSH public-key sets between Go and Rust implementer principals (`D22-FIX-15`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("SEALLINK_ROOT") or Path(__file__).resolve().parent.parent).resolve()
ATTESTATION_NAMESPACE = "seallink-rc-attestation-v1"
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$")
DRAFT_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$")
GIT_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MD_VERSION_LINE_RE = re.compile(r"^(- \*\*Version:\*\*\s*`)([^`\n]+)(`)$", re.MULTILINE)
RUNNERS_TITLE_RE = re.compile(r"^(# SealLink Conformance Vector Runner Contract \(`)([^`\n]+)(`\))$")
REG_VERSION_LINE_RE = re.compile(r'^(\s*"version"\s*:\s*")([^"\n]+)("(?:,)?)$', re.MULTILINE)
SCHEMA_ID_LINE_RE = re.compile(r'^(\s*"\$id"\s*:\s*"https://seallink\.org/releases/)([^"/\n]+)(/[^"\n]+)"(,?)$', re.MULTILINE)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assert_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Symlink forbidden for {label}: {path}")


def _assert_path_chain_no_symlink(root: Path, rel: str) -> Path:
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            raise RuntimeError(f"Symlink forbidden inside normative/vector corpus: {rel}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(root):
        raise RuntimeError(f"Path traversal outside repository root: {rel}")
    return cur


def _is_normative_corpus_rel(rel: str) -> bool:
    if rel == "conformance/independent-verification.json":
        return False
    if rel in (
        "CONFORMANCE.md",
        "OPEN-QUESTIONS.md",
        "vectors/RUNNERS.md",
    ):
        return True
    if rel.startswith("conformance/schemas/"):
        name = rel[len("conformance/schemas/") :]
        return "/" not in name and name.endswith(".schema.json")
    if rel.startswith(("spec/", "schemas/", "registry/")):
        return True
    if rel.startswith("profiles/") and not rel.startswith("profiles/drafts/"):
        name = rel[len("profiles/") :]
        return "/" not in name and name.startswith("PROFILE-") and name.endswith(".md")
    return False


def _collect_normative_files(root: Path) -> list[str]:
    rels: list[str] = []
    # Prefer git ls-files when inside a git worktree so untracked scratch files never pollute the digest;
    # fall back to deterministic filesystem traversal for exported tarballs/non-git temp directories.
    if (root / ".git").exists():
        proc = subprocess.run(
            [
                "git",
                "ls-files",
                "-z",
                "spec/",
                "schemas/",
                "registry/",
                "profiles/",
                "conformance/schemas/",
                "CONFORMANCE.md",
                "OPEN-QUESTIONS.md",
                "vectors/RUNNERS.md",
            ],
            cwd=str(root),
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git ls-files failed while computing normative digests: "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        for raw in proc.stdout.split(b"\x00"):
            if not raw:
                continue
            rel = raw.decode("utf-8")
            if _is_normative_corpus_rel(rel):
                rels.append(rel)
    else:
        for base_dir in ("spec", "schemas", "registry"):
            d = root / base_dir
            if d.is_dir():
                for p in sorted(d.rglob("*")):
                    if p.is_file() or p.is_symlink():
                        rel = p.relative_to(root).as_posix()
                        if _is_normative_corpus_rel(rel):
                            rels.append(rel)
        cs_dir = root / "conformance" / "schemas"
        if cs_dir.is_dir():
            for p in sorted(cs_dir.glob("*.schema.json")):
                if p.is_file() or p.is_symlink():
                    rel = p.relative_to(root).as_posix()
                    if _is_normative_corpus_rel(rel):
                        rels.append(rel)
        pdir = root / "profiles"
        if pdir.is_dir():
            for p in sorted(pdir.iterdir()):
                if p.is_file() or p.is_symlink():
                    rel = p.relative_to(root).as_posix()
                    if _is_normative_corpus_rel(rel):
                        rels.append(rel)
        for rel in (
            "CONFORMANCE.md",
            "OPEN-QUESTIONS.md",
            "vectors/RUNNERS.md",
        ):
            p = root / rel
            if p.exists() or p.is_symlink():
                rels.append(rel)
    rels = sorted(set(rels))
    if not rels:
        raise RuntimeError("Normative corpus is unexpectedly empty")
    return rels


def compute_normative_tree_sha256(root: Path) -> str:
    root = root.resolve()
    pairs: list[str] = []
    for rel in _collect_normative_files(root):
        fp = _assert_path_chain_no_symlink(root, rel)
        if not fp.is_file():
            raise RuntimeError(f"Expected regular file in normative corpus: {rel}")
        pairs.append(f"{rel}:{_sha256_bytes(fp.read_bytes())}\n")
    return _sha256_bytes("".join(pairs).encode("utf-8"))


def normalize_normative_file(rel: str, raw: bytes, tag: str) -> bytes:
    """Strictly normalize ONLY the exact release-label metadata fields in a normative file (D22-FIX-14).
    Fails closed if any expected tag/version metadata field is missing or mismatched, or if any
    un-normalized release URL or draft version label leaks outside exact metadata positions."""
    if not SEMVER_TAG_RE.fullmatch(tag):
        raise RuntimeError(f"Invalid semver release tag for normalization: {tag!r}")
    bare = tag[1:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-UTF-8 normative file {rel}: {exc}") from exc

    if rel.endswith(".md"):
        matches = list(MD_VERSION_LINE_RE.finditer(text))
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly 1 '- **Version:** `...`' line in {rel}, found {len(matches)}"
            )
        if matches[0].group(2) != bare:
            raise RuntimeError(
                f"Version metadata mismatch in {rel}: found {matches[0].group(2)!r}, expected {bare!r}"
            )
        norm = MD_VERSION_LINE_RE.sub(r"\1<RELEASE_VERSION>\3", text, count=1)
        if rel == "vectors/RUNNERS.md":
            lines = norm.splitlines(keepends=True)
            if not lines:
                raise RuntimeError("vectors/RUNNERS.md is empty")
            m_title = RUNNERS_TITLE_RE.fullmatch(lines[0].rstrip("\r\n"))
            if not m_title or m_title.group(2) != tag:
                raise RuntimeError(
                    f"vectors/RUNNERS.md line 1 tag mismatch: found "
                    f"{m_title.group(2) if m_title else None!r}, expected {tag!r}"
                )
            eol = "\n" if lines[0].endswith("\n") else ""
            lines[0] = f"{m_title.group(1)}<RELEASE_TAG>{m_title.group(3)}{eol}"
            norm = "".join(lines)
        if f"https://seallink.org/releases/{tag}/" in norm:
            raise RuntimeError(f"Un-normalized release URL for {tag} remains in {rel}")
        if DRAFT_TAG_RE.fullmatch(tag) and bare in norm:
            raise RuntimeError(f"Un-normalized bare version {bare!r} remains in {rel}")
        return norm.encode("utf-8")

    if rel.startswith("registry/") and rel.endswith(".json"):
        doc = json.loads(text)
        if not isinstance(doc, dict) or doc.get("version") != bare:
            raise RuntimeError(
                f"Registry version mismatch in {rel}: found {doc.get('version') if isinstance(doc, dict) else None!r}, expected {bare!r}"
            )
        matches = [m for m in REG_VERSION_LINE_RE.finditer(text) if m.group(2) == bare]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly 1 top-level '\"version\": \"{bare}\"' line in {rel}, found {len(matches)}"
            )
        norm = REG_VERSION_LINE_RE.sub(
            lambda m: f'{m.group(1)}<RELEASE_VERSION>{m.group(3)}' if m.group(2) == bare else m.group(0),
            text,
        )
        if bare in norm or "https://seallink.org/releases/" in norm:
            raise RuntimeError(f"Un-normalized version/release label remains in {rel}")
        return norm.encode("utf-8")

    if rel.endswith(".schema.json") and (rel.startswith("schemas/") or rel.startswith("conformance/schemas/")):
        doc = json.loads(text)
        exp_id = f"https://seallink.org/releases/{tag}/{rel}"
        if not isinstance(doc, dict) or doc.get("$id") != exp_id:
            raise RuntimeError(
                f"Schema $id mismatch in {rel}: found {doc.get('$id') if isinstance(doc, dict) else None!r}, expected {exp_id!r}"
            )
        id_matches = list(SCHEMA_ID_LINE_RE.finditer(text))
        if len(id_matches) != 1 or id_matches[0].group(2) != tag or id_matches[0].group(3) != f"/{rel}":
            raise RuntimeError(f"Expected exactly 1 exact root '$id' line matching {exp_id!r} in {rel}")
        norm = SCHEMA_ID_LINE_RE.sub(r"\1<RELEASE_TAG>\3\"\4", text, count=1)
        if rel.startswith("conformance/schemas/"):
            ref_prefix = f'"https://seallink.org/releases/{tag}/schemas/'
            norm = norm.replace(ref_prefix, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        if "https://seallink.org/releases/v" in norm or bare in norm:
            raise RuntimeError(f"Un-normalized release URL or bare version {bare!r} remains in {rel}")
        return norm.encode("utf-8")

    raise RuntimeError(f"Unexpected non-metadata file class in normative corpus: {rel}")


def compute_normative_content_digests(root: Path, tag: str) -> tuple[str, dict[str, bytes]]:
    root = root.resolve()
    pairs: list[str] = []
    norm_files: dict[str, bytes] = {}
    for rel in _collect_normative_files(root):
        fp = _assert_path_chain_no_symlink(root, rel)
        if not fp.is_file():
            raise RuntimeError(f"Expected regular file in normative corpus: {rel}")
        nbytes = normalize_normative_file(rel, fp.read_bytes(), tag)
        norm_files[rel] = nbytes
        pairs.append(f"{rel}:{_sha256_bytes(nbytes)}\n")
    return _sha256_bytes("".join(pairs).encode("utf-8")), norm_files


def compute_normative_content_sha256(root: Path, tag: str) -> str:
    digest, _ = compute_normative_content_digests(root, tag)
    return digest


def _detect_root_tag(root: Path) -> str:
    mp = root / "conformance" / "independent-verification.json"
    if mp.is_file() and not mp.is_symlink():
        doc = json.loads(mp.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("tag"), str) and SEMVER_TAG_RE.fullmatch(doc["tag"]):
            return doc["tag"]
    cm = root / "CONFORMANCE.md"
    if cm.is_file() and not cm.is_symlink():
        m = MD_VERSION_LINE_RE.search(cm.read_text(encoding="utf-8"))
        if m:
            cand = f"v{m.group(2)}"
            if SEMVER_TAG_RE.fullmatch(cand):
                return cand
    raise RuntimeError(f"Could not detect release tag in --promoted-from root: {root}")


def verify_promoted_from(
    *,
    root: Path,
    tag: str,
    rc_root: Path,
    rc_tag: str | None = None,
    py_nd_sha: str | None = None,
    py_total: int | None = None,
) -> dict[str, Any]:
    """Verify that promoting rc_root (v1.0.0-rcN) -> root (v1.0.0) has ZERO diff across all
    normative files outside exact release-label metadata fields, plus identical vectors & traces (D22-FIX-14)."""
    root = root.resolve()
    rc_root = rc_root.resolve()
    eff_rc_tag = rc_tag or _detect_root_tag(rc_root)
    if not SEMVER_TAG_RE.fullmatch(eff_rc_tag):
        raise RuntimeError(f"Invalid --promoted-from tag: {eff_rc_tag!r}")

    cur_content_sha, cur_map = compute_normative_content_digests(root, tag)
    rc_content_sha, rc_map = compute_normative_content_digests(rc_root, eff_rc_tag)

    cur_keys = set(cur_map)
    rc_keys = set(rc_map)
    if cur_keys != rc_keys:
        added = sorted(cur_keys - rc_keys)
        removed = sorted(rc_keys - cur_keys)
        raise RuntimeError(
            f"Promotion normative file set mismatch ({eff_rc_tag} -> {tag}): added={added}, removed={removed}"
        )
    diff_files = [rel for rel in sorted(cur_keys) if cur_map[rel] != rc_map[rel]]
    if diff_files:
        raise RuntimeError(
            f"Promotion diff detected outside exact release-label metadata fields ({eff_rc_tag} -> {tag}): {diff_files}"
        )
    if cur_content_sha != rc_content_sha:
        raise RuntimeError(
            f"Promotion normative_content_sha256 mismatch: {cur_content_sha} != {rc_content_sha}"
        )

    cur_vec_sha, cur_suites = compute_vectors_digests(root)
    rc_vec_sha, rc_suites = compute_vectors_digests(rc_root)
    if cur_vec_sha != rc_vec_sha or cur_suites != rc_suites:
        raise RuntimeError(
            f"Promotion vectors_tree_sha256 mismatch ({eff_rc_tag} -> {tag}): {cur_vec_sha} != {rc_vec_sha}"
        )

    cur_obs = _assert_path_chain_no_symlink(root, "conformance/traces-regtest/observed-traces.json")
    rc_obs = _assert_path_chain_no_symlink(rc_root, "conformance/traces-regtest/observed-traces.json")
    cur_live_sha = _sha256_bytes(cur_obs.read_bytes())
    rc_live_sha = _sha256_bytes(rc_obs.read_bytes())
    if cur_live_sha != rc_live_sha:
        raise RuntimeError(
            f"Promotion live_traces_sha256 mismatch ({eff_rc_tag} -> {tag}): {cur_live_sha} != {rc_live_sha}"
        )

    rc_mp = rc_root / "conformance" / "independent-verification.json"
    if rc_mp.is_file() and not rc_mp.is_symlink() and py_nd_sha is not None:
        rc_doc = json.loads(rc_mp.read_text(encoding="utf-8"))
        if isinstance(rc_doc, dict):
            if rc_doc.get("normative_content_sha256") != cur_content_sha:
                raise RuntimeError("Promotion RC manifest normative_content_sha256 mismatch")
            for ent in rc_doc.get("implementations", []):
                if isinstance(ent, dict) and ent.get("language") in ("go", "rust"):
                    if ent.get("canonical_ndjson_sha256") != py_nd_sha:
                        raise RuntimeError(
                            f"Promotion canonical_ndjson_sha256 mismatch vs RC {ent.get('language')!r}"
                        )
                    if py_total is not None and ent.get("total_cases") != py_total:
                        raise RuntimeError(
                            f"Promotion total_cases mismatch vs RC {ent.get('language')!r}"
                        )

    return {
        "promoted_from_tag": eff_rc_tag,
        "tag": tag,
        "normative_files_checked": len(cur_map),
        "normative_content_sha256": cur_content_sha,
        "vectors_tree_sha256": cur_vec_sha,
        "live_traces_sha256": cur_live_sha,
    }


def compute_vectors_digests(root: Path) -> tuple[str, dict[str, str]]:
    root = root.resolve()
    vdir = _assert_path_chain_no_symlink(root, "vectors")
    if not vdir.is_dir():
        raise RuntimeError("Missing vectors/ directory")
    suites: dict[str, str] = {}
    pairs: list[str] = []
    for p in sorted(vdir.glob("*.json"), key=lambda x: x.name):
        rel = f"vectors/{p.name}"
        fp = _assert_path_chain_no_symlink(root, rel)
        if not fp.is_file():
            raise RuntimeError(f"Expected regular vector JSON file: {rel}")
        h = _sha256_bytes(fp.read_bytes())
        suites[p.name] = h
        pairs.append(f"{rel}:{h}\n")
    if not suites:
        raise RuntimeError("No vectors/*.json files found")
    return _sha256_bytes("".join(pairs).encode("utf-8")), suites


def parse_ssh_allowed_signers(path: Path, label: str) -> tuple[set[tuple[str, str]], dict[str, set[tuple[str, str]]]]:
    """Parse an OpenSSH allowed_signers file into `(all_keys, keys_by_principal)`."""
    _assert_not_symlink(path, label)
    if not path.is_file():
        raise RuntimeError(f"Missing required {label} file: {path}")
    all_keys: set[tuple[str, str]] = set()
    by_principal: dict[str, set[tuple[str, str]]] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Format: <principals> [options] <keytype> <base64-key> [comment]
        parts = line.split()
        if len(parts) < 3:
            raise RuntimeError(f"Malformed {label} entry at line {lineno}")
        principals_tok = parts[0]
        key_idx = None
        for idx in range(1, len(parts) - 1):
            if parts[idx].startswith(("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")):
                key_idx = idx
                break
        if key_idx is None or key_idx + 1 >= len(parts):
            raise RuntimeError(f"Missing SSH keytype/material in {label} at line {lineno}")
        key_pair = (parts[key_idx], parts[key_idx + 1])
        all_keys.add(key_pair)
        for princ in principals_tok.split(","):
            p_clean = princ.strip()
            if p_clean:
                by_principal.setdefault(p_clean, set()).add(key_pair)
    if not all_keys:
        raise RuntimeError(f"{label} contains zero valid SSH signer keys: {path}")
    return all_keys, by_principal


def canonical_attestation_payload(
    *,
    tag: str,
    language: str,
    repo_commit: str,
    toolchain: str,
    total_cases: int,
    canonical_ndjson_sha256: str,
    normative_tree_sha256: str,
    normative_content_sha256: str,
    vectors_tree_sha256: str,
    live_traces_sha256: str,
) -> bytes:
    """Return the deterministic 11-field canonical JSON payload signed by each clean-room implementer (D22-FIX-14)."""
    obj = {
        "canonical_ndjson_sha256": canonical_ndjson_sha256,
        "language": language,
        "live_traces_sha256": live_traces_sha256,
        "normative_content_sha256": normative_content_sha256,
        "normative_tree_sha256": normative_tree_sha256,
        "repo_commit": repo_commit,
        "status": "pass",
        "tag": tag,
        "toolchain": toolchain,
        "total_cases": total_cases,
        "vectors_tree_sha256": vectors_tree_sha256,
    }
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _validate_manifest_schema(root: Path, doc: dict[str, Any]) -> None:
    """Validate independent-verification.json against closed independent-verification.schema.json when jsonschema is present."""
    iv_schema_p = root / "conformance" / "schemas" / "independent-verification.schema.json"
    if not iv_schema_p.is_file():
        return
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        return
    resources = []
    for sp in sorted((root / "schemas").glob("*.schema.json")) + sorted((root / "conformance" / "schemas").glob("*.schema.json")):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        uri = sd.get("$id", f"https://seallink.org/schemas/{sp.name}")
        resources.append((uri, Resource.from_contents(sd, default_specification=DRAFT202012)))
    iv_doc = json.loads(iv_schema_p.read_text(encoding="utf-8"))
    val = Draft202012Validator(iv_doc, registry=Registry().with_resources(resources))
    errs = list(val.iter_errors(doc))
    if errs:
        raise RuntimeError(f"independent-verification.json failed closed schema validation: {errs[0].message}")


def _verify_ssh_attestation(
    *,
    signers_file: Path,
    principal: str,
    sig_armored: str,
    payload: bytes,
    lang: str,
) -> None:
    if not isinstance(principal, str) or not principal.strip() or any(c.isspace() for c in principal):
        raise RuntimeError(f"Invalid attestation_principal for {lang!r}: {principal!r}")
    if (
        not isinstance(sig_armored, str)
        or "-----BEGIN SSH SIGNATURE-----" not in sig_armored
        or "-----END SSH SIGNATURE-----" not in sig_armored
    ):
        raise RuntimeError(f"Missing or malformed armored SSH attestation_sig for {lang!r}")
    with tempfile.TemporaryDirectory(prefix="seallink-rc1-att-") as td:
        sig_path = Path(td) / f"{lang}.sig"
        sig_path.write_text(sig_armored.strip() + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(signers_file),
                "-I",
                principal,
                "-n",
                ATTESTATION_NAMESPACE,
                "-s",
                str(sig_path),
            ],
            input=payload,
            capture_output=True,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise RuntimeError(
                f"SSH implementer attestation verification failed for {lang!r} "
                f"(principal={principal!r}, namespace={ATTESTATION_NAMESPACE!r}): {err_msg}"
            )


def verify_rc1_gate(
    *,
    tag: str,
    ndjson_path: Path,
    root: Path = ROOT,
    manifest_path: Path | None = None,
    implementer_signers_path: Path | None = None,
    release_signers_path: Path | None = None,
    promoted_from: Path | None = None,
    promoted_from_tag: str | None = None,
) -> dict[str, Any]:
    if not SEMVER_TAG_RE.fullmatch(tag):
        raise RuntimeError(f"Invalid semver release tag: {tag!r}")
    root = root.resolve()
    mp = (manifest_path or (root / "conformance" / "independent-verification.json"))
    imp_signers = (implementer_signers_path or (root / "conformance" / "implementer-signers"))
    rel_signers = (release_signers_path or (root / "ALLOWED_SIGNERS"))

    _assert_not_symlink(mp, "independent-verification.json")
    if not mp.is_file():
        raise RuntimeError(
            f"Non-draft tag {tag} requires {mp} proving independent Go + Rust clean-room conformance (D21-FIX-30)"
        )
    try:
        doc = json.loads(mp.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RuntimeError(f"Invalid JSON in {mp}: {exc}") from exc
    if not isinstance(doc, dict):
        raise RuntimeError(f"{mp} must contain a JSON object")

    _validate_manifest_schema(root, doc)

    if doc.get("tag") != tag:
        raise RuntimeError(f"independent-verification.json tag mismatch: {doc.get('tag')!r} != {tag!r}")

    exp_norm_sha = compute_normative_tree_sha256(root)
    if doc.get("normative_tree_sha256") != exp_norm_sha:
        raise RuntimeError(
            f"independent-verification.json normative_tree_sha256 mismatch: "
            f"{doc.get('normative_tree_sha256')!r} != {exp_norm_sha!r}"
        )

    exp_norm_content_sha = compute_normative_content_sha256(root, tag)
    if doc.get("normative_content_sha256") != exp_norm_content_sha:
        raise RuntimeError(
            f"independent-verification.json normative_content_sha256 mismatch: "
            f"{doc.get('normative_content_sha256')!r} != {exp_norm_content_sha!r}"
        )

    exp_vec_tree_sha, exp_suites = compute_vectors_digests(root)
    if doc.get("vectors_tree_sha256") != exp_vec_tree_sha:
        raise RuntimeError(
            f"independent-verification.json vectors_tree_sha256 mismatch: "
            f"{doc.get('vectors_tree_sha256')!r} != {exp_vec_tree_sha!r}"
        )
    if doc.get("vector_suite_sha256") != exp_suites:
        raise RuntimeError("independent-verification.json vector_suite_sha256 does not match tagged vectors/*.json")

    obs_p = _assert_path_chain_no_symlink(root, "conformance/traces-regtest/observed-traces.json")
    if not obs_p.is_file():
        raise RuntimeError(f"Missing live regtest evidence file: {obs_p}")
    exp_live_sha = _sha256_bytes(obs_p.read_bytes())
    if doc.get("live_traces_sha256") != exp_live_sha:
        raise RuntimeError(
            f"independent-verification.json live_traces_sha256 mismatch: "
            f"{doc.get('live_traces_sha256')!r} != {exp_live_sha!r}"
        )

    _assert_not_symlink(ndjson_path, "python canonical NDJSON")
    if not ndjson_path.is_file():
        raise RuntimeError(f"Missing live Python canonical NDJSON file: {ndjson_path}")
    py_nd_bytes = ndjson_path.read_bytes()
    py_nd_sha = _sha256_bytes(py_nd_bytes)
    py_total = len(py_nd_bytes.splitlines())
    if py_total <= 0:
        raise RuntimeError("Live Python canonical NDJSON output is empty (py_total <= 0)")

    # Enforce strict signer separation between release tag signers and clean-room implementer signers!
    rel_keys, _ = parse_ssh_allowed_signers(rel_signers, "ALLOWED_SIGNERS")
    imp_keys, imp_by_princ = parse_ssh_allowed_signers(imp_signers, "conformance/implementer-signers")
    reused = rel_keys & imp_keys
    if reused:
        raise RuntimeError(
            "conformance/implementer-signers MUST NOT reuse any SSH key from release ALLOWED_SIGNERS"
        )

    raw_impls = doc.get("implementations")
    if not isinstance(raw_impls, list):
        raise RuntimeError("independent-verification.json missing 'implementations' array")
    impls: dict[str, dict[str, Any]] = {}
    for item in raw_impls:
        if not isinstance(item, dict) or not isinstance(item.get("language"), str):
            raise RuntimeError("Malformed entry in independent-verification.json implementations[]")
        lang_k = item["language"]
        if lang_k in impls:
            raise RuntimeError(f"Duplicate language entry in independent-verification.json: {lang_k!r}")
        impls[lang_k] = item

    verified_principals: dict[str, str] = {}
    for lang in ("go", "rust"):
        ent = impls.get(lang)
        if not isinstance(ent, dict) or ent.get("status") != "pass":
            raise RuntimeError(f"independent-verification.json missing passing {lang!r} clean-room entry for {tag}")
        for req_s in ("repo_commit", "toolchain", "attestation_principal", "attestation_sig"):
            val = ent.get(req_s)
            if not isinstance(val, str) or not val.strip():
                raise RuntimeError(f"independent-verification.json {lang!r} entry missing non-empty {req_s!r}")
        if not GIT_COMMIT_SHA_RE.fullmatch(ent["repo_commit"]):
            raise RuntimeError(
                f"independent-verification.json {lang!r} repo_commit must be 40-lowercase-hex Git SHA "
                f"(got {ent['repo_commit']!r}, D22-FIX-15)"
            )
        tot_c = ent.get("total_cases")
        if isinstance(tot_c, bool) or not isinstance(tot_c, int) or tot_c != py_total:
            raise RuntimeError(f"{lang!r} total_cases ({tot_c!r}) != live Python ({py_total})")
        if ent.get("canonical_ndjson_sha256") != py_nd_sha:
            raise RuntimeError(
                f"{lang!r} canonical_ndjson_sha256 ({ent.get('canonical_ndjson_sha256')!r}) != live Python ({py_nd_sha!r})"
            )
        princ = ent["attestation_principal"]
        if princ not in imp_by_princ:
            raise RuntimeError(
                f"{lang!r} attestation_principal {princ!r} is not declared in conformance/implementer-signers"
            )
        att_payload = canonical_attestation_payload(
            tag=tag,
            language=lang,
            repo_commit=ent["repo_commit"],
            toolchain=ent["toolchain"],
            total_cases=tot_c,
            canonical_ndjson_sha256=py_nd_sha,
            normative_tree_sha256=exp_norm_sha,
            normative_content_sha256=exp_norm_content_sha,
            vectors_tree_sha256=exp_vec_tree_sha,
            live_traces_sha256=exp_live_sha,
        )
        _verify_ssh_attestation(
            signers_file=imp_signers,
            principal=princ,
            sig_armored=ent["attestation_sig"],
            payload=att_payload,
            lang=lang,
        )
        verified_principals[lang] = princ

    # D22-FIX-15 (R21-3 B-04): Go and Rust clean-room attestations MUST come from distinct principals with disjoint SSH keys!
    p_go, p_rust = verified_principals["go"], verified_principals["rust"]
    if p_go == p_rust:
        raise RuntimeError(
            f"Go and Rust clean-room attestations MUST use distinct principals (both used {p_go!r}, D22-FIX-15)"
        )
    if not imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust]):
        raise RuntimeError(
            f"Go ({p_go!r}) and Rust ({p_rust!r}) implementer principals share an SSH public key in implementer-signers (D22-FIX-15)"
        )

    promo_info = None
    if promoted_from is not None:
        promo_info = verify_promoted_from(
            root=root,
            tag=tag,
            rc_root=promoted_from,
            rc_tag=promoted_from_tag,
            py_nd_sha=py_nd_sha,
            py_total=py_total,
        )

    return {
        "tag": tag,
        "py_total": py_total,
        "canonical_ndjson_sha256": py_nd_sha,
        "normative_tree_sha256": exp_norm_sha,
        "normative_content_sha256": exp_norm_content_sha,
        "vectors_tree_sha256": exp_vec_tree_sha,
        "live_traces_sha256": exp_live_sha,
        "verified_principals": verified_principals,
        "promotion": promo_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified fail-closed non-draft (RC / Final) Go + Rust clean-room conformance gate (D21-FIX-30, D22-FIX-14, D22-FIX-15)."
    )
    parser.add_argument("--tag", required=True, help="Verified release tag (e.g. v1.0.0-rc1 or v1.0.0)")
    parser.add_argument("--ndjson", type=Path, default=None, help="Path to live Python canonical NDJSON output")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root directory")
    parser.add_argument("--manifest", type=Path, default=None, help="Path to independent-verification.json")
    parser.add_argument(
        "--implementer-signers",
        type=Path,
        default=None,
        help="Path to conformance/implementer-signers SSH allowed_signers file",
    )
    parser.add_argument(
        "--release-signers",
        type=Path,
        default=None,
        help="Path to release tag ALLOWED_SIGNERS file (verified disjoint from implementer-signers)",
    )
    parser.add_argument(
        "--promoted-from",
        type=Path,
        default=None,
        help="Optional RC root directory to verify zero normative diff outside exact release-label metadata fields (D22-FIX-14)",
    )
    parser.add_argument(
        "--promoted-from-tag",
        type=str,
        default=None,
        help="Optional explicit tag of --promoted-from root (auto-detected if omitted)",
    )
    parser.add_argument(
        "--promotion-only",
        action="store_true",
        help="Run only --promoted-from zero-diff normative/vectors/traces audit without requiring independent-verification.json",
    )
    parser.add_argument(
        "--skip-if-draft",
        action="store_true",
        help="Exit 0 with a notice if --tag matches ^vX.Y.Z-draft.N$; enforce fail-closed on ALL non-draft tags",
    )
    args = parser.parse_args()

    if not SEMVER_TAG_RE.fullmatch(args.tag):
        print(f"ERROR: invalid release tag {args.tag!r}", file=sys.stderr)
        return 1
    if args.promotion_only:
        if args.promoted_from is None:
            print("ERROR: --promotion-only requires --promoted-from <rc_root>", file=sys.stderr)
            return 1
        try:
            pinfo = verify_promoted_from(
                root=args.root,
                tag=args.tag,
                rc_root=args.promoted_from,
                rc_tag=args.promoted_from_tag,
            )
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(
            f"OK: Promotion verified ({pinfo['promoted_from_tag']} -> {pinfo['tag']}, "
            f"{pinfo['normative_files_checked']} normative files zero-diff outside release labels, "
            f"normative_content_sha256={pinfo['normative_content_sha256'][:16]}...)"
        )
        return 0
    if args.skip_if_draft and DRAFT_TAG_RE.fullmatch(args.tag):
        print(f"Draft tag {args.tag}: non-draft RC/Final dual-implementation gate skipped (--skip-if-draft).")
        return 0
    if args.ndjson is None:
        print("ERROR: --ndjson is required for non-draft RC/Final gate verification", file=sys.stderr)
        return 1
    try:
        res = verify_rc1_gate(
            tag=args.tag,
            ndjson_path=args.ndjson,
            root=args.root,
            manifest_path=args.manifest,
            implementer_signers_path=args.implementer_signers,
            release_signers_path=args.release_signers,
            promoted_from=args.promoted_from,
            promoted_from_tag=args.promoted_from_tag,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"OK: Non-draft RC/Final gate passed for {res['tag']} "
        f"(cases={res['py_total']}, ndjson={res['canonical_ndjson_sha256'][:16]}..., "
        f"normative_content={res['normative_content_sha256'][:16]}..., "
        f"go={res['verified_principals']['go']}, rust={res['verified_principals']['rust']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
