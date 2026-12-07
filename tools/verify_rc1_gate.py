#!/usr/bin/env python3
"""
Unified non-draft (RC / Final) independent dual-implementation conformance gate
(D21-FIX-30, D22-FIX-14, D22-FIX-15, D23-FIX-16).

Invoked identically by BOTH `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml`
for every non-draft tag (`! ^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$`), eliminating workflow drift.

Enforces fail-closed verification of `conformance/independent-verification.json` against
`conformance/schemas/independent-verification.schema.json`:
  1. Exact `tag` match against the verified semver release tag.
  2. Dual cycle-free normative digests over the exact PINNED 41-file clean-room normative corpus
     (all regular non-symlink `100644` files, zero directory/file symlinks):
       - `normative_tree_sha256`: raw byte-exact SHA-256 over all 41 normative files;
       - `normative_content_sha256`: release-label-normalized SHA-256 normalizing ONLY exact
         release-label metadata fields across all 41 files (validating normalized JSON, zero
         stray backslashes, enabling zero-diff `vX.Y.Z-rcN -> vX.Y.Z` promotion audits).
  3. Exact `vectors_tree_sha256` and per-file `vector_suite_sha256` over the exact PINNED 9
     `vectors/*.json` files.
  4. Exact `live_traces_sha256` over `conformance/traces-regtest/observed-traces.json`.
  5. Live Python canonical NDJSON non-empty (`py_total > 0`) and byte-exact `canonical_ndjson_sha256`
     + `total_cases` parity across BOTH independent clean-room implementations (`go` AND `rust`).
  6. Exact 40-lowercase-hex `repo_commit` (`^[0-9a-f]{40}$`) and non-empty `toolchain` for both `go` and `rust`.
  7. Strict canonical ASCII signer-file grammar (`<principal> [namespaces="<ns>"] <keytype> <base64>`)
     forbidding wildcards (`*`, `?`, `!`), `cert-authority`, quoted option decoys, non-ASCII/control
     chars, and SSH certificates (`*-cert-v01@openssh.com`), PLUS direct binary `PROTOCOL.sshsig`
     signing public-key extraction and cross-check against `ssh-keygen -Y verify`, strictly enforcing:
       - distinct principals (`verified_principals["go"] != verified_principals["rust"]`);
       - distinct actual signing SSH public keys (`go_pubkey != rust_pubkey`); AND
       - neither signing key nor any implementer signer key appears in release `ALLOWED_SIGNERS`.
  8. Unconditional closed Draft 2020-12 JSON Schema validation (`jsonschema` / `referencing` required;
     fails closed if absent or if the 17th schema file is missing).
  9. Strict `--promoted-from` RC-to-Final promotion verification requiring a valid matching RC tag
     (`^vX.Y.Z-rc\\.?N$`), a non-symlink RC manifest re-verified through the full gate, and exact
     parity of `normative_content_sha256`, `vectors_tree_sha256`, `live_traces_sha256`,
     `canonical_ndjson_sha256`, and `total_cases`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("SEALLINK_ROOT") or Path(__file__).resolve().parent.parent).resolve()
ATTESTATION_NAMESPACE = "seallink-rc-attestation-v1"
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$")
DRAFT_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$")
FINAL_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")
RC_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)-rc\.?([0-9]+)$")
GIT_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PRINCIPAL_ASCII_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
NAMESPACES_OPT_RE = re.compile(r'^namespaces="([A-Za-z0-9._-]+)"$')

MD_VERSION_LINE_RE = re.compile(r"^(- \*\*Version:\*\*\s*`)([^`\n]+)(`)$", re.MULTILINE)
RUNNERS_TITLE_RE = re.compile(r"^(# SealLink Conformance Vector Runner Contract \(`)([^`\n]+)(`\))$")
REG_VERSION_LINE_RE = re.compile(r'^(\s*"version"\s*:\s*")([^"\n]+)("(?:,)?)$', re.MULTILINE)
SCHEMA_ID_LINE_RE = re.compile(
    r'^(\s*\{?\s*"\$id"\s*:\s*"https://seallink\.org/releases/)([^"/\n]+)(/[^"\n]+)"(,?\s*\}?)$',
    re.MULTILINE,
)

ALLOWED_SSH_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
})

# Exact pinned 41-file normative clean-room corpus (CONFORMANCE.md §4.1, D23-FIX-16 / R22-5 M-26).
PINNED_NORMATIVE_FILES: tuple[str, ...] = (
    "CONFORMANCE.md",
    "OPEN-QUESTIONS.md",
    "conformance/schemas/chainview.schema.json",
    "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md",
    "profiles/PROFILE-artifact-v1.md",
    "profiles/PROFILE-mail-v1.md",
    "registry/actions.json",
    "registry/artifact-schemes.json",
    "registry/constraints.json",
    "registry/crypto-algorithms.json",
    "registry/key-roles.json",
    "registry/locator-schemes.json",
    "registry/object-types.json",
    "registry/opreturn-actions.json",
    "registry/refusal-codes.json",
    "registry/service-types.json",
    "schemas/card.schema.json",
    "schemas/common.schema.json",
    "schemas/contract.schema.json",
    "schemas/credential.schema.json",
    "schemas/grant.schema.json",
    "schemas/guardian.schema.json",
    "schemas/invocation.schema.json",
    "schemas/log.schema.json",
    "schemas/manifest.schema.json",
    "schemas/name-value.schema.json",
    "schemas/origin.schema.json",
    "schemas/profile-agent.schema.json",
    "schemas/profile-artifact.schema.json",
    "schemas/profile-mail.schema.json",
    "schemas/runner-contract.schema.json",
    "spec/SPEC-00-architecture.md",
    "spec/SPEC-01-wire-and-crypto.md",
    "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md",
    "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md",
    "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md",
    "vectors/RUNNERS.md",
)

# Exact pinned 9-file conformance vector corpus (CONFORMANCE.md §4.1).
PINNED_VECTOR_SUITES: tuple[str, ...] = (
    "constraints-and-schemas.json",
    "ledger-scripts-and-opreturn.json",
    "refusal-coverage-matrix.json",
    "security-conformance.json",
    "trace-01-mail-offline-revoke.json",
    "trace-02-guardian-succession-assent.json",
    "trace-03-delegation-pool-single-use.json",
    "trace-04-agent-guardian-intake.json",
    "wire-jcs-and-hashes.json",
)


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
    if rel in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"):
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


def _verify_git_file_modes(root: Path, expected_rels: tuple[str, ...], label: str) -> None:
    """Assert every pinned path is a regular non-executable file (git mode 100644 when inside git,
    and regular non-exec filesystem mode in non-git CLI mode, D24-FIX-18 / L-22)."""
    for rel in expected_rels:
        fp = _assert_path_chain_no_symlink(root, rel)
        try:
            st = fp.lstat()
        except OSError as exc:
            raise RuntimeError(f"Missing pinned {label} entry {rel!r}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Pinned {label} entry {rel!r} must be a regular file")
        if st.st_mode & 0o111:
            raise RuntimeError(
                f"Pinned {label} entry {rel!r} must not be executable (mode={oct(st.st_mode)})"
            )
    if not (root / ".git").exists():
        return
    proc = subprocess.run(
        ["git", "ls-files", "-s", "-z", "--", *expected_rels],
        cwd=str(root),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git ls-files -s failed for {label}: {proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    seen: dict[str, str] = {}
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        entry = raw.decode("utf-8")
        meta, _, path_part = entry.partition("\t")
        mode = meta.split()[0] if meta.split() else ""
        seen[path_part] = mode
    for rel in expected_rels:
        mode = seen.get(rel)
        if mode != "100644":
            raise RuntimeError(f"Pinned {label} entry {rel!r} must have git mode 100644 (got {mode!r})")


def _collect_normative_files(root: Path) -> list[str]:
    rels: list[str] = []
    # Check directory-chain non-symlink on top-level normative directories first (blocks committed `spec/` symlink).
    for drel in ("spec", "schemas", "registry", "profiles", "conformance", "conformance/schemas", "vectors"):
        _assert_path_chain_no_symlink(root, drel)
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
        for rel in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"):
            p = root / rel
            if p.exists() or p.is_symlink():
                rels.append(rel)
    rels = sorted(set(rels))
    exp = list(PINNED_NORMATIVE_FILES)
    if rels != exp:
        missing = sorted(set(exp) - set(rels))
        extra = sorted(set(rels) - set(exp))
        raise RuntimeError(
            f"Normative corpus mismatch vs exact pinned 41-file set: "
            f"count={len(rels)} (expected {len(exp)}), missing={missing}, extra={extra}"
        )
    _verify_git_file_modes(root, PINNED_NORMATIVE_FILES, "normative corpus")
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
    """Strictly normalize ONLY the exact release-label metadata fields in a normative file (D22-FIX-14, D23-FIX-16).
    Fails closed if any expected tag/version metadata field is missing or mismatched, if normalized JSON
    fails to parse cleanly, or if any un-normalized release URL or draft version label leaks."""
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
        norm_doc = json.loads(norm)
        if not isinstance(norm_doc, dict) or norm_doc.get("version") != "<RELEASE_VERSION>":
            raise RuntimeError(f"Normalized registry JSON verification failed for {rel}")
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
        # D23-FIX-16 (R22-7 H2): Emit clean closing quote without stray backslash!
        norm = SCHEMA_ID_LINE_RE.sub(r'\1<RELEASE_TAG>\3"\4', text, count=1)
        if rel.startswith("conformance/schemas/"):
            ref_prefix = f'"https://seallink.org/releases/{tag}/schemas/'
            norm = norm.replace(ref_prefix, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        norm_doc = json.loads(norm)
        exp_norm_id = f"https://seallink.org/releases/<RELEASE_TAG>/{rel}"
        if not isinstance(norm_doc, dict) or norm_doc.get("$id") != exp_norm_id:
            raise RuntimeError(f"Normalized schema JSON $id check failed for {rel}: got {norm_doc.get('$id')!r}")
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
    _assert_not_symlink(mp, "--promoted-from independent-verification.json")
    if mp.is_file():
        doc = json.loads(mp.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("tag"), str) and SEMVER_TAG_RE.fullmatch(doc["tag"]):
            return doc["tag"]
    cm = root / "CONFORMANCE.md"
    _assert_not_symlink(cm, "--promoted-from CONFORMANCE.md")
    if cm.is_file():
        m = MD_VERSION_LINE_RE.search(cm.read_text(encoding="utf-8"))
        if m:
            cand = f"v{m.group(2)}"
            if SEMVER_TAG_RE.fullmatch(cand):
                return cand
    raise RuntimeError(f"Could not detect release tag in --promoted-from root: {root}")


def compute_vectors_digests(root: Path) -> tuple[str, dict[str, str]]:
    root = root.resolve()
    vdir = _assert_path_chain_no_symlink(root, "vectors")
    if not vdir.is_dir():
        raise RuntimeError("Missing vectors/ directory")
    found_names = sorted(p.name for p in vdir.glob("*.json"))
    exp_names = list(PINNED_VECTOR_SUITES)
    if found_names != exp_names:
        raise RuntimeError(
            f"vectors/*.json set mismatch vs exact pinned 9 suites: "
            f"missing={sorted(set(exp_names) - set(found_names))}, "
            f"extra={sorted(set(found_names) - set(exp_names))}"
        )
    _verify_git_file_modes(root, tuple(f"vectors/{n}" for n in PINNED_VECTOR_SUITES), "vector corpus")
    suites: dict[str, str] = {}
    pairs: list[str] = []
    for name in exp_names:
        rel = f"vectors/{name}"
        fp = _assert_path_chain_no_symlink(root, rel)
        if not fp.is_file():
            raise RuntimeError(f"Expected regular vector JSON file: {rel}")
        h = _sha256_bytes(fp.read_bytes())
        suites[name] = h
        pairs.append(f"{rel}:{h}\n")
    return _sha256_bytes("".join(pairs).encode("utf-8")), suites


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise RuntimeError("Truncated SSH wire string length")
    (slen,) = struct.unpack_from(">I", buf, offset)
    offset += 4
    if offset + slen > len(buf):
        raise RuntimeError("Truncated SSH wire string payload")
    return buf[offset : offset + slen], offset + slen


def _parse_ssh_wire_pubkey_blob(blob: bytes) -> str:
    if not blob:
        raise RuntimeError("Empty SSH public key blob")
    ktype_b, _ = _read_ssh_string(blob, 0)
    try:
        ktype = ktype_b.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-ASCII SSH wire key type: {exc}") from exc
    if "cert" in ktype or ktype not in ALLOWED_SSH_KEY_TYPES:
        raise RuntimeError(f"Forbidden or unsupported SSH public key type: {ktype!r}")
    # Also validate canonical underlying key material & exact wire length (D24-FIX-18 / BLK-4)
    _extract_canonical_ssh_key_material(blob)
    return ktype


def _extract_canonical_ssh_key_material(blob: bytes) -> tuple[str, Any]:
    """Extract canonical underlying cryptographic key material across ALL 7 ALLOWED_SSH_KEY_TYPES
    (D24-FIX-18 / BLK-4 / R23-6 R-03, CAA-1 Trap #9), collapsing sk- hardware/software alias
    wrappers (which differ only in wire key-type and application string) onto the same underlying
    public key so one private key cannot attest both Go & Rust or reuse an ALLOWED_SIGNERS key."""
    if not blob:
        raise RuntimeError("Empty SSH public key blob")
    ktype_b, off = _read_ssh_string(blob, 0)
    try:
        ktype = ktype_b.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-ASCII SSH wire key type: {exc}") from exc
    if "cert" in ktype or ktype not in ALLOWED_SSH_KEY_TYPES:
        raise RuntimeError(f"Forbidden or unsupported SSH public key type: {ktype!r}")
    if ktype == "ssh-ed25519":
        pk_b, off = _read_ssh_string(blob, off)
        if len(pk_b) != 32 or off != len(blob):
            raise RuntimeError(f"Malformed ssh-ed25519 public key blob (pk_len={len(pk_b)}, trailing={len(blob) - off})")
        return ("ed25519", pk_b)
    if ktype == "sk-ssh-ed25519@openssh.com":
        pk_b, off = _read_ssh_string(blob, off)
        app_b, off = _read_ssh_string(blob, off)
        if len(pk_b) != 32 or len(app_b) == 0 or off != len(blob):
            raise RuntimeError(
                f"Malformed sk-ssh-ed25519@openssh.com public key blob (pk_len={len(pk_b)}, app_len={len(app_b)}, trailing={len(blob) - off})"
            )
        return ("ed25519", pk_b)
    if ktype in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        exp_curve = ktype.split("ecdsa-sha2-", 1)[1].encode("ascii")
        curve_b, off = _read_ssh_string(blob, off)
        q_b, off = _read_ssh_string(blob, off)
        if curve_b != exp_curve or len(q_b) == 0 or off != len(blob):
            raise RuntimeError(f"Malformed {ktype} public key blob (curve={curve_b!r}, trailing={len(blob) - off})")
        return (exp_curve.decode("ascii"), q_b)
    if ktype == "sk-ecdsa-sha2-nistp256@openssh.com":
        curve_b, off = _read_ssh_string(blob, off)
        q_b, off = _read_ssh_string(blob, off)
        app_b, off = _read_ssh_string(blob, off)
        if curve_b != b"nistp256" or len(q_b) == 0 or len(app_b) == 0 or off != len(blob):
            raise RuntimeError(
                f"Malformed sk-ecdsa-sha2-nistp256@openssh.com public key blob (curve={curve_b!r}, app_len={len(app_b)}, trailing={len(blob) - off})"
            )
        return ("nistp256", q_b)
    if ktype == "ssh-rsa":
        e_b, off = _read_ssh_string(blob, off)
        n_b, off = _read_ssh_string(blob, off)
        if not e_b or not n_b or (e_b[0] & 0x80) or (n_b[0] & 0x80) or off != len(blob):
            raise RuntimeError(f"Malformed ssh-rsa public key blob (trailing={len(blob) - off})")
        e_int = int.from_bytes(e_b, "big")
        n_int = int.from_bytes(n_b, "big")
        if e_int <= 0 or n_int <= 0:
            raise RuntimeError("Non-positive RSA key parameters")
        return ("rsa", (e_int, n_int))
    raise RuntimeError(f"Unhandled SSH key type: {ktype!r}")


def select_latest_rc_tag(final_tag: str, candidate_tags: list[str]) -> str:
    """Deterministically select the highest-numbered RC tag matching final_tag (^vX.Y.Z-rc[.]?N$).
    Ranks strictly by parsed integer N (rc.10 > rc9, rc.2 > rc1) and fails closed on rc0 or
    duplicate RC numbers (e.g., rc1 + rc.1 or rc01, D24-FIX-19 / M-25 / R-05)."""
    m_fin = FINAL_TAG_RE.fullmatch(final_tag.strip())
    if not m_fin:
        raise RuntimeError(f"--select-rc-tag target must be a final semver tag (^vX.Y.Z$), got {final_tag!r}")
    core = m_fin.group(1)
    by_num: dict[int, list[str]] = {}
    for raw_t in candidate_tags:
        t = raw_t.strip()
        if not t:
            continue
        m_rc = RC_TAG_RE.fullmatch(t)
        if not m_rc or m_rc.group(1) != core:
            continue
        n = int(m_rc.group(2))
        if n <= 0:
            raise RuntimeError(f"Invalid RC number (must be >= 1): {t!r}")
        by_num.setdefault(n, []).append(t)
    dups = {n: sorted(tags) for n, tags in by_num.items() if len(tags) > 1}
    if dups:
        raise RuntimeError(
            f"Ambiguous duplicate RC numbers for {final_tag}: {dups} (D24-FIX-19 / M-25)"
        )
    if not by_num:
        return ""
    return by_num[max(by_num)][0]


def _ssh_pubkey_fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _extract_sshsig_pubkey(sig_armored: str, *, expected_namespace: str = ATTESTATION_NAMESPACE) -> tuple[str, bytes, str]:
    """Parse binary PROTOCOL.sshsig armor directly and extract exact (key_type, pubkey_blob, SHA256 fingerprint).
    Rejects SSH certificates and namespace mismatches (D23-FIX-16 / R22-4 F-02 / R22-5 BLK-7)."""
    if not isinstance(sig_armored, str):
        raise RuntimeError("SSH attestation signature must be a string")
    lines = [ln.strip() for ln in sig_armored.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN SSH SIGNATURE-----" or lines[-1] != "-----END SSH SIGNATURE-----":
        raise RuntimeError("Malformed armored SSH signature boundaries")
    b64_body = "".join(lines[1:-1])
    try:
        raw = base64.b64decode(b64_body.encode("ascii"), validate=True)
    except Exception as exc:
        raise RuntimeError(f"Invalid base64 in SSH signature armor: {exc}") from exc
    if len(raw) < 10 or raw[:6] != b"SSHSIG":
        raise RuntimeError("Invalid PROTOCOL.sshsig magic prefix")
    (sig_ver,) = struct.unpack_from(">I", raw, 6)
    if sig_ver != 1:
        raise RuntimeError(f"Unsupported PROTOCOL.sshsig version: {sig_ver}")
    off = 10
    pubkey_blob, off = _read_ssh_string(raw, off)
    ns_b, off = _read_ssh_string(raw, off)
    _reserved, off = _read_ssh_string(raw, off)
    _hash_alg, off = _read_ssh_string(raw, off)
    _sig_blob, off = _read_ssh_string(raw, off)
    if off != len(raw):
        raise RuntimeError("Trailing bytes in PROTOCOL.sshsig binary blob")
    try:
        ns_str = ns_b.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-ASCII namespace in PROTOCOL.sshsig: {exc}") from exc
    if ns_str != expected_namespace:
        raise RuntimeError(f"PROTOCOL.sshsig namespace mismatch: {ns_str!r} != {expected_namespace!r}")
    key_type = _parse_ssh_wire_pubkey_blob(pubkey_blob)
    return key_type, pubkey_blob, _ssh_pubkey_fingerprint(pubkey_blob)


def parse_ssh_allowed_signers(
    path: Path,
    label: str,
    *,
    expected_namespace: str | None = None,
) -> tuple[set[tuple[str, bytes]], dict[str, set[tuple[str, bytes]]]]:
    """Parse an OpenSSH allowed_signers file under strict canonical ASCII grammar (D23-FIX-16 / R22-5 BLK-7).
    Permits ONLY `<principal> [namespaces="<ns>"] <keytype> <base64-pubkey>` (forbidding wildcards *, ?, !,
    cert-authority, extra/quoted options, trailing comments, non-ASCII/control characters, and SSH certs)."""
    _assert_not_symlink(path, label)
    if not path.is_file():
        raise RuntimeError(f"Missing required {label} file: {path}")
    raw_bytes = path.read_bytes()
    # D24-FIX-18 (H-1 / R-01): Validate raw bytes strictly BEFORE splitting (NEVER str.splitlines()!),
    # allowing ONLY 0x09 (\t), 0x0a (\n), and printable ASCII 0x20..0x7e (rejecting CR/VT/FF/FS/GS/RS/NUL/DEL/non-ASCII!).
    for idx_b, bval in enumerate(raw_bytes):
        if bval not in (0x09, 0x0A) and not (0x20 <= bval <= 0x7E):
            raise RuntimeError(
                f"Forbidden byte 0x{bval:02x} at byte offset {idx_b} in {label} "
                f"(only 0x09, 0x0a, and printable ASCII 0x20..0x7e permitted; D24-FIX-18 / H-1)"
            )
    text = raw_bytes.decode("ascii")

    all_keys: set[tuple[str, bytes]] = set()
    by_principal: dict[str, set[tuple[str, bytes]]] = {}
    for lineno, raw_line in enumerate(text.split("\n"), 1):
        line = raw_line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        if any(ch in line for ch in ("*", "?", "!")):
            raise RuntimeError(f"OpenSSH wildcard/pattern character forbidden in {label} at line {lineno}")
        if "cert-authority" in line:
            raise RuntimeError(f"cert-authority forbidden in {label} at line {lineno}")
        tokens = re.split(r"[ \t]+", line)
        if len(tokens) == 3:
            princ_tok, ktype_tok, b64_tok = tokens
            opt_ns = None
        elif len(tokens) == 4:
            princ_tok, opt_tok, ktype_tok, b64_tok = tokens
            m_ns = NAMESPACES_OPT_RE.fullmatch(opt_tok)
            if not m_ns:
                raise RuntimeError(
                    f"Forbidden or malformed option token in {label} at line {lineno}: {opt_tok!r}"
                )
            opt_ns = m_ns.group(1)
        else:
            raise RuntimeError(
                f"Non-canonical entry in {label} at line {lineno}: expected 3 or 4 tokens "
                f'(<principal> [namespaces="<ns>"] <keytype> <base64>), got {len(tokens)}'
            )
        if not PRINCIPAL_ASCII_RE.fullmatch(princ_tok):
            raise RuntimeError(f"Invalid principal in {label} at line {lineno}: {princ_tok!r}")
        if expected_namespace is not None and opt_ns is not None and opt_ns != expected_namespace:
            raise RuntimeError(
                f"Namespace option mismatch in {label} at line {lineno}: {opt_ns!r} != {expected_namespace!r}"
            )
        if ktype_tok not in ALLOWED_SSH_KEY_TYPES:
            raise RuntimeError(f"Forbidden or unsupported SSH key type in {label} at line {lineno}: {ktype_tok!r}")
        try:
            blob = base64.b64decode(b64_tok.encode("ascii"), validate=True)
        except Exception as exc:
            raise RuntimeError(f"Invalid base64 SSH key in {label} at line {lineno}: {exc}") from exc
        wire_ktype = _parse_ssh_wire_pubkey_blob(blob)
        if wire_ktype != ktype_tok:
            raise RuntimeError(
                f"SSH key type header ({ktype_tok!r}) != wire blob key type ({wire_ktype!r}) in {label} line {lineno}"
            )
        key_id = (wire_ktype, blob)
        all_keys.add(key_id)
        by_principal.setdefault(princ_tok, set()).add(key_id)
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
    """Return the deterministic 11-field canonical JCS JSON payload signed by each clean-room implementer."""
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
    """Validate independent-verification.json against closed independent-verification.schema.json.
    Fails closed unconditionally if schema file or jsonschema/referencing dependency is missing (R22-5 L-15)."""
    iv_schema_p = _assert_path_chain_no_symlink(root, "conformance/schemas/independent-verification.schema.json")
    if not iv_schema_p.is_file():
        raise RuntimeError(f"Missing required schema file: {iv_schema_p}")
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError as exc:
        raise RuntimeError(
            f"jsonschema/referencing packages are mandatory for independent-verification schema validation: {exc}"
        ) from exc
    resources = []
    for sp in sorted((root / "schemas").glob("*.schema.json")) + sorted(
        (root / "conformance" / "schemas").glob("*.schema.json")
    ):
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
    allowed_keys_for_principal: set[tuple[str, bytes]],
    principal: str,
    sig_armored: str,
    payload: bytes,
    lang: str,
) -> tuple[str, bytes]:
    """Verify SSHSIG attestation via binary pubkey extraction + sanitized single-principal ssh-keygen -Y verify.
    Returns exact verified signing (key_type, pubkey_blob)."""
    if not isinstance(principal, str) or not PRINCIPAL_ASCII_RE.fullmatch(principal):
        raise RuntimeError(f"Invalid attestation_principal for {lang!r}: {principal!r}")
    sig_ktype, sig_blob, sig_fp = _extract_sshsig_pubkey(sig_armored, expected_namespace=ATTESTATION_NAMESPACE)
    if (sig_ktype, sig_blob) not in allowed_keys_for_principal:
        raise RuntimeError(
            f"Extracted SSHSIG signing key ({sig_ktype} {sig_fp}) is not authorized for principal {principal!r} ({lang!r})"
        )
    with tempfile.TemporaryDirectory(prefix="seallink-rc1-att-") as td:
        sig_path = Path(td) / f"{lang}.sig"
        sig_path.write_text(sig_armored.strip() + "\n", encoding="utf-8")
        # Build a strictly sanitized canonical single-key allowed_signers file so OpenSSH cannot match wildcards/decoys.
        san_signers = Path(td) / "sanitized-signers"
        san_b64 = base64.b64encode(sig_blob).decode("ascii")
        san_signers.write_text(
            f'{principal} namespaces="{ATTESTATION_NAMESPACE}" {sig_ktype} {san_b64}\n',
            encoding="ascii",
        )
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(san_signers),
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
        out_txt = proc.stdout.decode("utf-8", errors="replace")
        if sig_fp not in out_txt:
            raise RuntimeError(
                f"ssh-keygen verified fingerprint mismatch for {lang!r}: expected {sig_fp!r} in {out_txt!r}"
            )
    return sig_ktype, sig_blob


def verify_promoted_from(
    *,
    root: Path,
    tag: str,
    rc_root: Path,
    rc_tag: str | None = None,
    py_nd_sha: str | None = None,
    py_total: int | None = None,
    ndjson_path: Path | None = None,
    implementer_signers_path: Path | None = None,
    release_signers_path: Path | None = None,
    require_rc_manifest: bool = True,
) -> dict[str, Any]:
    """Verify that promoting rc_root (vX.Y.Z-rcN) -> root (vX.Y.Z) has ZERO diff across all 41
    normative files outside exact release-label metadata fields, identical vectors & traces, and
    a fully verified non-symlink RC independent-verification.json manifest (D22-FIX-14, D23-FIX-16 / M-27)."""
    root = root.resolve()
    rc_root = rc_root.resolve()
    eff_rc_tag = rc_tag or _detect_root_tag(rc_root)
    m_rc = RC_TAG_RE.fullmatch(eff_rc_tag)
    if not m_rc:
        raise RuntimeError(
            f"--promoted-from tag must be a valid RC tag (^vX.Y.Z-rc[.]?N$), got {eff_rc_tag!r}"
        )
    m_fin = FINAL_TAG_RE.fullmatch(tag)
    if not m_fin:
        raise RuntimeError(
            f"Promotion target tag must be a final semver tag (^vX.Y.Z$), got {tag!r}"
        )
    if m_rc.group(1) != m_fin.group(1):
        raise RuntimeError(
            f"Promotion semver core mismatch: RC {eff_rc_tag!r} (core {m_rc.group(1)!r}) != target {tag!r} (core {m_fin.group(1)!r})"
        )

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

    # D24-FIX-19 (M-26 / R-04): Verify conformance/traces-regtest/SHA256SUMS AND every file listed therein
    # (including observed-traces.json and trace-07-tier2-spv-fixture.json) are verbatim byte-identical!
    cur_sums = _assert_path_chain_no_symlink(root, "conformance/traces-regtest/SHA256SUMS")
    rc_sums = _assert_path_chain_no_symlink(rc_root, "conformance/traces-regtest/SHA256SUMS")
    if not cur_sums.is_file() or not rc_sums.is_file():
        raise RuntimeError(f"Promotion requires conformance/traces-regtest/SHA256SUMS in both {eff_rc_tag} and {tag}")
    cur_sums_bytes = cur_sums.read_bytes()
    rc_sums_bytes = rc_sums.read_bytes()
    if cur_sums_bytes != rc_sums_bytes:
        raise RuntimeError(f"Promotion conformance/traces-regtest/SHA256SUMS differs between {eff_rc_tag} and {tag} (M-26)")
    seen_sum_files: set[str] = set()
    for raw_ln in cur_sums_bytes.decode("utf-8").split("\n"):
        ln = raw_ln.strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise RuntimeError(f"Malformed SHA256SUMS line during promotion check: {ln!r}")
        exp_h, fname = parts
        if "/" in fname or "\\" in fname or fname in (".", "..") or fname in seen_sum_files:
            raise RuntimeError(f"Invalid or duplicate filename in SHA256SUMS: {fname!r}")
        seen_sum_files.add(fname)
        rel_tr = f"conformance/traces-regtest/{fname}"
        cur_tf = _assert_path_chain_no_symlink(root, rel_tr)
        rc_tf = _assert_path_chain_no_symlink(rc_root, rel_tr)
        if not cur_tf.is_file() or not rc_tf.is_file():
            raise RuntimeError(f"Missing SHA256SUMS-listed file during promotion: {rel_tr}")
        cur_tb = cur_tf.read_bytes()
        rc_tb = rc_tf.read_bytes()
        if cur_tb != rc_tb:
            raise RuntimeError(f"Promotion file {rel_tr} differs between {eff_rc_tag} and {tag} (M-26)")
        if _sha256_bytes(cur_tb) != exp_h:
            raise RuntimeError(f"Promotion file {rel_tr} fails SHA256SUMS digest check (M-26)")
    for req_tr in ("observed-traces.json", "trace-07-tier2-spv-fixture.json"):
        if req_tr not in seen_sum_files:
            raise RuntimeError(f"conformance/traces-regtest/SHA256SUMS missing required entry {req_tr!r} (M-26)")

    # D24-FIX-19 (M-27 / R-06): Verify ALL tracked tools/*.py scripts are verbatim byte-identical across RC -> Final!
    def _collect_tools_py(base: Path) -> list[str]:
        _assert_path_chain_no_symlink(base, "tools")
        if (base / ".git").exists():
            pr = subprocess.run(["git", "ls-files", "-z", "tools/*.py"], cwd=str(base), capture_output=True)
            if pr.returncode != 0:
                raise RuntimeError(f"git ls-files tools/*.py failed in {base}")
            out = sorted(raw.decode("utf-8") for raw in pr.stdout.split(b"\x00") if raw)
        else:
            tdir = base / "tools"
            out = sorted(f"tools/{p.name}" for p in tdir.glob("*.py")) if tdir.is_dir() else []
        if not out:
            raise RuntimeError(f"No tools/*.py scripts found in {base}")
        return out

    cur_tools = _collect_tools_py(root)
    rc_tools = _collect_tools_py(rc_root)
    if cur_tools != rc_tools:
        raise RuntimeError(
            f"Promotion tools/*.py file set differs ({eff_rc_tag} -> {tag}): "
            f"added={sorted(set(cur_tools) - set(rc_tools))}, removed={sorted(set(rc_tools) - set(cur_tools))} (M-27)"
        )
    diff_tools: list[str] = []
    for trel in cur_tools:
        cur_tp = _assert_path_chain_no_symlink(root, trel)
        rc_tp = _assert_path_chain_no_symlink(rc_root, trel)
        if not cur_tp.is_file() or not rc_tp.is_file():
            raise RuntimeError(f"Non-regular file in tools/*.py during promotion: {trel}")
        if cur_tp.read_bytes() != rc_tp.read_bytes():
            diff_tools.append(trel)
    if diff_tools:
        raise RuntimeError(
            f"Promotion forbids Python script modifications across RC -> Final ({eff_rc_tag} -> {tag}): {diff_tools} (M-27)"
        )

    rc_mp = rc_root / "conformance" / "independent-verification.json"
    _assert_not_symlink(rc_mp, "--promoted-from independent-verification.json")
    if require_rc_manifest:
        if not rc_mp.is_file():
            raise RuntimeError(
                f"Promotion requires a verified non-symlink RC manifest at {rc_mp} (M-27)"
            )
        if ndjson_path is None:
            raise RuntimeError("Promotion RC manifest re-verification requires --ndjson")
        # Full fail-closed re-verification of the promoted RC tree's own Go + Rust attestations & digests!
        rc_res = verify_rc1_gate(
            tag=eff_rc_tag,
            ndjson_path=ndjson_path,
            root=rc_root,
            manifest_path=rc_mp,
            implementer_signers_path=implementer_signers_path,
            release_signers_path=release_signers_path,
            promoted_from=None,
            require_explicit_signers=False,
        )
        if rc_res["normative_content_sha256"] != cur_content_sha:
            raise RuntimeError("Promotion RC manifest normative_content_sha256 mismatch")
        if rc_res["vectors_tree_sha256"] != cur_vec_sha:
            raise RuntimeError("Promotion RC manifest vectors_tree_sha256 mismatch")
        if rc_res["live_traces_sha256"] != cur_live_sha:
            raise RuntimeError("Promotion RC manifest live_traces_sha256 mismatch")
        if py_nd_sha is not None and rc_res["canonical_ndjson_sha256"] != py_nd_sha:
            raise RuntimeError("Promotion RC manifest canonical_ndjson_sha256 mismatch")
        if py_total is not None and rc_res["py_total"] != py_total:
            raise RuntimeError("Promotion RC manifest total_cases mismatch")

    return {
        "promoted_from_tag": eff_rc_tag,
        "tag": tag,
        "normative_files_checked": len(cur_map),
        "normative_content_sha256": cur_content_sha,
        "vectors_tree_sha256": cur_vec_sha,
        "live_traces_sha256": cur_live_sha,
    }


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
    require_explicit_signers: bool = False,
) -> dict[str, Any]:
    if not SEMVER_TAG_RE.fullmatch(tag):
        raise RuntimeError(f"Invalid semver release tag: {tag!r}")
    root = root.resolve()
    if require_explicit_signers and (implementer_signers_path is None or release_signers_path is None):
        raise RuntimeError(
            "--require-explicit-signers requires BOTH --implementer-signers and --release-signers from origin/main"
        )
    mp = manifest_path or (root / "conformance" / "independent-verification.json")
    imp_signers = implementer_signers_path or (root / "conformance" / "implementer-signers")
    rel_signers = release_signers_path or (root / "ALLOWED_SIGNERS")

    _assert_not_symlink(mp, "independent-verification.json")
    if not mp.is_file():
        if DRAFT_TAG_RE.fullmatch(tag):
            raise RuntimeError(
                f"Draft tag {tag} was verified without --skip-if-draft and has no {mp} "
                f"(pass --skip-if-draft for draft builds)"
            )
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

    # Enforce strict canonical ASCII signer grammar and release/implementer key separation
    # on BOTH (wire_ktype, blob) AND canonical underlying cryptographic key material (D24-FIX-18 / BLK-4)!
    rel_keys, _ = parse_ssh_allowed_signers(rel_signers, "ALLOWED_SIGNERS")
    imp_keys, imp_by_princ = parse_ssh_allowed_signers(
        imp_signers,
        "conformance/implementer-signers",
        expected_namespace=ATTESTATION_NAMESPACE,
    )
    rel_canon = {_extract_canonical_ssh_key_material(b) for _, b in rel_keys}
    imp_canon = {_extract_canonical_ssh_key_material(b) for _, b in imp_keys}
    if (rel_keys & imp_keys) or (rel_canon & imp_canon):
        raise RuntimeError(
            "conformance/implementer-signers MUST NOT reuse any SSH key (or sk- key alias) from release ALLOWED_SIGNERS (D24-FIX-18 / BLK-4)"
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
    verified_pubkeys: dict[str, tuple[str, bytes]] = {}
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
        pk_id = _verify_ssh_attestation(
            allowed_keys_for_principal=imp_by_princ[princ],
            principal=princ,
            sig_armored=ent["attestation_sig"],
            payload=att_payload,
            lang=lang,
        )
        verified_principals[lang] = princ
        verified_pubkeys[lang] = pk_id

    # D22-FIX-15, D23-FIX-16, D24-FIX-18 (BLK-4): Distinct principals AND distinct actual signing SSH pubkeys
    # (comparing BOTH wire blobs AND canonical underlying cryptographic key material to defeat sk- aliases)!
    p_go, p_rust = verified_principals["go"], verified_principals["rust"]
    if p_go == p_rust:
        raise RuntimeError(
            f"Go and Rust clean-room attestations MUST use distinct principals (both used {p_go!r}, D22-FIX-15)"
        )
    go_canon = _extract_canonical_ssh_key_material(verified_pubkeys["go"][1])
    rust_canon = _extract_canonical_ssh_key_material(verified_pubkeys["rust"][1])
    if verified_pubkeys["go"] == verified_pubkeys["rust"] or go_canon == rust_canon:
        raise RuntimeError(
            "Go and Rust clean-room attestations MUST be signed by distinct cryptographic SSH public keys (D24-FIX-18 / BLK-4)"
        )
    if (
        verified_pubkeys["go"] in rel_keys
        or verified_pubkeys["rust"] in rel_keys
        or go_canon in rel_canon
        or rust_canon in rel_canon
    ):
        raise RuntimeError(
            "Clean-room implementer attestation MUST NOT be signed by any release ALLOWED_SIGNERS key or sk- alias (D24-FIX-18 / BLK-4)"
        )
    go_princ_canon = {_extract_canonical_ssh_key_material(b) for _, b in imp_by_princ[p_go]}
    rust_princ_canon = {_extract_canonical_ssh_key_material(b) for _, b in imp_by_princ[p_rust]}
    if not imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust]) or not go_princ_canon.isdisjoint(rust_princ_canon):
        raise RuntimeError(
            f"Go ({p_go!r}) and Rust ({p_rust!r}) implementer principals share an SSH public key (or sk- alias) in implementer-signers (D24-FIX-18 / BLK-4)"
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
            ndjson_path=ndjson_path,
            implementer_signers_path=imp_signers,
            release_signers_path=rel_signers,
            require_rc_manifest=True,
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


def run_self_test() -> int:
    """Self-test covering D23-FIX-16 (stray-backslash regression, CONFORMANCE §4.1 mini-golden & SSH golden,
    and BLK-7 / F-02 canonical signer-file & SSHSIG pubkey extraction negative controls)."""
    # 1. R22-7 H2: Stray-backslash regression & CONFORMANCE.md §4.1 worked mini-golden
    raw_sch = b'{\n  "$id": "https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json"\n}\n'
    norm_sch = normalize_normative_file("schemas/common.schema.json", raw_sch, "v1.0.0-rc1")
    assert b'\\"' not in norm_sch, f"Stray backslash in normalized schema: {norm_sch!r}"
    parsed_sch = json.loads(norm_sch.decode("utf-8"))
    assert parsed_sch["$id"] == "https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"
    mini_sch = normalize_normative_file(
        "schemas/common.schema.json",
        b'{"$id":"https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json"}\n',
        "v1.0.0-rc1",
    )
    mini_md = normalize_normative_file(
        "CONFORMANCE.md",
        b"- **Version:** `1.0.0-rc1`\n",
        "v1.0.0-rc1",
    )
    h_b = _sha256_bytes(mini_sch)
    h_a = _sha256_bytes(mini_md)
    assert h_b == "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0", h_b
    assert h_a == "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f", h_a
    h_tree = _sha256_bytes(f"a.md:{h_a}\nb.json:{h_b}\n".encode("utf-8"))
    assert h_tree == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a", h_tree
    # 1b. D24-FIX-19 (M-1 / CAA-1 Trap #9): Worked vectors/RUNNERS.md line-1 heading example (backticks preserved!)
    mini_runners = normalize_normative_file(
        "vectors/RUNNERS.md",
        b"# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n",
        "v0.0.0-example.1",
    )
    h_run = _sha256_bytes(mini_runners)
    assert h_run == "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2", h_run

    # 2. CONFORMANCE.md §4.1 golden SSHSIG extraction + ssh-keygen verify
    golden_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIBaDwrdF5Y5kHWOvNedphJKkydLzyTww3Eb4O9AeG894"
    golden_blob = base64.b64decode(golden_b64)
    golden_payload = canonical_attestation_payload(
        tag="v0.0.0-example.1",
        language="go",
        repo_commit="a" * 40,
        toolchain="go1.24.0 linux/amd64",
        total_cases=3050,
        canonical_ndjson_sha256="1" * 64,
        normative_tree_sha256="4" * 64,
        normative_content_sha256="3" * 64,
        vectors_tree_sha256="5" * 64,
        live_traces_sha256="2" * 64,
    )
    assert _sha256_bytes(golden_payload) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
    golden_sig = (
        "-----BEGIN SSH SIGNATURE-----\n"
        "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgFoPCt0XljmQdY68152mEkqTJ0v\n"
        "PJPDDcRvg70B4bz3gAAAAac2VhbGxpbmstcmMtYXR0ZXN0YXRpb24tdjEAAAAAAAAABnNo\n"
        "YTUxMgAAAFMAAAALc3NoLWVkMjU1MTkAAABAOVO978YnNOHmH3EnMTAvkEwLQeS8ulDZAC\n"
        "2bbIzGiksQWukTw+tLgIYJ+ITLLRSEAnKECt2W2CfEFS11gNpPCg==\n"
        "-----END SSH SIGNATURE-----\n"
    )
    ktype, kblob = _verify_ssh_attestation(
        allowed_keys_for_principal={("ssh-ed25519", golden_blob)},
        principal="example-go@test.invalid",
        sig_armored=golden_sig,
        payload=golden_payload,
        lang="go",
    )
    assert (ktype, kblob) == ("ssh-ed25519", golden_blob)

    # 3. BLK-7 / F-02 + D24-FIX-18 (H-1 6 separators & BLK-4 sk- aliases) negative controls
    bad_signer_lines = [
        f"*@test.invalid ssh-ed25519 {golden_b64}\n",
        f"go?@test.invalid ssh-ed25519 {golden_b64}\n",
        f"!evil,go@test.invalid ssh-ed25519 {golden_b64}\n",
        f"go@test.invalid,rust@test.invalid ssh-ed25519 {golden_b64}\n",
        f'go@test.invalid cert-authority ssh-ed25519 {golden_b64}\n',
        f'go@test.invalid namespaces="seallink-rc-attestation-v1 ssh-ed25519 AAAA" ssh-ed25519 {golden_b64}\n',
        f"go@test.invalid\u00a0ssh-ed25519 {golden_b64}\n",
        f"go@test.invalid\x1fssh-ed25519 {golden_b64}\n",
        f"go@test.invalid ssh-ed25519 {golden_b64} trailing-comment\n",
        # D24-FIX-18 (H-1 / R-01): All 6 Python str.splitlines() separators hiding a principal behind a '#' comment!
        f"# comment\x0brust@test.invalid ssh-ed25519 {golden_b64}\n",
        f"# comment\x0crust@test.invalid ssh-ed25519 {golden_b64}\n",
        f"# comment\x0drust@test.invalid ssh-ed25519 {golden_b64}\n",
        f"# comment\x1crust@test.invalid ssh-ed25519 {golden_b64}\n",
        f"# comment\x1drust@test.invalid ssh-ed25519 {golden_b64}\n",
        f"# comment\x1erust@test.invalid ssh-ed25519 {golden_b64}\n",
    ]
    def _ssh_str(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    # Build sk-ssh-ed25519@openssh.com & sk-ecdsa-sha2-nistp256@openssh.com aliases of the SAME underlying key!
    _raw_ed_pk = _extract_canonical_ssh_key_material(golden_blob)
    assert _raw_ed_pk[0] == "ed25519" and len(_raw_ed_pk[1]) == 32
    _sk_ed_app1 = _ssh_str(b"sk-ssh-ed25519@openssh.com") + _ssh_str(_raw_ed_pk[1]) + _ssh_str(b"ssh:go")
    _sk_ed_app2 = _ssh_str(b"sk-ssh-ed25519@openssh.com") + _ssh_str(_raw_ed_pk[1]) + _ssh_str(b"ssh:rust")
    assert _extract_canonical_ssh_key_material(_sk_ed_app1) == _raw_ed_pk
    assert _extract_canonical_ssh_key_material(_sk_ed_app2) == _raw_ed_pk
    _fake_p256_q = b"\x04" + b"\x11" * 64
    _ec_p256 = _ssh_str(b"ecdsa-sha2-nistp256") + _ssh_str(b"nistp256") + _ssh_str(_fake_p256_q)
    _sk_p256 = _ssh_str(b"sk-ecdsa-sha2-nistp256@openssh.com") + _ssh_str(b"nistp256") + _ssh_str(_fake_p256_q) + _ssh_str(b"ssh:x")
    assert _extract_canonical_ssh_key_material(_ec_p256) == _extract_canonical_ssh_key_material(_sk_p256) == ("nistp256", _fake_p256_q)
    # Also test 3 BLK-4 sk- alias collision scenarios directly:
    # (A1) ssh-ed25519 + sk-ssh-ed25519 same key; (A2) two sk- apps same key; (A3) release key reused as sk- alias!
    assert not {_extract_canonical_ssh_key_material(golden_blob)}.isdisjoint({_extract_canonical_ssh_key_material(_sk_ed_app1)})
    assert not {_extract_canonical_ssh_key_material(_sk_ed_app1)}.isdisjoint({_extract_canonical_ssh_key_material(_sk_ed_app2)})
    assert _extract_canonical_ssh_key_material(_sk_ed_app2) in {_extract_canonical_ssh_key_material(golden_blob)}

    # 3b. D24-FIX-19 (M-25 / R-05): Numeric RC tag selection & duplicate-RC fail-closed tests!
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-rc1", "v1.0.0-rc.2"]) == "v1.0.0-rc.2"
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-rc9", "v1.0.0-rc.10"]) == "v1.0.0-rc.10"
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-draft.24", "v2.0.0-rc1"]) == ""
    for bad_rc_list in (["v1.0.0-rc1", "v1.0.0-rc.1"], ["v1.0.0-rc1", "v1.0.0-rc01"], ["v1.0.0-rc0"]):
        try:
            select_latest_rc_tag("v1.0.0", bad_rc_list)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"M-25 bad RC candidate list was NOT rejected: {bad_rc_list!r}")

    with tempfile.TemporaryDirectory(prefix="seallink-gate-st-") as td:
        for idx, bad in enumerate(bad_signer_lines):
            fp = Path(td) / f"bad-{idx}"
            fp.write_bytes(bad.encode("utf-8"))
            try:
                parse_ssh_allowed_signers(fp, f"bad-{idx}", expected_namespace=ATTESTATION_NAMESPACE)
            except RuntimeError:
                pass
            else:
                raise AssertionError(f"BLK-7/H-1 negative control #{idx} was NOT rejected: {bad!r}")
        good_fp = Path(td) / "good"
        good_fp.write_text(
            f'example-go@test.invalid namespaces="{ATTESTATION_NAMESPACE}" ssh-ed25519 {golden_b64}\n',
            encoding="ascii",
        )
        ak, byp = parse_ssh_allowed_signers(good_fp, "good", expected_namespace=ATTESTATION_NAMESPACE)
        assert ("ssh-ed25519", golden_blob) in ak and ("ssh-ed25519", golden_blob) in byp["example-go@test.invalid"]

        # 3c. D24-FIX-18 (L-22): Non-git executable file mode rejection test!
        exec_p = Path(td) / "exec-file.md"
        exec_p.write_text("hi\n", encoding="utf-8")
        exec_p.chmod(0o755)
        try:
            _verify_git_file_modes(Path(td), ("exec-file.md",), "self-test")
        except RuntimeError:
            pass
        else:
            raise AssertionError("L-22 executable file mode in non-git CLI mode was NOT rejected")

        # 3d. D24-FIX-19 (M-26 / M-27 / L-22): Synthetic v1.0.0-rc1 -> v1.0.0 promotion parity & tamper controls!
        if (ROOT / "CONFORMANCE.md").is_file() and (ROOT / "conformance" / "traces-regtest" / "SHA256SUMS").is_file():
            import shutil

            cur_m_ver = MD_VERSION_LINE_RE.search((ROOT / "CONFORMANCE.md").read_text(encoding="utf-8"))
            assert cur_m_ver is not None
            src_bare = cur_m_ver.group(2)
            src_tag = f"v{src_bare}"
            rc_dir = Path(td) / "syn-rc1"
            fin_dir = Path(td) / "syn-v1"
            for dst_d, dst_tag in ((rc_dir, "v1.0.0-rc1"), (fin_dir, "v1.0.0")):
                dst_bare = dst_tag[1:]
                for rel in PINNED_NORMATIVE_FILES:
                    sp = ROOT / rel
                    dp = dst_d / rel
                    dp.parent.mkdir(parents=True, exist_ok=True)
                    raw_t = sp.read_text(encoding="utf-8")
                    if rel.endswith(".md"):
                        raw_t = MD_VERSION_LINE_RE.sub(rf"\g<1>{dst_bare}\g<3>", raw_t, count=1)
                        if rel == "vectors/RUNNERS.md":
                            lns_r = raw_t.splitlines(keepends=True)
                            lns_r[0] = RUNNERS_TITLE_RE.sub(rf"\g<1>{dst_tag}\g<3>", lns_r[0].rstrip("\r\n"), count=1) + ("\n" if lns_r[0].endswith("\n") else "")
                            raw_t = "".join(lns_r)
                    elif rel.startswith("registry/") and rel.endswith(".json"):
                        raw_t = REG_VERSION_LINE_RE.sub(
                            lambda m: f'{m.group(1)}{dst_bare}{m.group(3)}' if m.group(2) == src_bare else m.group(0),
                            raw_t,
                        )
                    elif rel.endswith(".schema.json"):
                        raw_t = SCHEMA_ID_LINE_RE.sub(rf'\g<1>{dst_tag}\g<3>"\g<4>', raw_t, count=1)
                        if rel.startswith("conformance/schemas/"):
                            raw_t = raw_t.replace(
                                f'"https://seallink.org/releases/{src_tag}/schemas/',
                                f'"https://seallink.org/releases/{dst_tag}/schemas/',
                            )
                    dp.write_bytes(raw_t.encode("utf-8"))
                # Copy GUIDE-01 with matching version bump (CAA-1 Trap #9)
                g1_src = ROOT / "guides" / "GUIDE-01-custody-and-signers.md"
                if g1_src.is_file():
                    g1_dst = dst_d / "guides" / "GUIDE-01-custody-and-signers.md"
                    g1_dst.parent.mkdir(parents=True, exist_ok=True)
                    g1_txt = MD_VERSION_LINE_RE.sub(rf"\g<1>{dst_bare}\g<3>", g1_src.read_text(encoding="utf-8"), count=1)
                    g1_dst.write_text(g1_txt, encoding="utf-8")
                # Copy 9 vectors (minimal valid stubs for fast unit check — exact same bytes in rc1 and v1.0.0!)
                (dst_d / "vectors").mkdir(parents=True, exist_ok=True)
                for vn in PINNED_VECTOR_SUITES:
                    (dst_d / "vectors" / vn).write_bytes(f'{{"suite":"{vn}","version":"1.0.0-rc1"}}\n'.encode("utf-8"))
                # Copy traces-regtest SHA256SUMS + listed files (minimal stubs matching SHA256SUMS)
                tr_d = dst_d / "conformance" / "traces-regtest"
                tr_d.mkdir(parents=True, exist_ok=True)
                obs_b = b'{"spec_version":"1.0.0-rc1"}\n'
                t7_b = b'{"fixture":"trace-07"}\n'
                (tr_d / "observed-traces.json").write_bytes(obs_b)
                (tr_d / "trace-07-tier2-spv-fixture.json").write_bytes(t7_b)
                (tr_d / "SHA256SUMS").write_text(
                    f"{_sha256_bytes(obs_b)}  observed-traces.json\n{_sha256_bytes(t7_b)}  trace-07-tier2-spv-fixture.json\n",
                    encoding="utf-8",
                )
                # Copy tracked tools/*.py
                (dst_d / "tools").mkdir(parents=True, exist_ok=True)
                for tp in sorted((ROOT / "tools").glob("*.py")):
                    shutil.copy2(tp, dst_d / "tools" / tp.name)
            # Clean synthetic promotion MUST PASS!
            p_ok = verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            assert p_ok["normative_files_checked"] == 41
            # Verify GUIDE-01 version matches v1.0.0
            g1_m = MD_VERSION_LINE_RE.search((fin_dir / "guides" / "GUIDE-01-custody-and-signers.md").read_text(encoding="utf-8"))
            assert g1_m is not None and g1_m.group(2) == "1.0.0"
            # Tamper #1 (M-26): edit trace-07 + rehash SHA256SUMS -> MUST FAIL!
            orig_t7 = (fin_dir / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json").read_bytes()
            orig_sums = (fin_dir / "conformance" / "traces-regtest" / "SHA256SUMS").read_bytes()
            new_t7 = b'{"fixture":"trace-07-tampered"}\n'
            (fin_dir / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json").write_bytes(new_t7)
            (fin_dir / "conformance" / "traces-regtest" / "SHA256SUMS").write_text(
                f"{_sha256_bytes(b'{\"spec_version\":\"1.0.0-rc1\"}\\n')}  observed-traces.json\n{_sha256_bytes(new_t7)}  trace-07-tier2-spv-fixture.json\n",
                encoding="utf-8",
            )
            try:
                verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("M-26 trace-07 + SHA256SUMS tamper was NOT rejected")
            (fin_dir / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json").write_bytes(orig_t7)
            (fin_dir / "conformance" / "traces-regtest" / "SHA256SUMS").write_bytes(orig_sums)
            # Tamper #2 (M-27): 1-byte comment flip in tools/speclint.py -> MUST FAIL!
            sp_fin = fin_dir / "tools" / "speclint.py"
            orig_sp = sp_fin.read_bytes()
            sp_fin.write_bytes(orig_sp + b"# tamper\n")
            try:
                verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("M-27 tools/speclint.py 1-byte flip was NOT rejected")
            sp_fin.write_bytes(orig_sp)
            # Tamper #3: 1-byte normative flip in SPEC-00 -> MUST FAIL!
            s0_fin = fin_dir / "spec" / "SPEC-00-architecture.md"
            orig_s0 = s0_fin.read_bytes()
            s0_fin.write_bytes(orig_s0 + b"\n")
            try:
                verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("Normative 1-byte flip during promotion was NOT rejected")
            s0_fin.write_bytes(orig_s0)

    # 4. Pinned corpus count & live-repo existence check
    assert len(PINNED_NORMATIVE_FILES) == 41 and len(set(PINNED_NORMATIVE_FILES)) == 41
    assert list(PINNED_NORMATIVE_FILES) == sorted(PINNED_NORMATIVE_FILES)
    assert len(PINNED_VECTOR_SUITES) == 9 and list(PINNED_VECTOR_SUITES) == sorted(PINNED_VECTOR_SUITES)
    if (ROOT / "CONFORMANCE.md").is_file():
        assert _collect_normative_files(ROOT) == list(PINNED_NORMATIVE_FILES)
        _, vmap = compute_vectors_digests(ROOT)
        assert sorted(vmap.keys()) == list(PINNED_VECTOR_SUITES)

    print(
        "verify_rc1_gate --self-test PASS "
        "(stray-backslash, mini-golden + RUNNERS example, SSHSIG extract, 15/15 BLK-7/H-1 controls, "
        "BLK-4 sk- aliases, M-25 numeric RC select, M-26/M-27 promotion tamper controls, 41/9 pinned)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified fail-closed non-draft (RC / Final) Go + Rust clean-room conformance gate (D21-FIX-30, D22-FIX-14, D22-FIX-15, D23-FIX-16)."
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit & BLK-7/H2 regression self-test")
    parser.add_argument(
        "--select-rc-tag",
        default=None,
        help="Read candidate RC tag names from stdin and print the highest-numbered RC tag matching this final tag (M-25)",
    )
    parser.add_argument("--tag", default=None, help="Verified release tag (e.g. v1.0.0-rc1 or v1.0.0)")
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
        help="RC root directory to verify zero normative diff outside exact release-label metadata fields (D22-FIX-14, D23-FIX-16)",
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
        "--require-explicit-signers",
        action="store_true",
        help="Require explicit --implementer-signers and --release-signers paths (no fallback to tag tree)",
    )
    parser.add_argument(
        "--skip-if-draft",
        action="store_true",
        help="Exit 0 with a notice if --tag matches ^vX.Y.Z-draft.N$; enforce fail-closed on ALL non-draft tags",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.select_rc_tag is not None:
        try:
            chosen = select_latest_rc_tag(args.select_rc_tag, sys.stdin.read().splitlines())
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if chosen:
            print(chosen)
        return 0
    if not args.tag:
        print("ERROR: --tag is required unless --self-test is passed", file=sys.stderr)
        return 1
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
                require_rc_manifest=False,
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
            require_explicit_signers=args.require_explicit_signers,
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
