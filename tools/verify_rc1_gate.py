#!/usr/bin/env python3
"""
Unified non-draft (RC / Final) independent dual-implementation conformance gate
(D21-FIX-30, D22-FIX-14, D22-FIX-15, D23-FIX-16).

Invoked identically by BOTH `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml`
for every non-draft tag (`! ^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$`), eliminating workflow drift.

Enforces fail-closed verification of `conformance/independent-verification.json` against
`conformance/schemas/independent-verification.schema.json`:
  1. Exact `tag` match against the verified semver release tag.
  2. Dual cycle-free normative digests over the exact PINNED 47-file clean-room normative corpus
     (all regular non-symlink `100644` files, zero directory/file symlinks):
       - `normative_tree_sha256`: raw byte-exact SHA-256 over all 47 normative files;
       - `normative_content_sha256`: release-label-normalized SHA-256 normalizing ONLY exact
         release-label metadata fields across all 47 files (validating normalized JSON, zero
         stray backslashes, enabling zero-diff `vX.Y.Z-rcN -> vX.Y.Z` promotion audits).
  3. Exact `vectors_tree_sha256` and per-file `vector_suite_sha256` over the exact PINNED 16
     `vectors/*.json` files.
  4. Exact `live_traces_sha256` over `conformance/traces-regtest/observed-traces.json`, with a strict
     `sha256sum`-format `conformance/traces-regtest/SHA256SUMS` whose every entry is verified and every
     `trace-*.json` listed.
  5. Live Python canonical NDJSON whose every line is a passing (`ok: true`) canonical `CanonicalNdjsonRow`
     of a pinned suite (all 16 present, unique `(suite, id)`, canonical order, matrix and security counts at
     or above `conformance/floor.json`), and byte-exact `canonical_ndjson_sha256`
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
     fails closed if absent or if the 18th schema file is missing).
  9. The exact `- **Evidence / Maturity:** `dual-impl`` header on all 11 decided documents; `chain-tested`
     is refused while OQ-006 is open (D28P2-FORK-12).
 10. Strict `--promoted-from` RC-to-Final promotion verification requiring a valid matching RC tag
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
from typing import Any, Iterator

ROOT = Path(os.environ.get("SEALLINK_ROOT") or Path(__file__).resolve().parent.parent).resolve()
ATTESTATION_NAMESPACE = "seallink-rc-attestation-v1"
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$")
DRAFT_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$")
FINAL_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")
RC_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)-rc\.?([1-9][0-9]*)$")
GIT_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PRINCIPAL_ASCII_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
NAMESPACES_OPT_RE = re.compile(r'^namespaces="([A-Za-z0-9._-]+)"$')

MD_VERSION_LINE_RE = re.compile(r"^(- \*\*Version:\*\*\s*`)([^`\n]+)(`)$", re.MULTILINE)
# The exact quoted non-draft header line (CONFORMANCE.md §4): one space, one backticked label, no suffix.
MD_MATURITY_LINE_RE = re.compile(r"^(- \*\*Evidence / Maturity:\*\* `)([^`\n]+)(`)$", re.MULTILINE)
# Every Evidence / Maturity header line in any list form, so a second or malformed header is counted.
MD_MATURITY_HEADER_RE = re.compile(r"^[ \t]*[-*+][ \t]+\*\*Evidence / Maturity:\*\*.*$", re.MULTILINE)
# The only maturity a non-draft tag may carry while OQ-006 (`Blocks: chain-tested`) is open (D28P2-FORK-12).
NON_DRAFT_MATURITY = "dual-impl"
RUNNERS_TITLE_RE = re.compile(r"^(# SealLink Conformance Vector Runner Contract \(`)([^`\n]+)(`\))$")
REG_VERSION_LINE_RE = re.compile(r'^(\s*"version"\s*:\s*")([^"\n]+)("(?:,)?)$', re.MULTILINE)
SCHEMA_ID_LINE_RE = re.compile(
    r'^(\s*\{?\s*"\$id"\s*:\s*"https://seallink\.org/releases/)([^"/\n]+)(/[^"\n]+)"(,?\s*\}?)$',
    re.MULTILINE,
)
# One JSON string token or structural character; ':' is implied by key position.
JSON_TOKEN_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\],]')
# Schema keywords whose values are instance data, and keywords whose object members are subschema names.
SCHEMA_LITERAL_KEYWORDS = frozenset({"const", "enum", "default", "examples"})
SCHEMA_NAME_MAP_KEYWORDS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
# One `sha256sum` text-mode line: lowercase digest, two spaces, plain file name (RT-B H-S6-08).
TRACE_SUMS_LINE_RE = re.compile(r"([0-9a-f]{64})  (\S+)")
TRACE_SUMS_NAME_RE = re.compile(r"observed-traces\.json|trace-[A-Za-z0-9][A-Za-z0-9._-]*\.json")

ALLOWED_SSH_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
})

# Pure-Python Edwards25519 curve constants for strict prime-order subgroup validation (D25-FIX-02 / FORK #5 / B12).
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_ID = (0, 1, 1, 0)

_NIST_ECDSA_CURVES: dict[str, tuple[int, int, int]] = {
    "nistp256": (
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        32,
    ),
    "nistp384": (
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        48,
    ),
    "nistp521": (
        (1 << 521) - 1,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        66,
    ),
}

_FORBIDDEN_TOOL_EXTS = frozenset({".so", ".pyd", ".dll", ".dylib", ".pth", ".pyc", ".pyo"})
_RELEASE_GUIDES = frozenset({
    "guides/GUIDE-01-custody-and-signers.md",
    "guides/GUIDE-02-protocol-scenarios.md",
    "guides/GUIDE-03-curator-v2-interop.md",
})
_PROMO_NON_NORMATIVE_ALLOWLIST = frozenset({"README.md", "CHANGELOG.md"})

# Exact pinned 47-file normative clean-room corpus (CONFORMANCE.md §4.1, D23-FIX-16 / R22-5 M-26).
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
    "registry/modules.json",
    "registry/object-types.json",
    "registry/opreturn-actions.json",
    "registry/refusal-codes.json",
    "registry/service-types.json",
    "schemas/card.schema.json",
    "schemas/common.schema.json",
    "schemas/contract.schema.json",
    "schemas/core-v2.schema.json",
    "schemas/credential.schema.json",
    "schemas/grant.schema.json",
    "schemas/guardian.schema.json",
    "schemas/invocation.schema.json",
    "schemas/log.schema.json",
    "schemas/manifest.schema.json",
    "schemas/modules-v2.schema.json",
    "schemas/name-value-v2.schema.json",
    "schemas/name-value.schema.json",
    "schemas/notarization-v2.schema.json",
    "schemas/origin.schema.json",
    "schemas/profile-agent.schema.json",
    "schemas/profile-artifact.schema.json",
    "schemas/profile-mail.schema.json",
    "schemas/runner-contract.schema.json",
    "schemas/wire-v2.schema.json",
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

# Exact pinned 11 decided SPEC/PROFILE documents requiring the exact header `- **Evidence / Maturity:** `dual-impl``
# on non-draft tags while OQ-006 is open (D26-FORK-7 / M1, D28P2-FORK-12).
PINNED_MATURITY_DOCS: tuple[str, ...] = (
    "profiles/PROFILE-agent-v1.md",
    "profiles/PROFILE-artifact-v1.md",
    "profiles/PROFILE-mail-v1.md",
    "spec/SPEC-00-architecture.md",
    "spec/SPEC-01-wire-and-crypto.md",
    "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md",
    "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md",
    "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md",
)

# Exact pinned 16-file conformance vector corpus (CONFORMANCE.md §4.1, D25-FIX-15 S=3 sharding).
PINNED_VECTOR_SUITES: tuple[str, ...] = (
    "constraints-and-schemas.json",
    "controller-continuity-v2.json",
    "core-authority-v2.json",
    "curator-interop-v2.json",
    "ledger-scripts-and-opreturn.json",
    "pqc-wire-v2.json",
    "product-modules-v2.json",
    "refusal-coverage-matrix.json",
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
    "trace-01-mail-offline-revoke.json",
    "trace-02-guardian-succession-assent.json",
    "trace-03-delegation-pool-single-use.json",
    "trace-04-agent-guardian-intake.json",
    "wire-jcs-and-hashes.json",
)
# Canonical NDJSON suite classes (RUNNERS.md §7.2) and the floor.json keys that bound their row counts.
NDJSON_DIRECT_SUITES = frozenset({
    "constraints-and-schemas.json",
    "controller-continuity-v2.json",
    "core-authority-v2.json",
    "curator-interop-v2.json",
    "ledger-scripts-and-opreturn.json",
    "pqc-wire-v2.json",
    "product-modules-v2.json",
    "wire-jcs-and-hashes.json",
})
NDJSON_MATRIX_SUITE = "refusal-coverage-matrix.json"
NDJSON_SECURITY_SUITES: tuple[str, ...] = (
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _strict_json_loads(text: str, label: str) -> Any:
    """Parse JSON whose objects carry no duplicate key at any depth (RT-B H-S6-01 / NB-S6-06)."""
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except ValueError as exc:
        raise RuntimeError(f"Invalid JSON in {label}: {exc}") from exc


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
            f"Normative corpus mismatch vs exact pinned 47-file set: "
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


def _check_label_regions(rel: str, text: str) -> None:
    if rel.endswith(".md"):
        regions = [line for line in text.splitlines() if line.startswith("- **Version:**")]
        if rel == "vectors/RUNNERS.md":
            regions.append(text.partition("\n")[0])
    else:
        regions = [text, json.dumps(_strict_json_loads(text, rel), ensure_ascii=False)]
    if any(token in region for region in regions for token in ("<RELEASE_TAG>", "<RELEASE_VERSION>")):
        raise RuntimeError(f"Reserved release placeholder in {rel}")


def _json_string_tokens(text: str) -> Iterator[tuple[int, str, str, bool, str | None, int, bool]]:
    """Yield (offset, raw token, value, is_key, member, depth, schema_member) for every string token of
    JSON text that json.loads accepted. `member` names the object member holding a value (None for keys
    and array items); `depth` counts the enclosing objects and arrays; `schema_member` is False inside a
    `const`/`enum`/`default`/`examples` instance literal and directly inside a subschema name map such as
    `properties`, where a `$ref` member is data rather than a reference (RT-B H-S6-01)."""
    stack: list[list[Any]] = []  # [is_object, expecting_key, member, literal, name_map]
    for m in JSON_TOKEN_RE.finditer(text):
        tok = m.group()
        if tok[0] == '"':
            frame = stack[-1] if stack else [False, False, None, False, False]
            value = json.loads(tok) if "\\" in tok else tok[1:-1]
            is_key = frame[0] and frame[1]
            if is_key:
                frame[1], frame[2] = False, value
            yield (m.start(), tok, value, is_key, None if is_key or not frame[0] else frame[2], len(stack),
                   not (frame[3] or frame[4]))
        elif tok in "{[":
            parent = stack[-1] if stack else None
            keyword = parent is not None and parent[0] and not (parent[3] or parent[4])
            literal = parent is not None and (parent[3] or (keyword and parent[2] in SCHEMA_LITERAL_KEYWORDS))
            name_map = tok == "{" and keyword and parent[2] in SCHEMA_NAME_MAP_KEYWORDS
            stack.append([tok == "{", True, None, literal, name_map])
        elif tok in "}]":
            stack.pop()
        else:
            stack[-1][1] = True


def _schema_tag_offsets(rel: str, text: str, tag: str) -> list[int]:
    """Return the offsets of `tag` in the single root `$id` value and, for conformance schemas, at the
    head of every release `$ref` value, whatever the JSON layout (BUG-027). Fails closed on any
    non-root `$id`, on an escaped `$id`/`$ref` key, and on the release URL in any other key or value,
    including a `$ref` member of a `const`/`enum`/`default`/`examples` instance literal (BUG-009,
    RT-B H-S6-01)."""
    url = f"https://seallink.org/releases/{tag}/"
    ref_head = f'"{url}schemas/'
    skip = len('"https://seallink.org/releases/')
    conformance = rel.startswith("conformance/schemas/")
    offsets: list[int] = []
    root_ids = refs = 0
    for start, tok, value, is_key, member, depth, schema_member in _json_string_tokens(text):
        if is_key and value == "$id" and depth != 1:
            raise RuntimeError(f"Non-root '$id' forbidden in {rel}")
        if is_key and value == "$id" and tok != '"$id"':
            raise RuntimeError(f"Escaped root '$id' key forbidden in {rel}")
        if is_key and value == "$ref" and tok != '"$ref"':
            raise RuntimeError(f"Escaped '$ref' key forbidden in {rel}")
        if member == "$id" and depth == 1:
            if root_ids or tok != f'"{url}{rel}"':
                raise RuntimeError(f"Expected exactly 1 exact root '$id' value {url + rel!r} in {rel}")
            root_ids += 1
            offsets.append(start + skip)
        elif member == "$ref" and schema_member:
            # Other release URLs in a `$ref` stay unchanged and fail the residual-label check.
            if conformance and tok.startswith(ref_head):
                refs += 1
                offsets.append(start + skip)
        elif url in value:
            raise RuntimeError(f"Release URL outside the root '$id' and schema '$ref' values in {rel}: {value[:80]!r}")
    if not root_ids:
        raise RuntimeError(f"Expected exactly 1 exact root '$id' value {url + rel!r} in {rel}")
    if conformance and not refs:
        raise RuntimeError(
            f"Expected at least 1 release-tagged $ref prefix {ref_head!r} in {rel}, found 0 (D26-FIX-17 / H-S5-10)"
        )
    return offsets


def _splice_tag(text: str, offsets: list[int], old: str, new: str) -> str:
    """Replace `old` with `new` at each offset, keeping every other character."""
    parts: list[str] = []
    pos = 0
    for off in offsets:
        parts += (text[pos:off], new)
        pos = off + len(old)
    return "".join(parts) + text[pos:]


def relabel(rel: str, raw: bytes, old_tag: str, new_tag: str) -> bytes:
    """Rewrite exact label regions, preserving unrelated bytes and line endings."""
    normalize_normative_file(rel, raw, old_tag)
    text = raw.decode("utf-8")
    if rel.endswith(".md"):
        text = MD_VERSION_LINE_RE.sub(lambda m: m[1] + new_tag[1:] + m[3], text, count=1)
        if rel == "vectors/RUNNERS.md":
            title, sep, body = text.partition("\n")
            text = title.replace(old_tag, new_tag, 1) + sep + body
    elif rel.startswith("registry/"):
        text = REG_VERSION_LINE_RE.sub(
            lambda m: m[1] + new_tag[1:] + m[3] if m[2] == old_tag[1:] else m[0], text
        )
    else:
        text = _splice_tag(text, _schema_tag_offsets(rel, text, old_tag), old_tag, new_tag)
    return text.encode("utf-8")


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

    _check_label_regions(rel, text)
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
        doc = _strict_json_loads(text, rel)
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
        norm_doc = _strict_json_loads(norm, rel)
        if not isinstance(norm_doc, dict) or norm_doc.get("version") != "<RELEASE_VERSION>":
            raise RuntimeError(f"Normalized registry JSON verification failed for {rel}")
        decoded = json.dumps(norm_doc, ensure_ascii=False)
        if bare in decoded or "https://seallink.org/releases/" in decoded:
            raise RuntimeError(f"Un-normalized version/release label remains in {rel}")
        return norm.encode("utf-8")

    if rel.endswith(".schema.json") and (rel.startswith("schemas/") or rel.startswith("conformance/schemas/")):
        doc = _strict_json_loads(text, rel)
        exp_id = f"https://seallink.org/releases/{tag}/{rel}"
        if not isinstance(doc, dict) or doc.get("$id") != exp_id:
            raise RuntimeError(
                f"Schema $id mismatch in {rel}: found {doc.get('$id') if isinstance(doc, dict) else None!r}, expected {exp_id!r}"
            )
        # Rewrite the tag only inside the root `$id` and release `$ref` string values (BUG-009, BUG-027).
        norm = _splice_tag(text, _schema_tag_offsets(rel, text, tag), tag, "<RELEASE_TAG>")
        norm_doc = _strict_json_loads(norm, rel)
        exp_norm_id = f"https://seallink.org/releases/<RELEASE_TAG>/{rel}"
        if not isinstance(norm_doc, dict) or norm_doc.get("$id") != exp_norm_id:
            raise RuntimeError(f"Normalized schema JSON $id check failed for {rel}: got {norm_doc.get('$id')!r}")
        decoded = json.dumps(norm_doc, ensure_ascii=False)
        if "https://seallink.org/releases/v" in decoded or bare in decoded:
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
        doc = _strict_json_loads(mp.read_text(encoding="utf-8"), str(mp))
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
            f"vectors/*.json set mismatch vs exact pinned 16 suites: "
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


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


def _ed_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(pt: tuple[int, int, int, int], s: int) -> tuple[int, int, int, int]:
    r = _ED_ID
    addend = pt
    k = s
    while k:
        if k & 1:
            r = _ed_add(r, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return r


def _ed_is_identity(pt: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = pt
    return x % _ED_P == 0 and (y - z) % _ED_P == 0


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def _validate_ed25519_prime_order_point(pk_b: bytes) -> bytes:
    """Decode Ed25519 public key bytes onto Edwards25519, rejecting non-canonical encodings (y >= p
    or x == 0 with sign == 1), off-curve bytes, the identity point O, all small-order torsion points,
    and all mixed-order torsion aliases K + T by enforcing P != O and l * P == O (D25-FIX-02 / FORK #5)."""
    if len(pk_b) != 32:
        raise RuntimeError(f"Invalid Ed25519 public key length: {len(pk_b)}")
    sign = (pk_b[31] >> 7) & 1
    y = int.from_bytes(pk_b, "little") & ((1 << 255) - 1)
    if y >= _ED_P:
        raise RuntimeError("Non-canonical Ed25519 public key encoding (y >= p)")
    x = _ed_recover_x(y, sign)
    if x is None:
        raise RuntimeError("Invalid or non-canonical Ed25519 curve point")
    pt = (x, y, 1, (x * y) % _ED_P)
    if _ed_is_identity(pt):
        raise RuntimeError("Ed25519 identity point is forbidden as an SSH signing key")
    if not _ed_is_identity(_ed_mul(pt, _ED_L)):
        raise RuntimeError("Ed25519 public key is not in the prime-order subgroup (torsion/mixed-order alias rejected)")
    if _ed_encode_point(pt) != pk_b:
        raise RuntimeError("Non-canonical Ed25519 point re-encoding mismatch")
    return pk_b


def _validate_nist_ecdsa_point(curve_name: str, q_b: bytes) -> bytes:
    """Validate uncompressed SEC1 affine point on NIST P-256/P-384/P-521 (cofactor 1, prime order)."""
    p, b_coeff, n_bytes = _NIST_ECDSA_CURVES[curve_name]
    if len(q_b) != 1 + 2 * n_bytes or q_b[0] != 0x04:
        raise RuntimeError(f"Malformed uncompressed SEC1 {curve_name} ECDSA point (len={len(q_b)})")
    x = int.from_bytes(q_b[1 : 1 + n_bytes], "big")
    y = int.from_bytes(q_b[1 + n_bytes :], "big")
    if not (0 <= x < p and 0 <= y < p):
        raise RuntimeError(f"Out-of-range coordinates on {curve_name} ECDSA point")
    if (y * y - (pow(x, 3, p) - 3 * x + b_coeff)) % p != 0:
        raise RuntimeError(f"Off-curve {curve_name} ECDSA public key point")
    return q_b


def _extract_canonical_ssh_key_material(blob: bytes) -> tuple[str, Any]:
    """Extract canonical underlying cryptographic key material across ALL 6 ALLOWED_SSH_KEY_TYPES
    (D24-FIX-18 / D25-FIX-02 / FORK #5 / B12), collapsing sk- wrappers onto the same underlying
    public key, dropping ssh-rsa, and enforcing canonical prime-order Edwards25519 points (P != O
    and l * P == O) + on-curve NIST ECDSA points so one private key cannot attest both Go & Rust
    or reuse an ALLOWED_SIGNERS key."""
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
        return ("ed25519", _validate_ed25519_prime_order_point(pk_b))
    if ktype == "sk-ssh-ed25519@openssh.com":
        pk_b, off = _read_ssh_string(blob, off)
        app_b, off = _read_ssh_string(blob, off)
        if len(pk_b) != 32 or len(app_b) == 0 or off != len(blob):
            raise RuntimeError(
                f"Malformed sk-ssh-ed25519@openssh.com public key blob (pk_len={len(pk_b)}, app_len={len(app_b)}, trailing={len(blob) - off})"
            )
        return ("ed25519", _validate_ed25519_prime_order_point(pk_b))
    if ktype in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        exp_curve = ktype.split("ecdsa-sha2-", 1)[1].encode("ascii")
        curve_b, off = _read_ssh_string(blob, off)
        q_b, off = _read_ssh_string(blob, off)
        if curve_b != exp_curve or len(q_b) == 0 or off != len(blob):
            raise RuntimeError(f"Malformed {ktype} public key blob (curve={curve_b!r}, trailing={len(blob) - off})")
        cname = exp_curve.decode("ascii")
        return (cname, _validate_nist_ecdsa_point(cname, q_b))
    if ktype == "sk-ecdsa-sha2-nistp256@openssh.com":
        curve_b, off = _read_ssh_string(blob, off)
        q_b, off = _read_ssh_string(blob, off)
        app_b, off = _read_ssh_string(blob, off)
        if curve_b != b"nistp256" or len(q_b) == 0 or len(app_b) == 0 or off != len(blob):
            raise RuntimeError(
                f"Malformed sk-ecdsa-sha2-nistp256@openssh.com public key blob (curve={curve_b!r}, app_len={len(app_b)}, trailing={len(blob) - off})"
            )
        return ("nistp256", _validate_nist_ecdsa_point("nistp256", q_b))
    raise RuntimeError(f"Unhandled SSH key type: {ktype!r}")


def select_latest_semver_tag(candidate_tags: list[str]) -> str:
    """Deterministically select the highest semver release tag (`vX.Y.Z[-pre]`) using strict numeric
    ranking (final > rc.N > draft.N > other pre; rc.10 > rc9; fails closed on rc0 or duplicate RC/draft
    numeric identities for the same X.Y.Z core, D25-FIX-01 / L15)."""
    by_key: dict[tuple[Any, ...], list[str]] = {}
    for raw_t in candidate_tags:
        t = raw_t.strip()
        if not t or not SEMVER_TAG_RE.fullmatch(t):
            continue
        m_fin = FINAL_TAG_RE.fullmatch(t)
        if m_fin:
            maj, mn, pat = (int(x) for x in m_fin.group(1).split("."))
            rank: tuple[Any, ...] = (maj, mn, pat, 3, (0,))
        else:
            if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-rc\.?0[0-9]*", t):
                raise RuntimeError(f"Invalid RC number: {t!r}")
            m_rc = RC_TAG_RE.fullmatch(t)
            if m_rc:
                maj, mn, pat = (int(x) for x in m_rc.group(1).split("."))
                n = int(m_rc.group(2))
                if n <= 0:
                    raise RuntimeError(f"Invalid RC number (must be >= 1): {t!r}")
                rank = (maj, mn, pat, 2, (n,))
            else:
                m_dr = re.fullmatch(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)-draft\.([0-9]+)$", t)
                if m_dr:
                    maj, mn, pat, n = int(m_dr.group(1)), int(m_dr.group(2)), int(m_dr.group(3)), int(m_dr.group(4))
                    if n <= 0:
                        raise RuntimeError(f"Invalid draft number (must be >= 1): {t!r}")
                    rank = (maj, mn, pat, 1, (n,))
                else:
                    core_s, _, pre_s = t[1:].partition("-")
                    maj, mn, pat = (int(x) for x in core_s.split("."))
                    parts_t = tuple(
                        (0, int(seg)) if seg.isdigit() else (1, seg)
                        for seg in pre_s.split(".")
                    )
                    rank = (maj, mn, pat, 0, parts_t)
        by_key.setdefault(rank, []).append(t)
    dups = {k: sorted(v) for k, v in by_key.items() if len(v) > 1}
    if dups:
        raise RuntimeError(f"Ambiguous duplicate semver tag identities: {list(dups.values())} (D25-FIX-01 / L15)")
    if not by_key:
        return ""
    return by_key[max(by_key)][0]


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
        if re.fullmatch(re.escape(final_tag) + r"-rc\.?0[0-9]*", t):
            raise RuntimeError(f"Invalid RC number: {t!r}")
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
    Rejects SSH certificates, namespace mismatches, non-canonical base64 and a non-empty `reserved` field, which
    OpenSSH ignores on verify, so any other value would make a valid signature malleable (D23-FIX-16 /
    R22-4 F-02 / R22-5 BLK-7, RT-B H-S6-05)."""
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
    if base64.b64encode(raw).decode("ascii") != b64_body:
        raise RuntimeError("Non-canonical base64 in SSH signature armor")
    if len(raw) < 10 or raw[:6] != b"SSHSIG":
        raise RuntimeError("Invalid PROTOCOL.sshsig magic prefix")
    (sig_ver,) = struct.unpack_from(">I", raw, 6)
    if sig_ver != 1:
        raise RuntimeError(f"Unsupported PROTOCOL.sshsig version: {sig_ver}")
    off = 10
    pubkey_blob, off = _read_ssh_string(raw, off)
    ns_b, off = _read_ssh_string(raw, off)
    reserved, off = _read_ssh_string(raw, off)
    _hash_alg, off = _read_ssh_string(raw, off)
    _sig_blob, off = _read_ssh_string(raw, off)
    if off != len(raw):
        raise RuntimeError("Trailing bytes in PROTOCOL.sshsig binary blob")
    if reserved != b"":
        raise RuntimeError("Non-empty PROTOCOL.sshsig reserved field")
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
    cert-authority, extra/quoted options, trailing comments, non-ASCII/control characters, non-canonical
    base64, and SSH certs)."""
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
        # Stock OpenSSH rejects non-zero pad bits, so the documented `ssh-keygen -Y verify -f` must read this file (SWARM H-S6-08).
        if base64.b64encode(blob).decode("ascii") != b64_tok:
            raise RuntimeError(f"Non-canonical base64 SSH key in {label} at line {lineno}")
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


def _schema_validator(root: Path, schema: dict[str, Any], label: str) -> Any:
    """Return a Draft 2020-12 validator for `schema` resolving `$ref`s against root's schemas.
    Fails closed unconditionally if the jsonschema/referencing dependency is missing (R22-5 L-15)."""
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError as exc:
        raise RuntimeError(
            f"jsonschema/referencing packages are mandatory for {label} schema validation: {exc}"
        ) from exc
    resources = []
    for sp in sorted((root / "schemas").glob("*.schema.json")) + sorted(
        (root / "conformance" / "schemas").glob("*.schema.json")
    ):
        sd = _strict_json_loads(sp.read_text(encoding="utf-8"), str(sp))
        uri = sd.get("$id", f"https://seallink.org/schemas/{sp.name}")
        resources.append((uri, Resource.from_contents(sd, default_specification=DRAFT202012)))
    return Draft202012Validator(schema, registry=Registry().with_resources(resources))


def _validate_manifest_schema(root: Path, doc: dict[str, Any]) -> None:
    """Validate independent-verification.json against closed independent-verification.schema.json.
    Fails closed unconditionally if schema file or jsonschema/referencing dependency is missing (R22-5 L-15)."""
    iv_schema_p = _assert_path_chain_no_symlink(root, "conformance/schemas/independent-verification.schema.json")
    if not iv_schema_p.is_file():
        raise RuntimeError(f"Missing required schema file: {iv_schema_p}")
    iv_doc = _strict_json_loads(iv_schema_p.read_text(encoding="utf-8"), str(iv_schema_p))
    val = _schema_validator(root, iv_doc, "independent-verification")
    errs = list(val.iter_errors(doc))
    if errs:
        raise RuntimeError(f"independent-verification.json failed closed schema validation: {errs[0].message}")


def _load_conformance_floor(root: Path) -> dict[str, Any]:
    """Load the tagged conformance/floor.json through the shared strict loader of tools/mutation_audit.py and
    require its suites to be the pinned 16 in canonical order (D25-FIX-03, RT-B H-S6-07 / H-S6-09)."""
    floor_p = _assert_path_chain_no_symlink(root, "conformance/floor.json")
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import mutation_audit

    doc, errs = mutation_audit.load_floor_json_strict(floor_p)
    if errs or not isinstance(doc, dict):
        raise RuntimeError("conformance/floor.json fails strict validation: " + "; ".join(errs or ["not an object"]))
    if doc["required_vector_suites"] != list(PINNED_VECTOR_SUITES):
        raise RuntimeError("conformance/floor.json required_vector_suites must be the pinned 16 suites in canonical order")
    return doc


def _verify_canonical_ndjson(data: bytes, root: Path) -> tuple[str, int]:
    """Require every LF-terminated NDJSON line to be one canonical JCS `CanonicalNdjsonRow` object of a
    pinned suite with `ok: true`, unique `(suite, id)` keys in the canonical suite, section and trace-step
    order, every pinned suite present, and the matrix and security row counts at or above the tagged
    conformance/floor.json floors (RUNNERS.md §7, BUG-028, RT-B H-S6-09). Returns (sha256, rows)."""
    if not data:
        raise RuntimeError("Live Python canonical NDJSON output is empty (py_total <= 0)")
    if not data.endswith(b"\n"):
        raise RuntimeError("Live Python canonical NDJSON must end with an LF row terminator")
    floor = _load_conformance_floor(root)
    rc_p = _assert_path_chain_no_symlink(root, "schemas/runner-contract.schema.json")
    rc_doc = _strict_json_loads(rc_p.read_text(encoding="utf-8"), "schemas/runner-contract.schema.json")
    defs = rc_doc.get("$defs") if isinstance(rc_doc, dict) else None
    if not isinstance(defs, dict) or not isinstance(defs.get("CanonicalNdjsonRow"), dict):
        raise RuntimeError("schemas/runner-contract.schema.json lacks $defs/CanonicalNdjsonRow")
    row_val = _schema_validator(root, {"$ref": f"{rc_doc.get('$id')}#/$defs/CanonicalNdjsonRow"}, "CanonicalNdjsonRow")
    lines = data[:-1].split(b"\n")
    order = {suite: index for index, suite in enumerate(PINNED_VECTOR_SUITES)}
    counts = dict.fromkeys(PINNED_VECTOR_SUITES, 0)
    seen: set[tuple[str, str]] = set()
    prev_key: tuple[int, str] | None = None
    security_refusals = 0
    for lineno, line in enumerate(lines, 1):
        try:
            text = line.decode("utf-8")
            row = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
        except ValueError as exc:
            raise RuntimeError(f"Canonical NDJSON line {lineno} is not one JSON value: {exc}") from exc
        if text != json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False):
            raise RuntimeError(f"Canonical NDJSON line {lineno} is not a canonical single-line JCS object")
        if not isinstance(row, dict) or row.get("suite") not in PINNED_VECTOR_SUITES or not isinstance(row.get("id"), str):
            raise RuntimeError(f"Canonical NDJSON line {lineno} is not a row of a pinned vector suite")
        if row.get("ok") is not True:
            raise RuntimeError(f"Canonical NDJSON line {lineno} is not a passing CanonicalNdjsonRow (ok must be true)")
        errs = list(row_val.iter_errors(row))
        if errs:
            raise RuntimeError(f"Canonical NDJSON line {lineno} fails CanonicalNdjsonRow: {errs[0].message}")
        suite, row_id = row["suite"], row["id"]
        if (suite, row_id) in seen:
            raise RuntimeError(f"Canonical NDJSON line {lineno} duplicates (suite, id) {(suite, row_id)!r}")
        seen.add((suite, row_id))
        key = (order[suite], row_id.split("#", 1)[0] if suite in NDJSON_DIRECT_SUITES else "")
        if prev_key is not None and key < prev_key:
            raise RuntimeError(f"Canonical NDJSON line {lineno} breaks the canonical suite and section order (RUNNERS.md §7.2)")
        prev_key = key
        counts[suite] += 1
        if suite.startswith("trace-") and row_id != f"{suite[:8]}#step-{counts[suite]}":
            raise RuntimeError(f"Canonical NDJSON line {lineno} is not step {counts[suite]} of {suite} (RUNNERS.md §7.2)")
        if suite in NDJSON_SECURITY_SUITES and row["verdict"] == "REFUSE":
            security_refusals += 1
    missing = sorted(suite for suite, count in counts.items() if not count)
    if missing:
        raise RuntimeError(f"Canonical NDJSON has no rows for pinned suites {missing}")
    for label, actual, floor_key in (
        (NDJSON_MATRIX_SUITE, counts[NDJSON_MATRIX_SUITE], "min_matrix_cases"),
        ("security-conformance rows", sum(counts[s] for s in NDJSON_SECURITY_SUITES), "min_security_cases"),
        ("security-conformance REFUSE rows", security_refusals, "min_security_refuse_cases"),
    ):
        if actual < floor[floor_key]:
            raise RuntimeError(f"Canonical NDJSON {label} = {actual} < conformance/floor.json {floor_key} = {floor[floor_key]}")
    return _sha256_bytes(data), len(lines)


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


def _assert_clean_tools_dir(root: Path, label: str) -> None:
    """Reject native extensions (.so/.pyd/.dll/.dylib/.pth) and package-directory shadowing
    (e.g. tools/seallink_verifier/__init__.py) under tools/ (D25-FIX-02 / H09 / F-13)."""
    tdir = root / "tools"
    if tdir.is_symlink():
        raise RuntimeError(f"Symlink forbidden for tools/ in {label}: {tdir}")
    if not tdir.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(tdir, followlinks=False):
        dp = Path(dirpath)
        for dname in list(dirnames):
            sub = dp / dname
            rel_sub = sub.relative_to(root).as_posix()
            if sub.is_symlink():
                raise RuntimeError(f"Symlink directory forbidden under tools/ in {label}: {rel_sub}")
            if dname == "__pycache__":
                # Allow strictly untracked __pycache__ containing ONLY .pyc files (never .so/.py/subdirs)
                for p_ch in sub.iterdir():
                    if p_ch.is_symlink() or not p_ch.is_file() or p_ch.suffix != ".pyc":
                        raise RuntimeError(
                            f"Forbidden non-.pyc entry inside tools/__pycache__ in {label}: {p_ch.relative_to(root).as_posix()}"
                        )
                dirnames.remove(dname)
                continue
            raise RuntimeError(
                f"Subdirectory/package shadowing forbidden under tools/ in {label}: {rel_sub} (D25-FIX-02 / H09)"
            )
        for fname in filenames:
            fp = dp / fname
            rel_f = fp.relative_to(root).as_posix()
            if fp.is_symlink():
                raise RuntimeError(f"Symlink forbidden under tools/ in {label}: {rel_f}")
            if fp.suffix.lower() in _FORBIDDEN_TOOL_EXTS:
                raise RuntimeError(
                    f"Forbidden binary/extension/bytecode file under tools/ in {label}: {rel_f} (D25-FIX-02 / H09)"
                )


def _scan_whole_tree(base: Path, label: str) -> dict[str, tuple[str, bytes]]:
    """Enumerate EVERY file across the entire repository tree (excluding only .git and untracked
    __pycache__/*.pyc) with mode + raw bytes, failing closed on ANY symlink, forbidden native
    extension, package shadowing under tools/, or git-tracked bytecode (D25-FIX-02 / FORK #5 / H09 / L22)."""
    base = base.resolve()
    _assert_clean_tools_dir(base, label)
    git_modes: dict[str, str] = {}
    has_git = (base / ".git").exists()
    if has_git:
        pr = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=str(base), capture_output=True)
        if pr.returncode != 0:
            raise RuntimeError(
                f"git ls-files -s failed in {label}: {pr.stderr.decode('utf-8', errors='replace').strip()}"
            )
        for raw in pr.stdout.split(b"\x00"):
            if not raw:
                continue
            entry = raw.decode("utf-8")
            meta, _, path_part = entry.partition("\t")
            mode = meta.split()[0] if meta.split() else ""
            if mode == "120000":
                raise RuntimeError(f"Git symlink entry forbidden in {label}: {path_part}")
            if mode == "160000":
                raise RuntimeError(
                    f"Git submodule/gitlink entry (mode 160000) forbidden in {label}: {path_part} (D26-FIX-17 / F-20)"
                )
            if mode not in {"100644", "100755"}:
                raise RuntimeError(
                    f"Unsupported Git index mode {mode!r} forbidden in {label}: {path_part} (D26-FIX-17 / F-20)"
                )
            if "__pycache__" in Path(path_part).parts or path_part.endswith((".pyc", ".pyo")):
                raise RuntimeError(f"Tracked bytecode forbidden in {label}: {path_part}")
            git_modes[path_part] = mode

    entries: dict[str, tuple[str, bytes]] = {}
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dp = Path(dirpath)
        rel_dp = dp.relative_to(base)
        for dname in list(dirnames):
            sub = dp / dname
            rel_sub = (rel_dp / dname).as_posix() if rel_dp != Path(".") else dname
            if dname == ".git" and rel_dp == Path("."):
                dirnames.remove(dname)
                continue
            if sub.is_symlink():
                raise RuntimeError(f"Symlink directory forbidden in {label}: {rel_sub}")
            if dname == "__pycache__":
                for p_ch in sub.iterdir():
                    if p_ch.is_symlink() or not p_ch.is_file() or p_ch.suffix != ".pyc":
                        raise RuntimeError(
                            f"Forbidden non-.pyc entry inside __pycache__ in {label}: {p_ch.relative_to(base).as_posix()}"
                        )
                dirnames.remove(dname)
                continue
        for fname in filenames:
            if fname == ".git" and rel_dp == Path("."):
                continue
            fp = dp / fname
            rel_f = (rel_dp / fname).as_posix() if rel_dp != Path(".") else fname
            if fp.is_symlink():
                raise RuntimeError(f"Symlink forbidden in {label}: {rel_f}")
            st = fp.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Non-regular file forbidden in {label}: {rel_f}")
            if has_git and rel_f in git_modes:
                eff_mode = git_modes[rel_f]
            else:
                eff_mode = "100755" if (st.st_mode & 0o111) else "100644"
            entries[rel_f] = (eff_mode, fp.read_bytes())
    if has_git:
        missing_tracked = sorted(set(git_modes.keys()) - set(entries.keys()))
        if missing_tracked:
            raise RuntimeError(
                f"Git index entries missing from working-tree scan in {label}: {missing_tracked} (D26-FIX-17 / F-20)"
            )
    return entries


def _verify_maturity_headers(root: Path, tag: str) -> dict[str, str]:
    """On non-draft (RC and final) tags, require exactly one Evidence / Maturity header in each of the 11
    decided SPEC-00..07 and PROFILE-* documents, equal to the exact line `- **Evidence / Maturity:** `dual-impl``
    (one space, no suffix). `chain-tested` is refused while OQ-006 is open: no manifest field can attest
    its mainnet evidence (D26-FORK-7 / R25-3 M1, D28P2-FORK-12). Draft tags (`-draft.N`) skip this check."""
    if DRAFT_TAG_RE.fullmatch(tag):
        return {}
    root = root.resolve()
    verified: dict[str, str] = {}
    failures: list[str] = []
    for rel in PINNED_MATURITY_DOCS:
        fp = _assert_path_chain_no_symlink(root, rel)
        if not fp.is_file():
            failures.append(f"{rel}: missing file")
            continue
        try:
            text = fp.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            failures.append(f"{rel}: non-UTF-8 ({exc})")
            continue
        headers = MD_MATURITY_HEADER_RE.findall(text)
        if len(headers) != 1:
            failures.append(f"{rel}: expected exactly 1 Evidence / Maturity header, found {len(headers)}")
            continue
        exact = MD_MATURITY_LINE_RE.fullmatch(headers[0])
        if exact is None:
            failures.append(f"{rel}: found {headers[0][:120]!r} (expected exactly '- **Evidence / Maturity:** `{NON_DRAFT_MATURITY}`')")
            continue
        tok = exact.group(2)
        if tok != NON_DRAFT_MATURITY:
            failures.append(f"{rel}: found {tok!r} (expected {NON_DRAFT_MATURITY!r} while OQ-006 is open)")
            continue
        verified[rel] = tok
    if failures:
        passed = len(PINNED_MATURITY_DOCS) - len(failures)
        raise RuntimeError(
            f"Non-draft tag {tag!r} requires the exact {NON_DRAFT_MATURITY} header across all "
            f"{len(PINNED_MATURITY_DOCS)} decided SPEC/PROFILE docs "
            f"({passed}/{len(PINNED_MATURITY_DOCS)} passed; D26-FORK-7 / M1, D28P2-FORK-12): " + "; ".join(failures)
        )
    return verified


def _normalize_guide_version(raw: bytes, tag: str, rel: str) -> bytes:
    """Normalize only the bare version bytes, preserving line endings and the entire body."""
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-UTF-8 {rel} in {tag}") from exc
    headers = list(re.finditer(rb"(?m)^- \*\*Version:\*\*[^\n]*", raw))
    if len(headers) != 1:
        raise RuntimeError(f"Expected exactly one Version header in {rel} ({tag}), found {len(headers)}")
    expected = f"- **Version:** `{tag[1:]}`".encode("ascii")
    header = headers[0]
    if header.group() != expected:
        raise RuntimeError(f"{rel} version mismatch in {tag} (L04)")
    return raw[:header.start()] + b"- **Version:** `<RELEASE_VERSION>`" + raw[header.end():]


def _check_promotion_guides(current, previous, tag: str, rc_tag: str) -> set[str]:
    def paths(tree):
        return {path for path in tree if re.fullmatch(r"guides/GUIDE-[^/]*\.md", path)}

    guides, old = paths(current), paths(previous)
    if guides != old or not _RELEASE_GUIDES <= guides:
        raise RuntimeError(f"Promotion guide set mismatch: added={sorted(guides - old)}, "
                           f"removed={sorted(old - guides)}, missing={sorted(_RELEASE_GUIDES - guides)}")
    for rel in sorted(guides):
        mode, raw = current[rel]
        old_mode, old_raw = previous[rel]
        if mode != "100644" or old_mode != "100644":
            raise RuntimeError(f"{rel} must have mode 100644 in both trees")
        if _normalize_guide_version(raw, tag, rel) != _normalize_guide_version(old_raw, rc_tag, rel):
            raise RuntimeError(f"Promotion diff outside exact Version header in {rel} ({rc_tag} -> {tag}) (L04)")
    return guides


def _parse_trace_sums(raw: bytes) -> dict[str, str]:
    """Strictly parse conformance/traces-regtest/SHA256SUMS into {file name: sha256}. The file is non-empty
    ASCII made only of LF-terminated `sha256sum` text-mode lines `<64 lowercase hex>  <name>`: no CR, tab,
    blank line, `*` binary marker or path. Names are unique, limited to `observed-traces.json` and
    `trace-*.json`, and both required entries are present (M-26, RT-B H-S6-08)."""
    if not raw:
        raise RuntimeError("conformance/traces-regtest/SHA256SUMS is empty")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Non-ASCII conformance/traces-regtest/SHA256SUMS: {exc}") from exc
    if not text.endswith("\n"):
        raise RuntimeError("conformance/traces-regtest/SHA256SUMS must end with an LF line terminator")
    entries: dict[str, str] = {}
    for ln in text[:-1].split("\n"):
        m = TRACE_SUMS_LINE_RE.fullmatch(ln)
        if m is None:
            raise RuntimeError(f"Malformed SHA256SUMS line: {ln!r}")
        exp_h, fname = m.groups()
        if not TRACE_SUMS_NAME_RE.fullmatch(fname) or fname in entries:
            raise RuntimeError(f"Invalid or duplicate filename in SHA256SUMS: {fname!r}")
        entries[fname] = exp_h
    for req_tr in ("observed-traces.json", "trace-07-tier2-spv-fixture.json"):
        if req_tr not in entries:
            raise RuntimeError(f"conformance/traces-regtest/SHA256SUMS missing required entry {req_tr!r} (M-26)")
    return entries


def _verify_trace_sums(root: Path) -> dict[str, str]:
    """Check every conformance/traces-regtest/SHA256SUMS entry against its file and require every
    trace-*.json fixture to be listed, so the listed set is exactly observed-traces.json plus every
    trace fixture (BUG-010, RT-B H-S6-08). Also used by run_traces_regtest.py --self-check."""
    sums = _assert_path_chain_no_symlink(root, "conformance/traces-regtest/SHA256SUMS")
    if not sums.is_file():
        raise RuntimeError(f"Missing conformance/traces-regtest/SHA256SUMS: {sums}")
    entries = _parse_trace_sums(sums.read_bytes())
    for fname, exp_h in entries.items():
        rel_tr = f"conformance/traces-regtest/{fname}"
        fp = _assert_path_chain_no_symlink(root, rel_tr)
        if not fp.is_file():
            raise RuntimeError(f"Missing SHA256SUMS-listed file: {rel_tr}")
        if _sha256_bytes(fp.read_bytes()) != exp_h:
            raise RuntimeError(f"{rel_tr} fails SHA256SUMS digest check")
    unlisted = sorted(p.name for p in sums.parent.glob("trace-*.json") if p.name not in entries)
    if unlisted:
        raise RuntimeError(f"conformance/traces-regtest/SHA256SUMS does not list {unlisted}")
    return entries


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
    """Verify via STRICT WHOLE-TREE ALLOWLIST that promoting rc_root (vX.Y.Z-rcN) -> root (vX.Y.Z)
    has ZERO added, deleted, renamed, mode-changed, or byte-modified files anywhere in the tree EXCEPT:
      1. Exact release-label metadata-only diffs across the 47 pinned normative files (`normative_content_sha256` identical);
      2. Exact version-header-only diff on every regular file matching guides/GUIDE-*.md (L04);
      3. Fresh validated `conformance/independent-verification.json`; and
      4. Non-normative `README.md` / `CHANGELOG.md` ONLY.
    Zero changes are permitted under `decisions/**`, `ALLOWED_SIGNERS`, `tools/**`, `conformance/floor.json`,
    `conformance/implementer-signers`, `conformance/p2a-regtest/**`, `conformance/traces-regtest/**`,
    `vectors/**`, or `.github/**` (D22-FIX-14, D23-FIX-16, D25-FIX-02 / FORK #5 / H09 / L04 / L22)."""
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

    # D26-FORK-7 / M1, D28P2-FORK-12: both RC and promoted final trees carry the exact 11/11 `dual-impl` header
    # (`chain-tested` is refused while OQ-006 is open).
    _verify_maturity_headers(rc_root, eff_rc_tag)
    _verify_maturity_headers(root, tag)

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
    for rel in sorted(cur_keys):
        original = (rc_root / rel).read_bytes()
        final = (root / rel).read_bytes()
        if relabel(rel, original, eff_rc_tag, tag) != final or relabel(rel, final, tag, eff_rc_tag) != original:
            raise RuntimeError(f"Promotion relabel is not byte-exact in {rel}")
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

    # Verify conformance/traces-regtest/SHA256SUMS AND every file listed therein are verbatim byte-identical!
    cur_sums = _assert_path_chain_no_symlink(root, "conformance/traces-regtest/SHA256SUMS")
    rc_sums = _assert_path_chain_no_symlink(rc_root, "conformance/traces-regtest/SHA256SUMS")
    if not cur_sums.is_file() or not rc_sums.is_file():
        raise RuntimeError(f"Promotion requires conformance/traces-regtest/SHA256SUMS in both {eff_rc_tag} and {tag}")
    cur_sums_bytes = cur_sums.read_bytes()
    rc_sums_bytes = rc_sums.read_bytes()
    if cur_sums_bytes != rc_sums_bytes:
        raise RuntimeError(f"Promotion conformance/traces-regtest/SHA256SUMS differs between {eff_rc_tag} and {tag} (M-26)")
    for fname, exp_h in _parse_trace_sums(cur_sums_bytes).items():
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

    # D25-FIX-02 (FORK #5 / H09 / L04 / L22): Strict whole-tree allowlist diff across EVERY file in both trees!
    cur_tree = _scan_whole_tree(root, f"target {tag}")
    rc_tree = _scan_whole_tree(rc_root, f"promoted RC {eff_rc_tag}")
    norm_set = set(PINNED_NORMATIVE_FILES)
    manifest_rel = "conformance/independent-verification.json"

    guides = _check_promotion_guides(cur_tree, rc_tree, tag, eff_rc_tag)
    added_all = sorted(set(cur_tree) - set(rc_tree))
    removed_all = sorted(set(rc_tree) - set(cur_tree))
    # Only conformance/independent-verification.json may be absent in rc_root when require_rc_manifest=False.
    disallowed_added = [
        p for p in added_all if not (p == manifest_rel and not require_rc_manifest)
    ]
    if disallowed_added or removed_all:
        raise RuntimeError(
            f"Promotion whole-tree file set mismatch ({eff_rc_tag} -> {tag}): "
            f"added={disallowed_added}, removed={removed_all} (D25-FIX-02 / H09)"
        )

    mode_diffs: list[str] = []
    byte_diffs: list[str] = []
    for rel in sorted(set(cur_tree) & set(rc_tree)):
        c_mode, c_bytes = cur_tree[rel]
        r_mode, r_bytes = rc_tree[rel]
        if c_mode != r_mode:
            mode_diffs.append(f"{rel} ({r_mode} -> {c_mode})")
            continue
        if rel in norm_set or rel in guides:
            # Already strictly verified for exact metadata-only diff above!
            continue
        if rel == manifest_rel or rel in _PROMO_NON_NORMATIVE_ALLOWLIST:
            if c_mode != "100644":
                mode_diffs.append(f"{rel} (non-100644 mode {c_mode})")
            continue
        if c_bytes != r_bytes:
            byte_diffs.append(rel)
    if mode_diffs:
        raise RuntimeError(
            f"Promotion file mode changes forbidden ({eff_rc_tag} -> {tag}): {mode_diffs} (D25-FIX-02 / H09)"
        )
    if byte_diffs:
        raise RuntimeError(
            f"Promotion whole-tree allowlist violated — forbidden modifications across {eff_rc_tag} -> {tag}: "
            f"{byte_diffs} (D25-FIX-02 / FORK #5 / H09 / L22)"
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
        "whole_tree_files_checked": len(cur_tree),
        "guides_checked": sorted(guides),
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
    if not SEMVER_TAG_RE.fullmatch(tag) or ("-rc" in tag and not RC_TAG_RE.fullmatch(tag)):
        raise RuntimeError(f"Invalid semver release tag: {tag!r}")
    root = root.resolve()
    _assert_clean_tools_dir(root, f"tag {tag}")
    if FINAL_TAG_RE.fullmatch(tag) and promoted_from is None:
        raise RuntimeError(
            f"Final semver tag {tag!r} MUST provide --promoted-from <rc_root> proving RC-to-Final promotion (D25-FIX-02 / L23)"
        )
    # D26-FIX-17 (F-20): Scan whole tree on ALL non-draft (RC and final) tags so 160000 gitlinks/submodules,
    # 120000 symlinks, forbidden tool shadows, and missing tracked index entries fail closed at RC entry too.
    if not DRAFT_TAG_RE.fullmatch(tag):
        _scan_whole_tree(root, f"tag {tag}")
    # D26-FORK-7 / M1, D28P2-FORK-12: enforce the exact 11/11 `- **Evidence / Maturity:** `dual-impl`` header on all
    # non-draft (RC and final) tags; `chain-tested` is refused while OQ-006 is open.
    _verify_maturity_headers(root, tag)
    if require_explicit_signers and (implementer_signers_path is None or release_signers_path is None):
        raise RuntimeError(
            "--require-explicit-signers requires BOTH --implementer-signers and --release-signers from refs/heads/main"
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
        doc = json.loads(mp.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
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
    # Every SHA256SUMS entry must match, not only the observed-traces.json line (BUG-010).
    if _verify_trace_sums(root)["observed-traces.json"] != exp_live_sha:
        raise RuntimeError("observed-traces.json disagrees with SHA256SUMS")
    if doc.get("live_traces_sha256") != exp_live_sha:
        raise RuntimeError(
            f"independent-verification.json live_traces_sha256 mismatch: "
            f"{doc.get('live_traces_sha256')!r} != {exp_live_sha!r}"
        )

    _assert_not_symlink(ndjson_path, "python canonical NDJSON")
    if not ndjson_path.is_file():
        raise RuntimeError(f"Missing live Python canonical NDJSON file: {ndjson_path}")
    py_nd_sha, py_total = _verify_canonical_ndjson(ndjson_path.read_bytes(), root)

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
        if not GIT_COMMIT_SHA_RE.fullmatch(ent["repo_commit"]) or len(set(ent["repo_commit"])) == 1:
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


def _exercise_signed_rc(root: Path, final: Path, scratch: Path) -> None:
    """Check a complete synthetic RC with two independent ephemeral attestations."""
    import copy

    tag = "v1.0.0-rc1"
    ndjson = scratch / "synthetic.ndjson"
    # One canonical CanonicalNdjsonRow per pinned suite; REFUSE is valid for every suite (RUNNERS.md §7.1),
    # and a trace suite starts at step 1 (RUNNERS.md §7.2). The synthetic floor admits one row per suite.
    good_ndjson = "".join(
        json.dumps({"id": f"{suite[:8]}#step-1" if suite.startswith("trace-") else f"synthetic#{n}", "ok": True,
                    "refusal_code": "WIRE_JSON", "suite": suite, "verdict": "REFUSE"},
                   sort_keys=True, separators=(",", ":")) + "\n"
        for n, suite in enumerate(PINNED_VECTOR_SUITES)
    ).encode("utf-8")
    ndjson.write_bytes(good_ndjson)
    manifest = scratch / "synthetic.json"
    implementers = scratch / "synthetic-implementers"
    release = scratch / "synthetic-release"
    identities = {}
    for who in ("release", "go", "rust"):
        path = scratch / who
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
        key_type, key_blob, *_ = path.with_suffix(".pub").read_text().split()
        identities[who] = f"{who}@test.invalid {key_type} {key_blob}\n"
    release.write_text(identities["release"])
    implementers.write_text(identities["go"] + identities["rust"])
    vectors, digests = compute_vectors_digests(root)
    observed = root / "conformance/traces-regtest/observed-traces.json"
    common = dict(tag=tag, normative_tree_sha256=compute_normative_tree_sha256(root),
                  normative_content_sha256=compute_normative_content_sha256(root, tag),
                  vectors_tree_sha256=vectors, live_traces_sha256=_sha256_bytes(observed.read_bytes()))
    entries = []
    for lang in ("go", "rust"):
        attrs = dict(language=lang, repo_commit=_sha256_bytes(lang.encode())[:40],
                     toolchain="synthetic", total_cases=len(PINNED_VECTOR_SUITES),
                     canonical_ndjson_sha256=_sha256_bytes(ndjson.read_bytes()))
        signature = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-n", ATTESTATION_NAMESPACE, "-f", str(scratch / lang)],
            input=canonical_attestation_payload(**common, **attrs), check=True, capture_output=True,
        ).stdout.decode("ascii")
        entries.append(dict(**attrs, status="pass", attestation_principal=lang + "@test.invalid",
                            attestation_sig=signature))
    doc = dict(**common, vector_suite_sha256=digests, implementations=entries)

    def verify(candidate: dict[str, Any]) -> dict[str, Any]:
        manifest.write_text(json.dumps(candidate))
        return verify_rc1_gate(root=root, tag=tag, ndjson_path=ndjson, manifest_path=manifest,
                               implementer_signers_path=implementers, release_signers_path=release,
                               require_explicit_signers=True)

    def reject(candidate: dict[str, Any], reason: str) -> None:
        try:
            verify(candidate)
        except RuntimeError as exc:
            assert reason in str(exc), (reason, str(exc))
        else:
            raise AssertionError(f"Gate accepted invalid {reason}")

    # Valid signatures and exact totals must pass before testing individual changes.
    assert verify(doc)["verified_principals"] == {lang: lang + "@test.invalid" for lang in ("go", "rust")}
    for field in common:
        changed = copy.deepcopy(doc)
        changed[field] = "v1.0.0-rc2" if field == "tag" else "0" * 64
        reject(changed, field)
    changed = copy.deepcopy(doc)
    changed["vector_suite_sha256"][PINNED_VECTOR_SUITES[0]] = "f" * 64
    reject(changed, "vector_suite_sha256")
    # All four opt-in suites are required independently of the legacy corpus.
    for suite in ("pqc-wire-v2.json", "controller-continuity-v2.json", "core-authority-v2.json", "curator-interop-v2.json", "product-modules-v2.json"):
        changed = copy.deepcopy(doc)
        del changed["vector_suite_sha256"][suite]
        reject(changed, "schema")
    # Each implementation must bind its own source, toolchain, totals and authorized signing key.
    for index in range(2):
        for field, value, reason in (
            ("repo_commit", "f" * 40, "repo_commit"),
            ("total_cases", 2, "total_cases"),
            ("canonical_ndjson_sha256", "0" * 64, "canonical_ndjson_sha256"),
            ("attestation_principal", "unknown@test.invalid", "not declared"),
            ("attestation_sig", entries[1-index]["attestation_sig"], "not authorized"),
            ("toolchain", "changed", "verification failed"),
        ):
            changed = copy.deepcopy(doc)
            changed["implementations"][index][field] = value
            reject(changed, reason)
    original = release.read_bytes()
    release.write_text(identities["go"])
    reject(doc, "MUST NOT reuse")
    release.write_bytes(original)
    sums = observed.parent / "SHA256SUMS"
    original = sums.read_bytes()
    try:
        sums.write_bytes(original.replace(common["live_traces_sha256"].encode(), b"0" * 64))
        reject(doc, "SHA256SUMS")
    finally:
        sums.write_bytes(original)
    # BUG-010: every SHA256SUMS entry and every trace-*.json file is checked on the ordinary RC path.
    trace7 = observed.parent / "trace-07-tier2-spv-fixture.json"
    unlisted = observed.parent / "trace-08-unlisted.json"
    t7_bytes = trace7.read_bytes()
    t7_line = next(ln for ln in original.split(b"\n") if ln.endswith(b"  trace-07-tier2-spv-fixture.json"))
    t7_sha = t7_line.split()[0]
    for reason, sums_bytes, t7_new, extra in (
        ("fails SHA256SUMS digest check", original, t7_bytes + b" ", None),  # stale entry
        ("fails SHA256SUMS digest check", original.replace(t7_sha, b"0" * 64), None, None),  # mismatched entry
        ("missing required entry", original.replace(t7_line + b"\n", b""), None, None),
        ("Missing SHA256SUMS-listed file", original + b"0" * 64 + b"  trace-09-absent.json\n", None, None),
        ("does not list", original, None, b"{}\n"),
        ("duplicate filename", original + t7_line + b"\n", None, None),
        ("Invalid or duplicate filename", original.replace(b"  trace-07", b"  ../trace-07"), None, None),
        ("Malformed SHA256SUMS line", original.replace(t7_sha, t7_sha.upper()), None, None),
        # RT-B H-S6-08: empty, CRLF, tab, single space, blank line, missing LF, binary marker, paths, extra names.
        ("SHA256SUMS is empty", b"", None, None),
        ("Malformed SHA256SUMS line", original.replace(b"\n", b"\r\n"), None, None),
        ("Malformed SHA256SUMS line", original.replace(b"  trace-07", b"\ttrace-07"), None, None),
        ("Malformed SHA256SUMS line", original.replace(b"  trace-07", b" trace-07"), None, None),
        ("Malformed SHA256SUMS line", original.replace(b"  trace-07", b" *trace-07"), None, None),
        ("Malformed SHA256SUMS line", b"\n" + original, None, None),
        ("LF line terminator", original[:-1], None, None),
        ("Invalid or duplicate filename", original.replace(b"  trace-07", b"  ./trace-07"), None, None),
        ("Invalid or duplicate filename", original + b"0" * 64 + b"  README.md\n", None, None),
    ):
        try:
            sums.write_bytes(sums_bytes)
            if t7_new is not None:
                trace7.write_bytes(t7_new)
            if extra is not None:
                unlisted.write_bytes(extra)
            reject(doc, reason)
        finally:
            sums.write_bytes(original)
            trace7.write_bytes(t7_bytes)
            unlisted.unlink(missing_ok=True)
    # BUG-028: every NDJSON line must be a canonical row of a pinned suite, and every suite must appear.
    first_row, other_rows = good_ndjson.split(b"\n", 1)
    try:
        for reason, data in (
            ("pinned vector suite", b"{}\n" + good_ndjson),
            ("pinned vector suite", good_ndjson.replace(b'"wire-jcs-and-hashes.json"', b'"unknown-suite.json"')),
            ("CanonicalNdjsonRow", good_ndjson.replace(b'"ok":true,', b"", 1)),
            ("CanonicalNdjsonRow", good_ndjson.replace(b'"ok":true', b'"ok":"true"', 1)),
            ("CanonicalNdjsonRow", good_ndjson.replace(b'"refusal_code":"WIRE_JSON"', b'"refusal_code":""', 1)),
            ("not one JSON value", first_row + b"\n\n" + other_rows),
            ("canonical single-line", good_ndjson.replace(b'"ok":true', b'"ok": true', 1)),
            ("LF row terminator", good_ndjson[:-1]),
            ("no rows for pinned suites", other_rows),
            ("no rows for pinned suites", b"".join(line + b"\n" for line in good_ndjson.splitlines() if b'"suite":"pqc-wire-v2.json"' not in line)),
            # RT-B H-S6-09: failing rows, duplicate keys and rows, non-canonical order, trace steps and floors.
            ("passing CanonicalNdjsonRow", good_ndjson.replace(b'"ok":true', b'"ok":false')),
            ("duplicate JSON key", good_ndjson.replace(b'{"id":', b'{"id":"x","id":', 1)),
            ("duplicates (suite, id)", good_ndjson + good_ndjson.split(b"\n")[-2] + b"\n"),
            ("canonical suite and section order", other_rows + first_row + b"\n"),
            ("is not step 1 of trace-01", good_ndjson.replace(b'"trace-01#step-1"', b'"trace-01#step-2"')),
            ("min_security_refuse_cases", good_ndjson.replace(
                b'"refusal_code":"WIRE_JSON","suite":"security-conformance-01-wire-identity-origin.json","verdict":"REFUSE"',
                b'"refusal_code":"","suite":"security-conformance-01-wire-identity-origin.json","verdict":"ADMIT"')),
        ):
            ndjson.write_bytes(data)
            reject(doc, reason)
    finally:
        ndjson.write_bytes(good_ndjson)
    # The schema itself admits only passing rows (RT-B H-S6-09).
    rc_schema_id = json.loads((root / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    row_schema = _schema_validator(root, {"$ref": f"{rc_schema_id}#/$defs/CanonicalNdjsonRow"}, "CanonicalNdjsonRow")
    failing_row = {"id": "synthetic#0", "ok": False, "refusal_code": "WIRE_JSON", "suite": PINNED_VECTOR_SUITES[0], "verdict": "REFUSE"}
    assert list(row_schema.iter_errors(failing_row)) and not list(row_schema.iter_errors({**failing_row, "ok": True}))
    # The tagged floor.json bounds the transcript and must itself be strict (RT-B H-S6-07 / H-S6-09).
    floor_path = root / "conformance/floor.json"
    floor_bytes = floor_path.read_bytes()
    floor_doc = json.loads(floor_bytes)
    try:
        for reason, floor_new in (
            ("min_matrix_cases", json.dumps({**floor_doc, "min_matrix_cases": 2}).encode()),
            ("min_security_cases", json.dumps({**floor_doc, "min_security_cases": 4}).encode()),
            ("required_vector_suites", json.dumps({**floor_doc, "required_vector_suites": PINNED_VECTOR_SUITES[:1]}).encode()),
            ("floor.json", json.dumps({**floor_doc, "min_matrix_cases": False}).encode()),
            ("floor.json", floor_bytes.replace(b'"min_schemas"', b'"min_schemas": 0, "min_schemas"', 1)),
            ("floor.json", None),
        ):
            if floor_new is None:
                floor_path.unlink()
            else:
                floor_path.write_bytes(floor_new)
            reject(doc, reason)
    finally:
        floor_path.write_bytes(floor_bytes)
    # Duplicate manifest keys cannot hide a second tag (RT-B NB-S6-06).
    try:
        manifest.write_text('{"tag":"v9.9.9-spoof",' + json.dumps(doc)[1:])
        verify_rc1_gate(root=root, tag=tag, ndjson_path=ndjson, manifest_path=manifest,
                        implementer_signers_path=implementers, release_signers_path=release,
                        require_explicit_signers=True)
    except RuntimeError as exc:
        assert "duplicate JSON key" in str(exc), str(exc)
    else:
        raise AssertionError("Gate accepted a manifest with a duplicate tag key")
    # A non-empty SSHSIG reserved field or non-canonical armor would make a valid signature malleable (RT-B H-S6-05).
    sig_lines = entries[0]["attestation_sig"].strip().splitlines()
    sig_raw = base64.b64decode("".join(sig_lines[1:-1]))
    off = 10
    sig_fields = []
    for _ in range(5):
        field, off = _read_ssh_string(sig_raw, off)
        sig_fields.append(field)
    assert sig_fields[2] == b""

    def armor(raw_b64: str) -> str:
        body = "\n".join(raw_b64[i:i + 70] for i in range(0, len(raw_b64), 70))
        return f"-----BEGIN SSH SIGNATURE-----\n{body}\n-----END SSH SIGNATURE-----\n"

    resv_raw = sig_raw[:10] + b"".join(
        struct.pack(">I", len(f)) + f for f in (sig_fields[0], sig_fields[1], b"X", sig_fields[3], sig_fields[4])
    )
    canon_b64 = base64.b64encode(sig_raw).decode("ascii")
    pad_at = canon_b64.index("=") - 1
    b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    padded_b64 = canon_b64[:pad_at] + b64_alphabet[b64_alphabet.index(canon_b64[pad_at]) | 1] + canon_b64[pad_at + 1:]
    assert base64.b64decode(padded_b64) == sig_raw and padded_b64 != canon_b64
    for reason, sig_new in (
        ("reserved field", armor(base64.b64encode(resv_raw).decode("ascii"))),
        ("Non-canonical base64 in SSH signature armor", armor(padded_b64)),
    ):
        changed = copy.deepcopy(doc)
        changed["implementations"][0]["attestation_sig"] = sig_new
        reject(changed, reason)
    changed = copy.deepcopy(doc)
    changed["implementations"][0]["attestation_sig"] = armor(canon_b64)
    assert verify(changed)["py_total"] == len(PINNED_VECTOR_SUITES)
    # Distinct principals must not share even an unused signing key.
    implementers.write_text(identities["go"] + identities["rust"] + identities["rust"].replace("rust@", "go@"))
    reject(doc, "share an SSH public key")
    implementers.write_text(identities["go"] + identities["rust"])
    reject({**doc, "unknown": True}, "schema validation")
    assert verify(doc)["py_total"] == len(PINNED_VECTOR_SUITES)


    # Re-verify the signed RC through the promotion path, independently of final manifest generation.
    rc_manifest = root / "conformance/independent-verification.json"
    final_manifest = final / "conformance/independent-verification.json"
    rc_manifest.write_bytes(manifest.read_bytes())
    final_manifest.write_bytes(manifest.read_bytes())
    options = dict(root=final, tag="v1.0.0", rc_root=root, rc_tag=tag, ndjson_path=ndjson,
                   implementer_signers_path=implementers, release_signers_path=release,
                   py_nd_sha=_sha256_bytes(ndjson.read_bytes()), py_total=len(PINNED_VECTOR_SUITES))

    def reject_promotion(reason: str, **kwargs: Any) -> None:
        try:
            verify_promoted_from(**{**options, **kwargs})
        except RuntimeError as exc:
            assert reason in str(exc), (reason, str(exc))
        else:
            raise AssertionError(f"Promotion missed {reason}")

    assert verify_promoted_from(**options)["normative_files_checked"] == 47
    reject_promotion("canonical_ndjson_sha256 mismatch", py_nd_sha="0" * 64)
    reject_promotion("total_cases mismatch", py_total=2)
    rc_manifest.write_text(json.dumps({**doc, "tag": "v1.0.0-rc2"}))
    reject_promotion("tag mismatch")
    rc_manifest.write_bytes(manifest.read_bytes())
    for directory in (root, final):
        unexpected = directory / "extra.txt"
        unexpected.write_bytes(b"extra")
        reject_promotion("file set mismatch")
        unexpected.unlink()
    mutable = final / "conformance/floor.json"
    mutable.chmod(0o755)
    reject_promotion("file mode changes forbidden")
    mutable.chmod(0o644)
    final_manifest.unlink()
    rc_manifest.unlink()


def run_self_test() -> int:
    """Self-test covering D23-FIX-16 (stray-backslash regression, CONFORMANCE §4.1 mini-golden & SSH golden,
    and BLK-7 / F-02 canonical signer-file & SSHSIG pubkey extraction negative controls)."""
    # 1. R22-7 H2: Stray-backslash regression & CONFORMANCE.md §4.1 worked mini-golden
    raw_sch = b'{\n  "$id": "https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json"\n}\n'
    norm_sch = normalize_normative_file("schemas/common.schema.json", raw_sch, "v1.0.0-rc1")
    assert b'\\"' not in norm_sch, f"Stray backslash in normalized schema: {norm_sch!r}"
    # JSON escapes and template collisions cannot silently change promotion labels.
    for label in (b"<RELEASE_TAG>", b"<RELEASE_VERSION>", b"v1.0.0-rc\\u0031"):
        altered = raw_sch.replace(b"\n}", b',\n  "description":"' + label + b'"\n}')
        try:
            normalize_normative_file("schemas/common.schema.json", altered, "v1.0.0-rc1")
        except RuntimeError as err:
            assert "placeholder" in str(err) or "Un-normalized" in str(err)
        else:
            raise AssertionError("template or escaped label accepted")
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
    # Valid NIST P-256 generator point G (replaces off-curve dummy point) + negative off-curve check
    _p256_gx = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296).to_bytes(32, "big")
    _p256_gy = (0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5).to_bytes(32, "big")
    _valid_p256_q = b"\x04" + _p256_gx + _p256_gy
    _ec_p256 = _ssh_str(b"ecdsa-sha2-nistp256") + _ssh_str(b"nistp256") + _ssh_str(_valid_p256_q)
    _sk_p256 = _ssh_str(b"sk-ecdsa-sha2-nistp256@openssh.com") + _ssh_str(b"nistp256") + _ssh_str(_valid_p256_q) + _ssh_str(b"ssh:x")
    assert _extract_canonical_ssh_key_material(_ec_p256) == _extract_canonical_ssh_key_material(_sk_p256) == ("nistp256", _valid_p256_q)
    # SWARM H-S6-08: the 104-byte P-256 blob leaves two base64 pad bits; non-zero pad bits decode to the same
    # key, but stock OpenSSH rejects the line, so the signer grammar requires canonical base64.
    _p256_b64 = base64.b64encode(_ec_p256).decode("ascii")
    _b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert _p256_b64.endswith("=") and not _p256_b64.endswith("==")
    _p256_padbits = _p256_b64[:-2] + _b64_alpha[_b64_alpha.index(_p256_b64[-2]) | 1] + "="
    assert base64.b64decode(_p256_padbits) == _ec_p256 and _p256_padbits != _p256_b64
    bad_signer_lines.append(f"go@test.invalid ecdsa-sha2-nistp256 {_p256_padbits}\n")
    # Also test 3 BLK-4 sk- alias collision scenarios directly:
    # (A1) ssh-ed25519 + sk-ssh-ed25519 same key; (A2) two sk- apps same key; (A3) release key reused as sk- alias!
    assert not {_extract_canonical_ssh_key_material(golden_blob)}.isdisjoint({_extract_canonical_ssh_key_material(_sk_ed_app1)})
    assert not {_extract_canonical_ssh_key_material(_sk_ed_app1)}.isdisjoint({_extract_canonical_ssh_key_material(_sk_ed_app2)})
    assert _extract_canonical_ssh_key_material(_sk_ed_app2) in {_extract_canonical_ssh_key_material(golden_blob)}

    # 3a. D25-FIX-02 (FORK #5 / B12): Reject Ed25519 torsion aliases (K + T), identity point O, non-canonical y >= p,
    # off-curve ECDSA, and dropped ssh-rsa!
    _ed_g_pt = (
        _ed_recover_x(int.from_bytes(_raw_ed_pk[1], "little") & ((1 << 255) - 1), (_raw_ed_pk[1][31] >> 7) & 1),
        int.from_bytes(_raw_ed_pk[1], "little") & ((1 << 255) - 1),
        1,
        0,
    )
    assert _ed_g_pt[0] is not None
    _ed_g_pt = (_ed_g_pt[0], _ed_g_pt[1], 1, (_ed_g_pt[0] * _ed_g_pt[1]) % _ED_P)
    _t2_pt = (0, (_ED_P - 1) % _ED_P, 1, 0)  # Exact order-2 torsion point (0, -1)
    _k_plus_t2 = _ed_encode_point(_ed_add(_ed_g_pt, _t2_pt))
    _ed_id_bytes = _ed_encode_point(_ED_ID)
    _ed_noncanon_y = _ED_P.to_bytes(32, "little")
    _ed_bad_blobs = [
        ("ed25519 K+T2 torsion alias", _ssh_str(b"ssh-ed25519") + _ssh_str(_k_plus_t2)),
        ("sk-ed25519 K+T2 torsion alias", _ssh_str(b"sk-ssh-ed25519@openssh.com") + _ssh_str(_k_plus_t2) + _ssh_str(b"ssh:")),
        ("ed25519 identity point O", _ssh_str(b"ssh-ed25519") + _ssh_str(_ed_id_bytes)),
        ("ed25519 order-2 point T2", _ssh_str(b"ssh-ed25519") + _ssh_str(_ed_encode_point(_t2_pt))),
        ("ed25519 non-canonical y >= p", _ssh_str(b"ssh-ed25519") + _ssh_str(_ed_noncanon_y)),
        ("off-curve nistp256", _ssh_str(b"ecdsa-sha2-nistp256") + _ssh_str(b"nistp256") + _ssh_str(b"\x04" + b"\x11" * 64)),
        ("dropped ssh-rsa", _ssh_str(b"ssh-rsa") + _ssh_str(b"\x01\x00\x01") + _ssh_str(b"\x00\x80" + b"\x01" * 383)),
    ]
    for _lbl_bad, _bad_b in _ed_bad_blobs:
        try:
            _extract_canonical_ssh_key_material(_bad_b)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"D25-FIX-02/FORK #5 control NOT rejected: {_lbl_bad}")

    # 3b. D24-FIX-19 (M-25) + D25-FIX-01 (L15): Numeric RC & latest-semver tag selection fail-closed tests!
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-rc1", "v1.0.0-rc.2"]) == "v1.0.0-rc.2"
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-rc9", "v1.0.0-rc.10"]) == "v1.0.0-rc.10"
    assert select_latest_rc_tag("v1.0.0", ["v1.0.0-draft.24", "v2.0.0-rc1"]) == ""
    assert select_latest_semver_tag(["v1.0.0-draft.24", "v1.0.0-rc9", "v1.0.0-rc.10"]) == "v1.0.0-rc.10"
    assert select_latest_semver_tag(["v1.0.0-draft.24", "v1.0.0-rc1", "v1.0.0-rc.2"]) == "v1.0.0-rc.2"
    assert select_latest_semver_tag(["v1.0.0-rc.10", "v1.0.0"]) == "v1.0.0"
    for bad_rc_list in (["v1.0.0-rc01"], ["v1.0.0-rc1", "v1.0.0-rc.1"], ["v1.0.0-rc1", "v1.0.0-rc01"], ["v1.0.0-rc0"]):
        try:
            select_latest_rc_tag("v1.0.0", bad_rc_list)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"M-25 bad RC candidate list was NOT rejected: {bad_rc_list!r}")
        try:
            select_latest_semver_tag(bad_rc_list)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"L15 bad semver tag list was NOT rejected: {bad_rc_list!r}")

    with tempfile.TemporaryDirectory(prefix="seallink-gate-st-") as td:
        # A control byte in a comment must fail the byte grammar even when
        # the following principal and key are otherwise valid.
        controls = Path(td) / "control-bytes"
        controls.write_bytes(b"# invalid\x0bcomment\n" + f"go@test.invalid ssh-ed25519 {golden_b64}\n".encode())
        try:
            parse_ssh_allowed_signers(controls, "control-bytes", expected_namespace=ATTESTATION_NAMESPACE)
        except RuntimeError as err:
            assert "Forbidden byte 0x0b" in str(err)
        else:
            raise AssertionError("allowed-signers grammar accepted a control byte")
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
        p256_fp = Path(td) / "p256"
        p256_fp.write_text(f"go@test.invalid ecdsa-sha2-nistp256 {_p256_b64}\n", encoding="ascii")
        assert ("ecdsa-sha2-nistp256", _ec_p256) in parse_ssh_allowed_signers(p256_fp, "p256")[0]
        p256_fp.write_text(f"go@test.invalid ecdsa-sha2-nistp256 {_p256_padbits}\n", encoding="ascii")
        try:
            parse_ssh_allowed_signers(p256_fp, "p256")
        except RuntimeError as err:
            assert "Non-canonical base64" in str(err), str(err)
        else:
            raise AssertionError("SWARM H-S6-08 non-canonical base64 pad bits were NOT rejected")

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
                # Derive both fixtures independently from every release guide, preserving all other bytes.
                for src in sorted((ROOT / "guides").glob("GUIDE-*.md")):
                    rel = src.relative_to(ROOT).as_posix()
                    if src.is_symlink() or not src.is_file():
                        raise AssertionError(f"Invalid source guide: {rel}")
                    _normalize_guide_version(src.read_bytes(), src_tag, rel)
                    dst = dst_d / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(src.read_bytes().replace(f"- **Version:** `{src_bare}`".encode(),
                                                            f"- **Version:** `{dst_bare}`".encode(), 1))
                # Copy 16 vectors (minimal valid stubs for fast unit check — exact same bytes in rc1 and v1.0.0!)
                (dst_d / "vectors").mkdir(parents=True, exist_ok=True)
                for vn in PINNED_VECTOR_SUITES:
                    (dst_d / "vectors" / vn).write_bytes(f'{{"suite":"{vn}","version":"1.0.0-rc1"}}\n'.encode("utf-8"))
                # Copy traces-regtest SHA256SUMS + listed files + run_traces_regtest.py + floor.json + requirements-ci.txt + p2a-regtest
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
                (tr_d / "run_traces_regtest.py").write_text("# stub runner\n", encoding="utf-8")
                # A strict floor.json whose case floors admit the one-row-per-suite synthetic transcript.
                syn_floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
                syn_floor.update(min_matrix_cases=1, min_security_cases=3, min_security_refuse_cases=3)
                (dst_d / "conformance" / "floor.json").write_text(json.dumps(syn_floor, indent=2) + "\n", encoding="utf-8")
                p2a_d = dst_d / "conformance" / "p2a-regtest"
                p2a_d.mkdir(parents=True, exist_ok=True)
                (p2a_d / "observed-result.json").write_text('{"ok":true}\n', encoding="utf-8")
                # Copy tracked tools/*.py + requirements-ci.txt
                (dst_d / "tools").mkdir(parents=True, exist_ok=True)
                for tp in sorted((ROOT / "tools").glob("*.py")):
                    shutil.copy2(tp, dst_d / "tools" / tp.name)
                if (ROOT / "tools" / "requirements-ci.txt").is_file():
                    shutil.copy2(ROOT / "tools" / "requirements-ci.txt", dst_d / "tools" / "requirements-ci.txt")

            # D26-FORK-7 / M1 paired maturity controls: draft skips; 0/11 & 10/11 FAIL; 11/11 PASS!
            if DRAFT_TAG_RE.fullmatch(src_tag):
                assert _verify_maturity_headers(ROOT, src_tag) == {}
                # (a) 0/11 negative control (copied draft headers on RC & Final MUST FAIL!)
                for _m_root, _m_tag in ((rc_dir, "v1.0.0-rc1"), (fin_dir, "v1.0.0")):
                    try:
                        _verify_maturity_headers(_m_root, _m_tag)
                    except RuntimeError as exc_m0:
                        assert "0/11 passed" in str(exc_m0), str(exc_m0)
                    else:
                        raise AssertionError(f"D26-FORK-7 0/11 stale maturity headers NOT rejected on {_m_tag}")
                try:
                    verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
                except RuntimeError as exc_pm0:
                    assert "dual-impl" in str(exc_pm0), str(exc_pm0)
                else:
                    raise AssertionError("D26-FORK-7 0/11 stale maturity headers NOT rejected in verify_promoted_from")

            def _set_doc_maturity(doc_path: Path, tok: str) -> None:
                # Write the exact quoted header line, dropping any draft evidence suffix.
                raw_m = doc_path.read_text(encoding="utf-8")
                new_m = MD_MATURITY_HEADER_RE.sub(lambda m: f"- **Evidence / Maturity:** `{tok}`", raw_m, count=1)
                doc_path.write_bytes(new_m.encode("utf-8"))

            # (b) Upgrade 10/11 docs to dual-impl (leaving SPEC-00 stale) -> MUST FAIL (10/11)!
            for _mrel in PINNED_MATURITY_DOCS:
                if _mrel == "spec/SPEC-00-architecture.md":
                    continue
                _set_doc_maturity(rc_dir / _mrel, "dual-impl")
                _set_doc_maturity(fin_dir / _mrel, "dual-impl")
            if DRAFT_TAG_RE.fullmatch(src_tag):
                try:
                    _verify_maturity_headers(rc_dir, "v1.0.0-rc1")
                except RuntimeError as exc_m10:
                    assert "10/11 passed" in str(exc_m10) and "SPEC-00" in str(exc_m10), str(exc_m10)
                else:
                    raise AssertionError("D26-FORK-7 10/11 partial maturity headers (SPEC-00 stale) NOT rejected")
            # (c) Flip SPEC-00 to dual-impl (now 11/11!) and briefly revert PROFILE-mail-v1 -> MUST FAIL (10/11)!
            _set_doc_maturity(rc_dir / "spec/SPEC-00-architecture.md", "dual-impl")
            _set_doc_maturity(fin_dir / "spec/SPEC-00-architecture.md", "dual-impl")
            _set_doc_maturity(rc_dir / "profiles/PROFILE-mail-v1.md", "vectors")
            try:
                _verify_maturity_headers(rc_dir, "v1.0.0-rc1")
            except RuntimeError as exc_mp10:
                assert "10/11 passed" in str(exc_mp10) and "PROFILE-mail-v1" in str(exc_mp10), str(exc_mp10)
            else:
                raise AssertionError("D26-FORK-7 10/11 partial maturity headers (PROFILE-mail-v1 stale) NOT rejected")
            _set_doc_maturity(rc_dir / "profiles/PROFILE-mail-v1.md", "dual-impl")
            # (c2) Multi-line split header (`- **Evidence / Maturity:**\n`dual-impl``) MUST FAIL!
            _s0_rc_p = rc_dir / "spec/SPEC-00-architecture.md"
            _orig_s0_rc = _s0_rc_p.read_bytes()
            _s0_rc_p.write_text(
                _s0_rc_p.read_text(encoding="utf-8").replace(
                    "- **Evidence / Maturity:** `dual-impl`",
                    "- **Evidence / Maturity:**\n`dual-impl`",
                    1,
                ),
                encoding="utf-8",
            )
            try:
                _verify_maturity_headers(rc_dir, "v1.0.0-rc1")
            except RuntimeError as exc_ml:
                assert "10/11 passed" in str(exc_ml) and "SPEC-00" in str(exc_ml), str(exc_ml)
            else:
                raise AssertionError("D26-FORK-7 multi-line split Evidence / Maturity header was NOT rejected")
            _s0_rc_p.write_bytes(_orig_s0_rc)
            # (d) 11/11 positive control: BOTH rc_dir and fin_dir MUST PASS!
            assert len(_verify_maturity_headers(rc_dir, "v1.0.0-rc1")) == 11
            assert len(_verify_maturity_headers(fin_dir, "v1.0.0")) == 11

            # (e) D28P2-FORK-12 (SWARM H-S6-01 / H-S6-02): while OQ-006 is open `chain-tested` is refused, and so are a
            # TAB, a double space, a suffix after the label and a second header; only the exact line passes.
            _s2_rc_p = rc_dir / "spec/SPEC-02-ledger-and-names.md"
            _orig_s2_rc = _s2_rc_p.read_bytes()
            for _bad_line, _why in (
                (b"- **Evidence / Maturity:** `chain-tested`", "found 'chain-tested'"),
                (b"- **Evidence / Maturity:**\t`dual-impl`", "SPEC-02"),
                (b"- **Evidence / Maturity:**  `dual-impl`", "SPEC-02"),
                (b"- **Evidence / Maturity:** `dual-impl` (not yet qualified)", "SPEC-02"),
                (b"- **Evidence / Maturity:** `dual-impl`\n* **Evidence / Maturity:** `vectors`", "found 2"),
            ):
                _s2_rc_p.write_bytes(_orig_s2_rc.replace(b"- **Evidence / Maturity:** `dual-impl`", _bad_line, 1))
                try:
                    _verify_maturity_headers(rc_dir, "v1.0.0-rc1")
                except RuntimeError as exc_ct:
                    assert "10/11 passed" in str(exc_ct) and _why in str(exc_ct), str(exc_ct)
                else:
                    raise AssertionError(f"D28P2-FORK-12 maturity header {_bad_line!r} was NOT rejected")
            _s2_rc_p.write_bytes(_orig_s2_rc)
            # The exact 11/11 `dual-impl` headers must still satisfy the full signature gate.
            _exercise_signed_rc(rc_dir, fin_dir, Path(td))
            # Clean synthetic promotion MUST PASS!
            p_ok = verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            assert p_ok["normative_files_checked"] == 47
            # Each negative must reach the intended guide diagnostic with both complete tree fixtures.
            source_guides = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "guides").glob("GUIDE-*.md"))
            assert p_ok["guides_checked"] == source_guides and _RELEASE_GUIDES <= set(source_guides)

            def refused_guide(reason: str, path: str) -> None:
                try:
                    verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir,
                                         rc_tag="v1.0.0-rc1", require_rc_manifest=False)
                except RuntimeError as exc:
                    if reason in str(exc) and path in str(exc):
                        return
                    raise
                raise AssertionError(f"Promotion accepted {path} despite expected {reason}")

            for rel in source_guides:
                dst = fin_dir / rel
                original = dst.read_bytes()
                dst.write_bytes((rc_dir / rel).read_bytes())
                refused_guide("version mismatch", rel)
                dst.write_bytes(original + b"\n- **Version:** `1.0.0`\n")
                refused_guide("exactly one Version header", rel)
                dst.write_bytes(original + b"\nextra prose\n")
                refused_guide("diff outside exact Version header", rel)
                dst.unlink()
                refused_guide("guide set mismatch", rel)
                dst.symlink_to(rc_dir / rel)
                refused_guide("Symlink forbidden", rel)
                dst.unlink()
                dst.write_bytes(original)
                dst.chmod(0o755)
                refused_guide("must have mode 100644", rel)
                dst.chmod(0o644)
                extra = dst.with_name(dst.stem + "-extra.md")
                extra.write_bytes(original)
                refused_guide("guide set mismatch", extra.relative_to(fin_dir).as_posix())
                extra.unlink()
            # Restoring all plants must restore the identical passing promotion.
            assert verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1",
                                        require_rc_manifest=False) == p_ok
            # Tamper #1 (M-26): edit trace-07 + rehash SHA256SUMS -> MUST FAIL! (Python 3.11-safe, no backslashes in f-string expr)
            orig_t7 = (fin_dir / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json").read_bytes()
            orig_sums = (fin_dir / "conformance" / "traces-regtest" / "SHA256SUMS").read_bytes()
            new_t7 = b'{"fixture":"trace-07-tampered"}\n'
            obs_stub_sha = _sha256_bytes(b'{"spec_version":"1.0.0-rc1"}\n')
            (fin_dir / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json").write_bytes(new_t7)
            (fin_dir / "conformance" / "traces-regtest" / "SHA256SUMS").write_text(
                f"{obs_stub_sha}  observed-traces.json\n{_sha256_bytes(new_t7)}  trace-07-tier2-spv-fixture.json\n",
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
            # Tamper #4 (D25-FIX-02 / H09 / L22): floor.json, requirements-ci.txt, run_traces_regtest.py, p2a-regtest, .so, package shadow -> ALL MUST FAIL!
            for _t_label, _t_rel, _t_bytes in (
                ("floor.json", "conformance/floor.json", b'{"min_schemas":0}\n'),
                ("requirements-ci.txt", "tools/requirements-ci.txt", b"# tampered\n"),
                ("run_traces_regtest.py", "conformance/traces-regtest/run_traces_regtest.py", b"# tampered\n"),
                ("p2a-regtest", "conformance/p2a-regtest/observed-result.json", b'{"ok":false}\n'),
            ):
                _tp = fin_dir / _t_rel
                if not _tp.is_file():
                    continue
                _orig_t = _tp.read_bytes()
                _tp.write_bytes(_t_bytes)
                try:
                    verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
                except RuntimeError:
                    pass
                else:
                    raise AssertionError(f"H09/L22 whole-tree tamper NOT rejected: {_t_label}")
                _tp.write_bytes(_orig_t)
            # Native .so shadow under tools/ -> MUST FAIL!
            _so_p = fin_dir / "tools" / "seallink_verifier.cpython-312-x86_64-linux-gnu.so"
            _so_p.write_bytes(b"DUMMY_SO")
            try:
                verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("H09 tools/*.so shadowing NOT rejected")
            _so_p.unlink()
            # Package directory shadow under tools/ -> MUST FAIL!
            _pkg_p = fin_dir / "tools" / "seallink_verifier"
            _pkg_p.mkdir()
            (_pkg_p / "__init__.py").write_text("# shadow\n", encoding="utf-8")
            try:
                verify_promoted_from(root=fin_dir, tag="v1.0.0", rc_root=rc_dir, rc_tag="v1.0.0-rc1", require_rc_manifest=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("H09 tools/seallink_verifier/__init__.py shadowing NOT rejected")
            shutil.rmtree(_pkg_p)
            # Tamper #5 (L23): Final semver tag v1.0.0 WITHOUT --promoted-from MUST FAIL!
            try:
                verify_rc1_gate(tag="v1.0.0", ndjson_path=Path(td) / "dummy.ndjson", root=fin_dir, promoted_from=None)
            except RuntimeError as exc_l23:
                assert "--promoted-from" in str(exc_l23), str(exc_l23)
            else:
                raise AssertionError("L23 final tag without --promoted-from was NOT rejected")

        # 3e. D26-FIX-17 (F-20 & H-S5-10): _scan_whole_tree gitlink (160000) / symlink (120000) / missing-tracked-file & $ref count>=1 controls!
        _cs_zero_ref = b'{\n  "$id": "https://seallink.org/releases/v1.0.0-rc1/conformance/schemas/chainview.schema.json"\n}\n'
        try:
            normalize_normative_file("conformance/schemas/chainview.schema.json", _cs_zero_ref, "v1.0.0-rc1")
        except RuntimeError as exc_zr:
            assert "at least 1 release-tagged $ref" in str(exc_zr), str(exc_zr)
        else:
            raise AssertionError("H-S5-10 conformance schema with 0 release $ref prefixes was NOT rejected")
        _cs_two_refs = (
            b'{\n'
            b'  "$id": "https://seallink.org/releases/v1.0.0-rc1/conformance/schemas/chainview.schema.json",\n'
            b'  "a": {"$ref": "https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json#/$defs/Hex64"},\n'
            b'  "b": {"$ref": "https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json#/$defs/Hex64"}\n'
            b'}\n'
        )
        _cs_norm = normalize_normative_file("conformance/schemas/chainview.schema.json", _cs_two_refs, "v1.0.0-rc1")
        assert _cs_norm.count(b'"https://seallink.org/releases/<RELEASE_TAG>/schemas/') == 2

        # 3f. BUG-009 / BUG-027: the tag is rewritten only inside the root `$id` and release `$ref` values, in any
        # JSON layout; a release URL anywhere else, a non-root `$id`, or a leaked tag must fail closed.
        _rel_u = "https://seallink.org/releases/v1.0.0-rc1/"
        _cs_rel = "conformance/schemas/chainview.schema.json"
        _cs_head = '{"$id":"' + _rel_u + _cs_rel + '","a":{"$ref":"' + _rel_u + 'schemas/common.schema.json#/$defs/Hex64"}'
        _cs_compact = (_cs_head + ',"type":"object"}\n').encode()
        _cs_final = _cs_compact.replace(b"v1.0.0-rc1", b"v1.0.0")
        assert normalize_normative_file(_cs_rel, _cs_compact, "v1.0.0-rc1") == _cs_compact.replace(b"v1.0.0-rc1", b"<RELEASE_TAG>")
        assert relabel(_cs_rel, _cs_compact, "v1.0.0-rc1", "v1.0.0") == _cs_final
        assert relabel(_cs_rel, _cs_final, "v1.0.0", "v1.0.0-rc1") == _cs_compact
        _sch_head = '{"$id":"' + _rel_u + 'schemas/common.schema.json","type":"object"'
        _sch_compact = (_sch_head + "}\n").encode()
        assert normalize_normative_file("schemas/common.schema.json", _sch_compact, "v1.0.0-rc1") == _sch_compact.replace(
            b"v1.0.0-rc1", b"<RELEASE_TAG>"
        )
        _audit_009 = json.dumps(
            {"$id": _rel_u + _cs_rel, "$ref": _rel_u + "schemas/common.schema.json", "description": _rel_u + "schemas/example"},
            indent=2,
        )
        for _bad_rel, _bad_text, _why in (
            (_cs_rel, _audit_009, "Release URL outside"),
            (_cs_rel, _cs_head + ',"const":"' + _rel_u + 'schemas/x"}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"enum":["' + _rel_u + 'schemas/x"]}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"' + _rel_u + 'schemas/x":{}}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"description":"see \\"' + _rel_u + 'schemas/x\\""}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"b":{"$id":"' + _rel_u + 'schemas/x.json"}}', "Non-root '$id'"),
            (_cs_rel, _cs_head + ',"b":{"$id":"x.json"}}', "Non-root '$id'"),
            (_cs_rel, _cs_head + ',"$id":"' + _rel_u + _cs_rel + '"}', "duplicate JSON key"),
            (_cs_rel, _cs_head.replace('"$id"', '"\\u0024id"') + "}", "Escaped root '$id'"),
            ("schemas/common.schema.json", _sch_head + ',"description":"' + _rel_u + 'schemas/x"}', "Release URL outside"),
            ("schemas/common.schema.json", _sch_head + ',"$defs":{"X":{"$id":"' + _rel_u + 'schemas/x.json"}}}', "Non-root '$id'"),
            ("schemas/common.schema.json", _sch_head + ',"title":"1.0.0-rc1"}', "Un-normalized"),
            # RT-B H-S6-01 / NB-S6-06: a `$ref` member of an instance literal is data, not a reference, so its release
            # URL fails closed; escaped `$ref` keys and duplicate keys fail closed too.
            (_cs_rel, _cs_head + ',"properties":{"x":{"const":{"$ref":"' + _rel_u + 'schemas/mutated"}}}}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"enum":[{"$ref":"' + _rel_u + 'schemas/x"}]}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"default":{"a":[{"$ref":"' + _rel_u + 'schemas/x"}]}}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"examples":[{"$ref":"' + _rel_u + 'schemas/x"}]}', "Release URL outside"),
            (_cs_rel, _cs_head + ',"properties":{"$ref":"' + _rel_u + 'schemas/x"}}', "Release URL outside"),
            (_cs_rel, _cs_head.replace('"$ref"', '"\\u0024ref"') + "}", "Escaped '$ref' key"),
            (_cs_rel, '{"$id":null,' + _cs_head[1:] + "}", "duplicate JSON key"),
            ("registry/actions.json", '{\n  "version": "0.0.0",\n  "version": "1.0.0-rc1"\n}\n', "duplicate JSON key"),
        ):
            try:
                normalize_normative_file(_bad_rel, _bad_text.encode(), "v1.0.0-rc1")
            except RuntimeError as exc_lbl:
                assert _why in str(exc_lbl), (_why, str(exc_lbl))
            else:
                raise AssertionError(f"BUG-009/027 schema label control NOT rejected: {_bad_text!r}")
        # Subschemas named like literal keywords (`properties.default`, `$defs.enum`) keep their release `$ref`.
        _cs_named = (
            _cs_head + ',"properties":{"default":{"$ref":"' + _rel_u + 'schemas/common.schema.json#/$defs/Hex64"}},'
            '"$defs":{"enum":{"$ref":"' + _rel_u + 'schemas/common.schema.json"}}}\n'
        ).encode()
        assert normalize_normative_file(_cs_rel, _cs_named, "v1.0.0-rc1") == _cs_named.replace(b"v1.0.0-rc1", b"<RELEASE_TAG>")
        assert relabel(_cs_rel, relabel(_cs_rel, _cs_named, "v1.0.0-rc1", "v1.0.0"), "v1.0.0", "v1.0.0-rc1") == _cs_named

        _g_sub = Path(td) / "f20-sub"
        _g_sub.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(_g_sub), check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=str(_g_sub), check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(_g_sub), check=True)
        (_g_sub / "evil.txt").write_text("sub\n", encoding="utf-8")
        subprocess.run(["git", "add", "evil.txt"], cwd=str(_g_sub), check=True)
        subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "sub"], cwd=str(_g_sub), check=True)
        _sub_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(_g_sub), text=True).strip()

        def _mk_f20_repo(rname: str) -> Path:
            rp = Path(td) / rname
            rp.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(rp), check=True)
            subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=str(rp), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(rp), check=True)
            (rp / "README.md").write_text("ok\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=str(rp), check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"], cwd=str(rp), check=True)
            return rp

        _g_clean = _mk_f20_repo("f20-clean")
        _e_clean = _scan_whole_tree(_g_clean, "f20-clean")
        assert "README.md" in _e_clean

        _g_link = _mk_f20_repo("f20-gitlink")
        subprocess.run(
            ["git", "update-index", "--add", "--cacheinfo", f"160000,{_sub_sha},vendor/sub"],
            cwd=str(_g_link),
            check=True,
        )
        (_g_link / "vendor" / "sub").mkdir(parents=True)
        try:
            _scan_whole_tree(_g_link, "f20-gitlink")
        except RuntimeError as exc_gl:
            assert "160000" in str(exc_gl), str(exc_gl)
        else:
            raise AssertionError("F-20 mode 160000 gitlink/submodule was NOT rejected by _scan_whole_tree")
        # Also verify verify_rc1_gate(tag="v1.0.0-rc1", ...) directly rejects 160000 gitlink on RC tags!
        try:
            verify_rc1_gate(tag="v1.0.0-rc1", ndjson_path=Path(td) / "dummy.ndjson", root=_g_link)
        except RuntimeError as exc_rc_gl:
            assert "160000" in str(exc_rc_gl), str(exc_rc_gl)
        else:
            raise AssertionError("F-20 mode 160000 gitlink/submodule was NOT rejected by verify_rc1_gate on RC tag")

        _g_sym = _mk_f20_repo("f20-symlink")
        (_g_sym / "badlink").symlink_to("README.md")
        subprocess.run(["git", "add", "badlink"], cwd=str(_g_sym), check=True)
        try:
            _scan_whole_tree(_g_sym, "f20-symlink")
        except RuntimeError as exc_sy:
            assert "symlink" in str(exc_sy).lower(), str(exc_sy)
        else:
            raise AssertionError("F-20 mode 120000 symlink was NOT rejected by _scan_whole_tree")

        _g_miss = _mk_f20_repo("f20-missing-tracked")
        (_g_miss / "README.md").unlink()
        try:
            _scan_whole_tree(_g_miss, "f20-missing-tracked")
        except RuntimeError as exc_ms:
            assert "missing from working-tree scan" in str(exc_ms), str(exc_ms)
        else:
            raise AssertionError("F-20 deleted tracked index file was NOT rejected by _scan_whole_tree")

    # 4. Pinned corpus count & live-repo existence check
    assert len(PINNED_NORMATIVE_FILES) == 47 and len(set(PINNED_NORMATIVE_FILES)) == 47
    assert list(PINNED_NORMATIVE_FILES) == sorted(PINNED_NORMATIVE_FILES)
    assert sum(rel.startswith("registry/") for rel in PINNED_NORMATIVE_FILES) == 11
    assert sum(rel.endswith(".json") for rel in PINNED_NORMATIVE_FILES) == 33
    assert len(PINNED_MATURITY_DOCS) == 11 and len(set(PINNED_MATURITY_DOCS)) == 11
    assert list(PINNED_MATURITY_DOCS) == sorted(PINNED_MATURITY_DOCS)
    assert set(PINNED_MATURITY_DOCS) < set(PINNED_NORMATIVE_FILES)
    assert len(PINNED_VECTOR_SUITES) == 16 and list(PINNED_VECTOR_SUITES) == sorted(PINNED_VECTOR_SUITES)
    if (ROOT / "CONFORMANCE.md").is_file():
        assert _collect_normative_files(ROOT) == list(PINNED_NORMATIVE_FILES)
        _, vmap = compute_vectors_digests(ROOT)
        assert sorted(vmap.keys()) == list(PINNED_VECTOR_SUITES)

    # 5. D27-FIX-01 / D27-FIX-09 negative & positive self-test controls (6/6 speclint invariants + FencedJournal replay + Tier1Verifier runtime strictness)
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)
    import seallink_ref as _sl_d27
    import seallink_verifier as _sv_d27
    import speclint as _spl_d27

    # Validate the entire active module DAG and its prohibited transitive edges.
    _modules_doc = json.loads((ROOT / "registry/modules.json").read_text(encoding="utf-8"))
    _module_errors: list[str] = []
    _spl_d27.check_module_graph(_modules_doc, _module_errors)
    assert not _module_errors, _module_errors
    _spl_d27.module_graph_self_test(_modules_doc)

    _opr_a = _sl_d27.encode_opreturn(0x01, "11" * 32).hex()
    _opr_b = _sl_d27.encode_opreturn(0x01, "22" * 32).hex()
    _tx_a, _tx_b = "aa" * 32, "bb" * 32
    _bh_a, _bh_b = "cc" * 32, "dd" * 32
    # (1) Empty outputs: {} + non-empty opreturn_hex -> D27-FIX-01(1). At runtime the outputs map is authoritative for
    # values, so the bare frame beside it is surfaced unindexed and value-less and the strict SLNK extraction refuses
    # it as malformed instead of dropping it (RT-B H-S2-04, SWARM H-S2-02).
    _e1 = _spl_d27.audit_d27_fix01_chain_txs({"txs": {_tx_a: {"opreturn_hex": _opr_a, "outputs": {}}}}, "st-1")
    assert any("D27-FIX-01(1)" in x for x in _e1), _e1
    _ops_e1 = _sv_d27.Tier1Verifier._collect_rec_opreturns({"opreturn_hex": _opr_a, "outputs": {}})
    assert [(o["script_pubkey_hex"], o["vout"], o["has_value_sat"]) for o in _ops_e1] == [(_opr_a, None, False)], _ops_e1
    assert _sv_d27.Tier1Verifier._extract_slnk_bytes_strict({"opreturn_hex": _opr_a, "outputs": {}}) == (None, True)
    _ops_ok1 = _sv_d27.Tier1Verifier._collect_rec_opreturns({"outputs": {"0": {"script_pubkey_hex": _opr_a, "value_sat": 0}}})
    assert len(_ops_ok1) == 1 and _ops_ok1[0]["script_pubkey_hex"] == _opr_a and _ops_ok1[0]["value_sat"] == 0
    assert _spl_d27.audit_d27_fix01_chain_txs({"txs": {_tx_a: {"opreturn_hex": _opr_a, "outputs": {"0": {"script_pubkey_hex": _opr_a, "value_sat": 0}}}}}, "st-1-ok") == []
    # (2) Conflicting opreturn_hex vs non-empty outputs{} -> D27-FIX-01(2)
    _e2 = _spl_d27.audit_d27_fix01_chain_txs({"txs": {_tx_a: {"opreturn_hex": _opr_a, "outputs": {"0": {"script_pubkey_hex": _opr_b, "value_sat": 0}}}}}, "st-2")
    assert any("D27-FIX-01(2)" in x for x in _e2), _e2
    # (3) Seeded session-state / sessions root_recent_height != chain.blocks[root_grant.recent_block] -> D27-FIX-01(3)
    _ch_s3 = {"blocks": {_bh_a: 749990}, "txs": {}}
    _inp_s3 = {"grant_env": {"payload": {"issuer": {"name": "id/a"}, "recent_block": _bh_a}}}
    _e3a = _spl_d27.audit_d27_fix01_journal({"initial_entries": [{"kind": "session-state", "body": {"root_recent_height": 749995}}]}, _ch_s3, "st-3a", case_inp=_inp_s3)
    assert any("D27-FIX-01(3)" in x for x in _e3a), _e3a
    _e3b = _spl_d27.audit_d27_fix01_journal({"sessions": {"00" * 32: {"root_recent_height": 749995}}}, _ch_s3, "st-3b", case_inp=_inp_s3)
    assert any("D27-FIX-01(3)" in x for x in _e3b), _e3b
    assert _spl_d27.audit_d27_fix01_journal({"initial_entries": [{"kind": "session-state", "body": {"root_recent_height": 749990}}], "sessions": {"00" * 32: {"root_recent_height": 749990}}}, _ch_s3, "st-3-ok", case_inp=_inp_s3) == []
    # (4) 1-to-1 reservation <-> settlement reconciliation (empty settlements: [] -> D27-FIX-01(4) + FencedJournal replay JOURNAL_LOST!)
    _inv_id4, _gid4 = "11" * 32, "22" * 32
    _rline4 = {"account": "own", "amount": "0", "bucket_id": "term", "grant_id": _gid4, "quota_kind": "seallink/count", "resource": "station:id/s:1", "unit": "starts", "window": "term"}
    _sline4 = {"account": "own", "bucket_id": "term", "grant_id": _gid4, "quota_kind": "seallink/count", "released": "0", "resource": "station:id/s:1", "settled": "0", "unit": "starts", "window": "term"}
    _res_e4 = {"kind": "reservation", "body": {"action": "agent/session", "expires_at": 1700000600, "grant_id": _gid4, "invocation_id": _inv_id4, "nonce": "33" * 32, "op": "halt", "recorded_at": 1700000000, "reservations": [_rline4]}}
    _set_bad4 = {"kind": "settlement", "body": {"grant_id": _gid4, "invocation_id": _inv_id4, "outcome": "refused", "receipt_sha256": "66" * 32, "recorded_at": 1700000001, "settlements": []}}
    _set_ok4 = {"kind": "settlement", "body": {"grant_id": _gid4, "invocation_id": _inv_id4, "outcome": "refused", "receipt_sha256": "66" * 32, "recorded_at": 1700000001, "settlements": [_sline4]}}
    _e4 = _spl_d27.audit_d27_fix01_journal({"initial_entries": [_res_e4, _set_bad4]}, _ch_s3, "st-4")
    assert any("D27-FIX-01(4)" in x for x in _e4), _e4
    assert _spl_d27.audit_d27_fix01_journal({"initial_entries": [_res_e4, _set_ok4]}, _ch_s3, "st-4-ok") == []
    _j_bad4 = _sv_d27.FencedJournal.from_dict({"chain_scope": ["main", "00" * 32], "initial_entries": [_res_e4, _set_bad4], "journal_id": "44" * 32})
    assert _j_bad4.store_readable is False and _j_bad4.check_continuity() == "JOURNAL_LOST"
    _j_ok4 = _sv_d27.FencedJournal.from_dict({"chain_scope": ["main", "00" * 32], "initial_entries": [_res_e4, _set_ok4], "journal_id": "55" * 32})
    assert _j_ok4.store_readable is True and _j_ok4.check_continuity() is None
    _bad_e4_rec = {**_j_ok4.entries[1], "body": _set_bad4["body"]}
    _bad_e4_cmt = _sl_d27.journal_commit_step(_bad_e4_rec["prev_commitment"], _bad_e4_rec)
    _j_rep4 = _sv_d27.FencedJournal.replay_persisted_entries(
        "55" * 32,
        [_j_ok4.entries[0], _bad_e4_rec],
        chain_scope=("main", "00" * 32),
        witness_pos=2,
        witness_commitment=_bad_e4_cmt,
    )
    assert len(_j_rep4.entries) == 1 and _j_rep4.store_readable is False and _j_rep4.check_continuity() == "JOURNAL_LOST"
    _j_rep4_ok = _sv_d27.FencedJournal.replay_persisted_entries(
        "55" * 32,
        _j_ok4.entries,
        chain_scope=("main", "00" * 32),
        witness_pos=_j_ok4.pos,
        witness_commitment=_j_ok4.commitment,
    )
    assert len(_j_rep4_ok.entries) == 2 and _j_rep4_ok.store_readable is True and _j_rep4_ok.check_continuity() is None
    # (5) spent_by_txid missing reciprocal input on spender tx -> D27-FIX-01(5)
    _e5 = _spl_d27.audit_d27_fix01_chain_txs({"txs": {_tx_a: {"outputs": {"0": {"spent_by_txid": _tx_b}}}, _tx_b: {"inputs": [{"prev_txid": "ff" * 32, "prev_vout": 0}]}}}, "st-5")
    assert any("D27-FIX-01(5)" in x for x in _e5), _e5
    assert _spl_d27.audit_d27_fix01_chain_txs({"txs": {_tx_a: {"outputs": {"0": {"spent_by_txid": _tx_b}}}, _tx_b: {"inputs": [{"prev_txid": _tx_a, "prev_vout": 0}]}}}, "st-5-ok") == []
    # (6) Cached log-head disagrees with active chain tx (height/block_hash) -> D27-FIX-01(6)
    _ch_s6 = {"blocks": {_bh_a: 749905, _bh_b: 749904}, "txs": {_tx_a: {"block_hash": _bh_a, "confirmed_height": 749905}}}
    _e6a = _spl_d27.audit_d27_fix01_journal({"initial_entries": [{"kind": "log-head", "body": {"block_hash": _bh_b, "checkpoint_txid": _tx_a, "confirmed_height": 749904}}]}, _ch_s6, "st-6a")
    assert any("D27-FIX-01(6)" in x for x in _e6a), _e6a
    _e6b = _spl_d27.audit_d27_fix01_journal({"log_heads": {"66" * 32: {"block_hash": _bh_b, "checkpoint_txid": _tx_a, "confirmed_height": 749904}}}, _ch_s6, "st-6b")
    assert any("D27-FIX-01(6)" in x for x in _e6b), _e6b
    assert _spl_d27.audit_d27_fix01_journal({"initial_entries": [{"kind": "log-head", "body": {"block_hash": _bh_a, "checkpoint_txid": _tx_a, "confirmed_height": 749905}}], "log_heads": {"66" * 32: {"block_hash": _bh_a, "checkpoint_txid": _tx_a, "confirmed_height": 749905}}}, _ch_s6, "st-6-ok") == []

    # Missing inputs and a cached height disagreement are invalid without any other conflicts.
    missing = {_tx_a: {"outputs": {"0": {"spent_by_txid": _tx_b}}}, _tx_b: {}}
    assert any("D27-FIX-01(5)" in e for e in _spl_d27.audit_d27_fix01_chain_txs({"txs": missing}, "missing"))
    bad_head = {"block_hash": _bh_a, "confirmed_height": 749904, "checkpoint_txid": _tx_b}
    cached = {"log_heads": {"66" * 32: bad_head}}
    assert any("D27-FIX-01(6)" in e for e in _spl_d27.audit_d27_fix01_journal(cached, _ch_s6, "cached"))
    orphan = {"initial_entries": [_set_ok4]}
    assert any("D27-FIX-01(4)" in e for e in _spl_d27.audit_d27_fix01_journal(orphan, {}, "orphan"))
    # The independent registry evaluator must detect a single changed expectation.
    probe = {"id": "narrowing", "parent": {"prefix": "1"}, "child": {"eq": "10"}, "expected": False}
    controls = {"predicate_narrowing": [probe], "predicate_matches": []}
    rule_errors: list[str] = []
    _spl_d27.audit_predicate_rules(controls, rule_errors)
    assert not rule_errors
    probe["expected"] = True
    _spl_d27.audit_predicate_rules(controls, rule_errors)
    assert rule_errors == ["D28-FIX-01 narrowing_rule disagrees with narrowing"]

    print(
        "verify_rc1_gate --self-test PASS "
        "(stray-backslash, mini-golden + RUNNERS example, SSHSIG extract, 16/16 BLK-7/H-1 controls, "
        "BLK-4 sk- aliases, FORK #5 Ed25519 torsion/identity/non-canon & ssh-rsa drop, M-25/L15 numeric tag select, "
        "whole-tree promotion allowlist + all guides/L04/H09/L22/L23 controls, "
        "D26-FORK-7 0/11 & 10/11 & 11/11 maturity controls, FORK-12 exact dual-impl header (chain-tested/TAB/suffix refused), "
        "F-20 160000 gitlink/missing-tracked & H-S5-10 $ref>=1 controls, "
        "BUG-009/027 schema-label + H-S6-01 literal $ref/escaped $ref/duplicate-key controls, "
        "BUG-010 + H-S6-08 strict SHA256SUMS, BUG-028 + H-S6-09 NDJSON ok/unique/order/floor controls, "
        "H-S6-05 SSHSIG reserved/canonical armor + canonical signer base64, "
        "seven lint invariants, signed synthetic RC and promotion controls, 47/16 pinned)"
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
    parser.add_argument(
        "--select-latest-tag",
        action="store_true",
        help="Read candidate semver release tags from stdin and print the highest-ranked tag using strict numeric semver/RC ranking (L15)",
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
    if args.select_latest_tag:
        try:
            chosen = select_latest_semver_tag(sys.stdin.read().splitlines())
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
