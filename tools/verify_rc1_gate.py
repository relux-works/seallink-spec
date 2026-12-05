#!/usr/bin/env python3
"""
Unified non-draft (RC / Final) independent dual-implementation conformance gate (D21-FIX-30).

Invoked identically by BOTH `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml`
for every non-draft tag (`! ^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$`), eliminating workflow drift.

Enforces fail-closed verification of `conformance/independent-verification.json`:
  1. Exact `tag` match against the verified semver release tag.
  2. Cycle-free `normative_tree_sha256` over the exact clean-room normative corpus
     (`spec/`, `schemas/`, `registry/`, decided `profiles/PROFILE-*.md` [excluding `profiles/drafts/`],
     `conformance/schemas/chainview.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`),
     strictly excluding `conformance/independent-verification.json` and rejecting symlinks.
  3. Exact `vectors_tree_sha256` and per-file `vector_suite_sha256` over sorted `vectors/*.json`.
  4. Exact `live_traces_sha256` over `conformance/traces-regtest/observed-traces.json`.
  5. Live Python canonical NDJSON non-empty (`py_total > 0`) and byte-exact `canonical_ndjson_sha256`
     + `total_cases` parity across BOTH independent clean-room implementations (`go` AND `rust`).
  6. Non-empty `repo_commit` and `toolchain` for both `go` and `rust`.
  7. Detached SSH implementer attestations verified via `ssh-keygen -Y verify` under namespace
     `seallink-rc-attestation-v1` against `conformance/implementer-signers`, strictly enforcing
     key separation from release tag signers in `ALLOWED_SIGNERS`.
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
        "conformance/schemas/chainview.schema.json",
    ):
        return True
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
                "conformance/schemas/chainview.schema.json",
                "CONFORMANCE.md",
                "OPEN-QUESTIONS.md",
                "vectors/RUNNERS.md",
            ],
            cwd=str(root),
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git ls-files failed while computing normative_tree_sha256: "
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
        pdir = root / "profiles"
        if pdir.is_dir():
            for p in sorted(pdir.iterdir()):
                if p.is_file() or p.is_symlink():
                    rel = p.relative_to(root).as_posix()
                    if _is_normative_corpus_rel(rel):
                        rels.append(rel)
        for rel in (
            "conformance/schemas/chainview.schema.json",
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
    vectors_tree_sha256: str,
    live_traces_sha256: str,
) -> bytes:
    """Return the deterministic canonical JSON payload signed by each clean-room implementer."""
    obj = {
        "canonical_ndjson_sha256": canonical_ndjson_sha256,
        "language": language,
        "live_traces_sha256": live_traces_sha256,
        "normative_tree_sha256": normative_tree_sha256,
        "repo_commit": repo_commit,
        "status": "pass",
        "tag": tag,
        "toolchain": toolchain,
        "total_cases": total_cases,
        "vectors_tree_sha256": vectors_tree_sha256,
    }
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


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

    if doc.get("tag") != tag:
        raise RuntimeError(f"independent-verification.json tag mismatch: {doc.get('tag')!r} != {tag!r}")

    exp_norm_sha = compute_normative_tree_sha256(root)
    if doc.get("normative_tree_sha256") != exp_norm_sha:
        raise RuntimeError(
            f"independent-verification.json normative_tree_sha256 mismatch: "
            f"{doc.get('normative_tree_sha256')!r} != {exp_norm_sha!r}"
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

    return {
        "tag": tag,
        "py_total": py_total,
        "canonical_ndjson_sha256": py_nd_sha,
        "normative_tree_sha256": exp_norm_sha,
        "vectors_tree_sha256": exp_vec_tree_sha,
        "live_traces_sha256": exp_live_sha,
        "verified_principals": verified_principals,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified fail-closed non-draft (RC / Final) Go + Rust clean-room conformance gate (D21-FIX-30)."
    )
    parser.add_argument("--tag", required=True, help="Verified release tag (e.g. v1.0.0-rc1 or v1.0.0)")
    parser.add_argument("--ndjson", required=True, type=Path, help="Path to live Python canonical NDJSON output")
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
        "--skip-if-draft",
        action="store_true",
        help="Exit 0 with a notice if --tag matches ^vX.Y.Z-draft.N$; enforce fail-closed on ALL non-draft tags",
    )
    args = parser.parse_args()

    if not SEMVER_TAG_RE.fullmatch(args.tag):
        print(f"ERROR: invalid release tag {args.tag!r}", file=sys.stderr)
        return 1
    if args.skip_if_draft and DRAFT_TAG_RE.fullmatch(args.tag):
        print(f"SKIP: draft tag {args.tag} does not require non-draft Go + Rust RC/Final gate.")
        return 0

    try:
        info = verify_rc1_gate(
            tag=args.tag,
            ndjson_path=args.ndjson,
            root=args.root,
            manifest_path=args.manifest,
            implementer_signers_path=args.implementer_signers,
            release_signers_path=args.release_signers,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: Non-draft Go + Rust + Python RC/Final gate verified for {info['tag']} "
        f"({info['py_total']} cases, ndjson={info['canonical_ndjson_sha256'][:16]}..., "
        f"norm_tree={info['normative_tree_sha256'][:16]}..., "
        f"vec_tree={info['vectors_tree_sha256'][:16]}..., "
        f"signers={info['verified_principals']})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
