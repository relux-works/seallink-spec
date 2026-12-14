"""S6 helper: build a complete, correctly signed synthetic `v1.0.0-rc1` release tree in a temp dir.

Used by the S6 promotion-gate counterexample tests. Public APIs only:
`verify_rc1_gate.relabel`, `compute_normative_tree_sha256`, `compute_normative_content_sha256`,
`compute_vectors_digests`, `canonical_attestation_payload`, `verify_rc1_gate`, and the public
`PINNED_*` constants. No private helpers, no monkey-patching, no mocks. Keys are ephemeral
`ssh-keygen` Ed25519 keys created inside the temp dir; nothing is written to the worktree.

The tree contains the 41 pinned normative files relabelled from the pinned draft tag to the RC tag,
the 11 published vector suites (raw bytes), and the published regtest evidence
(`observed-traces.json`, `trace-07-tier2-spv-fixture.json`, `SHA256SUMS`). The NDJSON transcript is a
synthetic one-row-per-suite CanonicalNdjsonRow file, exactly like the gate's own self-test.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import shutil
import subprocess
from typing import Any

import harness as h
import verify_rc1_gate as gate

SRC_TAG = "v1.0.0-draft.28"
RC_TAG = "v1.0.0-rc1"
MATURITY_RE = re.compile(r"^(- \*\*Evidence / Maturity:\*\*[ \t]+`)([^`\n]+)(`)", re.MULTILINE)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def set_maturity(root: pathlib.Path, rel: str, token: str) -> None:
    """Replace only the backticked maturity token of the single header line (keeps any trailing evidence text)."""
    p = root / rel
    text = p.read_text(encoding="utf-8")
    new, n = MATURITY_RE.subn(lambda m: m.group(1) + token + m.group(3), text, count=1)
    assert n == 1, rel
    p.write_bytes(new.encode("utf-8"))


def build_tree(base: pathlib.Path, maturity: dict[str, str] | str = "dual-impl") -> pathlib.Path:
    root = base / "rc-tree"
    for rel in gate.PINNED_NORMATIVE_FILES:
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(gate.relabel(rel, (h.ROOT / rel).read_bytes(), SRC_TAG, RC_TAG))
    for name in gate.PINNED_VECTOR_SUITES:
        dst = root / "vectors" / name
        shutil.copyfile(h.ROOT / "vectors" / name, dst)
    tr = root / "conformance" / "traces-regtest"
    tr.mkdir(parents=True, exist_ok=True)
    for name in ("observed-traces.json", "trace-07-tier2-spv-fixture.json", "SHA256SUMS"):
        shutil.copyfile(h.ROOT / "conformance" / "traces-regtest" / name, tr / name)
    tokens = {rel: maturity for rel in gate.PINNED_MATURITY_DOCS} if isinstance(maturity, str) else maturity
    for rel in gate.PINNED_MATURITY_DOCS:
        set_maturity(root, rel, tokens.get(rel, "dual-impl"))
    return root


class SignedRC:
    """Ephemeral release/go/rust identities + a manifest builder + a gate runner for one RC tree."""

    def __init__(self, base: pathlib.Path, root: pathlib.Path, tag: str = RC_TAG, key_args: tuple[str, ...] = ("-t", "ed25519")) -> None:
        self.base, self.root, self.tag = base, root, tag
        self.ndjson = base / "synthetic.ndjson"
        self.ndjson.write_bytes("".join(
            json.dumps({"id": f"synthetic#{n}", "ok": True, "refusal_code": "WIRE_JSON", "suite": s, "verdict": "REFUSE"},
                       sort_keys=True, separators=(",", ":")) + "\n"
            for n, s in enumerate(gate.PINNED_VECTOR_SUITES)
        ).encode("utf-8"))
        self.lines: dict[str, str] = {}
        for who in ("release", "go", "rust"):
            key = base / f"key-{who}"
            subprocess.run(["ssh-keygen", "-q", *key_args, "-N", "", "-C", "", "-f", str(key)], check=True)
            ktype, b64 = key.with_suffix(".pub").read_text().split()[:2]
            self.lines[who] = f"{who}@test.invalid {ktype} {b64}\n"
        self.release = base / "ALLOWED_SIGNERS"
        self.release.write_text(self.lines["release"], encoding="ascii")
        self.implementers = base / "implementer-signers"
        self.implementers.write_text(self.lines["go"] + self.lines["rust"], encoding="ascii")
        self.manifest = root / "conformance" / "independent-verification.json"

    def attestation_payload(self, doc: dict[str, Any], lang: str) -> bytes:
        """Rebuild the exact signed 11-field payload of one manifest entry (public gate helper)."""
        ent = next(e for e in doc["implementations"] if e["language"] == lang)
        return gate.canonical_attestation_payload(
            tag=doc["tag"], language=lang, repo_commit=ent["repo_commit"], toolchain=ent["toolchain"],
            total_cases=ent["total_cases"], canonical_ndjson_sha256=ent["canonical_ndjson_sha256"],
            normative_tree_sha256=doc["normative_tree_sha256"], normative_content_sha256=doc["normative_content_sha256"],
            vectors_tree_sha256=doc["vectors_tree_sha256"], live_traces_sha256=doc["live_traces_sha256"],
        )

    def manifest_doc(self, repo_commits: dict[str, str] | None = None) -> dict[str, Any]:
        repo_commits = repo_commits or {"go": _sha(b"go")[:40], "rust": _sha(b"rust")[:40]}
        vec_tree, suites = gate.compute_vectors_digests(self.root)
        common = dict(
            tag=self.tag,
            normative_tree_sha256=gate.compute_normative_tree_sha256(self.root),
            normative_content_sha256=gate.compute_normative_content_sha256(self.root, self.tag),
            vectors_tree_sha256=vec_tree,
            live_traces_sha256=_sha((self.root / "conformance/traces-regtest/observed-traces.json").read_bytes()),
        )
        nd_sha = _sha(self.ndjson.read_bytes())
        entries = []
        for lang in ("go", "rust"):
            attrs = dict(language=lang, repo_commit=repo_commits[lang], toolchain=f"synthetic-{lang}",
                         total_cases=len(gate.PINNED_VECTOR_SUITES), canonical_ndjson_sha256=nd_sha)
            sig = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-n", gate.ATTESTATION_NAMESPACE, "-f", str(self.base / f"key-{lang}")],
                input=gate.canonical_attestation_payload(**common, **attrs), check=True, capture_output=True,
            ).stdout.decode("ascii")
            entries.append(dict(**attrs, status="pass", attestation_principal=f"{lang}@test.invalid", attestation_sig=sig))
        return dict(**common, vector_suite_sha256=suites, implementations=entries)

    def run_gate(self, doc: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write the manifest into the tree and run the public gate exactly as release.yml does (explicit signers)."""
        self.manifest.write_text(json.dumps(doc if doc is not None else self.manifest_doc()), encoding="utf-8")
        return gate.verify_rc1_gate(
            tag=self.tag, ndjson_path=self.ndjson, root=self.root, manifest_path=self.manifest,
            implementer_signers_path=self.implementers, release_signers_path=self.release,
            require_explicit_signers=True,
        )


def gate_outcome(fn) -> tuple[bool, str]:
    """Return (passed, detail) for a gate call; RuntimeError means the gate refused."""
    try:
        res = fn()
    except RuntimeError as exc:
        return False, str(exc)
    return True, f"PASS principals={res['verified_principals']}"
