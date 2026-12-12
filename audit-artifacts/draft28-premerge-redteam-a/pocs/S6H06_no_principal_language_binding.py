"""
ID(s): S6-H06
Class: II (normative under-specification; the gate faithfully implements the literal text)
Severity: LOW

Claim:
  CONFORMANCE.md:68 only requires "distinct Go vs. Rust principals
  (verified_principals["go"] != verified_principals["rust"])" plus distinct keys; no
  normative text binds a principal (or key / namespace) to the language whose
  attestation it signs, and independent-verification.schema.json#/$defs/ImplementerAttestation
  .attestation_principal is a free PrincipalStr. With three principals listed in the
  trusted conformance/implementer-signers (e.g. two Go developers and one Rust
  developer), the two Go principals alone can produce BOTH the "go" and the "rust"
  attestations, and a Rust principal can sign the "go" entry; the gate accepts both.
  The "two independent implementations" property therefore rests entirely on how many
  principals maintainers list, not on anything the gate checks.

Spec anchors: CONFORMANCE.md:64 (Both independent clean-room implementations, Go and Rust),
  CONFORMANCE.md:68 (distinct principals / keys only), CONFORMANCE.md:113 (signer grammar has no language field)
Code anchors: tools/verify_rc1_gate.py:1573-1577 (principal only needs to be declared),
  :1602-1606 (only go != rust principal), :1622-1627 (key-set disjointness only)

Paired control: an honest go/rust pair passes and the SAME principal signing both entries is
  refused ("distinct principals"), so the harness distinguishes the checked from the unchecked case.

Proposed minimal fix: bind language to principal in the trusted signer file, e.g. require
  namespaces="seallink-rc-attestation-v1-go" / "...-rust" per line (and sign with that
  namespace), or a normative principal prefix rule ("go-*"/"rust-*") enforced at :1573.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "S6-H06"

# ---------------------------------------------------------------------------
# Synthetic signed-RC harness (public verify_rc1_gate APIs only). Mirrors the
# gate's own self-test construction: the 41 pinned normative files are copied
# from the audited tree and relabelled with the PUBLIC relabel(); vectors are
# small stubs (the gate only hashes them); real traces-regtest evidence files;
# ephemeral OpenSSH ed25519 keys; attestations made with `ssh-keygen -Y sign`.
# ---------------------------------------------------------------------------




import verify_rc1_gate as g  # noqa: E402

SRC_TAG = "v" + g.MD_VERSION_LINE_RE.search((ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")).group(2)
NS = g.ATTESTATION_NAMESPACE


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def set_maturity(text: str, tok: str) -> str:
    return g.MD_MATURITY_LINE_RE.sub(lambda m: m.group(1) + tok + m.group(3) + m.group(0)[m.end(3) - m.start(0):], text, count=1)


def build_tree(dst: Path, tag: str, maturity: str = "dual-impl", overrides: dict | None = None) -> None:
    for rel in g.PINNED_NORMATIVE_FILES:
        out = g.relabel(rel, (ROOT / rel).read_bytes(), SRC_TAG, tag)
        if rel in g.PINNED_MATURITY_DOCS:
            out = set_maturity(out.decode("utf-8"), (overrides or {}).get(rel, maturity)).encode("utf-8")
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(out)
    for name in g.PINNED_VECTOR_SUITES:
        (dst / "vectors" / name).write_bytes(json.dumps({"suite": name, "stub": True}).encode() + b"\n")
    tr = dst / "conformance" / "traces-regtest"
    tr.mkdir(parents=True, exist_ok=True)
    for f in ("observed-traces.json", "trace-07-tier2-spv-fixture.json", "SHA256SUMS", "run_traces_regtest.py"):
        (tr / f).write_bytes((ROOT / "conformance" / "traces-regtest" / f).read_bytes())
    (dst / "conformance" / "floor.json").write_bytes((ROOT / "conformance" / "floor.json").read_bytes())
    g1 = (ROOT / "guides" / "GUIDE-01-custody-and-signers.md").read_text(encoding="utf-8")
    (dst / "guides").mkdir(parents=True, exist_ok=True)
    (dst / "guides" / "GUIDE-01-custody-and-signers.md").write_text(
        g.MD_VERSION_LINE_RE.sub(lambda m: m.group(1) + tag[1:] + m.group(3), g1, count=1), encoding="utf-8")
    (dst / "tools").mkdir(parents=True, exist_ok=True)
    for f in ("speclint.py", "requirements-ci.txt"):
        (dst / "tools" / f).write_bytes((ROOT / "tools" / f).read_bytes())


def keygen(path: Path, comment: str) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    kt, b64 = path.with_suffix(".pub").read_text().split()[:2]
    return f"{kt} {b64}"


def ssh_signer(keypath: Path):
    def _sign(payload: bytes) -> str:
        return subprocess.run(["ssh-keygen", "-Y", "sign", "-n", NS, "-f", str(keypath)], input=payload,
                       capture_output=True, check=True).stdout.decode("ascii")
    return _sign


def common_fields(tree: Path, tag: str) -> dict:
    vt, _ = g.compute_vectors_digests(tree)
    return dict(tag=tag, normative_tree_sha256=g.compute_normative_tree_sha256(tree),
                normative_content_sha256=g.compute_normative_content_sha256(tree, tag), vectors_tree_sha256=vt,
                live_traces_sha256=sha((tree / "conformance/traces-regtest/observed-traces.json").read_bytes()))


def make_manifest(tree: Path, tag: str, ndjson: Path, signers: dict) -> dict:
    """signers: {"go": (principal, signer_fn), "rust": (principal, signer_fn)}."""
    common = common_fields(tree, tag)
    _, suites = g.compute_vectors_digests(tree)
    nd = ndjson.read_bytes()
    entries = []
    for lang in ("go", "rust"):
        princ, signer = signers[lang]
        attrs = dict(language=lang, repo_commit=hashlib.sha1(("repo-" + lang).encode()).hexdigest(),
                     toolchain=f"{lang}-toolchain", total_cases=len(nd.splitlines()), canonical_ndjson_sha256=sha(nd))
        entries.append(dict(**attrs, status="pass", attestation_principal=princ,
                            attestation_sig=signer(g.canonical_attestation_payload(**common, **attrs))))
    return dict(**common, vector_suite_sha256=suites, implementations=entries)


def run_gate(tree: Path, tag: str, ndjson: Path, manifest_path: Path, imp: Path, rel: Path):
    try:
        res = g.verify_rc1_gate(tag=tag, ndjson_path=ndjson, root=tree, manifest_path=manifest_path,
                                implementer_signers_path=imp, release_signers_path=rel, require_explicit_signers=True)
        return True, res
    except Exception as exc:  # noqa: BLE001 - report any refusal
        return False, f"{type(exc).__name__}: {exc}"
# ---------------------------------------------------------------------------


def main() -> int:
    tag = "v1.0.0-rc1"
    with tempfile.TemporaryDirectory(prefix="poc-h06-") as tdir:
        td = Path(tdir)
        tree = td / "rc"
        build_tree(tree, tag)
        nd = td / "py.ndjson"
        nd.write_bytes(b'{"id":"x","ok":true,"refusal_code":"","suite":"s","verdict":"PASS"}\n')
        who = ("release", "go-alice", "go-bob", "rust-carol")
        keys = {w: td / w for w in who}
        pubs = {w: keygen(p, w) for w, p in keys.items()}
        rel = td / "ALLOWED_SIGNERS"
        rel.write_text(f'release@test.invalid namespaces="git" {pubs["release"]}\n')
        imp = td / "implementer-signers"
        imp.write_text("".join(f"{w}@test.invalid {pubs[w]}\n" for w in ("go-alice", "go-bob", "rust-carol")))

        def attempt(go_who: str, rust_who: str):
            signers = {"go": (f"{go_who}@test.invalid", ssh_signer(keys[go_who])),
                       "rust": (f"{rust_who}@test.invalid", ssh_signer(keys[rust_who]))}
            mp = td / f"m-{go_who}-{rust_who}.json"
            mp.write_text(json.dumps(make_manifest(tree, tag, nd, signers)))
            return run_gate(tree, tag, nd, mp, imp, rel)

        ok_two_go, r1 = attempt("go-alice", "go-bob")
        print(f"[defect] 'go' by go-alice + 'rust' by go-bob (no Rust signer involved) -> {'PASS' if ok_two_go else 'REJECT ' + str(r1)[:100]}")
        if ok_two_go:
            print(f"         verified_principals = {r1['verified_principals']}")
        ok_swap, r2 = attempt("rust-carol", "go-alice")
        print(f"[defect] 'go' by rust-carol + 'rust' by go-alice (swapped) -> {'PASS' if ok_swap else 'REJECT ' + str(r2)[:100]}")
        ok_honest, r3 = attempt("go-alice", "rust-carol")
        print(f"[control] honest go-alice / rust-carol -> {'PASS' if ok_honest else 'REJECT ' + str(r3)[:100]}")
        ok_same, r4 = attempt("go-alice", "go-alice")
        same_refused = (not ok_same) and "distinct principals" in str(r4)
        print(f"[control] same principal signs both -> refused 'distinct principals': {same_refused}")

    if ok_two_go and ok_swap and ok_honest and same_refused:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
