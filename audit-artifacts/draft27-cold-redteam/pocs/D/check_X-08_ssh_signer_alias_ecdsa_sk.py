#!/usr/bin/env python3
"""X-08 quick-check (Class III expected): release-gate SSH signer aliasing across key TYPES other than Ed25519.

Hypothesis (HYPOTHESES.md X-08): one party registers the SAME P-256 point as `ecdsa-sha2-nistp256` (Go) and as
`sk-ecdsa-sha2-nistp256@openssh.com` (Rust, any application string); a blob-level comparison sees two distinct keys,
so one implementer satisfies the "two independent clean-room attestations" gate alone.

Method (end-to-end through the UNMODIFIED tools/verify_rc1_gate.py):
  * build a synthetic, fully gate-valid `v1.0.0-rc1` tree from the audited corpus (same recipe as the gate's own
    run_self_test §3d: release-label rewrite, 11/11 `dual-impl`, real vectors + regtest evidence);
  * generate REAL OpenSSH keys with ssh-keygen (release ed25519, Go ecdsa-sha2-nistp256, Rust ed25519);
  * derive the sk-ecdsa alias of the Go P-256 point and produce a genuinely valid PROTOCOL.sshsig signature for it
    (PROTOCOL.u2f message SHA256(app)||flags||counter||SHA256(data), UP flag set) — each alias attestation is shown to
    pass `ssh-keygen -Y verify` individually via the gate's own _verify_ssh_attestation();
  * run verify_rc1_gate() on: control (distinct keys) and 4 alias variants.

Exit codes (fork convention): 0 = claim reproduced (gate admits an alias), 1 = defence confirmed, 2 = harness error.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO / "tools"))
import seallink_ref as sl  # noqa: E402
import verify_rc1_gate as G  # noqa: E402

SCRATCH = Path(os.environ.get("POC_SCRATCH", "/tmp/claude-1001/s/814118744197/scratchpad/gate"))
NS = "seallink-rc-attestation-v1"
TAG = "v1.0.0-rc1"


# ----------------------------------------------------------------------------- SSH helpers (inline)
def sstr(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def mpint(i: int) -> bytes:
    return sstr(i.to_bytes((i.bit_length() + 8) // 8, "big")) if i else sstr(b"")


def rd(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, off)
    return buf[off + 4 : off + 4 + n], off + 4 + n


def keygen(path: Path, ktype: str) -> bytes:
    args = ["ssh-keygen", "-q", "-N", "", "-C", path.name, "-t", ktype, "-f", str(path)]
    if ktype == "ecdsa":
        args += ["-b", "256"]
    subprocess.run(args, check=True, capture_output=True)
    return base64.b64decode(Path(str(path) + ".pub").read_text().split()[1])


def parse_openssh_ecdsa_priv(path: Path) -> tuple[bytes, int]:
    raw = base64.b64decode("".join(l for l in path.read_text().splitlines() if not l.startswith("-----")))
    assert raw.startswith(b"openssh-key-v1\x00")
    off = len(b"openssh-key-v1\x00")
    ciph, off = rd(raw, off)
    _, off = rd(raw, off)
    _, off = rd(raw, off)
    off += 4
    _, off = rd(raw, off)
    priv, off = rd(raw, off)
    assert ciph == b"none"
    p = 8
    kt, p = rd(priv, p)
    _curve, p = rd(priv, p)
    q, p = rd(priv, p)
    d, p = rd(priv, p)
    assert kt == b"ecdsa-sha2-nistp256"
    return q, int.from_bytes(d, "big")


def ecdsa_blob(q: bytes) -> bytes:
    return sstr(b"ecdsa-sha2-nistp256") + sstr(b"nistp256") + sstr(q)


def sk_ecdsa_blob(q: bytes, app: bytes) -> bytes:
    return sstr(b"sk-ecdsa-sha2-nistp256@openssh.com") + sstr(b"nistp256") + sstr(q) + sstr(app)


def _armor(pub_blob: bytes, sig_blob: bytes) -> str:
    raw = b"SSHSIG" + struct.pack(">I", 1) + sstr(pub_blob) + sstr(NS.encode()) + sstr(b"") + sstr(b"sha512") + sstr(sig_blob)
    b64 = base64.b64encode(raw).decode()
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i : i + 70] for i in range(0, len(b64), 70)) + "\n-----END SSH SIGNATURE-----\n"


def _tbs(msg: bytes) -> bytes:
    return b"SSHSIG" + sstr(NS.encode()) + sstr(b"") + sstr(b"sha512") + sstr(hashlib.sha512(msg).digest())


def _p256_sign(dig: bytes, d: int) -> tuple[int, int]:
    s = bytes.fromhex(sl.p256_sign_low_s(dig, d.to_bytes(32, "big")))
    return int.from_bytes(s[:32], "big"), int.from_bytes(s[32:], "big")


def sign_sk_ecdsa(q: bytes, d: int, app: bytes, msg: bytes, flags: int = 0x01, counter: int = 1) -> str:
    signed = hashlib.sha256(app).digest() + bytes([flags]) + struct.pack(">I", counter) + hashlib.sha256(_tbs(msg)).digest()
    r, s = _p256_sign(hashlib.sha256(signed).digest(), d)
    sig = sstr(b"sk-ecdsa-sha2-nistp256@openssh.com") + sstr(mpint(r) + mpint(s)) + bytes([flags]) + struct.pack(">I", counter)
    return _armor(sk_ecdsa_blob(q, app), sig)


def ssh_keygen_sign(key: Path, payload: bytes) -> str:
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        mp = Path(td) / "p"
        mp.write_bytes(payload)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", NS, "-f", str(key), str(mp)], check=True, capture_output=True)
        return (Path(td) / "p.sig").read_text()


def signer_line(principal: str, blob: bytes, ns: str | None) -> str:
    kt = rd(blob, 0)[0].decode()
    opt = f' namespaces="{ns}"' if ns else ""
    return f"{principal}{opt} {kt} {base64.b64encode(blob).decode()}\n"


# ----------------------------------------------------------------------------- synthetic gate-valid tree (inline)
def build_tree(dst: Path, dst_tag: str) -> Path:
    """Mirror of verify_rc1_gate.run_self_test §3d synthetic RC tree, but with REAL vectors/regtest evidence."""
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
    for rel in [f"vectors/{v}" for v in G.PINNED_VECTOR_SUITES] + [
        "conformance/traces-regtest/SHA256SUMS", "conformance/traces-regtest/observed-traces.json",
        "conformance/traces-regtest/trace-07-tier2-spv-fixture.json", "conformance/traces-regtest/run_traces_regtest.py",
        "conformance/floor.json", "tools/requirements-ci.txt",
    ] + [p.relative_to(src).as_posix() for p in sorted((src / "conformance/p2a-regtest").rglob("*")) if p.is_file()] + [
        p.relative_to(src).as_posix() for p in sorted((src / "tools").glob("*.py"))
    ]:
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, p)
    return dst


def make_manifest(root: Path, ndjson: Path, impls: list[dict]) -> dict:
    vt, suites = G.compute_vectors_digests(root)
    dg = {
        "normative_tree_sha256": G.compute_normative_tree_sha256(root),
        "normative_content_sha256": G.compute_normative_content_sha256(root, TAG),
        "vectors_tree_sha256": vt,
        "vector_suite_sha256": suites,
        "live_traces_sha256": G._sha256_bytes((root / "conformance/traces-regtest/observed-traces.json").read_bytes()),
    }
    nd = ndjson.read_bytes()
    nd_sha, total = G._sha256_bytes(nd), len(nd.splitlines())
    ents = []
    for im in impls:
        pl = G.canonical_attestation_payload(
            tag=TAG, language=im["language"], repo_commit=im["repo_commit"], toolchain=im["toolchain"], total_cases=total,
            canonical_ndjson_sha256=nd_sha, normative_tree_sha256=dg["normative_tree_sha256"],
            normative_content_sha256=dg["normative_content_sha256"], vectors_tree_sha256=vt, live_traces_sha256=dg["live_traces_sha256"],
        )
        im["_payload"] = pl
        ents.append({
            "language": im["language"], "status": "pass", "repo_commit": im["repo_commit"], "toolchain": im["toolchain"],
            "total_cases": total, "canonical_ndjson_sha256": nd_sha, "attestation_principal": im["principal"], "attestation_sig": im["sign"](pl),
        })
    return {"tag": TAG, **dg, "implementations": ents}


def gate(root: Path, ndjson: Path, impls: list[dict], imp_text: str, rel_text: str, w: Path) -> tuple[str, str]:
    (w / "implementer-signers").write_text(imp_text, encoding="ascii")
    (w / "ALLOWED_SIGNERS").write_text(rel_text, encoding="ascii")
    mp = root / "conformance/independent-verification.json"
    mp.write_text(json.dumps(make_manifest(root, ndjson, impls), indent=2) + "\n", encoding="utf-8")
    try:
        r = G.verify_rc1_gate(tag=TAG, ndjson_path=ndjson, root=root, manifest_path=mp, implementer_signers_path=w / "implementer-signers",
                              release_signers_path=w / "ALLOWED_SIGNERS", require_explicit_signers=True)
        return "PASS", f"verified_principals={r['verified_principals']}"
    except RuntimeError as exc:
        return "REFUSE", str(exc)


def main() -> int:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    w = Path(tempfile.mkdtemp(prefix="x08-", dir=SCRATCH))
    lines: list[str] = []
    ok = True
    reproduced = False

    def chk(label: str, got, want) -> None:
        nonlocal ok
        good = got == want
        ok &= good
        lines.append(f"  [{'PASS' if good else 'FAIL'}] {label}: got={got} want={want}")

    try:
        rel_blob = keygen(w / "rel", "ed25519")
        go_blob = keygen(w / "go", "ecdsa")
        rust_blob = keygen(w / "rust", "ed25519")
        rel_ec_blob = keygen(w / "relec", "ecdsa")
        q, d = parse_openssh_ecdsa_priv(w / "go")
        q_rel, d_rel = parse_openssh_ecdsa_priv(w / "relec")
        assert ecdsa_blob(q) == go_blob and ecdsa_blob(q_rel) == rel_ec_blob
        root = build_tree(w / "tree", TAG)
        nd = w / "py.ndjson"
        nd.write_bytes(b'{"case":"stand-in-1"}\n{"case":"stand-in-2"}\n')  # gate only hashes/counts the live NDJSON

        alias_rust = sk_ecdsa_blob(q, b"ssh:rust-ci")
        go_ec = {"language": "go", "principal": "go@impl.invalid", "repo_commit": "1" * 40, "toolchain": "go1.24", "sign": lambda p: ssh_keygen_sign(w / "go", p)}
        rust_ed = {"language": "rust", "principal": "rust@impl.invalid", "repo_commit": "2" * 40, "toolchain": "rustc 1.90", "sign": lambda p: ssh_keygen_sign(w / "rust", p)}
        rust_alias = {"language": "rust", "principal": "rust@impl.invalid", "repo_commit": "2" * 40, "toolchain": "rustc 1.90",
                      "sign": lambda p: sign_sk_ecdsa(q, d, b"ssh:rust-ci", p)}
        rel_line = signer_line("release@relux.invalid", rel_blob, "git")

        # (0) Negative control: two genuinely distinct keys -> gate PASSES (proves the harness reaches the alias checks)
        v, msg = gate(root, nd, [go_ec, rust_ed], signer_line("go@impl.invalid", go_blob, NS) + signer_line("rust@impl.invalid", rust_blob, NS), rel_line, w)
        chk("control: distinct ecdsa(Go) + ed25519(Rust) keys -> gate verdict", v, "PASS")
        lines.append(f"      {msg}")

        # (A) Same P-256 point as ecdsa-sha2-nistp256 (Go) and sk-ecdsa-sha2-nistp256@openssh.com (Rust)
        v, msg = gate(root, nd, [go_ec, rust_alias], signer_line("go@impl.invalid", go_blob, NS) + signer_line("rust@impl.invalid", alias_rust, NS), rel_line, w)
        # prove the alias attestation is cryptographically genuine for OpenSSH (ssh-keygen -Y verify via the gate helper)
        kt_ok = G._verify_ssh_attestation(allowed_keys_for_principal={("sk-ecdsa-sha2-nistp256@openssh.com", alias_rust)},
                                          principal="rust@impl.invalid", sig_armored=rust_alias["sign"](rust_alias["_payload"]),
                                          payload=rust_alias["_payload"], lang="rust")[0]
        chk("(A) alias attestation alone passes ssh-keygen -Y verify (key type)", kt_ok, "sk-ecdsa-sha2-nistp256@openssh.com")
        chk("(A) Go ecdsa + Rust sk-ecdsa alias of SAME point -> gate verdict", v, "REFUSE")
        lines.append(f"      {msg}")
        reproduced |= v == "PASS"

        # (B) alias only DECLARED under the Rust principal (Rust signs with its own distinct key)
        v, msg = gate(root, nd, [go_ec, rust_ed], signer_line("go@impl.invalid", go_blob, NS) + signer_line("rust@impl.invalid", alias_rust, NS)
                      + signer_line("rust@impl.invalid", rust_blob, NS), rel_line, w)
        chk("(B) alias declared for Rust principal (signs with own key) -> gate verdict", v, "REFUSE")
        lines.append(f"      {msg}")
        reproduced |= v == "PASS"

        # (C) both sides sk-ecdsa with DIFFERENT application strings over the same point
        go_sk = {"language": "go", "principal": "go@impl.invalid", "repo_commit": "1" * 40, "toolchain": "go1.24",
                 "sign": lambda p: sign_sk_ecdsa(q, d, b"ssh:go-ci", p)}
        v, msg = gate(root, nd, [go_sk, rust_alias], signer_line("go@impl.invalid", sk_ecdsa_blob(q, b"ssh:go-ci"), NS)
                      + signer_line("rust@impl.invalid", alias_rust, NS), rel_line, w)
        chk("(C) sk-ecdsa app 'ssh:go-ci' vs 'ssh:rust-ci' (same point) -> gate verdict", v, "REFUSE")
        lines.append(f"      {msg}")
        reproduced |= v == "PASS"

        # (D) release ALLOWED_SIGNERS holds an ecdsa-sha2-nistp256 key; implementer signs with its sk-ecdsa alias
        rust_relalias = {"language": "rust", "principal": "rust@impl.invalid", "repo_commit": "2" * 40, "toolchain": "rustc 1.90",
                         "sign": lambda p: sign_sk_ecdsa(q_rel, d_rel, b"ssh:", p)}
        v, msg = gate(root, nd, [go_ec, rust_relalias], signer_line("go@impl.invalid", go_blob, NS)
                      + signer_line("rust@impl.invalid", sk_ecdsa_blob(q_rel, b"ssh:"), NS),
                      signer_line("release@relux.invalid", rel_ec_blob, "git"), w)
        chk("(D) implementer sk-ecdsa alias of release ecdsa key -> gate verdict", v, "REFUSE")
        lines.append(f"      {msg}")
        reproduced |= v == "PASS"

        lines.append("  - code: tools/verify_rc1_gate.py:631-676 (_extract_canonical_ssh_key_material collapses sk-ecdsa/ecdsa onto ('nistp256', Q)),")
        lines.append("          :1484-1489 (release vs implementer canonical overlap), :1559-1564 (Go vs Rust canonical signing keys),")
        lines.append("          :1565-1573 (signing keys vs release canon), :1574-1579 (per-principal canonical disjointness);")
        lines.append("    spec: CONFORMANCE.md:68 (distinct extracted signing keys, neither in ALLOWED_SIGNERS), :107 (cross-key-type alias ban)")
    except Exception as exc:  # harness/fixture problem
        print(f"== X-08\n  [ERROR] harness failure: {type(exc).__name__}: {exc}")
        shutil.rmtree(w, ignore_errors=True)
        return 2
    shutil.rmtree(w, ignore_errors=True)
    print("== X-08")
    for ln in lines:
        print(ln)
    if reproduced:
        print("RESULT X-08: CLASS I MEDIUM CONFIRMED")
        return 0
    if ok:
        print("RESULT X-08: CLASS III (defended) — NOT REPRODUCED")
        return 1
    print("RESULT X-08: INCONCLUSIVE (unexpected control/verdict mismatch)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
