"""
ID(s): PC-09 (also L-05, S6-H10, S6-C2)
Class: II (two normative CONFORMANCE.md sentences contradict; the gate follows one of them)
Severity: LOW

Claim:
  CONFORMANCE.md:70 states the Evidence/Maturity headers of all 11 decided SPEC/PROFILE
  documents "MUST carry `dual-impl` at v1.0.0-rc1" and that tools/verify_rc1_gate.py
  "mechanically enforces 11/11 `dual-impl` headers on every non-draft (rc and final) tag".
  CONFORMANCE.md:76 says "The gate accepts `dual-impl` or `chain-tested` maturity". The
  gate implements :76 (verify_rc1_gate.py:1164), so a fully signed RC whose 11 headers all
  read `chain-tested` passes, although (a) :70 forbids it and (b) SPEC-00:120 makes
  `chain-tested` conditional on mainnet propagation/fee-competition evidence that the
  attested manifest has no field for. Label-only promotion then carries `chain-tested`
  into the final. A clean-room gate written from :70 refuses the same RC.

Spec anchors: CONFORMANCE.md:70, CONFORMANCE.md:76, spec/SPEC-00-architecture.md:119-120,
  conformance/schemas/independent-verification.schema.json (#/$defs/IndependentVerificationManifest)
Code anchors: tools/verify_rc1_gate.py:1140-1175 (_verify_maturity_headers, accepts both tokens at :1164),
  tools/verify_rc1_gate.py:1446 (called for every non-draft tag), :1238-1239 (promotion)

Paired control: the same signed RC with 11/11 `dual-impl` passes, and with one header left at
  the draft value `vectors` it is refused with the maturity error (the harness distinguishes).

Proposed minimal fix: pick one rule. Either change CONFORMANCE.md:70 to "dual-impl or
  chain-tested" (and add verifiable chain-tested evidence to the manifest), or make
  verify_rc1_gate.py:1164 accept only "dual-impl" as :70 says.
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

ID = "PC-09"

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
    with tempfile.TemporaryDirectory(prefix="poc-pc09-") as tdir:
        td = Path(tdir)
        nd = td / "py.ndjson"
        nd.write_bytes(b'{"id":"x","ok":true,"refusal_code":"","suite":"s","verdict":"PASS"}\n')
        keys = {w: td / w for w in ("release", "go", "rust")}
        pubs = {w: keygen(p, w) for w, p in keys.items()}
        rel = td / "ALLOWED_SIGNERS"
        rel.write_text(f'release@test.invalid namespaces="git" {pubs["release"]}\n')
        imp = td / "implementer-signers"
        imp.write_text(f"go@test.invalid {pubs['go']}\nrust@test.invalid {pubs['rust']}\n")
        signers = {lang: (f"{lang}@test.invalid", ssh_signer(keys[lang])) for lang in ("go", "rust")}

        def gate_for(maturity: str, overrides: dict | None = None, name: str = "t"):
            tree = td / name
            build_tree(tree, tag, maturity=maturity, overrides=overrides)
            mp = td / f"{name}.json"
            mp.write_text(json.dumps(make_manifest(tree, tag, nd, signers)))
            return tree, run_gate(tree, tag, nd, mp, imp, rel)

        ct_tree, (ok_ct, res_ct) = gate_for("chain-tested", name="chain_tested")
        print(f"[defect] 11/11 'chain-tested' RC -> gate {'PASS' if ok_ct else 'REJECT: ' + str(res_ct)[:120]}")
        iv = json.loads((ROOT / "conformance/schemas/independent-verification.schema.json").read_text(encoding="utf-8"))
        props = sorted(iv["$defs"]["IndependentVerificationManifest"]["properties"]) + sorted(iv["$defs"]["ImplementerAttestation"]["properties"])
        no_evidence_field = not any(w in p for p in props for w in ("mainnet", "fee", "chain_tested", "chain-tested", "propagation", "maturity"))
        print(f"[defect] manifest schema has no chain-tested/mainnet evidence field: {no_evidence_field} {props}")
        fin = td / "final"
        build_tree(fin, "v1.0.0", maturity="chain-tested")
        try:
            g.verify_promoted_from(root=fin, tag="v1.0.0", rc_root=ct_tree, rc_tag=tag, require_rc_manifest=False)
            promo_ok = True
        except Exception as exc:  # noqa: BLE001
            promo_ok = False
            print("   promotion error:", exc)
        print(f"[defect] label-only promotion keeps 'chain-tested' in v1.0.0: {promo_ok}")
        c70 = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8").splitlines()
        text_conflict = ("mechanically enforces `11/11` `dual-impl` headers" in c70[69]
                         and "accepts `dual-impl` or `chain-tested`" in c70[75])
        print(f"[defect] CONFORMANCE.md:70 vs :76 wording present: {text_conflict}")

        _, (ok_di, res_di) = gate_for("dual-impl", name="dual_impl")
        print(f"[control] 11/11 'dual-impl' RC -> gate {'PASS' if ok_di else 'REJECT: ' + str(res_di)[:120]}")
        _, (ok_v, res_v) = gate_for("dual-impl", overrides={"spec/SPEC-03-identity-and-custody.md": "vectors"}, name="one_vectors")
        refused_v = (not ok_v) and "requires dual-impl or chain-tested" in str(res_v) and "10/11 passed" in str(res_v)
        print(f"[control] 10/11 + one 'vectors' header -> refused with maturity error: {refused_v}")

    if ok_ct and no_evidence_field and promo_ok and text_conflict and ok_di and refused_v:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
