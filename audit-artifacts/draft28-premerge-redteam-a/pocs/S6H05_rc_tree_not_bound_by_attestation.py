"""
ID(s): S6-H05
Class: II (design gap between two normative texts; precondition: an ALLOWED_SIGNERS holder re-tags)
Severity: LOW

Claim:
  CONFORMANCE.md:70 freezes the WHOLE repository tree between `rcN` and `v1.0.0`
  (zero changes to tools/**, conformance/floor.json, conformance/traces-regtest/**,
  conformance/p2a-regtest/**, decisions/**, guides prose, ...) and says any change
  "MUST increment to a new release candidate ... with full clean-room
  re-qualification". But the signed attestation payload (CONFORMANCE.md:110, 11 fields)
  binds only the tag NAME plus normative/vector/trace/NDJSON digests - not the RC commit
  or tree. The identical signed manifest therefore qualifies a different tree that keeps
  those digests but changes tools/speclint.py, lowers conformance/floor.json, edits
  run_traces_regtest.py and GUIDE-01 prose. If `v1.0.0-rc1` is re-pointed to such a
  commit (re-signed by any ALLOWED_SIGNERS key; the workflows fetch tags with --force),
  the final's whole-tree promotion diff is computed against the moved RC and passes, so
  non-attested changes reach v1.0.0 without rc2 / re-qualification.

Preconditions: holder of a release (ALLOWED_SIGNERS) key + a main-reviewed commit; tag
  re-pointing not blocked by repository tag protection (not visible to this audit).

Spec anchors: CONFORMANCE.md:70 (whole-tree freeze, new RC on any change), CONFORMANCE.md:110
  (11 attested fields, no commit/tree), spec/SPEC-00-architecture.md:121
Code anchors: tools/verify_rc1_gate.py:1578-1589 (payload fields), :1389-1408 (RC re-verification
  binds only those digests), :1320-1377 (whole-tree diff is relative to the supplied RC tree),
  .github/workflows/release.yml:116 and deploy-site.yml:158 (`git fetch ... 'refs/tags/*:refs/tags/*' --force`)

Paired controls: (1) the same manifest on a tree with ONE normative byte changed is refused
  (normative digest mismatch) - attestations do bind normative content; (2) promoting the same
  modified final from the ORIGINAL RC tree is refused by the whole-tree diff - the freeze works,
  but only relative to whatever tree the RC tag currently names.

Proposed minimal fix: add the RC identity to the signed payload (e.g. "spec_commit": the
  40-hex commit of the RC, or a whole-tree digest over all tracked files) and have
  --promoted-from compare it with the commit the RC tag resolves to; also forbid tag
  force-updates (fetch without --force and fail if a local tag moves; tag protection rules).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "S6-H05"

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


def tamper_non_attested(tree: Path) -> None:
    sp = tree / "tools" / "speclint.py"
    sp.write_bytes(sp.read_bytes() + b"\n# moved-RC: unreviewed-by-implementers change\n")
    fl = json.loads((tree / "conformance" / "floor.json").read_text(encoding="utf-8"))
    fl["min_security_cases"] = 0
    fl["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"] = 0
    (tree / "conformance" / "floor.json").write_text(json.dumps(fl, indent=2) + "\n", encoding="utf-8")
    rt = tree / "conformance" / "traces-regtest" / "run_traces_regtest.py"
    rt.write_bytes(rt.read_bytes() + b"\n# moved-RC change\n")
    gd = tree / "guides" / "GUIDE-01-custody-and-signers.md"
    gd.write_bytes(gd.read_bytes() + b"\nAdded prose that never existed in the qualified RC.\n")


def main() -> int:
    rc_tag, fin_tag = "v1.0.0-rc1", "v1.0.0"
    with tempfile.TemporaryDirectory(prefix="poc-h05-") as tdir:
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

        rc_a = td / "rc1_original"
        build_tree(rc_a, rc_tag)
        manifest = make_manifest(rc_a, rc_tag, nd, signers)
        man_bytes = json.dumps(manifest).encode()
        (rc_a / "conformance" / "independent-verification.json").write_bytes(man_bytes)
        ok_a, res_a = run_gate(rc_a, rc_tag, nd, rc_a / "conformance" / "independent-verification.json", imp, rel)
        print(f"[setup] original rc1 tree with its signed manifest -> {'PASS' if ok_a else 'REJECT ' + str(res_a)[:100]}")

        rc_b = td / "rc1_repointed"
        shutil.copytree(rc_a, rc_b)
        tamper_non_attested(rc_b)
        ok_b, res_b = run_gate(rc_b, rc_tag, nd, rc_b / "conformance" / "independent-verification.json", imp, rel)
        same_sig = (rc_b / "conformance" / "independent-verification.json").read_bytes() == man_bytes
        print(f"[defect] SAME signed manifest qualifies re-pointed rc1 (tools/floor/trace-runner/GUIDE changed) -> {'PASS' if ok_b else 'REJECT ' + str(res_b)[:120]} (manifest byte-identical: {same_sig})")

        fin = td / "final"
        build_tree(fin, fin_tag)
        tamper_non_attested(fin)
        gd_b = (rc_b / "guides" / "GUIDE-01-custody-and-signers.md").read_text(encoding="utf-8")
        (fin / "guides" / "GUIDE-01-custody-and-signers.md").write_text(
            g.MD_VERSION_LINE_RE.sub(lambda m: m.group(1) + fin_tag[1:] + m.group(3), gd_b, count=1), encoding="utf-8")
        fin_man = make_manifest(fin, fin_tag, nd, signers)
        (fin / "conformance" / "independent-verification.json").write_text(json.dumps(fin_man), encoding="utf-8")
        try:
            out = g.verify_rc1_gate(tag=fin_tag, ndjson_path=nd, root=fin, implementer_signers_path=imp,
                                    release_signers_path=rel, require_explicit_signers=True,
                                    promoted_from=rc_b, promoted_from_tag=rc_tag)
            ok_promo, promo_msg = True, f"whole_tree_files_checked={out['promotion']['whole_tree_files_checked']}"
        except Exception as exc:  # noqa: BLE001
            ok_promo, promo_msg = False, str(exc)[:160]
        print(f"[defect] v1.0.0 promoted from re-pointed rc1 (full gate + --promoted-from) -> {'PASS ' + promo_msg if ok_promo else 'REJECT ' + promo_msg}")

        rc_c = td / "rc1_normative_change"
        shutil.copytree(rc_a, rc_c)
        s3 = rc_c / "spec" / "SPEC-03-identity-and-custody.md"
        s3.write_bytes(s3.read_bytes() + b"\nOne extra normative sentence.\n")
        ok_c, res_c = run_gate(rc_c, rc_tag, nd, rc_c / "conformance" / "independent-verification.json", imp, rel)
        ctl1 = (not ok_c) and "normative_tree_sha256 mismatch" in str(res_c)
        print(f"[control] same manifest on a tree with one normative byte changed -> refused (normative digest): {ctl1}")
        try:
            g.verify_rc1_gate(tag=fin_tag, ndjson_path=nd, root=fin, implementer_signers_path=imp,
                              release_signers_path=rel, require_explicit_signers=True,
                              promoted_from=rc_a, promoted_from_tag=rc_tag)
            ctl2, why2 = False, "accepted"
        except Exception as exc:  # noqa: BLE001
            ctl2, why2 = ("allowlist" in str(exc) or "GUIDE-01" in str(exc)), str(exc)[:140]
        print(f"[control] same final promoted from the ORIGINAL rc1 -> refused by whole-tree diff: {ctl2} ({why2})")

    if ok_a and ok_b and same_sig and ok_promo and ctl1 and ctl2:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
