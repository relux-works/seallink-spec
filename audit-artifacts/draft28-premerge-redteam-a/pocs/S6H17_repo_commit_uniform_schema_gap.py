"""
ID(s): S6-H17 (schema part; every gate-side check of H17 is Class III, see report)
Class: II (normative schema grammar weaker than normative prose; the reference gate defends)
Severity: LOW

Claim:
  CONFORMANCE.md:74: "An implementation's repo_commit is the full lowercase 40-hex commit
  SHA ... Uniform repeated digits are invalid." The normative
  conformance/schemas/independent-verification.schema.json#/$defs/GitCommitSha40 is only
  ^[0-9a-f]{40}$, so 'aaaa...a', 'ffff...f' and '0000...0' validate. A clean-room or
  third-party verifier of independent-verification.json that relies on the closed schema
  accepts placeholder commits; only the Python gate's extra check
  (len(set(repo_commit)) == 1) refuses them.

Spec anchors: CONFORMANCE.md:65, CONFORMANCE.md:74, spec/SPEC-00-architecture.md:113 (schemas define exact grammars)
Code anchors (defence): tools/verify_rc1_gate.py:1561-1565

Paired control: the schema rejects uppercase / 39-char values (validation is live) and a
  normally signed manifest with a real-looking repo_commit passes the gate, while the same
  manifest re-signed with repo_commit = 'f'*40 is refused by the gate only.

Proposed minimal fix: add "not": {"pattern": "^(.)\\1{39}$"} (or an explicit enumeration of the
  16 uniform strings) to GitCommitSha40.
"""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "S6-H17"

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
    res = []
    for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    iv_id = json.loads((ROOT / "conformance/schemas/independent-verification.schema.json").read_text(encoding="utf-8"))["$id"]
    val = Draft202012Validator({"$ref": f"{iv_id}#/$defs/GitCommitSha40"}, registry=Registry().with_resources(res))
    uniform = ["a" * 40, "f" * 40, "0" * 40]
    schema_accepts = {u[:4] + "...": val.is_valid(u) for u in uniform}
    prose = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8").splitlines()[73]
    print(f"[defect] GitCommitSha40 accepts uniform commits: {schema_accepts}; CONFORMANCE.md:74 forbids: {'Uniform repeated digits are invalid' in prose}")
    ctl_schema = (not val.is_valid("F" * 40)) and (not val.is_valid("a" * 39)) and val.is_valid(hashlib.sha1(b"x").hexdigest())
    print(f"[control] schema rejects uppercase/short, accepts real sha1: {ctl_schema}")

    tag = "v1.0.0-rc1"
    with tempfile.TemporaryDirectory(prefix="poc-h17-") as tdir:
        td = Path(tdir)
        tree = td / "rc"
        build_tree(tree, tag)
        nd = td / "py.ndjson"
        nd.write_bytes(b'{"id":"x","ok":true,"refusal_code":"","suite":"s","verdict":"PASS"}\n')
        keys = {w: td / w for w in ("release", "go", "rust")}
        pubs = {w: keygen(p, w) for w, p in keys.items()}
        rel = td / "ALLOWED_SIGNERS"
        rel.write_text(f"release@test.invalid {pubs['release']}\n")
        imp = td / "implementer-signers"
        imp.write_text(f"go@test.invalid {pubs['go']}\nrust@test.invalid {pubs['rust']}\n")
        signers = {lang: (f"{lang}@test.invalid", ssh_signer(keys[lang])) for lang in ("go", "rust")}
        man = make_manifest(tree, tag, nd, signers)
        mp = td / "ok.json"
        mp.write_text(json.dumps(man))
        ok_good, r_good = run_gate(tree, tag, nd, mp, imp, rel)
        print(f"[control] normal repo_commit -> gate {'PASS' if ok_good else 'REJECT ' + str(r_good)[:100]}")
        bad = copy.deepcopy(man)
        go = bad["implementations"][0]
        go["repo_commit"] = "f" * 40
        common = common_fields(tree, tag)
        attrs = {k: go[k] for k in ("language", "repo_commit", "toolchain", "total_cases", "canonical_ndjson_sha256")}
        go["attestation_sig"] = signers["go"][1](g.canonical_attestation_payload(**common, **attrs))
        iv_val = Draft202012Validator({"$ref": f"{iv_id}#/$defs/IndependentVerificationManifest"}, registry=Registry().with_resources(res))
        bad_schema_valid = not list(iv_val.iter_errors(bad))
        mp2 = td / "bad.json"
        mp2.write_text(json.dumps(bad))
        ok_bad, r_bad = run_gate(tree, tag, nd, mp2, imp, rel)
        gate_refuses = (not ok_bad) and "repo_commit must be 40-lowercase-hex" in str(r_bad)
        print(f"[defect] re-signed manifest with repo_commit='f'*40 is valid against the audited IndependentVerificationManifest schema: {bad_schema_valid}")
        print(f"[defence] gate refuses it only via its own extra check: {gate_refuses}")

    if all(schema_accepts.values()) and ctl_schema and ok_good and bad_schema_valid and gate_refuses:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
