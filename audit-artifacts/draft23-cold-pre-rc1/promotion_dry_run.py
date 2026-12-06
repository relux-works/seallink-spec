"""Replay the local RC1→final gate fixture with a hash-pinned Python environment.

Usage: python promotion_dry_run.py /path/to/repository
Requires git, OpenSSH, the target tag, and tools/requirements-ci.txt.
All release tags, keys, and synthetic attestations live only in a temporary clone.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE = "945e99c2f0dc4c0b10bc331a743aeabff2cf267f"
DRAFT = "v1.0.0-draft.23"
RC = "v1.0.0-rc1"
DOT_RC = "v1.0.0-rc.1"
FINAL = "v1.0.0"
OBS = "conformance/traces-regtest/observed-traces.json"
SUMS = "conformance/traces-regtest/SHA256SUMS"
TRACE = "conformance/traces-regtest/run_traces_regtest.py"
GUIDE = "guides/GUIDE-01-custody-and-signers.md"
ND_SHA = "214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2"
ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
           PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="1")
for field in ("SEALLINK_ROOT", "PYTHONPATH", "PYTHONOPTIMIZE", "SSH_AUTH_SOCK"):
    ENV.pop(field, None)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(args, cwd, *, expect=0, reason=None, stdin=None, label=None):
    result = subprocess.run(args, cwd=cwd, env=ENV, input=stdin,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = result.stdout.decode("utf-8", errors="replace").strip()
    if result.returncode != expect or (reason and reason not in output):
        raise RuntimeError(f"{label or args[0]}: unexpected exit {result.returncode}\n{output}")
    if label:
        print(f"{label} | exit {result.returncode} | {output.splitlines()[-1] if output else ''}",
              flush=True)
    return output


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def relabel(root, files, previous, target):
    for rel in [*files, GUIDE]:
        path = root / rel
        data = path.read_text(encoding="utf-8")
        if rel.endswith(".md"):
            old = f"- **Version:** `{previous[1:]}`"
            data = replace_once(data, old, f"- **Version:** `{target[1:]}`")
            if rel == "vectors/RUNNERS.md":
                old_title = f"# SealLink Conformance Vector Runner Contract (`{previous}`)"
                data = replace_once(data, old_title, old_title.replace(previous, target))
        elif rel.startswith("registry/"):
            data = replace_once(data, f'"version": "{previous[1:]}"', f'"version": "{target[1:]}"')
        else:
            prefix = f"https://seallink.org/releases/{previous}/"
            assert prefix in data
            data = data.replace(prefix, f"https://seallink.org/releases/{target}/")
            assert json.loads(data)["$id"].endswith(f"/{target}/{rel}")
        path.write_text(data, encoding="utf-8")


def seed_rc_fixture(root, tag):
    # Relabel only provenance and refresh raw release-label hashes for the synthetic RC.
    # Preserve all observed transaction bytes and the carried normalized artifact map.
    for p in sorted((root / "vectors").glob("*.json")):
        old = DRAFT[1:].encode()
        data = p.read_bytes()
        assert data.count(old) == 1
        p.write_bytes(data.replace(old, tag[1:].encode()))
    path = root / OBS
    original = path.read_bytes()
    doc = json.loads(original)
    doc["spec_version"] = tag[1:]
    doc["artifact_sha256"] = {rel: sha((root / rel).read_bytes()) for rel in doc["artifact_sha256"]}
    path.write_text(json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sums = root / SUMS
    sums.write_text(replace_once(sums.read_text(), sha(original), sha(path.read_bytes())), encoding="utf-8")


def main(repo, scratch, reference=None):
    clone = scratch / "draft"
    command(["git", "clone", "-q", "--shared", "--no-checkout", str(repo), str(clone)], scratch)
    command(["git", "checkout", "-q", "--detach", DRAFT], clone)
    assert command(["git", "rev-parse", "HEAD"], clone) == BASE
    spec = importlib.util.spec_from_file_location("pinned_gate", clone / "tools/verify_rc1_gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    files = list(gate.PINNED_NORMATIVE_FILES)
    assert len(files) == 41
    git = lambda *args, **kwargs: command(["git", *args], clone, **kwargs)
    implementers = scratch / "implementer-signers"
    releases = scratch / "release-signers"
    for who in ("go", "rust", "release"):
        key = scratch / who
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)], scratch)
        pub = key.with_suffix(".pub").read_text().strip()
        with (releases if who == "release" else implementers).open("a") as stream:
            stream.write(f"dry-{who}@audit.invalid {pub}\n")
    for k, v in {"user.name": "Local promotion fixture", "user.email": "dry-release@audit.invalid",
                 "gpg.format": "ssh", "user.signingkey": str(scratch / "release"),
                 "gpg.ssh.allowedSignersFile": str(releases)}.items():
        git("config", k, v)
    signers = ["--require-explicit-signers", "--implementer-signers", str(implementers),
               "--release-signers", str(releases)]
    python = sys.executable
    gate_cmd = [python, "-I", str(clone / "tools/verify_rc1_gate.py")]
    def positive(root, tag, nd, extra=()):
        command([*gate_cmd, "--root", str(root), "--tag", tag, "--ndjson", str(nd),
                 *signers, *extra], root, label=f"{tag} full dual-signature gate")
    def strict(root, nd, tag):
        out = command([python, "-P", "-s", "tools/speclint.py", "--strict", "--require-jsonschema",
                       "--emit-ndjson", str(nd)], root, label=f"{tag} strict schema lint")
        for line in out.splitlines():
            if line.startswith("ERROR") or "errors" in line.lower() or "NDJSON" in line:
                print(line)
        rows = nd.read_bytes()
        assert len(rows.splitlines()) == 3261 and sha(rows) == ND_SHA
        print(f"{tag} {len(rows.splitlines())} rows {sha(rows)}", flush=True)
    def sign_manifest(root, tag, nd):
        vec, suites = gate.compute_vectors_digests(root)
        digests = {"normative_tree_sha256": gate.compute_normative_tree_sha256(root),
                   "normative_content_sha256": gate.compute_normative_content_sha256(root, tag),
                   "vectors_tree_sha256": vec, "live_traces_sha256": sha((root / OBS).read_bytes())}
        manifest = dict(tag=tag, vector_suite_sha256=suites, implementations=[], **digests)
        for who in ("go", "rust"):
            ent = dict(language=who, status="pass", repo_commit=BASE,
                       toolchain=f"synthetic {who} gate fixture", total_cases=3261,
                       canonical_ndjson_sha256=sha(nd.read_bytes()))
            payload = (json.dumps(dict(tag=tag, **ent, **digests), sort_keys=True,
                                  separators=(",", ":")) + "\n").encode()
            signature = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(scratch / who),
                                        "-n", "seallink-rc-attestation-v1"], input=payload,
                                       capture_output=True, check=True, env=ENV).stdout.decode()
            ent.update(attestation_principal=f"dry-{who}@audit.invalid", attestation_sig=signature)
            manifest["implementations"].append(ent)
        print(f"{tag} {json.dumps(digests, sort_keys=True)}", flush=True)
        (root / "conformance/independent-verification.json").write_text(json.dumps(manifest, indent=2)+"\n")
    def tag_local(root, tag):
        command(["git", "add", "-A"], root)
        command(["git", "commit", "-q", "-m", f"Synthetic dry-run {tag}"], root)
        command(["git", "tag", "-s", tag, "-m", f"Synthetic dry-run {tag}"], root)
        command(["git", "verify-tag", tag], root, label=f"{tag} signed local Git tag")

    draft_nd = scratch / "draft.ndjson"
    command([*gate_cmd, "--root", str(clone), "--tag", DRAFT, "--skip-if-draft"], clone,
            label=f"{DRAFT} default workflow draft policy")
    if reference is None:
        strict(clone, draft_nd, DRAFT)
    else:
        raw = reference.read_bytes()
        assert sha(raw) == ND_SHA and len(raw.splitlines()) == 3261
        draft_nd.write_bytes(raw)
        print(f"{DRAFT} checked supplied reference | 3261 rows | {ND_SHA}", flush=True)
    sign_manifest(clone, DRAFT, draft_nd)
    positive(clone, DRAFT, draft_nd)
    rc = scratch / "rc1"
    for root, tag in ((rc, RC), (scratch / "dot-rc", DOT_RC)):
        git("worktree", "add", "-q", "--detach", str(root), BASE)
        relabel(root, files, DRAFT, tag)
        seed_rc_fixture(root, tag)
        sign_manifest(root, tag, draft_nd)
        tag_local(root, tag)
        if tag == RC:
            nd = scratch / "rc.ndjson"
            strict(root, nd, tag)
            command([python, "-I", TRACE, "--self-check"], root, label=f"{tag} trace self-check")
        else:
            nd = draft_nd
        positive(root, tag, nd)

    final = scratch / "final"
    git("worktree", "add", "-q", "--detach", str(final), RC)
    relabel(final, files, RC, FINAL)
    final_nd = scratch / "final.ndjson"
    sign_manifest(final, FINAL, scratch / "rc.ndjson")
    tag_local(final, FINAL)
    strict(final, final_nd, FINAL)
    command([python, "-I", TRACE, "--self-check"], final, label=f"{FINAL} trace self-check")
    promo = ["--promoted-from", str(rc), "--promoted-from-tag", RC]
    positive(final, FINAL, final_nd, promo)
    assert (scratch / "rc.ndjson").read_bytes() == final_nd.read_bytes()
    for rel in sorted([*(f"vectors/{p.name}" for p in (rc / "vectors").glob("*.json")), OBS, SUMS]):
        data = (rc / rel).read_bytes()
        assert data == (final / rel).read_bytes()
        print(f"RC=final | {rel} | {sha(data)}", flush=True)

    for rel in files:
        path = final / rel
        original = path.read_bytes()
        assert original.endswith(b"\n")
        try:
            path.write_bytes(original[:-1] + b"\t")
            command([*gate_cmd, "--root", str(final), "--tag", FINAL, "--promotion-only", *promo],
                    final, expect=1, reason=f"exact release-label metadata fields ({RC} -> {FINAL}): ['{rel}']",
                    label=f"one byte {rel}")
        finally:
            path.write_bytes(original)
    for rel in sorted(p for p in json.loads((rc / OBS).read_bytes())["artifact_sha256"] if p.endswith(".py")):
        path = final / rel
        original = path.read_bytes()
        try:
            # Only alter the first letter of the module docstring.
            start = original.index(b'"""')+3
            while not chr(original[start]).isalpha():
                start += 1
            path.write_bytes(original[:start]+(b"X" if original[start:start+1] != b"X" else b"Y")+original[start+1:])
            command([python, "-I", TRACE, "--self-check"], final, expect=1,
                    reason=f"forbids Python script changes in observed-traces.json: ['{rel}']",
                    label=f"one byte {rel}")
        finally:
            path.write_bytes(original)
    assert command(["git", "status", "--porcelain"], final) == ""
    print("PASS: signed gates; RC1-to-final triple check; 11 byte-identical files; 41/41 normative and 4/4 Python negative controls.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--reference-ndjson", type=Path, help="Reuse a pinned draft lint result")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="seallink-promotion-") as directory:
        main(args.repository.resolve(), Path(directory).resolve(), args.reference_ndjson)
