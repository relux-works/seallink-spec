"""Run draft.23's documented acceptance controls with disposable test identities.

Usage: pinned-venv/bin/python check_gate_controls.py /path/to/full.ndjson
Prints a TSV. Run from the pinned repository root. No network or real signer required.
"""

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

COMMIT = "945e99c2f0dc4c0b10bc331a743aeabff2cf267f"
TAG = "v1.0.0-rc1"
DRAFT = b"1.0.0-draft.23"
ND_HASH = "214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2"
NS = "seallink-rc-attestation-v1"


def run(*cmd, cwd=None, data=None, check=True):
    return subprocess.run(cmd, cwd=cwd, input=data, capture_output=True, check=check)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cli_checks(source, tmp, ndjson):
    repo = tmp / "sample"
    run("git", "clone", "--quiet", "--no-local", "--depth", "1", "--branch",
        "v1.0.0-draft.23", source.as_uri(), str(repo))
    assert run("git", "rev-parse", "HEAD", cwd=repo).stdout.decode().strip() == COMMIT
    script = repo / "tools/verify_rc1_gate.py"
    spec = importlib.util.spec_from_file_location("candidate_gate", script)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    for rel in gate.PINNED_NORMATIVE_FILES:
        p = repo / rel
        p.write_bytes(p.read_bytes().replace(DRAFT, TAG.encode()[1:]))
    suites, per_suite = gate.compute_vectors_digests(repo)
    digests = {
        "normative_tree_sha256": gate.compute_normative_tree_sha256(repo),
        "normative_content_sha256": gate.compute_normative_content_sha256(repo, TAG),
        "live_traces_sha256": sha((repo / "conformance/traces-regtest/observed-traces.json").read_bytes()),
        "vectors_tree_sha256": suites,
    }
    manifest = tmp / "manifest.json"
    implementers = tmp / "implementers"
    release = tmp / "release-allowlist"
    public = {}
    for role in ("go", "rust", "release"):
        path = tmp / role
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "offline-test", "-f", str(path))
        public[role] = " ".join(path.with_suffix(".pub").read_text().split()[:2])
    release.write_text("release@example.invalid " + public["release"] + "\n")

    def setup(gp="go", rp="rust", gk="go", rk="rust"):
        entries, lines = [], []
        for lang, principal, key in (("go", gp, gk), ("rust", rp, rk)):
            pid = principal + "@example.invalid"
            lines.append(f'{pid} namespaces="{NS}" {public[key]}\n')
            fields = {"language": lang, "toolchain": "offline-test", "repo_commit": COMMIT,
                      "total_cases": 3261, "canonical_ndjson_sha256": ND_HASH, "status": "pass"}
            payload = dict(fields, tag=TAG, **digests)
            body = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
            sig = run("ssh-keygen", "-Y", "sign", "-n", NS, "-f", str(tmp / key), data=body)
            entries.append(dict(fields, attestation_principal=pid, attestation_sig=sig.stdout.decode()))
        implementers.write_text("".join(lines))
        manifest.write_text(json.dumps(dict(digests, tag=TAG, vector_suite_sha256=per_suite, implementations=entries)))

    command = [str(script), "--tag", TAG, "--root", str(repo), "--ndjson", str(ndjson),
               "--manifest", str(manifest), "--require-explicit-signers",
               "--release-signers", str(release), "--implementer-signers", str(implementers)]
    failed = []
    def check(label, expect, message, *, no_site=False):
        flags = ["-I", "-S"] if no_site else ["-I"]
        res = run(sys.executable, *flags, *command, check=False, cwd=repo)
        detail = (res.stderr or res.stdout).decode().strip().replace(str(tmp), "<tmp>")
        ok = (res.returncode == 0 if expect == 0 else res.returncode != 0) and message in detail
        if not ok:
            failed.append(label)
        print(label, res.returncode, "PASS" if ok else "FAIL", detail.replace("\n", " "), sep="\t", flush=True)

    print("case", "gate_exit", "assertion", "gate_diagnostic", sep="\t", flush=True)
    setup()
    check("valid_distinct_keys", 0, "gate passed")
    check("jsonschema_unavailable", 1, "jsonschema/referencing packages are mandatory", no_site=True)
    for label, args, msg in (
        ("same_principal", {"rp":"go"}, "MUST use distinct principals"),
        ("same_actual_key", {"rk":"go"}, "MUST be signed by distinct SSH public keys"),
        ("go_signs_with_release_key", {"gk":"release"}, "MUST NOT reuse any SSH key"),
    ):
        setup(**args)
        check(label, 1, msg)
    setup()
    valid = implementers.read_text()
    def add(line):
        implementers.write_text(valid + line + "\n")
    add("rust@example.invalid " + public["go"])
    check("overlapping_authorized_key_sets", 1, "share an SSH public key")
    add("unused@example.invalid " + public["release"])
    check("unused_release_key_in_implementer_policy", 1, "MUST NOT reuse any SSH key")
    for label, prefix, suffix, msg in (
        ("asterisk", "*@example.invalid ", "", "wildcard/pattern"),
        ("question_mark", "go?@example.invalid ", "", "wildcard/pattern"),
        ("negated_principal", "!test,go@example.invalid ", "", "wildcard/pattern"),
        ("principal_list", "go@example.invalid,rust@example.invalid ", "", "Invalid principal"),
        ("cert_authority", "go@example.invalid cert-authority ", "", "cert-authority forbidden"),
        ("quoted_option", f'go@example.invalid namespaces="{NS} ssh-ed25519 AAAA" ', "", "Non-canonical entry"),
        ("non_ascii_space", "go@example.invalid\u00a0", "", "Non-ASCII byte forbidden"),
        ("control_character", "go@example.invalid\x1f", "", "Forbidden control character"),
        ("trailing_comment", "go@example.invalid ", " trailing-comment", "Forbidden or malformed option"),
    ):
        add(prefix + public["go"] + suffix)
        check(label, 1, msg)
    implementers.write_text(valid)
    for rel in gate.PINNED_NORMATIVE_FILES:
        p = repo / rel
        backup = tmp / "original"
        p.rename(backup)
        try:
            # The missing-path check runs before any signature or checksum mismatch.
            check("missing:" + rel, 1, "")
            p.symlink_to(backup)
            try:
                check("symlink:" + rel, 1, "Symlink forbidden")
            finally:
                p.unlink()
        finally:
            backup.rename(p)
        run("git", "update-index", "--chmod=+x", "--", rel, cwd=repo)
        try:
            check("index100755:" + rel, 1, "must have git mode 100644")
        finally:
            run("git", "update-index", "--chmod=-x", "--", rel, cwd=repo)
    check("restored_distinct_keys", 0, "gate passed")
    if failed:
        raise SystemExit("Unexpected results: " + ", ".join(failed))


if __name__ == "__main__":
    src = Path.cwd().resolve()
    nd = Path(sys.argv[1]).resolve()
    assert sha(nd.read_bytes()) == ND_HASH
    with tempfile.TemporaryDirectory(prefix="seallink-d23-gate-") as folder:
        cli_checks(src, Path(folder), nd)
