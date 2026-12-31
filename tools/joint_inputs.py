"""Fail closed on input drift before loading any code from another repository."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

from joint_common import REPORT, ROOT, equal, require, sha
from joint_pins import ATTACHMENT, FIXED, GUIDE, INITIAL_B, A, B, C, harness

PUBLICATION = {
    GUIDE,
    "README.md",
    "CHANGELOG.md",
    REPORT,
    "tools/speclint.py",
    "tools/build_site.py",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
}


def run(command, cwd: Path, *, timeout=240):
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=timeout)
    require(result.returncode == 0, f"{Path(command[0]).name} failed (exit {result.returncode})")
    return result.stdout


def git(repo: Path, *args):
    return run(["git", "--no-replace-objects", *args], repo).decode().strip()


def checkout(repo, pin, *, candidate=False):
    require(
        repo.is_dir() and Path(git(repo, "rev-parse", "--show-toplevel")).resolve() == repo,
        "source root must be a Git checkout",
    )
    commit = pin["commit"]
    if not candidate:
        # An older checkout may not even contain the approved object.
        equal(git(repo, "rev-parse", "HEAD"), commit, "unapproved input HEAD")
    equal(git(repo, "rev-parse", commit + "^{tree}"), pin["tree"], "wrong input tree")
    if candidate:
        git(repo, "merge-base", "--is-ancestor", commit, "HEAD")
        changed = set(git(repo, "diff", "--name-only", commit, "--").splitlines())
        extra = set(git(repo, "ls-files", "--others", "--exclude-standard").splitlines())
        allowed = PUBLICATION | set(harness(repo))
        require(
            changed <= allowed and all(p.startswith(".temp/") or p in allowed for p in extra),
            "unexpected candidate path",
        )
    else:
        require(not git(repo, "status", "--porcelain", "--untracked-files=all"), "dirty qualification input")


def verify(repo, pin, trust, count):
    require(trust.is_file(), "missing input trust list")
    if "trust_sha256" in pin:
        equal(sha(trust.read_bytes()), pin["trust_sha256"], "input trust list drift")
    commits = git(repo, "rev-list", "--max-count=" + str(count), pin["commit"]).splitlines()
    equal(len(commits), count, "incomplete signature history")
    for commit in commits:
        options = [
            "-c",
            "gpg.format=ssh",
            "-c",
            "gpg.ssh.program=ssh-keygen",
            "-c",
            "gpg.ssh.allowedSignersFile=" + str(trust),
        ]
        status, _, fingerprint = git(repo, *options, "show", "-s", "--format=%G? %GF", commit).partition(" ")
        equal(status, "G", "untrusted input signature")
        git(repo, *options, "verify-commit", commit)
        if "signer_fingerprint" in pin:
            equal(fingerprint, pin["signer_fingerprint"], "F7 signer")


def export(repo, pin, destination):
    # Read only the verified object. Ignored files and local overrides cannot join the export.
    raw = run(["git", "--no-replace-objects", "archive", "--format=tar", pin["commit"]], repo)
    destination.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        require(all(item.isdir() or item.isfile() for item in archive), "non-regular input")
        archive.extractall(destination, filter="data")


def protected(root, baseline):
    import verify_rc1_gate as rc

    for f in baseline.rglob("*"):
        rel = f.relative_to(baseline).as_posix()
        if rel in PUBLICATION or not f.is_file():
            continue
        candidate = root / rel
        require(
            candidate.is_file()
            and not candidate.is_symlink()
            and candidate.read_bytes() == f.read_bytes()
            and bool(candidate.stat().st_mode & 0o111) == bool(f.stat().st_mode & 0o111),
            "protected input differs from A " + rel,
        )
    for tree in (baseline, root):
        equal(rc.compute_normative_tree_sha256(tree), A["normative_tree_sha256"], "normative bytes")
        equal(
            rc.compute_normative_content_sha256(tree, "v1.0.0-draft.29"),
            A["normative_content_sha256"],
            "normalized normative bytes",
        )
        vectors, hashes = rc.compute_vectors_digests(tree)
        equal([len(rc.PINNED_NORMATIVE_FILES), len(hashes), vectors], [47, 16, A["vectors_tree_sha256"]], "vectors")
        rc._verify_trace_sums(tree)
        for rel, expected in FIXED.items():
            equal(sha((tree / rel).read_bytes()), expected, "protected file " + rel)
        guide = (tree / GUIDE).read_bytes()
        marker = "# Joint Architecture Decision Records 1–5".encode()
        require(
            guide.count(marker) == 1 and sha(guide[guide.index(marker) :]) == ATTACHMENT, "Joint ADR attachment"
        )
    sys.path.insert(0, str(root / "conformance/traces-regtest"))
    import run_traces_regtest as traces

    report = json.loads((root / "conformance/traces-regtest/observed-traces.json").read_bytes())
    equal(report["artifact_sha256"], traces._collect_artifact_hashes(), "trace raw provenance")
    equal(
        report["artifact_content_sha256"],
        traces._collect_artifact_content_hashes("v1.0.0-draft.29"),
        "trace normalized provenance",
    )
    equal([len(report[k]) for k in ("artifact_sha256", "artifact_content_sha256")], [38, 38], "provenance maps")
    equal(git(root, "rev-parse", A["commit"] + ":conformance/p2a-regtest"), A["p2a_tree"], "P2A tree")


def reader(source, trust, work):
    version = run(["openssl", "version"], work).decode()
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.", version)
    require(match and tuple(map(int, match.groups())) >= (3, 5), "OpenSSL 3.5+ required")
    if source.is_dir():
        checkout(source, C)
        require(trust is not None, "supply --f7-trust or configure gpg.ssh.allowedSignersFile")
        verify(source, C, trust, 3)
        folder = work / "independent"
        git(work, "clone", "--quiet", "--no-hardlinks", "--no-checkout", str(source), str(folder))
        git(folder, "checkout", "-q", "--detach", C["commit"])
        checkout(folder, C)
        require(
            (folder / "go.mod").read_text().split() == ["module", C["module"], "go", "1.25"],
            "F7 module dependencies changed",
        )
        equal(
            run(["go", "version"], folder).decode().strip(),
            "go version go1.25.5 darwin/arm64",
            "reviewed F7 build requires Go 1.25.5 darwin/arm64",
        )
        run(["go", "build", "-o", "./bin/f7-reconciler", "./cmd/f7-reconciler"], folder)
        binary = folder / "bin/f7-reconciler"
        checkout(folder, C)
    else:
        require(source.is_file(), "missing F7 executable")
        binary = work / "f7-reconciler"
        shutil.copyfile(source, binary)
        binary.chmod(0o700)
    equal([binary.stat().st_size, sha(binary.read_bytes())], [C["binary_bytes"], C["binary_sha256"]], "F7 binary")
    build = run(["go", "version", "-m", binary], work).decode().splitlines()
    fields = [x.strip().split() for x in build[1:]]
    flags = dict(row[1].split("=", 1) for row in fields if row[0] == "build")
    require(
        build[0].endswith(": " + C["go"])
        and ["path", C["module"] + "/cmd/f7-reconciler"] in fields
        and not any(row[0] == "dep" for row in fields),
        "unbound executable",
    )
    expected = {
        "vcs": "git",
        "vcs.modified": "false",
        "vcs.revision": C["commit"],
        "-trimpath": "true",
        **{k: C[k] for k in ("GOARCH", "GOOS", "GOARM64", "CGO_ENABLED")},
    }
    equal({k: flags.get(k) for k in expected}, expected, "F7 VCS and build identity")
    return binary


def curator(source, python, work):
    checkout(source, B)
    target = work / "curator"
    export(source, B, target)
    trust = target / "maintainers.allowed_signers"
    equal(git(source, "rev-parse", B["commit"] + "^"), INITIAL_B["commit"], "unreviewed Curator ancestry")
    verify(source, B, trust, 3)
    check = """
import json, sys
sys.path.insert(0, 'tools')
import verify_rc1_gate as gate
cfg = json.loads(gate.ROOT.joinpath('spec-config.json').read_bytes())
print(gate.speclint.compute_normative_tree_sha256(cfg))
print(gate.compute_vectors_tree_sha256())
"""
    actual = run([python, "-IB", "-c", check], target).decode().splitlines()
    equal(actual, [B["normative_tree_sha256"], B["vectors_tree_sha256"]], "Curator corpus")
    for name, expected in B["transcripts"].items():
        args = [] if name == "all" else ["--class", name]
        data = run([python, "-B", "tools/curator_verifier.py", "--emit-ndjson", *args], target, timeout=1200)
        equal([data.count(b"\n"), sha(data)], expected, "Curator transcript " + name)
    return target


def seallink(work, transcript):
    checkout(ROOT, A, candidate=True)
    base = work / "baseline"
    export(ROOT, A, base)
    verify(ROOT, A, base / "ALLOWED_SIGNERS", 2)
    protected(ROOT, base)
    if transcript is None:
        transcript = work / "baseline.ndjson"
        run(
            [
                sys.executable,
                "-IB",
                "tools/speclint.py",
                "--vectors-only",
                "--strict",
                "--require-jsonschema",
                "--emit-ndjson",
                transcript,
            ],
            base,
            timeout=7200,
        )
    raw = transcript.read_bytes()
    equal([raw.count(b"\n"), sha(raw)], [A["rows"], A["canonical_ndjson_sha256"]], "SealLink transcript")
