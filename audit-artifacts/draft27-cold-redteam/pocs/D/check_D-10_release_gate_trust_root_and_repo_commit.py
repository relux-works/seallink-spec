#!/usr/bin/env python3
"""D-10 quick-check (Class III expected): release-gate trust root, `repo_commit` binding, RC tag re-pointing, sk- alias.

Hypothesis (HYPOTHESES.md D-10): (1) the trust root is the mutable `refs/heads/main`; (2) attestation `repo_commit` is
only format-checked and per-implementer, so an RC tag can be re-pointed to a commit with identical normative/vector
bytes but trojaned tools/** and the old attestations reused; (3) an `sk-ssh-ed25519@openssh.com` alias of a release key
passes the "not in ALLOWED_SIGNERS" check if it compares blobs.

Model: a throwaway git repo whose tagged tree is a fully gate-valid synthetic `v1.0.0-rc1` (built from the audited
corpus exactly like verify_rc1_gate.run_self_test §3d), REAL ssh-keygen keys, SSH-signed annotated tags, and an
emulation of the release workflow's tag gate (.github/workflows/release.yml:24-60 + :104-151): signer files and the
gate code come from `main` (here: the UNMODIFIED tools/verify_rc1_gate.py), `git tag -v` against main's
ALLOWED_SIGNERS, embedded-tag-name check, `merge-base --is-ancestor <tag commit> main`, then verify_rc1_gate() on the
detached tag checkout. The live Python NDJSON (produced in CI by trusted-main speclint over the identical vectors) is a
fixed stand-in file, identical across scenarios.

Exit codes (fork convention): 0 = claim reproduced, 1 = defence confirmed, 2 = harness error.
"""
from __future__ import annotations

import base64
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
import verify_rc1_gate as G  # noqa: E402

SCRATCH = Path(os.environ.get("POC_SCRATCH", "/tmp/claude-1001/s/814118744197/scratchpad/gate"))
NS = "seallink-rc-attestation-v1"


def sstr(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def rd(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, off)
    return buf[off + 4 : off + 4 + n], off + 4 + n


def keygen(path: Path, ktype: str) -> bytes:
    args = ["ssh-keygen", "-q", "-N", "", "-C", path.name, "-t", ktype, "-f", str(path)] + (["-b", "256"] if ktype == "ecdsa" else [])
    subprocess.run(args, check=True, capture_output=True)
    return base64.b64decode(Path(str(path) + ".pub").read_text().split()[1])


def ssh_keygen_sign(key: Path, payload: bytes) -> str:
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        mp = Path(td) / "p"
        mp.write_bytes(payload)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", NS, "-f", str(key), str(mp)], check=True, capture_output=True)
        return (Path(td) / "p.sig").read_text()


def signer_line(principal: str, blob: bytes, ns: str | None) -> str:
    opt = f' namespaces="{ns}"' if ns else ""
    return f"{principal}{opt} {rd(blob, 0)[0].decode()} {base64.b64encode(blob).decode()}\n"


def build_tree(dst: Path, dst_tag: str) -> Path:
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
        "conformance/floor.json", "tools/requirements-ci.txt", "README.md",
        "decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md",
    ] + [p.relative_to(src).as_posix() for p in sorted((src / "conformance/p2a-regtest").rglob("*")) if p.is_file()] + [
        p.relative_to(src).as_posix() for p in sorted((src / "tools").glob("*.py"))
    ]:
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, p)
    return dst


def make_manifest(root: Path, tag: str, ndjson: Path, impls: list[dict]) -> dict:
    vt, suites = G.compute_vectors_digests(root)
    dg = {
        "normative_tree_sha256": G.compute_normative_tree_sha256(root),
        "normative_content_sha256": G.compute_normative_content_sha256(root, tag),
        "vectors_tree_sha256": vt, "vector_suite_sha256": suites,
        "live_traces_sha256": G._sha256_bytes((root / "conformance/traces-regtest/observed-traces.json").read_bytes()),
    }
    nd = ndjson.read_bytes()
    nd_sha, total = G._sha256_bytes(nd), len(nd.splitlines())
    ents = []
    for im in impls:
        pl = G.canonical_attestation_payload(tag=tag, language=im["language"], repo_commit=im["repo_commit"], toolchain=im["toolchain"],
                                             total_cases=total, canonical_ndjson_sha256=nd_sha, normative_tree_sha256=dg["normative_tree_sha256"],
                                             normative_content_sha256=dg["normative_content_sha256"], vectors_tree_sha256=vt,
                                             live_traces_sha256=dg["live_traces_sha256"])
        ents.append({"language": im["language"], "status": "pass", "repo_commit": im["repo_commit"], "toolchain": im["toolchain"],
                     "total_cases": total, "canonical_ndjson_sha256": nd_sha, "attestation_principal": im["principal"],
                     "attestation_sig": ssh_keygen_sign(im["key"], pl)})
    return {"tag": tag, **dg, "implementations": ents}


class Repo:
    def __init__(self, path: Path, home: Path):
        self.p = path
        self.env = {**os.environ, "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(home / ".gitconfig")}
        (home / ".gitconfig").write_text("[user]\n\tname = PoC\n\temail = poc@example.invalid\n[init]\n\tdefaultBranch = main\n")
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q")

    def git(self, *a: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *a], cwd=str(self.p), env=self.env, capture_output=True, text=True, check=check)

    def rev(self, ref: str) -> str:
        return self.git("rev-parse", "--verify", ref).stdout.strip()

    def commit_all(self, msg: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)
        return self.rev("HEAD")

    def tag(self, name: str, commit: str, *, signkey: Path | None, lightweight: bool = False) -> None:
        if lightweight:
            self.git("tag", "-f", name, commit)
        elif signkey is None:
            self.git("tag", "-f", "-a", "-m", name, name, commit)
        else:
            self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={signkey}", "tag", "-f", "-s", "-m", name, name, commit)


def workflow_gate(r: Repo, tag: str, ndjson: Path, w: Path) -> tuple[str, str]:
    """Emulates release.yml rc1_gate: trusted signers from main, tag -v, embedded-name, main ancestry, then the gate."""
    sig_dir = Path(tempfile.mkdtemp(prefix="trusted-", dir=w))
    (sig_dir / "ALLOWED_SIGNERS").write_text(r.git("show", "main:ALLOWED_SIGNERS").stdout)
    (sig_dir / "implementer-signers").write_text(r.git("show", "main:conformance/implementer-signers").stdout)
    tv = r.git("-c", f"gpg.ssh.allowedSignersFile={sig_dir / 'ALLOWED_SIGNERS'}", "tag", "-v", "--", tag, check=False)
    if tv.returncode != 0:
        return "BLOCKED", "git tag -v failed: " + (tv.stderr.strip().splitlines() or ["?"])[-1][:90]
    emb = [ln[4:] for ln in r.git("cat-file", "tag", f"refs/tags/{tag}").stdout.splitlines() if ln.startswith("tag ")][:1]
    if emb != [tag]:
        return "BLOCKED", f"tag-name replay mismatch (embedded={emb})"
    tc = r.rev(f"refs/tags/{tag}^{{commit}}")
    if r.git("merge-base", "--is-ancestor", tc, "main", check=False).returncode != 0:
        return "BLOCKED", f"tagged commit {tc[:12]} is not an ancestor of main"
    wt = w / f"wt-{tc[:12]}-{len(list(w.iterdir()))}"
    r.git("worktree", "add", "-q", "--detach", str(wt), tc)
    try:
        res = G.verify_rc1_gate(tag=tag, ndjson_path=ndjson, root=wt, implementer_signers_path=sig_dir / "implementer-signers",
                                release_signers_path=sig_dir / "ALLOWED_SIGNERS", require_explicit_signers=True)
        return "PASS", f"gate OK principals={res['verified_principals']}"
    except RuntimeError as exc:
        return "GATE-REFUSE", str(exc)[:140]
    finally:
        r.git("worktree", "remove", "--force", str(wt), check=False)


def main() -> int:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    w = Path(tempfile.mkdtemp(prefix="d10-", dir=SCRATCH))
    lines: list[str] = []
    ok = True
    reproduced_below_trust_root = False

    def chk(label: str, got, want) -> bool:
        nonlocal ok
        ok &= got == want
        lines.append(f"  [{'PASS' if got == want else 'FAIL'}] {label}: got={got} want={want}")
        return got == want

    try:
        keys = w / "keys"
        keys.mkdir()
        rel_b = keygen(keys / "release", "ed25519")
        go_b = keygen(keys / "go", "ed25519")
        rust_b = keygen(keys / "rust", "ecdsa")
        att_b = keygen(keys / "attacker", "ed25519")
        ago_b = keygen(keys / "attacker_go", "ed25519")
        arust_b = keygen(keys / "attacker_rust", "ed25519")
        nd = w / "py.ndjson"
        nd.write_bytes(b'{"case":"stand-in-1"}\n{"case":"stand-in-2"}\n{"case":"stand-in-3"}\n')
        r = Repo(w / "repo", w)
        build_tree(r.p, "v1.0.0-rc1")
        (r.p / "ALLOWED_SIGNERS").write_text(signer_line("release@relux.invalid", rel_b, "git"))
        (r.p / "conformance/implementer-signers").write_text(signer_line("go@impl.invalid", go_b, NS) + signer_line("rust@impl.invalid", rust_b, NS))
        impls = [
            {"language": "go", "principal": "go@impl.invalid", "repo_commit": "1" * 40, "toolchain": "go1.24", "key": keys / "go"},
            {"language": "rust", "principal": "rust@impl.invalid", "repo_commit": "2" * 40, "toolchain": "rustc 1.90", "key": keys / "rust"},
        ]
        r.git("add", "-A")  # gate digests consult `git ls-files -s` modes (verify_rc1_gate.py:228-265)
        man = make_manifest(r.p, "v1.0.0-rc1", nd, impls)
        (r.p / "conformance/independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        c1 = r.commit_all("rc1 (qualified)")
        r.tag("v1.0.0-rc1", c1, signkey=keys / "release")

        # S0 control + D-10(2) premise: repo_commit values are neither the tag commit nor equal across go/rust.
        v, why = workflow_gate(r, "v1.0.0-rc1", nd, w)
        chk("S0 control: release-key-signed rc1 on main, workflow+gate", v, "PASS")
        lines.append(f"      {why}; manifest repo_commit go={'1'*8}.. rust={'2'*8}.. tag-commit={c1[:8]}..")
        lines.append("      -> premise of D-10(2) holds at gate level: repo_commit is regex-only (tools/verify_rc1_gate.py:1513) and unbound")

        # Trojaned commit C2 (identical normative/vectors/traces/manifest; modified tools/** and decisions/**) on a side branch.
        r.git("checkout", "-q", "-b", "evil")
        with open(r.p / "tools/build_site.py", "a", encoding="utf-8") as f:
            f.write("\n_TROJAN = True  # injected after qualification\n")
        with open(r.p / "decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md", "a", encoding="utf-8") as f:
            f.write("\ntrojan note\n")
        c2 = r.commit_all("trojaned tools/**, identical normative bytes, reused attestations")
        r.git("checkout", "-q", "main")

        # S1 attacker with tag-push rights only (no ALLOWED_SIGNERS key, no main write)
        for lbl, kw in (("S1a unsigned annotated re-point", {"signkey": None}),
                        ("S1b lightweight re-point", {"signkey": None, "lightweight": True}),
                        ("S1c re-point signed with attacker key (not in main:ALLOWED_SIGNERS)", {"signkey": keys / "attacker"})):
            r.tag("v1.0.0-rc1", c2, **kw)
            v, why = workflow_gate(r, "v1.0.0-rc1", nd, w)
            reproduced_below_trust_root |= v == "PASS"
            chk(f"{lbl} -> rc1 = trojan C2", v, "BLOCKED")
            lines.append(f"      {why}")
        # S1d replay the legit signed rc1 tag object under another RC name
        r.tag("v1.0.0-rc1", c1, signkey=keys / "release")
        r.git("update-ref", "refs/tags/v1.0.0-rc2", r.rev("refs/tags/v1.0.0-rc1"))
        v, why = workflow_gate(r, "v1.0.0-rc2", nd, w)
        reproduced_below_trust_root |= v == "PASS"
        chk("S1d replay of legit signed rc1 tag object as v1.0.0-rc2", v, "BLOCKED")
        lines.append(f"      {why}")
        r.git("tag", "-d", "v1.0.0-rc2")

        # S2 release-key holder WITHOUT main write: signed re-point to C2 (not on main)
        r.tag("v1.0.0-rc1", c2, signkey=keys / "release")
        v, why = workflow_gate(r, "v1.0.0-rc1", nd, w)
        reproduced_below_trust_root |= v == "PASS"
        chk("S2 release-key-signed re-point to C2 not on main", v, "BLOCKED")
        lines.append(f"      {why}")

        # S3 full insider (release key AND main write): C2 merged to main -> reused attestations accepted (documented trust root)
        r.git("merge", "-q", "--ff-only", "evil")
        v, why = workflow_gate(r, "v1.0.0-rc1", nd, w)
        chk("S3 [trust-root insider] release key + C2 on main -> reused rc1 attestations", v, "PASS")
        lines.append(f"      {why} (attestations bind tag name + content digests, never tools/** or the commit)")

        # S4 D-10(3): sk-ssh-ed25519 alias of the release key added to implementer-signers on main
        rel_pk = rd(rel_b, rd(rel_b, 0)[1])[0]
        sk_alias = sstr(b"sk-ssh-ed25519@openssh.com") + sstr(rel_pk) + sstr(b"ssh:")
        imp_txt = (r.p / "conformance/implementer-signers").read_text()
        (r.p / "conformance/implementer-signers").write_text(imp_txt + signer_line("rust@impl.invalid", sk_alias, NS))
        r.commit_all("implementer-signers: add sk- alias of release key")
        v, why = workflow_gate(r, "v1.0.0-rc1", nd, w)
        reproduced_below_trust_root |= v == "PASS"
        chk("S4 [D-10(3)] sk-ssh-ed25519 alias of ALLOWED_SIGNERS key in implementer-signers", v, "GATE-REFUSE")
        lines.append(f"      {why}")
        (r.p / "conformance/implementer-signers").write_text(imp_txt)
        r.commit_all("revert alias")

        # S5 D-10(1): main write ALONE (no release key) -> attacker rewrites main's ALLOWED_SIGNERS + implementer-signers
        (r.p / "ALLOWED_SIGNERS").write_text(signer_line("mallory@evil.invalid", att_b, "git"))
        (r.p / "conformance/implementer-signers").write_text(signer_line("ago@evil.invalid", ago_b, NS) + signer_line("arust@evil.invalid", arust_b, NS))
        for rel in G.PINNED_NORMATIVE_FILES + ("guides/GUIDE-01-custody-and-signers.md",):  # relabel tree as rc3
            p = r.p / rel
            t = p.read_text(encoding="utf-8")
            if rel.endswith(".md"):
                t = G.MD_VERSION_LINE_RE.sub(r"\g<1>1.0.0-rc3\g<3>", t, count=1)
                if rel == "vectors/RUNNERS.md":
                    ls = t.splitlines(keepends=True)
                    ls[0] = G.RUNNERS_TITLE_RE.sub(r"\g<1>v1.0.0-rc3\g<3>", ls[0].rstrip("\n"), count=1) + "\n"
                    t = "".join(ls)
            elif rel.startswith("registry/"):
                t = G.REG_VERSION_LINE_RE.sub(lambda m: f"{m.group(1)}1.0.0-rc3{m.group(3)}" if m.group(2) == "1.0.0-rc1" else m.group(0), t)
            else:
                t = t.replace("/releases/v1.0.0-rc1/", "/releases/v1.0.0-rc3/")
            p.write_text(t, encoding="utf-8")
        r.git("add", "-A")
        man3 = make_manifest(r.p, "v1.0.0-rc3", nd, [
            {"language": "go", "principal": "ago@evil.invalid", "repo_commit": "3" * 40, "toolchain": "x", "key": keys / "attacker_go"},
            {"language": "rust", "principal": "arust@evil.invalid", "repo_commit": "4" * 40, "toolchain": "y", "key": keys / "attacker_rust"},
        ])
        (r.p / "conformance/independent-verification.json").write_text(json.dumps(man3, indent=2) + "\n")
        c5 = r.commit_all("main-writer swaps signer roots")
        r.tag("v1.0.0-rc3", c5, signkey=keys / "attacker")
        v, why = workflow_gate(r, "v1.0.0-rc3", nd, w)
        chk("S5 [trust-root insider] main write alone: own ALLOWED_SIGNERS + implementer-signers + own tag key", v, "PASS")
        lines.append(f"      {why} (CONFORMANCE.md:68 designates refs/heads/main as THE trust root; tag SSH signature is not an")
        lines.append("       independent factor against a main writer because ALLOWED_SIGNERS itself is read from main)")
        lines.append("  - defences: release.yml:24-36 (trusted-main scripts+signers), :47-48 (tag -v vs main:ALLOWED_SIGNERS), :50-54 (embedded")
        lines.append("    name), :55-60 (main ancestry); verify_rc1_gate.py:1431 (manifest tag==TAG), :1484-1489/:1559-1579 (canonical alias checks)")
    except Exception as exc:
        print(f"== D-10\n  [ERROR] harness failure: {type(exc).__name__}: {exc}")
        shutil.rmtree(w, ignore_errors=True)
        return 2
    shutil.rmtree(w, ignore_errors=True)
    print("== D-10")
    for ln in lines:
        print(ln)
    if reproduced_below_trust_root:
        print("RESULT D-10: CLASS I MEDIUM CONFIRMED")
        return 0
    if ok:
        print("RESULT D-10: CLASS III (defended) — NOT REPRODUCED")
        return 1
    print("RESULT D-10: INCONCLUSIVE (unexpected control/verdict mismatch)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
