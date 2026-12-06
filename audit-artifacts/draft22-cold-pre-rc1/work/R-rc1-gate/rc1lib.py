#!/usr/bin/env python3
"""Shared helpers for the slice-R rc1-gate dry-run harness and PoCs (SealLink v1.0.0-draft.22 cold pre-rc1 audit).

All mutation happens in throw-away copies under WORK (default /tmp/claude-1001/s/461165892664/scratchpad/rc1gate,
override with $RC1GATE_WORK). The audited checkout is only read: it is cloned once with `git clone`.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

AUDITED_COMMIT = "20750efe02d677e7ec7922bb781577bebe9f4c81"
CANON_SHA = "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"
CANON_ROWS = 3148
NS = "seallink-rc-attestation-v1"
BASE_TAG = "v1.0.0-draft.22"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
DEFAULT_WORK = Path(os.environ.get("RC1GATE_WORK", "/tmp/claude-1001/s/461165892664/scratchpad/rc1gate"))
PY = sys.executable
CANON_GZ = REPO / "audit-artifacts/draft22-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz"
OBS_REL = "conformance/traces-regtest/observed-traces.json"
GUIDE_REL = "guides/GUIDE-01-custody-and-signers.md"

# Label regexes. They are used only to LOCATE label positions for the relabel helper.
# An independent line-diff check (`label_only_diff`) proves that nothing else changed.
LBL_MD = re.compile(r"^(- \*\*Version:\*\*\s*`)([^`\n]+)(`)$", re.M)
LBL_RUN = re.compile(r"\A(# SealLink Conformance Vector Runner Contract \(`)([^`\n]+)(`\))$", re.M)
LBL_REG = re.compile(r'^(\s*"version"\s*:\s*")([^"\n]+)("(?:,)?)$', re.M)
LBL_SID = re.compile(r'^(\s*"\$id"\s*:\s*"https://seallink\.org/releases/)([^"/\n]+)(/[^"\n]+"(?:,)?)$', re.M)

IMPL = {
    "go": {"repo_commit": "0123456789abcdef0123456789abcdef01234567", "toolchain": "go1.24.0 linux/amd64",
           "principal": "go-cleanroom@seallink.invalid", "key": "go"},
    "rust": {"repo_commit": "89abcdef0123456789abcdef0123456789abcdef", "toolchain": "rustc 1.83.0 (90b35a623 2024-11-26)",
             "principal": "rust-cleanroom@seallink.invalid", "key": "rust"},
}


def run(cmd, cwd=None, inp=None, env=None, check=True, timeout=3600) -> subprocess.CompletedProcess:
    p = subprocess.run([str(c) for c in cmd], cwd=str(cwd) if cwd else None, input=inp, env=env,
                       capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{(p.stdout + p.stderr).decode(errors='replace')[-3000:]}")
    return p


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(repo: Path, *args, check=True, inp=None, env=None) -> str:
    base = ["git", "-C", str(repo), "-c", "user.name=rc1 dry-run", "-c", "user.email=dryrun@seallink.invalid",
            "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "advice.detachedHead=false"]
    return run(base + list(args), check=check, inp=inp, env=env).stdout.decode(errors="replace").strip()


def ensure_clone(work: Path, src: Path = REPO, commit: str = AUDITED_COMMIT, fresh: bool = False) -> Path:
    """The fresh clone required by the slice brief: `git clone --quiet <src> <work>/clone`, detached at the audited commit."""
    work.mkdir(parents=True, exist_ok=True)
    clone = work / "clone"
    if fresh and clone.exists():
        shutil.rmtree(clone)
    if not (clone / ".git").exists():
        run(["git", "clone", "--quiet", str(src), str(clone)])
    git(clone, "checkout", "--quiet", "--detach", commit)
    git(clone, "reset", "--quiet", "--hard", commit)
    git(clone, "clean", "-fdxq")
    head = git(clone, "rev-parse", "HEAD")
    if head != commit:
        raise RuntimeError(f"clone HEAD {head} != {commit}")
    return clone


def load_gate(path: Path, name: str = "verify_rc1_gate_under_test"):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def bare(tag: str) -> str:
    return tag[1:]


def corpus_rels(G, root: Path) -> list[str]:
    return G._collect_normative_files(root)


def relabel(root: Path, old_tag: str, new_tag: str, rels: list[str], guide: bool = True) -> dict[str, int]:
    """Rewrite ONLY the release-label fields that verify_rc1_gate.normalize_normative_file normalizes (+ GUIDE-01 Version)."""
    ob, nb = bare(old_tag), bare(new_tag)
    cnt = {"md_version": 0, "runners_title": 0, "registry_version": 0, "schema_id": 0, "conformance_schema_ref": 0, "guide_version": 0}
    for rel in rels:
        p = root / rel
        t = p.read_text(encoding="utf-8")
        if rel.endswith(".md"):
            n = 0

            def f_md(m):
                nonlocal n
                assert m.group(2) == ob, (rel, m.group(2))
                n += 1
                return m.group(1) + nb + m.group(3)
            t = LBL_MD.sub(f_md, t)
            assert n == 1, (rel, n)
            cnt["md_version"] += 1
            if rel == "vectors/RUNNERS.md":
                m = LBL_RUN.match(t)
                assert m and m.group(2) == old_tag, rel
                t = m.group(1) + new_tag + m.group(3) + t[m.end():]
                cnt["runners_title"] += 1
        elif rel.startswith("registry/"):
            n = 0

            def f_reg(m):
                nonlocal n
                if m.group(2) != ob:
                    return m.group(0)
                n += 1
                return m.group(1) + nb + m.group(3)
            t = LBL_REG.sub(f_reg, t)
            assert n == 1, (rel, n)
            cnt["registry_version"] += 1
        elif rel.endswith(".schema.json"):
            n = 0

            def f_sid(m):
                nonlocal n
                assert m.group(2) == old_tag, (rel, m.group(2))
                n += 1
                return m.group(1) + new_tag + m.group(3)
            t = LBL_SID.sub(f_sid, t)
            assert n == 1, (rel, n)
            cnt["schema_id"] += 1
            if rel.startswith("conformance/schemas/"):
                old_pref = f'"https://seallink.org/releases/{old_tag}/schemas/'
                cnt["conformance_schema_ref"] += t.count(old_pref)
                t = t.replace(old_pref, f'"https://seallink.org/releases/{new_tag}/schemas/')
        else:
            raise RuntimeError(f"unexpected corpus file {rel}")
        if old_tag == BASE_TAG and ob in t:
            # every occurrence of the draft.22 label inside the 41 files must have been a label position
            raise RuntimeError(f"old label {ob!r} still present in {rel} after relabel")
        p.write_text(t, encoding="utf-8")
    if guide:
        gp = root / GUIDE_REL
        t = gp.read_text(encoding="utf-8")
        t2, n = LBL_MD.subn(lambda m: m.group(1) + nb + m.group(3) if m.group(2) == ob else m.group(0), t)
        if t2 != t:
            gp.write_text(t2, encoding="utf-8")
            cnt["guide_version"] += 1
    return cnt


def label_line(rel: str, line: str) -> bool:
    """True iff `line` is one of the release-label lines the tool normalizes (used by the independent diff check)."""
    if rel.endswith(".md"):
        return bool(LBL_MD.fullmatch(line)) or (rel == "vectors/RUNNERS.md" and bool(LBL_RUN.fullmatch(line)))
    if rel.startswith("registry/"):
        return bool(LBL_REG.fullmatch(line))
    if rel.endswith(".schema.json"):
        if LBL_SID.fullmatch(line):
            return True
        if rel.startswith("conformance/schemas/") and "https://seallink.org/releases/" in line and '"$ref"' in line:
            return True
    return False


def label_only_diff(root_a: Path, root_b: Path, rels: list[str]) -> dict[str, Any]:
    """Independent check: for each normative file, every differing line must be a label line.
    Returns {"files_differing": n, "lines_differing": n, "bad": [...]}"""
    bad, nfiles, nlines = [], 0, 0
    for rel in rels:
        a = (root_a / rel).read_text(encoding="utf-8").split("\n")
        b = (root_b / rel).read_text(encoding="utf-8").split("\n")
        if a == b:
            continue
        nfiles += 1
        if len(a) != len(b):
            bad.append((rel, "line count differs"))
            continue
        for i, (x, y) in enumerate(zip(a, b), 1):
            if x != y:
                nlines += 1
                if not (label_line(rel, x) and label_line(rel, y)):
                    bad.append((rel, i))
    return {"files_differing": nfiles, "lines_differing": nlines, "bad": bad}


def make_tree(work: Path, clone: Path, name: str, tag: str, G, commit: str = AUDITED_COMMIT) -> tuple[Path, dict]:
    d = work / "h" / "trees" / name
    if d.exists():
        shutil.rmtree(d)
    d.parent.mkdir(parents=True, exist_ok=True)
    run(["git", "clone", "--quiet", "--local", "--no-checkout", str(clone), str(d)])
    git(d, "checkout", "--quiet", "--detach", commit)
    cnt = {}
    if tag != BASE_TAG:
        cnt = relabel(d, BASE_TAG, tag, corpus_rels(G, d))
        git(d, "commit", "--quiet", "-am", f"dry-run: relabel {BASE_TAG} -> {tag}")
    return d, cnt


def gen_keys(kdir: Path, names) -> None:
    kdir.mkdir(parents=True, exist_ok=True)
    for n in names:
        if not (kdir / n).exists():
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{n}-dryrun", "-f", str(kdir / n)])


def pub(kdir: Path, name: str) -> str:
    t, b, *_ = (kdir / f"{name}.pub").read_text().split()
    return f"{t} {b}"


def sign(kdir: Path, key: str, data: bytes, ns: str = NS) -> str:
    """key: key file name inside kdir (or a '-cert.pub' file name to sign with an OpenSSH certificate)."""
    with tempfile.TemporaryDirectory(prefix="rc1sig-") as td:
        msg = Path(td) / "payload"
        msg.write_bytes(data)
        run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(kdir / key), "-n", ns, str(msg)])
        return (Path(td) / "payload.sig").read_text()


def signer_line(principals: str, kdir: Path, key: str, opts: str | None = f'namespaces="{NS}"') -> str:
    return f"{principals} {opts + ' ' if opts else ''}{pub(kdir, key)}"


def honest_signers(kdir: Path) -> str:
    return "\n".join([signer_line(IMPL["go"]["principal"], kdir, "go"),
                      signer_line(IMPL["rust"]["principal"], kdir, "rust")]) + "\n"


def digests(G, root: Path, tag: str) -> dict[str, Any]:
    vt, suites = G.compute_vectors_digests(root)
    return {
        "normative_tree_sha256": G.compute_normative_tree_sha256(root),
        "normative_content_sha256": G.compute_normative_content_sha256(root, tag),
        "vectors_tree_sha256": vt,
        "vector_suite_sha256": suites,
        "live_traces_sha256": sha((root / OBS_REL).read_bytes()),
    }


def indep_digests(root: Path) -> dict[str, Any]:
    """Independent re-implementation (no tool code) of normative_tree_sha256 / vectors digests / live traces, from the
    corpus definition in CONFORMANCE.md:64 and the `<rel>:<sha256>\\n` serialization observed in the tool."""
    out = run(["git", "ls-files", "-z"], cwd=root).stdout.decode().split("\0")
    rels = []
    for rel in out:
        if not rel or rel == "conformance/independent-verification.json":
            continue
        if rel in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"):
            rels.append(rel)
        elif rel.split("/")[0] in ("spec", "schemas", "registry"):
            rels.append(rel)
        elif rel.startswith("profiles/") and rel.count("/") == 1 and rel.split("/")[1].startswith("PROFILE-") and rel.endswith(".md"):
            rels.append(rel)
        elif rel.startswith("conformance/schemas/") and rel.count("/") == 2 and rel.endswith(".schema.json"):
            rels.append(rel)
    rels.sort()
    tree = sha("".join(f"{r}:{sha((root / r).read_bytes())}\n" for r in rels).encode())
    suites = {p.name: sha(p.read_bytes()) for p in sorted((root / "vectors").glob("*.json"), key=lambda x: x.name)}
    vt = sha("".join(f"vectors/{n}:{h}\n" for n, h in suites.items()).encode())
    return {"normative_files": len(rels), "normative_tree_sha256": tree, "vectors_tree_sha256": vt,
            "vector_suite_sha256": suites, "live_traces_sha256": sha((root / OBS_REL).read_bytes())}


def payload(tag: str, lang: str, repo_commit: str, toolchain: str, total: int, nd_sha: str, dig: dict,
            extra: dict | None = None, drop: tuple = ()) -> bytes:
    """CONFORMANCE.md §4.1: UTF-8, single-line, lexicographically sorted compact JSON + one LF, 11 fields."""
    obj = {
        "canonical_ndjson_sha256": nd_sha,
        "language": lang,
        "live_traces_sha256": dig["live_traces_sha256"],
        "normative_content_sha256": dig["normative_content_sha256"],
        "normative_tree_sha256": dig["normative_tree_sha256"],
        "repo_commit": repo_commit,
        "status": "pass",
        "tag": tag,
        "toolchain": toolchain,
        "total_cases": total,
        "vectors_tree_sha256": dig["vectors_tree_sha256"],
    }
    if extra:
        obj.update(extra)
    for k in drop:
        obj.pop(k, None)
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def build_manifest(kdir: Path, tag: str, dig: dict, nd_sha: str, nd_total: int, sign_keys: dict | None = None,
                   principals: dict | None = None, impl_over: dict | None = None, ns: str = NS) -> dict:
    sign_keys = sign_keys or {"go": IMPL["go"]["key"], "rust": IMPL["rust"]["key"]}
    principals = principals or {"go": IMPL["go"]["principal"], "rust": IMPL["rust"]["principal"]}
    impl_over = impl_over or {}
    impls = []
    for lang in ("go", "rust"):
        m = dict(IMPL[lang])
        m.update(impl_over.get(lang, {}))
        p = payload(tag, lang, m["repo_commit"], m["toolchain"], nd_total, nd_sha, dig)
        impls.append({
            "language": lang, "status": "pass", "repo_commit": m["repo_commit"], "toolchain": m["toolchain"],
            "total_cases": nd_total, "canonical_ndjson_sha256": nd_sha, "attestation_principal": principals[lang],
            "attestation_sig": sign(kdir, sign_keys[lang], p, ns=ns),
        })
    return {
        "tag": tag,
        "normative_tree_sha256": dig["normative_tree_sha256"],
        "normative_content_sha256": dig["normative_content_sha256"],
        "vectors_tree_sha256": dig["vectors_tree_sha256"],
        "vector_suite_sha256": dig["vector_suite_sha256"],
        "live_traces_sha256": dig["live_traces_sha256"],
        "implementations": impls,
    }


def schema_errors(root: Path, doc: Any) -> list[str]:
    """Harness-side validation of a manifest against the tree's closed independent-verification schema."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for sp in sorted((root / "schemas").glob("*.schema.json")) + sorted((root / "conformance" / "schemas").glob("*.schema.json")):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        res.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    sch = json.loads((root / "conformance/schemas/independent-verification.schema.json").read_text(encoding="utf-8"))
    v = Draft202012Validator(sch, registry=Registry().with_resources(res))
    return [e.message for e in v.iter_errors(doc)]


def canonical_ndjson(work: Path) -> Path:
    out = work / "h" / "canonical.ndjson"
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists():
        out.write_bytes(gzip.decompress(CANON_GZ.read_bytes()))
    b = out.read_bytes()
    assert sha(b) == CANON_SHA and len(b.splitlines()) == CANON_ROWS, "canonical NDJSON mismatch"
    return out


def stage_runner(work: Path, clone: Path, name: str = "runner") -> Path:
    """RUNNER_TEMP analog: verify_rc1_gate.py and ALLOWED_SIGNERS staged from the audited commit (== origin/main here)."""
    rt = work / "h" / name
    rt.mkdir(parents=True, exist_ok=True)
    (rt / "verify_rc1_gate.py").write_bytes(run(["git", "-C", str(clone), "show", f"{AUDITED_COMMIT}:tools/verify_rc1_gate.py"]).stdout)
    (rt / "ALLOWED_SIGNERS").write_bytes(run(["git", "-C", str(clone), "show", f"{AUDITED_COMMIT}:ALLOWED_SIGNERS"]).stdout)
    return rt


def gate_cli(rt: Path, tree: Path, tag: str, ndjson: Path | None, *, manifest: Any = "keep", imp_signers: str | None | bool = None,
             rel_signers: Path | None = None, extra=(), pyflags=("-I",), skip_if_draft: bool = False,
             pass_imp_flag: bool = True) -> tuple[int, str]:
    """Run the REAL gate CLI exactly like release.yml:97-102 (cwd = tagged tree, --root .).
    manifest: dict -> written as JSON; bytes/str -> written raw; None -> removed; "keep" -> untouched.
    imp_signers: str -> written to <rt>/implementer-signers; None -> file removed; False -> leave as is."""
    mp = tree / "conformance" / "independent-verification.json"
    if isinstance(manifest, str) and manifest == "keep":
        pass
    elif manifest is None:
        if mp.exists() or mp.is_symlink():
            mp.unlink()
    elif isinstance(manifest, dict) or isinstance(manifest, list):
        if mp.is_symlink():
            mp.unlink()
        mp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    elif isinstance(manifest, (bytes, str)):
        if mp.is_symlink():
            mp.unlink()
        mp.write_bytes(manifest if isinstance(manifest, bytes) else manifest.encode("utf-8"))
    isp = rt / "implementer-signers"
    if imp_signers is None:
        if isp.exists() or isp.is_symlink():
            isp.unlink()
    elif isinstance(imp_signers, str):
        if isp.is_symlink():
            isp.unlink()
        isp.write_text(imp_signers, encoding="utf-8")
    cmd = [PY, *pyflags, str(rt / "verify_rc1_gate.py")]
    if skip_if_draft:
        cmd.append("--skip-if-draft")
    cmd += ["--tag", tag]
    if ndjson is not None:
        cmd += ["--ndjson", str(ndjson)]
    cmd += ["--root", "."]
    if pass_imp_flag:
        cmd += ["--implementer-signers", str(isp)]
    cmd += ["--release-signers", str(rel_signers or (rt / "ALLOWED_SIGNERS"))]
    cmd += list(extra)
    p = run(cmd, cwd=tree, check=False, timeout=900)
    return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()


def last_line(s: str) -> str:
    lines = [ln for ln in s.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def tree_id(tree: Path) -> str:
    dirty = git(tree, "status", "--porcelain", "--untracked-files=no")
    return git(tree, "rev-parse", "HEAD^{tree}") + ("-dirty-" + sha(dirty.encode())[:12] if dirty else "")


def live_speclint(work: Path, tree: Path, force: bool = False, vectors_only: bool = False) -> tuple[Path, float, bool]:
    """Live Python canonical NDJSON exactly like release.yml:86 (python3 -I tools/speclint.py --strict --require-jsonschema
    --emit-ndjson). Cached by (git tree id, python version, mode) so re-runs of the harness stay cheap."""
    key = sha(f"{tree_id(tree)}|{sys.version}|{'vo' if vectors_only else 'full'}".encode())[:24]
    cdir = work / "h" / "cache"
    cdir.mkdir(parents=True, exist_ok=True)
    out = cdir / f"speclint-{key}.ndjson"
    if out.exists() and not force:
        return out, 0.0, True
    tmp = cdir / f"speclint-{key}.tmp"
    cmd = [PY, "-I", "tools/speclint.py", "--strict", "--require-jsonschema"]
    if vectors_only:
        cmd.append("--vectors-only")
    cmd += ["--emit-ndjson", str(tmp)]
    t0 = time.time()
    p = run(cmd, cwd=tree, check=False, timeout=7200)
    dt = time.time() - t0
    if p.returncode != 0:
        raise RuntimeError(f"live speclint failed in {tree}:\n{(p.stdout + p.stderr).decode(errors='replace')[-4000:]}")
    tmp.replace(out)
    return out, dt, False


def extract_run_block(yml: Path, step_name_prefix: str) -> tuple[str, int, int]:
    """Return (script, first_line, last_line) of the `run: |` block of the step whose `- name:` starts with prefix.
    Mimics YAML literal block scalars (uniform indentation stripped), like the Actions runner does."""
    lines = yml.read_text(encoding="utf-8").split("\n")
    i = next(k for k, ln in enumerate(lines) if ln.strip().startswith("- name:") and ln.strip()[len("- name:"):].strip().startswith(step_name_prefix))
    j = next(k for k in range(i + 1, len(lines)) if lines[k].strip() == "run: |")
    key_indent = len(lines[j]) - len(lines[j].lstrip())
    body = []
    k = j + 1
    while k < len(lines) and (lines[k].strip() == "" or (len(lines[k]) - len(lines[k].lstrip())) > key_indent):
        body.append(lines[k])
        k += 1
    while body and body[-1].strip() == "":
        body.pop()
    ind = min(len(b) - len(b.lstrip()) for b in body if b.strip())
    script = "\n".join(b[ind:] if b.strip() else "" for b in body) + "\n"
    return script, j + 2, j + 1 + len(body)


def make_python_shim(d: Path) -> Path:
    """`python3` on PATH -> the venv interpreter (stands in for actions/setup-python 3.12 + hash-pinned jsonschema)."""
    d.mkdir(parents=True, exist_ok=True)
    s = d / "python3"
    s.write_text(f"#!/bin/sh\nexec {PY} \"$@\"\n")
    s.chmod(0o755)
    return d


def run_step(script: str, cwd: Path, env_extra: dict, shim: Path, name: str, logdir: Path) -> tuple[int, str]:
    """Run an extracted workflow `run:` block the way the Actions runner does (bash --noprofile --norc -eo pipefail)."""
    logdir.mkdir(parents=True, exist_ok=True)
    sp = logdir / f"{name}.sh"
    sp.write_text(script)
    env = dict(os.environ)
    env["PATH"] = f"{shim}:{env['PATH']}"
    env.update(env_extra)
    p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(sp)], cwd=str(cwd), env=env,
                       capture_output=True, timeout=7200)
    out = (p.stdout + p.stderr).decode(errors="replace")
    (logdir / f"{name}.log").write_text(out)
    return p.returncode, out


# ----------------------------------------------------------------------------------------------------------------------
# Local GitHub-Actions simulation: bare "origin" with a `main` branch, SSH-signed tags, verbatim workflow `run:` blocks.
# ----------------------------------------------------------------------------------------------------------------------
def wf_origin(work: Path, clone: Path, name: str, kdir: Path, main_signers_text: str | None,
              release_key: str = "release") -> dict:
    """origin/main = audited commit + one simulation commit: ALLOWED_SIGNERS := a local test release key (we do not hold the
    maintainer key) and conformance/implementer-signers := main_signers_text (the reviewed implementer keys)."""
    base = work / "h" / "wf" / name
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    origin = base / "origin.git"
    run(["git", "init", "--bare", "--quiet", str(origin)])
    run(["git", "-C", str(clone), "push", "--quiet", f"file://{origin}", f"{AUDITED_COMMIT}:refs/heads/main"])
    dev = base / "dev"
    run(["git", "clone", "--quiet", f"file://{origin}", str(dev)])
    git(dev, "checkout", "--quiet", "main")
    (dev / "ALLOWED_SIGNERS").write_text(f'release-dryrun@seallink.invalid namespaces="git" {pub(kdir, release_key)}\n')
    if main_signers_text is not None:
        (dev / "conformance" / "implementer-signers").write_text(main_signers_text)
    git(dev, "add", "-A")
    git(dev, "commit", "--quiet", "-m", "dry-run main: test release signer + reviewed implementer-signers")
    git(dev, "push", "--quiet", "origin", "main")
    return {"base": base, "origin": origin, "dev": dev, "kdir": kdir, "release_key": release_key}


def wf_tag(wf: dict, tag: str, mutate) -> str:
    """Create a release commit on top of origin/main with mutate(dev_dir), SSH-sign tag `tag`, push it. Returns commit sha."""
    dev = wf["dev"]
    git(dev, "checkout", "--quiet", "-B", f"rel-{tag}", "origin/main")
    mutate(dev)
    git(dev, "add", "-A")
    git(dev, "commit", "--quiet", "--allow-empty", "-m", f"dry-run release commit for {tag}")
    run(["git", "-C", str(dev), "-c", "gpg.format=ssh", "-c", f"user.signingkey={wf['kdir'] / wf['release_key']}",
         "-c", "user.name=rc1 dry-run", "-c", "user.email=release-dryrun@seallink.invalid",
         "tag", "-s", "-m", f"dry-run {tag}", tag])
    git(dev, "push", "--quiet", "origin", f"refs/tags/{tag}")
    return git(dev, "rev-parse", "HEAD")


def wf_runner(wf: dict, tag: str, name: str) -> Path:
    """actions/checkout analog (fetch-depth: 0, persist-credentials: false) at the tag commit."""
    r = wf["base"] / f"runner-{name}"
    if r.exists():
        shutil.rmtree(r)
    run(["git", "clone", "--quiet", f"file://{wf['origin']}", str(r)])
    git(r, "checkout", "--quiet", "--detach", f"refs/tags/{tag}")
    return r


RELEASE_STEPS = {
    "verify_tag": "Verify release tag signature against main ALLOWED_SIGNERS",
    "speclint": "Run specification consistency, schema, vector linter",
    "gate": "Enforce unified non-draft RC/Final Go + Rust independent conformance gate",
}
DEPLOY_STEPS = {
    "stage": "Stage trusted publisher/linter/RC1-gate scripts",
    "resolve": "Resolve and cryptographically verify immutable release tag",
    "gate": "Validate tagged specification using origin/main speclint",
}


def read_output(path: Path) -> dict:
    out = {}
    if path.exists():
        for ln in path.read_text().splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                out[k] = v
    return out


def wf_cleanup(wf: dict) -> None:
    """Free the shared tmpfs: drop origin/dev/runner checkouts of a workflow scenario, keep its step logs."""
    for p in list(wf["base"].iterdir()):
        if p.name in ("logs",) or p.name.startswith("RUNNER_TEMP"):
            continue
        shutil.rmtree(p, ignore_errors=True)
