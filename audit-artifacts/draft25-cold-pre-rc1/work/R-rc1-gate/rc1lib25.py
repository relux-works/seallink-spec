#!/usr/bin/env python3
"""Shared helpers for the slice-R rc1-gate dry-run harness and PoCs (SealLink v1.0.0-draft.25 cold pre-rc1 audit).

Ported from the draft.24 slice-R helpers (rc1lib24.py, itself ported from rc1lib23.py). Everything mutable lives in throw-away copies under WORK
(default /tmp/claude-1001/s/813929563205/scratchpad/R/rc1gate, override with $RC1GATE_WORK). The audited checkout
(argv/$SEALLINK_CHECKOUT, default /home/agent/seallink-spec-d25-cold-1fd89b-r) is only read: it is cloned with
`git clone --no-hardlinks <repo>`; "origin" is simulated with local bare repositories.
Only synthetic ssh-keygen keys generated under WORK are used; ALLOWED_SIGNERS of simulated origin/main is replaced
by a synthetic release key.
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

AUDITED_COMMIT = "93eb5971579f5acc0088fda1f06384f96fe53363"
AUDITED_TREE = "a974ab2ebef14acd141e7d84697e9a1edb97a81c"
CANON_SHA = "03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9"
CANON_ROWS = 3845
NS = "seallink-rc-attestation-v1"
BASE_TAG = "v1.0.0-draft.25"
HERE = Path(__file__).resolve().parent
REPO = Path(os.environ.get("SEALLINK_CHECKOUT", "/home/agent/seallink-spec-d25-cold-1fd89b-r"))
SRC_URL = str(REPO)
DEFAULT_WORK = Path(os.environ.get("RC1GATE_WORK", "/tmp/claude-1001/s/813929563205/scratchpad/R/rc1gate"))
PY = sys.executable
CANON_FILE = Path(os.environ.get("RC1GATE_CANON", "/tmp/claude-1001/s/813929563205/scratchpad/vo.ndjson"))
OBS_REL = "conformance/traces-regtest/observed-traces.json"
SUMS_REL = "conformance/traces-regtest/SHA256SUMS"
GUIDE_REL = "guides/GUIDE-01-custody-and-signers.md"
TOOL_VERSION_FILES = ("tools/gen_vectors.py", "tools/build_security_suite.py", "tools/build_refusal_matrix.py")
ARTIFACT_PY = ("conformance/traces-regtest/run_traces_regtest.py", "tools/seallink_ref.py", "tools/seallink_verifier.py",
               "tools/nc_rpc_adapter.py")

# Label regexes used ONLY to locate label positions for the relabel helper (exact draft.24 file layout, same as draft.23).
# An independent line-diff check (`label_only_diff`) proves that nothing else changed.
LBL_MD = re.compile(r"^(- \*\*Version:\*\* `)([^`\n]+)(`)$", re.M)
LBL_RUN = re.compile(r"\A(# SealLink Conformance Vector Runner Contract \(`)([^`\n]+)(`\))$", re.M)
LBL_REG = re.compile(r'^(\s*"version": ")([^"\n]+)("(?:,)?)$', re.M)
LBL_SID = re.compile(r'^(\s*"\$id": "https://seallink\.org/releases/)([^"/\n]+)(/[^"\n]+"(?:,)?)$', re.M)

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


GITC = ["-c", "user.name=rc1 dry-run", "-c", "user.email=dryrun@seallink.invalid", "-c", "commit.gpgsign=false",
        "-c", "tag.gpgsign=false", "-c", "advice.detachedHead=false", "-c", "init.defaultBranch=main"]


def git(repo: Path, *args, check=True, inp=None, env=None) -> str:
    return run(["git", "-C", str(repo), *GITC, *args], check=check, inp=inp, env=env).stdout.decode(errors="replace").strip()


def ensure_clone(work: Path, fresh: bool = False) -> Path:
    """Fresh `git clone file://<audited repo>` detached at the audited commit (brief requirement)."""
    work.mkdir(parents=True, exist_ok=True)
    clone = work / "clone"
    if fresh and clone.exists():
        shutil.rmtree(clone)
    if not (clone / ".git").exists():
        run(["git", "clone", "--quiet", "--no-hardlinks", SRC_URL, str(clone)])
    git(clone, "checkout", "--quiet", "--detach", AUDITED_COMMIT)
    git(clone, "reset", "--quiet", "--hard", AUDITED_COMMIT)
    git(clone, "clean", "-fdxq")
    assert git(clone, "rev-parse", "HEAD") == AUDITED_COMMIT
    assert git(clone, "rev-parse", "HEAD^{tree}") == AUDITED_TREE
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


# ------------------------------------------------------------------------------------------------ relabelling
def relabel(root: Path, old_tag: str, new_tag: str, rels: list[str], guide: bool = True) -> dict[str, int]:
    """Rewrite ONLY the release-label fields of the 41 normative files (+ GUIDE-01's informative Version line, which
    speclint's stale-version lint checks)."""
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
        if "-" in ob and re.search(rf"(?<![0-9A-Za-z.]){re.escape(ob)}(?![0-9A-Za-z.])", t):   # unique pre-release labels only
            raise RuntimeError(f"old label {ob!r} still present in {rel} after relabel")
        p.write_text(t, encoding="utf-8")
    if guide:
        gp = root / GUIDE_REL
        t = gp.read_text(encoding="utf-8")
        t2 = LBL_MD.sub(lambda m: m.group(1) + nb + m.group(3) if m.group(2) == ob else m.group(0), t)
        if t2 != t:
            gp.write_text(t2, encoding="utf-8")
            cnt["guide_version"] += 1
    return cnt


def relabel_release_extras(root: Path, old_tag: str, new_tag: str) -> dict[str, int]:
    """What a real rc release commit also bumps: the single top-level "version" of each of the 9 vector suites (as
    gen_vectors.py would regenerate them with VERSION bumped; VERSION is used for nothing else) and the VERSION
    constants of gen_vectors.py / build_security_suite.py / build_refusal_matrix.py."""
    ob, nb = bare(old_tag), bare(new_tag)
    cnt = {"vector_version": 0, "tool_version": 0}
    for vp in sorted((root / "vectors").glob("*.json")):
        b = vp.read_bytes()
        old = f'"version": "{ob}"'.encode()
        assert b.count(old) == 1, (vp.name, b.count(old))
        vp.write_bytes(b.replace(old, f'"version": "{nb}"'.encode(), 1))
        cnt["vector_version"] += 1
    for rel in TOOL_VERSION_FILES:
        p = root / rel
        t = p.read_text(encoding="utf-8")
        old = f'VERSION = "{ob}"'
        assert t.count(old) == 1, (rel, t.count(old))
        p.write_text(t.replace(old, f'VERSION = "{nb}"', 1), encoding="utf-8")
        cnt["tool_version"] += 1
    return cnt


def artifact_targets(root: Path) -> list[str]:
    """Same list as run_traces_regtest._artifact_targets (6 fixed + 15 schemas = 21)."""
    fixed = ["conformance/traces-regtest/run_traces_regtest.py", "registry/opreturn-actions.json", "tools/seallink_ref.py",
             "tools/seallink_verifier.py", "tools/nc_rpc_adapter.py", "conformance/schemas/chainview.schema.json"]
    return fixed + sorted(p.relative_to(root).as_posix() for p in (root / "schemas").glob("*.schema.json"))


def emulate_regtest_record(root: Path, tag: str, G) -> dict:
    """Emulate the provenance header a fresh live nc28.0 regtest run writes at release `tag`
    (run_traces_regtest.main: spec_version, artifact_sha256, artifact_content_sha256; json indent=2 sort_keys + LF),
    keeping every recorded verdict byte-identical, and refresh SHA256SUMS. This is what a real RC needs, because
    --self-check only accepts spec_version == current spec or (final, '<final>-rcN')."""
    op = root / OBS_REL
    doc = json.loads(op.read_text(encoding="utf-8"))
    assert (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode() == op.read_bytes(), "observed-traces round-trip"
    doc["spec_version"] = bare(tag)
    art, cart = {}, {}
    for rel in artifact_targets(root):
        raw = (root / rel).read_bytes()
        art[rel] = sha(raw)
        cart[rel] = sha(raw) if rel.endswith(".py") else sha(G.normalize_normative_file(rel, raw, tag))
    doc["artifact_sha256"] = art
    doc["artifact_content_sha256"] = cart
    op.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sp = root / SUMS_REL
    lines = []
    for ln in sp.read_text(encoding="utf-8").splitlines():
        h, f = ln.split()
        if f == "observed-traces.json":
            h = sha(op.read_bytes())
        lines.append(f"{h}  {f}")
    sp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"spec_version": doc["spec_version"], "artifacts": len(art)}


def label_line(rel: str, line: str) -> bool:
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


# ------------------------------------------------------------------------------------------------ keys / signing
def gen_keys(kdir: Path, names, ktype: str = "ed25519") -> None:
    kdir.mkdir(parents=True, exist_ok=True)
    for n in names:
        if not (kdir / n).exists():
            extra = ["-b", "3072"] if ktype == "rsa" else []
            run(["ssh-keygen", "-q", "-t", ktype, *extra, "-N", "", "-C", f"{n}-dryrun-synthetic", "-f", str(kdir / n)])


def pub(kdir: Path, name: str) -> str:
    t, b, *_ = (kdir / f"{name}.pub").read_text().split()
    return f"{t} {b}"


def sign(kdir: Path, key: str, data: bytes, ns: str = NS) -> str:
    with tempfile.TemporaryDirectory(prefix="rc1sig-") as td:
        msg = Path(td) / "payload"
        msg.write_bytes(data)
        run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(kdir / key), "-n", ns, str(msg)])
        return (Path(td) / "payload.sig").read_text()


def signer_line(principals: str, kdir: Path, key: str, opts: str | None = f'namespaces="{NS}"') -> str:
    return f"{principals} {opts + ' ' if opts else ''}{pub(kdir, key)}"


def honest_signers(kdir: Path) -> str:
    return "\n".join([signer_line(IMPL["go"]["principal"], kdir, "go"), signer_line(IMPL["rust"]["principal"], kdir, "rust")]) + "\n"


# ------------------------------------------------------------------------------------------------ digests / manifest
def digests(G, root: Path, tag: str) -> dict[str, Any]:
    vt, suites = G.compute_vectors_digests(root)
    return {
        "normative_tree_sha256": G.compute_normative_tree_sha256(root),
        "normative_content_sha256": G.compute_normative_content_sha256(root, tag),
        "vectors_tree_sha256": vt,
        "vector_suite_sha256": suites,
        "live_traces_sha256": sha((root / OBS_REL).read_bytes()),
    }


def conformance_lists(conformance_md: str) -> tuple[list[str], list[str]]:
    """Parse the 41-file and 11-file lists from CONFORMANCE.md §4.1 items 1 and 2 (the TEXT, not the tool)."""
    sec = conformance_md[conformance_md.index("#### Exact Tree-Digest Framing"):]
    i1 = sec.index("1. **Exact Pinned 41-File Normative Corpus")
    i2 = sec.index("2. **Exact Pinned 11-File Vector Corpus")
    i3 = sec.index("3. **Tree-Digest Framing")
    first_line = sec[i1:i2].split("\n")[1]  # the line with the comma separated list
    l41 = re.findall(r"`([^`]+)`", first_line)
    l9 = re.findall(r"`([^`]+)`", sec[i2:i3].split("\n")[1])
    return l41, l9


def indep_digests(root: Path, l41: list[str], l9: list[str]) -> dict[str, Any]:
    """Independent re-implementation of CONFORMANCE.md §4.1 item 3 framing from the TEXT lists (no tool code)."""
    tree = sha("".join(f"{r}:{sha((root / r).read_bytes())}\n" for r in sorted(l41)).encode("utf-8"))
    suites = {r.split("/", 1)[1]: sha((root / r).read_bytes()) for r in sorted(l9)}
    vt = sha("".join(f"{r}:{sha((root / r).read_bytes())}\n" for r in sorted(l9)).encode("utf-8"))
    return {"normative_files": len(l41), "normative_tree_sha256": tree, "vectors_tree_sha256": vt,
            "vector_suite_sha256": suites, "live_traces_sha256": sha((root / OBS_REL).read_bytes())}


def text_literal_normalize(rel: str, raw: bytes, tag: str, runners_mode: str = "keep-backticks") -> bytes:
    """CONFORMANCE.md §4.1 item 4 (draft.24 wording) implemented LITERALLY from the text, independent of the tool:
    exact substring replacement with count == 1 per rule, JSON validity re-checked after substitution.
    runners_mode: 'keep-backticks' = draft.24 text: '(`v<bare>`)' -> '(`<RELEASE_TAG>`)';
                  'literal-d23'    = draft.23 text: '(v<bare>)' -> '(<RELEASE_TAG>)' (kept for the regression check)."""
    b = tag[1:]
    t = raw.decode("utf-8")

    def rep1(text: str, old: str, new: str, what: str) -> str:
        n = text.count(old)
        if n != 1:
            raise RuntimeError(f"{rel}: {what}: count={n} (text requires count == 1)")
        return text.replace(old, new, 1)
    if rel.endswith(".md"):
        t = rep1(t, f"- **Version:** `{b}`", "- **Version:** `<RELEASE_VERSION>`", "Version line")
        if rel == "vectors/RUNNERS.md":
            first, nl, rest = t.partition("\n")
            if runners_mode == "literal-d23":
                first = rep1(first, f"(v{b})", "(<RELEASE_TAG>)", "line-1 heading tag (v<bare>)")
            else:
                first = rep1(first, f"(`v{b}`)", "(`<RELEASE_TAG>`)", "line-1 heading tag (`v<bare>`)")
            t = first + nl + rest
        return t.encode("utf-8")
    if rel.startswith("registry/"):
        t = rep1(t, f'"version": "{b}"', '"version": "<RELEASE_VERSION>"', "registry version")
        json.loads(t)
        return t.encode("utf-8")
    if rel.startswith("schemas/"):
        t = rep1(t, f"https://seallink.org/releases/v{b}/{rel}", f"https://seallink.org/releases/<RELEASE_TAG>/{rel}", "root $id URL segment")
        json.loads(t)
        return t.encode("utf-8")
    if rel.startswith("conformance/schemas/"):
        t = rep1(t, f"https://seallink.org/releases/v{b}/{rel}", f"https://seallink.org/releases/<RELEASE_TAG>/{rel}", "root $id URL segment")
        t = t.replace(f'"https://seallink.org/releases/v{b}/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        json.loads(t)
        return t.encode("utf-8")
    raise RuntimeError(rel)


def payload(tag: str, lang: str, repo_commit: str, toolchain: str, total: int, nd_sha: str, dig: dict,
            extra: dict | None = None, drop: tuple = ()) -> bytes:
    obj = {
        "canonical_ndjson_sha256": nd_sha, "language": lang, "live_traces_sha256": dig["live_traces_sha256"],
        "normative_content_sha256": dig["normative_content_sha256"], "normative_tree_sha256": dig["normative_tree_sha256"],
        "repo_commit": repo_commit, "status": "pass", "tag": tag, "toolchain": toolchain, "total_cases": total,
        "vectors_tree_sha256": dig["vectors_tree_sha256"],
    }
    if extra:
        obj.update(extra)
    for k in drop:
        obj.pop(k, None)
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def build_manifest(kdir: Path, tag: str, dig: dict, nd_sha: str, nd_total: int, sign_keys: dict | None = None,
                   principals: dict | None = None, impl_over: dict | None = None, ns: str = NS, signer=None) -> dict:
    """signer: optional callable(lang, payload_bytes) -> armored signature (overrides ssh-keygen signing)."""
    sign_keys = sign_keys or {"go": IMPL["go"]["key"], "rust": IMPL["rust"]["key"]}
    principals = principals or {"go": IMPL["go"]["principal"], "rust": IMPL["rust"]["principal"]}
    impl_over = impl_over or {}
    impls = []
    for lang in ("go", "rust"):
        m = dict(IMPL[lang])
        m.update(impl_over.get(lang, {}))
        p = payload(tag, lang, m["repo_commit"], m["toolchain"], nd_total, nd_sha, dig)
        sig = signer(lang, p) if signer else sign(kdir, sign_keys[lang], p, ns=ns)
        impls.append({"language": lang, "status": "pass", "repo_commit": m["repo_commit"], "toolchain": m["toolchain"],
                      "total_cases": nd_total, "canonical_ndjson_sha256": nd_sha, "attestation_principal": principals[lang],
                      "attestation_sig": sig})
    return {"tag": tag, "normative_tree_sha256": dig["normative_tree_sha256"],
            "normative_content_sha256": dig["normative_content_sha256"], "vectors_tree_sha256": dig["vectors_tree_sha256"],
            "vector_suite_sha256": dig["vector_suite_sha256"], "live_traces_sha256": dig["live_traces_sha256"],
            "implementations": impls}


def schema_errors(root: Path, doc: Any) -> list[str]:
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
        out.write_bytes(CANON_FILE.read_bytes())
    b = out.read_bytes()
    assert sha(b) == CANON_SHA and len(b.splitlines()) == CANON_ROWS, "canonical NDJSON mismatch"
    return out


def stage_runner(work: Path, src_tree: Path, name: str, rel_signers_text: str | None = None) -> Path:
    """RUNNER_TEMP analog for direct CLI runs: verify_rc1_gate.py from the audited commit + ALLOWED_SIGNERS
    (synthetic release key unless rel_signers_text is None -> the audited real ALLOWED_SIGNERS public key file)."""
    rt = work / "h" / "rt" / name
    rt.mkdir(parents=True, exist_ok=True)
    (rt / "verify_rc1_gate.py").write_bytes(run(["git", "-C", str(src_tree), "show", f"{AUDITED_COMMIT}:tools/verify_rc1_gate.py"]).stdout)
    if rel_signers_text is None:
        (rt / "ALLOWED_SIGNERS").write_bytes(run(["git", "-C", str(src_tree), "show", f"{AUDITED_COMMIT}:ALLOWED_SIGNERS"]).stdout)
    else:
        (rt / "ALLOWED_SIGNERS").write_text(rel_signers_text)
    return rt


def gate_cli(rt: Path, tree: Path, tag: str, ndjson: Path | None, *, manifest: Any = "keep", imp_signers: Any = None,
             rel_signers: Path | None = None, extra=(), py: str | None = None, pyflags=("-I",), skip_if_draft: bool = False,
             pass_imp_flag: bool = True, require_explicit: bool = True, timeout: int = 900) -> tuple[int, str]:
    """Run the REAL gate CLI exactly like release.yml:133-140 (cwd = tagged tree, --root .).
    manifest: dict/list -> JSON; bytes/str -> raw; None -> removed; "keep" -> untouched.
    imp_signers: str/bytes -> written to <rt>/implementer-signers; None -> removed; False -> left as is."""
    mp = tree / "conformance" / "independent-verification.json"
    if isinstance(manifest, str) and manifest == "keep":
        pass
    elif manifest is None:
        if mp.exists() or mp.is_symlink():
            mp.unlink()
    elif isinstance(manifest, (dict, list)):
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
    elif isinstance(imp_signers, (str, bytes)):
        if isp.is_symlink():
            isp.unlink()
        isp.write_bytes(imp_signers if isinstance(imp_signers, bytes) else imp_signers.encode("utf-8"))
    cmd = [py or PY, *pyflags, str(rt / "verify_rc1_gate.py")]
    if skip_if_draft:
        cmd.append("--skip-if-draft")
    cmd += ["--tag", tag]
    if ndjson is not None:
        cmd += ["--ndjson", str(ndjson)]
    cmd += ["--root", "."]
    if pass_imp_flag:
        cmd += ["--implementer-signers", str(isp)]
    cmd += ["--release-signers", str(rel_signers or (rt / "ALLOWED_SIGNERS"))]
    if require_explicit and pass_imp_flag:
        cmd.append("--require-explicit-signers")
    cmd += list(extra)
    p = run(cmd, cwd=tree, check=False, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()


def self_check(tree: Path, py: str | None = None) -> tuple[int, str]:
    p = run([py or PY, "-I", "conformance/traces-regtest/run_traces_regtest.py", "--self-check"], cwd=tree, check=False, timeout=900)
    return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()


def last_line(s: str) -> str:
    lines = [ln for ln in s.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def tree_id(tree: Path) -> str:
    dirty = git(tree, "status", "--porcelain", "--untracked-files=no")
    return git(tree, "rev-parse", "HEAD^{tree}") + ("-dirty-" + sha(dirty.encode())[:12] if dirty else "")


# ------------------------------------------------------------------------------------------------ workflow simulation
def extract_run_block(yml: Path, step_name_prefix: str) -> tuple[str, int, int]:
    """(script, first_line, last_line) of the `run: |` block of the step whose `- name:` starts with prefix."""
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


SHELL_ARGV = ["bash", "--noprofile", "--norc", "-e"]


def run_step(script: str, cwd: Path, env_extra: dict, shim: Path, name: str, logdir: Path, timeout: int = 7200) -> tuple[int, str]:
    """Run an extracted `run:` block like the Actions runner. No `shell:` key is set in the workflows, so GitHub runs
    `bash -e {0}` (NO pipefail; docs: "unspecified ... bash -e {0}"); SHELL_ARGV can be overridden for the pipefail variant."""
    logdir.mkdir(parents=True, exist_ok=True)
    sp = logdir / f"{name}.sh"
    sp.write_text(script)
    env = dict(os.environ)
    env["PATH"] = f"{shim}:{env['PATH']}"
    env.update(env_extra)
    p = subprocess.run([*SHELL_ARGV, str(sp)], cwd=str(cwd), env=env,
                       capture_output=True, timeout=timeout)
    out = (p.stdout + p.stderr).decode(errors="replace")
    (logdir / f"{name}.log").write_text(out)
    return p.returncode, out


def read_output(path: Path) -> dict:
    out = {}
    if path.exists():
        for ln in path.read_text().splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                out[k] = v
    return out


RELEASE_STEPS = {
    "stage": "Stage trusted gate/linter scripts, signers, and hash-pinned deps strictly from refs/heads/main",
    "verify": "Verify release tag signature, refs/heads/main ancestry, and Tag<->Schema equality",
    "gate": "Emit canonical Python NDJSON and enforce RC1/Final gate strictly via refs/heads/main tools",
}
DEPLOY_STEPS = {
    "stage": "Stage trusted publisher/linter/RC1-gate scripts, signers, and hash-pinned deps strictly from refs/heads/main",
    "resolve": "Resolve and cryptographically verify immutable release tag",
    "gate": "Validate tagged specification using refs/heads/main speclint",
}


class WF:
    """Local GitHub simulation: bare `origin` whose `main` = audited commit + one commit replacing ALLOWED_SIGNERS by a
    synthetic release key and adding conformance/implementer-signers. Release commits are pushed to main (D23-FIX-18
    requires tag commits to be ancestors of origin/main) and tagged with SSH-signed annotated tags."""

    def __init__(self, work: Path, clone: Path, name: str, kdir: Path, signers_text: str | None, release_key: str = "release"):
        self.base = work / "h" / "wf" / name
        if self.base.exists():
            shutil.rmtree(self.base)
        self.base.mkdir(parents=True)
        self.kdir, self.release_key = kdir, release_key
        self.origin = self.base / "origin.git"
        run(["git", "init", "--bare", "--quiet", str(self.origin)])
        run(["git", "-C", str(clone), "push", "--quiet", f"file://{self.origin}", f"{AUDITED_COMMIT}:refs/heads/main"])
        self.dev = self.base / "dev"
        run(["git", "clone", "--quiet", f"file://{self.origin}", str(self.dev)])
        git(self.dev, "checkout", "--quiet", "main")
        (self.dev / "ALLOWED_SIGNERS").write_text(f'release-dryrun@seallink.invalid namespaces="git" {pub(kdir, release_key)}\n')
        if signers_text is not None:
            (self.dev / "conformance" / "implementer-signers").write_text(signers_text)
        git(self.dev, "add", "-A")
        git(self.dev, "commit", "--quiet", "-m", "dry-run main: synthetic release signer + reviewed implementer-signers")
        git(self.dev, "push", "--quiet", "origin", "main")
        self.logs = self.base / "logs"

    def commit(self, msg: str, mutate=None, branch: str = "main", push: bool = True, base: str | None = None) -> str:
        git(self.dev, "checkout", "--quiet", "-B", branch, base or "refs/remotes/origin/main")
        if mutate:
            mutate(self.dev)
        git(self.dev, "add", "-A")
        git(self.dev, "commit", "--quiet", "--allow-empty", "-m", msg)
        if push:
            git(self.dev, "push", "--quiet", "--force", "origin", f"{branch}:refs/heads/{branch}")
        git(self.dev, "fetch", "--quiet", "origin")
        return git(self.dev, "rev-parse", "HEAD")

    def tag(self, tag: str, commit: str, key: str | None = None, embedded: str | None = None) -> None:
        k = self.kdir / (key or self.release_key)
        if embedded and embedded != tag:
            # tag-name replay: a validly signed tag object whose embedded name differs from the ref name
            obj = self._signed_tag_object(embedded, commit, k)
            git(self.dev, "update-ref", f"refs/tags/{tag}", obj)
        else:
            run(["git", "-C", str(self.dev), *GITC, "-c", "gpg.format=ssh", "-c", f"user.signingkey={k}",
                 "tag", "-f", "-s", "-m", f"dry-run {tag}", tag, commit])
        git(self.dev, "push", "--quiet", "--force", "origin", f"refs/tags/{tag}")

    def _signed_tag_object(self, name: str, commit: str, k: Path) -> str:
        tmp = f"tmp-replay-{name}"
        run(["git", "-C", str(self.dev), *GITC, "-c", "gpg.format=ssh", "-c", f"user.signingkey={k}",
             "tag", "-f", "-s", "-m", f"dry-run {name}", name, commit])
        obj = git(self.dev, "rev-parse", f"refs/tags/{name}")
        git(self.dev, "tag", "-d", name)
        _ = tmp
        return obj

    def runner(self, ref: str, name: str) -> Path:
        """actions/checkout@v4 analog for fetch-depth: 0 / persist-credentials: false: `git init`, `git remote add origin`,
        `git fetch --prune --no-recurse-submodules origin +refs/heads/*:refs/remotes/origin/* +refs/tags/*:refs/tags/*`
        (getRefSpecForAllHistory), then a forced checkout of `ref` (detached for tags/commits)."""
        r = self.base / f"runner-{name}"
        if r.exists():
            shutil.rmtree(r)
        r.mkdir(parents=True)
        git(r, "init", "-q")
        # speed-up only: borrow origin's object store via alternates (ref resolution / refspecs unchanged)
        (r / ".git" / "objects" / "info" / "alternates").write_text(str(self.origin / "objects") + "\n")
        git(r, "remote", "add", "origin", f"file://{self.origin}")
        git(r, "fetch", "--quiet", "--prune", "--no-recurse-submodules", "origin", "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*")
        if ref == "origin/main":
            git(r, "checkout", "--quiet", "--force", "-B", "main", "refs/remotes/origin/main")
        else:
            git(r, "checkout", "--quiet", "--force", "--detach", ref)
        return r

    def cleanup(self) -> None:
        for p in list(self.base.iterdir()):
            if p.name == "logs" or p.name.startswith("RUNNER_TEMP"):
                continue
            shutil.rmtree(p, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ release trees
def shared_clone(fresh: bool = False) -> Path:
    """The one fresh `git clone file://<audited repo>` used by the harness and every PoC (read-only for them)."""
    return ensure_clone(DEFAULT_WORK, fresh=fresh)


def make_tree(work: Path, src: Path, name: str, src_commit: str, old_tag: str, new_tag: str, G, *, extras: bool,
              regtest: bool, commit: bool = True) -> tuple[Path, dict]:
    """git clone --local <src> at <src_commit>, relabel old_tag -> new_tag (41 files + GUIDE-01); if extras: also the
    vectors' "version" and tool VERSION constants (an rc release commit); if regtest: emulate the fresh regtest record
    for new_tag. Commits the result (so `git ls-files -s` modes are those of a real release commit)."""
    d = work / "h" / "trees" / name
    if d.exists():
        shutil.rmtree(d)
    d.parent.mkdir(parents=True, exist_ok=True)
    run(["git", "clone", "--quiet", "--local", "--no-checkout", str(src), str(d)])
    git(d, "checkout", "--quiet", "--detach", src_commit)
    info = {"relabel": {}, "extras": {}, "regtest": {}}
    if old_tag != new_tag:
        info["relabel"] = relabel(d, old_tag, new_tag, corpus_rels(G, d))
        if extras:
            info["extras"] = relabel_release_extras(d, old_tag, new_tag)
        if regtest:
            info["regtest"] = emulate_regtest_record(d, new_tag, G)
        if commit:
            git(d, "commit", "--quiet", "-am", f"dry-run release commit {old_tag} -> {new_tag}")
    return d, info


def release_pair(work: Path, G, *, rc_tag: str = "v1.0.0-rc1", final_tag: str = "v1.0.0") -> dict:
    """Synthetic qualified RC (label bump from draft.23 + rc release extras + emulated fresh regtest record) and the
    label-only final promotion of it (vectors/*.json, observed-traces.json, SHA256SUMS and tools byte-identical)."""
    clone = shared_clone()
    rc_root, rc_info = make_tree(work, clone, f"rc-{rc_tag}", AUDITED_COMMIT, BASE_TAG, rc_tag, G, extras=True, regtest=True)
    rc_commit = git(rc_root, "rev-parse", "HEAD")
    fin_root, fin_info = make_tree(work, rc_root, f"final-{final_tag}", rc_commit, rc_tag, final_tag, G, extras=False, regtest=False)
    return {"rc_root": rc_root, "rc_info": rc_info, "rc_commit": rc_commit, "final_root": fin_root, "final_info": fin_info,
            "rc_tag": rc_tag, "final_tag": final_tag}


def job_run_steps(yml_text: str, job: str) -> list[tuple[str, str | None]]:
    """[(step name, script or None)] for every step of `job`, parsed from the workflow TEXT (GitHub loads the workflow file
    once at run start; later `git checkout`s in the job do not change it). None = a `uses:` or single-line `run:` step."""
    lines = yml_text.split("\n")
    start = next(i for i, ln in enumerate(lines) if re.fullmatch(rf"  {re.escape(job)}:\s*", ln))
    end = next((i for i in range(start + 1, len(lines)) if re.fullmatch(r"  [A-Za-z_][\w-]*:\s*", lines[i])), len(lines))
    block = lines[start:end]
    idx = [i for i, ln in enumerate(block) if re.match(r"\s{6}- name:", ln)]
    out = []
    for k, i in enumerate(idx):
        seg = block[i:(idx[k + 1] if k + 1 < len(idx) else len(block))]
        name = seg[0].strip()[len("- name:"):].strip()
        j = next((n for n, ln in enumerate(seg) if ln.strip() == "run: |"), None)
        if j is None:
            out.append((name, None))
            continue
        key_indent = len(seg[j]) - len(seg[j].lstrip())
        body = []
        n = j + 1
        while n < len(seg) and (seg[n].strip() == "" or (len(seg[n]) - len(seg[n].lstrip())) > key_indent):
            body.append(seg[n])
            n += 1
        while body and body[-1].strip() == "":
            body.pop()
        ind = min(len(b) - len(b.lstrip()) for b in body if b.strip())
        out.append((name, "\n".join(b[ind:] if b.strip() else "" for b in body) + "\n"))
    return out
