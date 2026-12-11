#!/usr/bin/env python3
"""rc1_gate_dryrun27.py -- slice E (draft.27 cold pre-rc1 audit): independent synthetic
v1.0.0-rc1 -> v1.0.0 promotion dry-run of tools/verify_rc1_gate.py + workflow emulation + sweep.

Phases (run with an audit venv python and -I):
  setup   build throwaway repos under ENV/rc1-dryrun/run: local bare origin.git (never GitHub),
          dev clone of the tag history, synthetic test keys, base/rc1/final commits + SSH-signed tags
  e2e     emulate release.yml `rc1_gate` (verbatim run: blocks) for v1.0.0-rc1 and v1.0.0 WITHOUT
          shortcuts (live trusted-main speclint NDJSON), then cheap post-gate lint steps, then the
          deploy-site.yml `build` gate steps, then direct gate runs under py3.11
  sweep   scenario sweep (direct gate CLI with an injected precomputed NDJSON, and workflow
          emulation with NDJSON injection); results -> results/sweep_results.json

Nothing here pushes anywhere except the local bare repo RUN/origin.git.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import e_lib as E  # noqa: E402
import wf_extract as W  # noqa: E402

ENV = Path("/home/agent/seallink-spec-d27-cold-ced2a8-env")
DRY = ENV / "rc1-dryrun"
RUN = DRY / "run"
SRC_WT = Path("/home/agent/seallink-spec-d27-cold-ced2a8-e")
SRC_TAG = "v1.0.0-draft.27"
SRC_COMMIT = "bff37882bcfdc0c13a3f72920d9c4699480a575b"
PY = {"312": ENV / "v312/bin/python", "311": ENV / "v311/bin/python"}
PRE_ND = ENV / "out/full_py312.ndjson"
RESULTS = HERE / "results"
LOGS = HERE / "logs"

RC = "v1.0.0-rc1"
FINAL = "v1.0.0"
P_GO = "go@test.invalid"
P_RUST = "rust@test.invalid"
TOOLCHAIN = {"go": "go1.24.0 linux/amd64", "rust": "rustc 1.83.0 (90b35a623 2024-11-26)"}
REPO_COMMIT = {"go": hashlib.sha1(b"seallink-go-cleanroom").hexdigest(),
               "rust": hashlib.sha1(b"seallink-rust-cleanroom").hexdigest()}
IDENT = {
    "GIT_AUTHOR_NAME": "SealLink Dryrun", "GIT_AUTHOR_EMAIL": "dryrun@test.invalid",
    "GIT_COMMITTER_NAME": "SealLink Dryrun", "GIT_COMMITTER_EMAIL": "dryrun@test.invalid",
}


def base_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PYTHON", "SEALLINK"))}
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               TMPDIR=str(DRY / "tmp"), LC_ALL="C.UTF-8", LANG="C.UTF-8")
    env.update(IDENT)
    return env


def sh(cmd: list[str] | str, cwd: Path | None = None, *, check: bool = True, env: dict[str, str] | None = None,
       input: bytes | None = None, timeout: int = 3600) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env or base_env(), input=input,
                       capture_output=True, timeout=timeout, shell=isinstance(cmd, str))
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\nstdout={p.stdout.decode(errors='replace')[-2000:]}\n"
                           f"stderr={p.stderr.decode(errors='replace')[-4000:]}")
    return p


def git(cwd: Path, *args: str, check: bool = True, input: bytes | None = None) -> str:
    return sh(["git", *args], cwd, check=check, input=input).stdout.decode().strip()


# ---------------------------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------------------------
KEYS = RUN / "keys"
KEY_SPECS = {
    "release": ["-t", "ed25519"], "go": ["-t", "ed25519"], "rust": ["-t", "ed25519"],
    "go2": ["-t", "ed25519"], "rust2": ["-t", "ed25519"], "evil": ["-t", "ed25519"],
    "ec_go": ["-t", "ecdsa", "-b", "256"], "ec_rust": ["-t", "ecdsa", "-b", "256"],
    "ec384": ["-t", "ecdsa", "-b", "384"], "rsa": ["-t", "rsa", "-b", "2048"],
}


def ensure_keys() -> None:
    KEYS.mkdir(parents=True, exist_ok=True)
    for name, args in KEY_SPECS.items():
        kp = KEYS / name
        if not kp.exists():
            sh(["ssh-keygen", "-q", *args, "-N", "", "-C", f"{name}@dryrun", "-f", str(kp)])


def pub(name: str) -> str:
    """'<type> <b64>' of a generated key."""
    t, b = (KEYS / f"{name}.pub").read_text().split()[:2]
    return f"{t} {b}"


def priv(name: str) -> dict[str, Any]:
    return E.parse_openssh_private(KEYS / name)


def signers_text(lines: list[str], header: bool = True) -> str:
    hdr = "# SealLink clean-room implementer attestation signers (SYNTHETIC slice-E dry-run test keys)\n" if header else ""
    return hdr + "".join(ln + "\n" for ln in lines)


def default_impl_signers() -> str:
    return signers_text([f'{P_GO} namespaces="{E.NAMESPACE}" {pub("go")}',
                         f'{P_RUST} namespaces="{E.NAMESPACE}" {pub("rust")}'])


def default_allowed_signers() -> str:
    return ("# SYNTHETIC slice-E dry-run release signer (replaces the real ALLOWED_SIGNERS in the throwaway repo)\n"
            f'release@test.invalid namespaces="git" {pub("release")}\n')


# ---------------------------------------------------------------------------------------------
# tree edits (label / maturity / evidence)
# ---------------------------------------------------------------------------------------------
def rd(p: Path) -> str:
    return p.read_bytes().decode("utf-8")


def wr(p: Path, s: str) -> None:
    p.write_bytes(s.encode("utf-8"))


def relabel(wt: Path, old_tag: str, new_tag: str) -> None:
    ob, nb = old_tag[1:], new_tag[1:]
    for rel in E.NORMATIVE_41 + (E.GUIDE01,):
        p = wt / rel
        t = rd(p)
        if rel.endswith(".md"):
            ol = f"- **Version:** `{ob}`"
            assert t.count(ol) == 1, (rel, t.count(ol))
            t = t.replace(ol, f"- **Version:** `{nb}`", 1)
            if rel == "vectors/RUNNERS.md":
                first, rest = t.split("\n", 1)
                suf = f"(`{old_tag}`)"
                assert first.endswith(suf), first
                t = first[: -len(suf)] + f"(`{new_tag}`)" + "\n" + rest
        elif rel.startswith("registry/"):
            t, k = re.subn(r'^(\s*"version"\s*:\s*")' + re.escape(ob) + r'(")', lambda m: m.group(1) + nb + m.group(2),
                           t, count=1, flags=re.M)
            assert k == 1, rel
        else:
            t = t.replace(f"https://seallink.org/releases/{old_tag}/", f"https://seallink.org/releases/{new_tag}/")
        if rel.endswith(".md"):
            # prose may legitimately mention e.g. `v1.0.0-rc1` (CONFORMANCE.md §4 D26-FORK-7); only the label line moves
            assert t.count(f"- **Version:** `{ob}`") == 0, rel
        else:
            assert ob not in t, (rel, ob)
        wr(p, t)


MAT_RE = re.compile(r"^(- \*\*Evidence / Maturity:\*\* `)([^`\n]+)(`)", re.M)


def set_maturity(wt: Path, rel: str, token: str) -> str:
    p = wt / rel
    t = rd(p)
    m = MAT_RE.search(t)
    assert m, rel
    old = m.group(2)
    wr(p, t[: m.start(2)] + token + t[m.end(2):])
    return old


ARTIFACT_TARGETS = ["conformance/traces-regtest/run_traces_regtest.py", "registry/opreturn-actions.json",
                    "tools/seallink_ref.py", "tools/seallink_verifier.py", "tools/nc_rpc_adapter.py",
                    "conformance/schemas/chainview.schema.json"]


def refresh_observed_traces(wt: Path, tag: str) -> None:
    """SYNTHETIC stand-in for re-running the live nc28.0 regtest at an RC: bump spec_version and
    recompute artifact_sha256 / artifact_content_sha256 (same rules as run_traces_regtest.py) and SHA256SUMS."""
    obs_p = wt / "conformance/traces-regtest/observed-traces.json"
    doc = json.loads(rd(obs_p))
    targets = ARTIFACT_TARGETS + sorted(f"schemas/{p.name}" for p in (wt / "schemas").glob("*.schema.json"))
    art, cart = {}, {}
    for rel in targets:
        raw = (wt / rel).read_bytes()
        art[rel] = E.sha256_hex(raw)
        cart[rel] = E.sha256_hex(raw) if rel.endswith(".py") else E.sha256_hex(E.normalize(rel, raw, tag))
    doc["spec_version"] = tag[1:]
    doc["artifact_sha256"] = art
    doc["artifact_content_sha256"] = cart
    wr(obs_p, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    sums = wt / "conformance/traces-regtest/SHA256SUMS"
    lines = []
    for ln in rd(sums).splitlines():
        h, f = ln.split()
        if f == "observed-traces.json":
            h = E.sha256_hex(obs_p.read_bytes())
        lines.append(f"{h}  {f}")
    wr(sums, "\n".join(lines) + "\n")


def nd_info(nd: Path) -> tuple[str, int]:
    b = nd.read_bytes()
    return E.sha256_hex(b), len(b.splitlines())


@dataclass
class AttSpec:
    lang: str
    principal: str
    key: str = ""                 # ssh-keygen key name (KEYS/<key>)
    custom: Callable[[bytes], str] | None = None   # custom signer(payload)->armored sig
    payload_mut: Callable[[dict[str, Any]], bytes] | None = None   # build signed bytes from fields
    field_mut: Callable[[dict[str, Any]], None] | None = None      # mutate signed fields
    entry_mut: Callable[[dict[str, Any]], None] | None = None      # mutate manifest entry after signing


def build_manifest(wt: Path, tag: str, nd: Path, atts: list[AttSpec] | None = None, *,
                   lenient: bool = False, top_mut: Callable[[dict[str, Any]], None] | None = None,
                   digests_tag: str | None = None) -> dict[str, Any]:
    nd_sha, nd_total = nd_info(nd)
    d = E.compute_digests(wt, digests_tag or tag, lenient=lenient)
    atts = atts if atts is not None else [AttSpec("go", P_GO, "go"), AttSpec("rust", P_RUST, "rust")]
    impls = []
    for a in atts:
        lang_for_payload = a.lang if a.lang in ("go", "rust") else "go"
        fields = E.payload_fields(tag, lang_for_payload, d, repo_commit=REPO_COMMIT.get(a.lang, REPO_COMMIT["go"]),
                                  toolchain=TOOLCHAIN.get(a.lang, TOOLCHAIN["go"]), total_cases=nd_total,
                                  ndjson_sha=nd_sha)
        entry = {"language": a.lang, "status": "pass", "repo_commit": fields["repo_commit"],
                 "toolchain": fields["toolchain"], "total_cases": fields["total_cases"],
                 "canonical_ndjson_sha256": fields["canonical_ndjson_sha256"], "attestation_principal": a.principal}
        if a.field_mut:
            a.field_mut(fields)
        payload = a.payload_mut(fields) if a.payload_mut else E.canonical_payload(fields)
        if a.custom:
            sig = a.custom(payload)
        else:
            sig = E.ssh_keygen_sign(KEYS / a.key, payload, DRY / "tmp" / "sign")
        entry["attestation_sig"] = sig
        if a.entry_mut:
            a.entry_mut(entry)
        impls.append(entry)
    doc: dict[str, Any] = {"tag": tag, "normative_tree_sha256": d["normative_tree_sha256"],
                           "normative_content_sha256": d["normative_content_sha256"],
                           "vectors_tree_sha256": d["vectors_tree_sha256"],
                           "vector_suite_sha256": d["vector_suite_sha256"],
                           "live_traces_sha256": d["live_traces_sha256"], "implementations": impls}
    if top_mut:
        top_mut(doc)
    (wt / "conformance").mkdir(exist_ok=True)
    wr(wt / "conformance/independent-verification.json", json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return doc


# ---------------------------------------------------------------------------------------------
# repo construction
# ---------------------------------------------------------------------------------------------
DEV = RUN / "dev"
ORIGIN = RUN / "origin.git"
WT_BUILD = RUN / "wt-build"
WT_RC = RUN / "wt-rc"
TRUSTED = RUN / "trusted"
STATE = RUN / "state.json"


def load_state() -> dict[str, Any]:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(st: dict[str, Any]) -> None:
    STATE.write_text(json.dumps(st, indent=1, sort_keys=True) + "\n")


def checkout_clean(wt: Path, commit: str) -> None:
    git(wt, "checkout", "-q", "-f", "--detach", commit)
    git(wt, "clean", "-ffdxq")


def commit_all(wt: Path, msg: str, post: Callable[[Path], None] | None = None) -> str:
    git(wt, "add", "-A")
    if post:
        post(wt)
    git(wt, "commit", "-q", "--allow-empty", "-m", msg)
    return git(wt, "rev-parse", "HEAD")


def sign_tag(repo: Path, tag: str, commit: str, key: str = "release", msg: str | None = None, *,
             ref_name: str | None = None) -> str:
    """Create an annotated SSH-signed tag object; store it under refs/tags/<ref_name or tag>."""
    args = ["-c", "gpg.format=ssh", "-c", f"user.signingKey={KEYS / key}", "tag", "-s", "-f", "-m",
            msg or f"SealLink {tag} (synthetic slice-E dry-run)", tag, commit]
    git(repo, *args)
    if ref_name and ref_name != tag:
        obj = git(repo, "rev-parse", f"refs/tags/{tag}")
        git(repo, "update-ref", f"refs/tags/{ref_name}", obj)
        git(repo, "update-ref", "-d", f"refs/tags/{tag}")
    return git(repo, "rev-parse", f"refs/tags/{ref_name or tag}")


def make_release_commit(parent: str, from_tag: str, tag: str, *, nd: Path, flip_maturity: bool,
                        refresh_traces: bool, extra: Callable[[Path], None] | None = None,
                        marker: str = "") -> str:
    checkout_clean(WT_BUILD, parent)
    relabel(WT_BUILD, from_tag, tag)
    if flip_maturity:
        for rel in E.MATURITY_11:
            set_maturity(WT_BUILD, rel, "dual-impl")
    signers_p = WT_BUILD / "conformance/implementer-signers"
    if not signers_p.exists():
        wr(signers_p, default_impl_signers())
    if refresh_traces:
        refresh_observed_traces(WT_BUILD, tag)
    for f in ("README.md", "CHANGELOG.md"):
        p = WT_BUILD / f
        wr(p, f"<!-- synthetic slice-E dry-run marker: {tag}{marker} -->\n" + rd(p))
    if extra:
        extra(WT_BUILD)
    build_manifest(WT_BUILD, tag, nd)
    return commit_all(WT_BUILD, f"synthetic {tag} (slice-E dry-run{marker})")


def phase_setup(args: argparse.Namespace) -> None:
    if RUN.exists():
        assert str(RUN).startswith(str(DRY)), RUN
        shutil.rmtree(RUN)
    (DRY / "tmp").mkdir(parents=True, exist_ok=True)
    RUN.mkdir(parents=True)
    ensure_keys()
    nd = PRE_ND
    st: dict[str, Any] = {"nd_for_attestations": str(nd), "nd_sha": nd_info(nd)[0], "nd_total": nd_info(nd)[1]}
    sh(["git", "init", "-q", "--bare", "-b", "main", str(ORIGIN)])
    sh(["git", "init", "-q", "-b", "scratch", str(DEV)])
    git(DEV, "fetch", "-q", "--no-tags", str(SRC_WT), f"+refs/tags/{SRC_TAG}:refs/tags/{SRC_TAG}")
    assert git(DEV, "rev-parse", f"{SRC_TAG}^{{commit}}") == SRC_COMMIT
    git(DEV, "checkout", "-q", "-b", "main", SRC_COMMIT)
    git(DEV, "remote", "add", "origin", str(ORIGIN))
    git(DEV, "worktree", "add", "-q", "--detach", str(WT_BUILD), SRC_COMMIT)
    # base: replace ALLOWED_SIGNERS with the synthetic release signer (needed to sign tags locally)
    checkout_clean(WT_BUILD, SRC_COMMIT)
    wr(WT_BUILD / "ALLOWED_SIGNERS", default_allowed_signers())
    base = commit_all(WT_BUILD, "synthetic base: test release signer in ALLOWED_SIGNERS (slice-E dry-run)")
    st["base"] = base
    rc1 = make_release_commit(base, SRC_TAG, RC, nd=nd, flip_maturity=True, refresh_traces=True)
    st["rc1"] = rc1
    fin = make_release_commit(rc1, RC, FINAL, nd=nd, flip_maturity=False, refresh_traces=False)
    st["final"] = fin
    git(DEV, "update-ref", "refs/heads/main", fin)
    st["tag_rc1"] = sign_tag(DEV, RC, rc1)
    st["tag_final"] = sign_tag(DEV, FINAL, fin)
    git(DEV, "push", "-q", "origin", "refs/heads/main:refs/heads/main", f"refs/tags/{RC}", f"refs/tags/{FINAL}")
    git(DEV, "worktree", "add", "-q", "--detach", str(WT_RC), rc1)
    # stage the trusted gate exactly like the workflows: git show refs/seallink/trusted-main:tools/...
    (TRUSTED / "tools").mkdir(parents=True, exist_ok=True)
    for f in ("verify_rc1_gate.py", "speclint.py", "seallink_ref.py", "seallink_verifier.py",
              "build_refusal_matrix.py", "build_security_suite.py", "nc_rpc_adapter.py", "mutation_audit.py"):
        (TRUSTED / "tools" / f).write_bytes(sh(["git", "show", f"main:tools/{f}"], ORIGIN).stdout)
    (TRUSTED / "ALLOWED_SIGNERS").write_bytes(sh(["git", "show", "main:ALLOWED_SIGNERS"], ORIGIN).stdout)
    (TRUSTED / "implementer-signers").write_bytes(sh(["git", "show", "main:conformance/implementer-signers"], ORIGIN).stdout)
    st["trusted_gate_sha256"] = E.sha256_hex((TRUSTED / "tools/verify_rc1_gate.py").read_bytes())
    st["src_gate_sha256"] = E.sha256_hex((SRC_WT / "tools/verify_rc1_gate.py").read_bytes())
    for k in ("rc1", "final"):
        checkout_clean(WT_BUILD, st[k])
        st[f"{k}_manifest"] = json.loads(rd(WT_BUILD / "conformance/independent-verification.json"))
    save_state(st)
    print(json.dumps({k: v for k, v in st.items() if not k.endswith("_manifest")}, indent=1))


# ---------------------------------------------------------------------------------------------
# workflow emulation
# ---------------------------------------------------------------------------------------------
SHIM = RUN / "shim"


def ensure_shim(py: str = "312") -> Path:
    d = SHIM / py
    d.mkdir(parents=True, exist_ok=True)
    s = d / "python3"
    s.write_text(f'#!/bin/bash\nexec "{PY[py]}" "$@"\n')
    s.chmod(0o755)
    return d


def _eval_expr(val: str, ctx: dict[str, str]) -> str:
    def rep(m: re.Match) -> str:
        return ctx.get(m.group(1).strip(), "")
    return re.sub(r"\$\{\{\s*([^}]+?)\s*\}\}", rep, val)


INJECT_RE = re.compile(r'^SEALLINK_ROOT="\$PWD" python3 -I "\$\{RUNNER_TEMP\}/trusted/tools/speclint\.py"[^\n]*--emit-ndjson "([^"]+)"\s*$', re.M)
SHADOW_RE = re.compile(r"^\s*if git show-ref \| grep -q '\^\[\^ \]\* refs/tags/origin/'; then\n.*?\n\s*fi\n", re.M | re.S)


def emulate(wf: str, job: str, tag: str, *, label: str, ctx_extra: dict[str, str] | None = None,
            inject_nd: Path | None = None, strip_shadow: bool = False, origin: Path = ORIGIN,
            py: str = "312", event: str = "push", stop_after_gate: bool = True,
            ws_checkout: str | None = None, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
    """Emulate one workflow job: fresh full clone of the LOCAL bare origin (as actions/checkout with
    fetch-depth 0: all branches + all tags), then each `run:` block verbatim under bash -eo pipefail."""
    base = DRY / "wf" / label
    if base.exists():
        shutil.rmtree(base)
    ws = base / "ws"
    rt = base / "runner_temp"
    rt.mkdir(parents=True)
    sh(["git", "clone", "-q", "--no-checkout", str(origin), str(ws)])
    git(ws, "fetch", "-q", "origin", "+refs/tags/*:refs/tags/*")
    git(ws, "checkout", "-q", "--detach", ws_checkout or f"refs/tags/{tag}^{{commit}}")
    wf_path = ws / ".github/workflows" / wf  # workflow definition comes from the checked-out (tag) commit
    steps = W.extract_steps(wf_path, job)
    shim = ensure_shim(py)
    env = base_env()
    env.update(PATH=f"{shim}:/usr/local/bin:/usr/bin:/bin", HOME=str(base / "home"), RUNNER_TEMP=str(rt),
               GITHUB_WORKSPACE=str(ws), GITHUB_REF=f"refs/tags/{tag}", GITHUB_REF_NAME=tag,
               GITHUB_EVENT_NAME=event, GITHUB_SHA=git(ws, "rev-parse", "HEAD"), CI="true", GITHUB_ACTIONS="true")
    env.update(env_extra or {})
    (base / "home").mkdir()
    ctx = {"github.ref_name": env.get("GITHUB_REF_NAME", tag), "github.token": ""}
    ctx.update(ctx_extra or {})
    outputs: dict[str, dict[str, str]] = {}
    rec: dict[str, Any] = {"label": label, "workflow": wf, "job": job, "tag": tag, "steps": [], "injected_ndjson": bool(inject_nd),
                           "shadow_check_stripped": strip_shadow, "python": py}
    ok = True
    for st in steps:
        name = str(st["name"])
        entry: dict[str, Any] = {"name": name, "line": st["line"]}
        if st["run"] is None:
            entry["emulated"] = f"uses {st['uses']} (checkout=fresh local clone; setup-python=shim {PY[py]}; others skipped)"
            rec["steps"].append(entry)
            continue
        if name.startswith("Install hash-pinned"):
            entry["skipped"] = "dependencies pre-installed in the hash-pinned audit venv"
            rec["steps"].append(entry)
            continue
        if wf == "deploy-site.yml" and (name.startswith("Stage verbatim historical") or name.startswith("Build static site")):
            entry["skipped"] = "post-gate site build / network step (out of slice scope)"
            rec["steps"].append(entry)
            continue
        script = str(st["run"])
        if inject_nd is not None:
            script, n = INJECT_RE.subn(lambda m: f'cp "$DRYRUN_INJECT_NDJSON" "{m.group(1)}"', script)
            entry["inject_replacements"] = n
        if strip_shadow:
            script, n = SHADOW_RE.subn("", script)
            entry["shadow_checks_stripped"] = n
        sf = base / f"step{st['line']}.sh"
        sf.write_text(script)
        step_env = dict(env)
        gh_out = base / f"output{st['line']}"
        gh_out.write_text("")
        step_env["GITHUB_OUTPUT"] = str(gh_out)
        step_env["GITHUB_ENV"] = str(base / "github_env")
        if inject_nd is not None:
            step_env["DRYRUN_INJECT_NDJSON"] = str(inject_nd)
        sctx = dict(ctx)
        for sid, outs in outputs.items():
            for k, v in outs.items():
                sctx[f"steps.{sid}.outputs.{k}"] = v
        for k, v in dict(st["env"]).items():  # type: ignore[arg-type]
            step_env[k] = _eval_expr(str(v), sctx)
        t0 = time.time()
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(sf)], cwd=str(ws), env=step_env,
                           capture_output=True, timeout=5400)
        entry.update(rc=p.returncode, secs=round(time.time() - t0, 1),
                     stdout=p.stdout.decode(errors="replace")[-6000:], stderr=p.stderr.decode(errors="replace")[-6000:])
        if st["id"]:
            outs = {}
            for ln in gh_out.read_text().splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    outs[k] = v
            outputs[str(st["id"])] = outs
            entry["outputs"] = outs
        rec["steps"].append(entry)
        if p.returncode != 0:
            ok = False
            break
    rec["ok"] = ok
    rec["outputs"] = outputs
    rec["ws"] = str(ws)
    rec["runner_temp"] = str(rt)
    return rec


def emulate_lint_post_gate(ws: Path, label: str, py: str = "312") -> dict[str, Any]:
    """Cheap post-gate release.yml `lint` steps executed verbatim on the tag tree (tag-resident code)."""
    steps = W.extract_steps(ws / ".github/workflows/release.yml", "lint")
    shim = ensure_shim(py)
    env = base_env()
    env.update(PATH=f"{shim}:/usr/local/bin:/usr/bin:/bin", RUNNER_TEMP=str(DRY / "tmp"))
    out: dict[str, Any] = {"label": label, "steps": []}
    for st in steps:
        name = str(st["name"])
        if not name.startswith(("Run RC1/Final conformance gate self-test", "Run offline regtest trace runner",
                                "Verify regtest trace evidence SHA256SUMS")):
            continue
        t0 = time.time()
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(st["run"])], cwd=str(ws),
                           env=env, capture_output=True, timeout=1800)
        out["steps"].append({"name": name, "line": st["line"], "rc": p.returncode, "secs": round(time.time() - t0, 1),
                             "stdout": p.stdout.decode(errors="replace")[-3000:],
                             "stderr": p.stderr.decode(errors="replace")[-3000:]})
    out["ok"] = all(s["rc"] == 0 for s in out["steps"])
    return out


def phase_e2e(args: argparse.Namespace) -> None:
    st = load_state()
    LOGS.mkdir(exist_ok=True)
    RESULTS.mkdir(exist_ok=True)
    summary: dict[str, Any] = {}
    # 1. release.yml rc1_gate for v1.0.0-rc1 -- NO shortcuts
    r1 = emulate("release.yml", "rc1_gate", RC, label="e2e-release-rc1")
    (LOGS / "e2e_release_rc1.json").write_text(json.dumps(r1, indent=1))
    summary["release_rc1"] = {"ok": r1["ok"], "steps": [(s["name"][:60], s.get("rc"), s.get("secs")) for s in r1["steps"]]}
    print("release rc1:", r1["ok"], flush=True)
    # 2. release.yml rc1_gate for v1.0.0 -- NO shortcuts (auto --promoted-from via numeric RC selection)
    r2 = emulate("release.yml", "rc1_gate", FINAL, label="e2e-release-final")
    (LOGS / "e2e_release_final.json").write_text(json.dumps(r2, indent=1))
    summary["release_final"] = {"ok": r2["ok"], "steps": [(s["name"][:60], s.get("rc"), s.get("secs")) for s in r2["steps"]]}
    print("release final:", r2["ok"], flush=True)
    # 3. post-gate lint steps (tag-resident gate self-test, regtest self-check, SHA256SUMS) on both trees
    for lab, rec in (("rc1", r1), ("final", r2)):
        lint = emulate_lint_post_gate(Path(rec["ws"]), f"lint-{lab}")
        (LOGS / f"e2e_lint_{lab}.json").write_text(json.dumps(lint, indent=1))
        summary[f"lint_{lab}"] = {"ok": lint["ok"], "steps": [(s["name"][:60], s["rc"], s["secs"]) for s in lint["steps"]]}
        print(f"lint {lab}:", lint["ok"], flush=True)
    save_state(st)
    (RESULTS / "e2e_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))


# ---------------------------------------------------------------------------------------------
# direct gate invocation
# ---------------------------------------------------------------------------------------------
def run_gate(tag: str, root: Path, *, nd: Path, signers: Path | None, allowed: Path | None,
             promoted_from: Path | None = None, promoted_tag: str | None = None, explicit: bool = True,
             py: str = "312", extra: tuple[str, ...] = (), gate: Path | None = None) -> dict[str, Any]:
    cmd = [str(PY[py]), "-I", str(gate or TRUSTED / "tools/verify_rc1_gate.py"), "--tag", tag, "--ndjson", str(nd),
           "--root", str(root)]
    if signers is not None:
        cmd += ["--implementer-signers", str(signers)]
    if allowed is not None:
        cmd += ["--release-signers", str(allowed)]
    if explicit:
        cmd.append("--require-explicit-signers")
    if promoted_from is not None:
        cmd += ["--promoted-from", str(promoted_from)]
    if promoted_tag is not None:
        cmd += ["--promoted-from-tag", promoted_tag]
    cmd += list(extra)
    t0 = time.time()
    p = subprocess.run(cmd, env=base_env(), capture_output=True, timeout=1800)
    out = (p.stdout + p.stderr).decode(errors="replace").strip()
    return {"rc": p.returncode, "secs": round(time.time() - t0, 1), "out": out[-3000:],
            "cmd": " ".join(c if " " not in c else repr(c) for c in cmd)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["setup", "e2e", "sweep"])
    ap.add_argument("--only", default=None, help="regex of scenario names (sweep)")
    ap.add_argument("--group", default=None, help="regex of scenario groups (sweep)")
    a = ap.parse_args()
    if a.phase == "setup":
        phase_setup(a)
    elif a.phase == "e2e":
        phase_e2e(a)
    else:
        import rc1_gate_sweep27 as SW  # noqa: E402
        SW.phase_sweep(a)
