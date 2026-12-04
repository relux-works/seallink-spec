#!/usr/bin/env python3
"""Local dry-run of cutting `v1.0.0-rc1` and `v1.0.0-rc.1` through the tagged release workflows.

Nothing here touches GitHub or the real repository: every repository used is a throw-away clone under --work.

What is simulated
-----------------
* A bare "origin" holding `main` (= the audited commit) and all release tags.
* A maintainer cutting a release candidate the way the workflows demand:
    1. bump the protocol version string `1.0.0-draft.20` -> `<ver>` in every tracked file that carries it
       (CHANGELOG history and the live-evidence JSON are left alone),
    2. regenerate vectors, 3. regenerate the live two-node regtest evidence on the bumped tree (optional, --live),
    4. commit, 5. add `conformance/independent-verification.json`, 6. sign an annotated tag, 7. push.
  The real release key is not available to an auditor, so a stand-in ed25519 key is generated and appended to
  `ALLOWED_SIGNERS` on the simulated `main` (the workflows read the signer list from `origin/main`).
* A GitHub runner: the `run:` scripts of `.github/workflows/release.yml` job `lint` and of
  `.github/workflows/deploy-site.yml` job `build` are extracted FROM THE TAGGED COMMIT and executed in order with
  `bash -e`, with the GitHub context emulated (`TAG`, `GITHUB_REF*`, `GITHUB_EVENT_NAME=push`, `RUNNER_TEMP`,
  `GITHUB_OUTPUT`, `${{ ... }}` expressions used by those jobs).
  Deviations from a real runner (all visible in the log):
    - `uses:` steps are emulated (checkout) or skipped (setup-python, upload-artifact);
    - the `pip install --require-hashes` step is skipped (local Python + installed jsonschema are used);
    - `/tmp/sl-*` scratch paths inside the scripts are redirected to a per-scenario directory so that parallel
      scenarios (and other users of this machine) cannot interfere.

Sub-commands
------------
  prep      --flavor rc1|rc.1 [--live]      build the release-prep commit (cached under --work/prep-<flavor>)
  scenario  --flavor F --name N             run one scenario (see SCENARIOS)
  all       [--flavors rc1,rc.1] [--jobs 3] run every scenario and print the result table
  cycle     --flavor F                      demonstrate that the manifest is a fixed-point-free input

Exit status of `all`: 0 when every scenario behaved as expected (positive passes, negatives fail closed at the gate).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import yaml

BASE_COMMIT = "e28f381ac290cb6ac3a0d2368449585fa0393f85"
OLD_VER = "1.0.0-draft.20"
NAMECOIN_BIN = "/home/agent/namecoin/namecoin-28.0/bin"
GATE_STEP = "Enforce cycle-free RC/Final Go + Rust independent conformance gate (D20-DEC-10)"
DS_GATE_STEP = "Validate tagged specification using origin/main speclint (complete tag isolation, python3 -I)"


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def sh(cmd, cwd=None, env=None, check=True, capture=True):
    cp = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=capture)
    if check and cp.returncode != 0:
        raise RuntimeError(f"command failed ({cp.returncode}): {cmd}\n{cp.stdout}\n{cp.stderr}")
    return cp


def git(args, cwd, **kw):
    return sh(["git", *args], cwd=cwd, **kw)


class Ctx:
    def __init__(self, repo: Path, work: Path):
        self.repo, self.work = repo, work
        self.origin = work / "origin.git"
        self.key = work / "dryrun_signer"
        work.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ origin + stand-in signer
    def ensure_origin(self):
        if not self.origin.exists():
            git(["init", "-q", "--bare", str(self.origin)], cwd=self.work)
            git(["fetch", "-q", str(self.repo), f"{BASE_COMMIT}:refs/heads/main"], cwd=self.origin, check=False)
            if git(["rev-parse", "--verify", "-q", "refs/heads/main"], cwd=self.origin, check=False).returncode != 0:
                git(["fetch", "-q", str(self.repo), "+refs/remotes/origin/main:refs/heads/main"], cwd=self.origin)
            git(["fetch", "-q", str(self.repo), "+refs/tags/*:refs/tags/*"], cwd=self.origin)
            git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=self.origin)
        assert git(["rev-parse", "refs/heads/main"], cwd=self.origin).stdout.strip() == BASE_COMMIT
        if not self.key.exists():
            sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dryrun-signer@example.invalid", "-f", str(self.key)])

    def gitcfg(self):
        return ["-c", "user.name=Dry Run", "-c", "user.email=dryrun-signer@example.invalid", "-c", "gpg.format=ssh",
                "-c", f"user.signingkey={self.key}.pub", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]

    # ------------------------------------------------------------------ release-prep commit
    def prep(self, flavor: str, live: bool, log=print) -> Path:
        ver = f"1.0.0-{flavor}"
        d = self.work / f"prep-{flavor}"
        marker = d / ".prep-done"
        if marker.exists():
            return d
        self.ensure_origin()
        if d.exists():
            shutil.rmtree(d)
        git(["clone", "-q", f"file://{self.origin}", str(d)], cwd=self.work)
        git(["checkout", "-q", "main"], cwd=d)
        files = git(["grep", "-l", OLD_VER.replace(".", r"\."), "--", ".", ":!CHANGELOG.md",
                     ":!conformance/traces-regtest/observed-traces.json"], cwd=d).stdout.split()
        for rel in files:
            p = d / rel
            p.write_text(p.read_text(encoding="utf-8").replace(OLD_VER, ver), encoding="utf-8")
        log(f"[prep {flavor}] version string bumped in {len(files)} tracked files")
        pub = (self.key.with_suffix(".pub")).read_text().split()
        with (d / "ALLOWED_SIGNERS").open("a", encoding="utf-8") as f:
            f.write(f'dryrun-signer@example.invalid namespaces="git" {pub[0]} {pub[1]}\n')
        t0 = time.time()
        sh([sys.executable, "-I", "tools/gen_vectors.py"], cwd=d, env={**os.environ, "PYTHONHASHSEED": "1"})
        log(f"[prep {flavor}] gen_vectors.py re-run on the bumped tree ({time.time() - t0:.0f}s); "
            f"vectors diff vs sed-bump: {git(['status', '--short', '--', 'vectors'], cwd=d).stdout.count(chr(10))} files (expected: the 9 version lines + RUNNERS.md)")
        tr = d / "conformance" / "traces-regtest"
        if live:
            t0 = time.time()
            tmp = self.work / f"tmp-live-{flavor}"
            tmp.mkdir(exist_ok=True)
            cp = sh([sys.executable, "-I", "conformance/traces-regtest/run_traces_regtest.py", "--bin-dir", NAMECOIN_BIN,
                     "--output-json", str(tr / "observed-traces.json"),
                     "--spv-fixture-out", str(tr / "trace-07-tier2-spv-fixture.json")],
                    cwd=d, env={**os.environ, "TMPDIR": str(tmp)}, check=False)
            (self.work / f"prep-{flavor}-live.log").write_text(cp.stdout + cp.stderr)
            if cp.returncode != 0:
                raise RuntimeError(f"live regtest regeneration failed for {flavor}; see prep-{flavor}-live.log")
            sums = sh(["sha256sum", "observed-traces.json", "trace-07-tier2-spv-fixture.json"], cwd=tr).stdout
            (tr / "SHA256SUMS").write_text(sums)
            log(f"[prep {flavor}] live two-node regtest evidence regenerated on the bumped tree in {time.time() - t0:.0f}s")
        git(["add", "-A"], cwd=d)
        git([*self.gitcfg(), "commit", "-q", "-m", f"chore(release): prepare v{ver} (LOCAL DRY-RUN, stand-in signer)"], cwd=d)
        marker.write_text(("live" if live else "no-live") + "\n")
        log(f"[prep {flavor}] release-prep commit {git(['rev-parse', 'HEAD'], cwd=d).stdout.strip()[:12]} (live evidence: {live})")
        return d


# ---------------------------------------------------------------------- manifest (the gate's own algorithm, re-implemented)
def ensure_ndjson(c: "Ctx", flavor: str) -> Path:
    """Canonical Python NDJSON of the release-prep tree (what the gate recomputes live), cached per flavor."""
    prep = c.work / f"prep-{flavor}"
    ndjson = c.work / f"prep-{flavor}.ndjson"
    if not ndjson.exists():
        tmp = ndjson.with_suffix(".tmp")
        sh([sys.executable, "-I", "tools/speclint.py", "--require-jsonschema", "--emit-ndjson", str(tmp)], cwd=prep)
        tmp.rename(ndjson)
    return ndjson


def tree_digest(d: Path) -> str:
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "spec/", "profiles/", "schemas/", "registry/", "conformance/schemas/",
         "conformance/traces-regtest/", "conformance/floor.json", "vectors/"], cwd=d).split(b"\x00")
    pairs = []
    for rel in sorted(r.decode() for r in tracked if r):
        if rel == "conformance/independent-verification.json":
            continue
        fp = d / rel
        if fp.is_file():
            pairs.append(f"{rel}:{hashlib.sha256(fp.read_bytes()).hexdigest()}\n")
    return hashlib.sha256("".join(pairs).encode()).hexdigest()


def good_manifest(d: Path, tag: str, ndjson: Path) -> dict:
    nd = ndjson.read_bytes()
    nsha, total = hashlib.sha256(nd).hexdigest(), len(nd.splitlines())
    return {
        "tag": tag,
        "normative_tree_sha256": tree_digest(d),
        "vector_suite_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((d / "vectors").glob("*.json"))},
        "live_traces_sha256": hashlib.sha256((d / "conformance/traces-regtest/observed-traces.json").read_bytes()).hexdigest(),
        "implementations": [
            {"language": "go", "status": "pass", "repo_commit": "0" * 40, "toolchain": "go1.23 (dry-run placeholder)",
             "total_cases": total, "canonical_ndjson_sha256": nsha},
            {"language": "rust", "status": "pass", "repo_commit": "1" * 40, "toolchain": "rustc 1.82 (dry-run placeholder)",
             "total_cases": total, "canonical_ndjson_sha256": nsha},
        ],
    }


def _impl(m, lang):
    return next(e for e in m["implementations"] if e["language"] == lang)


def mut_none(m):
    return None  # no manifest file at all


def mut_ok(m):
    return m


def mut_go_sha(m):
    _impl(m, "go")["canonical_ndjson_sha256"] = "ab" * 32
    return m


def mut_rust_sha(m):
    _impl(m, "rust")["canonical_ndjson_sha256"] = "cd" * 32
    return m


def mut_go_total(m):
    _impl(m, "go")["total_cases"] -= 1
    return m


def mut_rust_status(m):
    _impl(m, "rust")["status"] = "fail"
    return m


def mut_rust_missing(m):
    m["implementations"] = [e for e in m["implementations"] if e["language"] != "rust"]
    return m


def mut_tag(m):
    m["tag"] = "v1.0.0-draft.20"
    return m


def mut_tree(m):
    m["normative_tree_sha256"] = "00" * 32
    return m


def mut_suites(m):
    k = sorted(m["vector_suite_sha256"])[0]
    m["vector_suite_sha256"][k] = "11" * 32
    return m


def mut_live(m):
    m["live_traces_sha256"] = "22" * 32
    return m


def mut_toolchain(m):
    _impl(m, "go")["toolchain"] = ""
    return m


# name -> (mutator, expect_gate_pass, run_deploy_mirror)
SCENARIOS = {
    "P0-valid-manifest": (mut_ok, True, True),
    "N1-no-manifest": (mut_none, False, True),
    "N2-go-ndjson-mismatch": (mut_go_sha, False, True),
    "N3-rust-ndjson-mismatch": (mut_rust_sha, False, True),
    "N4-go-total-cases-mismatch": (mut_go_total, False, False),
    "N5-rust-status-fail": (mut_rust_status, False, False),
    "N6-rust-entry-missing": (mut_rust_missing, False, False),
    "N7-manifest-tag-mismatch": (mut_tag, False, False),
    "N8-stale-normative-tree-digest": (mut_tree, False, True),
    "N9-stale-vector-suite-digest": (mut_suites, False, False),
    "N10-stale-live-traces-digest": (mut_live, False, False),
    "N11-go-toolchain-empty": (mut_toolchain, False, False),
}


# ---------------------------------------------------------------------- runner emulation
def expr_sub(text: str, ctx: dict) -> str:
    def rep(m):
        key = m.group(1).strip()
        if key not in ctx:
            raise KeyError(f"unhandled GitHub expression: {key}")
        return ctx[key]
    return re.sub(r"\$\{\{\s*([^}]+?)\s*\}\}", rep, text)


def run_job(wf_text: str, job: str, ws: Path, scen_tmp: Path, ctx: dict, base_env: dict, log: list, stop_after: str | None = None) -> dict:
    """Execute the `run:` steps of one job. Returns {step name: rc}; stops at the first failing step (like GitHub)."""
    wf = yaml.safe_load(wf_text)
    steps = wf["jobs"][job]["steps"]
    results: dict[str, int] = {}
    outputs_by_id: dict[str, dict[str, str]] = {}
    runner_temp = scen_tmp / f"runner-temp-{job}"
    runner_temp.mkdir(parents=True, exist_ok=True)
    for i, st in enumerate(steps):
        name = st.get("name", f"step-{i}")
        if "uses" in st:
            log.append(f"    - [{job}] SKIP (uses: {st['uses'].split('@')[0]}) {name}")
            continue
        script = st["run"]
        if "pip install" in script:
            log.append(f"    - [{job}] SKIP (pip install, local environment used) {name}")
            continue
        for sid, outs in outputs_by_id.items():
            for k, v in outs.items():
                ctx[f"steps.{sid}.outputs.{k}"] = v
        env = dict(base_env)
        env["RUNNER_TEMP"] = str(runner_temp)
        out_file = scen_tmp / f"gh-output-{job}-{i}"
        out_file.write_text("")
        env["GITHUB_OUTPUT"] = str(out_file)
        for k, v in (st.get("env") or {}).items():
            env[k] = expr_sub(str(v), ctx)
        script = expr_sub(script, ctx).replace("/tmp/sl-", f"{scen_tmp}/sl-").replace("/tmp/seallink-site-smoke", f"{scen_tmp}/site-smoke")
        t0 = time.time()
        cp = subprocess.run(["bash", "-e", "-c", script], cwd=ws, env=env, text=True, capture_output=True)
        dt = time.time() - t0
        results[name] = cp.returncode
        tail = [ln for ln in (cp.stdout + "\n" + cp.stderr).splitlines() if ln.strip()]
        key_lines = [ln for ln in tail if ln.startswith(("OK:", "ERROR", "PASS", "error:", "fatal:", "Good ")) or "Error" in ln or "mismatch" in ln]
        log.append(f"    - [{job}] rc={cp.returncode} {dt:6.1f}s  {name}")
        for ln in (key_lines[-3:] if key_lines else tail[-2:]):
            log.append(f"          | {ln[:300]}")
        (scen_tmp / f"step-{job}-{i:02d}.log").write_text(f"$ {name}\n{script}\n--- stdout\n{cp.stdout}\n--- stderr\n{cp.stderr}\n")
        if "id" in st:
            outs = {}
            for ln in out_file.read_text().splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    outs[k] = v
            outputs_by_id[st["id"]] = outs
        if cp.returncode != 0 or name == stop_after:
            break
    results["__outputs__"] = outputs_by_id  # type: ignore[assignment]
    return results


def run_scenario(c: Ctx, flavor: str, name: str, full_deploy: bool = False) -> dict:
    mut, expect_pass, deploy_mirror = SCENARIOS[name]
    tag = f"v1.0.0-{flavor}"
    prep = c.work / f"prep-{flavor}"
    assert (prep / ".prep-done").exists(), "run prep first"
    sd = c.work / f"scn-{flavor}-{name}"
    if sd.exists():
        shutil.rmtree(sd)
    sd.mkdir(parents=True)
    log: list[str] = [f"## scenario {name} on {tag} (expect gate {'PASS' if expect_pass else 'FAIL-CLOSED'})"]
    # per-scenario origin and maintainer clone
    origin = sd / "origin.git"
    git(["clone", "-q", "--bare", f"file://{c.origin}", str(origin)], cwd=sd)
    maint = sd / "maint"
    git(["clone", "-q", "--shared", str(prep), str(maint)], cwd=sd)
    git(["checkout", "-q", "main"], cwd=maint)
    ndjson = ensure_ndjson(c, flavor)
    m = mut(good_manifest(maint, tag, ndjson))
    if m is not None:
        (maint / "conformance" / "independent-verification.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
        git(["add", "conformance/independent-verification.json"], cwd=maint)
        git([*c.gitcfg(), "commit", "-q", "-m", f"conformance: independent-verification.json for {tag} ({name}, LOCAL DRY-RUN)"], cwd=maint)
    head = git(["rev-parse", "HEAD"], cwd=maint).stdout.strip()
    git([*c.gitcfg(), "tag", "-s", "-m", f"SealLink {tag} (LOCAL DRY-RUN, stand-in signer)", tag], cwd=maint)
    git(["push", "-q", f"file://{origin}", "HEAD:refs/heads/main", f"refs/tags/{tag}"], cwd=maint)
    log.append(f"    tag {tag} -> {head[:12]} pushed to throw-away origin; manifest: {'absent' if m is None else 'present'}")

    # actions/checkout emulation (fetch-depth: 0, tag ref)
    ws = sd / "workspace"
    git(["clone", "-q", f"file://{origin}", str(ws)], cwd=sd)
    git(["checkout", "-q", "--detach", f"refs/tags/{tag}"], cwd=ws)
    wf_rel = git(["show", f"refs/tags/{tag}:.github/workflows/release.yml"], cwd=ws).stdout
    wf_ds = git(["show", f"refs/tags/{tag}:.github/workflows/deploy-site.yml"], cwd=ws).stdout
    base_env = {**os.environ, "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag, "GITHUB_EVENT_NAME": "push",
                "GITHUB_SHA": head, "GITHUB_WORKSPACE": str(ws), "CI": "true", "PYTHONDONTWRITEBYTECODE": "1"}
    ctx = {"github.ref_name": tag}
    res = run_job(wf_rel, "lint", ws, sd, ctx, base_env, log, stop_after=None if expect_pass else GATE_STEP)
    gate_rc = res.get(GATE_STEP)
    lint_all_ok = all(v == 0 for k, v in res.items() if k != "__outputs__")
    tag_commit = res["__outputs__"].get("verify_tag", {}).get("tag_commit", "")  # type: ignore[union-attr]
    out = {"flavor": flavor, "scenario": name, "tag": tag, "expect_pass": expect_pass, "gate_rc": gate_rc,
           "lint_all_ok": lint_all_ok, "lint_steps": {k: v for k, v in res.items() if k != "__outputs__"}, "tag_commit_output": tag_commit}

    if deploy_mirror:
        ws2 = sd / "workspace-deploy"
        git(["clone", "-q", f"file://{origin}", str(ws2)], cwd=sd)
        git(["checkout", "-q", "--detach", f"refs/tags/{tag}"], cwd=ws2)
        ctx2 = {"inputs.version": tag, "inputs.tag_commit": tag_commit or head}
        env2 = {**base_env, "GITHUB_WORKSPACE": str(ws2)}
        stop = None if (expect_pass and full_deploy) else DS_GATE_STEP
        res2 = run_job(wf_ds, "build", ws2, sd, ctx2, env2, log, stop_after=stop)
        out["deploy_gate_rc"] = res2.get(DS_GATE_STEP)
        out["deploy_steps"] = {k: v for k, v in res2.items() if k != "__outputs__"}
        out["deploy_all_ok"] = all(v == 0 for k, v in res2.items() if k != "__outputs__")
    ok = (gate_rc == 0 and lint_all_ok) if expect_pass else (gate_rc is not None and gate_rc != 0)
    if deploy_mirror:
        ok = ok and ((out["deploy_gate_rc"] == 0) if expect_pass else (out["deploy_gate_rc"] not in (0, None)))
    out["as_expected"] = ok
    log.append(f"    => {'AS EXPECTED' if ok else 'UNEXPECTED'}: release gate rc={gate_rc}" +
               (f", deploy-site gate rc={out.get('deploy_gate_rc')}" if deploy_mirror else ""))
    (sd / "scenario.log").write_text("\n".join(log) + "\n")
    out["log"] = log
    return out


def cmd_cycle(c: Ctx, flavor: str):
    """Fixed-point test: the manifest never has to contain a value that depends on the commit that contains it."""
    prep = c.work / f"prep-{flavor}"
    tag = f"v1.0.0-{flavor}"
    d = c.work / f"cycle-{flavor}"
    if d.exists():
        shutil.rmtree(d)
    git(["clone", "-q", "--shared", str(prep), str(d)], cwd=c.work)
    ndjson = ensure_ndjson(c, flavor)
    before = tree_digest(d)
    c0 = git(["rev-parse", "HEAD"], cwd=d).stdout.strip()
    m = good_manifest(d, tag, ndjson)
    mp = d / "conformance" / "independent-verification.json"
    mp.write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
    git(["add", "-A"], cwd=d)
    git([*c.gitcfg(), "commit", "-q", "-m", "add manifest"], cwd=d)
    c1 = git(["rev-parse", "HEAD"], cwd=d).stdout.strip()
    after = tree_digest(d)
    m2 = good_manifest(d, tag, ndjson)
    txt = mp.read_text()
    print(f"normative_tree_sha256 before adding the manifest : {before}")
    print(f"normative_tree_sha256 after  adding the manifest : {after}")
    print(f"commit before/after                                : {c0[:12]} / {c1[:12]}")
    print(f"manifest recomputed on the commit that contains it == manifest committed : {m2 == m}")
    print(f"manifest mentions its own commit id ({c1[:12]}…) or its parent ({c0[:12]}…)  : {c1 in txt or c0 in txt}")
    ok = before == after and m2 == m and c1 not in txt and c0 not in txt
    print("CYCLE-FREE: adding conformance/independent-verification.json changes neither normative_tree_sha256 nor any "
          "other gate input; no fixed point is required" if ok else "CYCLE DETECTED")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["prep", "scenario", "all", "cycle"])
    ap.add_argument("--repo")
    ap.add_argument("--work", required=True)
    ap.add_argument("--flavor", default="rc1")
    ap.add_argument("--flavors", default="rc1,rc.1")
    ap.add_argument("--name", default="P0-valid-manifest")
    ap.add_argument("--live", action="store_true", help="regenerate the live two-node regtest evidence on the bumped tree (≈25 min)")
    ap.add_argument("--full-deploy", action="store_true", help="for P0 also run the deploy-site static build step (rebuilds all archives)")
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    c = Ctx(repo, Path(a.work).resolve())
    c.ensure_origin()
    if a.cmd == "prep":
        c.prep(a.flavor, a.live)
        return 0
    if a.cmd == "cycle":
        return cmd_cycle(c, a.flavor)
    if a.cmd == "scenario":
        r = run_scenario(c, a.flavor, a.name, full_deploy=a.full_deploy)
        print("\n".join(r["log"]))
        return 0 if r["as_expected"] else 1
    flavors = a.flavors.split(",")
    for f in flavors:
        ensure_ndjson(c, f)
    jobs = [(f, n) for f in flavors for n in SCENARIOS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        rs = list(ex.map(lambda fn: run_scenario(c, fn[0], fn[1], full_deploy=a.full_deploy), jobs))
    for r in rs:
        print("\n".join(r["log"]))
        print()
    print("| tag | scenario | expected | release.yml gate | lint job | deploy-site.yml gate | as expected |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for r in rs:
        print(f"| `{r['tag']}` | {r['scenario']} | {'pass' if r['expect_pass'] else 'fail closed'} | rc={r['gate_rc']} | "
              f"{'all steps pass' if r['lint_all_ok'] else 'stopped'} | {('rc=' + str(r.get('deploy_gate_rc'))) if 'deploy_gate_rc' in r else 'n/a'} | "
              f"{'yes' if r['as_expected'] else 'NO'} |")
    bad = [r for r in rs if not r["as_expected"]]
    print(f"\nRC-DRY-RUN: {len(rs) - len(bad)}/{len(rs)} scenarios behaved as expected")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
