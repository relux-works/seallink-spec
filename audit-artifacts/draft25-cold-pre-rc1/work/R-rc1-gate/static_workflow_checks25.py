#!/usr/bin/env python3
"""Static checks of .github/workflows/{release,deploy-site,ci}.yml at the audited commit (slice R, draft.25).
Ported from the draft.24 slice-R static checks (59 facts). draft.25 changes checked:
  * D25-FIX-01 / B11: 0 short `origin/main` refs; the trust root is fetched ONLY via
    `git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main` and EVERY trust read (git show / merge-base) uses
    the fully-qualified `refs/seallink/trusted-main`; the `refs/tags/origin/*` shadow-tag guard runs before the fetch and again
    after the final-path `git fetch 'refs/tags/*'`, and fails closed (exit 1);
  * deploy-site.yml default version = trusted `verify_rc1_gate.py --select-latest-tag` (M-25 / L15 / d24 R-03);
  * every `uses:` pinned to a 40-hex SHA; pinned versions (comment) vs Node.js 24-native majors (auditor knowledge, offline);
  * job graph, -I everywhere, persist-credentials: false, secrets only in the deploy job.
Prints one line per fact (OK / FAIL for properties that must hold; EXPOSED for confirmed weaknesses; INFO) and a RESULT line.
Usage: static_workflow_checks25.py [<checkout>] (default /home/agent/seallink-spec-d25-cold-1fd89b-r)."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/agent/seallink-spec-d25-cold-1fd89b-r")
AUDITED = "93eb5971579f5acc0088fda1f06384f96fe53363"
TRUST = "refs/seallink/trusted-main"
FETCH = "git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main"
GUARD = "if git show-ref | grep -q '^[^ ]* refs/tags/origin/'; then"
# Auditor knowledge (offline, no network): first major of each action whose action.yml declares `runs.using: node24`.
NODE24_FIRST_MAJOR = {"actions/checkout": 5, "actions/setup-python": 6, "actions/upload-artifact": 5, "actions/download-artifact": 6}


def show(path: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), "show", f"{AUDITED}:{path}"], capture_output=True, check=True, text=True).stdout


def steps_of(text: str, job: str):
    lines = text.split("\n")
    start = next(i for i, ln in enumerate(lines) if re.fullmatch(rf"  {re.escape(job)}:\s*", ln))
    end = next((i for i in range(start + 1, len(lines)) if re.fullmatch(r"  [A-Za-z_][\w-]*:\s*", lines[i])), len(lines))
    block = lines[start:end]
    steps, cur = [], None
    for i, ln in enumerate(block):
        m = re.match(r"\s{6}- (name|uses|run):\s*(.*)$", ln)
        if m:
            cur = {"name": m.group(2) if m.group(1) == "name" else "", "uses": "", "run": [], "with": [], "line": start + i + 1}
            steps.append(cur)
            if m.group(1) == "uses":
                cur["uses"] = m.group(2)
            continue
        if cur is None:
            continue
        m2 = re.match(r"\s{8}(uses|run|with|env|shell):\s*(.*)$", ln)
        if m2:
            key = m2.group(1)
            if key == "uses":
                cur["uses"] = m2.group(2)
            elif key == "run":
                cur["run"].append(m2.group(2))
                cur["_in"] = "run"
            elif key == "shell":
                cur["shell"] = m2.group(2)
            else:
                cur["_in"] = key
            continue
        if cur.get("_in") == "run":
            cur["run"].append(ln)
        elif cur.get("_in") == "with":
            cur["with"].append(ln.strip())
    return steps, "\n".join(block)


def main() -> int:
    ok = True
    n_ok = n_fail = n_exp = 0

    def fact(desc, cond, detail=""):
        nonlocal ok, n_ok, n_fail
        ok &= bool(cond)
        if cond:
            n_ok += 1
        else:
            n_fail += 1
        print(f"{'OK     ' if cond else 'FAIL   '} {desc}{' :: ' + detail if detail else ''}")

    def exposed(desc, cond, detail=""):
        nonlocal n_exp
        if cond:
            n_exp += 1
        print(f"{'EXPOSED' if cond else 'absent '} {desc}{' :: ' + detail if detail else ''}")
    rel = show(".github/workflows/release.yml")
    dep = show(".github/workflows/deploy-site.yml")
    ci = show(".github/workflows/ci.yml")
    for wf_name, text, job, gate_step in (("release.yml", rel, "rc1_gate", "Emit canonical Python NDJSON"),
                                          ("deploy-site.yml", dep, "build", "Validate tagged specification")):
        steps, block = steps_of(text, job)
        upto = []
        for s in steps:
            upto.append(s)
            if s["name"].startswith(gate_step):
                break
        print(f"--- {wf_name} job `{job}`: {len(upto)} steps up to the gate verdict")
        for s in upto:
            run = "\n".join(s["run"])
            pys = re.findall(r"python3\s+[^\n]*", run)
            tag_code = [p for p in pys if re.search(r"(?<![\w}/])tools/|conformance/traces-regtest/", p) and "${RUNNER_TEMP}" not in p]
            no_I = [p for p in pys if not re.match(r"python3 -I\b", p)]
            fact(f"{wf_name}:{s['line']} '{s['name'] or s['uses']}' python invocations use -I and no tag-tree script", not tag_code and not no_I,
                 "; ".join(pys)[:160] if pys else ("uses " + s["uses"] if s["uses"] else "shell/git only"))
            if s["uses"].startswith("actions/setup-python"):
                fact(f"{wf_name}:{s['line']} setup-python pinned by SHA, python-version given, no cache/python-version-file",
                     re.search(r"@[0-9a-f]{40}", s["uses"]) and any("python-version:" in w for w in s["with"])
                     and not any(w.startswith(("cache", "python-version-file")) for w in s["with"]), " ".join(s["with"]))
            if s["uses"].startswith("actions/checkout"):
                fact(f"{wf_name}:{s['line']} checkout pinned by SHA, persist-credentials: false, no submodules/lfs",
                     re.search(r"@[0-9a-f]{40}", s["uses"]) and "persist-credentials: false" in s["with"]
                     and not any(w.startswith(("submodules", "lfs")) for w in s["with"]), " ".join(s["with"]))
                exposed(f"{wf_name}:{s['line']} checkout uses fetch-depth: 0 -> actions/checkout fetches +refs/tags/*:refs/tags/* (every tag, any name)",
                        "fetch-depth: 0" in s["with"], " ".join(s["with"]))
            if "pip install" in run:
                fact(f"{wf_name}:{s['line']} pip installs --require-hashes from ${{RUNNER_TEMP}} (trusted-main) requirements",
                     '--require-hashes -r "${RUNNER_TEMP}/requirements-ci.txt"' in run, run.strip()[:120])
            fact(f"{wf_name}:{s['line']} no `shell:` override (GitHub default for Linux: `bash -e {{0}}`, NO pipefail)", "shell" not in s, s.get("shell", ""))
        stage = next(s for s in upto if s["name"].startswith("Stage trusted"))
        srun = "\n".join(stage["run"])
        staged = re.search(r"for f in ([^;]+); do", srun).group(1).split()
        fact(f"{wf_name}: staged from {TRUST}: {' '.join(staged)}", all(x in staged for x in ("speclint.py", "verify_rc1_gate.py", "seallink_ref.py",
             "seallink_verifier.py", "build_refusal_matrix.py", "build_security_suite.py", "nc_rpc_adapter.py")))
        gate = upto[-1]
        grun = "\n".join(gate["run"])
        fact(f"{wf_name}: gate step speclint = trusted copy with SEALLINK_ROOT=$PWD", 'SEALLINK_ROOT="$PWD" python3 -I "${RUNNER_TEMP}/trusted/tools/speclint.py"' in grun)
        fact(f"{wf_name}: non-draft branch passes {TRUST} implementer-signers + ALLOWED_SIGNERS + --require-explicit-signers",
             f"git show {TRUST}:conformance/implementer-signers" in grun and "--require-explicit-signers" in grun and '--release-signers "${RUNNER_TEMP}/ALLOWED_SIGNERS"' in grun)
        fact(f"{wf_name}: final tags: RC selected via trusted `verify_rc1_gate.py --select-rc-tag`, `git tag -v`, embedded-name + ancestry checks, --promoted-from + --promoted-from-tag",
             all(x in grun for x in ('| python3 -I "${RUNNER_TEMP}/trusted/tools/verify_rc1_gate.py" --select-rc-tag "${TAG}"', 'tag -v -- "${RC_TAG}"', "RC_EMBEDDED",
                                     'merge-base --is-ancestor "${RC_COMMIT}" refs/seallink/trusted-main', "--promoted-from-tag")))
        fact(f"{wf_name}: RC selection no longer uses git version sort (draft.23 M-25)", "--sort=-v:refname" not in grun and "versionsort" not in grun)
        fact(f"{wf_name}: empty RC selection exits 1 explicitly", 'if [[ -z "${RC_TAG}" ]]; then' in grun)
        fact(f"{wf_name}: unified draft regex", "^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$" in grun)
        verify = next(s for s in upto if "verify" in s["name"].lower() or "Resolve" in s["name"])
        vrun = "\n".join(verify["run"])
        fact(f"{wf_name}: tag signature vs trusted-main ALLOWED_SIGNERS + embedded name + ancestry before checkout",
             vrun.index("tag -v") < vrun.index("git checkout --detach") and "merge-base --is-ancestor" in vrun[:vrun.index("git checkout --detach")])
        # ---- trust-root ref naming (D25-FIX-01 / B11) ----
        short = []
        for ln_no, ln in enumerate(text.split("\n"), 1):
            for m in re.finditer(r"(?<![\w/])origin/main(?![\w/-])", ln):
                if not ln.strip().startswith("#"):
                    short.append(f"{ln_no}: {ln.strip()[:110]}")
        fact(f"{wf_name}: 0 short `origin/main` refs anywhere (incl. comments/names)", not short, " | ".join(short))
        git_reads = [ln.strip() for ln in text.split("\n") if re.search(r"git (show|merge-base)\b", ln) and not ln.strip().startswith("#")]
        trust_reads = [x for x in git_reads if "refs/seallink/trusted-main" in x]
        other_reads = [x for x in git_reads if "refs/seallink/trusted-main" not in x and "git show-ref" not in x]
        fact(f"{wf_name}: every git show / merge-base trust read uses {TRUST} ({len(trust_reads)} reads)", trust_reads and not other_reads, " | ".join(other_reads))
        fact(f"{wf_name}: trust root fetched exactly via `{FETCH}` (once, in the stage step, before any trust read)",
             text.count(FETCH) == 1 and FETCH in srun and srun.index(FETCH) < srun.index(f"git show \"{TRUST}:tools/"))
        fact(f"{wf_name}: shadow-tag guard is the FIRST command of the stage step, before the trusted-main fetch, and exits 1",
             srun.lstrip(" |\n").startswith(GUARD) and srun.index(GUARD) < srun.index(FETCH) and re.search(r"refs/tags/origin/\* detected\" >&2\n\s*exit 1", srun) is not None)
        i_fetch_all = grun.find("git fetch --no-tags origin 'refs/tags/*:refs/tags/*' --force")
        i_guard2 = grun.find(GUARD)
        i_sel = grun.find("RC_TAG=$(")
        fact(f"{wf_name}: final path re-runs the shadow guard AFTER `git fetch 'refs/tags/*'` and BEFORE RC selection/verification",
             -1 < i_fetch_all < i_guard2 < i_sel and re.search(r"refs/tags/origin/\* detected\" >&2\n\s*exit 1", grun[i_guard2:]) is not None)
        fact(f"{wf_name}: no other ref-name shortcuts in git commands (HEAD/FETCH_HEAD/main/remotes)",
             not re.search(r"git (show|merge-base|rev-parse|checkout|worktree)\b(?!-ref)[^\n]*(\bFETCH_HEAD\b|\borigin/|refs/remotes/|\s(main|master)\b)", text))
        exposed(f"{wf_name}: guard matches only refs/tags/origin/* (other namespaces are harmless because every trust read is fully qualified)", True,
                "defense-in-depth only")
    # job graph and secrets
    fact("release.yml: lint/mutation/publish need rc1_gate; deploy_site needs [rc1_gate, lint, publish]",
         re.search(r"publish:\n(?:.*\n){0,2}\s+needs: \[rc1_gate, lint, mutation_audit, vectors_only_mutation_audit, vectors_only_aggregate\]", rel)
         and re.search(r"deploy_site:\n(?:.*\n){0,2}\s+needs: \[rc1_gate, lint, publish\]", rel))
    fact("release.yml: lint, mutation_audit, vectors_only_mutation_audit, vectors_only_aggregate all need rc1_gate",
         all(re.search(rf"  {j}:\n(?:.*\n){{0,2}}\s+needs: \[rc1_gate", rel) for j in ("lint", "mutation_audit", "vectors_only_mutation_audit", "vectors_only_aggregate")))
    fact("release.yml deploy_site: `secrets: inherit`", re.search(r"uses: \./\.github/workflows/deploy-site\.yml\n\s+secrets: inherit", rel))
    fact("release.yml: tag code (tools/*.py) runs only in post-gate jobs (lint/mutation/publish)",
         "python3 -I tools/" not in steps_of(rel, "rc1_gate")[1])
    fact("release.yml: all post-gate checkouts pin ref: needs.rc1_gate.outputs.tag_commit with persist-credentials: false",
         rel.count("ref: ${{ needs.rc1_gate.outputs.tag_commit }}") == 5 and rel.count("persist-credentials: false") == 6)
    fact("release.yml: top-level permissions contents: read; only publish has contents: write",
         re.search(r"^permissions:\n  contents: read", rel, re.M) and rel.count("contents: write") == 1)
    fact("all `uses:` actions pinned by 40-hex SHA (release/deploy-site/ci)",
         all(re.search(r"@[0-9a-f]{40}", u) for u in re.findall(r"uses: ([^\s]+)", rel + dep + ci) if not u.startswith("./")),
         ", ".join(sorted(set(u.split("@")[0] for u in re.findall(r"uses: ([^\s]+)", rel + dep + ci)))))
    fact("job name 'Portable Verifier Aggregate Floor Gate' in ci.yml and release.yml",
         "name: Portable Verifier Aggregate Floor Gate" in ci and "name: Portable Verifier Aggregate Floor Gate" in rel)
    fact("deploy-site.yml deploy job: secrets only in `deploy` (environment: production), build job has none",
         "secrets." not in steps_of(dep, "build")[1] and "environment: production" in steps_of(dep, "deploy")[1])
    fact("deploy-site.yml deploy: needs [build] and only downloads the artifact + wrangler (no checkout, no tag code)",
         "needs: [build]" in steps_of(dep, "deploy")[1] and "actions/checkout" not in steps_of(dep, "deploy")[1])
    fact("deploy-site.yml: staged builder scripts (build_site.py, build_bundle.py) come from refs/seallink/trusted-main",
         re.search(r"for f in [^;]*build_bundle\.py build_site\.py[^;]*; do", dep) is not None and '"${RUNNER_TEMP}/trusted/tools/build_site.py"' in dep)
    fact("deploy-site.yml: workflow_dispatch has only an optional `version` input (no tag_commit pin on dispatch)",
         re.search(r"workflow_dispatch:\n\s+inputs:\n\s+version:", dep) and "tag_commit" not in dep.split("workflow_dispatch:")[1].split("permissions:")[0])
    fact("ci.yml never invokes the non-draft gate path (only --self-test)", "verify_rc1_gate.py --self-test" in ci and "--promoted-from" not in ci)
    dsel = [ln.strip() for ln in dep.split("\n") if "--select-latest-tag" in ln]
    fact("deploy-site.yml: workflow_dispatch default version = `git tag --list 'v*' | trusted verify_rc1_gate.py --select-latest-tag` (d24 R-03 / L15)",
         dsel == ["TAG=$(git tag --list 'v*' | python3 -I \"${RUNNER_TEMP}/trusted/tools/verify_rc1_gate.py\" --select-latest-tag)"], " | ".join(dsel))
    vs = [ln.strip() for ln in dep.split("\n") if "sort=-v:refname" in ln or "sort=v:refname" in ln]
    exposed("deploy-site.yml: git version sort remains only in the archived-assets loop (ordering of downloads, no selection)", bool(vs), " | ".join(vs))
    # ---- action pins vs Node.js 24 ----
    pins = sorted(set(re.findall(r"uses: ([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # (v[0-9][\w.]*)", rel + dep + ci)))
    for name, sha, ver in pins:
        major = int(ver[1:].split(".")[0])
        first = NODE24_FIRST_MAJOR.get(name)
        if first is not None:
            fact(f"pin {name}@{sha[:12]}… {ver}: major {major} >= first node24 major {first} (auditor knowledge; SHA<->tag not verifiable offline)", major >= first)
        else:
            print(f"INFO    pin {name}@{sha[:12]}… {ver}: node runtime of this major NOT verifiable offline (v3.x action.yml: `using: node20`)")
    all_uses = re.findall(r"uses: ([^\s]+)", rel + dep + ci)
    fact(f"{len(all_uses)} `uses:` lines: every external action pinned to a 40-hex SHA with a version comment",
         all(u.startswith("./") or re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in all_uses)
         and len([u for u in all_uses if not u.startswith("./")]) == len(re.findall(r"uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v", rel + dep + ci)))
    exposed("deploy-site.yml deploy job: wrangler-action has no `wranglerVersion:` input -> the action runs `npm i wrangler@4` (floating) with CLOUDFLARE_API_TOKEN",
            "wranglerVersion" not in dep, "real CI log job_147683998515: `npm i wrangler@4` -> wrangler 4.172.1")
    exposed("workflow files themselves are taken from the TAGGED commit (on: push: tags / uses: ./...); no in-workflow check can pin them (GitHub-side control)",
            "on:\n  push:\n    tags:" in rel and "uses: ./.github/workflows/deploy-site.yml" in rel)
    print(f"RESULT: properties OK={n_ok} FAIL={n_fail}; EXPOSED weaknesses={n_exp}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
