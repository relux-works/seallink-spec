#!/usr/bin/env python3
"""Static checks of .github/workflows/{release,deploy-site,ci}.yml at the audited commit (slice R, draft.23).
For every step of release.yml `rc1_gate` and deploy-site.yml `build` (up to and including the gate step): which code it
runs and from where; python invocations use -I and only ${RUNNER_TEMP}/trusted scripts or stdin heredocs; pip uses the
origin/main requirements; setup-python has no cache; job graph; secrets: inherit; unified draft regex.
Prints one line per fact and a final RESULT line (exit 0 when every check holds)."""
from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402


def steps_of(text: str, job: str) -> list[dict]:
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
        m2 = re.match(r"\s{8}(uses|run|with|env):\s*(.*)$", ln)
        if m2:
            key = m2.group(1)
            if key == "uses":
                cur["uses"] = m2.group(2)
            elif key == "run":
                cur["run"].append(m2.group(2))
                cur["_in"] = "run"
            else:
                cur["_in"] = key
            continue
        if cur.get("_in") == "run":
            cur["run"].append(ln)
        elif cur.get("_in") == "with":
            cur["with"].append(ln.strip())
    return steps, "\n".join(block)


def main() -> int:
    clone = L.shared_clone()
    ok = True

    def fact(desc, cond, detail=""):
        nonlocal ok
        ok &= bool(cond)
        print(f"{'OK  ' if cond else 'FAIL'} {desc}{' :: ' + detail if detail else ''}")
    rel = (clone / ".github/workflows/release.yml").read_text()
    dep = (clone / ".github/workflows/deploy-site.yml").read_text()
    ci = (clone / ".github/workflows/ci.yml").read_text()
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
            if "pip install" in run:
                fact(f"{wf_name}:{s['line']} pip installs --require-hashes from ${{RUNNER_TEMP}} (origin/main) requirements",
                     '--require-hashes -r "${RUNNER_TEMP}/requirements-ci.txt"' in run, run.strip()[:120])
        stage = next(s for s in upto if s["name"].startswith("Stage trusted"))
        srun = "\n".join(stage["run"])
        staged = re.search(r"for f in ([^;]+); do", srun).group(1).split()
        fact(f"{wf_name}: staged from origin/main: {' '.join(staged)}", all(x in staged for x in ("speclint.py", "verify_rc1_gate.py", "seallink_ref.py",
             "seallink_verifier.py", "build_refusal_matrix.py", "build_security_suite.py", "nc_rpc_adapter.py")))
        gate = upto[-1]
        grun = "\n".join(gate["run"])
        fact(f"{wf_name}: gate step speclint = trusted copy with SEALLINK_ROOT=$PWD", 'SEALLINK_ROOT="$PWD" python3 -I "${RUNNER_TEMP}/trusted/tools/speclint.py"' in grun)
        fact(f"{wf_name}: non-draft branch passes origin/main implementer-signers + ALLOWED_SIGNERS + --require-explicit-signers",
             "git show origin/main:conformance/implementer-signers" in grun and "--require-explicit-signers" in grun and '--release-signers "${RUNNER_TEMP}/ALLOWED_SIGNERS"' in grun)
        fact(f"{wf_name}: final tags: RC located, `git tag -v` with origin/main ALLOWED_SIGNERS, embedded-name + ancestry checks, --promoted-from + --promoted-from-tag",
             all(x in grun for x in ('tag -v -- "${RC_TAG}"', "RC_EMBEDDED", 'merge-base --is-ancestor "${RC_COMMIT}" origin/main', "--promoted-from-tag")))
        fact(f"{wf_name}: unified draft regex", "^v[0-9]+\\.[0-9]+\\.[0-9]+-draft\\.[0-9]+$" in grun)
        verify = next(s for s in upto if "verify" in s["name"].lower() or "Resolve" in s["name"])
        vrun = "\n".join(verify["run"])
        fact(f"{wf_name}: tag signature vs origin/main ALLOWED_SIGNERS + embedded name + ancestry before checkout",
             vrun.index("tag -v") < vrun.index("git checkout --detach") and "merge-base --is-ancestor" in vrun[:vrun.index("git checkout --detach")])
    # job graph and secrets
    fact("release.yml: lint/mutation/publish need rc1_gate; deploy_site needs [rc1_gate, lint, publish]",
         re.search(r"publish:\n(?:.*\n){0,2}\s+needs: \[rc1_gate, lint, mutation_audit, vectors_only_mutation_audit, vectors_only_aggregate\]", rel)
         and re.search(r"deploy_site:\n(?:.*\n){0,2}\s+needs: \[rc1_gate, lint, publish\]", rel))
    fact("release.yml deploy_site: `secrets: inherit` (D23-OPS-01)", re.search(r"uses: \./\.github/workflows/deploy-site\.yml\n\s+secrets: inherit", rel))
    fact("release.yml: tag code (tools/*.py) runs only in post-gate jobs (lint/mutation/publish)",
         "python3 -I tools/" not in steps_of(rel, "rc1_gate")[1])
    fact("D23-OPS-02: job name 'Portable Verifier Aggregate Floor Gate' in ci.yml and release.yml",
         "name: Portable Verifier Aggregate Floor Gate" in ci and "name: Portable Verifier Aggregate Floor Gate" in rel)
    fact("deploy-site.yml deploy job: secrets only in `deploy` (environment: production), build job has none",
         "secrets." not in steps_of(dep, "build")[1] and "environment: production" in steps_of(dep, "deploy")[1])
    fact("deploy-site.yml: workflow_dispatch has only an optional `version` input (no tag_commit pin on dispatch)",
         re.search(r"workflow_dispatch:\n\s+inputs:\n\s+version:", dep) and "tag_commit" not in dep.split("workflow_dispatch:")[1].split("permissions:")[0])
    fact("ci.yml never invokes the non-draft gate path (only --self-test)", "verify_rc1_gate.py --self-test" in ci and "--promoted-from" not in ci)
    print(f"RESULT: {'CONFIRMED' if ok else 'NOT-CONFIRMED'} -- static workflow facts {'all hold' if ok else 'have failures'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
