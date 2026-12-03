#!/usr/bin/env python3
"""PoC (supply chain): the "signed tag" release gate is enforced only by steps inside the workflow file that the
pushed tag itself supplies, and nothing outside the workflow (tag ruleset, protected environment) backs it up.

Citations
  .github/workflows/release.yml:3-6      trigger `on: push: tags: ["v*"]` — GitHub runs the workflow file found AT THE
                                         PUSHED TAG'S COMMIT, so the checker is part of the content being checked
  .github/workflows/release.yml:23-47    the only signature / embedded-tag-name verification (`git tag -v`, `cat-file tag`)
  .github/workflows/release.yml:184-188  job `publish` holds `contents: write` (creates the GitHub Release)
  .github/workflows/release.yml:262-274  job `deploy_site` forwards `secrets.CLOUDFLARE_API_TOKEN`
  .github/workflows/deploy-site.yml:30-35 `workflow_dispatch` — dispatchable from any ref's copy of the file
  .github/workflows/deploy-site.yml:161-180 job `deploy` consumes the Cloudflare secrets with no `environment:`
  CHANGELOG.md:44-45                     "Blocked tag-name replay spoofing ... eliminated tag-mutation TOCTOU"

Consequence: any principal with repository write access (it need not hold the ALLOWED_SIGNERS key — e.g. an
automation/bot account) can push `refs/tags/v1.0.0` (or dispatch `deploy-site` from a branch) pointing at a commit
whose workflow file has the verification steps removed; that run still receives `contents: write` and the Cloudflare
token, i.e. it can publish a GitHub Release and replace https://seallink.org/releases/<tag>/schemas/* ($id URLs).
This PoC does NOT push anything. It (1) proves the structural facts from the workflow files and (2) shows the
repository-side settings that would have to exist to stop it are absent, from evidence captured by the lead auditor
(logs/github_repo_protections_and_releases_2026-12-03.txt) or, with --online, live via `gh api`.
Exit 0 + CONFIRMED when the gate is workflow-internal only and no ruleset / environment protection exists.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


def _grep(path: str, pat: str) -> list[tuple[int, str]]:
    rx = re.compile(pat)
    return [(i, ln.rstrip("\n")) for i, ln in enumerate(open(path, encoding="utf-8"), 1) if rx.search(ln)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    ap.add_argument("--online", action="store_true", help="re-query GitHub live with `gh api` instead of the captured evidence file")
    ap.add_argument("--slug", default="relux-works/seallink-spec")
    args = ap.parse_args()
    wf = os.path.join(args.repo, ".github", "workflows")
    rel, dep, ci = (os.path.join(wf, n) for n in ("release.yml", "deploy-site.yml", "ci.yml"))

    trig = _grep(rel, r'^\s*-\s*"v\*"')
    sig = {os.path.basename(p): _grep(p, r"tag -v") for p in (rel, dep, ci)}
    env_keys = {os.path.basename(p): _grep(p, r"^\s{4}environment:") for p in (rel, dep)}
    write_perm = _grep(rel, r"contents:\s*write")
    secrets = {os.path.basename(p): _grep(p, r"secrets\.CLOUDFLARE_API_TOKEN") for p in (rel, dep)}
    dispatch = _grep(dep, r"^\s*workflow_dispatch:")
    print(f"release.yml trigger on pushed tags: {trig}")
    print(f"signature verification steps (`git tag -v`) exist only inside workflow files: "
          f"{ {k: [n for n, _ in v] for k, v in sig.items()} }")
    print(f"jobs declaring a protected `environment:`: { {k: [n for n, _ in v] for k, v in env_keys.items()} }")
    print(f"`contents: write` at release.yml lines {[n for n, _ in write_perm]}; Cloudflare secret consumed at "
          f"{ {k: [n for n, _ in v] for k, v in secrets.items()} }")
    print(f"deploy-site.yml `workflow_dispatch` trigger at lines {[n for n, _ in dispatch]}")
    structural = bool(trig) and bool(sig["release.yml"]) and not any(env_keys.values()) and bool(write_perm) \
        and bool(secrets["deploy-site.yml"]) and bool(dispatch)

    if args.online:
        def api(path: str):
            return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)
        rulesets = api(f"repos/{args.slug}/rulesets")
        envs = api(f"repos/{args.slug}/environments")
        n_rules, n_envs, src = len(rulesets), int(envs.get("total_count", -1)), "live gh api"
    else:
        ev = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "logs", "github_repo_protections_and_releases_2026-12-03.txt")
        if not os.path.isfile(ev):
            print("NOT REPRODUCED: captured evidence file missing (run with --online)")
            return 1
        txt = open(ev, encoding="utf-8").read()
        m_r = re.search(r"/rulesets\n(.*)\n", txt)
        m_e = re.search(r"/environments\n(.*)\n", txt)
        n_rules = len(json.loads(m_r.group(1)))
        n_envs = int(json.loads(m_e.group(1))["total_count"])
        src = os.path.relpath(ev, args.repo)
    print(f"repository rulesets (would be needed to restrict who may create `v*` tags): {n_rules}   [{src}]")
    print(f"deployment environments (would be needed to gate the Cloudflare secret / release job): {n_envs}   [{src}]")
    print()
    if structural and n_rules == 0 and n_envs == 0:
        print("CONFIRMED: tag-signature enforcement exists only as steps of the workflow carried by the pushed ref; with 0 rulesets and "
              "0 protected environments, a write-access principal without the signer key can run a stripped workflow that still gets "
              "`contents: write` and the Cloudflare deploy token")
        return 0
    print("NOT REPRODUCED: an out-of-workflow protection exists or the workflow structure differs")
    return 1


if __name__ == "__main__":
    sys.exit(main())
