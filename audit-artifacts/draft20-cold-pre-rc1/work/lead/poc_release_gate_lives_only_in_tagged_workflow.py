#!/usr/bin/env python3
"""PoC (supply chain, carried over from my draft.19 audit, finding H-17): the "signed tag" release gate is enforced
only by steps inside the workflow file that the pushed ref itself supplies; nothing on the GitHub side (tag ruleset,
branch rule, protected environment, immutable releases) backs it up.

Why it matters at the rc1 freeze: `v1.0.0-rc1` is meant to be an immutable reference (tag, GitHub Release assets,
`https://seallink.org/releases/v1.0.0-rc1/schemas/*` `$id` endpoints). Today every principal with repository WRITE
access — it does not need the ALLOWED_SIGNERS key — can
  * push `refs/tags/v<anything>` (or any branch carrying an extra workflow) whose workflow file omits `git tag -v`;
    that run still receives the repository secrets (`CLOUDFLARE_API_TOKEN`) and may request `contents: write`,
    i.e. it can redeploy seallink.org and create/alter GitHub Releases;
  * delete / re-point release tags and replace release assets directly (releases are not immutable).
The cryptographic tag signature still protects anyone who runs `git tag -v` themselves; it does not protect the
website, the schema `$id` endpoints or the release assets that implementers actually download.

This PoC pushes NOTHING. It (1) derives the structural facts from the workflow files at the audited tag and
(2) reads the repository-side settings from evidence captured on 2026-12-04
(logs/github/github_repo_protections_2026-12-04.txt), or live with --online (needs an authenticated `gh`).

Exit 0 + `CONFIRMED` when the gate is workflow-internal only and no server-side protection exists.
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
    sig = {os.path.basename(p): [n for n, _ in _grep(p, r"tag -v")] for p in (rel, dep, ci)}
    env_keys = {os.path.basename(p): [n for n, _ in _grep(p, r"^\s{4}environment:")] for p in (rel, dep)}
    write_perm = [n for n, _ in _grep(rel, r"contents:\s*write")]
    secrets = {os.path.basename(p): [n for n, _ in _grep(p, r"secrets\.CLOUDFLARE_API_TOKEN")] for p in (rel, dep)}
    dispatch = [n for n, _ in _grep(dep, r"^\s*workflow_dispatch:")]
    print(f".github/workflows/release.yml:{trig[0][0] if trig else '?'}  trigger: any pushed tag matching v*  -> GitHub runs the workflow file found at the pushed commit")
    print(f"`git tag -v` (the only signature check) appears at: {sig}  -> all inside workflow files, none server-side")
    print(f"jobs declaring a protected `environment:`: {env_keys}")
    print(f"`contents: write` at release.yml lines {write_perm}; Cloudflare secret referenced at {secrets}")
    print(f"deploy-site.yml `workflow_dispatch` at lines {dispatch} (dispatchable from any ref's copy of the file)")
    structural = bool(trig) and bool(sig["release.yml"]) and not any(env_keys.values()) and bool(write_perm) \
        and bool(secrets["deploy-site.yml"]) and bool(dispatch)

    if args.online:
        def api(path: str, jq: str | None = None):
            cmd = ["gh", "api", path] + (["--jq", jq] if jq else [])
            return json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
        n_rules = len(api(f"repos/{args.slug}/rulesets"))
        n_main = len(api(f"repos/{args.slug}/rules/branches/main"))
        n_envs = int(api(f"repos/{args.slug}/environments").get("total_count", -1))
        immutable = api(f"repos/{args.slug}/releases/tags/v1.0.0-draft.20", ".immutable")
        push = api(f"repos/{args.slug}", ".permissions.push")
        main_protected = api(f"repos/{args.slug}/branches/main", ".protected")
        src = "live gh api"
    else:
        ev = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "logs", "github", "github_repo_protections_2026-12-04.txt")
        if not os.path.isfile(ev):
            print("NOT REPRODUCED: captured evidence file missing (run with --online)")
            return 1
        txt = open(ev, encoding="utf-8").read()

        def after(marker: str) -> str:
            m = re.search(re.escape(marker) + r"[^\n]*\n([^\n]*)\n", txt)
            return m.group(1) if m else ""
        n_rules = len(json.loads(after("seallink-spec/rulesets")))
        n_main = len(json.loads(after("seallink-spec/rules/branches/main")))
        n_envs = int(json.loads(after("seallink-spec/environments"))["total_count"])
        immutable = json.loads(after("immutable flag"))["immutable"]
        push = json.loads(after("token permissions on the repo"))["push"]
        ev2 = os.path.join(os.path.dirname(ev), "branch_main_protection_2026-12-04.txt")
        main_protected = json.loads(open(ev2, encoding="utf-8").read().split("\n")[1])["protected"] if os.path.isfile(ev2) else None
        src = os.path.relpath(ev, args.repo)
    print(f"\nrepository rulesets (needed to restrict who may create/move/delete `v*` tags): {n_rules}   [{src}]")
    print(f"active rules on branch main: {n_main}")
    print(f"deployment environments (needed to gate the Cloudflare token behind reviewers / tag patterns): {n_envs}")
    print(f"GitHub Release v1.0.0-draft.20 `immutable`: {immutable}")
    print(f"the (non-admin, non-signer) credential used for this audit has push permission: {push}")
    sig_src = _grep(rel, r"git show origin/main:ALLOWED_SIGNERS")
    print(f"branch `main` protected: {main_protected}  — yet release.yml:{sig_src[0][0] if sig_src else '?'} takes the tag-signature trust root from "
          f"`origin/main:ALLOWED_SIGNERS`, so a write-access principal can add its own key on main and then sign a release tag that passes every gate step")
    print()
    if structural and n_rules == 0 and n_main == 0 and n_envs == 0 and immutable is False and main_protected is False:
        print("CONFIRMED: tag-signature enforcement exists only as steps of the workflow carried by the pushed ref, and its trust root "
              "(ALLOWED_SIGNERS on an unprotected `main`) is writable by any write-access principal; with 0 rulesets, 0 protected "
              "environments and mutable releases, such a principal can run a stripped workflow with the Cloudflare deploy token, add "
              "its own signing key, or move tags / replace release assets directly")
        return 0
    print("NOT REPRODUCED: a server-side protection exists or the workflow structure differs")
    return 1


if __name__ == "__main__":
    sys.exit(main())
