#!/usr/bin/env python3
"""PoC (site tooling): the next deploy of seallink.org silently REPLACES the bytes of already-published
"immutable" release bundles and DELETES their standalone HTML editions.

Citations
  .github/workflows/deploy-site.yml:3-6   "Immutable release publishing policy ... never mutate already-published
                                           immutable /releases/<tag>/ endpoints"
  tools/build_site.py:817-868             archived bundles are *re-generated* from `git archive <tag>` with the CURRENT
                                           (origin/main) build_bundle.py, and a fresh `.sha256` sidecar is written
  tools/build_site.py:854                 `_extract_archived_release` (module level, line 764) calls `_page(...)`,
  tools/build_site.py:931                 but `_page` exists only as a closure inside `build_site()` -> NameError,
  tools/build_site.py:867-868             swallowed by `except Exception: pass` -> archived `.html` is never written
  .github/workflows/release.yml:205-214   the GitHub Release publishes the bundle + sha256 built by the TAG's own tools

Method (offline, read-only; needs the previous release tag in the local git repo):
  A. rebuild the previous release's bundle with ITS OWN tools/build_bundle.py (what its GitHub Release published;
     for v1.0.0-draft.18 this equals the published asset sha256 4650ef19...f275a, cross-checked by the lead auditor
     against the GitHub Release asset and the live https://seallink.org copy on 2026-12-03),
  B. build the site with the CURRENT tools/build_site.py archiving that tag, and compare the bundle served at the
     same URL path `/releases/<prev>/seallink-spec-<prev>.md` (+ its `.sha256`), and look for the `.html`.
Exit 0 + CONFIRMED if the archived bundle bytes differ from the published ones or the HTML edition is missing.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import os
import subprocess
import sys
import tarfile
import tempfile

PUBLISHED_SHA256 = {  # GitHub Release assets `seallink-spec-<tag>.md.sha256`
    "v1.0.0-draft.18": "4650ef1987c6efc1362dd91e29d99c67ae6d97d16d29998a803cf6c80b8f275a",
}


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    ap.add_argument("--prev-tag", default="v1.0.0-draft.18")
    ap.add_argument("--version", default="v1.0.0-draft.19")
    args = ap.parse_args()
    repo, prev = args.repo, args.prev_tag
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{prev}"], cwd=repo, capture_output=True).returncode != 0:
        print(f"NOT REPRODUCED: tag {prev} is not available in this clone (fetch tags first)")
        return 1
    with tempfile.TemporaryDirectory(prefix="sl-site-arch-") as td:
        # A. the bundle as published by the previous release (its own tools)
        old = os.path.join(td, "old")
        os.makedirs(old)
        arc = subprocess.run(["git", "archive", "--format=tar", prev], cwd=repo, capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(arc), mode="r:") as tf:
            tf.extractall(old, filter="data")
        out_md = os.path.join(td, f"published-{prev}.md")
        subprocess.run([sys.executable, "-B", os.path.join(old, "tools", "build_bundle.py"), "--version", prev, "--out", out_md],
                       cwd=old, env=env, check=True, capture_output=True)
        sha_pub = hashlib.sha256(open(out_md, "rb").read()).hexdigest()
        print(f"A. {prev} bundle built by its own tools/build_bundle.py : sha256={sha_pub}")
        if prev in PUBLISHED_SHA256:
            print(f"   GitHub Release asset `.md.sha256` for {prev}          : sha256={PUBLISHED_SHA256[prev]}  "
                  f"({'MATCH' if PUBLISHED_SHA256[prev] == sha_pub else 'differs'})")
        # B. the same URL path after the next deploy (current build_site.py, archiving prev)
        site = os.path.join(td, "site")
        proc = subprocess.run([sys.executable, "-B", os.path.join(repo, "tools", "build_site.py"), "--root", repo, "--version", args.version,
                               "--archive-tags", prev, "--out", site], cwd=repo, env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            print(proc.stdout[-400:], proc.stderr[-400:])
            print("NOT REPRODUCED: current build_site.py failed")
            return 1
        rel = os.path.join(site, "releases", prev)
        md_p = os.path.join(rel, f"seallink-spec-{prev}.md")
        html_p = os.path.join(rel, f"seallink-spec-{prev}.html")
        sha_new = hashlib.sha256(open(md_p, "rb").read()).hexdigest() if os.path.isfile(md_p) else None
        side = open(md_p + ".sha256").read().split()[0] if os.path.isfile(md_p + ".sha256") else None
        print(f"B. /releases/{prev}/seallink-spec-{prev}.md after next deploy : sha256={sha_new}  (re-issued sidecar: {side})")
        print(f"   /releases/{prev}/seallink-spec-{prev}.html after next deploy: {'present' if os.path.isfile(html_p) else 'MISSING (404)'}")
        cur_html = os.path.join(site, "releases", args.version, f"seallink-spec-{args.version}.html")
        print(f"   (control) current release HTML edition                        : {'present' if os.path.isfile(cur_html) else 'missing'}")
        # C. why the HTML vanishes
        spec = importlib.util.spec_from_file_location("bs_probe", os.path.join(repo, "tools", "build_site.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        uses_page = "_page" in mod._extract_archived_release.__code__.co_names
        print(f"C. build_site._extract_archived_release references global `_page`: {uses_page}; "
              f"module defines `_page`: {hasattr(mod, '_page')}  -> NameError swallowed by `except Exception: pass`")
        mutated = sha_new is not None and sha_new != sha_pub
        html_gone = not os.path.isfile(html_p)
        print()
        if mutated or html_gone:
            print(f"CONFIRMED: deploying {args.version} changes the bytes (and re-issues the checksum) of the published {prev} bundle "
                  f"[{'yes' if mutated else 'no'}] and drops its standalone HTML edition [{'yes' if html_gone else 'no'}] — "
                  f"`/releases/<tag>/` is not immutable")
            return 0
        print("NOT REPRODUCED: archived bundle is byte-identical and HTML is present")
        return 1


if __name__ == "__main__":
    sys.exit(main())
