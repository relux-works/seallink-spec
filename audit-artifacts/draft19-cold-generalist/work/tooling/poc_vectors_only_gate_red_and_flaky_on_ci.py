#!/usr/bin/env python3
"""PoC (CI / release tooling): the "honest --vectors-only" mutation gate is wall-clock dependent. On the audited tag its
first execution on GitHub's runners FAILED both the Release run and the CI run purely through per-mutant timeouts
(publish + deploy skipped); the failed jobs were then re-run on the UNCHANGED tree and the Release run passed and
published `v1.0.0-draft.19`. A gate whose verdict flips on a retry is not evidence about the tree.

Citations
  CHANGELOG.md:7                           claims `--vectors-only`: boundary 356/357 [99.7%], logic 638/641 [99.5%], "0 timeouts"
  .github/workflows/ci.yml:91-117          vectors-only job matrix + per-mode `--min-kill-pct` (98.5 / 99.3 / 99.5 / 99.3)
  .github/workflows/release.yml:151-182    same matrix gating `publish` (line 186 `needs: [...]`)
  tools/mutation_audit.py:1272             every mutant's forked oracle gets `timeout_s=120.0`
  tools/mutation_audit.py:1297             `--strict-semantic`: only `semantic_fail` counts as killed -> a timeout is "not killed"
Evidence (captured from GitHub Actions on 2026-12-03, file logs/github_actions_draft19_runs_2026-12-03.txt):
  Release run 47115707636 (ref v1.0.0-draft.19 @ fe8cc22), attempt 1: `verifier / boundary` 351/357 = 98.3% < 99.5%
      (6 timeouts) -> job failed -> `Bundle & Publish Release` and `Deploy seallink.org` SKIPPED.
  CI run 47115690853 (main @ fe8cc22), attempt 1: `verifier / logic` 633/641 = 98.8% < 99.3% (8 timeouts) -> failed.
  The same modes passed in the sibling run (boundary passed in CI, logic passed in Release) on identical code.
  Release run 47115707636, attempt 2 (re-run of the failed job, same sha fe8cc22, no change): `verifier / boundary`
      356/357 = 99.7%, timeout=0 -> success -> release published 2026-12-03T14:31:36Z, seallink.org deployed 14:34:40Z.

This script parses the captured evidence (or, with --online, re-fetches attempt 1 via `gh`) and checks it against
the thresholds and claims in the tree. Exit 0 + CONFIRMED when CI measured kill rates below both the gate thresholds
and the published claims, with every miss classified `timeout`.
"""
from __future__ import annotations

import argparse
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


RUNS = {"47115707636": "Release (tag v1.0.0-draft.19)", "47115690853": "CI (main)"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--slug", default="relux-works/seallink-spec")
    args = ap.parse_args()
    repo = args.repo
    here = os.path.dirname(os.path.abspath(__file__))
    if args.online:
        txt = ""
        for rid in RUNS:
            txt += f"## run {rid} attempt 1 failed-step log excerpt\n"
            txt += subprocess.run(["gh", "run", "view", rid, "-R", args.slug, "--attempt", "1", "--log-failed"],
                                  capture_output=True, text=True).stdout
    else:
        ev = os.path.join(here, "..", "..", "logs", "github_actions_draft19_runs_2026-12-03.txt")
        if not os.path.isfile(ev):
            print("NOT REPRODUCED: evidence file missing (run with --online)")
            return 1
        full = open(ev, encoding="utf-8").read()
        txt = full[full.index("attempt 1 (first, un-retried execution)"):]
        att2 = txt[txt.index("attempt 2 (re-run"):] if "attempt 2 (re-run" in txt else ""
        txt = txt[:txt.index("attempt 2 (re-run")] if att2 else txt

    # thresholds committed in the tree
    ci = open(os.path.join(repo, ".github", "workflows", "ci.yml"), encoding="utf-8").read()
    thr = dict(re.findall(r'- mode: ([a-z-]+)\n\s+min_pct: "([0-9.]+)"', ci))
    ma = open(os.path.join(repo, "tools", "mutation_audit.py"), encoding="utf-8").read().splitlines()
    to_line = next((i + 1, ln.strip()) for i, ln in enumerate(ma) if "timeout_s=120.0" in ln)
    cl = open(os.path.join(repo, "CHANGELOG.md"), encoding="utf-8").read()
    claims = {m: (int(a), int(b)) for m, a, b in re.findall(r"`(boundary|logic|wrong-code|refusal-return)`: `(\d+)/(\d+)` \[", cl[:6000])}
    print(f"committed gate thresholds (ci.yml / release.yml matrix): {thr}")
    print(f"published claims (CHANGELOG.md draft.19 entry): { {m: f'{a}/{b}' for m, (a, b) in claims.items()} }, '0 timeouts'")
    print(f"tools/mutation_audit.py:{to_line[0]}: {to_line[1]}")

    ok = True
    seen = 0
    for m in re.finditer(r"Mutation audit \[target=verifier, mode=([a-z-]+), strict_semantic=True, vectors_only=True\] complete in ([0-9.]+)s "
                         r"\((\d+) workers\): (\d+)/(\d+) killed \(([0-9.]+)%\) \| semantic_fail=(\d+), exception=(\d+), timeout=(\d+)", txt):
        mode, secs, workers, killed, total, pct, sem, exc, tmo = m.groups()
        seen += 1
        below_gate = float(pct) < float(thr[mode])
        below_claim = int(killed) < claims[mode][0]
        all_timeouts = int(total) - int(killed) == int(tmo)
        print(f"  GitHub attempt 1, mode={mode}: {killed}/{total} = {pct}% in {secs}s on {workers} workers; timeouts={tmo} "
              f"| gate {thr[mode]}% -> {'FAIL' if below_gate else 'pass'} | claimed {claims[mode][0]}/{claims[mode][1]} -> "
              f"{'NOT reproduced' if below_claim else 'reproduced'} | every miss is a timeout: {all_timeouts}")
        ok &= below_gate and below_claim and all_timeouts
    skipped = re.findall(r"skipped\t(Bundle & Publish Release|Deploy seallink\.org \(Post-Gate\))", txt)
    if not args.online:
        print(f"  jobs skipped in the Release run because of the failed gate: {skipped}")
        ok &= len(skipped) == 2
    flipped = False
    if not args.online and att2:
        m2 = re.search(r"sha=([0-9a-f]{40}) attempt=2 status=completed conclusion=success", att2)
        r2 = re.search(r"mode=boundary, strict_semantic=True, vectors_only=True\] complete in ([0-9.]+)s \((\d+) workers\): (\d+)/(\d+) killed "
                       r"\(([0-9.]+)%\) \| semantic_fail=(\d+), exception=(\d+), timeout=(\d+)", att2)
        if m2 and r2:
            print(f"  GitHub attempt 2 (re-run, same sha {m2.group(1)[:7]}), mode=boundary: {r2.group(3)}/{r2.group(4)} = {r2.group(5)}% "
                  f"in {r2.group(1)}s; timeouts={r2.group(8)} -> gate pass -> release published")
            flipped = int(r2.group(8)) == 0 and float(r2.group(5)) >= float(thr["boundary"])
    print()
    if ok and seen >= 2:
        print("CONFIRMED: on the unmodified tag the vectors-only mutation gate failed in both the Release run (boundary 98.3% < 99.5%) and the "
              "CI run (logic 98.8% < 99.3%) purely through 120 s per-mutant timeouts (publish + deploy skipped)"
              + ("; an unchanged re-run then scored 356/357 with 0 timeouts and published the release — the gate verdict depends on runner speed, not on the tree"
                 if flipped else "; the published '0 timeouts' figures are not what CI measured on first execution"))
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
