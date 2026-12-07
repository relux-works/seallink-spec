#!/usr/bin/env python3
"""PoC (slice R, draft.24, LOW): promotion is enforced only by the CURRENT workflow shell code; the gate tool accepts a
final tag without `--promoted-from`, and older, still-dispatchable deploy-site.yml versions (on immutable v* tags,
`environment: production`) call today's trusted gate without it.

Anchors: CONFORMANCE.md:70 ("`tools/verify_rc1_gate.py --promoted-from <rc_root>` (enforced automatically by BOTH
release.yml and deploy-site.yml on every final semver tag ...)"); tools/verify_rc1_gate.py:984-1189 (no final-tag
check without promoted_from; promotion only `if promoted_from is not None`); v1.0.0-draft.22:.github/workflows/
deploy-site.yml:25 (workflow_dispatch), :140-160 (gate call without --promoted-from), :206 (environment: production).

Scenario (simulated origin; synthetic keys): v1.0.0-rc1 qualified; v1.0.0 = rc1 + labels + a normative change
(MUST -> SHOULD in SPEC-02) + fresh valid v1.0.0 Go/Rust attestations (so its own manifest verifies).
  CONTROL: current deploy-site.yml build-job steps (verbatim) -> must FAIL ("Promotion diff ...").
  OLD:     the verbatim build-job steps of the draft.22 deploy-site.yml (what a workflow_dispatch on ref
           v1.0.0-draft.22 with version=v1.0.0 runs) with today's origin/main tools -> PASS.
The trusted speclint is stubbed with the canonical NDJSON in both runs (identical for both; saves ~10 min).
CONFIRMED if CONTROL fails closed on the promotion diff and OLD passes the gate for v1.0.0.

Run from the repo root: /tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python -P -s \\
    audit-artifacts/draft24-cold-pre-rc1/work/R-rc1-gate/poc_old_workflow_final_without_promotion.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib24 as L  # noqa: E402

WORK = Path(os.environ.get("RC1GATE_POC_WORK", "/tmp/claude-1001/s/511564478008/scratchpad/R/poc-oldwf"))
STEPS = {"stage": "Stage trusted publisher/linter/RC1-gate scripts, signers, and hash-pinned deps strictly from origin/main",
         "resolve": "Resolve and cryptographically verify immutable release tag",
         "gate": "Validate tagged specification using origin/main speclint"}


def run_build(wf: L.WF, yml_text: str, name: str, env: dict, shim: Path, nd: Path) -> dict:
    r = wf.runner("refs/tags/v1.0.0", name)
    rt = wf.base / f"RUNNER_TEMP-{name}"
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir()
    yml = wf.base / f"{name}.yml"
    yml.write_text(yml_text)
    env = dict(env, RUNNER_TEMP=str(rt), GITHUB_OUTPUT=str(rt / "gh_output"))
    res = {}
    for k, title in STEPS.items():
        s, a, b = L.extract_run_block(yml, title)
        if k == "gate":
            (rt / "trusted" / "tools" / "speclint.py").write_text(
                f"import shutil,sys\nshutil.copyfile({str(nd)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")
            env["TAG"] = L.read_output(rt / "gh_output").get("version", "")
        rc, out = L.run_step(s, r, env, shim, f"{name}-{k}", wf.logs)
        res[k] = (rc, out, a, b)
        if rc != 0:
            break
    shutil.rmtree(r, ignore_errors=True)
    return res


def main() -> int:
    try:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        clone = L.ensure_clone(WORK)
        G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
        K = WORK / "keys"
        L.gen_keys(K, ["go", "rust", "release"])
        nd = L.canonical_ndjson(WORK)
        shim = WORK / "shim"
        shim.mkdir()
        (shim / "python3").write_text(f'#!/bin/bash\nexec "{L.PY}" "$@"\n')
        (shim / "python3").chmod(0o755)
        wf = L.WF(WORK, clone, "oldwf", K, L.honest_signers(K))

        def rc1(dev: Path) -> None:
            L.relabel(dev, L.BASE_TAG, "v1.0.0-rc1", L.corpus_rels(G, dev))
            L.relabel_release_extras(dev, L.BASE_TAG, "v1.0.0-rc1")
            L.emulate_regtest_record(dev, "v1.0.0-rc1", G)
            man = L.build_manifest(K, "v1.0.0-rc1", L.digests(G, dev, "v1.0.0-rc1"), L.CANON_SHA, L.CANON_ROWS)
            (dev / "conformance/independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        c_rc = wf.commit("release v1.0.0-rc1", rc1)
        wf.tag("v1.0.0-rc1", c_rc)

        def fin(dev: Path) -> None:
            L.relabel(dev, "v1.0.0-rc1", "v1.0.0", L.corpus_rels(G, dev))
            p = dev / "spec/SPEC-02-ledger-and-names.md"
            t = p.read_text(encoding="utf-8")
            i = t.index(" MUST ", 2000)
            p.write_text(t[:i] + " SHOULD " + t[i + 6:], encoding="utf-8")
            man = L.build_manifest(K, "v1.0.0", L.digests(G, dev, "v1.0.0"), L.CANON_SHA, L.CANON_ROWS)
            (dev / "conformance/independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        c_fin = wf.commit("v1.0.0 = rc1 + labels + normative change (no rc2) + fresh valid attestations", fin)
        wf.tag("v1.0.0", c_fin)
        cur = subprocess.run(["git", "-C", str(L.REPO), "show", f"{L.AUDITED_COMMIT}:.github/workflows/deploy-site.yml"], capture_output=True, text=True, check=True).stdout
        old = subprocess.run(["git", "-C", str(L.REPO), "show", "v1.0.0-draft.22:.github/workflows/deploy-site.yml"], capture_output=True, text=True, check=True).stdout
        print(f"draft.22 deploy-site.yml: workflow_dispatch={'workflow_dispatch:' in old} environment_production={'environment: production' in old} "
              f"passes_--promoted-from={'--promoted-from' in old}")
        env = {"INPUT_VERSION": "v1.0.0", "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch"}
        ctl = run_build(wf, cur, "current", dict(env, GITHUB_REF="refs/heads/main", GITHUB_REF_NAME="main"), shim, nd)
        old_r = run_build(wf, old, "draft22", dict(env, GITHUB_REF="refs/tags/v1.0.0-draft.22", GITHUB_REF_NAME="v1.0.0-draft.22"), shim, nd)
        for nm, res in (("CONTROL current deploy-site.yml", ctl), ("OLD draft.22 deploy-site.yml", old_r)):
            for k, (rc, out, a, b) in res.items():
                print(f"{nm} {k} (lines {a}-{b}): exit={rc} :: {L.last_line(out)[:200]}")
        g = G.verify_rc1_gate  # noqa: F841 (tool imported for the record)
        ctl_ok = "gate" in ctl and ctl["gate"][0] != 0 and "Promotion diff detected" in ctl["gate"][1]
        old_ok = "gate" in old_r and old_r["gate"][0] == 0 and "OK: Non-draft RC/Final gate passed for v1.0.0 " in old_r["gate"][1]
        if ctl_ok and old_ok:
            print("RESULT: CONFIRMED -- a final v1.0.0 that fails promotion (normative change without rc2) passes today's trusted gate when "
                  "invoked by the still-dispatchable draft.22 deploy-site.yml (no --promoted-from); the current workflow refuses it")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- control_fails_on_promotion={ctl_ok} old_workflow_passes={old_ok}")
        return 1
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
