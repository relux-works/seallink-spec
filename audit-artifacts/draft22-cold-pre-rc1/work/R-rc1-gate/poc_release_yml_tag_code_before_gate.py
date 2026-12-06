#!/usr/bin/env python3
"""PoC R-02: in release.yml the "origin/main" rc gate is not isolated from tag-controlled code.

release.yml:36 stages origin/main:tools/verify_rc1_gate.py into ${RUNNER_TEMP}. release.yml:86-87 then execute the
TAGGED tools/speclint.py in the same job. Only after that does release.yml:96-102 run the staged gate, and that step
reads `git show origin/main:conformance/implementer-signers` from the local repository. Tag-controlled code can rewrite both.

This PoC runs the workflow `run:` blocks VERBATIM: release.yml:29-74 (SSH tag signature vs origin/main ALLOWED_SIGNERS),
release.yml:86-89 (speclint) and release.yml:95-111 (gate). They run against a local bare origin whose main holds a
test release key and the honest implementer-signers. Every tag is SSH-signed and labelled v1.0.0-rc1.
  W3a: tagged speclint.py overwrites ${RUNNER_TEMP}/verify_rc1_gate.py; the tag ships NO independent-verification.json
  W3b: tagged speclint.py re-points refs/remotes/origin/main at a forged commit whose implementer-signers holds the
       attacker's own keys; the tag ships a manifest signed by those keys; the genuine gate script runs unmodified
  W3c (control): same as W3b but the tagged speclint.py only emits the NDJSON -> the gate must fail
The deploy-site.yml gate step is also run for W3a and W3b. It is a separate job using origin/main scripts, with
origin/main speclint stubbed to the canonical NDJSON. That step still fails closed, but release.yml's `publish` job
(needs: lint) would already have created the GitHub Release.
"""
from __future__ import annotations

import base64
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402
import rc1_gate_dryrun as H  # noqa: E402  (attacker speclint sources)


def main() -> int:
    work = L.DEFAULT_WORK / "poc" / "tagcode"
    if work.exists():
        shutil.rmtree(work)
    clone = L.ensure_clone(work)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    K = work / "keys"
    L.gen_keys(K, ["go", "rust", "release", "att_go", "att_rust"])
    canon = L.canonical_ndjson(work)
    shim = L.make_python_shim(work / "shim")
    gzb64 = base64.b64encode(L.CANON_GZ.read_bytes()).decode()
    att = "\n".join([L.signer_line(L.IMPL["go"]["principal"], K, "att_go"), L.signer_line(L.IMPL["rust"]["principal"], K, "att_rust")]) + "\n"
    tag = "v1.0.0-rc1"
    out = {}
    for sid, code, with_man in (("W3a", H.MAL_SPECLINT_A, False), ("W3b", H.MAL_SPECLINT_B, True), ("W3c", H.BENIGN_SPECLINT, True)):
        wf = L.wf_origin(work, clone, sid, K, L.honest_signers(K))

        def mut(dev, code=code, with_man=with_man):
            L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(G, dev))
            (dev / "tools" / "speclint.py").write_text(code.replace("NDJSON_GZ_B64", repr(gzb64)).replace("SIGNERS", repr(att)))
            if with_man:
                dg = L.digests(G, dev, tag)
                man = L.build_manifest(K, tag, dg, L.CANON_SHA, L.CANON_ROWS, sign_keys={"go": "att_go", "rust": "att_rust"})
                (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        commit = L.wf_tag(wf, tag, mut)
        r = L.wf_runner(wf, tag, sid)
        rt = wf["base"] / "RUNNER_TEMP"
        rt.mkdir()
        env = {"TAG": tag, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
        yml = r / ".github" / "workflows" / "release.yml"
        steps = {}
        for k in ("verify_tag", "speclint", "gate"):
            s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS[k])
            rc, o = L.run_step(s, r, env, shim, k, wf["base"] / "logs")
            steps[k] = (rc, f"release.yml:{a}-{b}", L.last_line(o))
            if rc != 0 and k != "gate":
                break
        # deploy-site.yml build job for the same tag (separate job; origin/main tools; speclint stubbed)
        rt2 = wf["base"] / "RUNNER_TEMP2"
        rt2.mkdir()
        r2 = L.wf_runner(wf, tag, sid + "-deploy")
        env2 = {"RUNNER_TEMP": str(rt2), "GITHUB_OUTPUT": str(rt2 / "gh_output"), "INPUT_VERSION": tag, "INPUT_TAG_COMMIT": commit,
                "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag, "TAG": tag}
        dy = r2 / ".github" / "workflows" / "deploy-site.yml"
        for k in ("stage", "resolve"):
            s, a, b = L.extract_run_block(dy, L.DEPLOY_STEPS[k])
            L.run_step(s, r2, env2, shim, "d-" + k, wf["base"] / "logs")
        (rt2 / "trusted" / "tools" / "speclint.py").write_text(f"import shutil,sys\nshutil.copyfile({str(canon)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")
        s, a, b = L.extract_run_block(dy, L.DEPLOY_STEPS["gate"])
        rc, o = L.run_step(s, r2, env2, shim, "d-gate", wf["base"] / "logs")
        steps["deploy_gate"] = (rc, f"deploy-site.yml:{a}-{b}", L.last_line(o))
        out[sid] = steps
        for k, (rc, where, msg) in steps.items():
            print(f"{sid} {k:12s} {where:22s} exit={rc} :: {msg[:140]}")
    ok = (out["W3a"]["verify_tag"][0] == 0 and out["W3a"]["speclint"][0] == 0 and out["W3a"]["gate"][0] == 0
          and out["W3b"]["gate"][0] == 0 and "go-cleanroom" in out["W3b"]["gate"][2]
          and out["W3c"]["gate"][0] != 0 and out["W3a"]["deploy_gate"][0] != 0 and out["W3b"]["deploy_gate"][0] != 0)
    if ok:
        print("RESULT: CONFIRMED -- release.yml:95-111 exits 0 for a signed v1.0.0-rc1 tag with no/attacker attestations once tagged "
              "tools/speclint.py (release.yml:86) rewrites ${RUNNER_TEMP}/verify_rc1_gate.py or refs/remotes/origin/main; control fails")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- {json.dumps({k: {s: v[0] for s, v in d.items()} for k, d in out.items()})}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
