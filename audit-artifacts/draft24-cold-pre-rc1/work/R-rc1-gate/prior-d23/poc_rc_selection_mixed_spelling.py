#!/usr/bin/env python3
r"""PoC (slice R, draft.23): the automatic RC location for final tags (release.yml:113, deploy-site.yml:154, identical)
  RC_TAG=$(git -c versionsort.suffix=- tag --list "${TAG}-rc*" --sort=-v:refname | grep -E "^${TAG//./\\.}-rc\.?[0-9]+$" | head -n 1)
orders by git version sort, not by RC number. Both spellings are legal everywhere (tool RC_TAG_RE `rc\.?N`, the grep, and
--self-check `rc\.?[0-9]+`), but git sorts `rc1` above `rc.2` and `rc9` above `rc.10` ('.' < digit). With mixed spellings
the gate therefore promotes from an OLDER RC: v1.0.0 = label bump of the superseded rc1 PASSES while rc.2 exists, and the
label bump of the latest rc.2 FAILS. Verbatim workflow steps on a local bare origin, synthetic keys, speclint stubbed with
the canonical NDJSON (vectors unchanged). Final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`.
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
import rc1lib23 as L  # noqa: E402
import rc1_gate_dryrun as H  # noqa: E402

WORK = Path(os.environ.get("POC_WORK", "/tmp/claude-1001/s/276296953222/scratchpad/R/poc-rcsel"))


def main() -> int:
    clone = L.shared_clone()
    rel = (clone / ".github/workflows/release.yml").read_text()
    line = next(ln.strip() for ln in rel.splitlines() if ln.strip().startswith("RC_TAG=$("))
    repo = WORK / "sortrepo"
    if WORK.exists():
        shutil.rmtree(WORK)
    repo.mkdir(parents=True)
    L.run(["git", "init", "-q", str(repo)])
    L.git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    sort_ok = True
    for tags, want in ((["v1.0.0-rc1", "v1.0.0-rc.2"], "v1.0.0-rc.2"), (["v1.0.0-rc9", "v1.0.0-rc.10"], "v1.0.0-rc.10")):
        for t in L.git(repo, "tag").split():
            L.git(repo, "tag", "-d", t)
        for t in tags:
            L.git(repo, "tag", t)
        got = subprocess.run(["bash", "--noprofile", "--norc", "-c", f'TAG=v1.0.0\n{line}\necho "$RC_TAG"'], cwd=str(repo), capture_output=True, text=True).stdout.strip()
        print(f"tags {tags}: workflow selects {got!r} (highest RC number: {want!r})")
        sort_ok &= got != want
    # end-to-end through the verbatim release.yml rc1_gate steps
    c = H.Ctx()
    c.work, c.clone = WORK, clone
    c.G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    c.K = WORK / "keys"
    L.gen_keys(c.K, ["go", "rust", "release"])
    c.shim = WORK / "shim"
    c.shim.mkdir(parents=True, exist_ok=True)
    (c.shim / "python3").write_text(f"#!/bin/bash\nexec \"{L.PY}\" \"$@\"\n")
    (c.shim / "python3").chmod(0o755)
    nd = L.canonical_ndjson(WORK)
    wf = L.WF(WORK, clone, "rcsel", c.K, L.honest_signers(c.K))
    c_rc1 = wf.commit("rc1", H.rc_release_mutator(c, "v1.0.0-rc1"))
    wf.tag("v1.0.0-rc1", c_rc1)

    def rc2(dev):          # rc.2 supersedes rc1 with a normative fix
        L.relabel(dev, "v1.0.0-rc1", "v1.0.0-rc.2", L.corpus_rels(c.G, dev))
        p = dev / "spec" / "SPEC-02-ledger-and-names.md"
        t = p.read_text(encoding="utf-8")
        i = t.index(" MUST ", 2000)
        p.write_text(t[:i] + " SHOULD " + t[i + 6:], encoding="utf-8")
        dg = L.digests(c.G, dev, "v1.0.0-rc.2")
        (dev / "conformance" / "independent-verification.json").write_text(json.dumps(L.build_manifest(c.K, "v1.0.0-rc.2", dg, L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")
    c_rc2 = wf.commit("rc.2 (normative fix)", rc2)
    wf.tag("v1.0.0-rc.2", c_rc2)
    res = {}
    for name, base_commit, from_tag in (("final-from-latest-rc.2", c_rc2, "v1.0.0-rc.2"), ("final-from-superseded-rc1", c_rc1, "v1.0.0-rc1")):
        def fin_mut(dev, base_commit=base_commit, from_tag=from_tag):
            for r in c.G.PINNED_NORMATIVE_FILES:       # final content = chosen RC content (main history keeps rc.2 as ancestor)
                (dev / r).write_bytes(L.run(["git", "-C", str(dev), "show", f"{base_commit}:{r}"]).stdout)
            H.final_mutator(c, from_tag, "v1.0.0")(dev)
        fc = wf.commit(name, fin_mut, base=c_rc2)
        wf.tag("v1.0.0", fc)
        r = H.release_job(c, wf, "v1.0.0", name, live=False, nd_cache=nd)
        last = [k for k in ("stage", "verify", "gate") if k in r][-1]
        res[name] = (r[last][0], L.last_line(r[last][1]))
        shutil.rmtree(r["runner"], ignore_errors=True)
        print(f"{name:28s} release.yml {last}: exit={res[name][0]} :: {res[name][1][:150]}")
    wf.cleanup()
    if sort_ok and res["final-from-latest-rc.2"][0] != 0 and res["final-from-superseded-rc1"][0] == 0:
        print("RESULT: CONFIRMED -- with tags v1.0.0-rc1 and v1.0.0-rc.2 the workflow promotes from rc1: a v1.0.0 that is a label bump of the "
              "superseded rc1 passes, the label bump of the latest rc.2 fails (also rc9 outranks rc.10)")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- sort_ok={sort_ok} res={res}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
