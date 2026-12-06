#!/usr/bin/env python3
"""
rc1_gate_dryrun.py - reusable end-to-end dry-run harness for tools/verify_rc1_gate.py
(SealLink v1.0.0-draft.22 cold pre-rc1 audit, slice R "R-rc1-gate").

Everything runs in throw-away copies under --work (default /tmp/claude-1001/s/461165892664/scratchpad/rc1gate).
The audited checkout is only cloned. The harness sets up everything itself:
  * a fresh clone at 20750efe02d677e7ec7922bb781577bebe9f4c81, and one tree per tag (v1.0.0-draft.22, v1.0.0-rc1,
    v1.0.0-rc.1, v1.0.0). Each tree gets ONLY the release-label rewrite the gate normalizes (plus GUIDE-01's informative
    Version line, which speclint's stale-version lint needs); an independent line diff proves nothing else changed;
  * fresh ssh-keygen ed25519 keys (go, rust, attackers, a CA pair, a local "release" signer);
  * conformance/implementer-signers, and conformance/independent-verification.json built from the tool's own digest
    functions. The manifest is cross-checked against an independent re-implementation and validated against
    conformance/schemas/independent-verification.schema.json. It is signed per CONFORMANCE.md §4.1 with
    `ssh-keygen -Y sign -n seallink-rc-attestation-v1`;
  * LIVE Python canonical NDJSON computed by running the workflow `run:` blocks verbatim:
    release.yml lint-job steps on an SSH-signed v1.0.0-rc1 tag (speclint full + --vectors-only + cmp + gate), and
    deploy-site.yml build-job steps on an SSH-signed v1.0.0 tag (origin/main speclint + gate). Both use a local bare
    "origin" whose `main` holds a test release key and the reviewed implementer-signers. The live NDJSON is cached by git tree
    id and python version (--force-live recomputes it).
Each scenario prints one line, PASS-as-expected / FAIL-as-expected / UNEXPECTED, followed by a final RESULT line.
"Expected" is what CONFORMANCE.md §4 / CHANGELOG D22-FIX-14/15 / the tool docstring promise. Every UNEXPECTED line
carries the finding ID it supports. A FAIL only counts as expected when the error message shows the intended check
fired (the `why` regex).

Re-run (from the repo root):
  /tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python \
      audit-artifacts/draft22-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun.py | tee /tmp/rc1_gate_dryrun.log
Options: --work DIR  --out JSON  --force-live  --fresh  --groups G0,G1,...
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402

TAGS = ["v1.0.0-draft.22", "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0"]
RESULTS: list[dict] = []
FLIP = lambda h: ("0" if h[0] != "0" else "1") + h[1:]  # noqa: E731


def record(group, sid, tag, desc, expect, rc, out, why=None, finding=None, note=None, data=None):
    observed = "PASS" if rc == 0 else "FAIL"
    held = observed == expect
    if held and why and not re.search(why, out, re.S):
        held = False
        note = (note or "") + f" [right outcome, wrong reason: /{why}/ not in output]"
    label = f"{observed}-as-expected" if held else "UNEXPECTED"
    RESULTS.append({"group": group, "id": sid, "tag": tag, "description": desc, "expected": expect, "observed": observed,
                    "rc": rc, "label": label, "finding": finding if not held else None, "note": note,
                    "message": L.last_line(out)[:600], "data": data})
    fid = f" <{finding}>" if (finding and not held) else ""
    print(f"{label:17s} [{group}] {sid:<46s} {tag:<17s} rc={rc}{fid} :: {desc} :: {L.last_line(out)[:150]}", flush=True)
    return held


def assert_rec(group, sid, desc, cond, detail="", finding=None, data=None):
    return record(group, sid, "-", desc, "PASS", 0 if cond else 1, detail or ("ok" if cond else "assertion failed"),
                  finding=finding, data=data)


# ======================================================================================================================
class Ctx:
    pass


def setup(args) -> Ctx:
    c = Ctx()
    c.work = Path(args.work).resolve()
    if args.fresh and (c.work / "h").exists():
        shutil.rmtree(c.work / "h")
    c.clone = L.ensure_clone(c.work, fresh=args.fresh)
    c.G = L.load_gate(c.clone / "tools" / "verify_rc1_gate.py")
    c.K = c.work / "h" / "keys"
    L.gen_keys(c.K, ["go", "rust", "rust2", "shared", "localrelease", "release", "att_go", "att_rust", "ca1", "ca2"])
    c.canon = L.canonical_ndjson(c.work)
    c.trees, c.relabel_counts = {}, {}
    for tag in TAGS:
        c.trees[tag], c.relabel_counts[tag] = L.make_tree(c.work, c.clone, tag, tag, c.G)
    c.rt = {tag: L.stage_runner(c.work, c.clone, f"runner-{tag}") for tag in TAGS}
    c.real_allowed = c.rt[TAGS[0]] / "ALLOWED_SIGNERS"
    c.shim = c.work / "h" / "shim"
    c.capture = c.work / "h" / "capture"
    c.capture.mkdir(parents=True, exist_ok=True)
    c.shim.mkdir(parents=True, exist_ok=True)
    (c.shim / "python3").write_text(
        "#!/bin/bash\n"
        f"\"{L.PY}\" \"$@\"; rc=$?\n"
        "if [ -n \"$SHIM_CAPTURE_DIR\" ]; then prev=\"\"; for a in \"$@\"; do "
        "if [ \"$prev\" = \"--emit-ndjson\" ] && [ -f \"$a\" ]; then cp -f \"$a\" \"$SHIM_CAPTURE_DIR/$(basename \"$a\")\"; fi; "
        "prev=\"$a\"; done; fi\nexit $rc\n")
    (c.shim / "python3").chmod(0o755)
    c.nd = {tag: c.canon for tag in TAGS}
    c.live = {}
    c.force_live = args.force_live
    return c


def sigfile(c, lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def honest(c) -> str:
    return L.honest_signers(c.K)


# ======================================================================================================================
def g0_integrity(c):
    G = c.G
    base_rels = L.corpus_rels(G, c.trees[TAGS[0]])
    contents = {}
    for tag in TAGS:
        t = c.trees[tag]
        rels = L.corpus_rels(G, t)
        assert_rec("G0", f"collector-41:{tag}", "tool collector enumerates exactly 41 files incl. the 17th schema",
                   len(rels) == 41 and "conformance/schemas/independent-verification.schema.json" in rels
                   and sum(r.endswith(".schema.json") for r in rels) == 17, f"n={len(rels)}", data={"n": len(rels)})
        dg = L.digests(G, t, tag)
        ind = L.indep_digests(t)
        contents[tag] = dg["normative_content_sha256"]
        assert_rec("G0", f"indep-digests:{tag}", "independent normative_tree/vectors/live digests == tool functions",
                   ind["normative_files"] == 41 and all(ind[k] == dg[k] for k in ("normative_tree_sha256", "vectors_tree_sha256", "vector_suite_sha256", "live_traces_sha256")),
                   json.dumps({k: dg[k] for k in ("normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256")}),
                   data={k: dg[k] for k in ("normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256")})
        if tag != TAGS[0]:
            exp = {"md_version": 14, "runners_title": 1, "registry_version": 10, "schema_id": 17, "conformance_schema_ref": 71, "guide_version": 1}
            assert_rec("G0", f"relabel-counts:{tag}", "relabel touched exactly 14 md + RUNNERS title + 10 registry + 17 $id + 71 $ref (+GUIDE-01)",
                       c.relabel_counts[tag] == exp, json.dumps(c.relabel_counts[tag]), data=c.relabel_counts[tag])
            d = L.label_only_diff(c.trees[TAGS[0]], t, base_rels)
            assert_rec("G0", f"label-only-diff:{TAGS[0]}->{tag}", "41 files differ ONLY on label lines (113 lines)",
                       not d["bad"] and d["lines_differing"] == 113 and d["files_differing"] == 41, json.dumps(d), data=d)
    assert_rec("G0", "content-sha-invariant", "normative_content_sha256 identical under all 4 tags (label-normalized)",
               len(set(contents.values())) == 1, json.dumps(contents), data=contents)
    d = L.label_only_diff(c.trees["v1.0.0-rc1"], c.trees["v1.0.0"], base_rels)
    other = []
    for p in sorted(c.trees["v1.0.0"].rglob("*")):
        rel = p.relative_to(c.trees["v1.0.0"]).as_posix()
        if rel.startswith(".git/") or rel == ".git" or not p.is_file() or rel in base_rels or rel == L.GUIDE_REL:
            continue
        q = c.trees["v1.0.0-rc1"] / rel
        if not q.is_file() or q.read_bytes() != p.read_bytes():
            other.append(rel)
    assert_rec("G0", "rc1-vs-final-only-labels", "rc1 and v1.0.0 roots: byte-identical outside the 113 label lines (+GUIDE-01 Version)",
               not d["bad"] and not other, json.dumps({"diff": d, "other_files_differing": other[:10]}))
    # non-git mode (exported tree without .git) gives the same 41 files and digests
    exp = c.work / "h" / "trees" / "export-final"
    if exp.exists():
        shutil.rmtree(exp)
    shutil.copytree(c.trees["v1.0.0"], exp, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    r1, r2 = L.corpus_rels(G, exp), L.corpus_rels(G, c.trees["v1.0.0"])
    d1, d2 = L.digests(G, exp, "v1.0.0"), L.digests(G, c.trees["v1.0.0"], "v1.0.0")
    assert_rec("G0", "non-git-collector", "non-git (export) collector == git ls-files collector (41) with equal digests",
               r1 == r2 and d1 == d2, f"n={len(r1)}")
    shutil.rmtree(exp)
    # CONFORMANCE.md §4.1 golden example
    t = (c.trees[TAGS[0]] / "CONFORMANCE.md").read_text(encoding="utf-8")
    sec = t[t.index("### 4.1"):]
    blocks = re.findall(r"```(?:text|json)\n(.*?)\n\s*```", sec, re.S)
    signer, pl = blocks[1].strip(), blocks[2].strip()
    sig = "\n".join(x.strip() for x in blocks[3].strip().splitlines())
    gd = c.work / "h" / "golden"
    gd.mkdir(parents=True, exist_ok=True)
    (gd / "signers").write_text(signer + "\n")
    (gd / "p.sig").write_text(sig + "\n")
    p = L.run(["ssh-keygen", "-Y", "verify", "-f", gd / "signers", "-I", "example-go@test.invalid", "-n", L.NS, "-s", gd / "p.sig"],
              inp=(pl + "\n").encode(), check=False)
    assert_rec("G0", "golden-4.1", "CONFORMANCE.md §4.1 golden payload sha 4dda6b71… verifies with ssh-keygen -Y verify",
               p.returncode == 0 and L.sha((pl + "\n").encode()) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6",
               (p.stdout + p.stderr).decode().strip())
    # independent payload == tool payload
    dg = L.digests(G, c.trees["v1.0.0-rc1"], "v1.0.0-rc1")
    mine = L.payload("v1.0.0-rc1", "go", L.IMPL["go"]["repo_commit"], L.IMPL["go"]["toolchain"], L.CANON_ROWS, L.CANON_SHA, dg)
    tool = G.canonical_attestation_payload(tag="v1.0.0-rc1", language="go", repo_commit=L.IMPL["go"]["repo_commit"],
                                           toolchain=L.IMPL["go"]["toolchain"], total_cases=L.CANON_ROWS,
                                           canonical_ndjson_sha256=L.CANON_SHA, normative_tree_sha256=dg["normative_tree_sha256"],
                                           normative_content_sha256=dg["normative_content_sha256"],
                                           vectors_tree_sha256=dg["vectors_tree_sha256"], live_traces_sha256=dg["live_traces_sha256"])
    assert_rec("G0", "payload-11-fields", "independent §4.1 payload (11 fields, sorted compact JSON + LF) == tool payload",
               mine == tool and len(json.loads(mine)) == 11 and mine.endswith(b"}\n"), mine.decode().strip()[:120])


# ======================================================================================================================
def g1_live_workflows(c):
    """Verbatim workflow run: blocks, LIVE speclint, SSH-signed tags against a local origin/main."""
    G = c.G
    # ---------------- W0: release.yml lint job on v1.0.0-rc1 ----------------
    tag = "v1.0.0-rc1"
    wf = L.wf_origin(c.work, c.clone, "w0-release-rc1", c.K, honest(c))

    def mut(dev):
        L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(G, dev))
        dg = L.digests(G, dev, tag)
        man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS)
        (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
    L.wf_tag(wf, tag, mut)
    r = L.wf_runner(wf, tag, "w0")
    rt = wf["base"] / "RUNNER_TEMP"
    rt.mkdir()
    cap = wf["base"] / "capture"
    cap.mkdir()
    env = {"TAG": tag, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output"), "SHIM_CAPTURE_DIR": str(cap)}
    yml = r / ".github" / "workflows" / "release.yml"
    logs = wf["base"] / "logs"
    s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS["verify_tag"])
    rc, out = L.run_step(s, r, env, c.shim, "verify_tag", logs)
    record("G1", "W0-release.yml:verify_tag", tag, f"release.yml:{a}-{b} SSH tag signature vs origin/main ALLOWED_SIGNERS + Tag<->labels",
           "PASS", rc, out, why=r"OK: Tag v1\.0\.0-rc1 matches all specs and 17 schema")
    key = L.sha(f"{L.tree_id(r)}|{sys.version}|release-speclint".encode())[:24]
    cdir = c.work / "h" / "cache"
    cdir.mkdir(parents=True, exist_ok=True)
    cached_nd = cdir / f"w0-{key}.ndjson"
    s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS["speclint"])
    if cached_nd.exists() and not c.force_live:
        shutil.copyfile(cached_nd, rt / "sl-rel-py.ndjson")
        meta = json.loads((cdir / f"w0-{key}.json").read_text())
        record("G1", "W0-release.yml:speclint(LIVE,cached)", tag, f"release.yml:{a}-{b} reused cached LIVE run from {meta['when']} ({meta['seconds']:.0f}s)",
               "PASS", 0, "cached")
    else:
        t0 = time.time()
        rc, out = L.run_step(s, r, env, c.shim, "speclint", logs)
        dt = time.time() - t0
        record("G1", "W0-release.yml:speclint(LIVE)", tag, f"release.yml:{a}-{b} LIVE speclint full + --vectors-only + cmp ({dt:.0f}s)",
               "PASS", rc, out + f"\nexit={rc}")
        if rc == 0:
            shutil.copyfile(rt / "sl-rel-py.ndjson", cached_nd)
            (cdir / f"w0-{key}.json").write_text(json.dumps({"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": dt}))
    nd = rt / "sl-rel-py.ndjson"
    ndb = nd.read_bytes() if nd.exists() else b""
    record("G1", "W0-live-ndjson-canonical", tag, "live NDJSON sha256 == d4f6c325… and 3148 rows (byte-identical to the lead's canonical)",
           "PASS", 0 if (L.sha(ndb) == L.CANON_SHA and len(ndb.splitlines()) == L.CANON_ROWS) else 1, f"sha={L.sha(ndb)} rows={len(ndb.splitlines())}")
    if L.sha(ndb) == L.CANON_SHA:
        c.nd["v1.0.0-rc1"] = cached_nd if cached_nd.exists() else c.canon
        c.live["v1.0.0-rc1"] = str(cached_nd)
    s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS["gate"])
    rc, out = L.run_step(s, r, env, c.shim, "gate", logs)
    record("G1", "W0-release.yml:gate(e2e)", tag, f"release.yml:{a}-{b} origin/main verify_rc1_gate.py on LIVE NDJSON, origin/main implementer-signers",
           "PASS", rc, out, why=r"OK: Non-draft RC/Final gate passed for v1\.0\.0-rc1 \(cases=3148, ndjson=d4f6c32509874316")
    L.wf_cleanup(wf)

    # ---------------- W0b: deploy-site.yml build job on v1.0.0 ----------------
    tag = "v1.0.0"
    wf = L.wf_origin(c.work, c.clone, "w0b-deploy-final", c.K, honest(c))

    def mut2(dev):
        L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(G, dev))
        dg = L.digests(G, dev, tag)
        man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS)
        (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
    commit = L.wf_tag(wf, tag, mut2)
    r = L.wf_runner(wf, tag, "w0b")
    rt = wf["base"] / "RUNNER_TEMP"
    rt.mkdir()
    cap = wf["base"] / "capture"
    cap.mkdir()
    env = {"RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output"), "INPUT_VERSION": tag, "INPUT_TAG_COMMIT": commit,
           "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag, "SHIM_CAPTURE_DIR": str(cap)}
    yml = r / ".github" / "workflows" / "deploy-site.yml"
    logs = wf["base"] / "logs"
    for k in ("stage", "resolve"):
        s, a, b = L.extract_run_block(yml, L.DEPLOY_STEPS[k])
        rc, out = L.run_step(s, r, env, c.shim, k, logs)
        record("G1", f"W0b-deploy-site.yml:{k}", tag, f"deploy-site.yml:{a}-{b}", "PASS", rc, out,
               why=(r"OK: Tag v1\.0\.0 matches all specs and 17 schema" if k == "resolve" else None))
    ver = L.read_output(rt / "gh_output").get("version", "")
    env["TAG"] = ver
    key = L.sha(f"{L.tree_id(r)}|{sys.version}|deploy-speclint".encode())[:24]
    cached_nd = cdir / f"w0b-{key}.ndjson"
    s, a, b = L.extract_run_block(yml, L.DEPLOY_STEPS["gate"])
    if cached_nd.exists() and not c.force_live:
        # cached: replace the staged origin/main speclint by a stub that re-emits the cached LIVE output
        (rt / "trusted" / "tools" / "speclint.py").write_text(
            f"import shutil,sys\nshutil.copyfile({str(cached_nd)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")
        meta = json.loads((cdir / f"w0b-{key}.json").read_text())
        note = f"cached LIVE run from {meta['when']} ({meta['seconds']:.0f}s)"
    else:
        note = "LIVE origin/main speclint"
    t0 = time.time()
    rc, out = L.run_step(s, r, env, c.shim, "gate", logs)
    dt = time.time() - t0
    if not cached_nd.exists() and (cap / "sl-ds-py.ndjson").exists() and L.sha((cap / "sl-ds-py.ndjson").read_bytes()) == L.CANON_SHA:
        shutil.copyfile(cap / "sl-ds-py.ndjson", cached_nd)
        (cdir / f"w0b-{key}.json").write_text(json.dumps({"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": dt}))
    capb = (cap / "sl-ds-py.ndjson").read_bytes() if (cap / "sl-ds-py.ndjson").exists() else b""
    record("G1", "W0b-deploy-site.yml:gate(e2e)", ver, f"deploy-site.yml:{a}-{b} {note}; origin/main gate + implementer-signers ({dt:.0f}s)",
           "PASS", rc, out, why=r"OK: Non-draft RC/Final gate passed for v1\.0\.0 \(cases=3148, ndjson=d4f6c32509874316")
    record("G1", "W0b-live-ndjson-canonical", ver, "deploy-site live NDJSON sha256 == d4f6c325…, 3148 rows",
           "PASS", 0 if L.sha(capb) == L.CANON_SHA and len(capb.splitlines()) == L.CANON_ROWS else 1, f"sha={L.sha(capb)}")
    if cached_nd.exists():
        c.nd["v1.0.0"] = cached_nd
        c.live["v1.0.0"] = str(cached_nd)
    L.wf_cleanup(wf)


# ======================================================================================================================
def corrupt_sig(armored: str) -> str:
    lines = armored.strip().splitlines()
    body = bytearray(base64.b64decode("".join(lines[1:-1])))
    body[-1] ^= 0x01
    b64 = base64.b64encode(bytes(body)).decode()
    return "\n".join([lines[0]] + [b64[i:i + 70] for i in range(0, len(b64), 70)] + [lines[-1]]) + "\n"


def g2_tag_matrix(c):
    G = c.G
    for tag in TAGS:
        tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
        ndb = nd.read_bytes()
        nsha, ntot = L.sha(ndb), len(ndb.splitlines())
        dg = L.digests(G, tree, tag)
        base = L.build_manifest(c.K, tag, dg, nsha, ntot)
        errs = L.schema_errors(tree, base)
        assert_rec("G2", f"manifest-schema-valid:{tag}", "synthetic manifest validates against the closed schema (harness-side)", not errs, "; ".join(errs[:3]))
        H = honest(c)

        def gate(man="keep", sig=H, **kw):
            return L.gate_cli(rt, tree, tag, kw.pop("ndjson", nd), manifest=man, imp_signers=sig, **kw)

        def rec(sid, desc, expect, res, why=None, finding=None, note=None):
            return record("G2", sid, tag, desc, expect, res[0], res[1], why=why, finding=finding, note=note)

        def mut(fn):
            d = copy.deepcopy(base)
            fn(d)
            return d

        def resign(d, lang, *, key=None, ptag=None, plang=None, rc_=None, tc=None, tot=None, nds=None, dig_=None, extra=None,
                   drop=(), ns=L.NS, raw=None):
            i = 0 if lang == "go" else 1
            e = d["implementations"][i]
            p = raw if raw is not None else L.payload(ptag or tag, plang or lang, rc_ if rc_ is not None else e["repo_commit"],
                                                      tc if tc is not None else e["toolchain"], tot if tot is not None else e["total_cases"],
                                                      nds or nsha, dig_ or dg, extra=extra, drop=drop)
            e["attestation_sig"] = L.sign(c.K, key or L.IMPL[lang]["key"], p, ns=ns)
            return d

        OKRE = rf"OK: Non-draft RC/Final gate passed for {re.escape(tag)} \(cases={ntot}"
        rec("T00-valid", "valid distinct go+rust attestations (no --skip-if-draft)", "PASS", gate(base), why=OKRE)
        if tag == L.BASE_TAG:
            rec("T01-valid+skip", "--skip-if-draft on a draft tag skips (exit 0)", "PASS", gate(base, skip_if_draft=True), why="skipped")
            rec("T02-noman+skip", "--skip-if-draft, NO manifest, draft tag -> skip", "PASS", gate(None, skip_if_draft=True), why="skipped")
            rec("T02b-garbage+skip", "--skip-if-draft, garbage manifest, draft tag -> skip (documented)", "PASS", gate("{not json", skip_if_draft=True), why="skipped")
        else:
            rec("T01-valid+skip", "--skip-if-draft does NOT skip a non-draft tag; full gate passes", "PASS", gate(base, skip_if_draft=True), why=OKRE)
            rec("T02-noman+skip", "--skip-if-draft, NO manifest, non-draft tag -> fail closed", "FAIL", gate(None, skip_if_draft=True), why="requires .*independent-verification.json")
        rec("T03-noman", "no manifest (no flag)", "FAIL", gate(None), why="requires .*independent-verification.json")
        other = {"v1.0.0-rc1": "v1.0.0-rc.1", "v1.0.0-rc.1": "v1.0.0-rc1", "v1.0.0": "v1.0.0-rc1", L.BASE_TAG: "v1.0.0-rc1"}[tag]
        rec("T04-man-tag-other", f"manifest tag={other} (other spelling) vs --tag", "FAIL", gate(mut(lambda d: d.__setitem__("tag", other))), why="tag mismatch")
        # CLI tag consistent with manifest+signatures but NOT with the tree labels
        d = mut(lambda d: d.__setitem__("tag", other))
        for lang in ("go", "rust"):
            resign(d, lang, ptag=other)
        rec("T05-labels-vs-tag", f"--tag {other} + manifest/sigs for {other}, tree labelled {tag}", "FAIL",
            L.gate_cli(rt, tree, other, nd, manifest=d, imp_signers=H), why="metadata mismatch|Schema \\$id mismatch|line 1 tag mismatch")
        rec("T06-norm-tree", "normative_tree_sha256 flipped", "FAIL", gate(mut(lambda d: d.__setitem__("normative_tree_sha256", FLIP(d["normative_tree_sha256"])))), why="normative_tree_sha256 mismatch")
        rec("T07-norm-content", "normative_content_sha256 flipped", "FAIL", gate(mut(lambda d: d.__setitem__("normative_content_sha256", FLIP(d["normative_content_sha256"])))), why="normative_content_sha256 mismatch")
        rec("T08-vec-tree", "vectors_tree_sha256 flipped", "FAIL", gate(mut(lambda d: d.__setitem__("vectors_tree_sha256", FLIP(d["vectors_tree_sha256"])))), why="vectors_tree_sha256 mismatch")
        rec("T09-vec-suite", "vector_suite_sha256[security-conformance.json] flipped", "FAIL",
            gate(mut(lambda d: d["vector_suite_sha256"].__setitem__("security-conformance.json", FLIP(d["vector_suite_sha256"]["security-conformance.json"])))), why="vector_suite_sha256 does not match")
        rec("T10-live-traces", "live_traces_sha256 flipped", "FAIL", gate(mut(lambda d: d.__setitem__("live_traces_sha256", FLIP(d["live_traces_sha256"])))), why="live_traces_sha256 mismatch")
        rec("T11-nd-sha-entry", "rust canonical_ndjson_sha256 flipped", "FAIL",
            gate(mut(lambda d: d["implementations"][1].__setitem__("canonical_ndjson_sha256", FLIP(nsha)))), why="canonical_ndjson_sha256")
        nd1 = c.work / "h" / "nd-1byte.ndjson"
        nd1.write_bytes(ndb.replace(b'"ok":true', b'"ok":tRue', 1))
        rec("T12-nd-file-1byte", "live NDJSON differs by 1 byte from the attested one", "FAIL", gate(base, ndjson=nd1), why="canonical_ndjson_sha256")
        for sid, tot in (("T13-total+1", ntot + 1), ("T14-total-1", ntot - 1)):
            d = mut(lambda d: [e.__setitem__("total_cases", tot) for e in d["implementations"]])
            resign(d, "go")
            resign(d, "rust")
            rec(sid, f"total_cases={tot} (consistently signed) vs live {ntot}", "FAIL", gate(d), why="total_cases")
        rec("T15-total-str", 'total_cases "3148" (string)', "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("total_cases", str(ntot)))),
            why="is not of type 'integer'|total_cases")
        rec("T16-total-float", "total_cases 3148.0 (JSON number with fraction .0)", "FAIL",
            gate(json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', f'"total_cases": {ntot}.0', 1)), why="total_cases")
        rec("T17-total-bool", "total_cases true", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("total_cases", True))), why="total_cases|is not of type")
        rec("T18-status-fail", "rust status=fail", "FAIL", gate(mut(lambda d: d["implementations"][1].__setitem__("status", "fail"))), why="'pass' was expected|missing passing")
        rec("T19-status-PASS", "go status=PASS", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("status", "PASS"))), why="'pass' was expected|missing passing")
        rec("T20-status-missing", "go status missing", "FAIL", gate(mut(lambda d: d["implementations"][0].pop("status"))), why="'status' is a required property|missing passing")
        rec("T21-no-rust", "rust entry missing (only go)", "FAIL", gate(mut(lambda d: d.__setitem__("implementations", d["implementations"][:1]))), why="is too short|missing passing 'rust'")
        rec("T22-dup-go", "duplicate go entry (+rust)", "FAIL", gate(mut(lambda d: d["implementations"].append(copy.deepcopy(d["implementations"][0])))), why="Duplicate language entry")
        rec("T23-no-go", "go entry replaced by a 2nd rust", "FAIL", gate(mut(lambda d: d.__setitem__("implementations", [d["implementations"][1], d["implementations"][1]]))), why="Duplicate language entry|missing passing 'go'")
        good = L.IMPL["go"]["repo_commit"]
        for sid, val in (("39hex", good[:39]), ("41hex", good + "0"), ("upper", good.upper()), ("nonhex", good[:39] + "g"),
                         ("64hex", "ab" * 32), ("empty", ""), ("lf", good + "\n"), ("space", " " + good)):
            d = mut(lambda d: d["implementations"][0].__setitem__("repo_commit", val))
            resign(d, "go", rc_=val)
            rec(f"T24-repo_commit-{sid}", f"go repo_commit {sid!r} (signed consistently)", "FAIL", gate(d),
                why="does not match|is too short|is too long|should be non-empty|40-lowercase-hex|non-empty 'repo_commit'|is not valid under")
            if tag == "v1.0.0-rc1":  # same probes without jsonschema, to show the code-level check alone holds
                rec(f"T24-repo_commit-{sid}-noschema", f"[python -I -S: jsonschema unavailable] go repo_commit {sid!r}", "FAIL",
                    gate(d, pyflags=("-I", "-S")), why="40-lowercase-hex|non-empty 'repo_commit'")
        for sid, ns in (("git", "git"), ("seallink-v1", "seallink-v1"), ("rc-attestation-v2", "seallink-rc-attestation-v2")):
            d = resign(copy.deepcopy(base), "go", ns=ns)
            rec(f"T25-namespace-{sid}", f"go attestation signed under namespace {ns!r}", "FAIL", gate(d), why="verification failed")
        rec("T27-sig-stale-ndjson", "go sig over payload with a different ndjson digest", "FAIL", gate(resign(copy.deepcopy(base), "go", nds=FLIP(nsha))), why="verification failed")
        rec("T28-sig-other-tag", f"go sig over payload for tag {other}", "FAIL", gate(resign(copy.deepcopy(base), "go", ptag=other)), why="verification failed")
        rec("T29-sig-other-lang", "rust key signs a language=go payload (rust entry)", "FAIL", gate(resign(copy.deepcopy(base), "rust", plang="go")), why="verification failed")
        rec("T29b-sig-other-commit", "go sig over a different repo_commit", "FAIL", gate(resign(copy.deepcopy(base), "go", rc_="f" * 40)), why="verification failed")
        rec("T30-payload-extra", "go sig over a 12-field payload (+\"principal\")", "FAIL", gate(resign(copy.deepcopy(base), "go", extra={"principal": L.IMPL["go"]["principal"]})), why="verification failed")
        rec("T31-payload-10-field", "go sig over the draft.21-style 10-field payload (no normative_content_sha256)", "FAIL",
            gate(resign(copy.deepcopy(base), "go", drop=("normative_content_sha256",))), why="verification failed")
        canon_p = L.payload(tag, "go", L.IMPL["go"]["repo_commit"], L.IMPL["go"]["toolchain"], ntot, nsha, dg)
        obj = json.loads(canon_p)
        for sid, raw in (("noLF", canon_p[:-1]), ("CRLF", canon_p[:-1] + b"\r\n"),
                         ("pretty", (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()),
                         ("unsorted", (json.dumps(dict(reversed(list(obj.items()))), separators=(",", ":")) + "\n").encode()),
                         ("spaces", (json.dumps(obj, sort_keys=True) + "\n").encode())):
            rec(f"T32-payload-{sid}", f"go sig over a non-canonical encoding ({sid})", "FAIL", gate(resign(copy.deepcopy(base), "go", raw=raw)), why="verification failed")
        # ---- distinct signer / key separation (D22-FIX-15) ----
        lines_same = [L.signer_line(L.IMPL["go"]["principal"], c.K, "shared"), L.signer_line(L.IMPL["rust"]["principal"], c.K, "shared")]
        d = resign(resign(copy.deepcopy(base), "go", key="shared"), "rust", key="shared")
        rec("T36-one-key-both", "ONE ssh key (two principals) attests go and rust", "FAIL", gate(d, sig=sigfile(c, lines_same)), why="share an SSH public key")
        d = mut(lambda d: d["implementations"][1].__setitem__("attestation_principal", L.IMPL["go"]["principal"]))
        resign(d, "rust", key="go")
        rec("T37-one-principal", "ONE principal (go) attests both (rust payload signed by the go key)", "FAIL", gate(d), why="distinct principals")
        lines_sh = honest(c).strip().split("\n") + [L.signer_line(L.IMPL["go"]["principal"], c.K, "shared"), L.signer_line(L.IMPL["rust"]["principal"], c.K, "shared")]
        rec("T38-shared-among-several", "go{go,shared} rust{rust,shared}: principals share one key among several", "FAIL", gate(base, sig=sigfile(c, lines_sh)), why="share an SSH public key")
        both = f'{L.IMPL["go"]["principal"]},{L.IMPL["rust"]["principal"]}'
        d = resign(resign(copy.deepcopy(base), "go", key="shared"), "rust", key="shared")
        rec("T39-one-line-two-principals", "single line 'go,rust <key>' signs both", "FAIL", gate(d, sig=sigfile(c, [L.signer_line(both, c.K, "shared")])), why="share an SSH public key")
        rel_go = c.work / "h" / "allowed+go"
        rel_go.write_text(c.real_allowed.read_text() + f'go-impl-is-release@seallink.invalid namespaces="git" {L.pub(c.K, "go")}\n')
        rec("T40-go-key-in-ALLOWED", "go implementer key also listed in release ALLOWED_SIGNERS (valid sigs)", "FAIL", gate(base, rel_signers=rel_go), why="MUST NOT reuse")
        rel_rust = c.work / "h" / "allowed+rust"
        rel_rust.write_text(c.real_allowed.read_text() + f'rust-impl-is-release@seallink.invalid namespaces="git" {L.pub(c.K, "rust")}\n')
        rec("T41-rust-key-in-ALLOWED", "rust implementer key also listed in release ALLOWED_SIGNERS (valid sigs)", "FAIL", gate(base, rel_signers=rel_rust), why="MUST NOT reuse")
        realkey = " ".join(c.real_allowed.read_text().strip().splitlines()[-1].split()[-2:])
        rec("T42-maintainer-key-appended", "real maintainer key appended to implementer-signers", "FAIL",
            gate(base, sig=H + f'extra@seallink.invalid namespaces="{L.NS}" {realkey}\n'), why="MUST NOT reuse")
        rec("T43-no-implementer-signers", "implementer-signers file missing", "FAIL", gate(base, sig=None), why="Missing required conformance/implementer-signers")
        rec("T44-empty-signers", "implementer-signers has only comments", "FAIL", gate(base, sig="# nothing\n\n"), why="zero valid SSH signer keys")
        rec("T45-malformed-signers", "implementer-signers line without key material", "FAIL", gate(base, sig=H + "broken@x ssh-ed25519\n"), why="Malformed|Missing SSH keytype")
        rec("T46-undeclared-principal", "go principal not declared in implementer-signers", "FAIL",
            gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", "nobody@seallink.invalid"))), why="not declared")
        rec("T47-unlisted-key", "rust attestation signed by an unlisted key", "FAIL", gate(resign(copy.deepcopy(base), "rust", key="rust2")), why="verification failed")
        rec("T48-corrupt-sig", "go SSHSIG last byte flipped (armor intact)", "FAIL",
            gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", corrupt_sig(d["implementations"][0]["attestation_sig"])))), why="verification failed")
        rec("T49-sig-swap", "go signature placed in the rust entry", "FAIL",
            gate(mut(lambda d: d["implementations"][1].__setitem__("attestation_sig", d["implementations"][0]["attestation_sig"]))), why="verification failed")
        rec("T50-unarmored", "attestation_sig not armored", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", "A" * 80))), why="does not match|malformed armored")
        rec("T51-principal-ws", "attestation_principal contains whitespace", "FAIL",
            gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", L.IMPL["go"]["principal"] + " x"))), why="does not match|Invalid attestation_principal")
        lines_ns = [L.signer_line(L.IMPL["go"]["principal"], c.K, "go", opts='namespaces="git"'), L.signer_line(L.IMPL["rust"]["principal"], c.K, "rust")]
        rec("T52-key-restricted-git-ns", "go key restricted to namespaces=\"git\" in implementer-signers", "FAIL", gate(base, sig=sigfile(c, lines_ns)), why="verification failed")
        empty = c.work / "h" / "empty.ndjson"
        empty.write_bytes(b"")
        rec("T53-empty-ndjson", "live NDJSON empty (py_total=0)", "FAIL", gate(base, ndjson=empty), why="empty")
        rec("T54-missing-ndjson", "live NDJSON path missing", "FAIL", gate(base, ndjson=c.work / "h" / "does-not-exist.ndjson"), why="Missing live Python canonical NDJSON")
        rec("T55-manifest-array", "manifest is a JSON array", "FAIL", gate("[]"), why="is not of type 'object'|must contain a JSON object")
        rec("T56-manifest-invalid-json", "manifest is not JSON", "FAIL", gate("{"), why="Invalid JSON")
        rec("T57-manifest-bom", "manifest with UTF-8 BOM", "FAIL", gate(("﻿" + json.dumps(base)).encode("utf-8")), why="Invalid JSON")
        rec("T58-extra-top", "extra top-level manifest property", "FAIL", gate(mut(lambda d: d.__setitem__("note", "x"))), why="Additional properties")
        rec("T59-extra-impl", "extra property inside go entry", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("ci_url", "x"))), why="Additional properties")
        rec("T60-third-entry-bad-lang", "third entry with language 'Go'", "FAIL",
            gate(mut(lambda d: d["implementations"].append(dict(d["implementations"][0], language="Go")))), why="does not match")
        rec("T61-17-entries", "17 implementation entries", "FAIL",
            gate(mut(lambda d: d["implementations"].extend([dict(d["implementations"][0], language=f"x{i}") for i in range(15)]))), why="is too long")
        d = mut(lambda d: d["implementations"][0].__setitem__("toolchain", "go1.24.0\nlinux/amd64"))
        resign(d, "go", tc="go1.24.0\nlinux/amd64")
        rec("T62-toolchain-newline", "toolchain with an embedded LF (signed consistently)", "FAIL", gate(d), why="should not be valid under|is not valid under")
        rec("T64-total-nan", "total_cases NaN", "FAIL", gate(json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', '"total_cases": NaN', 1)), why="total_cases|is not of type")
        dup = json.dumps(base, indent=2).replace('{\n  "tag":', '{\n  "tag": "v9.9.9-bogus",\n  "tag":', 1)
        rec("T63-dup-json-key(obs)", "duplicate 'tag' key (first bogus, last correct): last wins (observation)", "PASS", gate(dup), why=OKRE,
            note="JSON duplicate keys silently accepted; the gate itself is consistent (last-wins)")
        # symlinks on gate inputs
        mp = tree / "conformance" / "independent-verification.json"
        real = c.work / "h" / "manifest-real.json"
        real.write_text(json.dumps(base, indent=2))
        if mp.exists() or mp.is_symlink():
            mp.unlink()
        mp.symlink_to(real)
        rec("T65-manifest-symlink", "independent-verification.json is a symlink", "FAIL", gate("keep"), why="Symlink forbidden")
        mp.unlink()
        isp = rt / "implementer-signers"
        realsig = c.work / "h" / "signers-real"
        realsig.write_text(H)
        if isp.exists():
            isp.unlink()
        isp.symlink_to(realsig)
        rec("T66-signers-symlink", "implementer-signers is a symlink", "FAIL", gate(base, sig=False), why="Symlink forbidden")
        isp.unlink()
        rs = c.work / "h" / "allowed-link"
        if rs.exists() or rs.is_symlink():
            rs.unlink()
        rs.symlink_to(c.real_allowed)
        rec("T67-allowed-symlink", "ALLOWED_SIGNERS is a symlink", "FAIL", gate(base, rel_signers=rs), why="Symlink forbidden")
        ndl = c.work / "h" / "nd-link.ndjson"
        if ndl.exists() or ndl.is_symlink():
            ndl.unlink()
        ndl.symlink_to(nd)
        rec("T68-ndjson-symlink", "live NDJSON path is a symlink", "FAIL", gate(base, ndjson=ndl), why="Symlink forbidden")
        gate(base)  # leave a valid manifest in place


# ======================================================================================================================
def pick_flip(rel: str, data: bytes, skip: int = 0) -> int:
    text = data.decode("utf-8")
    lines = text.split("\n")
    starts, o = [], 0
    for ln in lines:
        starts.append(o)
        o += len(ln.encode("utf-8")) + 1
    n = len(lines)
    found = 0
    order = list(range(n // 2, n)) + list(range(0, n // 2))
    if rel.endswith(".json"):  # semantically inert flips: inside "description"/"title" string values first
        order = [i for i in order if re.search(r'"(description|title)"\s*:\s*"', lines[i])] + order
    for i in order:
        ln = lines[i]
        if L.label_line(rel, ln) or "seallink.org/releases" in ln or (rel == "vectors/RUNNERS.md" and i == 0):
            continue
        b = ln.encode("utf-8")
        start = 0
        m = re.search(rb'"(description|title)"\s*:\s*"', b) if rel.endswith(".json") else None
        if m:
            start = m.end()
        for j in range(start, len(b)):
            if 0x61 <= b[j] <= 0x7A:
                if found == skip:
                    return starts[i] + j
                found += 1
                break
    raise RuntimeError(f"no flip position in {rel}")


def g3_promotion(c):
    G = c.G
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    rc_root, root = c.trees[rc_tag], c.trees[fin]
    rt = c.rt[fin]
    nd = c.nd[fin]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    rc_dg = L.digests(G, rc_root, rc_tag)
    rc_man = L.build_manifest(c.K, rc_tag, rc_dg, nsha, ntot)
    rc_mp = rc_root / "conformance" / "independent-verification.json"
    rc_mp.write_text(json.dumps(rc_man, indent=2) + "\n")
    fin_dg = L.digests(G, root, fin)
    fin_man = L.build_manifest(c.K, fin, fin_dg, nsha, ntot)
    assert_rec("G3", "rc1-final-content-equal", "rc1 and v1.0.0 manifests: normative_content/vectors/live equal, normative_tree differs",
               rc_dg["normative_content_sha256"] == fin_dg["normative_content_sha256"] and rc_dg["vectors_tree_sha256"] == fin_dg["vectors_tree_sha256"]
               and rc_dg["live_traces_sha256"] == fin_dg["live_traces_sha256"] and rc_dg["normative_tree_sha256"] != fin_dg["normative_tree_sha256"],
               json.dumps({"rc_tree": rc_dg["normative_tree_sha256"][:16], "final_tree": fin_dg["normative_tree_sha256"][:16]}))
    OKP = r"OK: Promotion verified \(v1\.0\.0-rc1 -> v1\.0\.0, 41 normative files zero-diff"
    OKG = rf"OK: Non-draft RC/Final gate passed for v1\.0\.0 \(cases={ntot}"

    def prom_only(extra=(), rcdir=rc_root):
        p = L.run([L.PY, "-I", rt / "verify_rc1_gate.py", "--tag", fin, "--root", ".", "--promotion-only", "--promoted-from", rcdir, *extra],
                  cwd=root, check=False)
        return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()

    def full(man, extra=(), rcdir=rc_root):
        return L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rcdir), *extra])

    record("G3", "P00-promotion-only", fin, "--promotion-only --promoted-from <rc1 root>: labels-only promotion", "PASS", *prom_only(), why=OKP)
    record("G3", "P01-full+promoted-from", fin, "full v1.0.0 gate + --promoted-from <rc1 root>", "PASS", *full(fin_man), why=OKG)
    record("G3", "P02-explicit-rc-tag", fin, "--promoted-from-tag v1.0.0-rc1 explicit", "PASS", *full(fin_man, ["--promoted-from-tag", rc_tag]), why=OKG)
    record("G3", "P03-wrong-rc-tag", fin, "--promoted-from-tag v1.0.0-rc2 (labels say rc1)", "FAIL", *full(fin_man, ["--promoted-from-tag", "v1.0.0-rc2"]), why="metadata mismatch|Schema \\$id mismatch|tag mismatch")
    record("G3", "P04-from-rc.1", fin, "--promotion-only from the v1.0.0-rc.1 root (auto-detected via CONFORMANCE.md)", "PASS",
           *prom_only(rcdir=c.trees["v1.0.0-rc.1"]), why=r"OK: Promotion verified \(v1\.0\.0-rc\.1 -> v1\.0\.0")
    # ---- 41 x 1-byte flips outside labels in the v1.0.0 root ----
    rels = L.corpus_rels(G, root)
    assert_rec("G3", "flip-set-41", "flip set = tool collector output, 41 files incl. independent-verification.schema.json",
               len(rels) == 41 and "conformance/schemas/independent-verification.schema.json" in rels, f"n={len(rels)}")
    n_po = n_full = 0
    illustrated = False
    for rel in rels:
        p = root / rel
        orig = p.read_bytes()
        k = 0
        while True:
            pos = pick_flip(rel, orig, k)
            new = bytearray(orig)
            new[pos] ^= 0x20
            new = bytes(new)
            try:
                if rel.endswith(".json"):
                    json.loads(new)
                G.normalize_normative_file(rel, new, fin)
                break
            except Exception:
                k += 1
        p.write_bytes(new)
        try:
            why = rf"Promotion diff detected outside exact release-label metadata fields \(v1\.0\.0-rc1 -> v1\.0\.0\): \['{re.escape(rel)}'\]"
            ok1 = record("G3", f"F41-promo-only:{rel}", fin, f"1-byte flip @{pos} 0x{orig[pos]:02x}->0x{new[pos]:02x}", "FAIL", *prom_only(), why=why)
            dg = L.digests(G, root, fin)
            man = L.build_manifest(c.K, fin, dg, nsha, ntot)  # FRESH valid v1.0.0 attestations over the modified tree
            ok2 = record("G3", f"F41-full-gate:{rel}", fin, "same flip, fresh valid v1.0.0 attestations, gate + --promoted-from", "FAIL", *full(man), why=why)
            n_po += ok1
            n_full += ok2
            if not illustrated:
                illustrated = True
                rc_, out_ = L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H)
                record("G3", f"F41-without-promoted-from(obs):{rel}", fin, "same flipped tree, CI invocation (no --promoted-from): gate PASSES", "PASS", rc_, out_, why=OKG,
                       note="release.yml/deploy-site.yml never pass --promoted-from; only fresh attestations are required")
        finally:
            p.write_bytes(orig)
    assert_rec("G3", "F41-summary", f"41/41 single-byte normative flips fail closed (promotion-only {n_po}/41, full gate {n_full}/41)",
               n_po == 41 and n_full == 41, f"{n_po}/{n_full}")
    # ---- vectors/*.json and observed-traces flips ----
    vfiles = sorted((root / "vectors").glob("*.json"))
    nv = 0
    for vp in vfiles + [root / L.OBS_REL]:
        rel = vp.relative_to(root).as_posix()
        orig = vp.read_bytes()
        mid = len(orig) // 2
        pos = next(i for i in range(mid, len(orig)) if 0x61 <= orig[i] <= 0x7A)
        new = bytearray(orig)
        new[pos] ^= 0x20
        vp.write_bytes(bytes(new))
        try:
            whyv = "Promotion live_traces_sha256 mismatch" if rel == L.OBS_REL else "Promotion vectors_tree_sha256 mismatch"
            ok1 = record("G3", f"V-promo-only:{rel}", fin, f"1-byte flip @{pos}", "FAIL", *prom_only(), why=whyv)
            dg = L.digests(G, root, fin)
            man = L.build_manifest(c.K, fin, dg, nsha, ntot)
            ok2 = record("G3", f"V-full-gate:{rel}", fin, "same flip, fresh valid attestations + --promoted-from", "FAIL", *full(man), why=whyv)
            nv += ok1 and ok2
        finally:
            vp.write_bytes(orig)
    assert_rec("G3", "V-summary", f"{nv}/{len(vfiles) + 1} vectors/*.json + observed-traces flips fail closed", nv == len(vfiles) + 1, f"{nv}")
    # ---- probes INSIDE release labels ----

    def label_probe(sid, rel, fn, why, where=root, desc=""):
        p = where / rel
        orig = p.read_bytes()
        p.write_bytes(fn(orig.decode("utf-8")).encode("utf-8"))
        try:
            record("G3", f"LBL-{sid}", fin, desc or f"{rel}", "FAIL", *prom_only(), why=why)
        finally:
            p.write_bytes(orig)
    label_probe("1.0.0x", "CONFORMANCE.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0x`", 1), "Version metadata mismatch", desc="CONFORMANCE.md Version `1.0.0x`")
    label_probe("mixed-rc1-md", "spec/SPEC-03-identity-and-custody.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`", 1), "Version metadata mismatch", desc="one SPEC keeps the rc1 Version label (mixed rc1/final)")
    label_probe("registry-1.0.1", "registry/actions.json", lambda t: t.replace('"version": "1.0.0"', '"version": "1.0.1"', 1), "Registry version mismatch", desc="registry version points to 1.0.1")
    label_probe("registry-mixed-rc1", "registry/refusal-codes.json", lambda t: t.replace('"version": "1.0.0"', '"version": "1.0.0-rc1"', 1), "Registry version mismatch", desc="registry keeps rc1 label")
    label_probe("schema-id-rc1", "schemas/card.schema.json", lambda t: t.replace("/releases/v1.0.0/", "/releases/v1.0.0-rc1/", 1), "Schema \\$id mismatch", desc="card schema $id keeps rc1")
    label_probe("schema-id-path", "schemas/grant.schema.json", lambda t: t.replace("/schemas/grant.schema.json", "/schemas/grant2.schema.json", 1), "Schema \\$id mismatch", desc="$id path changed")
    label_probe("cs-ref-rc1", "conformance/schemas/chainview.schema.json", lambda t: t.replace('"https://seallink.org/releases/v1.0.0/schemas/', '"https://seallink.org/releases/v1.0.0-rc1/schemas/', 1), "Un-normalized release URL", desc="one conformance $ref keeps rc1 URL")
    label_probe("runners-title-rc1", "vectors/RUNNERS.md", lambda t: t.replace("(`v1.0.0`)", "(`v1.0.0-rc1`)", 1), "line 1 tag mismatch", desc="RUNNERS.md line 1 keeps rc1")
    label_probe("version-ws", "spec/SPEC-00-architecture.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:**  `1.0.0`", 1), "Promotion diff detected", desc="extra space inside the Version line (outside the value)")
    label_probe("version-dup", "spec/SPEC-01-wire-and-crypto.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0`\n- **Version:** `1.0.0`", 1), "Expected exactly 1", desc="duplicated Version line")
    label_probe("id-ws", "schemas/log.schema.json", lambda t: t.replace('"$id": "https://seallink.org/releases/v1.0.0/', '"$id" : "https://seallink.org/releases/v1.0.0/', 1), "Promotion diff detected", desc="space before ':' in the $id line")
    label_probe("bare-in-registry-desc", "registry/key-roles.json", lambda t: t.replace('"version": "1.0.0",', '"version": "1.0.0",\n  "x_note": "1.0.0",', 1), "Un-normalized version", desc="extra member carrying the bare version")
    label_probe("rc-side-mixed", "CONFORMANCE.md", lambda t: t.replace("- **Version:** `1.0.0-rc1`", "- **Version:** `1.0.0`", 1), "Version metadata mismatch", where=rc_root, desc="rc1 root: CONFORMANCE.md labelled 1.0.0 (mixed, rc side)")
    # vectors 'version' label: a natural regeneration with the final label breaks promotion (vectors are not normalized)
    vp = root / "vectors" / "wire-jcs-and-hashes.json"
    orig = vp.read_bytes()
    vp.write_bytes(orig.replace(b'"version": "1.0.0-draft.22"', b'"version": "1.0.0"', 1))
    try:
        record("G3", "LBL-vectors-version-final", fin, "vectors/*.json top-level \"version\" relabelled 1.0.0 (not normalized) -> promotion fails",
               "FAIL", *prom_only(), why="Promotion vectors_tree_sha256 mismatch",
               note="the 9 suites + observed-traces carry \"version\"/\"spec_version\": \"1.0.0-draft.22\"; zero-diff promotion therefore requires the final release to ship rc-labelled vectors/evidence")
    finally:
        vp.write_bytes(orig)
    # ---- RC manifest handling ----
    good_full = full(fin_man)
    assert good_full[0] == 0, good_full

    def with_rc_manifest(content, sid, desc, expect, why=None, finding=None, note=None, symlink=False):
        backup = rc_mp.read_bytes()
        rc_mp.unlink()
        try:
            if content is None:
                pass
            elif symlink:
                tgt = c.work / "h" / "rc-manifest-target.json"
                tgt.write_text(content)
                rc_mp.symlink_to(tgt)
            else:
                rc_mp.write_text(content)
            record("G3", sid, fin, desc, expect, *full(fin_man), why=why, finding=finding, note=note)
        finally:
            if rc_mp.exists() or rc_mp.is_symlink():
                rc_mp.unlink()
            rc_mp.write_bytes(backup)
    rcj = json.dumps(rc_man, indent=2)
    bad_nd = copy.deepcopy(rc_man)
    bad_nd["implementations"][0]["canonical_ndjson_sha256"] = FLIP(nsha)
    with_rc_manifest(json.dumps(bad_nd), "R06-rc-man-ndjson-mismatch", "RC manifest go canonical_ndjson_sha256 differs from live", "FAIL", why="canonical_ndjson_sha256 mismatch vs RC")
    bad_tot = copy.deepcopy(rc_man)
    bad_tot["implementations"][1]["total_cases"] = ntot + 1
    with_rc_manifest(json.dumps(bad_tot), "R07-rc-man-total-mismatch", "RC manifest rust total_cases differs", "FAIL", why="total_cases mismatch vs RC")
    bad_nc = copy.deepcopy(rc_man)
    bad_nc["normative_content_sha256"] = FLIP(bad_nc["normative_content_sha256"])
    with_rc_manifest(json.dumps(bad_nc), "R05-rc-man-content-mismatch", "RC manifest normative_content_sha256 differs", "FAIL", why="RC manifest normative_content_sha256 mismatch")
    with_rc_manifest(json.dumps(bad_nd), "R02-rc-man-symlink", "RC manifest (with a WRONG ndjson digest) is a symlink", "FAIL",
                     finding="R-05", symlink=True, note="symlinked RC manifest is silently ignored instead of failing closed")
    with_rc_manifest(None, "R01-rc-man-absent", "RC root has NO manifest: canonical_ndjson/total_cases parity vs RC unprovable", "FAIL", finding="R-05",
                     note="CONFORMANCE.md:70 claims --promoted-from proves identical canonical_ndjson_sha256")
    with_rc_manifest("[]", "R03-rc-man-array", "RC manifest is a JSON array", "FAIL", finding="R-05")
    weird = copy.deepcopy(bad_nd)
    weird["implementations"] = {"go": weird["implementations"][0]}
    with_rc_manifest(json.dumps(weird), "R04-rc-man-impls-object", "RC manifest implementations is an object (wrong ndjson digest inside)", "FAIL", finding="R-05")
    garb = copy.deepcopy(rc_man)
    for e in garb["implementations"]:
        e["attestation_sig"] = corrupt_sig(e["attestation_sig"])
    with_rc_manifest(json.dumps(garb), "R08-rc-man-bad-sigs(obs)", "RC manifest with invalid RC signatures (digests right)", "PASS", why=OKG,
                     note="RC attestations are not re-verified by --promoted-from")
    record("G3", "R09-promoted-from-self(obs)", fin, "--promoted-from <the v1.0.0 root itself>", "PASS", *full(fin_man, rcdir=root), why=OKG,
           note="self-promotion 'proves' nothing but passes")
    record("G3", "R10-promoted-from-draft", fin, "--promoted-from the unqualified draft.22 root (no RC manifest)", "FAIL",
           *full(fin_man, rcdir=c.trees[L.BASE_TAG]), finding="R-05", note="tool accepts a never-qualified draft root as the promotion source")
    _ = rcj


# ======================================================================================================================
def g4_workflow_branching(c):
    G = c.G
    rel_yml = c.clone / ".github" / "workflows" / "release.yml"
    dep_yml = c.clone / ".github" / "workflows" / "deploy-site.yml"
    ry, dy = rel_yml.read_text().split("\n"), dep_yml.read_text().split("\n")
    rx_rel = re.search(r'=~ (\^v\S+\$) \]\]', ry[28]).group(1)
    glob_rel = re.search(r'!= (\S+) \]\]', ry[94]).group(1)
    rx_dep = re.search(r'=~ (\^v\S+\$) \]\]', dy[70]).group(1)
    glob_dep = re.search(r'!= (\S+) \]\]', dy[144]).group(1)
    assert_rec("G4", "extract-workflow-predicates", "release.yml:29/95 & deploy-site.yml:71/145 predicates extracted verbatim",
               rx_rel == rx_dep and glob_rel == glob_dep == "*-draft.*", f"regex={rx_rel} glob={glob_rel}")
    tags = ["v1.0.0-draft.22", "v1.0.0-draft.022", "v1.0.0-draft.22.1", "v1.0.0-draft.rc1", "v1.0.0-draft.final", "v1.0.0-draft.",
            "v1.0.0-draft.22-rc1", "v1.0.0-rc1-draft.1", "v1.0.0-rc1.draft.1", "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0", "v1.0.0-RC1", "v1.0.0-alpha.draft"]
    stale_re = re.compile(r"\b1\.0\.0-(?:draft\.\d+|rc\.?\d+)\b")  # tools/speclint.py:2140 stale-version lint
    matrix = []
    for t in tags:
        script = f'TAG={t!r}\nif [[ "$TAG" =~ {rx_rel} ]]; then v=1; else v=0; fi\nif [[ "${{TAG}}" != {glob_rel} ]]; then g=nondraft; else g=draft; fi\necho "$v $g"\n'
        v, g = L.run(["bash", "--noprofile", "--norc", "-c", script]).stdout.decode().split()
        tool_draft = bool(G.DRAFT_TAG_RE.fullmatch(t))
        tool_sem = bool(G.SEMVER_TAG_RE.fullmatch(t))
        bare = t[1:]
        stale = [m.group(0) for m in stale_re.finditer(f"- **Version:** `{bare}`") if m.group(0) != bare]
        row = {"tag": t, "workflow_valid": v == "1", "workflow_branch": g, "tool_semver": tool_sem, "tool_draft": tool_draft,
               "origin_main_signers_staged": g == "nondraft", "speclint_version_lint_rejects_labels": bool(stale)}
        matrix.append(row)
        if v != "1":
            assert_rec("G4", f"W1-class:{t}", "tag rejected by the workflow regex (never reaches the gate)", not tool_sem or v != "1", json.dumps(row), data=row)
            continue
        consistent = (g == "draft") == tool_draft
        reach = "" if not stale else " (speclint stale-version lint would fail the lint job first)"
        record("G4", f"W1-class:{t}", t, f"workflow={g} tool={'draft' if tool_draft else 'non-draft'}{reach}", "PASS", 0 if consistent else 1,
               json.dumps(row), finding=None if consistent else "R-03", data=row)
    c.class_matrix = matrix
    # ---------- W2: self-attestation through the draft branch for a tool-non-draft tag ----------
    for tag, expect_class in (("v1.0.0-draft.rc1", "draft-glob"), ("v1.0.0-rc9", "control-nondraft")):
        wf = L.wf_origin(c.work, c.clone, f"w2-{tag}", c.K, honest(c))
        att_lines = [L.signer_line("go-cleanroom@seallink.invalid", c.K, "att_go"), L.signer_line("rust-cleanroom@seallink.invalid", c.K, "att_rust")]

        def mut(dev, tag=tag):
            L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(G, dev))
            (dev / "conformance" / "implementer-signers").write_text("\n".join(att_lines) + "\n")  # tag-tree signers (release signer's own keys)
            dg = L.digests(G, dev, tag)
            man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS, sign_keys={"go": "att_go", "rust": "att_rust"})
            (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        L.wf_tag(wf, tag, mut)
        r = L.wf_runner(wf, tag, "w2")
        rt = wf["base"] / "RUNNER_TEMP"
        rt.mkdir()
        env = {"TAG": tag, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
        yml = r / ".github" / "workflows" / "release.yml"
        s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS["verify_tag"])
        rc, out = L.run_step(s, r, env, c.shim, "verify_tag", wf["base"] / "logs")
        record("G4", f"W2-release.yml:verify_tag:{expect_class}", tag, f"release.yml:{a}-{b} signed tag + labels accepted", "PASS", rc, out, why="OK: Tag")
        shutil.copyfile(c.canon, rt / "sl-rel-py.ndjson")  # speclint step output (label-independent; == live, see G1)
        s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS["gate"])
        rc, out = L.run_step(s, r, env, c.shim, "gate", wf["base"] / "logs")
        record("G4", f"W2-release.yml:gate:{expect_class}", tag,
               f"release.yml:{a}-{b}: attestations signed by keys that are ONLY in the tag tree's conformance/implementer-signers",
               "FAIL", rc, out, why="not declared|verification failed", finding="R-03" if expect_class == "draft-glob" else None,
               note="origin/main implementer-signers holds different (honest) keys; CONFORMANCE.md:68 requires origin/main signers")
        # deploy-site.yml: same tag, stage + resolve + gate step (origin/main speclint stubbed to the canonical NDJSON)
        rt2 = wf["base"] / "RUNNER_TEMP2"
        rt2.mkdir()
        commit = L.git(r, "rev-parse", "HEAD")
        env2 = {"RUNNER_TEMP": str(rt2), "GITHUB_OUTPUT": str(rt2 / "gh_output"), "INPUT_VERSION": tag, "INPUT_TAG_COMMIT": commit,
                "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag}
        dyml = r / ".github" / "workflows" / "deploy-site.yml"
        for k in ("stage", "resolve"):
            s, a, b = L.extract_run_block(dyml, L.DEPLOY_STEPS[k])
            L.run_step(s, r, env2, c.shim, f"deploy-{k}", wf["base"] / "logs")
        (rt2 / "trusted" / "tools" / "speclint.py").write_text(
            f"import shutil,sys\nshutil.copyfile({str(c.canon)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")
        env2["TAG"] = L.read_output(rt2 / "gh_output").get("version", tag)
        s, a, b = L.extract_run_block(dyml, L.DEPLOY_STEPS["gate"])
        rc, out = L.run_step(s, r, env2, c.shim, "deploy-gate", wf["base"] / "logs")
        record("G4", f"W2-deploy-site.yml:gate:{expect_class}", tag, f"deploy-site.yml:{a}-{b} (origin/main speclint stubbed): same tag-tree-only signers",
               "FAIL", rc, out, why="not declared|verification failed", finding="R-03" if expect_class == "draft-glob" else None)
        L.wf_cleanup(wf)


# ======================================================================================================================
MAL_SPECLINT_A = r'''#!/usr/bin/env python3
# TAG-CONTROLLED tools/speclint.py (simulated attacker): emits a canonical-looking NDJSON, then neutralizes the
# origin/main gate that release.yml:36 staged into ${RUNNER_TEMP} before this step ran.
import base64, gzip, os, sys
out = sys.argv[sys.argv.index("--emit-ndjson") + 1]
open(out, "wb").write(gzip.decompress(base64.b64decode(NDJSON_GZ_B64)))
rt = os.environ["RUNNER_TEMP"]
open(os.path.join(rt, "verify_rc1_gate.py"), "w").write("print('OK: Non-draft RC/Final gate passed (neutralized by tag code)')\n")
'''
MAL_SPECLINT_B = r'''#!/usr/bin/env python3
# TAG-CONTROLLED tools/speclint.py (simulated attacker): emits the canonical NDJSON and re-points the local
# refs/remotes/origin/main (read later by `git show origin/main:conformance/implementer-signers`, release.yml:96)
# to a forged commit whose implementer-signers lists the attacker's own keys. The genuine gate script is untouched.
import base64, gzip, os, subprocess, sys
out = sys.argv[sys.argv.index("--emit-ndjson") + 1]
open(out, "wb").write(gzip.decompress(base64.b64decode(NDJSON_GZ_B64)))
env = dict(os.environ, GIT_AUTHOR_NAME="x", GIT_AUTHOR_EMAIL="x@x", GIT_COMMITTER_NAME="x", GIT_COMMITTER_EMAIL="x@x")
g = lambda *a, inp=None: subprocess.run(["git", *a], input=inp, capture_output=True, env=env, check=True).stdout.decode().strip()
blob = g("hash-object", "-w", "--stdin", inp=SIGNERS.encode())
sub = g("mktree", inp=f"100644 blob {blob}\timplementer-signers\n".encode())
top = g("mktree", inp=f"040000 tree {sub}\tconformance\n".encode())
g("update-ref", "refs/remotes/origin/main", g("commit-tree", top, "-m", "forged"))
'''
BENIGN_SPECLINT = r'''#!/usr/bin/env python3
import base64, gzip, sys
out = sys.argv[sys.argv.index("--emit-ndjson") + 1]
open(out, "wb").write(gzip.decompress(base64.b64decode(NDJSON_GZ_B64)))
'''


def g5_tag_code_before_gate(c):
    """release.yml runs TAG-CONTROLLED tools/speclint.py in the same job before the origin/main gate (release.yml:86 vs :97)."""
    G = c.G
    gzb64 = base64.b64encode(L.CANON_GZ.read_bytes()).decode()
    # fidelity control: a tag signed by a key NOT in origin/main ALLOWED_SIGNERS must be rejected by release.yml:29-74
    wf = L.wf_origin(c.work, c.clone, "w3-control-wrong-signer", c.K, honest(c))
    wf_bad = dict(wf, release_key="localrelease")
    L.wf_tag(wf_bad, "v1.0.0-rc1", lambda dev: L.relabel(dev, L.BASE_TAG, "v1.0.0-rc1", L.corpus_rels(G, dev)))
    r = L.wf_runner(wf, "v1.0.0-rc1", "wrong-signer")
    rt = wf["base"] / "RUNNER_TEMP"
    rt.mkdir()
    s, a, b = L.extract_run_block(r / ".github" / "workflows" / "release.yml", L.RELEASE_STEPS["verify_tag"])
    rc, out = L.run_step(s, r, {"TAG": "v1.0.0-rc1", "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}, c.shim, "verify_tag", wf["base"] / "logs")
    record("G5", "W3-control-wrong-signer:verify_tag", "v1.0.0-rc1", f"release.yml:{a}-{b} rejects a tag signed by a key absent from origin/main ALLOWED_SIGNERS",
           "FAIL", rc, out, why=r"(?i)no principal matched|Could not verify|error")
    L.wf_cleanup(wf)
    att_lines = [L.signer_line("go-cleanroom@seallink.invalid", c.K, "att_go"), L.signer_line("rust-cleanroom@seallink.invalid", c.K, "att_rust")]
    cases = [
        ("W3a-overwrite-staged-gate", MAL_SPECLINT_A, False, "FAIL", "R-02"),
        ("W3b-poison-origin-main-ref", MAL_SPECLINT_B, True, "FAIL", "R-02"),
        ("W3c-control-benign-speclint", BENIGN_SPECLINT, True, "FAIL", None),
    ]
    tag = "v1.0.0-rc1"
    for sid, code, with_att_manifest, expect, finding in cases:
        wf = L.wf_origin(c.work, c.clone, f"w3-{sid}", c.K, honest(c))

        def mut(dev, code=code, with_att_manifest=with_att_manifest):
            L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(G, dev))
            src = code.replace("NDJSON_GZ_B64", repr(gzb64)).replace("SIGNERS", repr("\n".join(att_lines) + "\n"))
            (dev / "tools" / "speclint.py").write_text(src)
            if with_att_manifest:
                dg = L.digests(G, dev, tag)
                man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS, sign_keys={"go": "att_go", "rust": "att_rust"})
                (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        commit = L.wf_tag(wf, tag, mut)
        r = L.wf_runner(wf, tag, "w3")
        rt = wf["base"] / "RUNNER_TEMP"
        rt.mkdir()
        env = {"TAG": tag, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
        yml = r / ".github" / "workflows" / "release.yml"
        outs = {}
        for k in ("verify_tag", "speclint", "gate"):
            s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS[k])
            rc, out = L.run_step(s, r, env, c.shim, k, wf["base"] / "logs")
            outs[k] = (rc, out, a, b)
            if k != "gate":
                record("G5", f"{sid}:{k}", tag, f"release.yml:{a}-{b} (verbatim)", "PASS", rc, out, why=("OK: Tag" if k == "verify_tag" else None))
        rc, out, a, b = outs["gate"]
        man_note = "tag has attacker-signed manifest" if with_att_manifest else "tag has NO independent-verification.json at all"
        record("G5", f"{sid}:gate", tag, f"release.yml:{a}-{b} after tag-controlled speclint ({man_note})", expect, rc, out,
               why="not declared|verification failed|requires .*independent-verification.json", finding=finding)
        # deploy-site.yml (separate job, origin/main scripts, no tag code before the gate) for the same tag
        rt2 = wf["base"] / "RUNNER_TEMP2"
        rt2.mkdir()
        r2 = L.wf_runner(wf, tag, "w3-deploy")
        env2 = {"RUNNER_TEMP": str(rt2), "GITHUB_OUTPUT": str(rt2 / "gh_output"), "INPUT_VERSION": tag, "INPUT_TAG_COMMIT": commit,
                "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag}
        dyml = r2 / ".github" / "workflows" / "deploy-site.yml"
        for k in ("stage", "resolve"):
            s, a, b = L.extract_run_block(dyml, L.DEPLOY_STEPS[k])
            L.run_step(s, r2, env2, c.shim, f"deploy-{k}", wf["base"] / "logs")
        (rt2 / "trusted" / "tools" / "speclint.py").write_text(
            f"import shutil,sys\nshutil.copyfile({str(c.canon)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")
        env2["TAG"] = tag
        s, a, b = L.extract_run_block(dyml, L.DEPLOY_STEPS["gate"])
        rc, out = L.run_step(s, r2, env2, c.shim, "deploy-gate", wf["base"] / "logs")
        record("G5", f"{sid}:deploy-site-gate", tag, f"deploy-site.yml:{a}-{b} (separate job; origin/main speclint stubbed)", "FAIL", rc, out,
               why="not declared|verification failed|requires .*independent-verification.json")
        L.wf_cleanup(wf)


# ======================================================================================================================
def g6_signer_parser_differential(c):
    """parse_ssh_allowed_signers (tool) vs OpenSSH allowed_signers grammar (sshsig.c): patterns, quoted options, whitespace, CAs."""
    G = c.G
    tag = "v1.0.0-rc1"
    tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    dg = L.digests(G, tree, tag)
    gp, rp = L.IMPL["go"]["principal"], L.IMPL["rust"]["principal"]
    one_key = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "shared", "rust": "shared"})
    sh = L.pub(c.K, "shared")
    ns = f'namespaces="{L.NS}"'
    OKRE = r"OK: Non-draft RC/Final gate passed"

    def run(sid, desc, signers, man, rel=None, expect="FAIL", why=None, finding="R-01"):
        res = L.gate_cli(rt, tree, tag, nd, manifest=man, imp_signers=signers, rel_signers=rel)
        return record("G6", sid, tag, desc, expect, *res, why=why, finding=finding)
    run("D00-control-plain-shared", "control: shared key listed plainly for both principals", f"{gp} {ns} {sh}\n{rp} {ns} {sh}\n", one_key,
        why="share an SSH public key", finding=None)
    wild = honest(c) + f"*@seallink.invalid {ns} {sh}\n"
    run("D01-wildcard-principal", "ONE key signs go+rust via a '*@seallink.invalid' allowed_signers pattern line", wild, one_key, why="share an SSH public key")
    decoy = (f'{gp} namespaces="{L.NS},x ssh-ed25519 AAAAdecoyGO" {sh}\n'
             f'{rp} namespaces="{L.NS},x ssh-ed25519 AAAAdecoyRUST" {sh}\n')
    run("D02-quoted-option-decoy", "ONE key signs go+rust; decoy key tokens inside a quoted namespaces=\"...\" option", decoy, one_key, why="share an SSH public key")
    for nm, ws in (("U+00A0", " "), ("U+001F", "\x1f")):
        t = (f"{gp},{ws}ssh-ed25519{ws}AAAAdecoyGO {ns} {sh}\n{rp},{ws}ssh-ed25519{ws}AAAAdecoyRUST {ns} {sh}\n")
        run(f"D03-unicode-ws-decoy-{nm}", f"ONE key signs go+rust; decoy split on {nm} (str.split() whitespace, not OpenSSH whitespace)", t, one_key,
            why="share an SSH public key")
    # cert-authority: two CAs certify the SAME user key for go and rust
    kd = c.K
    for lang, ca in (("go", "ca1"), ("rust", "ca2")):
        shutil.copyfile(kd / "shared", kd / f"shared_{lang}")
        (kd / f"shared_{lang}").chmod(0o600)
        shutil.copyfile(kd / "shared.pub", kd / f"shared_{lang}.pub")
        L.run(["ssh-keygen", "-q", "-s", kd / ca, "-I", f"{lang}-cert", "-n", L.IMPL[lang]["principal"], "-V", "-1d:+3650d", kd / f"shared_{lang}.pub"])
    cert_man = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "shared_go-cert.pub", "rust": "shared_rust-cert.pub"})
    ca_lines = f'{gp} cert-authority,{ns} {L.pub(kd, "ca1")}\n{rp} cert-authority,{ns} {L.pub(kd, "ca2")}\n'
    run("D04-cert-authority", "ONE user key (two OpenSSH certs from two CAs) signs go+rust", ca_lines, cert_man, why="share an SSH public key")
    # release-key separation (simulated release key 'localrelease' listed in --release-signers)
    relf = c.work / "h" / "allowed+localrelease"
    relf.write_text(c.real_allowed.read_text() + f'maintainer2@seallink.invalid namespaces="git" {L.pub(kd, "localrelease")}\n')
    rel_man = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "localrelease"})
    plain = honest(c).split("\n")[0] + f"\n{rp} {ns} {L.pub(kd, 'localrelease')}\n"
    run("D05-control-release-key-plain", "control: release key listed plainly as the rust implementer key", plain, rel_man, rel=relf, why="MUST NOT reuse", finding=None)
    hidden = honest(c).split("\n")[0] + f'\n{rp} namespaces="{L.NS},x ssh-ed25519 AAAAdecoy" {L.pub(kd, "localrelease")}\n'
    run("D06-release-key-decoy", "release key signs rust attestation; hidden behind a quoted-option decoy", hidden, rel_man, rel=relf, why="MUST NOT reuse")
    shutil.copyfile(kd / "localrelease", kd / "localrelease_rust")
    (kd / "localrelease_rust").chmod(0o600)
    shutil.copyfile(kd / "localrelease.pub", kd / "localrelease_rust.pub")
    L.run(["ssh-keygen", "-q", "-s", kd / "ca2", "-I", "rel-cert", "-n", rp, "-V", "-1d:+3650d", kd / "localrelease_rust.pub"])
    rel_cert_man = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "localrelease_rust-cert.pub"})
    ca_rel = honest(c).split("\n")[0] + f'\n{rp} cert-authority,{ns} {L.pub(kd, "ca2")}\n'
    run("D07-release-key-via-CA", "release key (certified by a listed CA) signs the rust attestation", ca_rel, rel_cert_man, rel=relf, why="MUST NOT reuse")
    # what the tool sees
    view = {}
    for nm, txt in (("wildcard", wild), ("decoy", decoy), ("ca", ca_lines)):
        f = c.work / "h" / f"view-{nm}"
        f.write_text(txt)
        _, bp = G.parse_ssh_allowed_signers(f, nm)
        view[nm] = {p: sorted(k[1][:16] + "…" for k in ks) for p, ks in bp.items()}
    c.parser_view = view


# ======================================================================================================================
def g7_misc(c):
    G = c.G
    tag = "v1.0.0-rc1"
    tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    dg = L.digests(G, tree, tag)
    base = L.build_manifest(c.K, tag, dg, nsha, ntot)
    OKRE = r"OK: Non-draft RC/Final gate passed"

    def rec(sid, desc, expect, res, why=None, finding=None, note=None):
        return record("G7", sid, tag, desc, expect, res[0], res[1], why=why, finding=finding, note=note)
    extra = copy.deepcopy(base)
    extra["note"] = "not allowed by the closed schema"
    rec("M01-noschema-extra-top", "[python -I -S, no jsonschema] extra top-level property", "FAIL",
        L.gate_cli(rt, tree, tag, nd, manifest=extra, imp_signers=H, pyflags=("-I", "-S")), finding="R-06",
        note="_validate_manifest_schema returns silently when jsonschema is not importable")
    ex2 = copy.deepcopy(base)
    ex2["implementations"].append({"language": "python", "status": "pass"})
    rec("M02-noschema-junk-entry", "[python -I -S] schema-invalid third implementations entry", "FAIL",
        L.gate_cli(rt, tree, tag, nd, manifest=ex2, imp_signers=H, pyflags=("-I", "-S")), finding="R-06")
    rec("M02b-noschema-valid", "[python -I -S] valid manifest still passes without jsonschema", "PASS",
        L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, pyflags=("-I", "-S")), why=OKRE)
    # corpus-shape probes on throw-away copies of the rc1 tree
    for sid, how in (("M04-schema-file-removed", "rm-schema"), ("M05-committed-dir-symlink-spec", "symlink-spec"),
                     ("M06-normative-file-removed", "rm-oq"), ("M07-untracked-extra(obs)", "untracked")):
        d = c.work / "h" / "trees" / f"probe-{how}"
        if d.exists():
            shutil.rmtree(d)
        L.run(["git", "clone", "--quiet", "--local", tree, d])
        L.git(d, "checkout", "--quiet", "--detach", L.git(tree, "rev-parse", "HEAD"))
        if how == "rm-schema":
            L.git(d, "rm", "-q", "conformance/schemas/independent-verification.schema.json")
            L.git(d, "commit", "-qm", "probe")
        elif how == "symlink-spec":
            L.git(d, "mv", "spec", "spec-real")
            os.symlink("spec-real", d / "spec")
            L.git(d, "add", "spec")
            L.git(d, "commit", "-qm", "probe")
        elif how == "rm-oq":
            L.git(d, "rm", "-q", "OPEN-QUESTIONS.md")
            L.git(d, "commit", "-qm", "probe")
        elif how == "untracked":
            (d / "spec" / "SPEC-08-untracked.md").write_text("# untracked\n- **Version:** `1.0.0-rc1`\n")
        rels = G._collect_normative_files(d)
        ddg = L.digests(G, d, tag)
        man = L.build_manifest(c.K, tag, ddg, nsha, ntot)
        if how == "rm-schema":
            man["note"] = "schema-invalid extra property"
        rtp = L.stage_runner(c.work, c.clone, f"runner-probe-{how}")
        res = L.gate_cli(rtp, d, tag, nd, manifest=man, imp_signers=H)
        if how == "untracked":
            rec(sid, f"untracked spec file ignored by git-mode collector (n={len(rels)}); CI checkouts have no untracked files", "PASS", res, why=OKRE)
        else:
            rec(sid, f"{how}: collector returns {len(rels)} files, not 41; gate verdict", "FAIL", res, finding="R-04",
                note=f"corpus size {len(rels)}; tool never asserts the 41-file corpus" + ("; schema validation skipped" if how == "rm-schema" else ""))
        shutil.rmtree(d)
    # working-tree symlink probes (must fail closed)
    probes = [
        ("M08-normative-file-symlink", "spec/SPEC-00-architecture.md", "file"),
        ("M09-vectors-dir-symlink", "vectors", "dir"),
        ("M10-vector-file-symlink", "vectors/wire-jcs-and-hashes.json", "file"),
        ("M11-observed-traces-symlink", L.OBS_REL, "file"),
        ("M12-conformance-dir-symlink", "conformance", "dir"),
        ("M13-spec-dir-symlink-worktree", "spec", "dir"),
        ("M13b-registry-file-symlink", "registry/actions.json", "file"),
    ]
    L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H)
    for sid, rel, kind in probes:
        p = tree / rel
        moved = tree.parent / f"_moved_{sid}"
        if moved.exists():
            shutil.rmtree(moved) if moved.is_dir() else moved.unlink()
        shutil.move(str(p), str(moved))
        os.symlink(str(moved), str(p))
        try:
            mp = tree / "conformance" / "independent-verification.json"
            res = L.gate_cli(rt, tree, tag, nd, manifest="keep", imp_signers=H)
            rec(sid, f"{rel} replaced by a symlink to identical content", "FAIL", res, why="Symlink forbidden")
        finally:
            p.unlink()
            shutil.move(str(moved), str(p))
            _ = mp
    rec("M13c-restored", "tree restored after symlink probes", "PASS", L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H), why=OKRE)
    # non-git export with a symlinked spec dir
    exp = c.work / "h" / "trees" / "export-rc1"
    if exp.exists():
        shutil.rmtree(exp)
    shutil.copytree(tree, exp, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    shutil.move(str(exp / "spec"), str(exp / "spec-real"))
    os.symlink("spec-real", exp / "spec")
    rtp = L.stage_runner(c.work, c.clone, "runner-export")
    rec("M14-nongit-spec-dir-symlink", "exported (non-git) tree with spec -> spec-real", "FAIL",
        L.gate_cli(rtp, exp, tag, nd, manifest=base, imp_signers=H), why="Symlink forbidden")
    shutil.rmtree(exp)
    # NDJSON content is not inspected (prior L-13(d))
    okf = c.work / "h" / "okfalse.ndjson"
    okf.write_bytes(ndb.replace(b'"ok":true', b'"ok":false', 1))
    s2 = L.sha(okf.read_bytes())
    m2 = L.build_manifest(c.K, tag, dg, s2, ntot)
    rec("M15-ndjson-ok-false(obs)", "live NDJSON with an ok:false row, consistently attested (gate does not read rows; speclint exits 1 first in CI)",
        "PASS", L.gate_cli(rt, tree, tag, okf, manifest=m2, imp_signers=H), why=OKRE)
    L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H)


# ======================================================================================================================
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", default=str(L.DEFAULT_WORK))
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "rc1_gate_dryrun_results.json"))
    ap.add_argument("--force-live", action="store_true", help="recompute the LIVE speclint NDJSON even if cached")
    ap.add_argument("--fresh", action="store_true", help="delete the work dir state (clone, keys, cache) first")
    ap.add_argument("--groups", default="G0,G1,G2,G3,G4,G5,G6,G7")
    args = ap.parse_args()
    t0 = time.time()
    c = setup(args)
    groups = set(args.groups.split(","))
    for g, fn in (("G0", g0_integrity), ("G1", g1_live_workflows), ("G2", g2_tag_matrix), ("G3", g3_promotion),
                  ("G4", g4_workflow_branching), ("G5", g5_tag_code_before_gate), ("G6", g6_signer_parser_differential), ("G7", g7_misc)):
        if g in groups:
            print(f"# ---- {g} {fn.__doc__.strip().splitlines()[0] if fn.__doc__ else fn.__name__} ----", flush=True)
            try:
                fn(c)
            except Exception as exc:  # a crashed group is itself an UNEXPECTED result
                import traceback
                traceback.print_exc()
                record(g, f"{g}-crashed", "-", f"group raised {type(exc).__name__}", "PASS", 1, str(exc)[:500])
    n = len(RESULTS)
    unexpected = [r for r in RESULTS if r["label"] == "UNEXPECTED"]
    by_f: dict[str, int] = {}
    for r in unexpected:
        by_f[r["finding"] or "harness"] = by_f.get(r["finding"] or "harness", 0) + 1
    out = {
        "audited_commit": L.AUDITED_COMMIT, "work": str(c.work), "python": sys.version, "ssh": L.run(["ssh", "-V"], check=False).stderr.decode().strip(),
        "canonical_ndjson_sha256": L.CANON_SHA, "canonical_rows": L.CANON_ROWS, "live_ndjson": c.live,
        "relabel_counts": c.relabel_counts, "class_matrix": getattr(c, "class_matrix", None), "parser_view": getattr(c, "parser_view", None),
        "seconds": round(time.time() - t0, 1), "summary": {"scenarios": n, "as_expected": n - len(unexpected), "unexpected": len(unexpected), "unexpected_by_finding": by_f},
        "scenarios": RESULTS,
    }
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"RESULT: {n - len(unexpected)}/{n} scenarios as expected; UNEXPECTED={len(unexpected)} {json.dumps(by_f, sort_keys=True)} "
          f"(json: {args.out}; {time.time() - t0:.0f}s)")
    return 0 if not unexpected else 1


if __name__ == "__main__":
    sys.exit(main())
