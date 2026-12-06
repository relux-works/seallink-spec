#!/usr/bin/env python3
"""
rc1_gate_dryrun.py - end-to-end dry-run harness for tools/verify_rc1_gate.py, the D23-FIX-15 dual artifact digests and
the D23-FIX-18 workflows (SealLink v1.0.0-draft.23 cold pre-rc1 audit, slice R "R-rc1-gate").
Adapted from the draft.22 slice-R 552-scenario harness (same expectations style, new draft.23 machinery).

Everything runs in throw-away copies under --work (default /tmp/claude-1001/s/276296953222/scratchpad/R/rc1gate).
The audited checkout is only cloned (`git clone file://...`), "origin" is a local bare repository, every key is a fresh
synthetic ssh-keygen key, and simulated origin/main's ALLOWED_SIGNERS holds a synthetic release key.

Trees: v1.0.0-draft.23 (audited), v1.0.0-rc1 / v1.0.0-rc.1 (label bump of the 41 files + GUIDE-01, the vectors'
"version" and tool VERSION constants, and an emulated fresh regtest provenance record: spec_version + 21 artifact
digests + SHA256SUMS), v1.0.0 (label-only promotion of the rc1 tree: vectors/, observed-traces.json, SHA256SUMS and
tools byte-identical). Groups:
  G0 corpus/digest framing vs CONFORMANCE.md §4.1 text (lists, framing, normalization, mini-golden, round trip)
  G1 LIVE workflows: verbatim `run:` blocks of release.yml rc1_gate (v1.0.0-rc1 with canaries in every tag .py and
     shadow modules; v1.0.0 with automatic RC location + --promoted-from) and deploy-site.yml (workflow_call / dispatch)
  G2 per-tag fail-closed matrix of the gate CLI (4 tags)
  G3 promotion triple-check (speclint / --self-check / --promoted-from), 41/41 flips, vectors/traces/.py tampering,
     label probes, RC-manifest probes, SHA256SUMS
  G4 tag-spelling classification across the tool, release.yml, deploy-site.yml, --self-check, publish; RC selection
  G5 tag-controlled code / ancestry / signature / replay / promotion negatives through the verbatim workflow steps
  G6 signer-file grammar and key independence (BLK-7 regression)
  G7 jsonschema availability, corpus integrity (modes, symlinks, submodule, untracked, case variants), misc
Each scenario prints PASS-as-expected / FAIL-as-expected / UNEXPECTED (a FAIL only counts when the intended check
fired, `why` regex); a final RESULT line summarizes. Exit 1 if anything is UNEXPECTED.

Re-run (from the repo root):
  /tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python -P -s \
      audit-artifacts/draft23-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun.py [--groups G0,G2,...] [--force-live]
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
import rc1lib23 as L  # noqa: E402
import sshalias as A  # noqa: E402

TAGS = ["v1.0.0-draft.23", "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0"]
RESULTS: list[dict] = []
FLIP = lambda h: ("0" if h[0] != "0" else "1") + h[1:]  # noqa: E731
OUTDIR = Path(__file__).resolve().parent


def record(group, sid, tag, desc, expect, rc, out, why=None, finding=None, note=None, data=None):
    observed = "PASS" if rc == 0 else "FAIL"
    held = observed == expect or expect == "EITHER"
    if held and why and not re.search(why, out, re.S):
        held = False
        note = (note or "") + f" [right outcome, wrong reason: /{why}/ not in output]"
    label = f"{observed}-as-expected" if held else "UNEXPECTED"
    if expect == "EITHER":
        label = f"{observed}-observation"
    RESULTS.append({"group": group, "id": sid, "tag": tag, "description": desc, "expected": expect, "observed": observed,
                    "rc": rc, "label": label, "finding": finding if not held else None, "note": note,
                    "message": L.last_line(out)[:600], "data": data})
    fid = f" <{finding}>" if (finding and not held) else ""
    print(f"{label:17s} [{group}] {sid:<50s} {tag:<17s} rc={rc}{fid} :: {desc} :: {L.last_line(out)[:150]}", flush=True)
    return held


def assert_rec(group, sid, desc, cond, detail="", finding=None, data=None):
    return record(group, sid, "-", desc, "PASS", 0 if cond else 1, detail or ("ok" if cond else "assertion failed"),
                  finding=finding, data=data)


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
    L.gen_keys(c.K, ["go", "rust", "rust2", "shared", "release", "localrelease", "att_go", "att_rust", "ca1", "ca2", "hidden", "K"])
    L.gen_keys(c.K, ["rsa1"], ktype="rsa")
    c.canon = L.canonical_ndjson(c.work)
    c.rel_text = f'release-dryrun@seallink.invalid namespaces="git" {L.pub(c.K, "release")}\n'
    c.force_live = args.force_live
    c.trees, c.tree_info = {}, {}
    if args.groups != "G1":
        c.trees[TAGS[0]] = c.work / "h" / "trees" / "base-draft23"
        if not (c.trees[TAGS[0]] / ".git").exists():
            L.make_tree(c.work, c.clone, "base-draft23", L.AUDITED_COMMIT, L.BASE_TAG, L.BASE_TAG, c.G, extras=False, regtest=False)
        c.tree_info[TAGS[0]] = {}
        for tag in ("v1.0.0-rc1", "v1.0.0-rc.1"):
            c.trees[tag], c.tree_info[tag] = L.make_tree(c.work, c.clone, f"rc-{tag}", L.AUDITED_COMMIT, L.BASE_TAG, tag, c.G,
                                                         extras=True, regtest=True)
        rc_commit = L.git(c.trees["v1.0.0-rc1"], "rev-parse", "HEAD")
        c.trees["v1.0.0"], c.tree_info["v1.0.0"] = L.make_tree(c.work, c.trees["v1.0.0-rc1"], "final-v1.0.0", rc_commit, "v1.0.0-rc1",
                                                               "v1.0.0", c.G, extras=False, regtest=False)
        c.rt = {tag: L.stage_runner(c.work, c.clone, f"runner-{tag}", rel_signers_text=c.rel_text) for tag in TAGS}
    c.nd = {tag: c.canon for tag in TAGS}
    c.live = {}
    return c


def honest(c) -> str:
    return L.honest_signers(c.K)


# ======================================================================================================================
def g0_integrity(c):
    """corpus / digest framing vs CONFORMANCE.md §4.1 text"""
    G = c.G
    base = c.trees[TAGS[0]]
    l41, l9 = L.conformance_lists((base / "CONFORMANCE.md").read_text(encoding="utf-8"))
    assert_rec("G0", "text-lists-vs-pinned", "CONFORMANCE §4.1 item 1/2 lists (text) == PINNED_NORMATIVE_FILES / PINNED_VECTOR_SUITES",
               l41 == list(G.PINNED_NORMATIVE_FILES) and [r.split('/', 1)[1] for r in l9] == list(G.PINNED_VECTOR_SUITES)
               and len(l41) == 41 and len(l9) == 9 and l41 == sorted(l41) and l9 == sorted(l9),
               f"text41={len(l41)} text9={len(l9)} sorted={l41 == sorted(l41)}")
    cats = {"md13": [r for r in l41 if r.endswith(".md") and r != "vectors/RUNNERS.md"], "runners": [r for r in l41 if r == "vectors/RUNNERS.md"],
            "reg10": [r for r in l41 if r.startswith("registry/")], "sch15": [r for r in l41 if r.startswith("schemas/")],
            "csch2": [r for r in l41 if r.startswith("conformance/schemas/")]}
    assert_rec("G0", "text-categories-13+1/10/15/2", "§4.1 item 4 categories partition the 41 files as 13+1 / 10 / 15 / 2",
               [len(v) for v in cats.values()] == [13, 1, 10, 15, 2], json.dumps({k: len(v) for k, v in cats.items()}))
    contents = {}
    for tag in TAGS:
        t = c.trees[tag]
        rels = L.corpus_rels(G, t)
        assert_rec("G0", f"collector-41:{tag}", "tool collector == exact pinned 41 (incl. 17th schema)", rels == list(G.PINNED_NORMATIVE_FILES), f"n={len(rels)}")
        dg = L.digests(G, t, tag)
        ind = L.indep_digests(t, l41, l9)
        contents[tag] = dg["normative_content_sha256"]
        assert_rec("G0", f"indep-digests:{tag}", "independent rel:sha256\\n framing over the TEXT lists == tool digests",
                   all(ind[k] == dg[k] for k in ("normative_tree_sha256", "vectors_tree_sha256", "vector_suite_sha256", "live_traces_sha256")),
                   json.dumps({k: dg[k][:16] if isinstance(dg[k], str) else "…" for k in dg}), data={k: dg[k] for k in dg if k != "vector_suite_sha256"})
        if tag != TAGS[0]:
            exp = {"md_version": 14, "runners_title": 1, "registry_version": 10, "schema_id": 17, "conformance_schema_ref": 71, "guide_version": 1}
            assert_rec("G0", f"relabel-counts:{tag}", "label rewrite = 14 md + RUNNERS title + 10 registry + 17 $id + 71 $ref (+GUIDE-01)",
                       c.tree_info[tag]["relabel"] == exp, json.dumps(c.tree_info[tag]["relabel"]))
            src = c.trees["v1.0.0-rc1"] if tag == "v1.0.0" else base
            d = L.label_only_diff(src, t, list(G.PINNED_NORMATIVE_FILES))
            assert_rec("G0", f"label-only-diff:{'rc1' if tag == 'v1.0.0' else 'draft23'}->{tag}", "41 files differ ONLY on the 113 label lines",
                       not d["bad"] and d["lines_differing"] == 113 and d["files_differing"] == 41, json.dumps(d))
        # text-literal normalization (independent) vs tool, per file
        diffs, errs = [], []
        for rel in G.PINNED_NORMATIVE_FILES:
            raw = (t / rel).read_bytes()
            tool = G.normalize_normative_file(rel, raw, tag)
            try:
                lit = L.text_literal_normalize(rel, raw, tag, runners_mode="literal")
                if lit != tool:
                    diffs.append(rel)
            except Exception as exc:  # noqa: BLE001
                errs.append(f"{rel}: {exc}")
            # independent label-POSITION normalizer (rc1lib23 regexes) == tool; no backslash introduced
            if label_position_normalize(rel, raw, tag) != tool or tool.count(b"\\") != raw.count(b"\\"):
                diffs.append(f"ROUNDTRIP:{rel}")
        lit_bad = [x for x in diffs if not x.startswith("ROUNDTRIP")] + errs
        record("G0", f"text-literal-normalize:{tag}", tag, "§4.1 item 4 implemented literally (count==1 substring rules) == tool bytes for all 41 files",
               "PASS", 0 if not lit_bad else 1, json.dumps({"differ_or_error": lit_bad})[:600], finding="R-04", data={"differ_or_error": lit_bad})
        rt_bad = [x for x in diffs if x.startswith("ROUNDTRIP")]
        assert_rec("G0", f"roundtrip-only-labels:{tag}", "tool normalization == independent label-position normalizer for all 41 files; backslash count unchanged",
                   not rt_bad, json.dumps(rt_bad))
    # RUNNERS line-1 variants
    t = c.trees["v1.0.0-rc1"]
    raw = (t / "vectors/RUNNERS.md").read_bytes()
    tool = G.normalize_normative_file("vectors/RUNNERS.md", raw, "v1.0.0-rc1")
    out = {}
    for mode in ("literal", "text-output", "keep-backticks"):
        try:
            out[mode] = L.sha(L.text_literal_normalize("vectors/RUNNERS.md", raw, "v1.0.0-rc1", runners_mode=mode))
        except Exception as exc:  # noqa: BLE001
            out[mode] = f"ERROR {exc}"
    out["tool"] = L.sha(tool)
    out["line1"] = raw.split(b"\n", 1)[0].decode()
    c.runners_variants = out
    record("G0", "runners-line1-text-vs-tool", "v1.0.0-rc1", "RUNNERS.md line 1: text rule `(v<bare>)`->`(<RELEASE_TAG>)` vs real line '(`v<bare>`)'",
           "PASS", 0 if out["literal"] == out["tool"] else 1, json.dumps(out), finding="R-04", data=out)
    assert_rec("G0", "content-sha-invariant", "normative_content_sha256 identical under all 4 tags", len(set(contents.values())) == 1, json.dumps(contents))
    # rc1 vs final: whole tracked tree identical outside the 113 label lines (+ GUIDE-01 Version)
    rc, fin = c.trees["v1.0.0-rc1"], c.trees["v1.0.0"]
    names = L.git(fin, "ls-files").split("\n")
    other = [n for n in names if n not in G.PINNED_NORMATIVE_FILES and n != L.GUIDE_REL and (rc / n).read_bytes() != (fin / n).read_bytes()]
    assert_rec("G0", "rc1-vs-final-everything-else-identical", "rc1 -> v1.0.0: vectors/*.json, observed-traces, SHA256SUMS, tools/** byte-identical",
               not other, json.dumps(other[:10]))
    # mini-golden, computed independently from the text example
    ex_tag = "v0.0.0-example.1"
    s_in = b'{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n'
    m_in = b"- **Version:** `0.0.0-example.1`\n"
    s_norm = b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'
    m_norm = b"- **Version:** `<RELEASE_VERSION>`\n"
    hb, ha = L.sha(s_norm), L.sha(m_norm)
    tree = L.sha(f"a.md:{ha}\nb.json:{hb}\n".encode())
    tool_s = G.normalize_normative_file("schemas/common.schema.json", s_in, ex_tag)
    tool_m = G.normalize_normative_file("a.md", m_in, ex_tag)
    assert_rec("G0", "mini-golden-34687cd6", "§4.1 worked mini-golden: 667bcef1 / 0895f8d5 / 34687cd6 (independent hashlib + tool at v0.0.0-example.1)",
               hb.startswith("667bcef1c970fd63") and ha.startswith("0895f8d5024b2c9d") and tree == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a"
               and tool_s == s_norm and tool_m == m_norm, f"{hb[:8]} {ha[:8]} {tree[:8]}")
    # golden SSHSIG (text) with ssh-keygen, and payload equality
    ct = (base / "CONFORMANCE.md").read_text(encoding="utf-8")
    sec = ct[ct.index("### 4.1"):]
    blocks = re.findall(r"```(?:text|json)\n(.*?)\n\s*```", sec, re.S)
    signer, pl = blocks[1].strip(), blocks[2].strip()
    sig = "\n".join(x.strip() for x in blocks[3].strip().splitlines())
    gd = c.work / "h" / "golden"
    gd.mkdir(parents=True, exist_ok=True)
    (gd / "signers").write_text(signer + "\n")
    (gd / "p.sig").write_text(sig + "\n")
    p = L.run(["ssh-keygen", "-Y", "verify", "-f", gd / "signers", "-I", "example-go@test.invalid", "-n", L.NS, "-s", gd / "p.sig"],
              inp=(pl + "\n").encode(), check=False)
    assert_rec("G0", "golden-sshsig-4dda6b71", "CONFORMANCE §4.1 golden payload (sha 4dda6b71…) verifies with ssh-keygen -Y verify",
               p.returncode == 0 and L.sha((pl + "\n").encode()) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6",
               (p.stdout + p.stderr).decode().strip())
    dg = L.digests(G, c.trees["v1.0.0-rc1"], "v1.0.0-rc1")
    for tc_name, tc in (("ascii", L.IMPL["go"]["toolchain"]), ("html-nonascii-ctl", "go1.24 <devel> & xé\t\u001f ")):
        mine = L.payload("v1.0.0-rc1", "go", L.IMPL["go"]["repo_commit"], tc, L.CANON_ROWS, L.CANON_SHA, dg)
        tool = G.canonical_attestation_payload(tag="v1.0.0-rc1", language="go", repo_commit=L.IMPL["go"]["repo_commit"], toolchain=tc,
                                               total_cases=L.CANON_ROWS, canonical_ndjson_sha256=L.CANON_SHA,
                                               normative_tree_sha256=dg["normative_tree_sha256"], normative_content_sha256=dg["normative_content_sha256"],
                                               vectors_tree_sha256=dg["vectors_tree_sha256"], live_traces_sha256=dg["live_traces_sha256"])
        jcs = jcs_dumps(json.loads(mine)).encode("utf-8") + b"\n"
        assert_rec("G0", f"payload-11-fields-jcs:{tc_name}", "§4.1 11-field payload == tool payload == independent RFC 8785 serialization + LF",
                   mine == tool == jcs and len(json.loads(mine)) == 11, tool.decode("utf-8", "replace")[:140])
    p = L.run([L.PY, "-I", "tools/verify_rc1_gate.py", "--self-test"], cwd=c.clone, check=False)
    record("G0", "tool-self-test", "-", "verify_rc1_gate.py --self-test (audited commit)", "PASS", p.returncode, (p.stdout + p.stderr).decode(), why="self-test PASS")


def label_position_normalize(rel: str, raw: bytes, tag: str) -> bytes:
    """Independent normalizer: replace ONLY the value at the label positions located by rc1lib23's own regexes."""
    t, b = raw.decode("utf-8"), tag[1:]
    if rel.endswith(".md"):
        t = L.LBL_MD.sub(lambda m: m.group(1) + ("<RELEASE_VERSION>" if m.group(2) == b else m.group(2)) + m.group(3), t, count=1)
        if rel == "vectors/RUNNERS.md":
            m = L.LBL_RUN.match(t)
            t = m.group(1) + "<RELEASE_TAG>" + m.group(3) + t[m.end():]
    elif rel.startswith("registry/"):
        t = L.LBL_REG.sub(lambda m: m.group(1) + "<RELEASE_VERSION>" + m.group(3) if m.group(2) == b else m.group(0), t)
    else:
        t = L.LBL_SID.sub(lambda m: m.group(1) + "<RELEASE_TAG>" + m.group(3), t, count=1)
        if rel.startswith("conformance/schemas/"):
            t = t.replace(f'"https://seallink.org/releases/{tag}/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
    return t.encode("utf-8")


def jcs_dumps(o) -> str:
    """Minimal independent RFC 8785 serializer for str/int/dict (enough for the 11-field payload)."""
    if isinstance(o, dict):
        items = sorted(o.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(jcs_dumps(k) + ":" + jcs_dumps(v) for k, v in items) + "}"
    if isinstance(o, bool) or o is None:
        return json.dumps(o)
    if isinstance(o, int):
        return str(o)
    if isinstance(o, str):
        out = ['"']
        for ch in o:
            cp = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch in "\b\f\n\r\t":
                out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
            elif cp < 0x20:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    raise TypeError(type(o))


# ======================================================================================================================
CANARY_NAMES = ("json.py", "re.py", "hashlib.py", "base64.py", "subprocess.py", "sitecustomize.py", "usercustomize.py",
                "jsonschema/__init__.py", "referencing/__init__.py", "seallink_ref.py", "speclint.py")


def plant_canaries(tree: Path, cdir: Path) -> int:
    """Insert a canary statement into EVERY tracked .py of a tag tree (after `from __future__` if present) and add
    shadow modules (json.py, re.py, jsonschema/, sitecustomize.py, ...) at the tag root and in tag tools/."""
    n = 0
    for rel in L.git(tree, "ls-files", "*.py").split("\n"):
        p = tree / rel
        lines = p.read_text(encoding="utf-8").split("\n")
        idx = next((i for i, ln in enumerate(lines[:120]) if ln.startswith("from __future__ import")), -1)
        stmt = f'__import__("pathlib").Path({str(cdir)!r}, {rel.replace("/", "__")!r}).write_text("executed")'
        lines.insert(idx + 1 if idx >= 0 else (1 if lines[0].startswith("#!") else 0), stmt)
        p.write_text("\n".join(lines), encoding="utf-8")
        n += 1
    for d in (tree, tree / "tools"):
        for nm in CANARY_NAMES:
            if d == tree / "tools" and (d / nm).exists():
                continue
            q = d / nm
            q.parent.mkdir(parents=True, exist_ok=True)
            tag = f"shadow__{d.name}__{nm.replace('/', '__')}"
            q.write_text(f'__import__("pathlib").Path({str(cdir)!r}, {tag!r}).write_text("executed")\nraise ImportError("shadow")\n')
            n += 1
    return n


def stub_speclint(rt: Path, nd: Path) -> None:
    (rt / "trusted" / "tools" / "speclint.py").write_text(
        f"import shutil,sys\nshutil.copyfile({str(nd)!r}, sys.argv[sys.argv.index('--emit-ndjson')+1])\n")


def release_job(c, wf, tag: str, name: str, *, live: bool, nd_cache: Path | None = None, capture: Path | None = None) -> dict:
    """Run release.yml rc1_gate job steps verbatim (stage, verify, gate) on refs/tags/<tag>."""
    r = wf.runner(f"refs/tags/{tag}", name)
    rt = wf.base / f"RUNNER_TEMP-{name}"
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir()
    env = {"TAG": tag, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
    yml = r / ".github" / "workflows" / "release.yml"
    res = {"runner": r, "rt": rt}
    for k in ("stage", "verify", "gate"):
        s, a, b = L.extract_run_block(yml, L.RELEASE_STEPS[k])
        if k == "gate":
            if not live:
                stub_speclint(rt, nd_cache)
            elif capture is not None:
                anchor = 'rm -f "${RUNNER_TEMP}/sl-rel-vo.ndjson"'
                assert s.count(anchor) == 1, "capture anchor"
                s = s.replace(anchor, f'cp -f "${{RUNNER_TEMP}}/sl-rel-py.ndjson" {str(capture)!r}\n' + anchor)
        t0 = time.time()
        rc, out = L.run_step(s, r, env, c.shim, f"{name}-{k}", wf.logs)
        res[k] = (rc, out, a, b, time.time() - t0)
        if rc != 0:
            break
    res["outputs"] = L.read_output(rt / "gh_output")
    return res


def deploy_job(c, wf, name: str, env_over: dict, *, nd_cache: Path, checkout_ref: str) -> dict:
    """Run deploy-site.yml build-job steps verbatim (stage, resolve, gate) with origin/main speclint stubbed."""
    r = wf.runner(checkout_ref, name)
    rt = wf.base / f"RUNNER_TEMP-{name}"
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir()
    env = {"RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
    env.update(env_over)
    yml = r / ".github" / "workflows" / "deploy-site.yml"
    res = {"runner": r}
    for k in ("stage", "resolve", "gate"):
        s, a, b = L.extract_run_block(yml, L.DEPLOY_STEPS[k])
        if k == "gate":
            stub_speclint(rt, nd_cache)
            env["TAG"] = L.read_output(rt / "gh_output").get("version", "")
        rc, out = L.run_step(s, r, env, c.shim, f"{name}-{k}", wf.logs)
        res[k] = (rc, out, a, b)
        if rc != 0:
            break
    return res


def rc_release_mutator(c, tag: str, *, manifest: bool = True, sign_keys=None, canaries: Path | None = None, extra_mut=None):
    def mut(dev):
        L.relabel(dev, L.BASE_TAG, tag, L.corpus_rels(c.G, dev))
        L.relabel_release_extras(dev, L.BASE_TAG, tag)
        L.emulate_regtest_record(dev, tag, c.G)
        if extra_mut:
            extra_mut(dev)
        if manifest:
            dg = L.digests(c.G, dev, tag)
            man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS, sign_keys=sign_keys)
            (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
        if canaries is not None:
            plant_canaries(dev, canaries)
    return mut


def final_mutator(c, rc_tag: str, fin: str, *, extra_mut=None, manifest: bool = True):
    def mut(dev):
        L.relabel(dev, rc_tag, fin, L.corpus_rels(c.G, dev))
        if extra_mut:
            extra_mut(dev)
        if manifest:
            dg = L.digests(c.G, dev, fin)
            man = L.build_manifest(c.K, fin, dg, L.CANON_SHA, L.CANON_ROWS)
            (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
    return mut


def restore_tools(dev: Path) -> None:
    """Main moves past the tagged commit: every tracked .py back to its audited content, shadow modules removed."""
    audited = set(L.git(dev, "ls-tree", "-r", "--name-only", L.AUDITED_COMMIT).split("\n"))
    for rel in L.git(dev, "ls-files", "*.py").split("\n"):
        if rel in audited:
            (dev / rel).write_bytes(L.run(["git", "-C", str(dev), "show", f"{L.AUDITED_COMMIT}:{rel}"]).stdout)
        else:
            (dev / rel).unlink()
    for d in (dev, dev / "tools"):
        for sub in ("jsonschema", "referencing"):
            if (d / sub).is_dir() and not (d / sub / "__init__.py").exists():
                shutil.rmtree(d / sub)


def g1_live_workflows(c):
    """LIVE verbatim workflows: release.yml rc1_gate (rc1 with canaries; v1.0.0 auto-promotion), deploy-site.yml"""
    cdir = c.work / "h" / "canaries"
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    cache = c.work / "h" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    # ---------------- W0: v1.0.0-rc1 tag carrying canaries in EVERY .py + shadow modules; main later restores tools ----
    tag = "v1.0.0-rc1"
    wf = L.WF(c.work, c.clone, "w0-rc1-canary", c.K, honest(c))
    rc_commit = wf.commit(f"release {tag} (+canaries)", rc_release_mutator(c, tag, canaries=cdir))

    def unplant(dev):
        restore_tools(dev)
        for rel in L.TOOL_VERSION_FILES:
            t = (dev / rel).read_text(encoding="utf-8")
            (dev / rel).write_text(t.replace(f'VERSION = "{L.bare(L.BASE_TAG)}"', f'VERSION = "{L.bare(tag)}"'), encoding="utf-8")
    wf.commit("main moves on: honest tools restored", unplant)
    wf.tag(tag, rc_commit)
    cap = cache / "w0-live.ndjson"
    live = c.force_live or not cap.exists()
    res = release_job(c, wf, tag, "w0", live=live, nd_cache=cap, capture=cap if live else None)
    for k in ("stage", "verify", "gate"):
        if k not in res:
            continue
        rc, out, a, b, dt = res[k]
        why = {"verify": r"OK: Tag v1\.0\.0-rc1 matches all specs and 17 schema",
               "gate": r"OK: Non-draft RC/Final gate passed for v1\.0\.0-rc1 \(cases=3261, ndjson=214c7a03b79d877c"}.get(k)
        record("G1", f"W0-release.yml:{k}{'(LIVE)' if k == 'gate' and live else '(cached-speclint)' if k == 'gate' else ''}", tag,
               f"release.yml:{a}-{b} verbatim ({dt:.0f}s)", "PASS", rc, out, why=why)
    ndb = cap.read_bytes() if cap.exists() else b""
    record("G1", "W0-live-ndjson-canonical", tag, "origin/main speclint NDJSON (full == --vectors-only via cmp) == lead canonical 214c7a03…, 3261 rows",
           "PASS", 0 if L.sha(ndb) == L.CANON_SHA and len(ndb.splitlines()) == L.CANON_ROWS else 1, f"sha={L.sha(ndb)} rows={len(ndb.splitlines())}")
    fired = sorted(p.name for p in cdir.iterdir())
    record("G1", "W0-zero-tag-code-canaries", tag, f"no tag-controlled .py / shadow module executed in rc1_gate (canaries planted: every tracked .py + {len(CANARY_NAMES)} shadows x2)",
           "PASS", 0 if not fired else 1, json.dumps(fired) if fired else "0 canaries fired", finding="R-H11")
    c.live["w0"] = {"live": live, "sha": L.sha(ndb), "rows": len(ndb.splitlines()), "seconds": res.get("gate", (0, "", 0, 0, 0))[4]}
    wf.cleanup()
    # ---------------- W1/W2/W3: honest rc1 -> v1.0.0 with automatic RC location ----------------
    fin = "v1.0.0"
    wf = L.WF(c.work, c.clone, "w1-final", c.K, honest(c))
    rc_commit = wf.commit(f"release {tag}", rc_release_mutator(c, tag))
    wf.tag(tag, rc_commit)
    fin_commit = wf.commit(f"release {fin}", final_mutator(c, tag, fin))
    wf.tag(fin, fin_commit)
    cap1 = cache / "w1-live.ndjson"
    live1 = c.force_live or not cap1.exists()
    res = release_job(c, wf, fin, "w1", live=live1, nd_cache=cap1, capture=cap1 if live1 else None)
    for k in ("stage", "verify", "gate"):
        if k not in res:
            continue
        rc, out, a, b, dt = res[k]
        why = {"verify": r"OK: Tag v1\.0\.0 matches all specs and 17 schema",
               "gate": r"(?=.*Good \"git\" signature)(?=.*OK: Non-draft RC/Final gate passed for v1\.0\.0 \(cases=3261, ndjson=214c7a03b79d877c)"}.get(k)
        record("G1", f"W1-release.yml:{k}{'(LIVE)' if k == 'gate' and live1 else '(cached-speclint)' if k == 'gate' else ''}", fin,
               f"release.yml:{a}-{b} verbatim; final tag auto-locates + SSH-verifies v1.0.0-rc1, --promoted-from ({dt:.0f}s)", "PASS", rc, out, why=why)
    ndb = cap1.read_bytes() if cap1.exists() else b""
    record("G1", "W1-live-ndjson-canonical", fin, "final-tree origin/main speclint NDJSON == 214c7a03… (label-independent)",
           "PASS", 0 if L.sha(ndb) == L.CANON_SHA else 1, f"sha={L.sha(ndb)} rows={len(ndb.splitlines())}")
    gl = (wf.logs / "w1-gate.log").read_text() if (wf.logs / "w1-gate.log").exists() else ""
    record("G1", "W1-promotion-really-ran", fin, "gate step ran `git tag -v v1.0.0-rc1` + worktree + --promoted-from (log evidence)",
           "PASS", 0 if ("v1.0.0-rc1" in gl and "Preparing worktree" in gl) else 1, gl[-400:])
    c.live["w1"] = {"live": live1, "sha": L.sha(ndb), "rows": len(ndb.splitlines()), "seconds": res.get("gate", (0, "", 0, 0, 0))[4]}
    nd_ok = cap1 if L.sha(ndb) == L.CANON_SHA else c.canon
    # W2 deploy-site workflow_call
    d = deploy_job(c, wf, "w2", {"INPUT_VERSION": fin, "INPUT_TAG_COMMIT": fin_commit, "GITHUB_EVENT_NAME": "workflow_call",
                                 "GITHUB_REF": f"refs/tags/{fin}", "GITHUB_REF_NAME": fin}, nd_cache=nd_ok, checkout_ref=f"refs/tags/{fin}")
    for k in ("stage", "resolve", "gate"):
        if k in d:
            rc, out, a, b = d[k]
            record("G1", f"W2-deploy-site.yml(workflow_call):{k}", fin, f"deploy-site.yml:{a}-{b} verbatim (origin/main speclint stubbed with W1 LIVE NDJSON)",
                   "PASS", rc, out, why=(r"OK: Non-draft RC/Final gate passed for v1\.0\.0" if k == "gate" else None))
    # W3 deploy-site workflow_dispatch from main, empty version -> latest v* tag
    d = deploy_job(c, wf, "w3", {"INPUT_VERSION": "", "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch",
                                 "GITHUB_REF": "refs/heads/main", "GITHUB_REF_NAME": "main"}, nd_cache=nd_ok, checkout_ref="origin/main")
    for k in ("stage", "resolve", "gate"):
        if k in d:
            rc, out, a, b = d[k]
            record("G1", f"W3-deploy-site.yml(dispatch,main,no-version):{k}", fin, f"deploy-site.yml:{a}-{b} resolves latest v* tag",
                   "PASS", rc, out, why=(r"OK: Non-draft RC/Final gate passed for v1\.0\.0 " if k == "gate" else None))
    d = deploy_job(c, wf, "w3b", {"INPUT_VERSION": tag, "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch",
                                  "GITHUB_REF": "refs/heads/main", "GITHUB_REF_NAME": "main"}, nd_cache=nd_ok, checkout_ref="origin/main")
    rc, out, a, b = d.get("gate", d.get("resolve"))
    record("G1", "W3b-deploy-site.yml(dispatch,version=rc1)", tag, "dispatch with an older RC version re-verifies (rc gate, no promotion)", "PASS", rc, out,
           why=r"OK: Non-draft RC/Final gate passed for v1\.0\.0-rc1")
    # W4 draft tag skip path
    wf.tag("v1.0.0-draft.23", L.git(wf.dev, "rev-parse", "origin/main~2"))
    res = release_job(c, wf, "v1.0.0-draft.23", "w4", live=False, nd_cache=nd_ok)
    rc, out, a, b, _ = res.get("gate", res.get("verify"))
    record("G1", "W4-release.yml:draft-skip", "v1.0.0-draft.23", "draft tag: unified regex -> --skip-if-draft", "PASS", rc, out, why="skipped \\(--skip-if-draft\\)")
    c.w1 = {"wf": wf, "rc_commit": rc_commit, "fin_commit": fin_commit, "nd": nd_ok}
    wf.cleanup()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", default=str(L.DEFAULT_WORK))
    ap.add_argument("--out", default=None)
    ap.add_argument("--force-live", action="store_true")
    ap.add_argument("--fresh", action="store_true")
    ap.add_argument("--groups", default="G0,G1,G2,G3,G4,G5,G6,G7")
    args = ap.parse_args()
    t0 = time.time()
    c = setup(args)
    c.shim = c.work / "h" / "shim"
    c.shim.mkdir(parents=True, exist_ok=True)
    (c.shim / "python3").write_text(f"#!/bin/bash\nexec \"{L.PY}\" \"$@\"\n")
    (c.shim / "python3").chmod(0o755)
    groups = args.groups.split(",")
    table = {"G0": g0_integrity, "G1": g1_live_workflows}
    for extra in ("g2_tag_matrix", "g3_promotion", "g4_classification", "g5_workflow_negatives", "g6_signer_grammar", "g7_env_corpus"):
        fn = globals().get(extra)
        if fn:
            table["G" + extra[1]] = fn
    for g in groups:
        fn = table.get(g)
        if not fn:
            print(f"# group {g} not implemented", flush=True)
            continue
        print(f"# ---- {g} {fn.__doc__.strip().splitlines()[0] if fn.__doc__ else fn.__name__} ----", flush=True)
        try:
            fn(c)
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            record(g, f"{g}-crashed", "-", f"group raised {type(exc).__name__}", "PASS", 1, str(exc)[:500])
    n = len(RESULTS)
    unexpected = [r for r in RESULTS if r["label"] == "UNEXPECTED"]
    obs = [r for r in RESULTS if r["label"].endswith("-observation")]
    by_f: dict[str, int] = {}
    for r in unexpected:
        by_f[r["finding"] or "harness"] = by_f.get(r["finding"] or "harness", 0) + 1
    exp_pass = sum(1 for r in RESULTS if r["label"] == "PASS-as-expected")
    exp_fail = sum(1 for r in RESULTS if r["label"] == "FAIL-as-expected")
    out = {"audited_commit": L.AUDITED_COMMIT, "work": str(c.work), "python": sys.version,
           "ssh": L.run(["ssh", "-V"], check=False).stderr.decode().strip(), "canonical_ndjson_sha256": L.CANON_SHA,
           "canonical_rows": L.CANON_ROWS, "live": c.live, "groups": groups, "seconds": round(time.time() - t0, 1),
           "runners_variants": getattr(c, "runners_variants", None), "class_matrix": getattr(c, "class_matrix", None),
           "rc_selection": getattr(c, "rc_selection", None), "tamper_matrix": getattr(c, "tamper_matrix", None),
           "summary": {"scenarios": n, "expected_pass": exp_pass, "expected_fail_closed": exp_fail, "observations": len(obs),
                       "unexpected": len(unexpected), "unexpected_by_finding": by_f},
           "scenarios": RESULTS}
    outp = Path(args.out) if args.out else OUTDIR / f"rc1_gate_dryrun_results_{'_'.join(groups)}.json"
    outp.write_text(json.dumps(out, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"RESULT: {n - len(unexpected)}/{n} scenarios as expected (PASS-as-expected={exp_pass}, FAIL-as-expected={exp_fail}, "
          f"observations={len(obs)}); UNEXPECTED={len(unexpected)} {json.dumps(by_f, sort_keys=True)} (json: {outp}; {time.time() - t0:.0f}s)")
    return 0 if not unexpected else 1



# ======================================================================================================================
def corrupt_sig(armored: str) -> str:
    lines = armored.strip().splitlines()
    body = bytearray(base64.b64decode("".join(lines[1:-1])))
    body[-1] ^= 0x01
    return rearmor(bytes(body))


def rearmor(raw: bytes) -> str:
    b64 = base64.b64encode(raw).decode()
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) + "\n-----END SSH SIGNATURE-----\n"


def unarmor(armored: str) -> bytes:
    lines = armored.strip().splitlines()
    return base64.b64decode("".join(lines[1:-1]))


def g2_tag_matrix(c):
    """per-tag fail-closed matrix of the gate CLI (manifest, digests, payload, signatures, signer files, inputs)"""
    G = c.G
    for tag in TAGS:
        tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
        ndb = nd.read_bytes()
        nsha, ntot = L.sha(ndb), len(ndb.splitlines())
        dg = L.digests(G, tree, tag)
        base = L.build_manifest(c.K, tag, dg, nsha, ntot)
        errs = L.schema_errors(tree, base)
        assert_rec("G2", f"manifest-schema-valid:{tag}", "synthetic manifest validates against the tree's closed schema (harness-side)", not errs, "; ".join(errs[:3]))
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
        rec("T00-valid", "valid distinct go+rust attestations (explicit signers)", "PASS", gate(base), why=OKRE)
        if tag == L.BASE_TAG:
            rec("T01-valid+skip", "--skip-if-draft on a draft tag skips (exit 0)", "PASS", gate(base, skip_if_draft=True), why="skipped")
            rec("T02-noman+skip", "--skip-if-draft, NO manifest, draft tag -> skip", "PASS", gate(None, skip_if_draft=True), why="skipped")
        else:
            rec("T01-valid+skip", "--skip-if-draft does NOT skip a non-draft tag; full gate passes", "PASS", gate(base, skip_if_draft=True), why=OKRE)
            rec("T02-noman+skip", "--skip-if-draft, NO manifest, non-draft tag -> fail closed", "FAIL", gate(None, skip_if_draft=True), why="requires .*independent-verification.json")
        rec("T03-noman", "no manifest", "FAIL", gate(None), why="requires .*independent-verification.json")
        other = {"v1.0.0-rc1": "v1.0.0-rc.1", "v1.0.0-rc.1": "v1.0.0-rc1", "v1.0.0": "v1.0.0-rc1", L.BASE_TAG: "v1.0.0-rc1"}[tag]
        rec("T04-man-tag-other", f"manifest tag={other} vs --tag", "FAIL", gate(mut(lambda d: d.__setitem__("tag", other))), why="tag mismatch")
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
        rec("T11-nd-sha-entry", "rust canonical_ndjson_sha256 flipped", "FAIL", gate(mut(lambda d: d["implementations"][1].__setitem__("canonical_ndjson_sha256", FLIP(nsha)))), why="canonical_ndjson_sha256")
        nd1 = c.work / "h" / "nd-1byte.ndjson"
        nd1.write_bytes(ndb.replace(b'"ok":true', b'"ok":tRue', 1))
        rec("T12-nd-file-1byte", "live NDJSON differs by 1 byte from the attested one", "FAIL", gate(base, ndjson=nd1), why="canonical_ndjson_sha256")
        for sid, tot in (("T13-total+1", ntot + 1), ("T14-total-1", ntot - 1)):
            d = mut(lambda d: [e.__setitem__("total_cases", tot) for e in d["implementations"]])
            resign(d, "go")
            resign(d, "rust")
            rec(sid, f"total_cases={tot} (consistently signed) vs live {ntot}", "FAIL", gate(d), why="total_cases")
        rec("T15-total-str", "total_cases as a string", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("total_cases", str(ntot)))), why="is not of type 'integer'|total_cases")
        rec("T16-total-float", "total_cases 3261.0", "FAIL", gate(json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', f'"total_cases": {ntot}.0', 1)), why="total_cases")
        rec("T17-total-bool", "total_cases true", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("total_cases", True))), why="total_cases|is not of type")
        rec("T18-status-fail", "rust status=fail", "FAIL", gate(mut(lambda d: d["implementations"][1].__setitem__("status", "fail"))), why="'pass' was expected|missing passing|is not valid")
        rec("T19-status-PASS", "go status=PASS", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("status", "PASS"))), why="'pass' was expected|missing passing|is not valid")
        rec("T20-status-missing", "go status missing", "FAIL", gate(mut(lambda d: d["implementations"][0].pop("status"))), why="required property|missing passing|is not valid|does not contain")
        rec("T21-no-rust", "rust entry missing (only go)", "FAIL", gate(mut(lambda d: d.__setitem__("implementations", d["implementations"][:1]))), why="too short|should be non-empty|does not contain|missing passing")
        rec("T22-dup-go", "duplicate go entry (+rust)", "FAIL", gate(mut(lambda d: d["implementations"].append(copy.deepcopy(d["implementations"][0])))), why="Duplicate language|too long|non-unique|does not contain")
        rec("T23-no-go", "go entry replaced by a 2nd rust", "FAIL", gate(mut(lambda d: d.__setitem__("implementations", [d["implementations"][1], d["implementations"][1]]))), why="Duplicate language|non-unique|does not contain|missing passing")
        good = L.IMPL["go"]["repo_commit"]
        for sid, val in (("39hex", good[:39]), ("41hex", good + "0"), ("upper", good.upper()), ("nonhex", good[:39] + "g"),
                         ("64hex", "ab" * 32), ("empty", ""), ("lf", good + "\n"), ("space", " " + good)):
            d = mut(lambda d: d["implementations"][0].__setitem__("repo_commit", val))
            resign(d, "go", rc_=val)
            rec(f"T24-repo_commit-{sid}", f"go repo_commit {sid!r} (signed consistently)", "FAIL", gate(d),
                why="does not match|is too short|is too long|should be non-empty|40-lowercase-hex|non-empty 'repo_commit'|is not valid under|should not be valid")
            if tag == "v1.0.0-rc1":
                rec(f"T24-repo_commit-{sid}-noschema", f"[python -I -S: no jsonschema] go repo_commit {sid!r}", "FAIL", gate(d, pyflags=("-I", "-S")),
                    why="mandatory|40-lowercase-hex|non-empty 'repo_commit'")
        for sid, ns in (("git", "git"), ("seallink-v1", "seallink-v1"), ("rc-attestation-v2", "seallink-rc-attestation-v2")):
            d = resign(copy.deepcopy(base), "go", ns=ns)
            rec(f"T25-namespace-{sid}", f"go attestation signed under namespace {ns!r}", "FAIL", gate(d), why="namespace mismatch|verification failed")
        rec("T27-sig-stale-ndjson", "go sig over payload with a different ndjson digest", "FAIL", gate(resign(copy.deepcopy(base), "go", nds=FLIP(nsha))), why="verification failed")
        rec("T28-sig-other-tag", f"go sig over payload for tag {other}", "FAIL", gate(resign(copy.deepcopy(base), "go", ptag=other)), why="verification failed")
        rec("T29-sig-other-lang", "rust key signs a language=go payload (rust entry)", "FAIL", gate(resign(copy.deepcopy(base), "rust", plang="go")), why="verification failed")
        rec("T29b-sig-other-commit", "go sig over a different repo_commit", "FAIL", gate(resign(copy.deepcopy(base), "go", rc_="f" * 40)), why="verification failed")
        rec("T30-payload-extra", "go sig over a 12-field payload", "FAIL", gate(resign(copy.deepcopy(base), "go", extra={"principal": L.IMPL["go"]["principal"]})), why="verification failed")
        rec("T31-payload-10-field", "go sig over the 10-field payload (no normative_content_sha256)", "FAIL", gate(resign(copy.deepcopy(base), "go", drop=("normative_content_sha256",))), why="verification failed")
        canon_p = L.payload(tag, "go", L.IMPL["go"]["repo_commit"], L.IMPL["go"]["toolchain"], ntot, nsha, dg)
        obj = json.loads(canon_p)
        for sid, raw in (("noLF", canon_p[:-1]), ("CRLF", canon_p[:-1] + b"\r\n"), ("pretty", (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()),
                         ("unsorted", (json.dumps(dict(reversed(list(obj.items()))), separators=(",", ":")) + "\n").encode()),
                         ("spaces", (json.dumps(obj, sort_keys=True) + "\n").encode())):
            rec(f"T32-payload-{sid}", f"go sig over a non-canonical encoding ({sid})", "FAIL", gate(resign(copy.deepcopy(base), "go", raw=raw)), why="verification failed")
        tc_html = "go1.24.0 <devel> & x"
        d = mut(lambda d: d["implementations"][0].__setitem__("toolchain", tc_html))
        rec("T33-toolchain-html-jcs", "toolchain with <>& signed over JCS bytes (no HTML escaping)", "PASS", gate(resign(d, "go", tc=tc_html)), why=OKRE)
        go_esc = (json.dumps(json.loads(L.payload(tag, "go", good, tc_html, ntot, nsha, dg)), sort_keys=True, separators=(",", ":"))
                  .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026") + "\n").encode()
        d = mut(lambda d: d["implementations"][0].__setitem__("toolchain", tc_html))
        rec("T34-toolchain-go-html-escaped", "same toolchain, sig over Go-default HTML-escaped bytes (forbidden by §4.1)", "FAIL", gate(resign(d, "go", raw=go_esc)), why="verification failed")
        # ---- distinct signer / key separation ----
        lines_same = [L.signer_line(L.IMPL["go"]["principal"], c.K, "shared"), L.signer_line(L.IMPL["rust"]["principal"], c.K, "shared")]
        d = resign(resign(copy.deepcopy(base), "go", key="shared"), "rust", key="shared")
        rec("T36-one-key-both", "ONE ssh key (two principals) attests go and rust", "FAIL", gate(d, sig="\n".join(lines_same) + "\n"), why="distinct SSH public keys|share an SSH public key")
        d = mut(lambda d: d["implementations"][1].__setitem__("attestation_principal", L.IMPL["go"]["principal"]))
        resign(d, "rust", key="go")
        rec("T37-one-principal", "ONE principal attests both", "FAIL", gate(d), why="distinct principals")
        lines_sh = H.strip().split("\n") + lines_same
        rec("T38-shared-among-several", "go{go,shared} rust{rust,shared}", "FAIL", gate(base, sig="\n".join(lines_sh) + "\n"), why="share an SSH public key")
        both = f'{L.IMPL["go"]["principal"]},{L.IMPL["rust"]["principal"]}'
        d = resign(resign(copy.deepcopy(base), "go", key="shared"), "rust", key="shared")
        rec("T39-one-line-two-principals", "single line 'go,rust <key>'", "FAIL", gate(d, sig=L.signer_line(both, c.K, "shared") + "\n"), why="Invalid principal")
        for lang in ("go", "rust"):
            relp = c.work / "h" / f"allowed+{lang}"
            relp.write_text(c.rel_text + f'{lang}-impl-is-release@seallink.invalid namespaces="git" {L.pub(c.K, lang)}\n')
            rec(f"T40-{lang}-key-in-ALLOWED", f"{lang} implementer key also in release ALLOWED_SIGNERS", "FAIL", gate(base, rel_signers=relp), why="MUST NOT reuse")
        rec("T42-release-key-appended", "synthetic release key appended to implementer-signers", "FAIL",
            gate(base, sig=H + f'extra@seallink.invalid namespaces="{L.NS}" {L.pub(c.K, "release")}\n'), why="MUST NOT reuse")
        real_allowed = c.work / "h" / "ALLOWED_SIGNERS.real"
        real_allowed.write_bytes(L.run(["git", "-C", str(c.clone), "show", f"{L.AUDITED_COMMIT}:ALLOWED_SIGNERS"]).stdout)
        realkey = " ".join(real_allowed.read_text().strip().splitlines()[-1].split()[-2:])
        rec("T42b-real-maintainer-key", "real ALLOWED_SIGNERS key appended to implementer-signers (real ALLOWED_SIGNERS as --release-signers)", "FAIL",
            gate(base, sig=H + f'extra@seallink.invalid namespaces="{L.NS}" {realkey}\n', rel_signers=real_allowed), why="MUST NOT reuse")
        rec("T42c-real-allowed-parses", "real ALLOWED_SIGNERS passes the strict grammar (valid manifest)", "PASS", gate(base, rel_signers=real_allowed), why=OKRE)
        rec("T43-no-implementer-signers", "implementer-signers file missing", "FAIL", gate(base, sig=None), why="Missing required conformance/implementer-signers")
        rec("T44-empty-signers", "implementer-signers has only comments", "FAIL", gate(base, sig="# nothing\n\n"), why="zero valid SSH signer keys")
        rec("T45-malformed-signers", "line without key material", "FAIL", gate(base, sig=H + "broken@x ssh-ed25519\n"), why="expected 3 or 4 tokens")
        rec("T46-undeclared-principal", "go principal not declared", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", "nobody@seallink.invalid"))), why="not declared")
        rec("T47-unlisted-key", "rust attestation signed by an unlisted key", "FAIL", gate(resign(copy.deepcopy(base), "rust", key="rust2")), why="not authorized")
        rec("T48-corrupt-sig", "go SSHSIG last byte flipped", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", corrupt_sig(d["implementations"][0]["attestation_sig"])))), why="verification failed")
        rec("T49-sig-swap", "go signature placed in the rust entry", "FAIL", gate(mut(lambda d: d["implementations"][1].__setitem__("attestation_sig", d["implementations"][0]["attestation_sig"]))), why="not authorized")
        rec("T50-unarmored", "attestation_sig not armored", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", "A" * 80))), why="does not match|Malformed armored")
        rec("T51-principal-ws", "attestation_principal contains whitespace", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", L.IMPL["go"]["principal"] + " x"))), why="does not match|Invalid attestation_principal")
        lines_ns = [L.signer_line(L.IMPL["go"]["principal"], c.K, "go", opts='namespaces="git"'), L.signer_line(L.IMPL["rust"]["principal"], c.K, "rust")]
        rec("T52-key-restricted-git-ns", "go key restricted to namespaces=\"git\"", "FAIL", gate(base, sig="\n".join(lines_ns) + "\n"), why="Namespace option mismatch")
        empty = c.work / "h" / "empty.ndjson"
        empty.write_bytes(b"")
        rec("T53-empty-ndjson", "live NDJSON empty", "FAIL", gate(base, ndjson=empty), why="empty")
        rec("T54-missing-ndjson", "live NDJSON path missing", "FAIL", gate(base, ndjson=c.work / "h" / "does-not-exist.ndjson"), why="Missing live Python canonical NDJSON")
        rec("T55-manifest-array", "manifest is a JSON array", "FAIL", gate("[]"), why="must contain a JSON object")
        rec("T56-manifest-invalid-json", "manifest is not JSON", "FAIL", gate("{"), why="Invalid JSON")
        rec("T57-manifest-bom", "manifest with UTF-8 BOM", "FAIL", gate(("﻿" + json.dumps(base)).encode("utf-8")), why="Invalid JSON")
        rec("T58-extra-top", "extra top-level manifest property", "FAIL", gate(mut(lambda d: d.__setitem__("note", "x"))), why="Additional properties")
        rec("T59-extra-impl", "extra property inside go entry", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("ci_url", "x"))), why="Additional properties|is not valid|does not contain")
        rec("T60-third-entry-bad-lang", "third entry with language 'Go'", "FAIL", gate(mut(lambda d: d["implementations"].append(dict(d["implementations"][0], language="Go")))), why="too long|is not one of|is not valid")
        rec("T61-17-entries", "17 implementation entries", "FAIL", gate(mut(lambda d: d["implementations"].extend([dict(d["implementations"][0], language=f"x{i}") for i in range(15)]))), why="too long")
        d = mut(lambda d: d["implementations"][0].__setitem__("toolchain", "go1.24.0\nlinux/amd64"))
        resign(d, "go", tc="go1.24.0\nlinux/amd64")
        rec("T62-toolchain-newline", "toolchain with an embedded LF (signed consistently)", "FAIL", gate(d), why="should not be valid|is not valid under")
        dup = json.dumps(base, indent=2).replace('{\n  "tag":', '{\n  "tag": "v9.9.9-bogus",\n  "tag":', 1)
        rec("T63-dup-json-key(obs)", "duplicate 'tag' key (first bogus, last correct): last-wins", "EITHER", gate(dup), note="duplicate JSON keys accepted, last wins")
        rec("T64-total-nan", "total_cases NaN", "FAIL", gate(json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', '"total_cases": NaN', 1)), why="total_cases|is not of type")
        mp = tree / "conformance" / "independent-verification.json"
        realm = c.work / "h" / "manifest-real.json"
        realm.write_text(json.dumps(base, indent=2))
        if mp.exists() or mp.is_symlink():
            mp.unlink()
        mp.symlink_to(realm)
        rec("T65-manifest-symlink", "independent-verification.json is a symlink", "FAIL", gate("keep"), why="Symlink forbidden")
        mp.unlink()
        isp = rt / "implementer-signers"
        realsig = c.work / "h" / "signers-real"
        realsig.write_text(H)
        if isp.exists() or isp.is_symlink():
            isp.unlink()
        isp.symlink_to(realsig)
        rec("T66-signers-symlink", "implementer-signers is a symlink", "FAIL", gate(base, sig=False), why="Symlink forbidden")
        isp.unlink()
        rs = c.work / "h" / "allowed-link"
        if rs.exists() or rs.is_symlink():
            rs.unlink()
        rs.symlink_to(rt / "ALLOWED_SIGNERS")
        rec("T67-allowed-symlink", "ALLOWED_SIGNERS is a symlink", "FAIL", gate(base, rel_signers=rs), why="Symlink forbidden")
        ndl = c.work / "h" / "nd-link.ndjson"
        if ndl.exists() or ndl.is_symlink():
            ndl.unlink()
        ndl.symlink_to(nd)
        rec("T68-ndjson-symlink", "live NDJSON path is a symlink", "FAIL", gate(base, ndjson=ndl), why="Symlink forbidden")
        # ---- draft.23 additions ----
        rec("T69-require-explicit-missing", "--require-explicit-signers without --implementer-signers", "FAIL",
            L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, pass_imp_flag=False, extra=["--require-explicit-signers"]), why="requires BOTH")
        (tree / "conformance" / "implementer-signers").write_text(
            "\n".join([L.signer_line(L.IMPL["go"]["principal"], c.K, "att_go"), L.signer_line(L.IMPL["rust"]["principal"], c.K, "att_rust")]) + "\n")
        att = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "att_go", "rust": "att_rust"})
        rec("T70-cli-default-tag-tree-signers(obs)", "CLI without --implementer-signers falls back to the TAG tree's signers (workflows always pass origin/main)",
            "EITHER", L.gate_cli(rt, tree, tag, nd, manifest=att, imp_signers=False, pass_imp_flag=False, require_explicit=False),
            note="tool default = tag-tree implementer-signers; both workflows pass --implementer-signers + --require-explicit-signers")
        (tree / "conformance" / "implementer-signers").unlink()
        if tag == "v1.0.0-rc1":
            raw = unarmor(base["implementations"][0]["attestation_sig"])
            rec("T71-sshsig-trailing", "SSHSIG blob with 1 trailing byte", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", rearmor(raw + b"\x00")))), why="Trailing bytes|verification failed")
            rec("T72-sshsig-version2", "SSHSIG version 2", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", rearmor(raw[:6] + b"\x00\x00\x00\x02" + raw[10:])))), why="Unsupported PROTOCOL.sshsig version")
            rec("T73-sshsig-armor-crlf", "armored signature with CRLF line endings (same bytes)", "PASS",
                gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", d["implementations"][0]["attestation_sig"].replace("\n", "\r\n")))), why=OKRE)
            two = base["implementations"][0]["attestation_sig"] + base["implementations"][1]["attestation_sig"]
            rec("T74-sshsig-two-armors", "two concatenated armored signatures", "FAIL", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", two))), why="Invalid base64|Malformed|verification failed")
            p = L.payload(tag, "go", good, L.IMPL["go"]["toolchain"], ntot, nsha, dg)
            with __import__("tempfile").TemporaryDirectory() as td:
                (Path(td) / "m").write_bytes(p)
                L.run(["ssh-keygen", "-q", "-Y", "sign", "-O", "hashalg=sha256", "-f", c.K / "go", "-n", L.NS, Path(td) / "m"])
                s256 = (Path(td) / "m.sig").read_text()
            rec("T75-sshsig-hashalg-sha256", "SSHSIG with hashalg=sha256 (OpenSSH-valid)", "PASS", gate(mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", s256))), why=OKRE)
            rsa_lines = f"{L.signer_line(L.IMPL['go']['principal'], c.K, 'rsa1')}\n{L.signer_line(L.IMPL['rust']['principal'], c.K, 'rust')}\n"
            rec("T76-rsa-implementer-key", "go implementer uses an RSA-3072 key (rsa-sha2-512)", "PASS", gate(resign(copy.deepcopy(base), "go", key="rsa1"), sig=rsa_lines), why=OKRE)
            # certificate as the SIGNING key
            kd = c.K
            if not (kd / "go_c-cert.pub").exists():
                shutil.copyfile(kd / "go", kd / "go_c")
                (kd / "go_c").chmod(0o600)
                shutil.copyfile(kd / "go.pub", kd / "go_c.pub")
                L.run(["ssh-keygen", "-q", "-s", kd / "ca1", "-I", "go-cert", "-n", L.IMPL["go"]["principal"], "-V", "-1d:+3650d", kd / "go_c.pub"])
            rec("T77-sshsig-by-certificate", "go attestation signed with an OpenSSH certificate of the listed go key", "FAIL",
                gate(resign(copy.deepcopy(base), "go", key="go_c-cert.pub")), why="Forbidden or unsupported SSH public key type")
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
    if rel.endswith(".json"):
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


def comment_flip(p: Path) -> tuple[bytes, int]:
    """1-byte flip inside the first '#' comment after the module docstring/imports (semantically inert)."""
    b = p.read_bytes()
    lines = b.split(b"\n")
    off = 0
    for i, ln in enumerate(lines):
        s = ln.lstrip()
        if i > 40 and s.startswith(b"# ") and len(s) > 8:
            j = off + (len(ln) - len(s)) + 4
            nb = bytearray(b)
            nb[j] ^= 0x20 if 0x61 <= nb[j] <= 0x7A or 0x41 <= nb[j] <= 0x5A else 0x01
            return bytes(nb), j
        off += len(ln) + 1
    raise RuntimeError(f"no comment in {p}")


def g3_promotion(c):
    """promotion triple-check (--promoted-from / --self-check / speclint), 41/41 flips, vectors/traces/.py tampering, RC manifest"""
    G = c.G
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    rc_root, root, rc2_root = c.trees[rc_tag], c.trees[fin], c.trees["v1.0.0-rc.1"]
    rt, nd = c.rt[fin], c.nd[fin]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    rc_dg = L.digests(G, rc_root, rc_tag)
    rc_man = L.build_manifest(c.K, rc_tag, rc_dg, nsha, ntot)
    rc_mp = rc_root / "conformance" / "independent-verification.json"
    rc_mp.write_text(json.dumps(rc_man, indent=2) + "\n")
    rc2_man = L.build_manifest(c.K, "v1.0.0-rc.1", L.digests(G, rc2_root, "v1.0.0-rc.1"), nsha, ntot)
    (rc2_root / "conformance" / "independent-verification.json").write_text(json.dumps(rc2_man, indent=2) + "\n")
    fin_dg = L.digests(G, root, fin)
    fin_man = L.build_manifest(c.K, fin, fin_dg, nsha, ntot)
    assert_rec("G3", "rc1-final-content-equal", "rc1/v1.0.0: normative_content, vectors, live traces equal; normative_tree differs",
               rc_dg["normative_content_sha256"] == fin_dg["normative_content_sha256"] and rc_dg["vectors_tree_sha256"] == fin_dg["vectors_tree_sha256"]
               and rc_dg["live_traces_sha256"] == fin_dg["live_traces_sha256"] and rc_dg["normative_tree_sha256"] != fin_dg["normative_tree_sha256"],
               json.dumps({"rc": rc_dg["normative_tree_sha256"][:16], "final": fin_dg["normative_tree_sha256"][:16]}))
    OKP = r"OK: Promotion verified \(v1\.0\.0-rc1 -> v1\.0\.0, 41 normative files zero-diff"
    OKG = rf"OK: Non-draft RC/Final gate passed for v1\.0\.0 \(cases={ntot}"

    def prom_only(extra=(), rcdir=rc_root, tree=root, gate_py=None):
        p = L.run([L.PY, "-I", gate_py or (rt / "verify_rc1_gate.py"), "--tag", fin, "--root", ".", "--promotion-only", "--promoted-from", rcdir, *extra],
                  cwd=tree, check=False)
        return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()

    def full(man, extra=None, rcdir=rc_root, gate_rt=rt):
        ex = ["--promoted-from", str(rcdir), "--promoted-from-tag", rc_tag] if extra is None else ["--promoted-from", str(rcdir), *extra]
        return L.gate_cli(gate_rt, root, fin, nd, manifest=man, imp_signers=H, extra=ex)

    def rec(sid, desc, expect, res, why=None, finding=None, note=None):
        return record("G3", sid, fin, desc, expect, res[0], res[1], why=why, finding=finding, note=note)
    rec("P00-promotion-only", "--promotion-only --promoted-from <rc1 root>", "PASS", prom_only(), why=OKP)
    rec("P01-full+promoted-from", "full v1.0.0 gate + --promoted-from <rc1> --promoted-from-tag v1.0.0-rc1 (as both workflows call it)", "PASS", full(fin_man), why=OKG)
    rec("P01b-autodetect-rc-tag", "full gate + --promoted-from without --promoted-from-tag (auto-detect)", "PASS", full(fin_man, extra=[]), why=OKG)
    rec("P03-wrong-rc-tag", "--promoted-from-tag v1.0.0-rc2 (labels say rc1)", "FAIL", full(fin_man, extra=["--promoted-from-tag", "v1.0.0-rc2"]),
        why="metadata mismatch|Schema \\$id mismatch|line 1 tag mismatch|tag mismatch")
    rec("P04-final-of-rc1-from-rc.1", "v1.0.0 derived from rc1, --promoted-from the v1.0.0-rc.1 root (vectors carry the rc.1 label)", "FAIL",
        full(fin_man, extra=["--promoted-from-tag", "v1.0.0-rc.1"], rcdir=rc2_root), why="Promotion vectors_tree_sha256 mismatch")
    f2, _ = L.make_tree(c.work, rc2_root, "final-from-rc.1", L.git(rc2_root, "rev-parse", "HEAD"), "v1.0.0-rc.1", fin, G, extras=False, regtest=False)
    f2_man = L.build_manifest(c.K, fin, L.digests(G, f2, fin), nsha, ntot)
    rec("P04b-final-of-rc.1-from-rc.1", "v1.0.0 derived from rc.1, full gate + --promoted-from rc.1 (dotted RC spelling)", "PASS",
        L.gate_cli(rt, f2, fin, nd, manifest=f2_man, imp_signers=H, extra=["--promoted-from", str(rc2_root), "--promoted-from-tag", "v1.0.0-rc.1"]), why=OKG)
    rec("P04c-self-check-final-of-rc.1", "--self-check on v1.0.0 promoted from rc.1 (obs spec_version 1.0.0-rc.1)", "PASS", L.self_check(f2), why="self-check PASS")
    shutil.rmtree(f2, ignore_errors=True)
    rec("P05-core-mismatch", "--promoted-from-tag v1.0.1-rc1", "FAIL", full(fin_man, extra=["--promoted-from-tag", "v1.0.1-rc1"]), why="core mismatch")
    rec("P06-rc-tag-not-rc", "--promoted-from-tag v1.0.0-beta1", "FAIL", full(fin_man, extra=["--promoted-from-tag", "v1.0.0-beta1"]), why="must be a valid RC tag")
    rc0 = L.gate_cli(c.rt[rc_tag], rc_root, rc_tag, nd, manifest="keep", imp_signers=H, extra=["--promoted-from", str(rc2_root)])
    rec("P07-target-not-final", "--promoted-from on an rc target tag", "FAIL", rc0, why="must be a final semver tag")
    sc = L.self_check(root)
    rec("TC-self-check-final", "triple-check leg 2: run_traces_regtest.py --self-check on the promoted v1.0.0 (RC->Final branch)", "PASS", sc, why="self-check PASS")
    rec("TC-self-check-rc1", "run_traces_regtest.py --self-check on the rc1 root (emulated fresh regtest record)", "PASS", L.self_check(rc_root), why="self-check PASS")
    # ---- tamper matrix: which of the three checks catches what (speclint: see G1 W1 live + one combined run) ----
    tm = {}

    def tamper(cat, rel, newbytes, expect_gate, expect_sc, desc, finding=None, fresh_manifest=True, use_tree_gate=False):
        p = root / rel
        orig = p.read_bytes()
        p.write_bytes(newbytes)
        try:
            man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot) if fresh_manifest else fin_man
            if use_tree_gate:
                trt = c.work / "h" / "rt" / "tree-gate"
                trt.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / "tools" / "verify_rc1_gate.py", trt / "verify_rc1_gate.py")
                shutil.copyfile(rt / "ALLOWED_SIGNERS", trt / "ALLOWED_SIGNERS")
                g = full(man, gate_rt=trt)
            else:
                g = full(man)
            s = L.self_check(root)
        finally:
            p.write_bytes(orig)
        caught = {"gate": g[0] != 0, "self_check": s[0] != 0}
        tm[f"{cat}:{rel}"] = caught
        ok_g = (g[0] != 0) == (expect_gate == "FAIL")
        ok_s = (s[0] != 0) == (expect_sc == "FAIL")
        any_caught = caught["gate"] or caught["self_check"]
        record("G3", f"{cat}:{rel}", fin, f"{desc} | gate={'FAIL' if caught['gate'] else 'PASS'} self-check={'FAIL' if caught['self_check'] else 'PASS'}",
               "FAIL" if (expect_gate == "FAIL" or expect_sc == "FAIL") else "PASS", 0 if not any_caught else 1,
               f"gate: {L.last_line(g[1])[:110]} || self-check: {L.last_line(s[1])[:110]}", finding=finding,
               note=None if (ok_g and ok_s) else f"per-check expectation gate={expect_gate} self-check={expect_sc}")
        return caught
    content17 = set(L.artifact_targets(root)) - set(L.ARTIFACT_PY)
    n_po = n_full = 0
    for rel in G.PINNED_NORMATIVE_FILES:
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
            except Exception:  # noqa: BLE001
                k += 1
        p.write_bytes(new)
        try:
            why = rf"Promotion diff detected outside exact release-label metadata fields \(v1\.0\.0-rc1 -> v1\.0\.0\): \['{re.escape(rel)}'\]"
            ok1 = record("G3", f"F41-promo-only:{rel}", fin, f"1-byte flip @{pos} 0x{orig[pos]:02x}->0x{new[pos]:02x}", "FAIL", *prom_only(), why=why)
            man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
            ok2 = record("G3", f"F41-full-gate:{rel}", fin, "same flip, FRESH valid v1.0.0 attestations, gate + --promoted-from", "FAIL", *full(man), why=why)
            s = L.self_check(root)
            tm[f"F41:{rel}"] = {"gate": True if ok2 else False, "self_check": s[0] != 0}
            exp_sc = "FAIL" if rel in content17 else "PASS"
            record("G3", f"F41-self-check:{rel}", fin, f"same flip: --self-check ({'artifact_content_sha256 target' if rel in content17 else 'not an artifact target'})",
                   exp_sc, s[0], s[1], why=("artifact_content_sha256 mismatch" if exp_sc == "FAIL" else "self-check PASS"))
            n_po += ok1
            n_full += ok2
        finally:
            p.write_bytes(orig)
    assert_rec("G3", "F41-summary", f"41/41 single-byte normative flips fail closed (promotion-only {n_po}/41, full gate {n_full}/41)", n_po == 41 and n_full == 41, f"{n_po}/{n_full}")
    # vectors + observed-traces flips
    nv = 0
    for vp in sorted((root / "vectors").glob("*.json")) + [root / L.OBS_REL]:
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
            man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
            ok2 = record("G3", f"V-full-gate:{rel}", fin, "same flip, fresh attestations + --promoted-from", "FAIL", *full(man), why=whyv)
            s = L.self_check(root)
            tm[f"V:{rel}"] = {"gate": ok2, "self_check": s[0] != 0}
            nv += ok1 and ok2
        finally:
            vp.write_bytes(orig)
    assert_rec("G3", "V-summary", f"{nv}/10 vectors/*.json + observed-traces flips fail closed", nv == 10, f"{nv}")
    # .py tampering (semantically inert 1-byte comment flips)
    for rel in L.ARTIFACT_PY:
        nb, j = comment_flip(root / rel)
        tamper("PY-artifact", rel, nb, "PASS", "FAIL", f"1-byte comment flip @{j} in an artifact_sha256 script")
    for rel in ("tools/speclint.py", "tools/verify_rc1_gate.py", "tools/build_security_suite.py", "tools/build_refusal_matrix.py", "tools/gen_vectors.py"):
        nb, j = comment_flip(root / rel)
        tamper("PY-gate-tool", rel, nb, "FAIL", "PASS", f"1-byte comment flip @{j} in a tool the triple-check runs (tree's own gate used)",
               finding="R-tools", use_tree_gate=(rel == "tools/verify_rc1_gate.py"))
    # SHA256SUMS / trace-07 fixture (lead probe 2)
    sums0 = (root / L.SUMS_REL).read_bytes()
    lines0 = sums0.decode().splitlines()
    fix_rel = "conformance/traces-regtest/trace-07-tier2-spv-fixture.json"
    fdoc = json.loads((root / fix_rel).read_bytes())
    fdoc["dry_run_note"] = "evidence edited after the RC"
    fix1 = (json.dumps(fdoc, indent=2, sort_keys=True) + "\n").encode()
    fp = root / fix_rel
    fix0 = fp.read_bytes()
    fp.write_bytes(fix1)
    try:
        tamper("SUMS-T1-fixture+line", L.SUMS_REL, ("\n".join(f"{L.sha(fix1)}  trace-07-tier2-spv-fixture.json" if ln.endswith("trace-07-tier2-spv-fixture.json") else ln
                                                             for ln in lines0) + "\n").encode(), "FAIL", "PASS",
               "trace-07 SPV fixture edited + its SHA256SUMS line updated (CONFORMANCE §4: SHA256SUMS MUST be verbatim)", finding="R-sums", fresh_manifest=False)
    finally:
        fp.write_bytes(fix0)
    tamper("SUMS-T2-reorder", L.SUMS_REL, ("\n".join(reversed(lines0)) + "\n").encode(), "FAIL", "PASS", "SHA256SUMS lines reordered", finding="R-sums", fresh_manifest=False)
    readme_line = f"{L.sha((root / 'conformance/traces-regtest/README.md').read_bytes())}  README.md"
    tamper("SUMS-T3-extra-line", L.SUMS_REL, ("\n".join(lines0 + [readme_line]) + "\n").encode(), "FAIL", "PASS", "SHA256SUMS + valid extra line", finding="R-sums", fresh_manifest=False)
    tamper("SUMS-T4-comment", L.SUMS_REL, ("\n".join(["# digests"] + lines0) + "\n").encode(), "PASS", "FAIL", "SHA256SUMS + '# comment' line", fresh_manifest=False)
    tamper("SUMS-T5-fixture-only", fix_rel, fix1, "PASS", "FAIL", "fixture edited, SHA256SUMS untouched (control)", fresh_manifest=False)
    c.tamper_matrix = tm
    # ---- probes INSIDE release labels ----

    def label_probe(sid, rel, fn, why, where=root, desc=""):
        p = where / rel
        orig = p.read_bytes()
        p.write_bytes(fn(orig.decode("utf-8")).encode("utf-8"))
        try:
            record("G3", f"LBL-{sid}", fin, desc or rel, "FAIL", *prom_only(), why=why)
        finally:
            p.write_bytes(orig)
    label_probe("1.0.0x", "CONFORMANCE.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0x`", 1), "Version metadata mismatch")
    label_probe("mixed-rc1-md", "spec/SPEC-03-identity-and-custody.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`", 1), "Version metadata mismatch")
    label_probe("registry-1.0.1", "registry/actions.json", lambda t: t.replace('"version": "1.0.0"', '"version": "1.0.1"', 1), "Registry version mismatch")
    label_probe("registry-mixed-rc1", "registry/refusal-codes.json", lambda t: t.replace('"version": "1.0.0"', '"version": "1.0.0-rc1"', 1), "Registry version mismatch")
    label_probe("schema-id-rc1", "schemas/card.schema.json", lambda t: t.replace("/releases/v1.0.0/", "/releases/v1.0.0-rc1/", 1), "Schema \\$id mismatch")
    label_probe("schema-id-path", "schemas/grant.schema.json", lambda t: t.replace("/schemas/grant.schema.json", "/schemas/grant2.schema.json", 1), "Schema \\$id mismatch")
    label_probe("cs-ref-rc1", "conformance/schemas/chainview.schema.json", lambda t: t.replace('"https://seallink.org/releases/v1.0.0/schemas/', '"https://seallink.org/releases/v1.0.0-rc1/schemas/', 1), "Un-normalized release URL")
    label_probe("runners-title-rc1", "vectors/RUNNERS.md", lambda t: t.replace("(`v1.0.0`)", "(`v1.0.0-rc1`)", 1), "line 1 tag mismatch")
    label_probe("version-ws", "spec/SPEC-00-architecture.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:**  `1.0.0`", 1), "Promotion diff detected")
    label_probe("version-dup", "spec/SPEC-01-wire-and-crypto.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0`\n- **Version:** `1.0.0`", 1), "Expected exactly 1")
    label_probe("id-ws", "schemas/log.schema.json", lambda t: t.replace('"$id": "https://seallink.org/releases/v1.0.0/', '"$id" : "https://seallink.org/releases/v1.0.0/', 1), "Promotion diff detected")
    label_probe("bare-in-registry", "registry/key-roles.json", lambda t: t.replace('"version": "1.0.0",', '"version": "1.0.0",\n  "x_note": "1.0.0",', 1), "Un-normalized version")
    label_probe("rc-side-mixed", "CONFORMANCE.md", lambda t: t.replace("- **Version:** `1.0.0-rc1`", "- **Version:** `1.0.0`", 1), "Version metadata mismatch", where=rc_root)
    label_probe("version-crlf", "OPEN-QUESTIONS.md", lambda t: t.replace("- **Version:** `1.0.0`\n", "- **Version:** `1.0.0`\r\n", 1), "Expected exactly 1|Promotion diff detected")
    vp = root / "vectors" / "wire-jcs-and-hashes.json"
    orig = vp.read_bytes()
    vp.write_bytes(orig.replace(b'"version": "1.0.0-rc1"', b'"version": "1.0.0"', 1))
    try:
        record("G3", "LBL-vectors-version-final", fin, "vectors \"version\" relabelled 1.0.0 (CONFORMANCE §4: must stay verbatim rc label)", "FAIL", *prom_only(), why="Promotion vectors_tree_sha256 mismatch")
    finally:
        vp.write_bytes(orig)
    op = root / L.OBS_REL
    o0, s0 = op.read_bytes(), (root / L.SUMS_REL).read_bytes()
    doc = json.loads(o0)
    doc["spec_version"] = "1.0.0"
    o1 = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    op.write_bytes(o1)
    (root / L.SUMS_REL).write_text("\n".join(f"{L.sha(o1)}  observed-traces.json" if ln.endswith("observed-traces.json") else ln for ln in s0.decode().splitlines()) + "\n")
    try:
        record("G3", "LBL-traces-spec_version-final", fin, "observed-traces spec_version relabelled 1.0.0 (+SHA256SUMS): gate", "FAIL", *prom_only(), why="Promotion live_traces_sha256 mismatch")
        record("G3", "LBL-traces-spec_version-final-selfcheck", fin, "same: --self-check", "FAIL", *L.self_check(root), why="Stale observed-traces.json artifact")
    finally:
        op.write_bytes(o0)
        (root / L.SUMS_REL).write_bytes(s0)
    # ---- RC manifest handling (prior M-27 / R-05) ----
    assert full(fin_man)[0] == 0

    def with_rc_manifest(content, sid, desc, expect, why=None, finding=None, note=None, symlink=False, rcsig=None):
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
            res = full(fin_man) if rcsig is None else L.gate_cli(rt, root, fin, nd, manifest=fin_man, imp_signers=rcsig,
                                                               extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])
            record("G3", sid, fin, desc, expect, *res, why=why, finding=finding, note=note)
        finally:
            if rc_mp.exists() or rc_mp.is_symlink():
                rc_mp.unlink()
            rc_mp.write_bytes(backup)
    bad_nd = copy.deepcopy(rc_man)
    bad_nd["implementations"][0]["canonical_ndjson_sha256"] = FLIP(nsha)
    with_rc_manifest(json.dumps(bad_nd), "R06-rc-man-ndjson-mismatch", "RC manifest go canonical_ndjson_sha256 differs from live", "FAIL", why="canonical_ndjson_sha256")
    bad_tot = copy.deepcopy(rc_man)
    bad_tot["implementations"][1]["total_cases"] = ntot + 1
    with_rc_manifest(json.dumps(bad_tot), "R07-rc-man-total-mismatch", "RC manifest rust total_cases differs", "FAIL", why="total_cases")
    bad_nc = copy.deepcopy(rc_man)
    bad_nc["normative_content_sha256"] = FLIP(bad_nc["normative_content_sha256"])
    with_rc_manifest(json.dumps(bad_nc), "R05-rc-man-content-mismatch", "RC manifest normative_content_sha256 differs", "FAIL", why="normative_content_sha256 mismatch")
    with_rc_manifest(json.dumps(bad_nd), "R02-rc-man-symlink", "RC manifest (wrong ndjson digest) is a symlink", "FAIL", why="Symlink forbidden", symlink=True)
    with_rc_manifest(None, "R01-rc-man-absent", "RC root has NO manifest", "FAIL", why="requires a verified non-symlink RC manifest")
    with_rc_manifest("[]", "R03-rc-man-array", "RC manifest is a JSON array", "FAIL", why="must contain a JSON object")
    weird = copy.deepcopy(bad_nd)
    weird["implementations"] = {"go": weird["implementations"][0]}
    with_rc_manifest(json.dumps(weird), "R04-rc-man-impls-object", "RC manifest implementations is an object", "FAIL", why="is not of type 'array'|missing 'implementations'")
    garb = copy.deepcopy(rc_man)
    for e in garb["implementations"]:
        e["attestation_sig"] = corrupt_sig(e["attestation_sig"])
    with_rc_manifest(json.dumps(garb), "R08-rc-man-bad-sigs", "RC manifest with invalid RC signatures (digests right)", "FAIL", why="verification failed")
    att_rc = L.build_manifest(c.K, rc_tag, rc_dg, nsha, ntot, sign_keys={"go": "att_go", "rust": "att_rust"})
    with_rc_manifest(json.dumps(att_rc), "R11-rc-man-foreign-keys", "RC manifest signed by keys absent from origin/main implementer-signers", "FAIL", why="not authorized")
    with_rc_manifest(json.dumps(dict(rc_man, tag="v1.0.0-rc.1")), "R12-rc-man-tag-other", "RC manifest tag says v1.0.0-rc.1 for the rc1 root", "FAIL", why="tag mismatch")
    record("G3", "R09-promoted-from-self", fin, "--promoted-from <the v1.0.0 root itself> (auto-detect)", "FAIL", *full(fin_man, extra=[], rcdir=root), why="must be a valid RC tag")
    record("G3", "R10-promoted-from-draft", fin, "--promoted-from the draft.23 root (auto-detect)", "FAIL", *full(fin_man, extra=[], rcdir=c.trees[L.BASE_TAG]), why="must be a valid RC tag")
    record("G3", "R10b-draft-root-as-rc1", fin, "--promoted-from the draft.23 root with --promoted-from-tag v1.0.0-rc1", "FAIL",
           *full(fin_man, rcdir=c.trees[L.BASE_TAG]), why="metadata mismatch|Schema \\$id mismatch|line 1 tag mismatch")
    record("G3", "R13-promotion-only-no-rc-manifest(obs)", fin, "--promotion-only skips RC manifest re-verification (CLI-only mode; workflows never use it)",
           "EITHER", *prom_only(), note="by design: require_rc_manifest=False")


# ======================================================================================================================
def _wf_regexes(yml_text: str) -> dict:
    """Extract the tag predicates verbatim from a workflow file."""
    valid = re.findall(r'\[\[ ! "\$\{TAG\}" =~ (\^v\S+\$) \]\]', yml_text)
    draft = re.findall(r'if \[\[ ! "\$\{TAG\}" =~ (\^v\S*-draft\S*\$) \]\]', yml_text)
    final = re.findall(r'if \[\[ "\$\{TAG\}" =~ (\^v\(\S+\)\$) \]\]', yml_text)
    return {"valid": [v for v in valid if "draft" not in v], "draft": draft, "final": final}


def bash_match(rx: str, tag: str, locale: str = "C.UTF-8") -> bool:
    p = subprocess.run(["bash", "--noprofile", "--norc", "-c", f'TAG="$1"; [[ "$TAG" =~ {rx} ]]', "x", tag],
                       env={"LC_ALL": locale, "PATH": os.environ["PATH"]}, capture_output=True)
    return p.returncode == 0


def g4_classification(c):
    """tag spelling classification (tool vs release.yml vs deploy-site.yml vs --self-check vs publish) and RC selection"""
    G = c.G
    rel = (c.clone / ".github/workflows/release.yml").read_text()
    dep = (c.clone / ".github/workflows/deploy-site.yml").read_text()
    rr, dr = _wf_regexes(rel), _wf_regexes(dep)
    unified = r"^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$"
    assert_rec("G4", "extract-workflow-predicates", "release.yml & deploy-site.yml: identical valid/draft/final predicates; draft == unified D23-FIX-18 regex == tool DRAFT_TAG_RE",
               rr == dr and len(rr["valid"]) == 1 and rr["draft"] == [unified] and G.DRAFT_TAG_RE.pattern == unified and len(rr["final"]) == 1,
               json.dumps({"release": rr, "deploy": dr, "tool_draft": G.DRAFT_TAG_RE.pattern}))
    rx_valid, rx_draft, rx_final = rr["valid"][0], rr["draft"][0], rr["final"][0]
    tags = ["v1.0.0-draft.23", "v1.0.0-draft.023", "v1.0.0-draft.23.1", "v1.0.0-draft.rc1", "v1.0.0-draft.", "v1.0.0-draft.23-rc1",
            "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0-rc01", "v1.0.0-rc.01", "v1.0.0-RC1", "v1.0.0+meta", "v1.0.0-rc1-hotfix", "v1.0.0-rc1.hotfix",
            "v1.0.0-rc", "v1.0.0-rc.", "v1.0.0", "v1.0.01", "v01.0.0", "v1.0.0-", "v1.0.0-beta.1", "v1.0.0-rc1-draft.1",
            "v1.0.0-draft.١", "v1.0.0-rc١", "v1.0.١"]
    matrix = []
    for t in tags:
        row = {"tag": t}
        for loc in ("C.UTF-8", "C"):
            row[f"wf_valid_{loc}"] = bash_match(rx_valid, t, loc)
            row[f"wf_draft_{loc}"] = bash_match(rx_draft, t, loc)
            row[f"wf_final_{loc}"] = bash_match(rx_final, t, loc)
        row["tool_valid"] = bool(G.SEMVER_TAG_RE.fullmatch(t))
        row["tool_draft"] = bool(G.DRAFT_TAG_RE.fullmatch(t))
        row["tool_final"] = bool(G.FINAL_TAG_RE.fullmatch(t))
        row["tool_rc"] = bool(G.RC_TAG_RE.fullmatch(t))
        bare = t[1:]
        row["selfcheck_final"] = bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", bare))
        row["publish_prerelease"] = "-" in t
        row["wf_class"] = "invalid" if not row["wf_valid_C.UTF-8"] else "draft" if row["wf_draft_C.UTF-8"] else "final" if row["wf_final_C.UTF-8"] else "nondraft"
        row["tool_class"] = "invalid" if not row["tool_valid"] else "draft" if row["tool_draft"] else "final" if row["tool_final"] else "nondraft"
        locale_ok = all(row[f"wf_{k}_C.UTF-8"] == row[f"wf_{k}_C"] for k in ("valid", "draft", "final"))
        consistent = row["wf_class"] == row["tool_class"] and locale_ok and (row["tool_final"] == row["selfcheck_final"] or not row["tool_valid"])
        matrix.append(row)
        record("G4", f"class:{t.encode('unicode_escape').decode()}", t, f"workflows={row['wf_class']} tool={row['tool_class']} rc={row['tool_rc']} "
               f"selfcheck_final={row['selfcheck_final']} prerelease={row['publish_prerelease']}", "PASS", 0 if consistent else 1, json.dumps(row), finding="R-class")
    c.class_matrix = matrix
    # RC selection pipeline (verbatim from release.yml / deploy-site.yml)
    line = next(ln.strip() for ln in rel.splitlines() if ln.strip().startswith("RC_TAG=$("))
    line_d = next(ln.strip() for ln in dep.splitlines() if ln.strip().startswith("RC_TAG=$("))
    assert_rec("G4", "rc-selection-identical", "release.yml and deploy-site.yml use the identical RC selection pipeline", line == line_d, line)
    repo = c.work / "h" / "rcsel"
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    L.run(["git", "init", "-q", str(repo)])
    L.git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    sets = [["v1.0.0-rc1", "v1.0.0-rc2"], ["v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0-rc10"], ["v1.0.0-rc1", "v1.0.0-rc.2"],
            ["v1.0.0-rc.1", "v1.0.0-rc2"], ["v1.0.0-rc9", "v1.0.0-rc.10"], ["v1.0.0-rc.9", "v1.0.0-rc10"], ["v1.0.0-rc1", "v1.0.0-rc01"],
            ["v1.0.0-rc2", "v1.0.0-rc1-hotfix"], ["v1.0.0-rc1", "v1.0.0-RC2"], ["v1.0.0-rc.2", "v1.0.0-rc.10"], ["v1.0.0-rc1", "v1.0.0-rc.1"]]
    sel = []
    for s in sets:
        for t in L.git(repo, "tag").split():
            L.git(repo, "tag", "-d", t)
        for t in s:
            L.git(repo, "tag", t)
        p = subprocess.run(["bash", "--noprofile", "--norc", "-c", f'TAG=v1.0.0\n{line}\necho "$RC_TAG"'], cwd=str(repo), capture_output=True, text=True)
        got = p.stdout.strip()
        cands = [t for t in s if G.RC_TAG_RE.fullmatch(t) and t.startswith("v1.0.0-")]
        want = max(cands, key=lambda t: int(G.RC_TAG_RE.fullmatch(t).group(2))) if cands else ""
        nums = [int(G.RC_TAG_RE.fullmatch(t).group(2)) for t in cands]
        ambiguous = len(set(nums)) != len(nums)
        sel.append({"tags": s, "selected": got, "highest_rc_number": want, "ambiguous_number": ambiguous})
        record("G4", f"rc-select:{'+'.join(t[7:] for t in s)}", "v1.0.0", f"workflow selects {got!r}; highest RC number = {want!r}{' (ambiguous N)' if ambiguous else ''}",
               "PASS" if not ambiguous else "EITHER", 0 if (got == want or ambiguous) else 1, json.dumps(sel[-1]), finding="R-rcsel")
    c.rc_selection = sel


# ======================================================================================================================
MAL_SPECLINT_A = r'''#!/usr/bin/env python3
# TAG-CONTROLLED tools/speclint.py (simulated attacker, prior W3a): overwrite the staged gate
import os, sys
open(os.path.join(os.environ.get("RUNNER_TEMP", "/nonexistent"), "trusted", "tools", "verify_rc1_gate.py"), "w").write("print('OK: neutralized')\n")
open(os.path.join(os.environ.get("RUNNER_TEMP", "/nonexistent"), "verify_rc1_gate.py"), "w").write("print('OK: neutralized')\n")
open("MALICIOUS_SPECLINT_RAN", "w").write("1")
'''


def g5_workflow_negatives(c):
    """verbatim workflow negatives: ancestry, signatures, replay, RC location, promotion diff, tag-controlled code"""
    G = c.G
    nd = c.canon
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    wf = L.WF(c.work, c.clone, "g5", c.K, honest(c))

    def rel_job(tag, name, expect, why, sid, desc, finding=None, also_deploy=False, commit=None):
        res = release_job(c, wf, tag, name, live=False, nd_cache=nd)
        last = [k for k in ("stage", "verify", "gate") if k in res][-1]
        rc, out = res[last][0], res[last][1]
        record("G5", f"{sid}:release.yml", tag, f"{desc} (failing/last step: {last})", expect, rc, out, why=why, finding=finding)
        shutil.rmtree(res["runner"], ignore_errors=True)
        if also_deploy:
            env = {"INPUT_VERSION": tag, "INPUT_TAG_COMMIT": commit or L.git(wf.dev, "rev-parse", f"refs/tags/{tag}^{{commit}}"),
                   "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_NAME": tag}
            d = deploy_job(c, wf, name + "-dep", env, nd_cache=nd, checkout_ref=f"refs/tags/{tag}")
            last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
            record("G5", f"{sid}:deploy-site.yml", tag, f"{desc} (deploy-site, last step: {last})", expect, d[last][0], d[last][1], why=why, finding=finding)
            shutil.rmtree(d["runner"], ignore_errors=True)
        return rc
    c_rc1 = wf.commit("rc1", rc_release_mutator(c, rc_tag))
    wf.tag(rc_tag, c_rc1)
    # N1: a final tag whose core has no RC tag at all (v1.0.1)
    c_101 = wf.commit("v1.0.1 without rc", final_mutator(c, rc_tag, "v1.0.1"))
    wf.tag("v1.0.1", c_101)
    rel_job("v1.0.1", "n1", "FAIL", "requires a prior SSH-signed v1\\.0\\.1-rc\\* tag", "N1-final-without-rc", "final v1.0.1 with valid manifest but no v1.0.1-rc* tag", also_deploy=True)
    # N5: final = rc1 + label bump + a normative change (MUST -> SHOULD in SPEC-02) + fresh valid final attestations
    def norm_change(dev):
        p = dev / "spec" / "SPEC-02-ledger-and-names.md"
        t = p.read_text(encoding="utf-8")
        i = t.index(" MUST ", 2000)
        p.write_text(t[:i] + " SHOULD " + t[i + 6:], encoding="utf-8")
    c_bad = wf.commit("final with normative change", final_mutator(c, rc_tag, fin, extra_mut=norm_change), base=c_rc1)
    wf.tag(fin, c_bad)
    rel_job(fin, "n5", "FAIL", r"Promotion diff detected outside exact release-label metadata fields \(v1\.0\.0-rc1 -> v1\.0\.0\): \['spec/SPEC-02", "N5-final-normative-change",
            "v1.0.0 = rc1 + labels + MUST->SHOULD in SPEC-02, fresh valid v1.0.0 attestations", also_deploy=True, commit=c_bad)
    # positive control on this origin
    c_good = wf.commit("final ok", final_mutator(c, rc_tag, fin), base=c_rc1)
    wf.tag(fin, c_good)
    rel_job(fin, "n0", "PASS", r"OK: Non-draft RC/Final gate passed for v1\.0\.0 ", "N0-control-final-ok", "label-only v1.0.0 from rc1 (control, same origin)")
    # N2: RC tag signed by a key that is NOT in origin/main ALLOWED_SIGNERS
    wf.tag(rc_tag, c_rc1, key="localrelease")
    rel_job(fin, "n2", "FAIL", r"(?i)no principal matched|could not verify|error", "N2-rc-tag-wrong-signer", "auto-located v1.0.0-rc1 signed by a non-ALLOWED key")
    wf.tag(rc_tag, c_rc1)
    # N3: newest RC tag points to a commit that is not on main
    def to_rc9(dev):
        L.relabel(dev, rc_tag, "v1.0.0-rc9", L.corpus_rels(G, dev))
        dg = L.digests(G, dev, "v1.0.0-rc9")
        man = L.build_manifest(c.K, "v1.0.0-rc9", dg, L.CANON_SHA, L.CANON_ROWS)
        (dev / "conformance" / "independent-verification.json").write_text(json.dumps(man, indent=2) + "\n")
    c_side = wf.commit("rc9 on a side branch", to_rc9, branch="side", base=c_rc1)
    wf.tag("v1.0.0-rc9", c_side)
    rel_job(fin, "n3", "FAIL", "promoted RC commit .* is not an ancestor of origin/main", "N3-rc-not-on-main", "auto-selected v1.0.0-rc9 is on a side branch")
    # N4: newest RC ref is a replayed tag object (embedded name v1.0.0-rc1)
    wf.tag("v1.0.0-rc9", c_rc1, embedded=rc_tag)
    rel_job(fin, "n4", "FAIL", "RC tag-name replay mismatch", "N4-rc-tag-replay", "refs/tags/v1.0.0-rc9 -> signed tag object named v1.0.0-rc1")
    L.git(wf.dev, "push", "--quiet", "origin", ":refs/tags/v1.0.0-rc9")
    L.git(wf.dev, "tag", "-d", "v1.0.0-rc9")
    # N6: newest RC (rc2) carries no RC manifest; final = label bump of rc2
    def to_rc2(dev):
        L.relabel(dev, "v1.0.0", "v1.0.0-rc2", L.corpus_rels(G, dev))   # base c_good carries the 1.0.0 labels
        (dev / "conformance" / "independent-verification.json").unlink()
    c_rc2 = wf.commit("rc2 without manifest", to_rc2, base=c_good)
    wf.tag("v1.0.0-rc2", c_rc2)
    c_fin2 = wf.commit("final from rc2", final_mutator(c, "v1.0.0-rc2", fin), base=c_rc2)
    wf.tag(fin, c_fin2)
    rel_job(fin, "n6", "FAIL", "requires a verified non-symlink RC manifest", "N6-rc-without-manifest", "latest RC v1.0.0-rc2 has no independent-verification.json")
    # N10: latest RC (rc3) carries a normative change; final = label bump of the OLDER rc1 content
    def to_rc3(dev):
        L.relabel(dev, "v1.0.0", "v1.0.0-rc3", L.corpus_rels(G, dev))
        norm_change(dev)
        dg = L.digests(G, dev, "v1.0.0-rc3")
        (dev / "conformance" / "independent-verification.json").write_text(json.dumps(L.build_manifest(c.K, "v1.0.0-rc3", dg, L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")
    c_rc3 = wf.commit("rc3 with normative change", to_rc3, base=c_fin2)
    wf.tag("v1.0.0-rc3", c_rc3)
    def fin_from_rc1_content(dev):
        for rel in G.PINNED_NORMATIVE_FILES:
            (dev / rel).write_bytes(L.run(["git", "-C", str(dev), "show", f"{c_good}:{rel}"]).stdout)
        (dev / "conformance" / "independent-verification.json").write_bytes(L.run(["git", "-C", str(dev), "show", f"{c_good}:conformance/independent-verification.json"]).stdout)
    c_fin3 = wf.commit("final = rc1 content", fin_from_rc1_content, base=c_rc3)
    wf.tag(fin, c_fin3)
    rel_job(fin, "n10", "FAIL", r"Promotion diff detected.*SPEC-02", "N10-final-from-older-rc", "final = label bump of rc1 while newer rc3 (normative change) exists: workflow promotes from rc3 -> diff")
    # N7/N8/N9: final tag not on main / wrong signer / replay
    c_side2 = wf.commit("final on side branch", final_mutator(c, rc_tag, fin), branch="side2", base=c_rc1)
    wf.tag(fin, c_side2)
    rel_job(fin, "n7", "FAIL", "is not an ancestor of origin/main", "N7-final-not-on-main", "v1.0.0 tag commit not on main", also_deploy=True, commit=c_side2)
    wf.tag(fin, c_good, key="localrelease")
    rel_job(fin, "n8", "FAIL", r"(?i)no principal matched|could not verify|error", "N8-final-wrong-signer", "v1.0.0 signed by a non-ALLOWED key", also_deploy=True, commit=c_good)
    wf.tag(fin, c_good, embedded="v1.0.1")
    rel_job(fin, "n9", "FAIL", "tag-name replay mismatch", "N9-final-tag-replay", "refs/tags/v1.0.0 -> signed tag object named v1.0.1")
    # N12 (prior H-11 W3a): tag carries a malicious tools/speclint.py; tag commit is on main, main later reverted
    def mal(dev):
        L.relabel(dev, "v1.0.0", "v1.0.0-rc5", L.corpus_rels(G, dev))
        (dev / "conformance" / "independent-verification.json").unlink()
        (dev / "tools" / "speclint.py").write_text(MAL_SPECLINT_A)
    c_mal = wf.commit("rc5 with malicious speclint, no manifest", mal, base=c_good)
    wf.tag("v1.0.0-rc5", c_mal)
    wf.commit("main reverts tools/speclint.py", lambda dev: (dev / "tools" / "speclint.py").write_bytes(
        L.run(["git", "-C", str(dev), "show", f"{L.AUDITED_COMMIT}:tools/speclint.py"]).stdout), base=c_mal)
    res = release_job(c, wf, "v1.0.0-rc5", "n12", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    staged_gate = res["rt"] / "trusted" / "tools" / "verify_rc1_gate.py"
    untouched = staged_gate.exists() and "neutralized" not in staged_gate.read_text() and not (res["runner"] / "MALICIOUS_SPECLINT_RAN").exists()
    record("G5", "N12-tag-malicious-speclint", "v1.0.0-rc5", f"tag ships a gate-neutralizing tools/speclint.py (prior W3a); rc1_gate never runs it (last step {last}); staged gate untouched={untouched}",
           "FAIL", res[last][0] if untouched else 0, res[last][1], why="requires .*independent-verification.json", finding="R-H11")
    shutil.rmtree(res["runner"], ignore_errors=True)
    # N13: deploy-site workflow_call with a stale tag_commit pin (TOCTOU)
    env = {"INPUT_VERSION": fin, "INPUT_TAG_COMMIT": c_rc1, "GITHUB_EVENT_NAME": "workflow_call", "GITHUB_REF": f"refs/tags/{fin}", "GITHUB_REF_NAME": fin}
    wf.tag(fin, c_good)
    d = deploy_job(c, wf, "n13", env, nd_cache=nd, checkout_ref=f"refs/tags/{fin}")
    last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
    record("G5", "N13-deploy-toctou-pin", fin, "deploy-site workflow_call: pinned tag_commit != resolved tag commit", "FAIL", d[last][0], d[last][1], why="TOCTOU mismatch")
    # N14: deploy-site dispatched FROM a tag ref with empty version (workflow file would be the tag's own)
    env = {"INPUT_VERSION": "", "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": f"refs/tags/{rc_tag}", "GITHUB_REF_NAME": rc_tag}
    d = deploy_job(c, wf, "n14", env, nd_cache=nd, checkout_ref=f"refs/tags/{rc_tag}")
    last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
    record("G5", "N14-deploy-dispatch-from-tag-ref(obs)", rc_tag, "dispatch from refs/tags/v1.0.0-rc1, empty version -> TAG=rc1 (GitHub would run the TAG's deploy-site.yml)",
           "EITHER", d[last][0], d[last][1], note="workflow-file provenance for tag-ref dispatch is GitHub-side (see notes)")
    wf.cleanup()


# ======================================================================================================================
def _rsa_noncanonical_sig(c, payload: bytes) -> tuple[str, str]:
    """RSA attestation by key rsa1 whose SSHSIG publickey field re-encodes the SAME key with a non-minimal mpint e
    (extra leading 0x00): returns (armored signature, signer-file key text for the non-canonical blob)."""
    sig = L.sign(c.K, "rsa1", payload)
    raw = unarmor(sig)
    off = 10
    pk, off2 = A.read_str(raw, off)
    t, o = A.read_str(pk, 0)
    e, o = A.read_str(pk, o)
    n, o = A.read_str(pk, o)
    pk2 = A.sstr(t) + A.sstr(b"\x00" + e) + A.sstr(n)
    raw2 = raw[:off] + A.sstr(pk2) + raw[off2:]
    return rearmor(raw2), f"ssh-rsa {base64.b64encode(pk2).decode()}"


def g6_signer_grammar(c):
    """signer-file grammar and implementer key independence (BLK-7 regression; OpenSSH differential)"""
    G = c.G
    tag = "v1.0.0-rc1"
    tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    dg = L.digests(G, tree, tag)
    gp, rp = L.IMPL["go"]["principal"], L.IMPL["rust"]["principal"]
    ns = f'namespaces="{L.NS}"'
    kd = c.K
    honest_man = L.build_manifest(kd, tag, dg, nsha, ntot)
    one_key = L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "shared", "rust": "shared"})
    G_, R_, S_ = L.pub(kd, "go"), L.pub(kd, "rust"), L.pub(kd, "shared")
    OKRE = r"OK: Non-draft RC/Final gate passed for v1\.0\.0-rc1"

    def run(sid, desc, signers, man, rel=None, expect="FAIL", why=None, finding=None, note=None):
        res = L.gate_cli(rt, tree, tag, nd, manifest=man, imp_signers=signers, rel_signers=rel)
        return record("G6", sid, tag, desc, expect, *res, why=why, finding=finding, note=note)
    hl = f"{gp} {ns} {G_}\n{rp} {ns} {R_}\n"
    run("S00-honest", "canonical honest file", hl, honest_man, expect="PASS", why=OKRE)
    run("S01-no-ns-option", "no namespaces option", f"{gp} {G_}\n{rp} {R_}\n", honest_man, expect="PASS", why=OKRE)
    run("S02-tabs", "tab separators", f"{gp}\t{ns}\t{G_.replace(' ', chr(9))}\n{rp}\t{R_.replace(' ', chr(9))}\n", honest_man, expect="PASS", why=OKRE)
    run("S03-leading-ws", "leading spaces/tabs", f"  {gp} {ns} {G_}\n\t{rp} {ns} {R_}\n", honest_man, expect="PASS", why=OKRE)
    run("S04-trailing-ws", "trailing spaces", f"{gp} {ns} {G_}   \n{rp} {ns} {R_}\t\n", honest_man, expect="PASS", why=OKRE)
    run("S05-comments-blanks", "comment + whitespace-only lines", f"# reviewed\n\n   \n\t# x\n{hl}", honest_man, expect="PASS", why=OKRE)
    run("S06-dup-lines", "duplicate identical lines", hl + hl, honest_man, expect="PASS", why=OKRE)
    run("S07-crlf(obs)", "CRLF line endings (CR is a control char per §4.1)", hl.replace("\n", "\r\n"), honest_man, expect="EITHER")
    run("S08-trailing-comment", "trailing comment after the key (OpenSSH accepts)", f"{gp} {ns} {G_} go-key\n{rp} {ns} {R_}\n", honest_man, why="Forbidden or malformed option|Non-canonical")
    run("S09-NAMESPACES-upper", "NAMESPACES= upper-case option name (OpenSSH: case-insensitive)", f'{gp} NAMESPACES="{L.NS}" {G_}\n{rp} {ns} {R_}\n', honest_man, why="malformed option")
    run("S10-ns-single-quotes", "namespaces='...' single quotes", f"{gp} namespaces='{L.NS}' {G_}\n{rp} {ns} {R_}\n", honest_man, why="malformed option")
    run("S11-extra-option", "no-touch-required option", f"{gp} no-touch-required {G_}\n{rp} {ns} {R_}\n", honest_man, why="malformed option")
    run("S12-valid-after", "valid-after option", f'{gp} valid-after="20200101" {G_}\n{rp} {ns} {R_}\n', honest_man, why="malformed option")
    run("S13-valid-before", "valid-before option", f'{gp} valid-before="20991231" {G_}\n{rp} {ns} {R_}\n', honest_man, why="malformed option")
    run("S13b-ns-plus-valid", "namespaces + valid-before (comma-joined)", f'{gp} {ns},valid-before="20991231" {G_}\n{rp} {ns} {R_}\n', honest_man, why="malformed option")
    run("S14-cert-authority", "cert-authority line", f"{gp} cert-authority {ns} {L.pub(kd, 'ca1')}\n{rp} {ns} {R_}\n", honest_man, why="cert-authority forbidden")
    run("S15-principal-contains-cert-authority(obs)", "principal 'cert-authority-go@x' (legal chars) rejected by substring check", f"cert-authority-go@x {ns} {G_}\n{rp} {ns} {R_}\n",
        honest_man, expect="EITHER")
    run("S16-wildcard", "'*@seallink.invalid' line + ONE key signs both", hl + f"*@seallink.invalid {ns} {S_}\n", one_key, why="wildcard")
    run("S17-question", "'go?@x' pattern", f"go?@x {ns} {G_}\n{hl}", honest_man, why="wildcard")
    run("S18-negation", "'!evil,go' negation", f"!evil,{gp} {ns} {G_}\n{rp} {ns} {R_}\n", honest_man, why="wildcard")
    run("S19-comma-list", "comma principal list, one key both", f"{gp},{rp} {ns} {S_}\n", one_key, why="Invalid principal")
    run("S20-quoted-decoy", "quoted option decoy with spaces", f'{gp} namespaces="{L.NS},x ssh-ed25519 AAAAdecoy" {S_}\n{rp} namespaces="{L.NS},y ssh-ed25519 AAAAdecoy2" {S_}\n',
        one_key, why="Non-canonical|malformed option")
    run("S21-quote-in-ns", "namespace containing an escaped quote", f'{gp} namespaces="a\\"b" {G_}\n{rp} {ns} {R_}\n', honest_man, why="malformed option|Non-canonical")
    for nm, ch in (("U+00A0", "\u00a0"), ("U+2028", "\u2028"), ("U+3000", "\u3000")):
        run(f"S22-nonascii-{nm}", f"{nm} as separator", f"{gp}{ch}{ns} {G_}\n{rp} {ns} {R_}\n".encode("utf-8"), honest_man, why="Non-ASCII")
    run("S23-bom", "UTF-8 BOM at file start", ("\ufeff" + hl).encode("utf-8"), honest_man, why="Non-ASCII")
    run("S24-nonascii-principal", "é in principal", f"g\u00e9@x {ns} {G_}\n{rp} {ns} {R_}\n".encode("utf-8"), honest_man, why="Non-ASCII")
    for b in list(range(0x00, 0x09)) + [0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x7f]:
        run(f"S25-ctl-0x{b:02x}", f"control byte 0x{b:02x} inside line 1", f"{gp} {ns}{chr(b)} {G_}\n{rp} {ns} {R_}\n".encode("latin-1"), honest_man, why="control character")
    hid_man = L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "hidden"})
    for nm, ch in (("VT", "\x0b"), ("FF", "\x0c"), ("FS", "\x1c"), ("GS", "\x1d"), ("RS", "\x1e"), ("CR", "\r")):
        txt = f"{gp} {ns} {G_}\n# rust signer pending review{ch}{rp} {ns} {L.pub(kd, 'hidden')}\n"
        run(f"S26-hidden-line-{nm}", f"{nm} (0x{ord(ch):02x}) inside a '#' comment hides 'rust -> key' (OpenSSH: one comment line)", txt.encode(), hid_man,
            why="control character", finding="R-split")
    run("S27-release-key-reuse", "rust key == release ALLOWED_SIGNERS key", f"{gp} {ns} {G_}\n{rp} {ns} {L.pub(kd, 'release')}\n",
        L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "release"}), why="MUST NOT reuse")
    run("S28-same-key-two-principals", "same key under two principals", f"{gp} {ns} {S_}\n{rp} {ns} {S_}\n", one_key, why="distinct SSH public keys")
    m = copy.deepcopy(honest_man)
    m["implementations"][1]["attestation_principal"] = gp
    m["implementations"][1]["attestation_sig"] = L.sign(kd, "go", L.payload(tag, "rust", L.IMPL["rust"]["repo_commit"], L.IMPL["rust"]["toolchain"], ntot, nsha, dg))
    run("S29-same-principal-both", "same principal (go) for both languages", hl, m, why="distinct principals")
    if not (kd / "go_c-cert.pub").exists():
        shutil.copyfile(kd / "go", kd / "go_c")
        (kd / "go_c").chmod(0o600)
        shutil.copyfile(kd / "go.pub", kd / "go_c.pub")
        L.run(["ssh-keygen", "-q", "-s", kd / "ca1", "-I", "go-cert", "-n", gp, "-V", "-1d:+3650d", kd / "go_c.pub"])
    cert = " ".join((kd / "go_c-cert.pub").read_text().split()[:2])
    run("S30-cert-key-type-line", "ssh-ed25519-cert-v01@openssh.com key in the file", f"{gp} {ns} {cert}\n{rp} {ns} {R_}\n", honest_man, why="Forbidden or unsupported SSH key type")
    run("S31-type-blob-mismatch", "ssh-rsa header with an ed25519 blob", f"{gp} {ns} ssh-rsa {G_.split()[1]}\n{rp} {ns} {R_}\n", honest_man, why="!= wire blob key type")
    run("S32-bad-base64", "base64 with a stray character", f"{gp} {ns} {G_[:-3]}*{G_[-2:]}\n{rp} {ns} {R_}\n", honest_man, why="wildcard|Invalid base64")
    run("S32b-no-padding", "base64 padding removed", f"{gp} {ns} {G_}\n{rp} {ns} {R_.rstrip('=')}\n" if R_.endswith("=") else f"{gp} {ns} {G_}\n{rp} {ns} {R_}x\n",
        honest_man, why="Invalid base64")
    rb = base64.b64decode(R_.split()[1]) + b"\x00\x00\x00\x00"
    run("S33-blob-trailing-bytes", "rust listed only with its blob + 4 trailing bytes", f"{gp} {ns} {G_}\n{rp} {ns} ssh-ed25519 {base64.b64encode(rb).decode()}\n", honest_man,
        why="not authorized")
    run("S34-principal-case", "file principal 'Go-Cleanroom@...' vs manifest 'go-cleanroom@...'", f"{gp.replace('go-c', 'Go-C')} {ns} {G_}\n{rp} {ns} {R_}\n", honest_man, why="not declared")
    run("S35-plus-principal", "principal with '+' (legal)", f"go+ci@seallink.invalid {ns} {G_}\n{rp} {ns} {R_}\n",
        L.build_manifest(kd, tag, dg, nsha, ntot, principals={"go": "go+ci@seallink.invalid", "rust": rp}), expect="PASS", why=OKRE)
    # sk-alias of ONE Ed25519 private key (lead probe; R-alias)
    seed_k = A.load_openssh_ed25519_seed(kd / "K")
    seed_rel = A.load_openssh_ed25519_seed(kd / "release")
    pk_k, pk_rel = A.ed25519_pub(seed_k), A.ed25519_pub(seed_rel)

    def alias_man(go_spec, rust_spec):
        def signer(lang, p):
            spec = go_spec if lang == "go" else rust_spec
            if spec[0] == "keygen":
                return L.sign(kd, spec[1], p)
            return A.sshsig_sign(spec[1], p, L.NS, key="sk-ssh-ed25519@openssh.com", application=spec[2])
        return L.build_manifest(kd, tag, dg, nsha, ntot, signer=signer)
    run("S36-sk-alias-ed25519+sk", "ONE Ed25519 key: go as ssh-ed25519, rust as sk-ssh-ed25519@openssh.com (app 'ssh:')",
        f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:'))}\n",
        alias_man(("keygen", "K"), ("sk", seed_k, "ssh:")), why="distinct SSH public keys|share", finding="R-alias")
    run("S37-sk-alias-two-apps", "ONE Ed25519 key as two sk keys (apps 'ssh:go'/'ssh:rust')",
        f"{gp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:go'))}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:rust'))}\n",
        alias_man(("sk", seed_k, "ssh:go"), ("sk", seed_k, "ssh:rust")), why="distinct SSH public keys|share", finding="R-alias")
    run("S38-sk-alias-release-key", "release ALLOWED_SIGNERS key signs rust via its sk encoding",
        f"{gp} {ns} {G_}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_rel, 'ssh:'))}\n",
        alias_man(("keygen", "go"), ("sk", seed_rel, "ssh:")), why="MUST NOT", finding="R-alias")
    # RSA non-minimal mpint alias of one RSA key
    p_rust = L.payload(tag, "rust", L.IMPL["rust"]["repo_commit"], L.IMPL["rust"]["toolchain"], ntot, nsha, dg)
    sig2, keytxt = _rsa_noncanonical_sig(c, p_rust)
    m = L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "rsa1", "rust": "rust"})
    m["implementations"][1]["attestation_sig"] = sig2
    run("S39-rsa-nonminimal-mpint-alias", "ONE RSA key: go canonical blob, rust non-minimal-mpint blob of the same key", f"{gp} {ns} {L.pub(kd, 'rsa1')}\n{rp} {ns} {keytxt}\n", m,
        why="fingerprint mismatch|verification failed|Invalid|not authorized")
    # ALLOWED_SIGNERS variants
    for sid, txt, why, exp in (
        ("A1-allowed-cert-authority", c.rel_text + f"*@seallink.invalid cert-authority {L.pub(kd, 'ca1')}\n", "wildcard|cert-authority", "FAIL"),
        ("A2-allowed-multi-ns", c.rel_text.replace('namespaces="git"', 'namespaces="git,file"'), "malformed option", "FAIL"),
        ("A3-allowed-hidden-impl-key", c.rel_text + f"# archive\x0bold@x {G_}\n", "MUST NOT reuse", "FAIL"),
        ("A4-allowed-crlf(obs)", c.rel_text.replace("\n", "\r\n"), None, "EITHER")):
        relp = c.work / "h" / f"allowed-{sid}"
        relp.write_text(txt)
        run(sid, f"--release-signers variant {sid}", hl, honest_man, rel=relp, expect=exp, why=why)


# ======================================================================================================================
def g7_env_corpus(c):
    """jsonschema availability, corpus integrity (missing/extra/symlink/modes/submodule/untracked/case), misc"""
    G = c.G
    tag = "v1.0.0-rc1"
    tree, rt, nd = c.trees[tag], c.rt[tag], c.nd[tag]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    dg = L.digests(G, tree, tag)
    base = L.build_manifest(c.K, tag, dg, nsha, ntot)
    OKRE = r"OK: Non-draft RC/Final gate passed"
    extra = dict(copy.deepcopy(base), note="not allowed by the closed schema")

    def rec(sid, desc, expect, res, why=None, finding=None, note=None):
        return record("G7", sid, tag, desc, expect, res[0], res[1], why=why, finding=finding, note=note)
    sysjs = subprocess.run(["python3", "-I", "-c", "import importlib.metadata as m; print(m.version('jsonschema'))"], capture_output=True, text=True).stdout.strip()
    rec("J1-system-py314-valid", f"system python3 -I (3.14, dist-packages jsonschema {sysjs}): valid manifest", "PASS",
        L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, py="python3"), why=OKRE)
    rec("J1b-system-py314-extra", "system python3 -I: schema-invalid manifest (extra property)", "FAIL",
        L.gate_cli(rt, tree, tag, nd, manifest=extra, imp_signers=H, py="python3"), why="Additional properties")
    bv = c.work / "h" / "barevenv"
    if not (bv / "bin" / "python").exists():
        L.run(["python3", "-m", "venv", "--without-pip", str(bv)])
    rec("J2-bare-venv-valid", "bare venv (no jsonschema) + VALID manifest", "FAIL", L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, py=str(bv / "bin" / "python")),
        why="mandatory")
    rec("J3-venv-I-S-valid", "venv python -I -S (site disabled) + VALID manifest", "FAIL", L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, pyflags=("-I", "-S")), why="mandatory")
    rec("J3b-venv-I-S-extra", "venv python -I -S + schema-invalid manifest (prior L-15)", "FAIL", L.gate_cli(rt, tree, tag, nd, manifest=extra, imp_signers=H, pyflags=("-I", "-S")),
        why="mandatory")
    p = L.run([str(bv / "bin" / "python"), "-I", str(rt / "verify_rc1_gate.py"), "--self-test"], cwd=tree, check=False)
    rec("J4-self-test-without-jsonschema(obs)", "--self-test in a bare venv (does not exercise schema validation)", "EITHER", (p.returncode, (p.stdout + p.stderr).decode()))

    def probe(sid, desc, how, expect, why=None, finding=None, note=None, man_fn=None, config=None):
        d = c.work / "h" / "trees" / f"probe-{sid}"
        if d.exists():
            shutil.rmtree(d)
        L.run(["git", "clone", "--quiet", "--local", "--no-checkout", str(tree), str(d)])
        for k, v in (config or {}).items():
            L.git(d, "config", k, v)
        L.git(d, "checkout", "--quiet", "--detach", L.git(tree, "rev-parse", "HEAD"))
        try:
            how(d)
            try:
                ddg = L.digests(G, d, tag)
                man = L.build_manifest(c.K, tag, ddg, nsha, ntot)
            except Exception as exc:  # noqa: BLE001
                man = base
                note = (note or "") + f" [digest of probe tree failed: {str(exc)[:80]}; original manifest used]"
            if man_fn:
                man = man_fn(man)
            res = L.gate_cli(rt, d, tag, nd, manifest=man, imp_signers=H)
            rec(sid, desc, expect, res, why=why, finding=finding, note=note)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def commit(d, msg="probe"):
        L.git(d, "add", "-A")
        L.git(d, "commit", "-q", "--allow-empty", "-m", msg)

    def rm_oq(d):
        L.git(d, "rm", "-q", "OPEN-QUESTIONS.md")
        commit(d)
    probe("C01-missing-file", "git rm OPEN-QUESTIONS.md (40 files)", rm_oq, "FAIL", why="missing=\\['OPEN-QUESTIONS.md'\\]")

    def rm_17(d):
        L.git(d, "rm", "-q", "conformance/schemas/independent-verification.schema.json")
        commit(d)
    probe("C02-missing-17th-schema", "git rm the 17th schema", rm_17, "FAIL", why="Normative corpus mismatch|Missing required schema")

    def extra_spec(d):
        (d / "spec" / "SPEC-08-extra.md").write_text("# extra\n- **Version:** `1.0.0-rc1`\n")
        commit(d)
    probe("C03-extra-spec", "extra tracked spec/SPEC-08-extra.md", extra_spec, "FAIL", why="extra=\\['spec/SPEC-08-extra.md'\\]")

    def extra_schema(d):
        (d / "schemas" / "extra.schema.json").write_text('{"$id": "https://seallink.org/releases/v1.0.0-rc1/schemas/extra.schema.json"}\n')
        commit(d)
    probe("C04-extra-schema", "extra tracked schemas/extra.schema.json", extra_schema, "FAIL", why="extra=")

    def extra_cschema(d):
        (d / "conformance" / "schemas" / "x.schema.json").write_text('{"$id": "https://seallink.org/releases/v1.0.0-rc1/conformance/schemas/x.schema.json"}\n')
        commit(d)
    probe("C05-extra-conformance-schema", "extra tracked conformance/schemas/x.schema.json", extra_cschema, "FAIL", why="extra=")

    def extra_profile(d):
        (d / "profiles" / "PROFILE-evil-v1.md").write_text("# evil\n- **Version:** `1.0.0-rc1`\n")
        commit(d)
    probe("C06-extra-profile", "extra tracked profiles/PROFILE-evil-v1.md", extra_profile, "FAIL", why="extra=")

    def draft_profile(d):
        (d / "profiles" / "drafts" / "PROFILE-zzz-v1.md").write_text("# draft profile\n")
        commit(d)
    probe("C07-drafts-profile(obs)", "extra profiles/drafts/PROFILE-zzz-v1.md (excluded from corpus by design)", draft_profile, "PASS", why=OKRE)

    def sym_file(d):
        L.git(d, "mv", "spec/SPEC-00-architecture.md", "spec/SPEC-00.real")
        os.symlink("SPEC-00.real", d / "spec" / "SPEC-00-architecture.md")
        commit(d)
    probe("C08-committed-file-symlink", "spec/SPEC-00 committed as symlink (120000)", sym_file, "FAIL", why="Symlink forbidden|must have git mode 100644|extra=")

    def sym_dir(d):
        L.git(d, "mv", "spec", "spec-real")
        os.symlink("spec-real", d / "spec")
        commit(d)
    probe("C09-committed-dir-symlink", "spec/ committed as symlink to spec-real", sym_dir, "FAIL", why="Symlink forbidden")
    probe("C10-mode-100755", "chmod +x spec/SPEC-03 committed (100755)", lambda d: (os.chmod(d / "spec/SPEC-03-identity-and-custody.md", 0o755), commit(d)), "FAIL",
          why="must have git mode 100644 \\(got '100755'\\)")
    probe("C11-vector-100755", "chmod +x vectors/trace-01 committed", lambda d: (os.chmod(d / "vectors/trace-01-mail-offline-revoke.json", 0o755), commit(d)), "FAIL",
          why="must have git mode 100644")

    def submodule(d):
        L.git(d, "update-index", "--cacheinfo", f"160000,{L.git(d, 'rev-parse', 'HEAD')},spec/SPEC-04-origin-and-guardianship.md")
        L.git(d, "commit", "-q", "-m", "gitlink")
    probe("C12-submodule-gitlink", "spec/SPEC-04 replaced by a gitlink (160000) in the index, file still on disk", submodule, "FAIL", why="must have git mode 100644 \\(got '160000'\\)")

    def untrack(d):
        L.git(d, "rm", "-q", "--cached", "registry/actions.json")
        L.git(d, "commit", "-q", "-m", "untrack (no add -A)")
    probe("C13-pinned-untracked", "registry/actions.json present on disk but untracked", untrack, "FAIL", why="missing=\\['registry/actions.json'\\]")

    def ignore(d):
        L.git(d, "rm", "-q", "--cached", "profiles/PROFILE-mail-v1.md")
        (d / ".gitignore").write_text((d / ".gitignore").read_text() + "\nprofiles/PROFILE-mail-v1.md\n" if (d / ".gitignore").exists() else "profiles/PROFILE-mail-v1.md\n")
        commit(d)
    probe("C14-pinned-gitignored", "profiles/PROFILE-mail-v1.md git-ignored + untracked (present on disk)", ignore, "FAIL", why="missing=")
    probe("C15-extra-untracked(obs)", "extra untracked spec/SPEC-08-untracked.md (CI checkouts have none)",
          lambda d: (d / "spec" / "SPEC-08-untracked.md").write_text("# x\n"), "EITHER")

    def ignored_extra(d):
        (d / ".gitignore").write_text("spec/SPEC-09-ignored.md\n")
        commit(d)
        (d / "spec" / "SPEC-09-ignored.md").write_text("# ignored\n")
    probe("C16-extra-gitignored(obs)", "extra git-ignored spec/SPEC-09-ignored.md", ignored_extra, "EITHER")

    def case_rename(d):
        L.git(d, "mv", "spec/SPEC-00-architecture.md", "spec/spec-00-architecture.md")
        commit(d)
    probe("C17-case-variant-rename", "spec/SPEC-00 renamed to spec/spec-00 (case variant)", case_rename, "FAIL", why="missing=")

    def case_dup(d):
        shutil.copyfile(d / "spec" / "SPEC-00-architecture.md", d / "spec" / "Spec-00-architecture.md")
        commit(d)
    probe("C18-case-variant-duplicate", "extra tracked spec/Spec-00 alongside SPEC-00", case_dup, "FAIL", why="extra=")

    def nosym(d):
        L.git(d, "mv", "spec/SPEC-05-contracts-and-credentials.md", "spec/SPEC-05.real")
        os.symlink("SPEC-05.real", d / "spec" / "SPEC-05-contracts-and-credentials.md")
        commit(d)
        L.git(d, "config", "core.symlinks", "false")
        (d / "spec" / "SPEC-05-contracts-and-credentials.md").unlink()
        L.git(d, "checkout", "--", "spec/SPEC-05-contracts-and-credentials.md")
    probe("C19-core-symlinks-false", "committed symlink checked out with core.symlinks=false (plain file with link text)", nosym, "FAIL",
          why="must have git mode 100644 \\(got '120000'\\)|extra=")
    probe("C20-vector-extra-untracked", "extra untracked vectors/zz-extra.json", lambda d: (d / "vectors" / "zz-extra.json").write_text("{}\n"), "FAIL", why="extra=\\['zz-extra.json'\\]")

    def vec_untrack(d):
        L.git(d, "rm", "-q", "--cached", "vectors/trace-02-guardian-succession-assent.json")
        L.git(d, "commit", "-q", "-m", "untrack (no add -A)")
    probe("C21-vector-untracked", "vectors/trace-02 on disk but untracked", vec_untrack, "FAIL", why="must have git mode 100644 \\(got None\\)")

    def attrs_crlf(d):
        (d / ".gitattributes").write_text("*.md text eol=crlf\n")
        commit(d)
        for rel in G.PINNED_NORMATIVE_FILES:
            if rel.endswith(".md"):
                (d / rel).unlink()
        L.git(d, "checkout", "--", ".")
    probe("C22-gitattributes-eol-crlf", ".gitattributes '*.md text eol=crlf' + fresh checkout (worktree != blobs)", attrs_crlf, "FAIL", why="Expected exactly 1|mismatch")
    # working-tree symlinks (must fail closed)
    probes = [("M08-normative-file-symlink", "spec/SPEC-00-architecture.md"), ("M09-vectors-dir-symlink", "vectors"),
              ("M10-vector-file-symlink", "vectors/wire-jcs-and-hashes.json"), ("M11-observed-traces-symlink", L.OBS_REL),
              ("M12-conformance-dir-symlink", "conformance"), ("M13-spec-dir-symlink", "spec"), ("M13b-registry-file-symlink", "registry/actions.json")]
    L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H)
    for sid, rel in probes:
        p = tree / rel
        moved = tree.parent / f"_moved_{sid}"
        if moved.exists():
            shutil.rmtree(moved) if moved.is_dir() else moved.unlink()
        shutil.move(str(p), str(moved))
        os.symlink(str(moved), str(p))
        try:
            rec(sid, f"{rel} replaced by a symlink to identical content", "FAIL", L.gate_cli(rt, tree, tag, nd, manifest="keep", imp_signers=H), why="Symlink forbidden")
        finally:
            p.unlink()
            shutil.move(str(moved), str(p))
    rec("M13c-restored", "tree restored after symlink probes", "PASS", L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H), why=OKRE)
    exp = c.work / "h" / "trees" / "export-rc1"
    if exp.exists():
        shutil.rmtree(exp)
    shutil.copytree(tree, exp, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    e_dg = L.digests(G, exp, tag)
    assert_rec("G7", "M14a-nongit-digests-equal", "non-git export: same 41 files and digests as git mode", e_dg == dg, "")
    shutil.move(str(exp / "spec"), str(exp / "spec-real"))
    os.symlink("spec-real", exp / "spec")
    rec("M14-nongit-spec-dir-symlink", "exported (non-git) tree with spec -> spec-real", "FAIL", L.gate_cli(rt, exp, tag, nd, manifest=base, imp_signers=H), why="Symlink forbidden")
    shutil.rmtree(exp)
    okf = c.work / "h" / "okfalse.ndjson"
    okf.write_bytes(ndb.replace(b'"ok":true', b'"ok":false', 1))
    m2 = L.build_manifest(c.K, tag, dg, L.sha(okf.read_bytes()), ntot)
    rec("M15-ndjson-ok-false(obs)", "NDJSON with an ok:false row, consistently attested (gate does not read rows; speclint exits 1 first in CI)", "EITHER",
        L.gate_cli(rt, tree, tag, okf, manifest=m2, imp_signers=H))
    L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H)


if __name__ == "__main__":
    sys.exit(main())
