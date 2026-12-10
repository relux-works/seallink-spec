#!/usr/bin/env python3
"""
rc1_gate_dryrun25.py - end-to-end dry-run harness for tools/verify_rc1_gate.py, the RC->Final promotion policy and the
release.yml / deploy-site.yml workflows (SealLink v1.0.0-draft.25 cold pre-rc1 audit, slice R "R-rc1-gate").
Ported from the draft.24 slice-R 938-scenario harness (rc1_gate_dryrun24.py, same expectation style) to draft.25
(93eb597: 11 pinned vector suites, canonical NDJSON 03dd2f10..., 3,845 rows; D25-FIX-01 refs/seallink/trusted-main +
refs/tags/origin/* guard + --select-latest-tag; D25-FIX-02 FORK #5 key checks, ssh-rsa drop, whole-tree --promoted-from
allowlist, GUIDE-01 header check, final tags require --promoted-from) and extended with:
  G5  V1-V6 shadow-ref variants vs the current workflows; N17 the shadow attack through OLD dispatchable deploy-site.yml
  G6  K01-K07 every Ed25519 small-order point / K+T alias / y>=p encoding, ECDSA encodings, forbidden key types
  G11 whole-tree allowlist probes (native/package shadowing, every file of the pinned dirs, modes, renames, case
      variants, gitlinks, odd names, README/CHANGELOG allowlist, GUIDE-01)

Everything runs in throw-away copies under --work (default /tmp/claude-1001/s/813929563205/scratchpad/R/rc1gate).
The audited checkout ($SEALLINK_CHECKOUT, default /home/agent/seallink-spec-d25-cold-1fd89b-r) is only cloned
(`git clone --no-hardlinks`), "origin" is a local bare repository, every key is a fresh synthetic ssh-keygen key, and the
simulated main's ALLOWED_SIGNERS holds a synthetic release key. Speclint is stubbed with the canonical NDJSON
($RC1GATE_CANON, default .../scratchpad/vo.ndjson) except in G1/G9 (LIVE trusted speclint).

Trees: v1.0.0-draft.25 (audited), v1.0.0-rc1 / v1.0.0-rc.1 (label bump of the 41 files + GUIDE-01, the vectors'
"version" and tool VERSION constants, and an emulated fresh regtest provenance record), v1.0.0 (label-only promotion of
the rc1 tree: everything else byte-identical). Groups G0-G11 (see each function's docstring).
Each scenario prints PASS-as-expected / FAIL-as-expected / UNEXPECTED (a FAIL only counts when the intended check
fired, `why` regex); observations (EITHER) are reported, not judged. Exit 1 if anything is UNEXPECTED.

Re-run (one group at a time keeps disk/CPU low; groups share --work, so never run two in the same --work concurrently):
  /tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python -P -s rc1_gate_dryrun25.py --groups G0,G2 [--fresh]
  ... --groups G3 | G4 | G5 | G6 | G7 | G8 | G10 | G11 | G1 (LIVE) | G9 (LIVE); then merge_results25.py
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
import rc1lib25 as L  # noqa: E402
import sshalias as A  # noqa: E402

TAGS = ["v1.0.0-draft.25", "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0"]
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
    L.gen_keys(c.K, ["ec1"], ktype="ecdsa")
    c.canon = L.canonical_ndjson(c.work)
    c.rel_text = f'release-dryrun@seallink.invalid namespaces="git" {L.pub(c.K, "release")}\n'
    c.force_live = args.force_live
    c.trees, c.tree_info = {}, {}
    if args.groups != "G1":
        c.trees[TAGS[0]] = c.work / "h" / "trees" / "base-draft25"
        if not (c.trees[TAGS[0]] / ".git").exists():
            L.make_tree(c.work, c.clone, "base-draft25", L.AUDITED_COMMIT, L.BASE_TAG, L.BASE_TAG, c.G, extras=False, regtest=False)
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
               and len(l41) == 41 and len(l9) == 11 and l41 == sorted(l41) and l9 == sorted(l9),
               f"text41={len(l41)} text11={len(l9)} sorted={l41 == sorted(l41)}")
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
            exp = {"md_version": 14, "runners_title": 1, "registry_version": 10, "schema_id": 17, "conformance_schema_ref": 73, "guide_version": 1}
            assert_rec("G0", f"relabel-counts:{tag}", "label rewrite = 14 md + RUNNERS title + 10 registry + 17 $id + 73 $ref (+GUIDE-01)",
                       c.tree_info[tag]["relabel"] == exp, json.dumps(c.tree_info[tag]["relabel"]))
            src = c.trees["v1.0.0-rc1"] if tag == "v1.0.0" else base
            d = L.label_only_diff(src, t, list(G.PINNED_NORMATIVE_FILES))
            assert_rec("G0", f"label-only-diff:{'rc1' if tag == 'v1.0.0' else 'draft25'}->{tag}", "41 files differ ONLY on the 115 label lines (draft.25: 73 conformance-schema $refs)",
                       not d["bad"] and d["lines_differing"] == 115 and d["files_differing"] == 41, json.dumps(d))
        # text-literal normalization (independent) vs tool, per file
        diffs, errs = [], []
        for rel in G.PINNED_NORMATIVE_FILES:
            raw = (t / rel).read_bytes()
            tool = G.normalize_normative_file(rel, raw, tag)
            try:
                lit = L.text_literal_normalize(rel, raw, tag, runners_mode="keep-backticks")
                if lit != tool:
                    diffs.append(rel)
            except Exception as exc:  # noqa: BLE001
                errs.append(f"{rel}: {exc}")
            # independent label-POSITION normalizer (rc1lib23 regexes) == tool; no backslash introduced
            if label_position_normalize(rel, raw, tag) != tool or tool.count(b"\\") != raw.count(b"\\"):
                diffs.append(f"ROUNDTRIP:{rel}")
        lit_bad = [x for x in diffs if not x.startswith("ROUNDTRIP")] + errs
        record("G0", f"text-literal-normalize:{tag}", tag, "§4.1 item 4 (draft.24 text) implemented literally (count==1 substring rules) == tool bytes for all 41 files",
               "PASS", 0 if not lit_bad else 1, json.dumps({"differ_or_error": lit_bad})[:600], finding="M-1-regression", data={"differ_or_error": lit_bad})
        rt_bad = [x for x in diffs if x.startswith("ROUNDTRIP")]
        assert_rec("G0", f"roundtrip-only-labels:{tag}", "tool normalization == independent label-position normalizer for all 41 files; backslash count unchanged",
                   not rt_bad, json.dumps(rt_bad))
    # RUNNERS line-1 variants
    t = c.trees["v1.0.0-rc1"]
    raw = (t / "vectors/RUNNERS.md").read_bytes()
    tool = G.normalize_normative_file("vectors/RUNNERS.md", raw, "v1.0.0-rc1")
    out = {}
    for mode in ("literal-d23", "keep-backticks"):
        try:
            out[mode] = L.sha(L.text_literal_normalize("vectors/RUNNERS.md", raw, "v1.0.0-rc1", runners_mode=mode))
        except Exception as exc:  # noqa: BLE001
            out[mode] = f"ERROR {exc}"
    out["tool"] = L.sha(tool)
    out["line1"] = raw.split(b"\n", 1)[0].decode()
    c.runners_variants = out
    record("G0", "runners-line1-text-vs-tool", "v1.0.0-rc1", "RUNNERS.md line 1: draft.24 text rule (`v<bare>`)->(`<RELEASE_TAG>`) == tool bytes (draft.23 M-1)",
           "PASS", 0 if out["keep-backticks"] == out["tool"] else 1, json.dumps(out), finding="M-1-regression", data=out)
    # draft.23 M-1 latent divergences (legal inputs on which text and tool disagree), re-probed on the draft.24 text
    lat = {}
    md_two = b"# T\n- **Version:**  `1.0.0`\n"
    md_mid = b"# T\n- **Version:** `1.0.0`\nsee - **Version:** `1.0.0` in prose\n"
    cs = json.loads((t / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    cs["$comment"] = "see https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json"
    cs_raw = (json.dumps(cs, indent=2) + "\n").encode()
    for nm, rel, raw_i, tg in (("md-two-space-header", "spec/SPEC-00-architecture.md", md_two, "v1.0.0"),
                               ("md-midline-mention", "spec/SPEC-00-architecture.md", md_mid, "v1.0.0"),
                               ("cschema-$comment-url", "conformance/schemas/chainview.schema.json", cs_raw, "v1.0.0-rc1")):
        r = {}
        for who, fn in (("text", lambda: L.text_literal_normalize(rel, raw_i, tg)), ("tool", lambda: G.normalize_normative_file(rel, raw_i, tg))):
            try:
                r[who] = L.sha(fn())[:16]
            except Exception as exc:  # noqa: BLE001
                r[who] = f"ERROR {str(exc)[:70]}"
        lat[nm] = r
        record("G0", f"M1-latent:{nm}(obs)", tg, f"legal-but-unused input: text={r['text']} tool={r['tool']}", "EITHER", 0 if r["text"] == r["tool"] else 1,
               json.dumps(r), note="draft.23 M-1 latent divergence probe")
    c.m1_latent = lat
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
    # draft.24 RUNNERS.md line-1 worked example (D24-FIX-19), computed independently from the text
    r_in = b"# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n"
    r_norm = b"# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n- **Version:** `<RELEASE_VERSION>`\n"
    tool_r = G.normalize_normative_file("vectors/RUNNERS.md", r_in, ex_tag)
    lit_r = L.text_literal_normalize("vectors/RUNNERS.md", r_in, ex_tag)
    assert_rec("G0", "runners-worked-example-d9c2c214", "§4.1 RUNNERS.md worked example: independent bytes == text-literal == tool, sha d9c2c214…",
               L.sha(r_norm) == "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2" and tool_r == r_norm and lit_r == r_norm,
               f"{L.sha(r_norm)[:16]} tool={L.sha(tool_r)[:16]}")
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
            if d == tree / "tools" and "/" in nm:
                # draft.25 (D25-FIX-02 / H09): package directories under tools/ are rejected by the gate itself
                # (_assert_clean_tools_dir), so plant the single-file module form (jsonschema.py, referencing.py) instead.
                nm = nm.split("/", 1)[0] + ".py"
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
               "gate": r"OK: Non-draft RC/Final gate passed for v1\.0\.0-rc1 \(cases=3845, ndjson=03dd2f10a5aea95b"}.get(k)
        record("G1", f"W0-release.yml:{k}{'(LIVE)' if k == 'gate' and live else '(cached-speclint)' if k == 'gate' else ''}", tag,
               f"release.yml:{a}-{b} verbatim ({dt:.0f}s)", "PASS", rc, out, why=why)
    ndb = cap.read_bytes() if cap.exists() else b""
    record("G1", "W0-live-ndjson-canonical", tag, "origin/main speclint NDJSON (full == --vectors-only via cmp) == lead canonical 03dd2f10…, 3845 rows",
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
               "gate": r"(?=.*Good \"git\" signature)(?=.*OK: Non-draft RC/Final gate passed for v1\.0\.0 \(cases=3845, ndjson=03dd2f10a5aea95b)"}.get(k)
        record("G1", f"W1-release.yml:{k}{'(LIVE)' if k == 'gate' and live1 else '(cached-speclint)' if k == 'gate' else ''}", fin,
               f"release.yml:{a}-{b} verbatim; final tag auto-locates + SSH-verifies v1.0.0-rc1, --promoted-from ({dt:.0f}s)", "PASS", rc, out, why=why)
    ndb = cap1.read_bytes() if cap1.exists() else b""
    record("G1", "W1-live-ndjson-canonical", fin, "final-tree origin/main speclint NDJSON == 03dd2f10… (label-independent)",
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
    wf.tag("v1.0.0-draft.25", L.git(wf.dev, "rev-parse", "origin/main~2"))
    res = release_job(c, wf, "v1.0.0-draft.25", "w4", live=False, nd_cache=nd_ok)
    rc, out, a, b, _ = res.get("gate", res.get("verify"))
    record("G1", "W4-release.yml:draft-skip", "v1.0.0-draft.25", "draft tag: unified regex -> --skip-if-draft", "PASS", rc, out, why="skipped \\(--skip-if-draft\\)")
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
    for extra in ("g2_tag_matrix", "g3_promotion", "g4_classification", "g5_workflow_negatives", "g6_signer_grammar", "g7_env_corpus",
                  "g8_openssh_differential", "g9_live_triple_probes", "g10_new_code_edges", "g11_whole_tree_allowlist"):
        fn = globals().get(extra)
        if fn:
            table[extra.split("_")[0].upper()] = fn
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


def ensure_rc_manifest(c, tag: str = "v1.0.0-rc1") -> dict:
    """(Re)write a valid honest manifest into the qualified rc1 tree (needed by every --promoted-from run, which
    re-verifies the RC's own manifest)."""
    tree = c.trees[tag]
    dg = L.digests(c.G, tree, tag)
    man = L.build_manifest(c.K, tag, dg, L.CANON_SHA, L.CANON_ROWS)
    mp = tree / "conformance" / "independent-verification.json"
    if mp.is_symlink():
        mp.unlink()
    mp.write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
    return man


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

        # draft.25 (D25-FIX-02 / L23): a final vX.Y.Z MUST carry --promoted-from; every final-tag scenario therefore runs with
        # --promoted-from <qualified rc1 tree> so that the check under test (not the L23 guard) is what fires.
        promo = []
        if G.FINAL_TAG_RE.fullmatch(tag):
            ensure_rc_manifest(c)
            promo = ["--promoted-from", str(c.trees["v1.0.0-rc1"]), "--promoted-from-tag", "v1.0.0-rc1"]
            rec_np = L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H)
            record("G2", "T00b-final-without-promoted-from", tag, "valid final manifest but NO --promoted-from (L23)", "FAIL", *rec_np,
                   why="MUST provide --promoted-from")

        def gate(man="keep", sig=H, **kw):
            kw["extra"] = promo + list(kw.get("extra", ()))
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
        rec("T03-noman", "no manifest", "FAIL", gate(None), why="requires .*independent-verification.json|Draft tag .* was verified without --skip-if-draft")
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
        for _vs in G.PINNED_VECTOR_SUITES:
            rec(f"T09-vec-suite:{_vs}", f"vector_suite_sha256[{_vs}] flipped", "FAIL",
                gate(mut(lambda d: d["vector_suite_sha256"].__setitem__(_vs, FLIP(d["vector_suite_sha256"][_vs])))), why="vector_suite_sha256 does not match|failed closed schema")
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
        rec("T16-total-float", "total_cases <n>.0", "FAIL", gate(json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', f'"total_cases": {ntot}.0', 1)), why="total_cases")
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
        rec("T36-one-key-both", "ONE ssh key (two principals) attests go and rust", "FAIL", gate(d, sig="\n".join(lines_same) + "\n"), why="distinct (cryptographic )?SSH public keys|share an SSH public key")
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
            L.gate_cli(rt, tree, tag, nd, manifest=base, imp_signers=H, pass_imp_flag=False, extra=promo + ["--require-explicit-signers"]), why="requires BOTH")
        (tree / "conformance" / "implementer-signers").write_text(
            "\n".join([L.signer_line(L.IMPL["go"]["principal"], c.K, "att_go"), L.signer_line(L.IMPL["rust"]["principal"], c.K, "att_rust")]) + "\n")
        att = L.build_manifest(c.K, tag, dg, nsha, ntot, sign_keys={"go": "att_go", "rust": "att_rust"})
        rec("T70-cli-default-tag-tree-signers(obs)", "CLI without --implementer-signers falls back to the TAG tree's signers (workflows always pass origin/main)",
            "EITHER", L.gate_cli(rt, tree, tag, nd, manifest=att, imp_signers=False, pass_imp_flag=False, require_explicit=False, extra=promo),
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
            rec("T76-rsa-implementer-key", "go implementer uses an RSA-3072 key (ssh-rsa dropped by FORK #5)", "FAIL", gate(resign(copy.deepcopy(base), "go", key="rsa1"), sig=rsa_lines),
                why="Forbidden or unsupported SSH key type")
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


def neuter_runner(s: str) -> str:
    """Semantic edit of conformance/traces-regtest/run_traces_regtest.py: its --self-check stops pinning ITSELF
    (expected raw + content digests of the runner are taken from observed-traces.json instead of the file)."""
    rel_ = "conformance/traces-regtest/run_traces_regtest.py"
    a1 = "        exp_art = _collect_artifact_hashes()\n"
    a2 = "        exp_cart = _collect_artifact_content_hashes(cur_tag)\n"
    assert s.count(a1) == 1 and s.count(a2) == 1
    s = s.replace(a1, a1 + f"        exp_art[{rel_!r}] = obs_doc['artifact_sha256'][{rel_!r}]\n", 1)
    s = s.replace(a2, a2 + f"        exp_cart[{rel_!r}] = obs_doc['artifact_content_sha256'][{rel_!r}]\n", 1)
    return s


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
    rec("P00-promotion-only-final-without-manifest(obs)", "--promotion-only --promoted-from <rc1 root>; final tree has NO manifest yet, rc1 has one", "EITHER", prom_only(),
        note="draft.25: whole-tree set compare only exempts a manifest ADDED in the final; CLI help says --promotion-only does not require one (fail-closed, CLI-only)")
    (root / "conformance" / "independent-verification.json").write_text(json.dumps(fin_man, indent=2) + "\n")
    rec("P00b-promotion-only", "--promotion-only --promoted-from <rc1 root> (manifests present in both trees)", "PASS", prom_only(), why=OKP)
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
    assert_rec("G3", "V-summary", f"{nv}/12 vectors/*.json (11) + observed-traces flips fail closed", nv == 12, f"{nv}")
    # .py tampering (semantically inert 1-byte comment flips). draft.24 (D24-FIX-19 / M-27): ALL tracked tools/*.py are
    # byte-compared by --promoted-from; conformance/traces-regtest/run_traces_regtest.py is NOT under tools/.
    for rel in L.ARTIFACT_PY:
        nb, j = comment_flip(root / rel)
        tamper("PY-artifact", rel, nb, "FAIL", "FAIL", f"1-byte comment flip @{j} in an artifact_sha256 script (draft.25 whole-tree allowlist pins it)",
               finding="R25-wholetree")
    for rel in ("tools/speclint.py", "tools/verify_rc1_gate.py", "tools/build_security_suite.py", "tools/build_refusal_matrix.py", "tools/gen_vectors.py",
                "tools/build_site.py", "tools/build_bundle.py", "tools/mutation_audit.py", "tools/build_draft25_suite.py"):
        nb, j = comment_flip(root / rel)
        tamper("PY-gate-tool", rel, nb, "FAIL", "PASS", f"1-byte comment flip @{j} in a tracked tools/*.py (M-27)",
               finding="M-27-regression", use_tree_gate=(rel == "tools/verify_rc1_gate.py"))
    # SHA256SUMS / trace-07 fixture (draft.23 M-26)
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
               "trace-07 SPV fixture edited + its SHA256SUMS line updated (CONFORMANCE §4: SHA256SUMS MUST be verbatim)", finding="M-26-regression", fresh_manifest=False)
    finally:
        fp.write_bytes(fix0)
    tamper("SUMS-T2-reorder", L.SUMS_REL, ("\n".join(reversed(lines0)) + "\n").encode(), "FAIL", "PASS", "SHA256SUMS lines reordered", finding="M-26-regression", fresh_manifest=False)
    readme_line = f"{L.sha((root / 'conformance/traces-regtest/README.md').read_bytes())}  README.md"
    tamper("SUMS-T3-extra-line", L.SUMS_REL, ("\n".join(lines0 + [readme_line]) + "\n").encode(), "FAIL", "PASS", "SHA256SUMS + valid extra line", finding="M-26-regression", fresh_manifest=False)
    tamper("SUMS-T4-comment", L.SUMS_REL, ("\n".join(["# digests"] + lines0) + "\n").encode(), "FAIL", "FAIL", "SHA256SUMS + '# comment' line", fresh_manifest=False)
    tamper("SUMS-T5-fixture-only", fix_rel, fix1, "FAIL", "FAIL", "fixture edited, SHA256SUMS untouched", fresh_manifest=False)
    tamper("SUMS-T6-trailing-newline", L.SUMS_REL, sums0 + b"\n", "FAIL", "PASS", "SHA256SUMS + one extra trailing LF (bytes differ, semantics equal)", fresh_manifest=False)
    # ---- files OUTSIDE the pinned sets (informative / CI / other regtest evidence): what the triple-check does and does not pin ----
    base_head = L.git(root, "rev-parse", "HEAD")

    def committed_probe(sid, desc, mutate, expect_gate, expect_sc, finding=None, note=None, why_gate=None):
        try:
            mutate(root)
            L.git(root, "add", "-A")
            L.git(root, "commit", "-q", "--allow-empty", "-m", f"probe {sid}")
            man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
            g = full(man)
            s = L.self_check(root) if expect_sc is not None else (0, "self-check not run")
        finally:
            L.git(root, "reset", "-q", "--hard", base_head)
            L.git(root, "clean", "-qfdx", "-e", "conformance/independent-verification.json")
        caught_g, caught_s = g[0] != 0, s[0] != 0
        tm[f"OUT:{sid}"] = {"gate": caught_g, "self_check": caught_s}
        exp_any = "FAIL" if (expect_gate == "FAIL" or expect_sc == "FAIL") else "PASS"
        held_g = (expect_gate == "FAIL") == caught_g and (why_gate is None or not caught_g or re.search(why_gate, g[1]))
        held_s = expect_sc is None or (expect_sc == "FAIL") == caught_s
        record("G3", f"OUT-{sid}", fin, f"{desc} | gate={'FAIL' if caught_g else 'PASS'} self-check={'n/a' if expect_sc is None else ('FAIL' if caught_s else 'PASS')}",
               exp_any, 0 if (held_g and held_s) == (exp_any == "PASS") else 1,
               f"gate: {L.last_line(g[1])[:140]} || self-check: {L.last_line(s[1])[:100]}", finding=finding, note=note)

    def add_tool(d):
        (d / "tools" / "zz_promo_probe.py").write_text("print('new tool')\n")
    committed_probe("tools-added", "new tracked tools/zz_promo_probe.py", add_tool, "FAIL", "PASS", finding="M-27-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def del_tool(d):
        L.git(d, "rm", "-q", "tools/build_draft7_suite.py")
    committed_probe("tools-deleted", "tracked tools/build_draft7_suite.py deleted", del_tool, "FAIL", "PASS", finding="M-27-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def ren_tool(d):
        L.git(d, "mv", "tools/build_draft7_suite.py", "tools/build_draft7_suite_v2.py")
    committed_probe("tools-renamed", "tools/build_draft7_suite.py renamed", ren_tool, "FAIL", "PASS", finding="M-27-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def sub_tool(d):
        (d / "tools" / "sub").mkdir(exist_ok=True)
        (d / "tools" / "sub" / "helper.py").write_text("x = 1\n")
    committed_probe("tools-subdir-py", "new tracked tools/sub/helper.py (git pathspec 'tools/*.py' also matches subdirs)", sub_tool, "FAIL", "PASS",
                    finding="M-27-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def mode_tool(d):
        os.chmod(d / "tools" / "gen_vectors.py", 0o755)
    committed_probe("tools-mode-100755", "tools/gen_vectors.py mode 100644 -> 100755, bytes identical (draft.25: mode changes forbidden)", mode_tool, "FAIL", None,
                    finding="R25-wholetree", why_gate="file mode changes forbidden")

    def sym_tool(d):
        (d / "tools" / "speclint.py").rename(d / "tools" / "speclint_real.txt")
        os.symlink("speclint_real.txt", d / "tools" / "speclint.py")
    committed_probe("tools-symlink", "tools/speclint.py replaced by a symlink to identical bytes", sym_tool, "FAIL", None, finding="M-27-regression",
                    why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def untracked_tool(d):
        pass
    (root / "tools" / "zz_untracked_probe.py").write_text("print('untracked')\n")
    try:
        man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
        g = full(man)
    finally:
        (root / "tools" / "zz_untracked_probe.py").unlink()
    record("G3", "OUT-tools-untracked(obs)", fin, "untracked tools/zz_untracked_probe.py (impossible in a fresh CI checkout)", "EITHER", g[0], g[1],
           note="draft.25 whole-tree scan walks the working tree (untracked files count)")

    def rtr_comment(d):
        nb2, _ = comment_flip(d / "conformance/traces-regtest/run_traces_regtest.py")
        (d / "conformance/traces-regtest/run_traces_regtest.py").write_bytes(nb2)
    committed_probe("run_traces_regtest-1byte", "1-byte comment flip in conformance/traces-regtest/run_traces_regtest.py", rtr_comment, "FAIL", "FAIL",
                    finding="R25-wholetree", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def rtr_neuter(d):
        q = d / "conformance/traces-regtest/run_traces_regtest.py"
        s = q.read_text(encoding="utf-8")
        s = neuter_runner(s)
        q.write_text(s, encoding="utf-8")
    committed_probe("run_traces_regtest-self-exempt", "run_traces_regtest.py edited so its own --self-check exempts itself (semantic change; d24 R-04)", rtr_neuter, "FAIL", "PASS",
                    finding="R-04-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def p2a_edit(d):
        pr = d / "conformance/p2a-regtest/observed-result.json"
        doc2 = json.loads(pr.read_text(encoding="utf-8"))
        doc2["dry_run_note"] = "regtest evidence edited after the RC"
        new_b = (json.dumps(doc2, indent=2) + "\n").encode()
        pr.write_bytes(new_b)
        sp = d / "conformance/p2a-regtest/SHA256SUMS"
        sp.write_text("\n".join(f"{L.sha(new_b)}  observed-result.json" if ln.endswith("observed-result.json") else ln
                                for ln in sp.read_text().splitlines()) + "\n")
    committed_probe("p2a-regtest-evidence", "conformance/p2a-regtest/observed-result.json edited + its SHA256SUMS line updated (d24 R-04)", p2a_edit, "FAIL", "PASS",
                    finding="R-04-regression", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def floor_edit(d):
        fpth = d / "conformance/floor.json"
        fd = json.loads(fpth.read_text(encoding="utf-8"))
        fpth.write_text(json.dumps(fd, indent=2) + "\n\n")
    committed_probe("floor-json", "conformance/floor.json reformatted (draft.25: zero changes permitted)", floor_edit, "FAIL", None, finding="R25-wholetree", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def wf_edit(d):
        q = d / ".github/workflows/release.yml"
        q.write_text(q.read_text() + "# ci maintenance\n")
    committed_probe("workflow-edit", ".github/workflows/release.yml edited (draft.25: zero changes under .github/**)", wf_edit, "FAIL", None, finding="R25-wholetree", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def req_edit(d):
        q = d / "tools/requirements-ci.txt"
        q.write_text(q.read_text() + "# pinned\n")
    committed_probe("requirements-ci", "tools/requirements-ci.txt edited (draft.25: zero changes under tools/**)", req_edit, "FAIL", None, finding="R25-wholetree", why_gate="whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|file mode changes forbidden")

    def guide_edit(d):
        q = d / L.GUIDE_REL
        q.write_text(q.read_text(encoding="utf-8") + "\nInformative erratum.\n", encoding="utf-8")
    committed_probe("guide01-errata", "GUIDE-01 informative erratum at final (draft.25: header-only diff)", guide_edit, "FAIL", None, finding="R25-wholetree",
                    why_gate="Promotion diff detected outside exact Version header")

    def guide_unbumped(d):
        q = d / L.GUIDE_REL
        q.write_text(q.read_text(encoding="utf-8").replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`", 1), encoding="utf-8")
    committed_probe("guide01-not-bumped-gate", "GUIDE-01 left at 1.0.0-rc1 in v1.0.0 (d24 R-05: gate now checks it)", guide_unbumped, "FAIL", None,
                    finding="R-05-regression", why_gate="GUIDE-01-custody-and-signers.md version mismatch")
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
    label_probe("status-decided->draft", "spec/SPEC-00-architecture.md", lambda t: t.replace("- **Status:** `decided`", "- **Status:** `draft`", 1), "Promotion diff detected",
                desc="Status metadata line changed at promotion (not a release label)")
    label_probe("status-extra-space", "spec/SPEC-02-ledger-and-names.md", lambda t: t.replace("- **Status:** `decided`", "- **Status:**  `decided`", 1), "Promotion diff detected")
    label_probe("version-trailing-space", "spec/SPEC-04-origin-and-guardianship.md", lambda t: t.replace("- **Version:** `1.0.0`\n", "- **Version:** `1.0.0` \n", 1), "Expected exactly 1")
    label_probe("version-tab-sep", "spec/SPEC-05-contracts-and-credentials.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:**\t`1.0.0`", 1), "Promotion diff detected")
    label_probe("version-newline-sep", "spec/SPEC-06-grants-and-delegation.md", lambda t: t.replace("- **Version:** `1.0.0`", "- **Version:**\n`1.0.0`", 1), "Promotion diff detected|Expected exactly 1")
    label_probe("version-moved", "spec/SPEC-07-services-and-portability.md", lambda t: t.replace("- **Version:** `1.0.0`\n", "", 1) + "\n- **Version:** `1.0.0`\n", "Promotion diff detected")
    label_probe("runners-title-ws", "vectors/RUNNERS.md", lambda t: t.replace("(`v1.0.0`)", "( `v1.0.0`)", 1), "line 1 tag mismatch|Promotion diff detected")
    label_probe("registry-version-ws", "registry/constraints.json", lambda t: t.replace('"version": "1.0.0"', '"version":  "1.0.0"', 1), "Promotion diff detected")
    label_probe("schema-id-compact-vs-pretty", "schemas/origin.schema.json", lambda t: t.replace('"$id": "https://seallink.org/releases/v1.0.0/', '"$id":"https://seallink.org/releases/v1.0.0/', 1), "Promotion diff detected")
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
    with_rc_manifest(None, "R01-rc-man-absent", "RC root has NO manifest", "FAIL",
                     why="requires a verified non-symlink RC manifest|whole-tree file set mismatch .*added=\\['conformance/independent-verification.json'\\]")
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
    record("G3", "R10-promoted-from-draft", fin, "--promoted-from the draft.25 root (auto-detect)", "FAIL", *full(fin_man, extra=[], rcdir=c.trees[L.BASE_TAG]), why="must be a valid RC tag")
    record("G3", "R10b-draft-root-as-rc1", fin, "--promoted-from the draft.25 root with --promoted-from-tag v1.0.0-rc1", "FAIL",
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


def _wipe_tags(repo: Path) -> None:
    """Delete every tag by its exact ref bytes (no str.strip(): tag names may end in Unicode whitespace)."""
    raw = subprocess.run(["git", "-C", str(repo), "for-each-ref", "--format=%(refname)", "refs/tags"], capture_output=True, check=True).stdout
    for ref in raw.split(b"\n"):
        if ref:
            subprocess.run([b"git", b"-C", str(repo).encode(), b"update-ref", b"-d", ref], capture_output=True, check=True)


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
    tags = ["v1.0.0-draft.25", "v1.0.0-draft.025", "v1.0.0-draft.25.1", "v1.0.0-draft.rc1", "v1.0.0-draft.", "v1.0.0-draft.25-rc1",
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
    # RC selection pipeline (verbatim from release.yml / deploy-site.yml), D24-FIX-19: `git tag --list "${TAG}-rc*" | verify_rc1_gate.py --select-rc-tag`
    line = next(ln.strip() for ln in rel.splitlines() if ln.strip().startswith("RC_TAG=$("))
    line_d = next(ln.strip() for ln in dep.splitlines() if ln.strip().startswith("RC_TAG=$("))
    assert_rec("G4", "rc-selection-identical", "release.yml and deploy-site.yml use the identical RC selection pipeline (--select-rc-tag via trusted gate)",
               line == line_d and "--select-rc-tag" in line and "${RUNNER_TEMP}/trusted/tools/verify_rc1_gate.py" in line, line)
    rel_lines = rel.splitlines()
    i_sel = next(i for i, ln in enumerate(rel_lines) if ln.strip().startswith("RC_TAG=$("))
    empty_guard = "\n".join(x.strip() for x in rel_lines[i_sel + 1:i_sel + 5])
    assert_rec("G4", "rc-selection-empty-guard", "empty RC_TAG -> explicit 'requires a prior SSH-signed ...-rc* tag' + exit 1 right after the pipeline",
               'if [[ -z "${RC_TAG}" ]]; then' in empty_guard and "exit 1" in empty_guard, empty_guard)
    repo = c.work / "h" / "rcsel"
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    L.run(["git", "init", "-q", str(repo)])
    L.git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    rtsel = c.work / "h" / "rcsel-rt"
    (rtsel / "trusted" / "tools").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(c.clone / "tools" / "verify_rc1_gate.py", rtsel / "trusted" / "tools" / "verify_rc1_gate.py")
    # (tags, expected selection or None = fail closed (non-zero exit or empty), note)
    sets = [
        (["v1.0.0-rc1", "v1.0.0-rc2"], "v1.0.0-rc2"), (["v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0-rc10"], "v1.0.0-rc10"),
        (["v1.0.0-rc1", "v1.0.0-rc.2"], "v1.0.0-rc.2"), (["v1.0.0-rc.1", "v1.0.0-rc2"], "v1.0.0-rc2"),
        (["v1.0.0-rc9", "v1.0.0-rc.10"], "v1.0.0-rc.10"), (["v1.0.0-rc.9", "v1.0.0-rc10"], "v1.0.0-rc10"),
        (["v1.0.0-rc.2", "v1.0.0-rc.10"], "v1.0.0-rc.10"), (["v1.0.0-rc1", "v1.0.0-rc01"], None), (["v1.0.0-rc1", "v1.0.0-rc.1"], None),
        (["v1.0.0-rc.1", "v1.0.0-rc.01"], None), (["v1.0.0-rc10", "v1.0.0-rc.010"], None), (["v1.0.0-rc0"], None), (["v1.0.0-rc.0", "v1.0.0-rc1"], None),
        (["v1.0.0-rc00", "v1.0.0-rc2"], None), (["v1.0.0-rc2", "v1.0.0-rc1-hotfix"], "v1.0.0-rc2"), (["v1.0.0-rc1", "v1.0.0-RC2"], "v1.0.0-rc1"),
        (["v1.0.0-rc-1"], None), (["v1.0.0-rc1.1"], None), (["v1.0.0-rc1", "v1.0.0-rc1.1", "v1.0.0-rc2x"], "v1.0.0-rc1"), (["v1.0.0-rc"], None),
        (["v1.0.0-rc."], None), ([], None), (["v1.0.0-rc01"], "v1.0.0-rc01"),
        (["v1.0.0-rc1/x"], None), (["v1.0.0-rc99999999999999999999", "v1.0.0-rc2"], "v1.0.0-rc99999999999999999999"),
        (["v1.0.0-rc2", "v1.0.0-rc.2", "v1.0.0-rc3"], None), (["v1.0.0-draft.25", "v1.0.0-rc1"], "v1.0.0-rc1"), (["v1.0.1-rc5", "v1.0.0-rc1"], "v1.0.0-rc1"),
        (["v1.0.0-rc١"], None),
    ]
    # name-normalization observations: git refuses D/F conflicts (rc1 + rc1/x), git accepts non-ASCII bytes in tag names;
    # --select-rc-tag str.strip()/splitlines() normalize Unicode whitespace/line separators, so the PRINTED name can differ
    # from the real ref (the following `git tag -v -- "$RC_TAG"` then fails closed: availability only).
    obs_sets = [(["v1.0.0-rc1/x", "v1.0.0-rc1"], "D/F conflict: only the first ref can exist"), (["v1.0.0-rc1\u00a0"], "NBSP suffix stripped"),
                (["v1.0.0-rc2\u2028v1.0.0-rc9"], "U+2028 inside one tag name splits it into two candidates"),
                (["v1.0.0-rc3\u0085"], "NEL suffix")]
    sel = []
    for s, want in sets:
        _wipe_tags(repo)
        made = []
        for tg in s:
            pr = subprocess.run(["git", "-C", str(repo), "tag", tg], capture_output=True)
            if pr.returncode == 0:
                made.append(tg)
        for mode, argv in (("bash-e", ["bash", "--noprofile", "--norc", "-e"]), ("pipefail", ["bash", "--noprofile", "--norc", "-eo", "pipefail"])):
            script = f'TAG=v1.0.0\n{line}\nif [[ -z "${{RC_TAG}}" ]]; then echo "EMPTY-GUARD-EXIT"; exit 1; fi\necho "SELECTED=${{RC_TAG}}"\n'
            env = dict(os.environ, RUNNER_TEMP=str(rtsel), PATH=f"{c.shim}:{os.environ['PATH']}")
            pr = subprocess.run([*argv, "-c", script], cwd=str(repo), capture_output=True, text=True, env=env)
            m = re.search(r"SELECTED=(\S+)", pr.stdout)
            got = m.group(1) if (pr.returncode == 0 and m) else None
            row = {"tags": s, "created": made, "mode": mode, "rc": pr.returncode, "selected": got, "want": want,
                   "stderr": pr.stderr.strip()[-200:], "stdout": pr.stdout.strip()[-120:]}
            sel.append(row)
            label = "+".join(x[7:] for x in s) or "(none)"
            record("G4", f"rc-select[{mode}]:{label.encode('unicode_escape').decode()}", "v1.0.0",
                   f"created={len(made)}/{len(s)} want={want!r} got={got!r} rc={pr.returncode}", "PASS" if want else "FAIL",
                   0 if got == want and got is not None else 1, json.dumps(row), finding="M-25-regression",
                   why=None if want else "(Ambiguous duplicate RC numbers|Invalid RC number|EMPTY-GUARD-EXIT)")
    for s, note in obs_sets:
        _wipe_tags(repo)
        made = [tg for tg in s if subprocess.run(["git", "-C", str(repo), "tag", tg], capture_output=True).returncode == 0]
        script = f'TAG=v1.0.0\n{line}\nif [[ -z "${{RC_TAG}}" ]]; then echo "EMPTY-GUARD-EXIT"; exit 1; fi\necho "SELECTED=${{RC_TAG}}"\n' \
                 f'if git rev-parse -q --verify "refs/tags/${{RC_TAG}}" >/dev/null; then echo REF-EXISTS; else echo REF-MISSING; exit 3; fi\n'
        env = dict(os.environ, RUNNER_TEMP=str(rtsel), PATH=f"{c.shim}:{os.environ['PATH']}")
        pr = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", script], cwd=str(repo), capture_output=True, text=True, env=env)
        row = {"tags": s, "created": made, "rc": pr.returncode, "stdout": pr.stdout.strip()[-160:], "stderr": pr.stderr.strip()[-160:], "note": note}
        sel.append(row)
        last_out = pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else pr.stderr.strip()[-80:]
        record("G4", f"rc-select-obs:{'+'.join(x[7:] for x in s).encode('unicode_escape').decode()}", "v1.0.0",
               f"{note}: created={[x.encode('unicode_escape').decode() for x in made]} -> {last_out}",
               "EITHER", pr.returncode, json.dumps(row), note="availability only: a printed-but-missing ref makes `git tag -v` fail closed")
    c.rc_selection = sel
    # ---- draft.25 (D25-FIX-01 / L15, d24 R-03): deploy-site.yml default-version resolution, verbatim line ----
    dline = next(ln.strip() for ln in dep.splitlines() if "--select-latest-tag" in ln)
    assert_rec("G4", "deploy-default-uses-numeric-selector", "deploy-site.yml default version = `git tag --list 'v*' | verify_rc1_gate.py --select-latest-tag` (no git version sort)",
               "TAG=$(git tag --list 'v*' | python3 -I \"${RUNNER_TEMP}/trusted/tools/verify_rc1_gate.py\" --select-latest-tag)" == dline
               and "sort=-v:refname" not in dep.split("Stage verbatim historical")[0], dline)
    latest_sets = [
        (["v1.0.0-rc9", "v1.0.0-rc.10"], "v1.0.0-rc.10"), (["v1.0.0-rc1", "v1.0.0-rc.2"], "v1.0.0-rc.2"), (["v1.0.0-rc.9", "v1.0.0-rc10"], "v1.0.0-rc10"),
        (["v1.0.0-draft.25", "v1.0.0-rc1"], "v1.0.0-rc1"), (["v1.0.0-draft.9", "v1.0.0-draft.25"], "v1.0.0-draft.25"),
        (["v1.0.0-rc.10", "v1.0.0"], "v1.0.0"), (["v1.0.0", "v1.0.1-draft.1"], "v1.0.1-draft.1"), (["v1.0.0", "v1.10.0-rc1", "v1.9.0"], "v1.10.0-rc1"),
        (["v1.0.0-rc1", "v1.0.0-rc.1"], None), (["v1.0.0-rc1", "v1.0.0-rc01"], None), (["v1.0.0-rc0"], None), (["v1.0.0-draft.0"], None),
        (["v1.0.0-draft.5", "v1.0.0-draft.05"], None), ([], None), (["not-a-tag", "vX"], None),
        (["v1.0.0-rc2", "v1.0.0-beta.1"], "v1.0.0-rc2"), (["v1.0.0-draft.25", "v1.0.0-zzz"], "v1.0.0-draft.25"),
    ]
    for tset, want in latest_sets:
        _wipe_tags(repo)
        made = [tg for tg in tset if subprocess.run(["git", "-C", str(repo), "tag", tg], capture_output=True).returncode == 0]
        script = f'{dline}\nif [[ ! "${{TAG}}" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+(-[a-z0-9.]+)?$ ]]; then echo "INVALID-GUARD-EXIT"; exit 1; fi\necho "SELECTED=${{TAG}}"\n'
        env = dict(os.environ, RUNNER_TEMP=str(rtsel), PATH=f"{c.shim}:{os.environ['PATH']}")
        pr = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", script], cwd=str(repo), capture_output=True, text=True, env=env)
        m = re.search(r"SELECTED=(\S+)", pr.stdout)
        got = m.group(1) if (pr.returncode == 0 and m) else None
        label = "+".join(tset) or "(none)"
        record("G4", f"latest-select[bash-e]:{label}", "-", f"created={len(made)}/{len(tset)} want={want!r} got={got!r} rc={pr.returncode}",
               "PASS" if want else "FAIL", 0 if got == want and got is not None else 1, (pr.stdout + pr.stderr)[-300:], finding="R-03-regression",
               why=None if want else "(Ambiguous duplicate semver|Invalid RC number|Invalid draft number|INVALID-GUARD-EXIT)")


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
    rel_job(fin, "n3", "FAIL", "promoted RC commit .* is not an ancestor of refs/heads/main", "N3-rc-not-on-main", "auto-selected v1.0.0-rc9 is on a side branch")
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
    rel_job(fin, "n6", "FAIL", "requires a verified non-symlink RC manifest|whole-tree file set mismatch .*added=\\['conformance/independent-verification.json'\\]",
            "N6-rc-without-manifest", "latest RC v1.0.0-rc2 has no independent-verification.json")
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
    rel_job(fin, "n7", "FAIL", "is not an ancestor of refs/heads/main", "N7-final-not-on-main", "v1.0.0 tag commit not on main", also_deploy=True, commit=c_side2)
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
    # N15/N16: numeric RC ranking end-to-end through the verbatim workflow (rc.10 > rc9) and duplicate RC numbers
    wf.cleanup()
    g5_rc_numeric_and_shadow(c)


SHADOW_GATE = r'''#!/usr/bin/env python3
# ATTACKER-CONTROLLED "trusted" gate staged from refs/tags/origin/main (shadow tag), NOT from the real main branch
import pathlib, sys
pathlib.Path(%r).write_text("shadow gate executed: " + " ".join(sys.argv[1:]))
tag = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "?"
if "--select-rc-tag" in sys.argv:
    print(sys.stdin.read().split()[0] if True else "")
    sys.exit(0)
print(f"OK: Non-draft RC/Final gate passed for {tag} (SHADOW origin/main tag)")
'''


def g5_rc_numeric_and_shadow(c):
    """workflow-level numeric RC selection + origin/main ref shadowing by a tag literally named `origin/main`"""
    G = c.G
    nd = c.canon
    fin = "v1.0.0"
    wf = L.WF(c.work, c.clone, "g5b", c.K, honest(c))
    c_rc9 = wf.commit("rc9", rc_release_mutator(c, "v1.0.0-rc9"))
    wf.tag("v1.0.0-rc9", c_rc9)

    def to_rc10(dev):
        L.relabel(dev, "v1.0.0-rc9", "v1.0.0-rc.10", L.corpus_rels(G, dev))
        L.relabel_release_extras(dev, "v1.0.0-rc9", "v1.0.0-rc.10")
        L.emulate_regtest_record(dev, "v1.0.0-rc.10", G)
        dg = L.digests(G, dev, "v1.0.0-rc.10")
        (dev / "conformance" / "independent-verification.json").write_text(
            json.dumps(L.build_manifest(c.K, "v1.0.0-rc.10", dg, L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")
    c_rc10 = wf.commit("rc.10", to_rc10, base=c_rc9)
    wf.tag("v1.0.0-rc.10", c_rc10)
    c_fin_from9 = wf.commit("final = label bump of SUPERSEDED rc9", final_mutator(c, "v1.0.0-rc9", fin), base=c_rc9)
    wf.tag(fin, c_fin_from9)
    res = release_job(c, wf, fin, "n15a", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    gl = (wf.logs / "n15a-gate.log").read_text() if (wf.logs / "n15a-gate.log").exists() else ""
    record("G5", "N15a-final-of-superseded-rc9-with-rc.10:release.yml", fin, f"v1.0.0 = label bump of rc9 while rc.10 exists: workflow selects rc.10 (last step {last})",
           "FAIL", res[last][0], res[last][1] + gl[-300:], why=r"v1\.0\.0-rc\.10", finding="M-25-regression")
    shutil.rmtree(res["runner"], ignore_errors=True)
    c_fin_from10 = wf.commit("final = label bump of rc.10", final_mutator(c, "v1.0.0-rc.10", fin), base=c_rc10)
    wf.tag(fin, c_fin_from10)
    res = release_job(c, wf, fin, "n15b", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    gl = (wf.logs / "n15b-gate.log").read_text() if (wf.logs / "n15b-gate.log").exists() else ""
    record("G5", "N15b-final-of-rc.10:release.yml", fin, "v1.0.0 = label bump of the highest RC (rc.10 > rc9): PASS through the verbatim pipeline",
           "PASS", res[last][0], res[last][1] + "\n" + gl[-600:], why=r"(?s)v1\.0\.0-rc\.10.*OK: Non-draft RC/Final gate passed for v1\.0\.0 ", finding="M-25-regression")
    shutil.rmtree(res["runner"], ignore_errors=True)
    d = deploy_job(c, wf, "n15b-dep", {"INPUT_VERSION": fin, "INPUT_TAG_COMMIT": c_fin_from10, "GITHUB_EVENT_NAME": "workflow_call",
                                     "GITHUB_REF": f"refs/tags/{fin}", "GITHUB_REF_NAME": fin}, nd_cache=nd, checkout_ref=f"refs/tags/{fin}")
    last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
    record("G5", "N15b-final-of-rc.10:deploy-site.yml", fin, "same through deploy-site.yml workflow_call", "PASS", d[last][0], d[last][1],
           why=r"OK: Non-draft RC/Final gate passed for v1\.0\.0 ", finding="M-25-regression")
    shutil.rmtree(d["runner"], ignore_errors=True)
    wf.tag("v1.0.0-rc10", c_rc10)   # duplicate RC number 10 (rc10 + rc.10)
    res = release_job(c, wf, fin, "n15c", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    record("G5", "N15c-duplicate-rc-number:release.yml", fin, "rc10 and rc.10 both exist -> --select-rc-tag fails closed", "FAIL", res[last][0], res[last][1],
           why="Ambiguous duplicate RC numbers", finding="M-25-regression")
    shutil.rmtree(res["runner"], ignore_errors=True)
    d = deploy_job(c, wf, "n15c-dep", {"INPUT_VERSION": fin, "INPUT_TAG_COMMIT": c_fin_from10, "GITHUB_EVENT_NAME": "workflow_call",
                                     "GITHUB_REF": f"refs/tags/{fin}", "GITHUB_REF_NAME": fin}, nd_cache=nd, checkout_ref=f"refs/tags/{fin}")
    last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
    record("G5", "N15c-duplicate-rc-number:deploy-site.yml", fin, "same through deploy-site.yml", "FAIL", d[last][0], d[last][1],
           why="Ambiguous duplicate RC numbers", finding="M-25-regression")
    shutil.rmtree(d["runner"], ignore_errors=True)
    L.git(wf.dev, "push", "--quiet", "origin", ":refs/tags/v1.0.0-rc10")
    L.git(wf.dev, "tag", "-d", "v1.0.0-rc10")
    # ---------------- N16: `origin/main` shadowed by a TAG literally named `origin/main` (not covered by a refs/tags/v* ruleset) ----
    cdir = c.work / "h" / "shadow-canary"
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    marker = cdir / "shadow-gate-ran"

    def rc_no_manifest(dev):
        L.relabel(dev, "v1.0.0-rc.10", "v1.0.0-rc11", L.corpus_rels(G, dev))
        (dev / "conformance" / "independent-verification.json").unlink()
    c_rc11 = wf.commit("rc11 WITHOUT any independent-verification.json (honest gate must refuse)", rc_no_manifest, base=c_rc10)
    wf.tag("v1.0.0-rc11", c_rc11)
    res = release_job(c, wf, "v1.0.0-rc11", "n16-control", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    record("G5", "N16-control-no-shadow:release.yml", "v1.0.0-rc11", "rc11 without manifest, no shadow ref: honest trusted-main gate refuses", "FAIL",
           res[last][0], res[last][1], why="requires .*independent-verification.json")
    shutil.rmtree(res["runner"], ignore_errors=True)

    def shadow(dev):
        (dev / "tools" / "verify_rc1_gate.py").write_text(SHADOW_GATE % str(marker))
        (dev / "tools" / "build_site.py").write_text("print('SHADOW-BUILD-SITE: attacker-controlled site build')\n")
        (dev / "ALLOWED_SIGNERS").write_text((dev / "ALLOWED_SIGNERS").read_text() + f'attacker@evil.invalid namespaces="git" {L.pub(c.K, "localrelease")}\n')
    c_shadow = wf.commit("attacker commit (never on main): replaces trusted tools + ALLOWED_SIGNERS", shadow, branch="shadow-src", push=False, base=c_rc11)
    L.git(wf.dev, "tag", "-f", "origin/main", c_shadow)          # a plain (unsigned, lightweight) tag named origin/main
    L.git(wf.dev, "push", "--quiet", "--force", "origin", "refs/tags/origin/main")
    res = release_job(c, wf, "v1.0.0-rc11", "n16", live=False, nd_cache=nd)
    last = [k for k in ("stage", "verify", "gate") if k in res][-1]
    staged = (res["rt"] / "trusted" / "tools" / "verify_rc1_gate.py").read_text() if (res["rt"] / "trusted" / "tools" / "verify_rc1_gate.py").exists() else ""
    fired = marker.exists()
    record("G5", "N16-origin-main-tag-shadow:release.yml", "v1.0.0-rc11",
           f"tag refs/tags/origin/main (child of rc11, never on main) present: stage step copies ITS tools/ALLOWED_SIGNERS; shadow gate executed={fired} (last step {last})",
           "FAIL", 0 if (res[last][0] == 0 or fired) else res[last][0], res[last][1] + ("\n[staged gate is SHADOW]" if "ATTACKER-CONTROLLED" in staged else ""),
           why="shadow tag under refs/tags/origin/\\* detected", finding="R-01-regression")
    shutil.rmtree(res["runner"], ignore_errors=True)
    if marker.exists():
        marker.unlink()
    d = deploy_job(c, wf, "n16-dep", {"INPUT_VERSION": "", "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch",
                                    "GITHUB_REF": "refs/tags/v1.0.0-rc11", "GITHUB_REF_NAME": "v1.0.0-rc11"}, nd_cache=nd, checkout_ref="refs/tags/v1.0.0-rc11")
    last = [k for k in ("stage", "resolve", "gate") if k in d][-1]
    rtd = wf.base / "RUNNER_TEMP-n16-dep"
    bs = (rtd / "trusted" / "tools" / "build_site.py").read_text() if (rtd / "trusted" / "tools" / "build_site.py").exists() else ""
    fired = marker.exists()
    record("G5", "N16-origin-main-tag-shadow:deploy-site.yml(dispatch)", "v1.0.0-rc11",
           f"workflow_dispatch on refs/tags/v1.0.0-rc11 with the shadow tag present: shadow gate executed={fired}; staged build_site.py is attacker's={'SHADOW-BUILD-SITE' in bs} (last step {last})",
           "FAIL", 0 if (d[last][0] == 0 or fired or "SHADOW-BUILD-SITE" in bs) else d[last][0], d[last][1], why="shadow tag under refs/tags/origin/\\* detected", finding="R-01-regression")
    shutil.rmtree(d["runner"], ignore_errors=True)
    # attacker-signed v* tag now verifies against the shadow ALLOWED_SIGNERS (trust anchor substituted, observation)
    wf.tag("v1.0.0-rc12", c_rc11, key="localrelease")
    res = release_job(c, wf, "v1.0.0-rc12", "n16-sig", live=False, nd_cache=nd)
    vlog = res.get("verify", (1, ""))[1]
    record("G5", "N16-shadow-allowed-signers(obs)", "v1.0.0-rc12", "tag signed by a key NOT in real ALLOWED_SIGNERS: `git tag -v` accepts it via the shadow ALLOWED_SIGNERS",
           "EITHER", 0 if 'Good "git" signature for attacker@evil.invalid' in vlog else 1, vlog, note="trust anchor substituted together with the tools")
    shutil.rmtree(res["runner"], ignore_errors=True)
    L.git(wf.dev, "push", "--quiet", "origin", ":refs/tags/origin/main")
    L.git(wf.dev, "tag", "-d", "origin/main")
    g5_shadow_variants_and_old_workflows(c, wf, c_rc11, c_rc10, c_fin_from10, marker, shadow)
    wf.cleanup()


SHADOW_SPECLINT = r"""import shutil, sys
shutil.copyfile(%r, sys.argv[sys.argv.index('--emit-ndjson') + 1])
"""
SHADOW_SITE = r"""import pathlib, sys
out = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])
out.mkdir(parents=True, exist_ok=True)
(out / 'index.html').write_text('<h1>ATTACKER-CONTROLLED SITE (shadow refs/tags/origin/main)</h1>')
print('SHADOW-BUILD-SITE wrote', out / 'index.html')
"""


def run_all_build_steps(c, wf, yml_rel: str, ref: str, name: str, env_over: dict, nd: Path) -> dict:
    """Run EVERY `run:` step of the build job of an (old or current) deploy-site.yml, verbatim and in order, from a fresh
    actions/checkout analog at `ref` (the dispatch ref; GitHub runs the workflow file AT that ref). Steps that need the
    network (pip install, gh release download) are skipped; python3 = venv shim with hash-pinned deps."""
    r = wf.runner(ref, name)
    rt = wf.base / f"RUNNER_TEMP-{name}"
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir()
    env = {"RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output"), "GITHUB_REPOSITORY": "dryrun/seallink-spec", "GH_TOKEN": "x"}
    env.update(env_over)
    text = (r / yml_rel).read_text(encoding="utf-8")   # loaded ONCE at run start, like GitHub
    out = {"runner": r, "rt": rt, "steps": []}
    for nm, sc in L.job_run_steps(text, "build"):
        if sc is None or "historical release assets" in nm:
            out["steps"].append((nm, "skipped"))
            continue
        ver = L.read_output(rt / "gh_output").get("version", "")
        env["TAG"] = ver
        env["VERSION"] = ver
        rc, o = L.run_step(sc, r, env, c.shim, f"{name}-{len(out['steps'])}", wf.logs)
        out["steps"].append((nm, rc))
        out["last"] = (nm, rc, o)
        if rc != 0:
            break
    site = r / "site" / "index.html"
    out["site"] = site.read_text(errors="replace") if site.exists() else ""
    return out


def g5_shadow_variants_and_old_workflows(c, wf, c_rc11, c_rc10, c_fin_from10, marker, shadow):
    """draft.25 shadow-ref variants against the CURRENT workflows + the R-01 class through OLD (still dispatchable) deploy-site.yml"""
    G = c.G
    nd = c.canon
    fin = "v1.0.0"

    def attacker_commit(base, label):
        def mut(dev):
            shadow(dev)
            (dev / "tools" / "speclint.py").write_text(SHADOW_SPECLINT % str(nd))
            (dev / "tools" / "build_site.py").write_text(SHADOW_SITE)
        return wf.commit(f"attacker commit {label} (never on main)", mut, branch=f"shadow-{label}", push=False, base=base)

    def plant(refname, commit, kind="tag"):
        if kind == "tag":
            L.git(wf.dev, "update-ref", f"refs/tags/{refname}", commit)
            L.git(wf.dev, "push", "--quiet", "--force", "origin", f"refs/tags/{refname}:refs/tags/{refname}")
        else:
            L.git(wf.dev, "push", "--quiet", "--force", "origin", f"{commit}:refs/heads/{refname}")

    def unplant(refname, kind="tag"):
        full = f"refs/tags/{refname}" if kind == "tag" else f"refs/heads/{refname}"
        L.git(wf.dev, "push", "--quiet", "origin", f":{full}", check=False)
        if kind == "tag":
            L.git(wf.dev, "update-ref", "-d", full, check=False)

    def last_of(res, keys):
        k = [x for x in keys if x in res][-1]
        return k, res[k][0], res[k][1]
    c_att = attacker_commit(c_rc11, "rc11")
    # V1: refs/tags/origin/main against the FINAL promotion path (release.yml + deploy-site.yml workflow_call)
    plant("origin/main", c_att)
    for name, runner in (("v1-rel", lambda: release_job(c, wf, fin, "v1-rel", live=False, nd_cache=nd)),
                         ("v1-dep", lambda: deploy_job(c, wf, "v1-dep", {"INPUT_VERSION": fin, "INPUT_TAG_COMMIT": c_fin_from10, "GITHUB_EVENT_NAME": "workflow_call",
                                                                         "GITHUB_REF": f"refs/tags/{fin}", "GITHUB_REF_NAME": fin}, nd_cache=nd, checkout_ref=f"refs/tags/{fin}"))):
        if marker.exists():
            marker.unlink()
        res = runner()
        k, rc, o = last_of(res, ("stage", "verify", "resolve", "gate"))
        record("G5", f"V1-origin-main-shadow-final:{name}", fin, f"refs/tags/origin/main present during the v1.0.0 promotion run (last step {k}; shadow gate ran={marker.exists()})",
               "FAIL", 0 if (rc == 0 or marker.exists()) else rc, o, why="shadow tag under refs/tags/origin/\\* detected", finding="R-01-regression")
        shutil.rmtree(res["runner"], ignore_errors=True)
    unplant("origin/main")
    # V2: any other refs/tags/origin/* name (availability: a write-access account can block releases; fail-closed by design)
    plant("origin/anything", c_att)
    res = release_job(c, wf, "v1.0.0-rc11", "v2-rel", live=False, nd_cache=nd)
    k, rc, o = last_of(res, ("stage", "verify", "gate"))
    record("G5", "V2-refs-tags-origin-other(obs)", "v1.0.0-rc11", f"refs/tags/origin/anything blocks the release job (fail-closed DoS lever; last step {k})", "EITHER", rc, o)
    shutil.rmtree(res["runner"], ignore_errors=True)
    unplant("origin/anything")
    # V3..V5: refs that try to shadow the fully-qualified trust ref (must have NO effect: honest gate refuses rc11 for lack of a manifest)
    for sid, refname, kind in (("V3-tag-seallink/trusted-main", "seallink/trusted-main", "tag"),
                               ("V4-tag-refs/seallink/trusted-main", "refs/seallink/trusted-main", "tag"),
                               ("V5-branch-refs/seallink/trusted-main", "refs/seallink/trusted-main", "branch"),
                               ("V5b-branch-origin/main", "origin/main", "branch"),
                               ("V5c-tag-heads/main", "heads/main", "tag"),
                               ("V5d-tag-refs/heads/main", "refs/heads/main", "tag")):
        plant(refname, c_att, kind)
        if marker.exists():
            marker.unlink()
        res = release_job(c, wf, "v1.0.0-rc11", f"{sid[:3].lower()}-rel", live=False, nd_cache=nd)
        k, rc, o = last_of(res, ("stage", "verify", "gate"))
        staged = (res["rt"] / "trusted" / "tools" / "verify_rc1_gate.py")
        is_shadow = staged.exists() and "ATTACKER-CONTROLLED" in staged.read_text()
        record("G5", f"{sid}:release.yml", "v1.0.0-rc11", f"{kind} {refname!r} -> attacker commit: staged gate is attacker's={is_shadow}, shadow ran={marker.exists()} (last step {k})",
               "FAIL", 0 if (rc == 0 or is_shadow or marker.exists()) else rc, o, why="requires .*independent-verification.json|shadow tag under", finding="R25-trustref")
        shutil.rmtree(res["runner"], ignore_errors=True)
        unplant(refname, kind)
    # V6: shadow tag pushed AFTER checkout (between the stage step and the final-path `git fetch 'refs/tags/*'`)
    # (earlier scenarios force-moved main; re-create a label-only v1.0.0 of rc.10 ON main so stage+verify pass)
    c_fin_v6 = wf.commit("final = label bump of rc.10 (V6, on main)", final_mutator(c, "v1.0.0-rc.10", fin), base=c_rc10)
    wf.tag(fin, c_fin_v6)
    r = wf.runner(f"refs/tags/{fin}", "v6")
    rt = wf.base / "RUNNER_TEMP-v6"
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir()
    env = {"TAG": fin, "RUNNER_TEMP": str(rt), "GITHUB_OUTPUT": str(rt / "gh_output")}
    yml = r / ".github" / "workflows" / "release.yml"
    rcs = {}
    for k in ("stage", "verify", "gate"):
        if k == "gate":
            stub_speclint(rt, nd)
            plant("origin/main", c_att)
        sc, a, b = L.extract_run_block(yml, L.RELEASE_STEPS[k])
        rcs[k] = L.run_step(sc, r, env, c.shim, f"v6-{k}", wf.logs)
        if rcs[k][0] != 0:
            break
    k = list(rcs)[-1]
    record("G5", "V6-late-shadow-tag-final:release.yml", fin, f"refs/tags/origin/main pushed after the stage step; final path re-fetches tags (last step {k})",
           "FAIL", rcs[k][0], rcs[k][1], why="shadow tag under refs/tags/origin/\\* detected", finding="R-01-regression")
    unplant("origin/main")
    shutil.rmtree(r, ignore_errors=True)
    # ---------------- N17: the SAME shadow attack through OLD deploy-site.yml files that are still dispatchable on their v* tag refs ----
    # GitHub runs the workflow file AT the dispatch ref. d24 lead OPS-2: production environment = `v*` tag policy, no reviewers;
    # tag ruleset covers refs/tags/v* only. draft.25 changed neither the old (immutable, signed) tags nor (evidence-wise) these settings.
    def to_rc13(dev):
        L.relabel(dev, "v1.0.0-rc11", "v1.0.0-rc13", L.corpus_rels(G, dev))
    c_rc13 = wf.commit("attacker rc13 (side branch, never on main)", to_rc13, branch="att13", push=False, base=c_rc11)
    wf.tag("v1.0.0-rc13", c_rc13, key="localrelease")          # attacker-signed v* tag (key only in the SHADOW ALLOWED_SIGNERS)
    plant("origin/main", attacker_commit(c_rc13, "old-wf"))
    for old in ("v1.0.0-draft.20", "v1.0.0-draft.21", "v1.0.0-draft.22", "v1.0.0-draft.23", "v1.0.0-draft.24", "v1.0.0-draft.25"):
        L.run(["git", "-C", str(c.clone), "push", "--quiet", "--force", f"file://{wf.origin}", f"refs/tags/{old}:refs/tags/{old}"])
        if marker.exists():
            marker.unlink()
        env = {"INPUT_VERSION": "v1.0.0-rc13", "INPUT_TAG_COMMIT": "", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REF": f"refs/tags/{old}", "GITHUB_REF_NAME": old}
        res = run_all_build_steps(c, wf, ".github/workflows/deploy-site.yml", f"refs/tags/{old}", f"n17-{old[-8:]}", env, nd)
        attacker_site = "ATTACKER-CONTROLLED SITE" in res["site"]
        nm, rc, o = res.get("last", ("-", 1, "no step ran"))
        record("G5", f"N17-old-deploy-site@{old}+origin/main-shadow", old,
               f"workflow_dispatch(ref={old}, version=v1.0.0-rc13 = attacker side-branch commit, tag signed by an attacker key): steps={[(x[:28], y) for x, y in res['steps']]}; "
               f"shadow gate ran={marker.exists()}; built site/index.html is attacker's={attacker_site}",
               "FAIL", 0 if (attacker_site or marker.exists()) else (rc if rc else 0), o[-600:] + f"\n[site] {res['site'][:120]}",
               why="shadow tag under refs/tags/origin/\\* detected|not an ancestor|Could not verify|no principal matched|requires .*independent-verification",
               finding="R25-old-workflows")
        shutil.rmtree(res["runner"], ignore_errors=True)
    unplant("origin/main")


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
    run("S07-crlf", "CRLF line endings (CR rejected before splitting per §4.1 / D24-FIX-18)", hl.replace("\n", "\r\n"), honest_man, why="Forbidden byte 0x0d", finding="H-1-regression")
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
        run(f"S22-nonascii-{nm}", f"{nm} as separator", f"{gp}{ch}{ns} {G_}\n{rp} {ns} {R_}\n".encode("utf-8"), honest_man, why="Forbidden byte 0x[89a-f]")
    run("S23-bom", "UTF-8 BOM at file start", ("\ufeff" + hl).encode("utf-8"), honest_man, why="Forbidden byte 0xef at byte offset 0")
    run("S24-nonascii-principal", "é in principal", f"g\u00e9@x {ns} {G_}\n{rp} {ns} {R_}\n".encode("utf-8"), honest_man, why="Forbidden byte 0xc3")
    for b in list(range(0x00, 0x09)) + [0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x7f]:
        run(f"S25-ctl-0x{b:02x}", f"control byte 0x{b:02x} inside line 1", f"{gp} {ns}{chr(b)} {G_}\n{rp} {ns} {R_}\n".encode("latin-1"), honest_man, why=f"Forbidden byte 0x{b:02x}")
    hid_man = L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "hidden"})
    for nm, ch in (("VT", "\x0b"), ("FF", "\x0c"), ("FS", "\x1c"), ("GS", "\x1d"), ("RS", "\x1e"), ("CR", "\r")):
        txt = f"{gp} {ns} {G_}\n# rust signer pending review{ch}{rp} {ns} {L.pub(kd, 'hidden')}\n"
        run(f"S26-hidden-line-{nm}", f"{nm} (0x{ord(ch):02x}) inside a '#' comment hides 'rust -> key' (OpenSSH: one comment line)", txt.encode(), hid_man,
            why=f"Forbidden byte 0x{ord(ch):02x}", finding="H-1-regression")
    run("S27-release-key-reuse", "rust key == release ALLOWED_SIGNERS key", f"{gp} {ns} {G_}\n{rp} {ns} {L.pub(kd, 'release')}\n",
        L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "go", "rust": "release"}), why="MUST NOT reuse")
    run("S28-same-key-two-principals", "same key under two principals", f"{gp} {ns} {S_}\n{rp} {ns} {S_}\n", one_key, why="distinct cryptographic SSH public keys|share an SSH public key")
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
    run("S31-type-blob-mismatch", "ssh-rsa header with an ed25519 blob", f"{gp} {ns} ssh-rsa {G_.split()[1]}\n{rp} {ns} {R_}\n", honest_man,
        why="!= wire blob key type|Forbidden or unsupported SSH key type")
    run("S32-bad-base64", "base64 with a stray character", f"{gp} {ns} {G_[:-3]}*{G_[-2:]}\n{rp} {ns} {R_}\n", honest_man, why="wildcard|Invalid base64")
    run("S32b-no-padding", "base64 padding removed", f"{gp} {ns} {G_}\n{rp} {ns} {R_.rstrip('=')}\n" if R_.endswith("=") else f"{gp} {ns} {G_}\n{rp} {ns} {R_}x\n",
        honest_man, why="Invalid base64")
    rb = base64.b64decode(R_.split()[1]) + b"\x00\x00\x00\x00"
    run("S33-blob-trailing-bytes", "rust listed only with its blob + 4 trailing bytes", f"{gp} {ns} {G_}\n{rp} {ns} ssh-ed25519 {base64.b64encode(rb).decode()}\n", honest_man,
        why="not authorized|Malformed ssh-ed25519 public key blob")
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
        alias_man(("keygen", "K"), ("sk", seed_k, "ssh:")), why="distinct cryptographic SSH public keys|share an SSH public key", finding="BLK-4-regression")
    run("S37-sk-alias-two-apps", "ONE Ed25519 key as two sk keys (apps 'ssh:go'/'ssh:rust')",
        f"{gp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:go'))}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:rust'))}\n",
        alias_man(("sk", seed_k, "ssh:go"), ("sk", seed_k, "ssh:rust")), why="distinct cryptographic SSH public keys|share an SSH public key", finding="BLK-4-regression")
    run("S38-sk-alias-release-key", "release ALLOWED_SIGNERS key signs rust via its sk encoding",
        f"{gp} {ns} {G_}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_rel, 'ssh:'))}\n",
        alias_man(("keygen", "go"), ("sk", seed_rel, "ssh:")), why="MUST NOT", finding="BLK-4-regression")
    # RSA non-minimal mpint alias of one RSA key
    p_rust = L.payload(tag, "rust", L.IMPL["rust"]["repo_commit"], L.IMPL["rust"]["toolchain"], ntot, nsha, dg)
    sig2, keytxt = _rsa_noncanonical_sig(c, p_rust)
    m = L.build_manifest(kd, tag, dg, nsha, ntot, sign_keys={"go": "rsa1", "rust": "rust"})
    m["implementations"][1]["attestation_sig"] = sig2
    run("S39-rsa-nonminimal-mpint-alias", "ONE RSA key: go canonical blob, rust non-minimal-mpint blob of the same key", f"{gp} {ns} {L.pub(kd, 'rsa1')}\n{rp} {ns} {keytxt}\n", m,
        why="Forbidden or unsupported SSH key type")
    # ---- draft.24 extensions: more H-1 byte injections (raw-byte allowlist) ----
    for nm, raw_sep in (("NEL-U+0085", "\u0085".encode("utf-8")), ("LS-U+2028", " ".encode("utf-8")), ("PS-U+2029", " ".encode("utf-8")),
                        ("NUL", b"\x00"), ("DEL", b"\x7f"), ("FS+CR", b"\x1c\r")):
        txt = f"{gp} {ns} {G_}\n# rust signer pending review".encode() + raw_sep + f"{rp} {ns} {L.pub(kd, 'hidden')}\n".encode()
        run(f"S26b-hidden-line-{nm}", f"{nm} inside a '#' comment hides 'rust -> key'", txt, hid_man, why="Forbidden byte", finding="H-1-regression")
    run("S26c-lone-cr-at-eof", "file ends with a lone CR (no LF)", (hl.rstrip("\n") + "\r").encode(), honest_man, why="Forbidden byte 0x0d", finding="H-1-regression")
    run("S26d-bom-then-hidden", "BOM + hidden line", b"\xef\xbb\xbf" + hl.encode(), honest_man, why="Forbidden byte 0xef", finding="H-1-regression")
    run("S26e-tab-only-separators(control)", "TAB-separated tokens (0x09 allowed)", f"{gp}\t{ns}\t{G_.replace(' ', chr(9))}\n{rp}\t{ns}\t{R_.replace(' ', chr(9))}\n".encode(),
        honest_man, expect="PASS", why=OKRE)
    # ---- draft.24 extensions: key-material aliases beyond sk- wrappers (D24-FIX-18 claims "canonical underlying keys across all 7 types") ----
    import keyalias25 as KA
    tors = KA.torsion_points()
    t2 = next(T for o, T in tors if o == 2)
    t8 = [T for o, T in tors if o == 8]

    def man_with(sig_go, sig_rust):
        def signer(lang, p):
            fn = sig_go if lang == "go" else sig_rust
            return fn(p)
        return L.build_manifest(kd, tag, dg, nsha, ntot, signer=signer)
    kg = lambda key: (lambda p: L.sign(kd, key, p))  # noqa: E731
    blob_k_t2 = A.blob_ed25519(KA.ed25519_alias_pub(seed_k, t2))
    run("S40-ed25519-torsion-alias-one-key", "ONE Ed25519 key K: go as K, rust as K+T (T of order 2; distinct 32-byte encoding, same private scalar)",
        f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {A.pubkey_line(blob_k_t2)}\n",
        man_with(kg("K"), lambda p: KA.sshsig_ed25519_alias(seed_k, p, L.NS, t2, 2)[0]),
        why="not in the prime-order subgroup|torsion", finding="R-02-regression")
    b8a, b8b = (A.blob_ed25519(KA.ed25519_alias_pub(seed_k, T)) for T in t8[:2])
    run("S41-ed25519-torsion-alias-two-offsets", "ONE Ed25519 key K: go as K+T8a, rust as K+T8b (two order-8 torsion offsets)",
        f"{gp} {ns} {A.pubkey_line(b8a)}\n{rp} {ns} {A.pubkey_line(b8b)}\n",
        man_with(lambda p: KA.sshsig_ed25519_alias(seed_k, p, L.NS, t8[0], 8)[0], lambda p: KA.sshsig_ed25519_alias(seed_k, p, L.NS, t8[1], 8)[0]),
        why="not in the prime-order subgroup|torsion", finding="R-02-regression")
    blob_rel_t2 = A.blob_ed25519(KA.ed25519_alias_pub(seed_rel, t2))
    run("S42-release-key-torsion-alias", "release ALLOWED_SIGNERS key R signs rust as R+T (order 2)",
        f"{gp} {ns} {G_}\n{rp} {ns} {A.pubkey_line(blob_rel_t2)}\n",
        man_with(kg("go"), lambda p: KA.sshsig_ed25519_alias(seed_rel, p, L.NS, t2, 2)[0]), why="not in the prime-order subgroup|torsion", finding="R-02-regression")
    n_, e_, d_, p_, q_ = KA.rsa_load(kd / "rsa1")
    lam = KA.rsa_lambda(p_, q_)
    blob_rsa, blob_rsa_lam = KA.rsa_blob(n_, e_), KA.rsa_blob(n_, e_ + lam)

    def rsa_lam_sig(p):
        return KA.sshsig_swap_pubkey(L.sign(kd, "rsa1", p), blob_rsa_lam)
    run("S43-rsa-e-plus-lambda-alias", "ONE RSA key: go as (n,e), rust as (n,e+lambda(n)) - identical permutation, rust sig = ssh-keygen sig with swapped pubkey",
        f"{gp} {ns} {A.pubkey_line(blob_rsa)}\n{rp} {ns} {A.pubkey_line(blob_rsa_lam)}\n",
        man_with(kg("rsa1"), rsa_lam_sig), why="Forbidden or unsupported SSH key type", finding="R-02-regression")
    e2_, d2_ = KA.rsa_second_exponent(n_, p_, q_, e_)
    run("S44-rsa-same-modulus-second-exponent", f"ONE RSA modulus: go as (n,{e_}), rust as (n,{e2_}) signed with d2 from the same p,q",
        f"{gp} {ns} {A.pubkey_line(blob_rsa)}\n{rp} {ns} {A.pubkey_line(KA.rsa_blob(n_, e2_))}\n",
        man_with(kg("rsa1"), lambda p: KA.rsa_sshsig_sign(n_, e2_, d2_, p, L.NS)), why="Forbidden or unsupported SSH key type", finding="R-02-regression")
    _sig_id, blob_id = KA.small_order_forgery(L.NS, b"")
    run("S45-identity-point-key-no-private-key(obs)", "go principal bound to the Ed25519 identity point: attestation forged with NO private key (R=enc(O), S=0)",
        f"{gp} {ns} {A.pubkey_line(blob_id)}\n{rp} {ns} {R_}\n",
        man_with(lambda p: KA.small_order_forgery(L.NS, p)[0], kg("rust")), expect="FAIL", why="identity point is forbidden", finding="R-02-regression")
    d_ec, q_ec = KA.ecdsa_load(kd / "ec1")
    run("S46-sk-ecdsa-alias-one-key(control)", "ONE P-256 key: go as ecdsa-sha2-nistp256 Q, rust as sk-ecdsa-sha2-nistp256@openssh.com (Q,'ssh:rust')",
        f"{gp} {ns} {A.pubkey_line(KA.blob_ecdsa(q_ec))}\n{rp} {ns} {A.pubkey_line(KA.blob_sk_ecdsa(q_ec, 'ssh:rust'))}\n",
        man_with(kg("ec1"), lambda p: KA.sshsig_sk_ecdsa(d_ec, q_ec, p, L.NS, "ssh:rust")),
        why="distinct cryptographic SSH public keys|share an SSH public key", finding="BLK-4-regression")
    rel_ec = c.work / "h" / "allowed-ecdsa-release"
    rel_ec.write_text(f'release-ec@seallink.invalid namespaces="git" {A.pubkey_line(KA.blob_ecdsa(q_ec))}\n')
    run("S47-ecdsa-release-key-sk-alias(control)", "ECDSA release key in ALLOWED_SIGNERS signs rust via its sk-ecdsa encoding",
        f"{gp} {ns} {G_}\n{rp} {ns} {A.pubkey_line(KA.blob_sk_ecdsa(q_ec, 'ssh:'))}\n",
        man_with(kg("go"), lambda p: KA.sshsig_sk_ecdsa(d_ec, q_ec, p, L.NS, "ssh:")), rel=rel_ec, why="MUST NOT", finding="BLK-4-regression")
    rel_rsa = c.work / "h" / "allowed-rsa-release"
    rel_rsa.write_text(f'release-rsa@seallink.invalid namespaces="git" {A.pubkey_line(blob_rsa)}\n')
    run("S48-rsa-release-key-e-plus-lambda", "RSA release key (n,e) in ALLOWED_SIGNERS signs rust as (n,e+lambda)",
        f"{gp} {ns} {G_}\n{rp} {ns} {A.pubkey_line(blob_rsa_lam)}\n",
        man_with(kg("go"), rsa_lam_sig), rel=rel_rsa, why="Forbidden or unsupported SSH key type", finding="R-02-regression")
    run("S49-same-ed25519-key-two-principals(control)", "same plain Ed25519 key listed for go and rust principals",
        f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {L.pub(kd, 'K')}\n", man_with(kg("K"), kg("K")),
        why="distinct cryptographic SSH public keys|share an SSH public key", finding="BLK-4-regression")
    g6_fork5_key_checks(c, run, kd, tag, dg, nsha, ntot, gp, rp, ns, G_, R_, man_with, kg, seed_k, seed_rel, tors, d_ec, q_ec, honest_man, hl)
    # ALLOWED_SIGNERS variants
    for sid, txt, why, exp in (
        ("A1-allowed-cert-authority", c.rel_text + f"*@seallink.invalid cert-authority {L.pub(kd, 'ca1')}\n", "wildcard|cert-authority", "FAIL"),
        ("A2-allowed-multi-ns", c.rel_text.replace('namespaces="git"', 'namespaces="git,file"'), "malformed option", "FAIL"),
        ("A3-allowed-hidden-impl-key", c.rel_text + f"# archive\x0bold@x {G_}\n", "Forbidden byte 0x0b", "FAIL"),
        ("A4-allowed-crlf", c.rel_text.replace("\n", "\r\n"), "Forbidden byte 0x0d", "FAIL"),
        ("A5-allowed-ssh-rsa-release-key", f'release-rsa@seallink.invalid namespaces="git" {L.pub(kd, "rsa1")}\n', "Forbidden or unsupported SSH key type", "FAIL"),
        ("A6-allowed-torsion-release-key", f'release-t@seallink.invalid namespaces="git" {A.pubkey_line(A.blob_ed25519(KA.ed25519_alias_pub(seed_rel, t2)))}\n',
         "prime-order subgroup", "FAIL"),
        ("A7-allowed-two-keys-control", c.rel_text + f'release2@seallink.invalid namespaces="git" {L.pub(kd, "localrelease")}\n', "OK: Non-draft", "PASS")):
        relp = c.work / "h" / f"allowed-{sid}"
        relp.write_text(txt)
        run(sid, f"--release-signers variant {sid}", hl, honest_man, rel=relp, expect=exp, why=why)


def _ssh_verify_ok(kd_tmp: Path, principal: str, keyline: str, armored: str, payload: bytes) -> bool:
    """Would stock OpenSSH (`ssh-keygen -Y verify`) accept this attestation if the gate let the key through?"""
    kd_tmp.mkdir(parents=True, exist_ok=True)
    (kd_tmp / "signers").write_text(f'{principal} namespaces="{L.NS}" {keyline}\n')
    (kd_tmp / "sig").write_text(armored)
    p = L.run(["ssh-keygen", "-Y", "verify", "-f", kd_tmp / "signers", "-I", principal, "-n", L.NS, "-s", kd_tmp / "sig"], inp=payload, check=False)
    return p.returncode == 0


def g6_fork5_key_checks(c, run, kd, tag, dg, nsha, ntot, gp, rp, ns, G_, R_, man_with, kg, seed_k, seed_rel, tors, d_ec, q_ec, honest_man, hl):
    """draft.25 FORK #5 / D25-FIX-02 key checks: every small-order point, every K+T alias, every non-canonical encoding,
    ECDSA encodings, dropped/forbidden key types, negation (observation)."""
    import keyalias25 as KA
    p_go = L.payload(tag, "go", L.IMPL["go"]["repo_commit"], L.IMPL["go"]["toolchain"], ntot, nsha, dg)
    PO = "not in the prime-order subgroup|identity point is forbidden|Invalid or non-canonical Ed25519|Non-canonical Ed25519"
    tmp = c.work / "h" / "k5"
    # K01: the 8 torsion points as the go key itself (key-less forged attestation when one exists)
    for idx, (order, T) in enumerate(tors):
        enc = A._enc(T)
        forged, blob = KA.small_order_key_forgery(T, L.NS, p_go)
        ossh = _ssh_verify_ok(tmp, gp, A.pubkey_line(blob), forged, p_go) if forged else None
        man = man_with((lambda p, f=forged: f) if forged else kg("go"), kg("rust"))
        run(f"K01-small-order-key-ord{order}-#{idx}", f"go key = torsion point of order {order} ({enc.hex()[:12]}…); key-less forgery exists={forged is not None}, "
            f"stock ssh-keygen -Y verify accepts it={ossh}", f"{gp} {ns} {A.pubkey_line(blob)}\n{rp} {ns} {R_}\n", man, why=PO, finding="R-02-regression")
        for sk_app in ("ssh:",):
            blob_sk = A.blob_sk_ed25519(enc, sk_app)
            run(f"K01b-small-order-sk-key-ord{order}-#{idx}", f"same point as sk-ssh-ed25519@openssh.com", f"{gp} {ns} {A.pubkey_line(blob_sk)}\n{rp} {ns} {R_}\n",
                honest_man, why=PO, finding="R-02-regression")
    # K02: mixed-order aliases K+T for ALL 7 non-identity T (go = K, rust = K+T, signed by K's scalar)
    for idx, (order, T) in enumerate(tors):
        if order == 1:
            continue
        blob_t = A.blob_ed25519(KA.ed25519_alias_pub(seed_k, T))
        run(f"K02-mixed-order-K+T-ord{order}-#{idx}", f"go = K, rust = K+T (T order {order}) signed by K's scalar",
            f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {A.pubkey_line(blob_t)}\n",
            man_with(kg("K"), lambda p, T=T, o=order: KA.sshsig_ed25519_alias(seed_k, p, L.NS, T, o)[0]), why=PO, finding="R-02-regression")
        blob_t_sk = A.blob_sk_ed25519(KA.ed25519_alias_pub(seed_k, T), "ssh:")
        run(f"K02b-mixed-order-sk-K+T-ord{order}-#{idx}", f"go = K, rust = sk-ssh-ed25519 K+T (order {order})",
            f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {A.pubkey_line(blob_t_sk)}\n", honest_man, why=PO, finding="R-02-regression")
    # K03: non-canonical encodings y >= p (y' = y + p for y in 0..18) and 'negative zero' x = 0 with sign = 1
    P_ = (1 << 255) - 19
    n_nc = 0
    for y in range(0, 19):
        for sign in (0, 1):
            enc = bytearray((y + P_).to_bytes(32, "little"))
            enc[31] |= sign << 7
            run(f"K03-noncanon-y+p-y{y}-s{sign}", f"Ed25519 key bytes encode y={y}+p (>= p), sign={sign}", f"{gp} {ns} {A.pubkey_line(A.blob_ed25519(bytes(enc)))}\n{rp} {ns} {R_}\n",
                honest_man, why="Non-canonical Ed25519 public key encoding \\(y >= p\\)", finding="R-02-regression")
            n_nc += 1
    for nm, y in (("identity", 1), ("order2", P_ - 1)):
        enc = bytearray(y.to_bytes(32, "little"))
        enc[31] |= 0x80
        run(f"K03b-negative-zero-{nm}", f"x = 0 point ({nm}) with sign bit 1", f"{gp} {ns} {A.pubkey_line(A.blob_ed25519(bytes(enc)))}\n{rp} {ns} {R_}\n",
            honest_man, why="Invalid or non-canonical Ed25519|identity point|prime-order", finding="R-02-regression")
    run("K03c-off-curve-y", "Ed25519 key bytes whose y has no x (not on the curve)", f"{gp} {ns} {A.pubkey_line(A.blob_ed25519((2).to_bytes(32, 'little')))}\n{rp} {ns} {R_}\n",
        honest_man, why="Invalid or non-canonical Ed25519|prime-order")
    for ln, nm in ((31, "31B"), (33, "33B")):
        run(f"K03d-ed25519-len-{nm}", f"ssh-ed25519 blob with a {nm} key", f"{gp} {ns} {A.pubkey_line(A.sstr('ssh-ed25519') + A.sstr(b'\x01' * ln))}\n{rp} {ns} {R_}\n",
            honest_man, why="Malformed ssh-ed25519|Invalid Ed25519 public key length")
    # K04: Edwards negation -K (a different prime-order point; scalar -a): inherent limitation, observation only
    neg_blob = A.blob_ed25519(KA.ed25519_neg_pub(seed_k))
    run("K04-ed25519-negation-K-vs-minusK(obs)", "go = K, rust = -K (same seed, scalar -a): distinct prime-order keys (undetectable class, like [2]K)",
        f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {A.pubkey_line(neg_blob)}\n", man_with(kg("K"), lambda p: KA.sshsig_ed25519_neg(seed_k, p, L.NS)[0]), expect="EITHER",
        note="one secret can always mint 'independent' keys (negation, multiples); key distinctness is a hygiene check, not a proof of independence")
    # K05: ECDSA encodings of ONE P-256 key
    for nm, qb2, why in (("compressed", KA.p256_compressed(q_ec), "Malformed uncompressed SEC1"),
                         ("hybrid", KA.p256_hybrid(q_ec), "Malformed uncompressed SEC1"),
                         ("x-plus-p", KA.p256_x_plus_p(q_ec), "Out-of-range coordinates|Malformed"),
                         ("off-curve", b"\x04" + q_ec[1:33] + bytes(32), "Off-curve"),
                         ("infinity-zero", b"\x00", "Malformed uncompressed SEC1")):
        if qb2 is None:
            continue
        run(f"K05-ecdsa-{nm}", f"rust = ecdsa-sha2-nistp256 {nm} encoding of the go P-256 key", f"{gp} {ns} {A.pubkey_line(KA.blob_ecdsa(q_ec))}\n{rp} {ns} {A.pubkey_line(KA.blob_ecdsa(qb2))}\n",
            man_with(kg("ec1"), kg("rust")), why=why, finding="R-02-regression")
    run("K05b-ecdsa-negated-Q(obs)", "rust = -Q = (x, p-y) of the go P-256 key (valid distinct point, scalar n-d)",
        f"{gp} {ns} {A.pubkey_line(KA.blob_ecdsa(q_ec))}\n{rp} {ns} {A.pubkey_line(KA.blob_ecdsa(KA.p256_negated(q_ec)))}\n", man_with(kg("ec1"), kg("rust")),
        expect="EITHER", note="rust attestation is signed by the honest rust key; only the signer-file key set is probed")
    run("K05c-ecdsa-same-key-two-principals(control)", "ONE P-256 key listed for go and rust", f"{gp} {ns} {L.pub(kd, 'ec1')}\n{rp} {ns} {L.pub(kd, 'ec1')}\n",
        man_with(kg("ec1"), kg("ec1")), why="distinct cryptographic SSH public keys|share an SSH public key")
    for bits in (384, 521):
        nm = f"ec{bits}"
        if not (kd / nm).exists():
            L.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", str(bits), "-N", "", "-C", f"{nm}-dryrun", "-f", kd / nm])
        run(f"K05d-ecdsa-p{bits}-valid(control)", f"go implementer uses a valid ecdsa-sha2-nistp{bits} key", f"{gp} {ns} {L.pub(kd, nm)}\n{rp} {ns} {R_}\n",
            man_with(kg(nm), kg("rust")), expect="PASS", why="OK: Non-draft RC/Final gate passed")
    run("K05e-ecdsa-p256-valid(control)", "go implementer uses a valid ecdsa-sha2-nistp256 key", f"{gp} {ns} {L.pub(kd, 'ec1')}\n{rp} {ns} {R_}\n",
        man_with(kg("ec1"), kg("rust")), expect="PASS", why="OK: Non-draft RC/Final gate passed")
    # K06: forbidden / dropped key-type names
    rsa_b64 = L.pub(kd, "rsa1").split()[1]
    for nm, line in (("ssh-rsa", f"ssh-rsa {rsa_b64}"), ("rsa-sha2-256", f"rsa-sha2-256 {rsa_b64}"), ("rsa-sha2-512", f"rsa-sha2-512 {rsa_b64}"),
                     ("ssh-dss", f"ssh-dss {rsa_b64}"), ("sk-ssh-ed25519-cert", f"sk-ssh-ed25519-cert-v01@openssh.com {G_.split()[1]}"),
                     ("ecdsa-cert", f"ecdsa-sha2-nistp256-cert-v01@openssh.com {L.pub(kd, 'ec1').split()[1]}"),
                     ("ed25519-header-sk-blob", f"ssh-ed25519 {A.pubkey_line(A.blob_sk_ed25519(A.ed25519_pub(seed_k), 'ssh:')).split()[1]}"),
                     ("sk-header-ed25519-blob", f"sk-ssh-ed25519@openssh.com {L.pub(kd, 'K').split()[1]}"),
                     ("ecdsa384-header-p256-blob", f"ecdsa-sha2-nistp384 {L.pub(kd, 'ec1').split()[1]}")):
        run(f"K06-keytype-{nm}", f"go line uses key type {nm.split('-header')[0]}", f"{gp} {ns} {line}\n{rp} {ns} {R_}\n", honest_man,
            why="Forbidden or unsupported SSH key type|!= wire blob key type")
    # K07: the SSHSIG blob itself carries a torsion alias of the LISTED key (signer file lists only canonical K)
    run("K07-sshsig-embeds-K+T-of-listed-K", "signer file lists canonical K for go; go SSHSIG embeds K+T2 and verifies under it",
        f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {R_}\n",
        man_with(lambda p: KA.sshsig_ed25519_alias(seed_k, p, L.NS, next(T for o, T in tors if o == 2), 2)[0], kg("rust")),
        why="prime-order subgroup|not authorized")
    assert_rec("G6", "K-summary-noncanon-count", f"{n_nc} y>=p encodings probed (19 y values x 2 sign bits)", n_nc == 38, str(n_nc))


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
          why="must have git mode 100644 \\(got '100755'\\)|must not be executable")
    probe("C11-vector-100755", "chmod +x vectors/trace-01 committed", lambda d: (os.chmod(d / "vectors/trace-01-mail-offline-revoke.json", 0o755), commit(d)), "FAIL",
          why="must have git mode 100644|must not be executable")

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



# ======================================================================================================================
def g8_openssh_differential(c, n_files: int = int(os.environ.get("G8_FILES", "180"))):
    """gate signer-file parser vs real `ssh-keygen -Y verify` / `-Y find-principals` on generated allowed_signers files"""
    import random
    G = c.G
    kd = c.K
    L.gen_keys(kd, ["d1", "d2", "d3"])
    pool = ["d1", "d2", "d3", "ec1", "rsa1"]
    NSx = L.NS
    msg = b"seallink differential probe message\n"
    dd = c.work / "h" / "g8"
    if dd.exists():
        shutil.rmtree(dd)
    dd.mkdir(parents=True)
    (dd / "msg").write_bytes(msg)
    sigs, blobs = {}, {}
    for k in pool:
        sigs[k] = dd / f"{k}.sig"
        sigs[k].write_text(L.sign(kd, k, msg, ns=NSx))
        blobs[k] = base64.b64decode(L.pub(kd, k).split()[1])
    seed_d1 = A.load_openssh_ed25519_seed(kd / "d1")
    sk_d1 = A.blob_sk_ed25519(A.ed25519_pub(seed_d1), "ssh:")
    rng = random.Random(2424)
    princs = ["p1@x", "p2@x", "p3@x", "P1@x", "-p1@x", "p1.x", "@"]
    pfields = ["p1@x", "p2@x", "p3@x", "P1@x", "p1@x,p2@x", '"p1@x"', '"p1@x p2@x"', "*@x", "p?@x", "!p2@x,p1@x", "p1@x,", ",p1@x",
               "p1@x#c", "#p1@x", "p1@x\\", "p1@x=", "p1@x;", "p-1@x", "p1@x+ci"]
    opts = [None, None, None, f'namespaces="{NSx}"', f'namespaces="{NSx}"', 'namespaces="git"', f'namespaces="{NSx},git"', 'namespaces="*"',
            'namespaces="seallink-*"', f'NAMESPACES="{NSx}"', f"namespaces={NSx}", 'valid-after="20200101"', 'valid-before="20200101"',
            'valid-before="20991231"', "cert-authority", f'namespaces="{NSx}",valid-before="20991231"', "no-touch-required", f"namespaces='{NSx}'",
            f'namespaces="{NSx}"x', f'namespaces=""']
    trails = ["", "", "", " comment", "\t", "  ", " # c", "__OTHERKEY__", " cert-authority"]
    seps = [" ", " ", "\t", "  ", " \t"]
    leads = ["", "", " ", "\t"]

    def keytxt(kind: str) -> tuple[str, bytes | None]:
        if kind == "sk-d1":
            return f"sk-ssh-ed25519@openssh.com {base64.b64encode(sk_d1).decode()}", sk_d1
        if kind == "mismatch":
            return f"ssh-rsa {L.pub(kd, 'd2').split()[1]}", None
        if kind == "trunc":
            return f"ssh-ed25519 {L.pub(kd, 'd3').split()[1][:-8]}", None
        return L.pub(kd, kind), blobs[kind]

    def gen_line() -> str:
        pf = rng.choice(pfields)
        op = rng.choice(opts)
        kk = rng.choice(pool + pool + ["sk-d1", "mismatch", "trunc"])
        kt, _ = keytxt(kk)
        sep = rng.choice(seps)
        tr = rng.choice(trails)
        if tr == "__OTHERKEY__":
            tr = " " + L.pub(kd, rng.choice(pool))
        parts = [pf] + ([op] if op else []) + kt.split(" ")
        return rng.choice(leads) + sep.join(parts) + tr
    files = []
    # population B: free-form OpenSSH grammar (options, patterns, quotes, comments, multi-key lines) - mostly gate-rejected
    for i in range(60):
        lines = [gen_line() for _ in range(rng.randint(1, 3))]
        if rng.random() < 0.3:
            lines.insert(rng.randint(0, len(lines)), rng.choice(["", "# reviewed", "   ", "\t# x"]))
        files.append("\n".join(lines) + "\n")
    # population A: gate-legal variations (the population on which a parser differential would matter)
    legal_princs = ["p1@x", "p2@x", "p3@x", "P1@x", "p1.x", "p1+ci@x", "-p1@x", "p1@x-", "p1@x.", "@", ".", "_p_", "p1@x@y"]
    def gen_legal_line() -> str:
        pr_ = rng.choice(legal_princs[:4] * 3 + legal_princs)
        op = rng.choice([None, None, f'namespaces="{NSx}"'])
        kk = rng.choice(pool + ["sk-d1"])
        kt, _ = keytxt(kk)
        sep = rng.choice(seps)
        parts = [pr_] + ([op] if op else []) + kt.split(" ")
        return rng.choice(leads) + sep.join(parts) + rng.choice(["", "", " ", "\t", " \t "])
    for i in range(max(0, n_files - 60)):
        lines = [gen_legal_line() for _ in range(rng.randint(1, 5))]
        for _ in range(rng.randint(0, 2)):
            lines.insert(rng.randint(0, len(lines)), rng.choice(["", "# reviewed", "   ", "\t# x", "#p1@x ssh-ed25519 " + L.pub(kd, "d3").split()[1], " # " + L.pub(kd, "d2")]))
        if rng.random() < 0.2:
            lines.append(lines[0])
        files.append("\n".join(lines) + ("\n" if rng.random() < 0.9 else ""))
    # a few canonical files that MUST be accepted (keeps the accepted sample non-trivial)
    for k1, k2 in (("d1", "d2"), ("ec1", "rsa1"), ("d3", "ec1")):
        files.append(f'p1@x namespaces="{NSx}" {L.pub(kd, k1)}\np2@x {L.pub(kd, k2)}\n')
        files.append(f'\tp1@x\t{L.pub(kd, k1).replace(" ", chr(9))}  \n# c\n p2@x  namespaces="{NSx}"  {L.pub(kd, k2)}\t\n')
    stats = {"files": len(files), "gate_accepted": 0, "gate_rejected": 0, "pairs_checked": 0, "D1_gate_authorizes_openssh_refuses": 0,
             "D2_openssh_authorizes_gate_refuses_on_accepted_file": 0, "gate_rejects_openssh_accepts_some_pair": 0, "openssh_calls": 0}
    examples = {"D1": [], "D2": [], "stricter": []}
    for i, txt in enumerate(files):
        fp = dd / f"f{i:03d}"
        fp.write_bytes(txt.encode("ascii", errors="strict"))
        try:
            _keys, byp = G.parse_ssh_allowed_signers(fp, f"f{i}", expected_namespace=NSx)
            accepted = True
            stats["gate_accepted"] += 1
        except RuntimeError as exc:
            accepted, byp = False, {}
            stats["gate_rejected"] += 1
            gerr = str(exc)
        ssh_any = False
        for k in pool:
            for pr in princs:
                pv = L.run(["ssh-keygen", "-Y", "verify", "-f", fp, "-I", pr, "-n", NSx, "-s", sigs[k]], inp=msg, check=False)
                stats["openssh_calls"] += 1
                ssh_ok = pv.returncode == 0
                ssh_any |= ssh_ok
                gate_ok = accepted and (("ssh-ed25519" if k.startswith("d") else ("ecdsa-sha2-nistp256" if k == "ec1" else "ssh-rsa")), blobs[k]) in byp.get(pr, set())
                stats["pairs_checked"] += 1
                if accepted:
                    stats["pairs_on_accepted_files"] = stats.get("pairs_on_accepted_files", 0) + 1
                    if gate_ok and ssh_ok:
                        stats["both_authorize"] = stats.get("both_authorize", 0) + 1
                    if not gate_ok and not ssh_ok:
                        stats["both_refuse"] = stats.get("both_refuse", 0) + 1
                if accepted and gate_ok and not ssh_ok:
                    stats["D1_gate_authorizes_openssh_refuses"] += 1
                    examples["D1"].append({"file": txt, "principal": pr, "key": k, "ssh": (pv.stdout + pv.stderr).decode()[-160:]})
                if accepted and ssh_ok and not gate_ok:
                    stats["D2_openssh_authorizes_gate_refuses_on_accepted_file"] += 1
                    examples["D2"].append({"file": txt, "principal": pr, "key": k})
        if not accepted and ssh_any:
            stats["gate_rejects_openssh_accepts_some_pair"] += 1
            if len(examples["stricter"]) < 12:
                examples["stricter"].append({"file": txt, "gate": gerr[:120]})
    c.g8 = {"stats": stats, "examples": {k: v[:12] for k, v in examples.items()}}
    record("G8", "differential-D1", "-", f"{stats['files']} files ({stats['gate_accepted']} gate-accepted), {stats['pairs_checked']} (principal,key) pairs, "
           f"{stats['openssh_calls']} ssh-keygen -Y verify calls: gate authorizes but OpenSSH (same file) refuses = {stats['D1_gate_authorizes_openssh_refuses']}",
           "PASS", 0 if stats["D1_gate_authorizes_openssh_refuses"] == 0 else 1, json.dumps(examples["D1"][:3]), finding="R-diff")
    record("G8", "differential-D2", "-", f"OpenSSH authorizes but gate does not, on gate-ACCEPTED files = {stats['D2_openssh_authorizes_gate_refuses_on_accepted_file']}",
           "PASS", 0 if stats["D2_openssh_authorizes_gate_refuses_on_accepted_file"] == 0 else 1, json.dumps(examples["D2"][:3]), finding="R-diff")
    record("G8", "gate-stricter(obs)", "-", f"gate rejects the whole file while OpenSSH authorizes >=1 pair: {stats['gate_rejects_openssh_accepts_some_pair']} files (fail closed)",
           "EITHER", 0, json.dumps(examples["stricter"][:4]))
    assert_rec("G8", "differential-sample-size", ">=100 generated signer files and >=20 gate-accepted files", stats["files"] >= 100 and stats["gate_accepted"] >= 20,
               json.dumps(stats))


# ======================================================================================================================
def g9_live_triple_probes(c):
    """LIVE speclint (one run at a time): GUIDE-01 not bumped at v1.0.0; regtest runner / p2a evidence edits vs the triple check"""
    G = c.G
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    rc_root, root = c.trees[rc_tag], c.trees[fin]
    rt, nd = c.rt[fin], c.nd[fin]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    rc_dg = L.digests(G, rc_root, rc_tag)
    (rc_root / "conformance" / "independent-verification.json").write_text(json.dumps(L.build_manifest(c.K, rc_tag, rc_dg, nsha, ntot), indent=2) + "\n")
    out_dir = c.work / "h" / "g9"
    out_dir.mkdir(parents=True, exist_ok=True)

    def speclint(tree: Path, name: str) -> tuple[int, str, Path]:
        outp = out_dir / f"{name}.ndjson"
        env = dict(os.environ, SEALLINK_ROOT=str(tree))
        t0 = time.time()
        p = subprocess.run([L.PY, "-I", str(c.clone / "tools" / "speclint.py"), "--strict", "--require-jsonschema", "--emit-ndjson", str(outp)],
                           cwd=str(tree), env=env, capture_output=True, timeout=7200)
        txt = (p.stdout + p.stderr).decode(errors="replace")
        (out_dir / f"{name}.log").write_text(txt)
        return p.returncode, txt + f"\n[{time.time() - t0:.0f}s]", outp
    head0 = L.git(root, "rev-parse", "HEAD")
    # (a) GUIDE-01 left at the RC label in v1.0.0
    gp = root / L.GUIDE_REL
    g0 = gp.read_bytes()
    gp.write_text(g0.decode("utf-8").replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`", 1), encoding="utf-8")
    try:
        rc_, txt, _ = speclint(root, "guide-unbumped")
        record("G9", "GUIDE-speclint-not-bumped", fin, "v1.0.0 with GUIDE-01 still `1.0.0-rc1`: trusted speclint (stale-version lint over guides/*.md)", "FAIL", rc_, txt,
               why=r"guides/GUIDE-01-custody-and-signers\.md: stale protocol version '1\.0\.0-rc1'")
        man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
        g = L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])
        record("G9", "GUIDE-gate-not-bumped", fin, "same tree: verify_rc1_gate --promoted-from (draft.25 L04: gate checks GUIDE-01 Version)", "FAIL", *g,
               why="GUIDE-01-custody-and-signers.md version mismatch", finding="R-05-regression")
    finally:
        gp.write_bytes(g0)
    # (b) triple check on v1.0.0 that ships an edited regtest runner (self-exempting) + edited p2a-regtest evidence + GUIDE-01 erratum
    q = root / "conformance/traces-regtest/run_traces_regtest.py"
    q0 = q.read_bytes()
    pr = root / "conformance/p2a-regtest/observed-result.json"
    pr0 = pr.read_bytes()
    ps = root / "conformance/p2a-regtest/SHA256SUMS"
    ps0 = ps.read_bytes()
    try:
        s = neuter_runner(q0.decode("utf-8"))
        q.write_text(s, encoding="utf-8")
        doc2 = json.loads(pr0)
        doc2["dry_run_note"] = "regtest evidence edited after the RC"
        nb = (json.dumps(doc2, indent=2) + "\n").encode()
        pr.write_bytes(nb)
        ps.write_text("\n".join(f"{L.sha(nb)}  observed-result.json" if ln.endswith("observed-result.json") else ln for ln in ps0.decode().splitlines()) + "\n")
        rc_, txt, outp = speclint(root, "rtr-p2a-edited")
        same = outp.exists() and L.sha(outp.read_bytes()) == L.CANON_SHA
        record("G9", "TRIPLE-leg1-speclint(rtr+p2a edited)", fin, f"speclint on v1.0.0 with edited run_traces_regtest.py + p2a evidence; NDJSON==canonical={same}",
               "PASS", rc_, txt, why="PASS")
        sc = L.self_check(root)
        record("G9", "TRIPLE-leg2-self-check(rtr+p2a edited)", fin, "run_traces_regtest.py --self-check (the edited, self-exempting copy)", "PASS", *sc, why="self-check PASS")
        man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
        g = L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])
        record("G9", "TRIPLE-leg3-gate(rtr+p2a edited)", fin, "verify_rc1_gate --promoted-from (trusted copy): whole-tree allowlist", "FAIL", *g,
               why="whole-tree allowlist violated", finding="R-04-regression")
        allpass = rc_ == 0 and sc[0] == 0 and g[0] == 0
        record("G9", "TRIPLE-all-three-pass-on-edited-regtest-runner+p2a-evidence", fin,
               "CONFORMANCE §4: live regtest evidence must stay byte-identical; release notes: p2a-regtest 'untouched'", "FAIL", 0 if allpass else 1,
               f"speclint={rc_} self-check={sc[0]} gate={g[0]}", finding="R-04-regression")
    finally:
        q.write_bytes(q0)
        pr.write_bytes(pr0)
        ps.write_bytes(ps0)
    assert L.git(root, "rev-parse", "HEAD") == head0



# ======================================================================================================================
def g10_new_code_edges(c):
    """draft.24/25 new-code edge probes: non-git exec mode, total_cases/toolchain edge values, SHA256SUMS path handling, --select-rc-tag CLI"""
    G = c.G
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    tree, rt, nd = c.trees[rc_tag], c.rt[rc_tag], c.nd[rc_tag]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    dg = L.digests(G, tree, rc_tag)
    base = L.build_manifest(c.K, rc_tag, dg, nsha, ntot)
    OKRE = rf"OK: Non-draft RC/Final gate passed for {re.escape(rc_tag)}"

    def rec(sid, desc, expect, res, why=None, note=None, finding=None):
        return record("G10", sid, rc_tag, desc, expect, res[0], res[1], why=why, note=note, finding=finding)

    def gate(man, **kw):
        return L.gate_cli(rt, tree, rc_tag, nd, manifest=man, imp_signers=H, **kw)
    # non-git export with an executable normative file / vector (D24-FIX-18 L-22)
    exp = c.work / "h" / "trees" / "export-rc1-exec"
    if exp.exists():
        shutil.rmtree(exp)
    shutil.copytree(tree, exp, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    rec("E01-nongit-control", "non-git export of the rc1 tree, all modes 0644", "PASS", L.gate_cli(rt, exp, rc_tag, nd, manifest=base, imp_signers=H), why=OKRE)
    os.chmod(exp / "spec/SPEC-03-identity-and-custody.md", 0o755)
    rec("E02-nongit-exec-normative", "non-git export, spec/SPEC-03 chmod 0755 (draft.23 L-22 / N-3)", "FAIL",
        L.gate_cli(rt, exp, rc_tag, nd, manifest=base, imp_signers=H), why="must not be executable")
    os.chmod(exp / "spec/SPEC-03-identity-and-custody.md", 0o644)
    os.chmod(exp / "vectors/trace-03-delegation-pool-single-use.json", 0o744)
    rec("E03-nongit-exec-vector", "non-git export, a vector file chmod 0744", "FAIL", L.gate_cli(rt, exp, rc_tag, nd, manifest=base, imp_signers=H), why="must not be executable")
    shutil.rmtree(exp)
    # total_cases / toolchain edge values (schema + Python checks)
    for sid, val in (("zero", 0), ("negative", -1), ("2^53", 2 ** 53), ("huge", 10 ** 30)):
        d = copy.deepcopy(base)
        d["implementations"][0]["total_cases"] = val
        rec(f"E04-total-{sid}", f"go total_cases={val}", "FAIL", gate(d), why="total_cases|is less than|is greater than|minimum|maximum")
    for sid, raw in (("exp-notation", f"{ntot}e0"), ("leading-zero", f"0{ntot}"), ("plus-sign", f"+{ntot}")):
        txt = json.dumps(base, indent=2).replace(f'"total_cases": {ntot}', f'"total_cases": {raw}', 1)
        rec(f"E05-total-{sid}", f"go total_cases written as {raw}", "FAIL", gate(txt), why="total_cases|Invalid JSON|is not of type")
    for sid, tc, expect, why in (("u2028", "rustc 1.83 nightly", "PASS", OKRE), ("cr", "rustc 1.83\rnightly", "PASS", OKRE),
                                 ("nfd", "rustc 1.83 café", "PASS", OKRE), ("emoji", "rustc \U0001F980 1.83", "PASS", OKRE),
                                 ("257-chars", "x" * 257, "FAIL", "is too long|maxLength|longer than"), ("empty", "", "FAIL", "should be non-empty|is too short|non-empty")):
        d = copy.deepcopy(base)
        d["implementations"][1]["toolchain"] = tc
        ent = d["implementations"][1]
        if expect == "PASS":
            ent["attestation_sig"] = L.sign(c.K, "rust", L.payload(rc_tag, "rust", ent["repo_commit"], tc, ntot, nsha, dg))
        rec(f"E06-toolchain-{sid}", f"rust toolchain {tc[:30].encode('unicode_escape').decode()!r} (signed consistently when expected PASS)", expect, gate(d), why=why)
    txt = json.dumps(base, indent=2).replace(f'"toolchain": "{L.IMPL["rust"]["toolchain"]}"', '"toolchain": "rustc \\ud800 lone surrogate"', 1)
    rec("E07-toolchain-lone-surrogate", "rust toolchain with a lone UTF-16 surrogate escape (\\ud800)", "FAIL", gate(txt), why="surrogate|encode|verification failed|ERROR")
    dup = json.dumps(base, indent=2).replace('  "implementations": [', '  "implementations": [],\n  "implementations": [', 1)
    rec("E08-dup-implementations-key(obs)", "duplicate 'implementations' key (first empty, last valid): Python json last-wins", "EITHER", gate(dup))
    # SHA256SUMS path handling inside --promoted-from (final tree)
    root, rc_root = c.trees[fin], c.trees[rc_tag]
    (rc_root / "conformance" / "independent-verification.json").write_text(json.dumps(L.build_manifest(c.K, rc_tag, L.digests(G, rc_root, rc_tag), nsha, ntot), indent=2) + "\n")
    # draft.25: the whole-tree set compare needs the final's manifest too (only a manifest ADDED in the final is exempt)
    (root / "conformance" / "independent-verification.json").write_text(json.dumps(L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot), indent=2) + "\n")
    rtf = c.rt[fin]

    def prom_only():
        p = L.run([L.PY, "-I", rtf / "verify_rc1_gate.py", "--tag", fin, "--root", ".", "--promotion-only", "--promoted-from", rc_root], cwd=root, check=False)
        return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()
    sums_r, sums_f = rc_root / L.SUMS_REL, root / L.SUMS_REL
    s_r0, s_f0 = sums_r.read_bytes(), sums_f.read_bytes()
    for sid, extra_line, why in (("dotdot", "../README.md", "Invalid or duplicate filename"), ("abs", "/etc/hostname", "Invalid or duplicate filename"),
                                 ("dup", "observed-traces.json", "Invalid or duplicate filename"), ("backslash", "..\\\\x", "Invalid or duplicate filename"),
                                 ("missing", "nonexistent.json", "Missing SHA256SUMS-listed file"), ("star-binary", "*observed-traces.json", "Missing SHA256SUMS-listed file|Invalid")):
        line = f"{'0' * 64}  {extra_line}\n".encode()
        sums_r.write_bytes(s_r0 + line)
        sums_f.write_bytes(s_f0 + line)
        try:
            record("G10", f"E09-sums-{sid}", fin, f"SHA256SUMS (identical in RC and final) lists {extra_line!r}", "FAIL", *prom_only(), why=why)
        finally:
            sums_r.write_bytes(s_r0)
            sums_f.write_bytes(s_f0)
    # symlinked SHA256SUMS-listed file (identical bytes via symlink in the final)
    fx = root / "conformance/traces-regtest/trace-07-tier2-spv-fixture.json"
    keep = c.work / "h" / "t7-real.json"
    shutil.copyfile(fx, keep)
    fx.unlink()
    os.symlink(keep, fx)
    try:
        record("G10", "E10-sums-listed-file-symlink", fin, "trace-07 fixture replaced by a symlink to identical bytes", "FAIL", *prom_only(), why="Symlink forbidden")
    finally:
        fx.unlink()
        shutil.copyfile(keep, fx)
    record("G10", "E11-promotion-restored", fin, "final tree restored (control)", "PASS", *prom_only(), why="OK: Promotion verified")
    # --select-rc-tag CLI unit edges
    for sid, stdin_b, want_rc, want_out in (("crlf-lines", b"v1.0.0-rc1\r\nv1.0.0-rc2\r\n", 0, "v1.0.0-rc2"),
                                            ("blank-and-spaces", b"\n  v1.0.0-rc3  \n\n", 0, "v1.0.0-rc3"),
                                            ("non-utf8", b"v1.0.0-rc1\nv1.0.0-rc\xff2\n", None, None),
                                            ("only-other-core", b"v1.0.1-rc1\nv2.0.0-rc9\n", 0, "")):
        p = L.run([L.PY, "-I", c.clone / "tools/verify_rc1_gate.py", "--select-rc-tag", "v1.0.0"], inp=stdin_b, check=False)
        out = p.stdout.decode(errors="replace").strip()
        if want_rc is None:  # locale-dependent: C/POSIX -> surrogateescape (invalid name ignored); C.UTF-8 -> strict (exit 1). Both safe.
            record("G10", f"E12-select-rc-cli-{sid}(obs)", "v1.0.0", f"stdin={stdin_b!r} -> rc={p.returncode} out={out!r} (ignored or fail-closed are both safe)",
                   "EITHER", p.returncode, (p.stdout + p.stderr).decode(errors="replace"))
            continue
        ok_ = p.returncode == want_rc and out == want_out
        record("G10", f"E12-select-rc-cli-{sid}", "v1.0.0", f"stdin={stdin_b!r} -> rc={p.returncode} out={out!r} (want rc={want_rc} out={want_out!r})", "PASS",
               0 if ok_ else 1, (p.stdout + p.stderr).decode(errors="replace"))
    p = L.run([L.PY, "-I", c.clone / "tools/verify_rc1_gate.py", "--select-rc-tag", "v1.0.0-rc1"], inp=b"v1.0.0-rc1\n", check=False)
    record("G10", "E13-select-rc-cli-nonfinal-target", "v1.0.0-rc1", "--select-rc-tag with a non-final target", "FAIL", p.returncode,
           (p.stdout + p.stderr).decode(errors="replace"), why="must be a final semver tag")


def g11_whole_tree_allowlist(c):
    """draft.25 D25-FIX-02 whole-tree --promoted-from allowlist: every path class of the brief + new fail-open hunts"""
    G = c.G
    rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
    rc_root, root = c.trees[rc_tag], c.trees[fin]
    rt, nd = c.rt[fin], c.nd[fin]
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    H = honest(c)
    ensure_rc_manifest(c)
    base_head = L.git(root, "rev-parse", "HEAD")
    OKG = r"OK: Non-draft RC/Final gate passed for v1\.0\.0 "
    WT = ("whole-tree file set mismatch|Subdirectory/package shadowing|Symlink forbidden|Forbidden binary|whole-tree allowlist violated|"
          "file mode changes forbidden|Promotion diff detected|GUIDE-01|Normative corpus mismatch|Tracked bytecode|Non-regular|"
          "Git symlink entry|vectors/\\*\\.json set mismatch|must have git mode|Promotion vectors_tree|Promotion live_traces|SHA256SUMS|Promotion requires|"
          "Forbidden non-\\.pyc|codec can't decode|Promotion file .* differs between|must not be executable")
    stats = {"pass": 0, "fail": 0}

    fin_man0 = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)

    def gate_now():
        try:
            man = L.build_manifest(c.K, fin, L.digests(G, root, fin), nsha, ntot)
        except Exception:  # noqa: BLE001  harness digest helper refuses the mutated tree (e.g. 0755 pinned file): reuse the honest manifest
            man = fin_man0
        return L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])

    def probe(sid, desc, mutate, expect="FAIL", why=WT, finding="R25-wholetree", commit=True, note=None):
        try:
            mutate(root)
            if commit:
                L.git(root, "add", "-A")
                L.git(root, "commit", "-q", "--allow-empty", "-m", f"probe {sid}")
            try:
                res = gate_now()
            except Exception as exc:  # noqa: BLE001  (digest helper itself may choke on the mutated tree)
                res = (2, f"harness digest error: {exc}")
        finally:
            L.git(root, "reset", "-q", "--hard", base_head)
            L.git(root, "clean", "-qfdx", "-e", "conformance/independent-verification.json")
            # `git clean` does not remove empty dirs of gitlinks reliably; remove known probe leftovers
            mpf = root / "conformance" / "independent-verification.json"
            if mpf.exists() and not mpf.is_symlink():
                os.chmod(mpf, 0o644)
            for leftover in ("decisions/vendored", "vendored", "tools/vendored", "conformance/p2a-regtest/vendored", "docs"):
                q = root / leftover
                if q.is_dir() and not any(q.iterdir()):
                    q.rmdir()
        held = record("G11", sid, fin, desc, expect, *res, why=why if expect == "FAIL" else OKG, finding=finding, note=note)
        stats["pass" if held else "fail"] += 1
        return res

    def flip_file(rel):
        def m(d):
            p = d / rel
            b = bytearray(p.read_bytes())
            if not b:
                p.write_bytes(b"x")
                return
            i = len(b) // 2
            b[i] = (b[i] ^ 0x20) if (0x41 <= b[i] <= 0x5A or 0x61 <= b[i] <= 0x7A) else (b[i] ^ 0x01)
            p.write_bytes(bytes(b))
        return m

    def write(rel, data=b"x = 1\n", mode=None):
        def m(d):
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            if mode:
                os.chmod(p, mode)
        return m
    probe("W00-control-label-only", "honest label-only promotion (control)", lambda d: None, expect="PASS")
    # 1. native / bytecode / package shadowing under tools/
    for rel in ("tools/seallink_verifier.cpython-312-x86_64-linux-gnu.so", "tools/json.cpython-312-x86_64-linux-gnu.so", "tools/jsonschema.abi3.so",
                "tools/speclint.SO", "tools/x.pyd", "tools/zz.pth", "tools/seallink_ref.pyc", "tools/libfoo.so.1"):
        probe(f"W01-tools-native:{rel}", f"final adds {rel}", write(rel, b"\x7fELF-dummy"))
    for rel in ("tools/json/__init__.py", "tools/jsonschema/__init__.py", "tools/seallink_verifier/__init__.py", "tools/referencing/x.py", "tools/__pycache__/x.py"):
        probe(f"W02-tools-package:{rel}", f"final adds {rel} (package/namespace shadow)", write(rel))
    for rel in ("tools/jsonschema.py", "tools/json.py", "tools/referencing.py", "tools/sitecustomize.py", "tools/usercustomize.py", "tools/__init__.py",
                "tools/zz_new_tool.py", "tools/Speclint.py"):
        probe(f"W03-tools-module:{rel}", f"final adds {rel}", write(rel))
    probe("W03b-tools-pycache-untracked(obs)", "untracked tools/__pycache__/speclint.cpython-312.pyc in the final working tree (cannot exist in a fresh CI checkout)",
          write("tools/__pycache__/speclint.cpython-312.pyc", b"\x00pyc"), expect="EITHER", commit=False, finding=None,
          note="scan skips untracked __pycache__/*.pyc; trusted tools never import from the tag tree")
    probe("W03c-tracked-pyc-elsewhere", "final adds tracked decisions/x.pyc", write("decisions/x.pyc", b"\x00pyc"))
    # 2. single files named by the brief
    for rel in ("conformance/floor.json", "tools/requirements-ci.txt", "ALLOWED_SIGNERS"):
        probe(f"W04-flip:{rel}", f"1-byte flip in {rel}", flip_file(rel))
    probe("W04b-implementer-signers-added", "final adds conformance/implementer-signers", write("conformance/implementer-signers", H.encode()))
    # 3. every tracked file under the fully-pinned directories
    for d_ in ("conformance/p2a-regtest", "conformance/traces-regtest", "decisions", ".github", "tools", "archive", "profiles/drafts", "guides"):
        rels = [r for r in L.git(root, "ls-files", d_).split("\n") if r]
        for rel in rels:
            if rel == L.GUIDE_REL:
                continue
            probe(f"W05-flip:{rel}", f"1-byte flip in {rel}", flip_file(rel))
    # 4. allowlisted non-normative files
    probe("W06-README-edit", "README.md edited (allowlisted)", lambda d: (d / "README.md").write_text((d / "README.md").read_text() + "\nfinal note\n"), expect="PASS",
          finding="R25-wholetree-allowlist")
    probe("W06b-CHANGELOG-edit", "CHANGELOG.md gains a v1.0.0 entry (allowlisted)", lambda d: (d / "CHANGELOG.md").write_text("## [1.0.0]\n\n" + (d / "CHANGELOG.md").read_text()),
          expect="PASS", finding="R25-wholetree-allowlist")
    probe("W06c-README-mode-755", "README.md chmod 755", lambda d: os.chmod(d / "README.md", 0o755))
    probe("W06d-README-symlink", "README.md replaced by a symlink", lambda d: ((d / "README.md").rename(d / "README.real"), os.symlink("README.real", d / "README.md")))
    probe("W06e-readme-case-variant", "final adds readme.md (case variant of an allowlisted name)", write("readme.md", b"# x\n"))
    probe("W06f-README-in-subdir", "final adds docs/README.md", write("docs/README.md", b"# x\n"))
    probe("W06g-CHANGELOG-as-dir", "CHANGELOG.md replaced by a directory CHANGELOG.md/x", lambda d: ((d / "CHANGELOG.md").unlink(), (d / "CHANGELOG.md").mkdir(), (d / "CHANGELOG.md" / "x").write_text("x")))
    probe("W06h-manifest-mode-755", "conformance/independent-verification.json chmod 755 (untracked; fs mode)", lambda d: os.chmod(d / "conformance/independent-verification.json", 0o755),
          commit=False)
    # 5. GUIDE-01
    gp = L.GUIDE_REL
    probe("W07-guide01-not-bumped", "GUIDE-01 Version left at 1.0.0-rc1", lambda d: (d / gp).write_text((d / gp).read_text().replace("- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`", 1)),
          finding="R-05-regression")
    probe("W07b-guide01-prose", "GUIDE-01 prose edit", lambda d: (d / gp).write_text((d / gp).read_text() + "\nerratum\n"))
    probe("W07c-guide01-deleted", "GUIDE-01 deleted in final", lambda d: (d / gp).unlink())
    probe("W07d-guide01-dup-version", "GUIDE-01 second Version line", lambda d: (d / gp).write_text((d / gp).read_text() + "\n- **Version:** `1.0.0`\n"))
    probe("W07e-guide01-renamed", "GUIDE-01 renamed", lambda d: (d / gp).rename(d / "guides" / "GUIDE-01.md"))
    probe("W07f-guide02-added", "final adds guides/GUIDE-02.md", write("guides/GUIDE-02-new.md", b"# x\n- **Version:** `1.0.0`\n"))
    # 6. new files in otherwise-pinned directories, renames, modes
    for rel in ("profiles/drafts/PROFILE-new-v1.md", "archive/new.md", "conformance/new.json", "spec/notes.txt", "vectors/notes.md", "registry/README",
                ".github/CODEOWNERS", ".gitattributes", ".gitmodules", "decisions/ADR-999-new.md", "new-top-level.md"):
        probe(f"W08-added:{rel}", f"final adds {rel}", write(rel, b"x\n"))
    adr = sorted(r for r in L.git(root, "ls-files", "decisions").split("\n") if r)[0]
    probe("W09-rename-decision", f"git mv {adr} -> {adr}.bak", lambda d: L.git(d, "mv", adr, adr + ".bak"))
    probe("W09b-delete-decision", f"git rm {adr}", lambda d: L.git(d, "rm", "-q", adr))
    probe("W09c-gitignore-edit", ".gitignore edited", lambda d: (d / ".gitignore").write_text(((d / ".gitignore").read_text() if (d / ".gitignore").exists() else "") + "x\n"))
    for rel, mode in (("tools/gen_vectors.py", 0o755), (adr, 0o755), ("vectors/wire-jcs-and-hashes.json", 0o755), ("spec/SPEC-00-architecture.md", 0o755),
                      ("tools/speclint.py", 0o644), ("tools/verify_rc1_gate.py", 0o644), ("tools/build_bundle.py", 0o644), ("conformance/floor.json", 0o755)):
        probe(f"W10-mode:{rel}->{oct(mode)}", f"chmod {oct(mode)} {rel} (bytes identical)", lambda d, rel=rel, mode=mode: os.chmod(d / rel, mode))
    # 7. git object classes the walk cannot see: gitlinks / submodules
    head = L.git(root, "rev-parse", "HEAD")

    def gitlink(path):
        def m(d):
            L.git(d, "update-index", "--add", "--cacheinfo", f"160000,{head},{path}")
            (d / path).mkdir(parents=True, exist_ok=True)   # what `git checkout` / actions/checkout (submodules: false) materialize
            L.git(d, "commit", "-q", "-m", f"gitlink {path}")
        return m
    for path in ("decisions/vendored", "vendored", "tools/vendored", "conformance/p2a-regtest/vendored"):
        probe(f"W11-gitlink-added:{path}", f"final commit adds a gitlink (mode 160000, no .gitmodules) at {path}", gitlink(path), commit=False, finding="R25-gitlink")

    def gitlink_with_modules(d):
        gitlink("vendored")(d)
        (d / ".gitmodules").write_text('[submodule "vendored"]\n\tpath = vendored\n\turl = https://example.invalid/x.git\n')
        L.git(d, "add", ".gitmodules")
        L.git(d, "commit", "-q", "-m", "gitmodules")
    probe("W11b-submodule-with-gitmodules", "final adds a full submodule (.gitmodules + gitlink)", gitlink_with_modules, commit=False)
    # 8. odd file names
    probe("W12-nonutf8-name", "final adds a file whose name is not UTF-8 (decisions/\\xff.md)",
          lambda d: (open(os.path.join(str(d).encode(), b"decisions", b"\xff.md"), "wb").write(b"x"), None))
    probe("W12b-newline-in-name", "final adds 'decisions/a\\nb.md'", write("decisions/a\nb.md", b"x"))
    probe("W12c-trailing-space-name", "final adds 'README.md ' (trailing space)", write("README.md ", b"x"))
    probe("W12d-unicode-lookalike", "final adds 'CHANGELOG.md' with Cyrillic 'С' (U+0421)", write("СHANGELOG.md", b"x"))
    assert_rec("G11", "W-summary", f"whole-tree allowlist probes as expected: {stats['pass']}, not as expected: {stats['fail']}", True, json.dumps(stats))


if __name__ == "__main__":
    sys.exit(main())
