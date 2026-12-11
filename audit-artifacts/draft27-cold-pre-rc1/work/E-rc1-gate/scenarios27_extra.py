"""Extra scenarios: follow-ups on the non-injective §4.1 normalization (placeholder-literal $ref) and
JSON-escape label hiding, including a NO-INJECTION end-to-end release.yml run and a consumer-impact
demonstration with the hash-pinned jsonschema/referencing stack."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import rc1_gate_dryrun27 as D
from rc1_gate_dryrun27 import DEV, FINAL, RC, WT_BUILD, git, rd, wr
from rc1_gate_sweep27 import RX, m_replace, scn
from scenarios27_wf import origin_default, origin_set, prep, tagobj, wf

CV = "conformance/schemas/chainview.schema.json"
PH_BASE = "https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"
ANCH = "CONFORMANCE.md:70 (label-only promotion) + CONFORMANCE.md:86-91 (§4.1 normalization)"


def poison_name_update(wt: Path) -> None:
    """In the final's chainview.schema.json, rewrite the 3 release-tagged $refs of
    #/$defs/ChainViewNameUpdate/{confirmed_height,block_hash,block_time} (never evaluated by speclint,
    see results/ref_coverage_final.json) to the literal <RELEASE_TAG> placeholder."""
    p = wt / CV
    t = rd(p)
    start = t.index('"ChainViewNameUpdate": {')
    end = t.index('"ChainViewMempoolUpdate"', start) if '"ChainViewMempoolUpdate"' in t[start:] else len(t)
    seg = t[start:end]
    real = f'"https://seallink.org/releases/{FINAL}/schemas/common.schema.json'
    n = 0
    for prop in ('"confirmed_height": { "$ref": ', '"block_hash": { "$ref": ', '"block_time": {\n          "$ref": '):
        i = seg.index(prop) + len(prop)
        assert seg[i:].startswith(real), seg[i:i + 80]
        seg = seg[:i] + '"' + PH_BASE + seg[i + len(real):]
        n += 1
    assert n == 3
    wr(p, t[:start] + seg + t[end:])


def _poisoned(c) -> str:
    return c.variant("norm-fin-placeholder-unexercised", c.st["final"], FINAL, poison_name_update)


@scn("N-final-placeholder-unexercised-refs", "normalize", "FAIL", RX["unnorm"] + "|" + RX["promo"], ANCH,
     note="placeholder written into the 3 ChainViewNameUpdate $refs that trusted speclint never evaluates")
def _(c):
    return c.g_final(_poisoned(c))


@scn("N-final-placeholder-consumer-impact", "normalize", "EITHER", "", ANCH,
     note="demonstration: same ChainViewNameUpdate instance validates under rc1 schema, raises under the promoted v1.0.0 schema")
def _(c):
    rc_tree = Path(D.RUN / "impact-rc")
    fin_tree = Path(D.RUN / "impact-fin")
    out: dict[str, Any] = {}
    for label, commit, tree in (("rc1", c.st["rc1"], rc_tree), ("final-poisoned", _poisoned(c), fin_tree)):
        if tree.exists():
            git(DEV, "worktree", "remove", "--force", str(tree))
        git(DEV, "worktree", "add", "-q", "--detach", str(tree), commit)
        code = r'''
import json, sys
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
root = Path(sys.argv[1])
res = []
for sp in sorted((root/"schemas").glob("*.schema.json")) + sorted((root/"conformance/schemas").glob("*.schema.json")):
    d = json.loads(sp.read_text()); res.append((d["$id"], Resource.from_contents(d, default_specification=DRAFT202012)))
reg = Registry().with_resources(res)
cv = json.loads((root/"conformance/schemas/chainview.schema.json").read_text())
sub = {"$ref": cv["$id"] + "#/$defs/ChainViewNameUpdate"}
inst = json.loads(Path(sys.argv[2]).read_text())  # real name_history entry from vectors/trace-01 (valid under rc1)
try:
    errs = [e.message for e in Draft202012Validator(sub, registry=reg).iter_errors(inst)]
    print(json.dumps({"exception": None, "errors": errs[:3]}))
except Exception as exc:
    print(json.dumps({"exception": type(exc).__name__ + ": " + str(exc)[:200]}))
'''
        inst_p = D.DRY / "tmp" / "nameupdate_instance.json"
        if not inst_p.exists():
            raise RuntimeError("run the instance extraction first (see FINDINGS reproduction)")
        p = subprocess.run([str(D.PY["312"]), "-I", "-c", code, str(tree), str(inst_p)], capture_output=True, env=D.base_env())
        out[label] = (p.stdout.decode().strip() or p.stderr.decode().strip()[-400:])
        git(DEV, "worktree", "remove", "--force", str(tree))
    return {"rc": 0, "out": json.dumps(out)}


@scn("W-E2E-NO-INJECTION-final-with-placeholder-refs", "workflow-e2e", "FAIL", RX["unnorm"] + "|" + RX["promo"] + "|Unresolvable|speclint",
     ANCH + " + release.yml:104-160", note="full release.yml rc1_gate emulation, live trusted-main speclint NDJSON, no shortcuts")
def _(c):
    prep(c)
    poisoned = _poisoned(c)
    t = tagobj(c, FINAL, poisoned)
    origin_set(c, poisoned, {RC: c.st["tag_rc1"], FINAL: t})
    try:
        rec = D.emulate("release.yml", "rc1_gate", FINAL, label="e2e-final-placeholder")
        lint = D.emulate_lint_post_gate(Path(rec["ws"]), "lint-final-placeholder") if rec["ok"] else None
    finally:
        origin_default(c)
    (D.LOGS / "e2e_release_final_placeholder.json").write_text(json.dumps({"release": rec, "lint": lint}, indent=1))
    failing = [s for s in rec["steps"] if s.get("rc") not in (None, 0)]
    if failing:
        s = failing[-1]
        return {"rc": 1, "out": (s.get("stdout", "") + "\n" + s.get("stderr", ""))[-2000:] + f"\n[failing step L{s['line']}]"}
    msg = [ln for s in rec["steps"] for ln in (s.get("stdout") or "").splitlines() if ln.startswith(("OK:", "PASS"))]
    lint_ok = lint["ok"] if lint else None
    return {"rc": 0 if (lint_ok is None or lint_ok) else 1,
            "out": " | ".join(msg[-3:]) + f" | post-gate lint steps ok={lint_ok}"}


@scn("N-rc-ref-unicode-escaped-label-v2", "normalize", "FAIL", RX["unnorm"], "CONFORMANCE.md:86-91 (every $ref prefix; fail closed on un-normalized label)",
     note="'v1.' JSON-escaped as \\u0076\\u0031\\u002e so neither 'releases/v' nor the bare label appears textually")
def _(c):
    esc = '"https://seallink.org/releases/\\u0076\\u0031\\u002e0.0-rc1/schemas/'
    k = c.variant("norm-rc-uesc2", c.st["rc1"], RC, m_replace(CV, f'"https://seallink.org/releases/{RC}/schemas/', esc, 1), lenient=True)
    return c.g_rc(k)


@scn("N-final-after-rc-with-unicode-escaped-label", "normalize", "EITHER", "", "CONFORMANCE.md:70,86-91",
     note="if such an RC is accepted, the escaped rc1 $ref must survive byte-identically into the final; gate result recorded")
def _(c):
    esc = '"https://seallink.org/releases/\\u0076\\u0031\\u002e0.0-rc1/schemas/'
    rcv = c.variant("norm-rc-uesc2", c.st["rc1"], RC, m_replace(CV, f'"https://seallink.org/releases/{RC}/schemas/', esc, 1), lenient=True)

    def mut(wt: Path) -> None:
        git(wt, "checkout", rcv, "--", CV)
        t = rd(wt / CV)
        t = t.replace(f"https://seallink.org/releases/{RC}/", f"https://seallink.org/releases/{FINAL}/")
        wr(wt / CV, t)
    k = c.variant("norm-fin-after-uesc2", c.st["final"], FINAL, mut, lenient=True)
    return c.g_final(k, rc_commit=rcv)
