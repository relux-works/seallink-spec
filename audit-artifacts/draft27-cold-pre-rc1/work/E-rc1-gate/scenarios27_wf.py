"""Workflow-level scenarios: release.yml `rc1_gate` / deploy-site.yml `build` emulated verbatim
(run: blocks extracted from the checked-out tag) against a LOCAL bare origin whose refs are set per
scenario. Trusted-main speclint NDJSON is injected (precomputed, byte-identical to the live E2E run)
to keep the sweep tractable; the E2E phase runs the same jobs without injection."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import e_lib as E
import rc1_gate_dryrun27 as D
from rc1_gate_dryrun27 import AttSpec, DEV, DRY, FINAL, KEYS, ORIGIN, RC, SRC_TAG, WT_BUILD, git, rd, wr
from rc1_gate_sweep27 import RX, scn

ANCH_WF = "CONFORMANCE.md:68,70 + release.yml:24-160 / deploy-site.yml:49-202"
RC2 = "v1.0.0-rc2"
RC9 = "v1.0.0-rc9"
RC10 = "v1.0.0-rc.10"


def _cache(c, key: str, make) -> str:
    if key in c.cache:
        return c.cache[key]
    obj = make()
    git(DEV, "update-ref", f"refs/scen/{key}", obj)
    c.cache[key] = obj
    c.__dict__["origin_dirty"] = True
    return obj


def tagobj(c, name: str, commit: str, key: str = "release") -> str:
    k = f"tagobj-{name}-{key}-{commit[:12]}".replace("/", "_")

    def make() -> str:
        prev = git(DEV, "rev-parse", "-q", "--verify", f"refs/tags/{name}", check=False)
        git(DEV, "-c", "gpg.format=ssh", "-c", f"user.signingKey={KEYS / key}", "tag", "-s", "-f", "-m",
            f"SealLink {name} (synthetic slice-E dry-run)", name, commit)
        obj = git(DEV, "rev-parse", f"refs/tags/{name}")
        if prev:
            git(DEV, "update-ref", f"refs/tags/{name}", prev)
        else:
            git(DEV, "update-ref", "-d", f"refs/tags/{name}")
        return obj
    return _cache(c, k, make)


def prep(c) -> dict[str, str]:
    if "wfp" in c.__dict__:
        return c.__dict__["wfp"]
    st = c.st
    P: dict[str, str] = {}
    nd = c.nd
    P["rc9"] = _cache(c, "wf-rc9", lambda: D.make_release_commit(st["base"], SRC_TAG, RC9, nd=nd, flip_maturity=True,
                                                                refresh_traces=True))

    def fix(wt: Path) -> None:
        p = wt / "spec/SPEC-03-identity-and-custody.md"
        wr(p, rd(p) + "\n<!-- rc.10 editorial fix (synthetic) -->\n")
    P["rc10"] = _cache(c, "wf-rc10", lambda: D.make_release_commit(P["rc9"], RC9, RC10, nd=nd, flip_maturity=False,
                                                                  refresh_traces=True, extra=fix))
    P["final10"] = _cache(c, "wf-final10", lambda: D.make_release_commit(P["rc10"], RC10, FINAL, nd=nd,
                                                                        flip_maturity=False, refresh_traces=False))

    def mk_final9() -> str:
        D.checkout_clean(WT_BUILD, P["rc10"])
        git(WT_BUILD, "checkout", P["rc9"], "--", ".")
        D.relabel(WT_BUILD, RC9, FINAL)
        for f in ("README.md", "CHANGELOG.md"):
            wr(WT_BUILD / f, f"<!-- synthetic slice-E dry-run marker: {FINAL} from rc9 -->\n" + rd(WT_BUILD / f))
        D.build_manifest(WT_BUILD, FINAL, nd)
        return D.commit_all(WT_BUILD, "synthetic v1.0.0 promoted from rc9 content (on top of rc.10)")
    P["final9"] = _cache(c, "wf-final9", mk_final9)

    def mk_side() -> str:
        tree = git(DEV, "rev-parse", f"{st['rc1']}^{{tree}}")
        return git(DEV, "commit-tree", tree, "-p", st["base"], "-m", "rc1 content on a side branch (not on main)")
    P["rc1_side"] = _cache(c, "wf-rc1-side", mk_side)

    def mk_noimp() -> str:
        D.checkout_clean(WT_BUILD, st["final"])
        (WT_BUILD / "conformance/implementer-signers").unlink()
        return D.commit_all(WT_BUILD, "main without conformance/implementer-signers")
    P["main_noimp"] = _cache(c, "wf-main-noimp", mk_noimp)

    evil_allowed = f'evil@test.invalid namespaces="git" {D.pub("evil")}\n'
    evil_imp = D.signers_text([f'evil-go@test.invalid namespaces="{E.NAMESPACE}" {D.pub("evil")}',
                               f'evil-rust@test.invalid namespaces="{E.NAMESPACE}" {D.pub("go2")}'])

    def mk_evil_main() -> str:
        D.checkout_clean(WT_BUILD, st["final"])
        wr(WT_BUILD / "ALLOWED_SIGNERS", evil_allowed)
        wr(WT_BUILD / "conformance/implementer-signers", evil_imp)
        return D.commit_all(WT_BUILD, "ATTACKER: trust-root replacement (shadow target)")
    P["evil_main"] = _cache(c, "wf-evil-main", mk_evil_main)

    def mk_evil_rc2() -> str:
        D.checkout_clean(WT_BUILD, st["rc1"])
        D.relabel(WT_BUILD, RC, RC2)
        wr(WT_BUILD / "ALLOWED_SIGNERS", evil_allowed)
        wr(WT_BUILD / "conformance/implementer-signers", evil_imp)
        D.refresh_observed_traces(WT_BUILD, RC2)
        D.build_manifest(WT_BUILD, RC2, nd, [AttSpec("go", "evil-go@test.invalid", "evil"),
                                             AttSpec("rust", "evil-rust@test.invalid", "go2")])
        return D.commit_all(WT_BUILD, "ATTACKER: single-party rc2 attested by attacker-held keys")
    P["evil_rc2"] = _cache(c, "wf-evil-rc2", mk_evil_rc2)

    P["t_rc1"] = st["tag_rc1"]
    P["t_final"] = st["tag_final"]
    P["t_rc.1"] = tagobj(c, "v1.0.0-rc.1", st["rc1"])
    P["t_rc1_evil"] = tagobj(c, RC, st["rc1"], "evil")
    P["t_rc1_go"] = tagobj(c, RC, st["rc1"], "go")
    P["t_final_evil"] = tagobj(c, FINAL, st["final"], "evil")
    P["t_embedded_rc2_on_rc1"] = tagobj(c, RC2, st["rc1"])
    P["t_rc1_side"] = tagobj(c, RC, P["rc1_side"])
    P["t_rc9"] = tagobj(c, RC9, P["rc9"])
    P["t_rc10"] = tagobj(c, RC10, P["rc10"])
    P["t_final10"] = tagobj(c, FINAL, P["final10"])
    P["t_final9"] = tagobj(c, FINAL, P["final9"])
    P["t_evil_rc2"] = tagobj(c, RC2, P["evil_rc2"], "evil")
    git(DEV, "push", "-q", "-f", str(ORIGIN), "refs/scen/*:refs/keep/scen/*")
    c.__dict__["origin_dirty"] = False
    c.__dict__["wfp"] = P
    return P


def origin_set(c, main: str, tags: dict[str, str]) -> None:
    if c.__dict__.get("origin_dirty"):
        git(DEV, "push", "-q", "-f", str(ORIGIN), "refs/scen/*:refs/keep/scen/*")
        c.__dict__["origin_dirty"] = False
    for r in git(ORIGIN, "for-each-ref", "--format=%(refname)", "refs/tags").split():
        git(ORIGIN, "update-ref", "-d", r)
    git(ORIGIN, "update-ref", "refs/heads/main", main)
    for name, obj in tags.items():
        git(ORIGIN, "update-ref", f"refs/tags/{name}", obj)


def origin_default(c) -> None:
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"]})


def wf(c, label: str, wfname: str, job: str, tag: str, **kw) -> dict[str, Any]:
    rec = D.emulate(wfname, job, tag, label=f"sweep-{label}", inject_nd=kw.pop("inject_nd", c.nd), **kw)
    failing = [s for s in rec["steps"] if s.get("rc") not in (None, 0)]
    out = ""
    if failing:
        s = failing[-1]
        out = (s.get("stdout", "") + "\n" + s.get("stderr", "")).strip()[-2500:] + f"\n[failing step L{s['line']}: {s['name'][:70]}] " + \
            ([ln for ln in s.get("stderr", "").splitlines() if ln.strip()] or [""])[-1][:400]
    else:
        lasts = [((st.get("stdout") or "").strip().splitlines() or [""])[-1] for st in rec["steps"] if st.get("stdout")]
        out = "\n".join(lasts)[-1500:]
    shutil.rmtree(DRY / "wf" / f"sweep-{label}", ignore_errors=True)
    return {"rc": 0 if rec["ok"] else 1, "out": out,
            "steps": [(s["name"][:50], s.get("rc"), s.get("secs")) for s in rec["steps"]]}


def deploy_ctx(tag: str, commit: str) -> dict[str, str]:
    return {"inputs.version": tag, "inputs.tag_commit": commit}


# ------------------------------------------------------------------------------------------------
@scn("W-release-rc1-injected", "workflow", "PASS", "", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "rel-rc1", "release.yml", "rc1_gate", RC)


@scn("W-release-final-injected", "workflow", "PASS", "", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "rel-final", "release.yml", "rc1_gate", FINAL)


@scn("W-deploy-rc1-workflow_call", "workflow", "PASS", "", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "dep-rc1", "deploy-site.yml", "build", RC, event="workflow_call", ctx_extra=deploy_ctx(RC, c.st["rc1"]))


@scn("W-deploy-final-workflow_call", "workflow", "PASS", "", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "dep-final", "deploy-site.yml", "build", FINAL, event="workflow_call", ctx_extra=deploy_ctx(FINAL, c.st["final"]))


@scn("W-deploy-dispatch-latest-tag", "workflow", "PASS", "", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "dep-dispatch", "deploy-site.yml", "build", FINAL, event="workflow_dispatch",
              ctx_extra={"inputs.version": "", "inputs.tag_commit": ""}, ws_checkout="refs/remotes/origin/main",
              env_extra={"GITHUB_REF": "refs/heads/main", "GITHUB_REF_NAME": "main"})


@scn("W-deploy-tag-commit-toctou", "workflow", "FAIL", r"TOCTOU", ANCH_WF)
def _(c):
    prep(c)
    origin_default(c)
    return wf(c, "dep-toctou", "deploy-site.yml", "build", FINAL, event="workflow_call", ctx_extra=deploy_ctx(FINAL, c.st["rc1"]))


for _lab, _wfname, _job, _tag, _shadow in (
        ("release-rc1", "release.yml", "rc1_gate", RC, "origin/main"),
        ("release-final", "release.yml", "rc1_gate", FINAL, "origin/main"),
        ("deploy-final", "deploy-site.yml", "build", FINAL, "origin/main"),
        ("release-rc1-nested", "release.yml", "rc1_gate", RC, "origin/x/y")):
    def _mk(lab=_lab, wfname=_wfname, job=_job, tag=_tag, shadow=_shadow):
        @scn(f"W-shadow-tag-{shadow.replace('/', '_')}-{lab}", "workflow", "FAIL", RX["shadow"], ANCH_WF + " shadow-tag rejection")
        def _(c):
            P = prep(c)
            origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], shadow: P["evil_main"]})
            kw: dict[str, Any] = {}
            if wfname == "deploy-site.yml":
                kw = {"event": "workflow_call", "ctx_extra": deploy_ctx(tag, c.st["final"] if tag == FINAL else c.st["rc1"])}
            r = wf(c, f"shadow-{lab}", wfname, job, tag, **kw)
            origin_default(c)
            return r
    _mk()


@scn("W-shadow-check-stripped-legit-rc1", "workflow", "PASS", "", ANCH_WF + " (defense in depth: full refname trust root)",
     note="diagnostic: shadow guard removed from the emulated script; trusted-main must still resolve to refs/heads/main")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], "origin/main": P["evil_main"]})
    r = wf(c, "noshadow-legit", "release.yml", "rc1_gate", RC, strip_shadow=True)
    origin_default(c)
    return r


@scn("W-shadow-check-stripped-attacker-rc2", "workflow", "FAIL", RX["tagv"], ANCH_WF + " (defense in depth)",
     note="diagnostic: attacker tag origin/main -> attacker ALLOWED_SIGNERS + implementer-signers; attacker-signed rc2")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], "origin/main": P["evil_main"],
                                  RC2: P["t_evil_rc2"]})
    r = wf(c, "noshadow-attack", "release.yml", "rc1_gate", RC2, strip_shadow=True)
    origin_default(c)
    return r


@scn("W-shortname-origin-main-would-be-hijacked", "workflow", "EITHER", "", ANCH_WF + " (why NEVER short origin/main)",
     note="diagnostic: in a checkout with refs/tags/origin/main, short 'origin/main' resolves to the attacker tag")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], "origin/main": P["evil_main"]})
    ws = DRY / "wf" / "shortname-demo"
    shutil.rmtree(ws, ignore_errors=True)
    D.sh(["git", "clone", "-q", "--no-checkout", str(ORIGIN), str(ws)])
    git(ws, "fetch", "-q", "origin", "+refs/tags/*:refs/tags/*")
    p = D.sh(["git", "rev-parse", "origin/main"], ws, check=False)
    resolved = p.stdout.decode().strip()
    full = git(ws, "rev-parse", "refs/remotes/origin/main")
    shutil.rmtree(ws, ignore_errors=True)
    origin_default(c)
    hijacked = resolved == P["evil_main"]
    return {"rc": 0, "out": f"short 'origin/main' -> {resolved} ({'ATTACKER tag' if hijacked else 'branch'}); "
                            f"refs/remotes/origin/main -> {full}; git stderr: {p.stderr.decode().strip()[:200]}"}


@scn("W-tag-named-refs-seallink-trusted-main-legit", "workflow", "PASS", "", ANCH_WF,
     note="diagnostic: refs/tags/refs/seallink/trusted-main is NOT caught by the origin/* guard; exact full ref must win")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], "refs/seallink/trusted-main": P["evil_main"]})
    r = wf(c, "tmname-legit", "release.yml", "rc1_gate", RC)
    origin_default(c)
    return r


@scn("W-tag-named-refs-seallink-trusted-main-attacker-rc2", "workflow", "FAIL", RX["tagv"], ANCH_WF)
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"], "refs/seallink/trusted-main": P["evil_main"],
                                  RC2: P["t_evil_rc2"]})
    r = wf(c, "tmname-attack", "release.yml", "rc1_gate", RC2)
    origin_default(c)
    return r


@scn("W-dup-rc-numbers-release-final", "workflow", "FAIL", RX["duprc"], ANCH_WF + " duplicate RC numbers fail closed")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], "v1.0.0-rc.1": P["t_rc.1"], FINAL: c.st["tag_final"]})
    r = wf(c, "duprc-rel", "release.yml", "rc1_gate", FINAL)
    origin_default(c)
    return r


@scn("W-dup-rc-numbers-deploy-final", "workflow", "FAIL", RX["duprc"], ANCH_WF + " duplicate RC numbers fail closed")
def _(c):
    P = prep(c)
    origin_set(c, c.st["final"], {RC: c.st["tag_rc1"], "v1.0.0-rc.1": P["t_rc.1"], FINAL: c.st["tag_final"]})
    r = wf(c, "duprc-dep", "deploy-site.yml", "build", FINAL, event="workflow_call", ctx_extra=deploy_ctx(FINAL, c.st["final"]))
    origin_default(c)
    return r


@scn("W-rc9-and-rc.10-final-promoted-from-rc.10", "workflow", "PASS", "", ANCH_WF + " numeric RC selection rc.10 > rc9")
def _(c):
    P = prep(c)
    origin_set(c, P["final10"], {RC9: P["t_rc9"], RC10: P["t_rc10"], FINAL: P["t_final10"]})
    r = wf(c, "rc10-pass", "release.yml", "rc1_gate", FINAL)
    origin_default(c)
    return r


@scn("W-rc9-and-rc.10-final-built-from-rc9-content", "workflow", "FAIL", RX["promo"], ANCH_WF + " numeric RC selection rc.10 > rc9",
     note="a lexicographic selector would pick rc9 and PASS; numeric selection picks rc.10 and must reject")
def _(c):
    P = prep(c)
    origin_set(c, P["final9"], {RC9: P["t_rc9"], RC10: P["t_rc10"], FINAL: P["t_final9"]})
    r = wf(c, "rc9-fail", "release.yml", "rc1_gate", FINAL)
    origin_default(c)
    return r


def _final_with(c, label: str, main: str, tags: dict[str, str], expect_tag: str = FINAL) -> dict[str, Any]:
    origin_set(c, main, tags)
    r = wf(c, label, "release.yml", "rc1_gate", expect_tag)
    origin_default(c)
    return r


@scn("W-final-without-any-rc-tag", "workflow", "FAIL", r"requires a prior SSH-signed", ANCH_WF)
def _(c):
    prep(c)
    return _final_with(c, "norc", c.st["final"], {FINAL: c.st["tag_final"]})


@scn("W-final-rc-tag-lightweight", "workflow", "FAIL", RX["tagv"], ANCH_WF + " RC tag must be SSH-signed")
def _(c):
    prep(c)
    return _final_with(c, "rclight", c.st["final"], {RC: c.st["rc1"], FINAL: c.st["tag_final"]})


@scn("W-final-rc-tag-signed-by-unknown-key", "workflow", "FAIL", RX["tagv"], ANCH_WF)
def _(c):
    P = prep(c)
    return _final_with(c, "rcevil", c.st["final"], {RC: P["t_rc1_evil"], FINAL: c.st["tag_final"]})


@scn("W-final-rc-tag-signed-by-implementer-key", "workflow", "FAIL", RX["tagv"], ANCH_WF)
def _(c):
    P = prep(c)
    return _final_with(c, "rcgo", c.st["final"], {RC: P["t_rc1_go"], FINAL: c.st["tag_final"]})


@scn("W-final-tag-signed-by-unknown-key", "workflow", "FAIL", RX["tagv"], ANCH_WF)
def _(c):
    P = prep(c)
    return _final_with(c, "finevil", c.st["final"], {RC: c.st["tag_rc1"], FINAL: P["t_final_evil"]})


@scn("W-rc-tag-signed-by-unknown-key", "workflow", "FAIL", RX["tagv"], ANCH_WF)
def _(c):
    P = prep(c)
    return _final_with(c, "rconly-evil", c.st["final"], {RC: P["t_rc1_evil"]}, expect_tag=RC)


@scn("W-final-rc-commit-not-on-main", "workflow", "FAIL", RX["anc"], ANCH_WF)
def _(c):
    P = prep(c)
    return _final_with(c, "rcside", c.st["final"], {RC: P["t_rc1_side"], FINAL: c.st["tag_final"]})


@scn("W-final-commit-not-on-main", "workflow", "FAIL", RX["anc"], ANCH_WF)
def _(c):
    prep(c)
    return _final_with(c, "finside", c.st["rc1"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"]})


@scn("W-rc-tag-name-replay", "workflow", "FAIL", RX["replay"], ANCH_WF + " embedded tag name")
def _(c):
    P = prep(c)
    return _final_with(c, "replay-rc", c.st["final"], {RC: P["t_embedded_rc2_on_rc1"]}, expect_tag=RC)


@scn("W-final-rc-tag-name-replay", "workflow", "FAIL", RX["replay"], ANCH_WF + " embedded tag name")
def _(c):
    P = prep(c)
    return _final_with(c, "replay-final", c.st["final"], {RC: P["t_embedded_rc2_on_rc1"], FINAL: c.st["tag_final"]})


@scn("W-final-higher-rc2-unsigned", "workflow", "FAIL", RX["tagv"], ANCH_WF + " (fail-closed DoS)")
def _(c):
    prep(c)
    return _final_with(c, "rc2light", c.st["final"], {RC: c.st["tag_rc1"], RC2: c.st["rc1"], FINAL: c.st["tag_final"]})


@scn("W-main-missing-implementer-signers", "workflow", "FAIL", r"implementer-signers|does not exist|fatal", ANCH_WF + " trust root")
def _(c):
    P = prep(c)
    return _final_with(c, "noimp", P["main_noimp"], {RC: c.st["tag_rc1"], FINAL: c.st["tag_final"]}, expect_tag=RC)


import scenarios27_extra  # noqa: E402,F401
