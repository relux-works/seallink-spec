"""
ID(s): S6-H01 (root cause shared with L-09 ordering questions; see report)
Class: I (CI configuration) - conditional on repository settings not visible to this audit
Severity: MEDIUM (HIGH if no tag ruleset restricts `v*` creation to release-key holders and the
          `production` environment has no required reviewers / ref restriction excluding `v*`)

Claim:
  Release (.github/workflows/release.yml) is triggered by `push: tags: ["v*"]`. For push events
  GitHub Actions reads the workflow definition from the pushed ref's commit (GITHUB_SHA = tagged
  commit). Every protection that CONFORMANCE.md:68/:70 and the deploy-site.yml header promise
  (refs/seallink/trusted-main pinning, `git tag -v` against ALLOWED_SIGNERS, main-ancestry,
  verify_rc1_gate) is a `run:` step INSIDE that tag-resident file, and the secret-bearing chain
  publish (contents: write) -> deploy_site (`uses: ./.github/workflows/deploy-site.yml`, a LOCAL
  reusable workflow resolved from the same tag commit, `secrets: inherit`) -> deploy
  (environment: production, CLOUDFLARE_API_TOKEN) is defined by tag-resident files only.
  deploy-site.yml is additionally `workflow_dispatch`-able from any ref. Consequently anyone who
  can push a `v*` tag (repository write access) on a commit whose release.yml simply omits those
  steps reaches publish/deploy; the "unverified tags never mutate /releases/<tag>/" property is
  advisory to the tag author unless enforced by GitHub-side settings (tag rulesets, environment
  protection), which are outside the repository and unknown here.

Spec anchors: CONFORMANCE.md:68 (trusted-main pinning "before verifying any tag or running
  tag-resident Python"), CONFORMANCE.md:70 (promotion invoked automatically by both workflows)
Code anchors: .github/workflows/release.yml:3-6 (trigger), :24-60 (pinning/signature/ancestry as
  run steps), :350-358 (publish, contents: write), :429-439 (deploy_site local `uses`, secrets: inherit);
  .github/workflows/deploy-site.yml:15-31 (workflow_call + workflow_dispatch), :244-264 (deploy secrets)

Method: a small YAML-subset parser (no third-party deps) loads the workflows; the analyser marks a
  secret/write-bearing job as "anchored" only if some ancestor is defined outside the triggering
  ref (workflow_run trigger, or a reusable workflow pinned as owner/repo/...@<40-hex sha>|refs/heads/main).
  It then removes all signature/gate steps (what an attacker's tag commit would contain) and
  re-analyses: the publish/deploy chain is unchanged.
Paired control: two synthetic workflows using the anchored patterns are classified "anchored".

Proposed minimal fix: move release/deploy authority out of tag-resident YAML: trigger the gated
  pipeline via `workflow_run` (default-branch definition) or call a reusable workflow pinned to a
  main commit SHA; restrict `v*` tag creation with a ruleset; give `production` required reviewers
  and a ref policy; drop `workflow_dispatch` from deploy-site.yml or restrict it to main.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "S6-H01"


# ----------------------------- minimal YAML subset -----------------------------
def _strip_comment(s: str) -> str:
    out, q = [], None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(v: str):
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def parse_yaml(text: str):
    lines = text.splitlines()
    pos = 0

    def indent(s: str) -> int:
        return len(s) - len(s.lstrip(" "))

    def skip():
        nonlocal pos
        while pos < len(lines) and (not lines[pos].strip() or lines[pos].lstrip().startswith("#")):
            pos += 1

    def block_scalar(min_ind: int) -> str:
        nonlocal pos
        buf = []
        while pos < len(lines) and (not lines[pos].strip() or indent(lines[pos]) >= min_ind):
            buf.append(lines[pos][min_ind:] if lines[pos].strip() else "")
            pos += 1
        return "\n".join(buf).rstrip("\n") + "\n"

    def value_after_key(rest: str, ind: int):
        nonlocal pos
        rest = _strip_comment(rest).strip()
        if rest in ("|", ">", "|-", ">-"):
            pos += 1
            skip()
            return block_scalar(indent(lines[pos]) if pos < len(lines) else ind + 2)
        if rest:
            pos += 1
            return _scalar(rest)
        pos += 1
        skip()
        if pos < len(lines) and indent(lines[pos]) > ind:
            return node(indent(lines[pos]))
        if pos < len(lines) and indent(lines[pos]) == ind and lines[pos].lstrip().startswith("- "):
            return node(ind)
        return None

    def node(ind: int):
        nonlocal pos
        skip()
        if pos >= len(lines):
            return None
        if lines[pos].lstrip().startswith("- ") or lines[pos].strip() == "-":
            seq = []
            while True:
                skip()
                if pos >= len(lines) or indent(lines[pos]) != ind or not lines[pos].lstrip().startswith("-"):
                    return seq
                item = lines[pos].lstrip()[1:].lstrip()
                item_ind = ind + (len(lines[pos].lstrip()) - len(item))
                if re.match(r"^[A-Za-z0-9_.\-\"']+\s*:(\s|$)", item):
                    lines[pos] = " " * item_ind + item
                    seq.append(node(item_ind))
                else:
                    seq.append(_scalar(_strip_comment(item)))
                    pos += 1
        mapping = {}
        while True:
            skip()
            if pos >= len(lines) or indent(lines[pos]) != ind or lines[pos].lstrip().startswith("- "):
                return mapping
            m = re.match(r"^\s*([^:]+?)\s*:(.*)$", lines[pos])
            if not m:
                pos += 1
                continue
            key = _scalar(m.group(1))
            mapping[key] = value_after_key(m.group(2), ind)

    return node(0)


def load(path: Path) -> dict:
    return parse_yaml(path.read_text(encoding="utf-8"))


# ----------------------------- analysis -----------------------------
SHA_PIN = re.compile(r"^[\w.-]+/[\w.-]+/\.github/workflows/[\w.-]+\.ya?ml@([0-9a-f]{40}|refs/heads/main)$")


def runs(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in (job.get("steps") or []) if isinstance(s, dict))


def analyse(wf: dict, called: dict | None = None) -> dict:
    on = wf.get("on") or wf.get(True) or {}
    jobs = wf.get("jobs") or {}
    anchored_trigger = isinstance(on, dict) and "workflow_run" in on
    tag_push = isinstance(on, dict) and isinstance(on.get("push"), dict) and bool(on["push"].get("tags"))
    sig_jobs = {j for j, b in jobs.items() if isinstance(b, dict) and re.search(r"\btag -v\b", runs(b))}
    out = {"tag_push": tag_push, "anchored_trigger": anchored_trigger, "sig_check_jobs": sorted(sig_jobs), "sensitive": {}}
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        perms = job.get("permissions") or {}
        uses = str(job.get("uses", ""))
        write = isinstance(perms, dict) and "write" in [str(v) for v in perms.values()]
        secrets = job.get("secrets") == "inherit" or "secrets." in runs(job) or "secrets." in str(job.get("steps"))
        if not (write or secrets or uses):
            continue
        anchored = anchored_trigger or bool(SHA_PIN.match(uses))
        out["sensitive"][name] = {"write": write, "secrets": secrets, "uses": uses,
                                  "local_reusable": uses.startswith("./"), "anchored_outside_triggering_ref": anchored}
    if called is not None:
        cjobs = called.get("jobs") or {}
        out["called_secret_jobs"] = sorted(j for j, b in cjobs.items() if isinstance(b, dict) and "secrets." in str(b.get("steps")))
        out["called_env"] = {j: b.get("environment") for j, b in cjobs.items() if isinstance(b, dict) and b.get("environment")}
        con = called.get("on") or called.get(True) or {}
        out["called_dispatchable"] = isinstance(con, dict) and "workflow_dispatch" in con
    return out


def strip_gate(text: str) -> str:
    """What an attacker's tag commit would carry: rc1_gate keeps only checkout (no pinning/signature/gate)."""
    keep, drop = [], False
    for ln in text.splitlines():
        if re.match(r"^      - name: (Stage trusted|Verify release tag signature|Emit canonical Python NDJSON)", ln):
            drop = True
            continue
        if drop and re.match(r"^      - name: ", ln):
            drop = False
        if drop and re.match(r"^  [a-z_]+:\s*$", ln):
            drop = False
        if not drop:
            keep.append(ln)
    return "\n".join(keep) + "\n"


def main() -> int:
    rel_txt = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    dep = load(ROOT / ".github/workflows/deploy-site.yml")
    rel = parse_yaml(rel_txt)
    a = analyse(rel, called=dep)
    print(f"[defect] release.yml trigger push:tags={a['tag_push']} workflow_run={a['anchored_trigger']}; jobs with `git tag -v`: {a['sig_check_jobs']}")
    for j, info in a["sensitive"].items():
        print(f"         sensitive job {j}: {info}")
    print(f"         deploy-site.yml secret jobs={a['called_secret_jobs']} environments={a['called_env']} workflow_dispatch={a['called_dispatchable']}")
    sens = a["sensitive"]
    defect_struct = (a["tag_push"] and not a["anchored_trigger"] and a["sig_check_jobs"] == ["rc1_gate"]
                     and sens.get("publish", {}).get("write") and not sens["publish"]["anchored_outside_triggering_ref"]
                     and sens.get("deploy_site", {}).get("local_reusable") and sens["deploy_site"]["secrets"]
                     and not sens["deploy_site"]["anchored_outside_triggering_ref"]
                     and a["called_secret_jobs"] == ["deploy"] and a["called_dispatchable"]
                     and "environment" not in (rel["jobs"]["publish"] or {}))

    attacker = parse_yaml(strip_gate(rel_txt))
    b = analyse(attacker, called=dep)
    still = (b["sig_check_jobs"] == [] and "publish" in b["sensitive"] and "deploy_site" in b["sensitive"]
             and b["sensitive"]["deploy_site"]["secrets"] and b["tag_push"])
    print(f"[defect] attacker tag commit (gate steps removed): jobs with `git tag -v`={b['sig_check_jobs']}; "
          f"publish/deploy_site still present and unanchored: {still}")

    safe_a = parse_yaml("on:\n  workflow_run:\n    workflows: [Release]\n    types: [completed]\njobs:\n  deploy:\n    permissions:\n      contents: write\n    steps:\n      - run: echo ${{ secrets.TOKEN }}\n")
    safe_b = parse_yaml("on:\n  push:\n    tags:\n      - \"v*\"\njobs:\n  deploy:\n    uses: relux-works/seallink-spec/.github/workflows/deploy-site.yml@" + "a" * 40 + "\n    secrets: inherit\n")
    ca, cb = analyse(safe_a), analyse(safe_b)
    control = (ca["sensitive"]["deploy"]["anchored_outside_triggering_ref"] is True
               and cb["sensitive"]["deploy"]["anchored_outside_triggering_ref"] is True)
    print(f"[control] workflow_run-triggered and SHA-pinned reusable workflow recognised as anchored: {control}")
    if defect_struct and still and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
