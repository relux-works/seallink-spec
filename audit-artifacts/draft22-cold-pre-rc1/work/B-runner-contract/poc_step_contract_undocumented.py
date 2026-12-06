#!/usr/bin/env python3
"""PoC B (LOW): step-array runner contracts (multi_step_journal, session_lifecycle, restart_recovery,
sibling_rows_replay, commit_edge.extra_commits) are documented only by the closed schema's member lists; RUNNERS §4.6
names the step kinds but most step members — including post-condition assertions that decide the top-level verdict
("top-level verdict is ADMIT iff all sub-steps and post-conditions pass", RUNNERS §4) — have no prose semantics and no
schema `description`.
For each step $def: members used by vectors (inputs.steps[] / pre_restart_steps[] / post_restart_steps[] /
extra_commits[]), members never mentioned (backticked) anywhere in RUNNERS.md or SPEC-*/PROFILE-* prose, and members
with a schema description. Also lists per-kind argument sets for multi_step_journal step kinds that have no
corresponding runner (`manifest`, `record_closure`, `replay_restart`).
CONFIRMED iff some vector-used, verdict-relevant (`expect_*`) step member is named nowhere in prose.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

STEP_LOC = {"MultiStepJournalStep": ("multi_step_journal", ["steps"]),
            "SessionLifecycleStep": ("session_lifecycle", ["steps"]),
            "SiblingRowStep": ("sibling_rows_replay", ["steps"]),
            "RestartStep": ("restart_recovery", ["pre_restart_steps", "post_restart_steps"]),
            "ExtraCommitSpec": ("commit_edge", ["extra_commits"])}


def main():
    try:
        rc = B.load(B.RC_SCHEMA)
        sec = B.load(B.SEC)["cases"]
        prose = "\n".join(open(p, encoding="utf-8").read() for p in
                          ["vectors/RUNNERS.md"] + sorted(glob.glob("spec/SPEC-0*.md")) + sorted(glob.glob("profiles/PROFILE-*-v1.md")))
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    named = set()
    for span in re.findall(r"`([^`\n]+)`", prose):  # every identifier inside any inline-code span
        named.update(re.findall(r"[a-z_][a-z0-9_]*", span))
    bad_expect = []
    for d, (runner, keys) in STEP_LOC.items():
        props = rc["$defs"][d]["properties"]
        used = collections.Counter()
        for c in sec:
            if c["runner"] != runner:
                continue
            for k in keys:
                for st in c["inputs"].get(k) or []:
                    if isinstance(st, dict):
                        used.update(st.keys())
        unnamed = sorted(k for k in used if k not in named)
        desc = sum(1 for v in props.values() if isinstance(v, dict) and v.get("description"))
        print("== %-22s props=%-3d with-description=%-3d used=%-3d used-but-never-named-in-prose=%d %s"
              % (d, len(props), desc, len(used), len(unnamed), [(k, used[k]) for k in unnamed]))
        bad_expect += [(d, k, used[k]) for k in unnamed if k.startswith("expect")]
    kinds = collections.defaultdict(collections.Counter)
    for c in sec:
        if c["runner"] == "multi_step_journal":
            for st in c["inputs"]["steps"]:
                kinds[st["kind"]].update(k for k in st if k not in ("kind", "label", "want_verdict", "want_refusal"))
    runners = set(B.parse_s4())
    for k in sorted(kinds):
        if k not in runners:
            print("   multi_step_journal kind=%-15s (no runner of that name) uses %s" % (k, dict(kinds[k]) or "{}"))
    if bad_expect:
        print("RESULT: CONFIRMED %d verdict-relevant step assertion members are used by vectors but named nowhere in prose: %s"
              % (len(bad_expect), bad_expect))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
