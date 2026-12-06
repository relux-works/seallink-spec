#!/usr/bin/env python3
"""Adapted (read-only copy) from draft.21 slice A defaults_tip_age_scan.py: find runner-dispatched cases whose expected outcome depends on the per-entrypoint
`risk_class` default (RUNNERS.md §2 / §2.0 vs SPEC-02 §4 lines 183-187).

tip_age = max(now - tip_header_time, now - tip_first_sight)   (SPEC-02:183)
Class 1 limit 3600 s, Class 2 limit 5400 s.  A case is "default-sensitive" when
3600 < tip_age <= 5400 and no explicit `risk_class` input is given: Class 1 => CHAIN_TIP_STALE,
Class 2 => passes the freshness check.  For each such case we print the runner, the RUNNERS default
class, the expected outcome and whether the expectation is consistent with that default.
Run from repo root with the venv python.
"""
import json

ACTION_CLASS = {a["action"]: a["risk_class"] for a in json.load(open("registry/actions.json"))["actions"]}


def default_class(runner, inputs):
    if "risk_class" in inputs:
        return inputs["risk_class"], "explicit"
    if runner in ("invocation", "bearer_session"):
        act = None
        if runner == "invocation":
            inv = inputs.get("invocation") or {}
            act = (inv.get("payload") or {}).get("action")
        else:
            act = inputs.get("action")
        return ACTION_CLASS.get(act, 1), "action:%s" % act
    if runner == "verdict":
        return 2, "verify_verdict"
    if runner == "artifact_ticket":
        mode = ((inputs.get("policy") or {}).get("mode")) or "standard?"
        return (1 if mode == "hardened" else 2), "ticket mode=%s" % mode
    return 1, "default"


def main():
    rows = []
    for f in ("vectors/refusal-coverage-matrix.json", "vectors/security-conformance.json"):
        d = json.load(open(f, encoding="utf-8"))
        for c in d["cases"]:
            ch = c["inputs"].get("chain")
            if not isinstance(ch, dict) or "now" not in ch or "tip_header_time" not in ch:
                continue
            ta = max(ch["now"] - ch["tip_header_time"], ch["now"] - ch.get("tip_first_sight", ch["tip_header_time"]))
            if 3600 < ta <= 5400:
                cls, why = default_class(c["runner"], c["inputs"])
                ev = c.get("expected_verdict", "REFUSE")
                er = c.get("expected_refusal")
                stale = er == "CHAIN_TIP_STALE"
                consistent = (stale if cls == 1 else not stale)
                rows.append((f.split("/")[-1], c["runner"], c.get("id") or c.get("code"), ta, cls, why, ev, er, consistent))
    print("cases with 3600 < tip_age <= 5400 (default-class-sensitive): %d" % len(rows))
    for r in rows:
        print("  %-28s %-16s %-60s tip_age=%-5d class=%d (%s) expected=%s/%s %s" % (
            r[0], r[1], r[2][:60], r[3], r[4], r[5], r[6], r[7], "CONSISTENT" if r[8] else "INCONSISTENT?"))


if __name__ == "__main__":
    main()
