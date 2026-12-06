#!/usr/bin/env python3
"""Task 2 (constraints suite): re-derive every constraints-and-schemas.json row from SPEC/registry/schema text using the
hash-pinned jsonschema 4.23.0 over the 17 normative schemas, the SPEC-01 §6.2 7-predicate algebra, the SPEC-01 §7
pipeline (Steps 8-9b), SPEC-06 §1.5 / §4 Step 11b text ban, and SPEC-04 §3.2/§3.5 (SL-ORIG-016/015) mechanical checks.
Expected fields are used only for the final comparison.  Writes derive_constraints_goldens.json.
"""
import hashlib
import importlib.metadata
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_pipeline as PL  # noqa: E402
import cl23_wire as W  # noqa: E402
from cl23_wire import Refuse  # noqa: E402

ROWS = []
PASS = ("PASS", "")


def REF(c):
    return ("REFUSE", c)


def row(rid, derived, expected, basis, note=""):
    ROWS.append({"id": rid, "derived": list(derived), "expected": list(expected), "match": tuple(derived) == tuple(expected),
                 "basis": basis, "note": note})


U64 = 2 ** 64 - 1


def canon_u64(s):
    return isinstance(s, str) and (s == "0" or (s[:1] in "123456789" and s.isdigit() and len(s) <= 20)) and int(s) <= U64


def matches(pred, v):
    """SPEC-01 §6.2 'Invocation Match' column."""
    (op, x), = pred.items()
    if op == "eq":
        return type(v) is type(x) and v == x
    if op == "in":
        return isinstance(v, str) and v in x
    if op == "not_in":
        return isinstance(v, str) and v not in x
    if op == "prefix":
        return isinstance(v, str) and v.startswith(x)
    if op == "suffix":
        return isinstance(v, str) and v.endswith(x)
    if op == "range":
        if isinstance(v, bool):
            return False
        if isinstance(v, int):
            iv = v
        elif canon_u64(v):
            iv = int(v)
        else:
            return False
        return int(x[0]) <= iv <= int(x[1])
    if op == "hash_eq":
        return isinstance(v, str) and hashlib.sha256(v.encode("utf-8")).hexdigest() == x
    raise ValueError(op)


def narrows(child, parent):
    """SPEC-01 §6.2 'Conservative Attenuation (child <= parent)' column."""
    (pop, px), = parent.items()
    (cop, cx), = child.items()
    if pop == "eq":
        return cop == "eq" and type(cx) is type(px) and cx == px
    if pop == "in":
        return (cop == "in" and set(cx) <= set(px)) or (cop == "eq" and isinstance(cx, str) and cx in px)
    if pop == "not_in":
        return ((cop == "not_in" and set(px) <= set(cx)) or (cop == "in" and not (set(cx) & set(px)))
                or (cop == "eq" and isinstance(cx, str) and cx not in px))
    if pop == "prefix":
        return ((cop == "prefix" and cx.startswith(px)) or (cop == "eq" and isinstance(cx, str) and cx.startswith(px))
                or (cop == "in" and all(isinstance(e, str) and e.startswith(px) for e in cx)))
    if pop == "suffix":
        return ((cop == "suffix" and cx.endswith(px)) or (cop == "eq" and isinstance(cx, str) and cx.endswith(px))
                or (cop == "in" and all(isinstance(e, str) and e.endswith(px) for e in cx)))
    if pop == "range":
        lo, hi = int(px[0]), int(px[1])
        if cop == "range":
            return lo <= int(cx[0]) <= int(cx[1]) <= hi
        if cop == "eq":
            return canon_u64(cx) and lo <= int(cx) <= hi
        if cop == "in":
            return all(canon_u64(e) and lo <= int(e) <= hi for e in cx)
        return False
    if pop == "hash_eq":
        return cop == "hash_eq" and cx == px
    raise ValueError(pop)


def guardian_checks(it):
    """SPEC-04 §3.2 (SL-ORIG-016) items 1-3 + §3.5 item 2/3 (retain_* forbidden when disposer/arbiter rotate)."""
    gp = it["guardian_policy"]
    try:
        PL.check_guardian_integer(gp)                       # WIRE_INTEGER family (SPEC-01 9b.1 / SL-ORIG-016 1-2)
        prev = it.get("prev_roster")
        if prev is not None:                                # SL-ORIG-016 3 / SL-ORIG-015 3
            rotated = W.jcs(gp.get("disposer_pk")) != W.jcs(prev.get("disposer_pk")) or W.jcs(gp.get("arbiter_pk")) != W.jcs(prev.get("arbiter_pk"))
            if rotated and any(s.get("action") in ("retain_active", "retain_vacant") for s in gp.get("slots", [])):
                raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "retain_* after disposer/arbiter rotation")
        PL.check_guardian_step10(gp)                        # ORIGIN_UNVERIFIED / CHAIN_SCRIPT_UNSUPPORTED (Step 10)
        return PASS, ""
    except Refuse as r:
        return REF(r.code), r.why


def main():
    c = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    for it in c["negative_chainview_schema_fixtures"]:
        v = W.validator_for(it["schema"])
        errs = sorted(v.iter_errors(it["object"]), key=lambda e: list(e.path))
        row("negative_chainview_schema_fixtures#" + it["id"], REF("CHAIN_UNHEALTHY") if errs else PASS, REF(it["expected_refusal"]),
            "conformance/schemas/chainview.schema.json (RUNNERS:316 -> CHAIN_UNHEALTHY)",
            (errs[0].message[:110] + " @ " + str(list(errs[0].path))[:60]) if errs else "SCHEMA-VALID")
    for it in c["negative_guardian_consistency_fixtures"]:
        der, why = guardian_checks(it)
        row("negative_guardian_consistency_fixtures#" + it["id"], der, REF(it["expected_refusal"]),
            "SPEC-04 §3.2/§3.5 + SPEC-01 9b.1/Step 10%s" % (" (prev_roster)" if "prev_roster" in it else ""), why)
    for it in c["negative_schema_fixtures"]:
        v = W.validator_for(it["schema"])
        errs = sorted(v.iter_errors(it["object"]), key=lambda e: list(e.path))
        row("negative_schema_fixtures#" + it["id"], REF("WIRE_MEMBER") if errs else PASS, REF(it["expected_refusal"]),
            "Step 8 against %s" % it["schema"], (errs[0].message[:110] + " @ " + str(list(errs[0].path))[:60]) if errs else "SCHEMA-VALID")
    acts = PL.actions_registry()
    for it in c["negative_semantic_fixtures"]:
        tr = []
        code = PL.wire_pipeline(it["object"], schema_pointer=it["schema"], trace=tr)
        note = "; ".join(x for x in tr if x)
        if code is None and it.get("stage") == "post_wire_mechanical_check":
            p = it["object"]["payload"]
            mech = [cap["action"] for cap in p.get("capabilities", []) if acts.get(cap["action"], {}).get("mechanical")]
            if "terms_text" in p and mech:
                code, note = "GRANT_TEXT_FORBIDDEN", "SPEC-06 §1.5 / §4 Step 11b: terms_text on mechanical %s" % mech
        row("negative_semantic_fixtures#" + it["id"], REF(code) if code else PASS, REF(it["expected_refusal"]),
            "SPEC-01 §7 Steps 1-9b (+ SPEC-06 Step 11b for post-wire)", note)
    for it in c["predicate_matches"]:
        m = matches(it["pred"], it["arg"])
        row("predicate_matches#" + it["id"], PASS if m else ("FAIL", ""), PASS if it["expected"] else ("FAIL", ""),
            "SPEC-01 §6.2 match column (RUNNERS:320 FAIL)")
    for it in c["predicate_narrowing"]:
        n = narrows(it["child"], it["parent"])
        row("predicate_narrowing#" + it["id"], PASS if n else REF("GRANT_CHILD_WIDER"),
            PASS if it["expected"] else REF("GRANT_CHILD_WIDER"), "SPEC-01 §6.2 attenuation column (RUNNERS:321 code)")
    json.dump({"jsonschema": importlib.metadata.version("jsonschema"), "rows": ROWS},
              open(os.path.join(HERE, "derive_constraints_goldens.json"), "w"), indent=1)
    bad = [r for r in ROWS if not r["match"]]
    print("jsonschema", importlib.metadata.version("jsonschema"))
    for r in ROWS:
        print("%-4s %-80s derived=%-28s expected=%-28s %s" % ("OK" if r["match"] else "DIFF", r["id"][:80], "/".join(r["derived"]),
                                                           "/".join(r["expected"]), (r["note"] or "")[:170]))
    print("\nconstraints suite: %d/%d rows reproduced from SPEC/registry/schema text" % (len(ROWS) - len(bad), len(ROWS)))
    for r in bad:
        print("  NOT REPRODUCED: %s derived %s expected %s note=%s" % (r["id"], r["derived"], r["expected"], r["note"]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
