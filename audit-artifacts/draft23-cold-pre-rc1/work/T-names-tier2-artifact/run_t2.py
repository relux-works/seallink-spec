#!/usr/bin/env python3
"""Run the clean-room Tier-2 verifier (t2verify.py, text-derived) over every tier2_name_history
case and compare (a) verdict/refusal with the case expectation, (b) every runner `expect_*`
assertion, (c) the canonical NDJSON row (diagnostic only).  Writes run_t2.json; exit 0."""
import json, gzip, os, sys
W = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, W)
import t2verify as T, t2lib as L

def canon():
    p = os.path.join(W, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")
    rows = {}
    for line in gzip.open(p, "rt"):
        r = json.loads(line); rows[r["id"]] = r
    return rows

def assertions(c, res):
    inp = c["inputs"]; bad = []
    tr = res.get("trace", [])
    if "expect_owner_authored" in inp and [t["owner_authored"] for t in tr] != inp["expect_owner_authored"]:
        bad.append(("expect_owner_authored", inp["expect_owner_authored"], [t["owner_authored"] for t in tr]))
    st = res.get("state") or {}
    if "expect_writer_verified" in inp and st.get("writer_verified") != inp["expect_writer_verified"]:
        bad.append(("expect_writer_verified", inp["expect_writer_verified"], st.get("writer_verified")))
    if "expect_entries_seen" in inp and st.get("entries_seen") != inp["expect_entries_seen"]:
        bad.append(("expect_entries_seen", inp["expect_entries_seen"], st.get("entries_seen")))
    if "expect_next_cursor" in inp:
        want = inp["expect_next_cursor"]; got = res.get("computed_next_cursor") if c["inputs"]["page"]["has_more"] else None
        if want != got and not (want and got and {k: v for k, v in want.items() if k != "owner_policy"} == {k: v for k, v in got.items() if k != "owner_policy"} and T.compile_eq(want["owner_policy"], got["owner_policy"])):
            bad.append(("expect_next_cursor", want, got))
    if "expect_next_cursor_owner_policy" in inp:
        got = (res.get("computed_next_cursor") or {}).get("owner_policy")
        if not got or not T.compile_eq(got, inp["expect_next_cursor_owner_policy"]):
            bad.append(("expect_next_cursor_owner_policy", inp["expect_next_cursor_owner_policy"], got))
    if "expect_final_owner_policy" in inp:
        got = res.get("final_owner_policy")
        if not got or not T.compile_eq(got, inp["expect_final_owner_policy"]):
            bad.append(("expect_final_owner_policy", inp["expect_final_owner_policy"], got))
    if inp.get("expect_final_owner_policy_is_none") and res.get("final_owner_policy") is not None:
        bad.append(("expect_final_owner_policy_is_none", True, res.get("final_owner_policy")))
    if "expect_bridged_pre_registration" in inp and bool(res.get("bridged_pre_registration")) != inp["expect_bridged_pre_registration"]:
        bad.append(("expect_bridged_pre_registration", inp["expect_bridged_pre_registration"], res.get("bridged_pre_registration")))
    if "expect_next_header_checkpoint" in inp and res.get("computed_nhc") != inp["expect_next_header_checkpoint"]:
        bad.append(("expect_next_header_checkpoint", inp["expect_next_header_checkpoint"], res.get("computed_nhc")))
    return bad

def main():
    cs = json.load(gzip.open(os.path.join(W, "tier2_cases.json.gz"), "rt"))
    can = canon(); out = []; ok = 0
    for c in cs:
        v, code, res = T.verify(c["inputs"], c["module"])
        exp = (c["expected_verdict"], c.get("expected_refusal"))
        match = (v, code) == exp
        bad = assertions(c, res) if (v == "ADMIT" and exp[0] == "ADMIT") else []
        cr = can.get(c["id"], {})
        canon_match = (cr.get("verdict"), cr.get("refusal_code") or None) == (exp[0], exp[1])
        rec = {"id": c["id"], "expected": exp, "derived": (v, code), "why": res.get("why"), "match": match and not bad,
               "assert_fail": bad, "canon_ok": cr.get("ok"), "canon_consistent": canon_match}
        out.append(rec); ok += rec["match"]
        if not rec["match"]:
            print("MISMATCH", c["id"], "expected", exp, "derived", (v, code), res.get("why"), bad[:2])
    json.dump(out, open(os.path.join(W, "run_t2.json"), "w"), indent=1, default=str)
    print("tier2 rows: %d  text-derived matches: %d  mismatches: %d" % (len(cs), ok, len(cs) - ok))

if __name__ == "__main__":
    main()
