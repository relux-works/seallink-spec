#!/usr/bin/env python3
"""PoC (slice H, LOW): vectors/RUNNERS.md §5.1/§5.3 do not describe inputs the expected rows depend on.

 a. RUNNERS.md:287 lists an `artifact_and_log_primitives.rfc9162_consistency_proofs[]` sub-section (row ids
    `artifact_and_log_primitives.rfc9162_consistency_proofs#<id>`); vectors/wire-jcs-and-hashes.json has no such
    sub-section (the 15 cases live only at top level, RUNNERS.md:269) -- draft.21 L-3 only half fixed;
 b. negative_guardian_consistency_fixtures#orig-disposer-rotation-forbids-retain-active carries an extra `prev_roster`
    object the expected CHAIN_SCRIPT_UNSUPPORTED depends on (SPEC-04 §3.2(3) "relative to the previous roster
    revision"); RUNNERS §5.3 mentions only `guardian_policy` ("SL-ORIG-016 guardian policy structural checks");
 c. negative_schema_fixtures: 5/10 objects are untyped sub-schema instances (TrustedEpochAnchor, TrustedOriginIssuerPin,
    LogCtx, ActorRegistrationPin, NameHistoryCursor). RUNNERS §5.3 calls them "wire objects failing Step 8"; run
    through SPEC-01 §7 they stop at Step 6 with WIRE_TYPE. Only validating against the undocumented per-fixture
    `schema` pointer yields the expected WIRE_MEMBER.
RESULT: CONFIRMED iff a, b and c are observed.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import read_text, load_json, jcs_bytes, validator, OBJECT_TYPES, write_json, LOGDIR, result
import hwire as W

R = read_text("vectors/RUNNERS.md")
sec51 = R[R.index("### 5.1"):R.index("### 5.2")]
listed_sub = "  - `rfc9162_consistency_proofs[]`" in sec51 and "`rfc9162_consistency_proofs[]`: standalone" in sec51
V = load_json("vectors/wire-jcs-and-hashes.json")
a_ok = listed_sub and "rfc9162_consistency_proofs" not in V["artifact_and_log_primitives"] and "rfc9162_consistency_proofs" in V
print(f"a. RUNNERS §5.1 lists rfc9162_consistency_proofs[] at top level AND as an artifact_and_log_primitives sub-section: "
      f"{listed_sub}; sub-section present in data: {'rfc9162_consistency_proofs' in V['artifact_and_log_primitives']}")

CS = load_json("vectors/constraints-and-schemas.json")
sec53 = R[R.index("### 5.3"):R.index("## 6.")]
fx = [x for x in CS["negative_guardian_consistency_fixtures"] if "prev_roster" in x]


def run(gp, prev):
    try:
        W.quorum_checks(gp)
        if "next_roster_policy" in gp:
            W.script_policy_checks(gp["next_roster_policy"])
        W.guardian_step10(gp, prev=prev)
        return "PASS"
    except W.Refuse as e:
        return e.code


b_rows = [(x["id"], run(x["guardian_policy"], x["prev_roster"]), run(x["guardian_policy"], None), x["expected_refusal"]) for x in fx]
b_ok = bool(b_rows) and "prev_roster" not in R and all(r[1] == r[3] and r[2] != r[3] for r in b_rows)
for r in b_rows:
    print(f"b. {r[0]}: with prev_roster -> {r[1]}; guardian_policy only (as RUNNERS describes) -> {r[2]}; expected {r[3]}; "
          f"'prev_roster' mentioned in RUNNERS: {'prev_roster' in R}")

c_rows = []
for x in CS["negative_schema_fixtures"]:
    o = x["object"]
    t = o["payload"].get("type") if isinstance(o.get("payload"), dict) else o.get("type")
    if t not in OBJECT_TYPES:
        wire = W.run_wire(jcs_bytes(o))
        direct = "WIRE_MEMBER" if not validator(x["schema"]).is_valid(o) else "PASS"
        c_rows.append((x["id"], x["schema"].split("#")[-1], wire[1] if wire[0] == "REFUSE" else "PASS", direct))
c_ok = len(c_rows) == 5 and all(r[2] == "WIRE_TYPE" and r[3] == "WIRE_MEMBER" for r in c_rows) and \
    "`schema`" not in sec53
for r in c_rows:
    print(f"c. {r[0]} ({r[1]}): SPEC-01 §7 pipeline -> {r[2]}; direct `schema` pointer validation -> {r[3]}")
write_json(os.path.join(LOGDIR, "poc_runners_5x_drift.json"), {"a": a_ok, "b": b_rows, "c": c_rows})
result(a_ok and b_ok and c_ok, "RUNNERS §5.1/§5.3 omit/misstate inputs the expected rows depend on (a, b, c)")
