"""H-S5-08 -- Badge II, tier-3: whether a `reservation` journal entry carries `op` is not specified. The
reference writes `op` only for `halt`, so a clean-room journal can differ in `c(n)` for `agent/session`
start or checkpoint.

Statement. SPEC-06 §2.2 binds the Phase-1 `reservation` entry to `(invocation_id, grant_id, action, nonce,
expires_at, recorded_at, reservations[])` (SPEC-06:69); `op` is not listed. The zero-debit halt cap, however,
counts "`reservation` entries AND `session-use` entries carrying explicit `action == "agent/session"` and
`op == "halt"`" (SPEC-06:69). Only `session-use` has an explicit recording rule (`body.op = "halt"`,
SPEC-06:199). The JournalEntry schema leaves `op` optional on reservations but enumerates all three values
`["start", "checkpoint", "halt"]` (schemas/invocation.schema.json:622, required list at :608). So a faithful
writer may record `op` for every agent/session reservation, or only for halts. The reference records it only
when `arguments.op == "halt"`. An `agent/session` start then produces a reservation without `op`. The same
admission recorded with `op: "start"` is schema-valid, is accepted by `FencedJournal.append`, and yields a
different head commitment. The halt-cap verdict is not affected: the second-halt refusal is pinned by
multi_step_journal d26m-s10-zero-debit-halt-inv-1st-admit-2nd-refuse, which forces any implementation to
record `op == "halt"`. The residual divergence is journal bytes only, hence tier-3.

Rulebook: spec/SPEC-06-grants-and-delegation.md:69 (reservation binding tuple; halt cap counts entries carrying
op == "halt"), :199 (session-use records body.op = "halt"), schemas/invocation.schema.json:608 and :622.
Code: tools/seallink_verifier.py:20660-20661 (reservation `op` only when arguments.op == "halt");
:23726-23727 (session-use likewise).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_verifier as sv

SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
SCHEMA = "schemas/invocation.schema.json"
h.assert_text(SPEC06, 69, "appends **ONE single atomic `reservation` journal entry** binding `(invocation_id, grant_id, action, nonce, expires_at, recorded_at, reservations[])`")
h.assert_text(SPEC06, 69, 'carrying explicit `action == "agent/session"` and `op == "halt"`')
h.assert_text(SPEC06, 199, '`body.op = "halt"` for zero-debit `agent/session` halts')
h.assert_text(SCHEMA, 608, '"required": ["invocation_id", "grant_id", "action", "nonce", "expires_at", "recorded_at", "reservations"]')
h.assert_text(SCHEMA, 622, '"op": { "type": "string", "enum": ["start", "checkpoint", "halt"] }')

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def admit(case_id: str):
    case = h.find_case(case_id)
    inp = case["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)
    seed = lambda: sv.FencedJournal.from_dict(copy.deepcopy(inp["journal"]), default_chain_scope=("main", GENESIS),
                                              enabled_modules=v.enabled_modules)
    j = seed()
    n0 = len(j.entries)
    res = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
                              actual_message_meta=inp.get("actual_message_meta"))
    assert res.verdict == "ADMIT", (case_id, res.verdict, res.refusal_code)
    return inp, seed, j, j.entries[n0:]


# DEMONSTRATION: agent/session op="start" reservation carries no `op`; the schema-valid op="start" encoding
# of the same admission is accepted by the public append and changes the head commitment.
inp, seed, j, writes = admit("d7-b10-issuance-prep-without-assent-addrs-admit")
assert inp["invocation"]["payload"]["action"] == "agent/session"
assert inp["invocation"]["payload"]["arguments"]["op"] == "start"
res_body = next(w["body"] for w in writes if w["kind"] == "reservation")
alt = seed()
for w in writes:
    body = copy.deepcopy(w["body"])
    if w["kind"] == "reservation":
        body["op"] = "start"
    alt.append(w["kind"], body)
h.check("op" not in res_body and alt.commitment != j.commitment, "DEMONSTRATION",
        "start reservation omits `op`; recording op='start' (schema-valid) yields a different c(n)")

# CONTROL: a halt reservation records op="halt" (required for the halt cap) and is byte-identical either way.
inp_h, seed_h, j_h, writes_h = admit("d7-b08-agent-session-halt-zero-debit-admit")
halt_body = next(w["body"] for w in writes_h if w["kind"] == "reservation")
h.check(halt_body.get("op") == "halt", "CONTROL", "halt reservation carries op='halt'")
# CONTROL: the halt-cap verdict itself is pinned by a published vector.
h.check(h.run_case(h.find_case("d26m-s10-zero-debit-halt-inv-1st-admit-2nd-refuse")) == ("ADMIT", None),
        "CONTROL", "d26m-s10-zero-debit-halt-inv-1st-admit-2nd-refuse (2nd halt QUOTA_EXCEEDED) passes")

h.done("H-S5-08")
