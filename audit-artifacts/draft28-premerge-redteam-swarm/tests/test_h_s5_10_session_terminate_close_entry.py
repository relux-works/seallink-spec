"""H-S5-10 -- Badge II, tier-3: the `session-terminate` owner command is under-specified for an unknown or
already-closed `session_id`, and for the fields of its `session-state` close entry.

Statement. SPEC-03 §6 says that on admitting `session-terminate`, "the host MUST close `arguments.session_id`
durably in `FencedJournal` (appending `session-state` with `op = "close"` ...)" (SPEC-03:211). SPEC-06 §5 says a
close "requires `session_id` referencing an existing **non-closed** session (..., refusing orphan or duplicate
`close` with `SESSION_INVALID` on live append ...)" (SPEC-06:193). Neither text says what a terminate naming an
unknown or already-closed session returns. One faithful reading refuses SESSION_INVALID, because the mandated
close append is an orphan or duplicate close. Another reading admits as an idempotent no-op. The reference
admits (ADMIT) and writes only the manifest-head and the owner-command nonce. It never writes the `session-state`
close that SPEC-03:211 says MUST be appended. The rulebook also leaves `expires_at` of the close entry undefined
(SPEC-06:187 fixes only `request_id` and `nonce`). The reference fills it differently on its two close paths:
- owner-command terminate copies the session's own `exp`;
- a `seallink-session-open/1` close copies the close request's `exp`.
Clean-room journals can therefore differ in verdict (unknown or closed session) and in `c(n)` (close entry
bytes). No published vector covers terminate of an unknown or closed session. Tier-3: terminating a session
that is not live grants nothing.

Rulebook: spec/SPEC-03-identity-and-custody.md:211 (MUST close session_id durably via a session-state close),
spec/SPEC-06-grants-and-delegation.md:193 (orphan or duplicate close -> SESSION_INVALID), :187 (request_id and
nonce REQUIRED on close; expires_at unspecified).
Code: tools/seallink_verifier.py:6840-6859 (terminate appends a close only when the session exists and is not
closed, else silently skips; expires_at = session exp at :6846), :22603-22612 (session-open close records the
request's exp at :22605).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl
import seallink_verifier as sv

SPEC03 = "spec/SPEC-03-identity-and-custody.md"
SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
h.assert_text(SPEC03, 211, 'the host MUST close `arguments.session_id` durably in `FencedJournal` (appending `session-state` with `op = "close"`')
h.assert_text(SPEC06, 193, "refusing orphan or duplicate `close` with `SESSION_INVALID` on live append")
h.assert_text(SPEC06, 187, "REQUIRED `request_id = object_id(msg.payload)` and REQUIRED `nonce` on all three operations")

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def verifier(case: dict) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                            enforce_schemas=True, require_jsonschema=True,
                            enabled_modules=["core", case["module"]])


def owner_command(case: dict) -> tuple[sv.VerifierResult, list[dict]]:
    inp = case["inputs"]
    v = verifier(case)
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", GENESIS), enabled_modules=v.enabled_modules)
    n0 = len(j.entries)
    res = v.verify_owner_command(
        inp["command"], inp.get("device_proof"), inp["is_foreign_service"], sv.ChainView(inp["chain"]),
        trust_root_pin=inp.get("trust_root_pin"), owner_manifest=inp.get("owner_manifest"), journal=j,
        expected_target_executor=inp.get("expected_target_executor"),
    )
    return res, j.entries[n0:]


BASE_ID = "d20-fix22-own-host-session-terminate-admit"
base = h.find_case(BASE_ID)
open_body = base["inputs"]["journal"]["initial_entries"][0]["body"]
cmd = base["inputs"]["command"]["payload"]
assert cmd["command"] == "session-terminate" and cmd["arguments"]["session_id"] == open_body["session_id"]

# CONTROL: live session -> ADMIT; the close precedes the nonce, as SPEC-03:211 requires.
res, writes = owner_command(copy.deepcopy(base))
kinds = [w["kind"] for w in writes]
h.check(res.verdict == "ADMIT" and kinds.index("session-state") < kinds.index("nonce"), "CONTROL",
        f"live session terminate -> {res.verdict} writes={kinds}")
close_body = next(w["body"] for w in writes if w["kind"] == "session-state")

# DEMONSTRATION 1: unknown session_id -> ADMIT and no session-state close written.
unknown = copy.deepcopy(base)
unknown["inputs"]["journal"].pop("initial_entries")
res_u, writes_u = owner_command(unknown)
h.check(res_u.verdict == "ADMIT" and "session-state" not in [w["kind"] for w in writes_u], "DEMONSTRATION",
        f"terminate of unknown session -> {res_u.verdict} writes={[w['kind'] for w in writes_u]} "
        "(SPEC-03:211 mandates a close append; SPEC-06:193 refuses an orphan close with SESSION_INVALID)")

# DEMONSTRATION 2: already-closed session -> ADMIT and no session-state close written (duplicate close).
closed = copy.deepcopy(base)
prior_close = {k: open_body[k] for k in ("expires_at", "grant_id", "session_id", "slot_binding")}
prior_close.update(op="close", nonce=sl.sha256(b"h-s5-10:prior-close").hex(),
                   request_id=sl.sha256(b"h-s5-10:prior-close-request").hex(), recorded_at=open_body["recorded_at"] + 1)
closed["inputs"]["journal"]["initial_entries"].append({"kind": "session-state", "body": prior_close})
res_c, writes_c = owner_command(closed)
h.check(res_c.verdict == "ADMIT" and "session-state" not in [w["kind"] for w in writes_c], "DEMONSTRATION",
        f"terminate of closed session -> {res_c.verdict} writes={[w['kind'] for w in writes_c]}")

# DEMONSTRATION 3: the two close paths fill the unspecified expires_at differently.
h.check(close_body["expires_at"] == open_body["expires_at"] != cmd["exp"], "DEMONSTRATION",
        f"terminate close.expires_at={close_body['expires_at']} = session exp (command exp={cmd['exp']})")
so_case = h.find_case("d28-close-without-quotas")
so_inp = so_case["inputs"]
v = verifier(so_case)
j = sv.FencedJournal.from_dict(so_inp.get("journal", {"journal_id": sl.sha256(b"sl-j").hex()}),
                               default_chain_scope=("main", GENESIS), enabled_modules=v.enabled_modules)
for step in so_inp["steps"]:
    r = v.verify_session_open(step["session_open"], step["bundle"], sv.ChainView(step["chain"]), j, so_inp["executor_cfg"])
    assert r.verdict == step["want_verdict"]
so_open, so_close = [e["body"] for e in j.entries if e["kind"] == "session-state"]
close_req_exp = so_inp["steps"][-1]["session_open"]["payload"]["exp"]
h.check(so_close["op"] == "close" and so_close["expires_at"] == close_req_exp != so_open["expires_at"], "DEMONSTRATION",
        f"session-open close.expires_at={so_close['expires_at']} = close request exp (session exp={so_open['expires_at']})")

h.done("H-S5-10")
