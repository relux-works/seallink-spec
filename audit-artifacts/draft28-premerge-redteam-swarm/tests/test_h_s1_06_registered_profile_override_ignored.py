"""H-S1-06 -- Badge I -- tier-2 -- local ActionProfileOverride of a REGISTERED action is ignored wholesale.

Statement. The hypothesis' two named fields dissolve: SPEC-01 §6.2 and RUNNERS §2.2
explicitly keep registry `arg_types`/`args_schema` for registered actions, and
SPEC-01 Step 9b.5 explicitly checks registry `allowed_where_predicates`. But the
reference goes further and ignores EVERY field of a local override for a registered
action: `act_meta = ACTION_PROFILES.get(action) or local_action_profiles.get(action)`
(tools/seallink_verifier.py:20220, same pattern at :21863, :22301, :23168). The
rulebook says supplied override fields apply: RUNNERS §2.2 ("omitted profile fields
inherit defaults from `registry/actions.json` if registered"), and SPEC-06 §2.2 /
PROFILE-agent §4 describe a reachable "local `ActionProfileOverride` that drops the
`starts` requirement" of the REGISTERED `agent/session` profile (halt cap strictly 1).
The reference's own self-test can reach that path only by mutating the global
registry (tools/seallink_verifier.py:33805), never through `executor_cfg`.
Counterexample: a schema-valid `executor_cfg.action_profiles["mail/read"] =
{"required_quotas": [count/{target}/reads]}` on a published ADMIT invocation whose
grant carries no such quota. Per RUNNERS:122 the effective profile requires the
quota and the invocation must refuse (QUOTA_EXCEEDED, as the reference itself returns
for the identical override on an unregistered action); the reference ADMITs. Same for
`requires_contract: true` and a non-matching `target_pattern`. Tier-2: code
contradicts unambiguous text on the verdict; the direction is fail-open with respect
to operator-local policy only (the signed grant is valid), so not scored tier-1.

Rulebook: vectors/RUNNERS.md:122; spec/SPEC-06-grants-and-delegation.md:69, :199;
profiles/PROFILE-agent-v1.md:108; scope limits spec/SPEC-01-wire-and-crypto.md:185,
vectors/RUNNERS.md:101.
Code: tools/seallink_verifier.py:20220, :20508 (required_quotas read from registry
act_meta), :21863, :22301, :23168, :33805.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import json

h.assert_text("vectors/RUNNERS.md", 122, "omitted profile fields inherit defaults from `registry/actions.json` if registered")
h.assert_text("spec/SPEC-06-grants-and-delegation.md", 69, "possible only under a local `ActionProfileOverride` that drops the `starts` requirement")
h.assert_text("profiles/PROFILE-agent-v1.md", 108, "which applies only to a local `ActionProfileOverride` that drops the `starts` requirement")
# The only explicit carve-outs concern argument typing:
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 185, "A local override cannot change the type of a registered argument.")
h.assert_text("vectors/RUNNERS.md", 101, "Local action profiles supply `arg_types` and `args_schema` for unregistered actions.")


def schema_valid_security_case(case):
    """Strict Draft 2020-12 check of a case against runner-contract SecurityCase (schemas/ + conformance/schemas/)."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for d in ("schemas", "conformance/schemas"):
        for p in sorted((h.ROOT / d).glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    rc_id = json.loads((h.ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    val = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=Registry().with_resources(res))
    return next(val.iter_errors(case), None) is None


REQ = [{"kind": "seallink/count", "resource": "{target}", "unit": "reads"}]
REG = "d7-b01-control-owner-mailbox-admit"            # registered mail/read, grant has no quotas
LOCAL = "d27-sbug001-string-eq-prefix-narrowing-admit"  # unregistered org.example/paged-read

reg_base = h.find_case(REG)
assert reg_base["inputs"]["invocation"]["payload"]["action"] == "mail/read"
assert all(not cap.get("quotas") for g in reg_base["inputs"]["bundle"]["grants"] for cap in g["payload"]["capabilities"])


def with_override(case_id, action, override):
    case = h.find_case(case_id)
    profs = case["inputs"]["executor_cfg"].setdefault("action_profiles", {})
    profs[action] = {**profs.get(action, {}), **override}
    assert schema_valid_security_case(case), "mutated case must stay a schema-valid SecurityCase"
    return case


got_q = h.run_case(with_override(REG, "mail/read", {"required_quotas": REQ}))
h.check(got_q == ("ADMIT", None), "DEMONSTRATION",
        f"mail/read + local override required_quotas[count/reads] (grant lacks it) -> {got_q}; RUNNERS:122 effective profile requires the quota")
got_c = h.run_case(with_override(REG, "mail/read", {"requires_contract": True}))
h.check(got_c == ("ADMIT", None), "DEMONSTRATION", f"mail/read + local override requires_contract=true, no contract -> {got_c}")
got_t = h.run_case(with_override(REG, "mail/read", {"target_pattern": "^nomatch$"}))
h.check(got_t == ("ADMIT", None), "DEMONSTRATION", f"mail/read + local override target_pattern '^nomatch$' -> {got_t}")

# CONTROL: the identical override on an unregistered local action is honoured, and both bases admit.
got_l = h.run_case(with_override(LOCAL, "org.example/paged-read", {"required_quotas": REQ}))
h.check(got_l == ("REFUSE", "QUOTA_EXCEEDED"), "CONTROL", f"unregistered action + same required_quotas override -> {got_l}")
h.check(h.run_case(h.find_case(REG)) == ("ADMIT", None), "CONTROL", f"{REG} unmodified -> ADMIT")
h.check(h.run_case(h.find_case(LOCAL)) == ("ADMIT", None), "CONTROL", f"{LOCAL} unmodified -> ADMIT")
h.done("H-S1-06")
