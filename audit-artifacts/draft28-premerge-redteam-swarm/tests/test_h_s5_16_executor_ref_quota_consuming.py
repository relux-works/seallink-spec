"""H-S5-16 (sub-issue `quota_consuming`) -- Badge I, tier-2: an `executor_ref` grant whose capability has
`quota_consuming = true` is admitted, although SPEC-06 makes a concrete `executor` MANDATORY in that case.

Statement. SPEC-06 §1.3 says a concrete `executor` is "**MANDATORY** whenever ANY capability in `capabilities[]`
has `external_mutation = true`, `quota_consuming = true`, carries `quotas`, ..." (SPEC-06:30). SPEC-07 §4.1
allows `allows_executor_ref` "ONLY when `external_mutation = false` and `quota_consuming = false`"
(SPEC-07:99). Two other lists omit `quota_consuming`: the `executor_ref` forbidden-condition list (SPEC-06:31)
and the Step 10d check (SPEC-06:169). The reference implements only those two lists: Step 10d tests
`external_mutation` and `allows_executor_ref` and never reads `quota_consuming`. The runner-contract
`ActionProfileOverride` schema accepts `quota_consuming: true` together with `allows_executor_ref: true`. A local
SLIP action with that override, presented under an `executor_ref` grant, is therefore admitted (ADMIT plus a
reservation). SPEC-06:30 requires the grant to be refused. The grant cannot carry `quotas`, because the schema
forbids quotas with `executor_ref`. So no quota balance can be double-spent, and the operator's override already
violates SPEC-07:99. Hence tier-2, not tier-1. No published vector covers this input: the registered actions
never combine `quota_consuming = true` with `allows_executor_ref = true`.

Rulebook: spec/SPEC-06-grants-and-delegation.md:30 (MANDATORY concrete executor when quota_consuming = true),
:31 and :169 (forbidden lists without quota_consuming), spec/SPEC-07-services-and-portability.md:99
(allows_executor_ref only when quota_consuming = false), vectors/RUNNERS.md:122 (local ActionProfileOverride
fields) / schemas/runner-contract.schema.json ActionProfileOverride (no cross-field constraint).
Code: tools/seallink_verifier.py:21861-21865 (Step 10d only checks external_mutation / allows_executor_ref).

Construction: published vector d19-mc6-bgc-eref-nonmut-disallowed-action-refuse (executor_ref mail/read grant
plus an agent/brief capability). The extra capability is replaced by a local action `com.example/meter`. The
grant is re-signed with the builder's deterministic issuer key (matrix:alice-grant). Its 0x01 issuance frame is
re-committed with the public seallink_ref helpers. The invocation is re-signed with the recipient key
(matrix:agent-req). Only the local profile flags differ between the demonstration and the controls.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import json

import seallink_ref as sl

SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
SPEC07 = "spec/SPEC-07-services-and-portability.md"
h.assert_text(SPEC06, 30, "**MANDATORY** whenever ANY capability in `capabilities[]` has `external_mutation = true`, `quota_consuming = true`")
h.assert_text(SPEC06, 31, "or includes any action with `external_mutation = true` or `allows_executor_ref = false` (`GRANT_EXECUTOR_REF_FORBIDDEN`)")
h.assert_text(SPEC06, 169, "with `external_mutation = true` or `allows_executor_ref = false` (`GRANT_EXECUTOR_REF_FORBIDDEN`)")
h.assert_text(SPEC07, 99, "allowed ONLY when `external_mutation = false` and `quota_consuming = false`")

BASE_ID = "d19-mc6-bgc-eref-nonmut-disallowed-action-refuse"
base = h.find_case(BASE_ID)
inp0 = base["inputs"]
grant0 = inp0["bundle"]["grants"][0]
assert "executor_ref" in grant0["payload"] and "executor" not in grant0["payload"]
ITX = inp0["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
ISSUER_SK = sl.deterministic_privkey("matrix:alice-grant")
RECIPIENT_SK = sl.deterministic_privkey("matrix:agent-req")
assert sl.xonly_pubkey(ISSUER_SK) == grant0["payload"]["issuer"]["role_policy"]["pks"][0]
assert sl.xonly_pubkey(RECIPIENT_SK) == grant0["payload"]["recipient"]["key"]


def issuance_frame(g_env: dict) -> str:
    gp = g_env["payload"]
    prep = {"genesis": gp["genesis"], "grant_content_addr": sl.content_addr(g_env),
            "grant_id": sl.object_id(gp), "type": "seallink-issuance/1"}
    return sl.encode_opreturn(0x01, sl.signing_digest(prep).hex()).hex()


# Re-deriving the published frame proves the re-anchoring recipe matches the fixture.
assert issuance_frame(grant0) == inp0["chain"]["txs"][ITX]["outputs"]["0"]["script_pubkey_hex"]

LOCAL_CAP = {"action": "com.example/meter", "target": "mailbox:id/alice:work"}


def variant(profile: dict | None, extra_cap: dict | None = LOCAL_CAP) -> dict:
    case = copy.deepcopy(base)
    inp = case["inputs"]
    gp = copy.deepcopy(grant0["payload"])
    gp["capabilities"] = [gp["capabilities"][0]] + ([extra_cap] if extra_cap is not None else [])
    g_env = sl.sign_envelope(gp, [ISSUER_SK])
    inp["bundle"]["grants"] = [g_env]
    inp["chain"]["txs"][ITX]["outputs"]["0"]["script_pubkey_hex"] = issuance_frame(g_env)
    ip = copy.deepcopy(inp["invocation"]["payload"])
    ip["proof_path"] = [{"grant_id": sl.object_id(gp), "issuance_txid": ITX}]
    ip["nonce"] = sl.sha256(json.dumps(["h-s5-16", profile], sort_keys=True).encode()).hex()
    inp["invocation"] = sl.sign_envelope(ip, [RECIPIENT_SK])
    if profile is not None:
        inp["executor_cfg"]["action_profiles"] = {"com.example/meter": profile}
    return case


# DEMONSTRATION: quota_consuming=true + allows_executor_ref=true local profile under executor_ref -> ADMIT.
got = h.run_case(variant({"quota_consuming": True, "allows_executor_ref": True, "external_mutation": False}))
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"executor_ref grant with a quota_consuming capability -> {got} (SPEC-06:30 makes concrete executor MANDATORY)")

# CONTROL: the identical grant with quota_consuming=false is lawful and admits.
got_ok = h.run_case(variant({"quota_consuming": False, "allows_executor_ref": True, "external_mutation": False}))
h.check(got_ok == ("ADMIT", None), "CONTROL", "quota_consuming=false executor_ref grant admits")
# CONTROL: the listed properties are enforced -> GRANT_EXECUTOR_REF_FORBIDDEN.
got_aer = h.run_case(variant({"quota_consuming": False, "allows_executor_ref": False, "external_mutation": False}))
h.check(got_aer == ("REFUSE", "GRANT_EXECUTOR_REF_FORBIDDEN"), "CONTROL", "allows_executor_ref=false refuses")
got_em = h.run_case(variant({"quota_consuming": False, "allows_executor_ref": True, "external_mutation": True}))
h.check(got_em == ("REFUSE", "GRANT_EXECUTOR_REF_FORBIDDEN"), "CONTROL", "external_mutation=true refuses")
# CONTROL: the published vector itself still refuses.
h.check(h.run_case(h.find_case(BASE_ID)) == ("REFUSE", "GRANT_EXECUTOR_REF_FORBIDDEN"), "CONTROL", BASE_ID)

h.done("H-S5-16")
