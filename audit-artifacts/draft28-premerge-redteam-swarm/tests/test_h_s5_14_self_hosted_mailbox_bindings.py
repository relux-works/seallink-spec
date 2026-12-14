"""H-S5-14 -- Badge II, tier-3: a self-hosted mail executor that also configures `mailbox_bindings` for other
mailboxes, but not for its own, cannot serve its own mailbox. The core spec suggests it can.

Statement. PROFILE-mail §4 says: "Whenever the mail host operates hosted mailboxes
(`executor_cfg.mailbox_bindings` configured), `mailbox_bindings[target]` MUST exist ..." (PROFILE-mail:63).
SPEC-06 makes the binding check mandatory only "for non-self-hosted providers" (SPEC-06:173). It also says the
self-hosted bypass applies "because self-hosted ownership satisfies target authority directly" (SPEC-06:30).
Take an executor with `self_hosted = true` and `pin == root_grant.issuer` serving `mailbox:<own name>:<label>`.
If it has any non-empty or empty `mailbox_bindings` map without its own target, the profile rule refuses
GRANT_TARGET_UNAUTHORIZED. The SPEC-06 rule admits, since self-hosted ownership satisfies target authority and
the binding check is mandated only for non-self-hosted providers. The reference follows the profile and refuses.
A clean-room build that follows SPEC-06 §1.3 / Step 11c admits. No precedence sentence ranks SPEC-06 against
PROFILE-mail on this point. The only self-hosted vector (d19-mc6-target-auth-self-hosted-no-manifest-admit)
configures no bindings. Tier-3: the issuer is the executor's own pinned NamePin in both readings, so there is
no authority impact.
(The second half of H-S5-14, a mailbox `owner_policy` mismatch with no code, is not a gap. The umbrella code at
PROFILE-mail:62 is GRANT_TARGET_UNAUTHORIZED, and vector d28-mailbox-owner-pin-mismatch pins it.)

Rulebook: profiles/PROFILE-mail-v1.md:63 (bindings configured -> target MUST exist),
spec/SPEC-06-grants-and-delegation.md:30 (self-hosted ownership satisfies target authority; non-self-hosted
MUST verify BOTH), :173 (binding check mandatory for non-self-hosted providers).
Code: tools/seallink_verifier.py:19686-19708 (`mailbox_bindings` is enforced whenever it is a dict, before
and independent of `is_self_hosted`).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

PROFILE = "profiles/PROFILE-mail-v1.md"
SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
h.assert_text(PROFILE, 63, "Whenever the mail host operates hosted mailboxes (`executor_cfg.mailbox_bindings` configured), `mailbox_bindings[target]` MUST exist")
h.assert_text(SPEC06, 30, "concrete-executor holder manifest provider-binding lookup is bypassed because self-hosted ownership satisfies target authority directly")
h.assert_text(SPEC06, 30, "non-self-hosted mail executors MUST verify BOTH")
h.assert_text(SPEC06, 173, "mandatory `executor_cfg.mailbox_bindings[target]` `(name, registration)` check for non-self-hosted providers")

BASE_ID = "d19-mc6-target-auth-self-hosted-no-manifest-admit"
base = h.find_case(BASE_ID)
cfg = base["inputs"]["executor_cfg"]
target = base["inputs"]["invocation"]["payload"]["target"]
issuer = base["inputs"]["bundle"]["grants"][0]["payload"]["issuer"]
assert cfg["self_hosted"] is True and "mailbox_bindings" not in cfg
assert {k: cfg["pin"][k] for k in ("name", "registration", "owner_policy")} == {k: issuer[k] for k in ("name", "registration", "owner_policy")}
assert target.startswith(f"mailbox:{issuer['name']}:")

OTHER = {"mailbox:id/bob:work": {"name": "id/bob", "registration": {"txid": "11" * 32, "vout": 0}}}
OWN = {target: {"name": cfg["pin"]["name"], "registration": cfg["pin"]["registration"]}}


def with_bindings(bindings: dict | None) -> dict:
    case = copy.deepcopy(base)
    if bindings is not None:
        case["inputs"]["executor_cfg"]["mailbox_bindings"] = bindings
    return case


# DEMONSTRATION: same self-hosted owner, same grant, the host also hosts another mailbox -> refused.
got = h.run_case(with_bindings(OTHER))
h.check(got == ("REFUSE", "GRANT_TARGET_UNAUTHORIZED"), "DEMONSTRATION",
        f"self_hosted owner with mailbox_bindings lacking its own target -> {got} (SPEC-06:30/:173 reading admits)")

# CONTROL: no bindings (published vector) and bindings that include the own mailbox both admit.
h.check(h.run_case(with_bindings(None)) == ("ADMIT", None), "CONTROL", BASE_ID)
h.check(h.run_case(with_bindings({**OTHER, **OWN})) == ("ADMIT", None), "CONTROL", "own mailbox bound -> ADMIT")
# CONTROL: the owner-policy pin mismatch half of H-S5-14 is pinned by a published vector.
h.check(h.run_case(h.find_case("d28-mailbox-owner-pin-mismatch")) == ("REFUSE", "GRANT_TARGET_UNAUTHORIZED"),
        "CONTROL", "d28-mailbox-owner-pin-mismatch")

h.done("H-S5-14")
