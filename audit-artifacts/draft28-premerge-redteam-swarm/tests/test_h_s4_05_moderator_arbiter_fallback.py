"""H-S4-05 — Badge I, tier-3: arbiter-branch termination signed by the moderator when no arbiter_signing_policy exists.

Statement. SPEC-05 §2.3 item 3 allows a `termination_branch == "arbiter"`
statement to be signed "under explicit BIP-340 `contract.arbiter_signing_policy`
or, only when that policy is absent, `{"m": 1, "pks": [contract.moderation.moderator_key]}`",
and `registry/object-types.json` (`seallink-termination/1`) likewise lists
"explicit BIP-340 arbiter_signing_policy / moderator_key". The runner contract
`vectors/RUNNERS.md` §4.4 (`termination` row) instead describes the pipeline as
"requiring explicit BIP-340 `arbiter_signing_policy`". On a contract that has
`moderation` but no `arbiter_signing_policy`, a moderator-signed arbiter-branch
termination is admitted by the reference (fallback branch of
`verify_termination`), which the RUNNERS execution contract forbids. The owning
spec and the registry agree with the reference and no published vector pins
the fallback (only `d28-termination-moderator`, which REFUSES because an explicit
policy IS present), so this is an editorial normative contradiction (tier-3).

Rulebook citations:
- spec/SPEC-05-contracts-and-credentials.md:78 — "or, only when that policy is absent, `{"m": 1, "pks": [contract.moderation.moderator_key]}`"
- vectors/RUNNERS.md:244 — "requiring explicit BIP-340 `arbiter_signing_policy`"
- registry/object-types.json (seallink-termination/1 description) — "explicit BIP-340 arbiter_signing_policy / moderator_key"
Code citations:
- tools/seallink_verifier.py:18664-18686 (`verify_termination` arbiter branch: `arb_pol is None` -> moderator candidate, then neutrality, then ADMIT)

Inputs: deep copy of the published `d28-termination-moderator` case (contract with
both `arbiter_signing_policy` and `moderation`; moderator-signed arbiter-branch
statement -> WIRE_SIGNATURE). DEMONSTRATION removes `arbiter_signing_policy`
(contract_id re-bound, statement re-signed with the moderator key, builder label
"matrix:d26m-s10-mod"). CONTROL: the same policy-less contract, statement signed by
a non-moderator key -> WIRE_SIGNATURE; and the unmodified published case still
refuses.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

h.assert_text("spec/SPEC-05-contracts-and-credentials.md", 78,
              'or, only when that policy is absent, `{"m": 1, "pks": [contract.moderation.moderator_key]}`')
h.assert_text("vectors/RUNNERS.md", 244, "requiring explicit BIP-340 `arbiter_signing_policy`")
reg = h.load_json("registry/object-types.json")
term_desc = next(t for t in reg["types"] if t["type"] == "seallink-termination/1")["description"]
h.check("arbiter_signing_policy / moderator_key" in term_desc, "SETUP", "registry termination signer description includes moderator_key fallback")

mod_sk = sl.deterministic_privkey("matrix:d26m-s10-mod")
base = h.find_case("d28-termination-moderator")
h.check(h.run_case(copy.deepcopy(base)) == ("REFUSE", "WIRE_SIGNATURE"), "SETUP",
        "published d28-termination-moderator (explicit policy present) refuses WIRE_SIGNATURE")
h.check(base["inputs"]["contract"]["moderation"]["moderator_key"] == sl.xonly_pubkey(mod_sk), "SETUP", "moderator key label")


def policy_less(signer_sk):
    case = copy.deepcopy(base)
    inp = case["inputs"]
    inp["contract"].pop("arbiter_signing_policy")
    tp = dict(inp["termination"]["payload"], contract_id=sl.object_id(inp["contract"]))
    assert tp["termination_branch"] == "arbiter"
    inp["termination"] = sl.sign_envelope(tp, [signer_sk])
    return case


demo = h.run_case(policy_less(mod_sk))
h.check(demo == ("ADMIT", None), "DEMONSTRATION",
        f"moderation present, arbiter_signing_policy absent, moderator-signed arbiter branch -> {demo}; "
        "SPEC-05:78 + registry permit it, RUNNERS.md:244 requires an explicit arbiter_signing_policy")

ctrl = h.run_case(policy_less(sl.deterministic_privkey("s4-audit:not-the-moderator")))
h.check(ctrl == ("REFUSE", "WIRE_SIGNATURE"), "CONTROL", f"same contract, non-moderator signer -> {ctrl}")

h.done("H-S4-05")
