"""H-S4-11 — Badge II, tier-3: provisional gossip veto vs LOG_COMPROMISED precedence in the Gatekeeper is under-specified.

Statement. PROFILE-artifact-v1 §2 step 2 says a verified provisional gossip
revocation makes the Gatekeeper "Return `ARTIFACT_POLICY_DENIED` with zero
log-head writes" (unless a newer verified reinstatement supersedes it), and the
fixed Gatekeeper stage order in `vectors/RUNNERS.md` §3.3 (which "MUST evaluate
stages in this fixed order (returning the first refusal)") places
"same-lineage provisional gossip deny-wins" BEFORE "ALL trusted notarizations".
Read literally, a ticket carrying a valid gossip veto for notary A and a
notarization from notary B whose log is durably `LOG_COMPROMISED` refuses
`ARTIFACT_POLICY_DENIED`. PROFILE step 4's deterministic-precedence sentence
("returns `LOG_COMPROMISED` whenever any entry raises it") is written only for a
"fail" claim veto, and step 5 only protects `LOG_COMPROMISED` from *non-veto*
errors. The reference defers every gossip veto until after the notarization
scan, so `LOG_COMPROMISED` wins. Two clean-room readings therefore give
different refusal codes for the same ticket; RUNNERS §3.3 defers to the profile,
but the profile states no gossip-vs-LOG_COMPROMISED rule, and no published
vector combines the two.

Rulebook citations:
- profiles/PROFILE-artifact-v1.md:30 — "Return `ARTIFACT_POLICY_DENIED` with zero log-head writes unless policy allows reinstatement"
- profiles/PROFILE-artifact-v1.md:36 — "when one trusted notarization carries a verified `\"fail\"` veto and another, in any order, raises `LOG_COMPROMISED`, `LOG_COMPROMISED` wins"
- profiles/PROFILE-artifact-v1.md:42 — "Propagate verbatim (NEVER masked by non-veto errors)"
- vectors/RUNNERS.md:178 — "MUST evaluate stages in this fixed order (returning the first refusal)"
- vectors/RUNNERS.md:192 — "-> same-lineage provisional gossip deny-wins -> `release` (...) -> ALL trusted notarizations (global deny-wins ...)"
Code citations:
- tools/seallink_verifier.py:16759-16798 (gossip vetoes are authenticated and only collected)
- tools/seallink_verifier.py:16746-16757, 17009, 17055, 17092 (`_PROPAGATE_HARD_ERRS` incl. LOG_COMPROMISED return immediately inside the notarization scan)
- tools/seallink_verifier.py:17277-17286 (gossip veto applied only after every notarization/absent proof)

Inputs: deep copy of the published `d11-artf-provisional-gossip-deny-wins-refuse`
(hardened 2-of-2 ticket; valid target: gossip revocation by trusted notary
id/nlog1-op -> ARTIFACT_POLICY_DENIED), plus a JournalSeed carrying a durable
`LOG_COMPROMISED` closure on the pinned log of the second trusted notary
(id/nlog2-op), using the RUNNERS §2.2 "log:<log_id>" closure key.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

P = "profiles/PROFILE-artifact-v1.md"
h.assert_text(P, 30, "Return `ARTIFACT_POLICY_DENIED` with zero log-head writes unless policy allows reinstatement")
h.assert_text(P, 36, "raises `LOG_COMPROMISED`, `LOG_COMPROMISED` wins")
h.assert_text(P, 42, "**Propagate verbatim (NEVER masked by non-veto errors):** `LOG_COMPROMISED`")
h.assert_text("vectors/RUNNERS.md", 178, "MUST evaluate stages in this fixed order (returning the first refusal)")
h.assert_text("vectors/RUNNERS.md", 192, "-> same-lineage provisional gossip deny-wins -> `release` (longest-prefix")
h.assert_text("vectors/RUNNERS.md", 192, ") -> ALL trusted notarizations (global deny-wins")

base = h.find_case("d11-artf-provisional-gossip-deny-wins-refuse")
inp = base["inputs"]
n1, n2 = inp["policy"]["trusted_notaries"][:2]
gossip_issuer = inp["provisional_revocations"][0]["payload"]["issuer"]
present = [n["notary_act"]["payload"]["notary"]["name"] for n in inp["ticket"]["notarizations"]]
h.check(gossip_issuer["name"] == n1["notary_pin"]["name"] and n2["notary_pin"]["name"] != n1["notary_pin"]["name"]
        and n2["notary_pin"]["name"] in present,
        "SETUP", f"gossip veto by {n1['notary_pin']['name']}; second trusted notary {n2['notary_pin']['name']} has a notarization in the ticket")
lid2 = n2["log_id"]


def variant(gossip: bool, compromised: bool):
    case = copy.deepcopy(base)
    ci = case["inputs"]
    journal = {"journal_id": "5a" * 32}
    if compromised:
        journal["closures"] = {f"log:{lid2}": {
            "cause": "LOG_COMPROMISED", "observed_at": ci["chain"]["now"], "observed_height": ci["chain"]["tip_height"],
            "subject": {"log_id": lid2, "role": "notary", "subject_kind": "log"},
        }}
    ci["journal"] = journal
    if not gossip:
        ci.pop("provisional_revocations")
    return h.run_case(case)


demo = variant(gossip=True, compromised=True)
h.check(demo == ("REFUSE", "LOG_COMPROMISED"), "DEMONSTRATION",
        f"valid gossip veto (notary 1) + durably compromised log (notary 2) -> {demo}; PROFILE:30 step 2 + RUNNERS:178/192 "
        "fixed stage order yield ARTIFACT_POLICY_DENIED, PROFILE:36 precedence (written for 'fail' only) yields LOG_COMPROMISED")

c1 = variant(gossip=True, compromised=False)
c2 = variant(gossip=False, compromised=True)
c3 = variant(gossip=False, compromised=False)
h.check(c1 == ("REFUSE", "ARTIFACT_POLICY_DENIED") and c2 == ("REFUSE", "LOG_COMPROMISED") and c3 == ("ADMIT", None),
        "CONTROL", f"gossip only -> {c1}; compromised log only -> {c2}; neither -> {c3}")

h.done("H-S4-11")
