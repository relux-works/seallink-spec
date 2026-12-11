"""D2 PoC (D27-FIX-08 / PROFILE-artifact-v1:29): dot-segment policy refusal moved to "closed GatekeeperPolicy schema
validation -> WIRE_MEMBER", but PROFILE-artifact-v1:29 and RUNNERS.md:188 order journal continuity FIRST, then chain
observation, THEN closed GatekeeperPolicy validation, THEN ticket wire; the reference verify_artifact_ticket validates
ticket wire + GatekeeperPolicy schema BEFORE chain binding / journal continuity / chain observation.

Base row: S2 d24-fix11-f26-gatekeeper-dot-prefix-refuse (pinned WIRE_MEMBER). Alter ONE input so a continuity or
observation failure ALSO holds; text-prescribed result is the continuity/observation code, reference returns WIRE_MEMBER.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

PA, RU = "profiles/PROFILE-artifact-v1.md", "vectors/RUNNERS.md"
d2lib.assert_text(PA, 29, "`journal.check_continuity()` MUST run FIRST (`JOURNAL_LOST` / `JOURNAL_FENCED`), followed immediately by `check_chain_observation()`")
d2lib.assert_text(PA, 29, "rejected at closed `GatekeeperPolicy` schema validation in `schemas/profile-artifact.schema.json` -> **`WIRE_MEMBER`**")
d2lib.assert_text(RU, 188, "Optional-module gate -> `journal.check_continuity()` -> `check_chain_observation(risk_class=1 if hardened else 2)`")
d2lib.assert_text(RU, 188, "-> closed `GatekeeperPolicy` (`ActorRegistrationPin`) + `bootstrap_expires_at` + duplicate `trusted_notaries` -> Wire (`seallink-ticket/1`")

base = d2lib.case(2, "d24-fix11-f26-gatekeeper-dot-prefix-refuse")
assert d2lib.pinned(base) == ("REFUSE", "WIRE_MEMBER")
print("base pinned", d2lib.pinned(base), "got", d2lib.run(base))

FENCED_J = {"journal_id": "d2" * 32, "write_token_active": False}

# control: valid policy (dot segment removed) + fenced journal -> continuity refusal is live in the reference
ctl = copy.deepcopy(base)
for tri in ctl["inputs"]["policy"].get("trusted_release_issuers", []):
    tri["allowed_product_prefixes"] = [p for p in tri["allowed_product_prefixes"] if ".." not in p.split("/") and "." not in p.split("/")] or ["org.example/"]
ctl["inputs"]["journal"] = copy.deepcopy(FENCED_J)
got_ctl = d2lib.run(ctl)
print("control (clean policy + fenced journal):", got_ctl)

a = copy.deepcopy(base)
a["inputs"]["journal"] = copy.deepcopy(FENCED_J)
got_a = d2lib.run(a)
print("a: dot-segment policy + fenced journal -> text JOURNAL_FENCED, reference", got_a)

b = copy.deepcopy(base)
b["inputs"]["chain"]["in_ibd"] = True
got_b = d2lib.run(b)
ctl_b = copy.deepcopy(ctl)
ctl_b["inputs"].pop("journal")
ctl_b["inputs"]["chain"]["in_ibd"] = True
print("b: dot-segment policy + node in IBD -> text CHAIN_UNHEALTHY (observation precedes policy), reference", got_b,
      "| control clean policy + IBD:", d2lib.run(ctl_b))

confirmed = got_ctl == ("REFUSE", "JOURNAL_FENCED") and got_a == ("REFUSE", "WIRE_MEMBER") and got_b == ("REFUSE", "WIRE_MEMBER")
d2lib.verdict(confirmed, "reference refuses WIRE_MEMBER (policy schema) where PROFILE-artifact-v1:29 / RUNNERS.md:188 order continuity/observation first")
