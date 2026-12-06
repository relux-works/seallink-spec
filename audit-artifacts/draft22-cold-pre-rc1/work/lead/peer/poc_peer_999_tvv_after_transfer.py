#!/usr/bin/env python3
"""Go-only row: `d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit` (security-conformance.json:999).
Text: profiles/PROFILE-artifact-v1.md:71 "non-owner-authored updates (… ownership transfer `owner_rotated == true` …) render
values and SLNK frames completely inert … (setting `writer_verified = false` and `tip_value_validated = false` until a
subsequent owner-authored OP_NAME_UPDATE restores …)"; :68 "independently verifies exact equality against
page.next_cursor.tip_value_validated (TICKET_PROOF_INVALID on mismatch — an untrusted page MUST NEVER spoof
tip_value_validated)". The page's only update is an ownership transfer (expect_owner_authored=[False], owner policy
key -> 2-of-2 multisig) yet page.next_cursor.tip_value_validated == true and the vector expects ADMIT.
Probe: reference verdict on the published case and with next_cursor.tip_value_validated=false."""
import sys
from ref_probe_lib import cases, run, variant
cid = "d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit"
c = cases()[cid]; inp = c["inputs"]; nc = inp["page"]["next_cursor"]
print("expect_owner_authored:", inp.get("expect_owner_authored"), "| cursor policy", inp["expected_cursor"]["owner_policy"]["kind"], "->", nc["owner_policy"]["kind"])
print("next_cursor writer_verified/tip_value_validated:", nc["writer_verified"], nc["tip_value_validated"], "| expected:", c["expected_verdict"], c.get("expected_refusal"))
ref = run(c)
alt = variant(cid, lambda x: x["inputs"]["page"]["next_cursor"].__setitem__("tip_value_validated", False))
print("reference published:", ref, "| with next_cursor.tip_value_validated=false (text-derived):", alt)
conf = ref[0] == "ADMIT" and alt[0] == "REFUSE" and nc["tip_value_validated"] is True and inp.get("expect_owner_authored") == [False]
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} reference keeps tip_value_validated=true across an ownership transfer (PROFILE:71 says reset to false); text-derived cursor -> {alt}")
sys.exit(0 if conf else 1)
