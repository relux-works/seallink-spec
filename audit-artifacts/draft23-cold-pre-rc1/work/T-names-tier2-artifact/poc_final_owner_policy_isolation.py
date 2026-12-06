#!/usr/bin/env python3
"""PoC T-08 (LOW): vector `d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none` claims that omitting
final_owner_policy after a trailing rotation fails the terminal check, but its expected_owner_policy is the OLD
policy P1, so it refuses regardless of omission; `d19-mc4-t2-page1-cold-rotation-exact-2-updates-admit` omits
final_owner_policy after a trailing rotation and ADMITs.  The text (PROFILE:70 "enforce final_owner_policy ==
expected_owner_policy", PROFILE:71 derivation list "... or expected_owner_policy when unrotated") never states how
the post-rotation policy is obtained when the optional page field is omitted.
Variant: the omitted-case page with expected_owner_policy = P2 (the policy the sibling vector reveals) -> text-derived
(compiled-spk identity) ADMIT, i.e. the vector does not pin omission.  Also counts caller expected_cursor inputs in
an unreachable state (writer_verified=false & tip_value_validated=true at entries_seen=1)."""
import json, gzip, os, sys, copy
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2verify as T
cs = {c["id"]: c for c in json.load(gzip.open(os.path.join(W, "tier2_cases.json.gz"), "rt"))}
om = cs["d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none"]
ad = cs["d14-b08-tier2-terminal-trailing-rotation-final-policy-admit"]
ex2 = cs["d19-mc4-t2-page1-cold-rotation-exact-2-updates-admit"]
P1 = om["inputs"]["expected_cursor"]["owner_policy"]; P2 = ad["inputs"]["page"]["final_owner_policy"]
print("omitted case: note =", om["note"][:150])
print("  expected_owner_policy == cursor policy P1:", om["inputs"]["expected_owner_policy"] == P1, "| page has final_owner_policy:", "final_owner_policy" in om["inputs"]["page"])
print("  published -> text-derived:", T.verify(om["inputs"], om["module"])[:2])
var = copy.deepcopy(om); var["inputs"]["expected_owner_policy"] = P2
v = T.verify(var["inputs"], var["module"])
print("  same page, expected_owner_policy=P2 (no final_owner_policy) -> text-derived:", v[:2])
print("exact-2 sibling: page has final_owner_policy:", "final_owner_policy" in ex2["inputs"]["page"], "| expected:", ex2["expected_verdict"], "| text-derived:", T.verify(ex2["inputs"], ex2["module"])[:2])
unreach = [c["id"] for c in cs.values() if isinstance(c["inputs"].get("expected_cursor"), dict)
           and c["inputs"]["expected_cursor"].get("writer_verified") is False and c["inputs"]["expected_cursor"].get("tip_value_validated") is True
           and c["inputs"]["expected_cursor"].get("entries_seen") == 1]
print("expected_cursor inputs in unreachable (wv=false, tvv=true, entries_seen=1) state:", len(unreach), unreach[:4])
conf = v[:2] == ("ADMIT", None) and om["inputs"]["expected_owner_policy"] == P1 and "final_owner_policy" not in ex2["inputs"]["page"]
print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED", "the 'omitted-final-policy' vector refuses only because expected_owner_policy is the pre-rotation policy; omission itself is ADMIT-compatible (sibling exact-2 row), so the omission rule is neither stated nor isolated" if conf else ""))
sys.exit(0 if conf else 1)
