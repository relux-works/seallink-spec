#!/usr/bin/env python3
"""PoC: RUNNERS.md §3.3 "fixed normative validation order" for verify_owner_command and
verify_auth_challenge contradicts SPEC-03 §5/§6 and the reference verifier/vectors (SL-ARCH-010).

(1) Owner command replayed AFTER expiry: RUNNERS §3.3 + SPEC-03 §6 put the time window
    (INVOKE_TIME_INVALID) before nonce anti-replay (INVOKE_REPLAY); reference returns INVOKE_REPLAY.
(2) Owner command to a foreign service with a wrong-genesis chain: RUNNERS §3.3 puts
    network/genesis + chain observation BEFORE the foreign-verifier ban; reference returns
    DEVICE_UNAUTHORIZED first.
(3) Auth challenge replay: RUNNERS §3.3 says "nonce anti-replay (INVOKE_REPLAY)"; SPEC-03 §5 and
    the shipped vectors (d14-b11..., d17-bs3...) require AUTH_CHALLENGE_INVALID.
(4) Provisional (unnamed) auth challenge on an unhealthy chain (0 healthy comparison peers):
    RUNNERS §3.3 requires check_chain_observation before journal -> CHAIN_UNHEALTHY;
    reference (and SPEC-03 §5.1 which only mandates clock_watermark) ADMITs.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402,F401
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
runners_md = open(a.repo + "/vectors/RUNNERS.md", encoding="utf-8").read()
confirmed = []

# (1) owner-command replay after expiry
c1 = copy.deepcopy(cases["d14-b11-owner-command-durable-nonce-replay-across-restart"])
st = c1["inputs"]["steps"][2]
exp = st["command"]["payload"]["exp"]
st["chain"]["now"] = exp  # now == exp -> outside [iat, exp)
st["want_verdict"], st["want_refusal"] = "REFUSE", "INVOKE_TIME_INVALID"  # order per SPEC-03 §6 / RUNNERS §3.3
r1 = bss.execute_security_case(c1)
print("(1) replayed+expired owner-command, want INVOKE_TIME_INVALID per RUNNERS §3.3 ->", r1)
if r1[0] == "REFUSE" and "INVOKE_REPLAY" in str(r1[1]):
    confirmed.append("owner-command: nonce checked before time window (INVOKE_REPLAY vs INVOKE_TIME_INVALID)")

# (2) foreign service + chain/genesis mismatch (wrong pinned genesis on the verifier side)
c2 = copy.deepcopy(cases["branch-oc-foreign-service-refused"])
c2["inputs"]["chain"]["genesis"] = "11" * 32  # chain view of a different ledger -> CHAIN_MISMATCH expected first
r2 = bss.execute_security_case(c2)
print("(2) foreign-service owner-command on mismatched chain, RUNNERS order wants CHAIN_MISMATCH ->", r2)
c2b = copy.deepcopy(c2); c2b["inputs"]["is_foreign_service"] = False
r2b = bss.execute_security_case(c2b)
print("    control: same chain, is_foreign_service=False ->", r2b)
if r2 == ("REFUSE", "DEVICE_UNAUTHORIZED") and r2b == ("REFUSE", "CHAIN_MISMATCH"):
    confirmed.append("owner-command: foreign ban precedes network/genesis+chain observation")

# (3) auth-challenge / auth-upgrade nonce replay code
r3a = bss.execute_security_case(copy.deepcopy(cases["d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay"]))
r3b = bss.execute_security_case(copy.deepcopy(cases["d17-bs3-cross-purpose-nonce-reuse-refuse"]))
print("(3) shipped vectors: auth-upgrade replay ->", r3a, "| expected code in vector step:",
      cases["d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay"]["inputs"]["steps"][2]["want_refusal"],
      "| cross-purpose reuse ->", r3b)
says_invoke_replay = "nonce anti-replay (`INVOKE_REPLAY`)" in runners_md
print("    RUNNERS.md §3.3 contains 'nonce anti-replay (`INVOKE_REPLAY`)' for auth_challenge/auth_upgrade:", says_invoke_replay)
if says_invoke_replay and cases["d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay"]["inputs"]["steps"][2]["want_refusal"] == "AUTH_CHALLENGE_INVALID":
    confirmed.append("auth-challenge/upgrade replay: RUNNERS says INVOKE_REPLAY, vectors+SPEC-03 say AUTH_CHALLENGE_INVALID")

# (4) provisional auth challenge with zero healthy comparison peers
c4 = copy.deepcopy(cases["bnd-auth-challenge-ttl-exact-120-admit"])
c4["inputs"]["chain"]["comparison_peers"] = []
c4["inputs"]["chain"]["in_ibd"] = True
r4 = bss.execute_security_case(c4)
print("(4) provisional auth-challenge, node in IBD + 0 healthy peers, RUNNERS order wants CHAIN_UNHEALTHY ->", r4)
c4b = copy.deepcopy(cases["d13-c2-auth-salted-bip340-audience-admit"])
c4b["inputs"]["chain"]["comparison_peers"] = []
c4b["inputs"]["chain"]["in_ibd"] = True
r4b = bss.execute_security_case(c4b)
print("    control: NAMED auth-challenge on same unhealthy chain ->", r4b)
if r4 == ("ADMIT", None) and r4b == ("REFUSE", "CHAIN_UNHEALTHY"):
    confirmed.append("provisional auth-challenge ADMITs where RUNNERS §3.3 mandates check_chain_observation first")

# (5) migration activate: SPEC-07 §2.2 step 4 + RUNNERS §3.3 say local_executor_pin is checked FIRST
c5 = copy.deepcopy(cases["d18-dec6-migration-label-matched-admit"])
c5["inputs"]["local_executor_pin"] = None            # omitted pin -> GRANT_EXECUTOR_MISMATCH "FIRST"
c5["inputs"]["chain"]["in_ibd"] = True               # unhealthy reading node
r5 = bss.execute_security_case(c5)
print("(5) migration activate, pin omitted + unhealthy node, SPEC-07 'pin FIRST' wants GRANT_EXECUTOR_MISMATCH ->", r5)
if r5 == ("REFUSE", "CHAIN_UNHEALTHY"):
    confirmed.append("migration: local_executor_pin checked after chain observation/journal, not FIRST")

for cf in confirmed:
    print("  *", cf)
if len(confirmed) >= 3:
    print("RESULT: CONFIRMED RUNNERS.md §3.3 / SPEC prose validation order for owner_command/auth_challenge/migration contradicts SPEC-03 + reference + vectors (%d divergences)" % len(confirmed))
else:
    print("RESULT: NOT CONFIRMED")
