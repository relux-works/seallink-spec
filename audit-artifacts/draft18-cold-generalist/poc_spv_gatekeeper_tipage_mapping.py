#!/usr/bin/env python3
"""PoC (F-5): Gatekeeper chain-time handling contradicts PROFILE-artifact-v1 §2 item 5 ("Propagate verbatim ...
chain-observation errors ... CHAIN_TIP_STALE") and uses two different tip-age cutoffs in one admission:
verify_artifact_ticket checks the observation at risk class 2 (5400 s) but every inner verify_log_checkpoint runs at
risk class 1 (3600 s) and its CHAIN_TIP_STALE is rewritten to TICKET_PROOF_INVALID (_PROP_CP_ERRS / absent-notary /
verify_release mappings).  For 3600 < tip_age <= 5400 the reference therefore refuses a valid ticket with a
*proof* error; an implementation that follows the profile text returns CHAIN_TIP_STALE, and one that applies the
gatekeeper's class-2 cutoff consistently ADMITs.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
base = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]

def at_age(age):
    c = copy.deepcopy(base)
    ch = c["inputs"]["chain"]
    ch["tip_first_sight"] = ch["tip_header_time"]
    ch["now"] = ch["tip_header_time"] + age
    return c

res = {}
for age in (3590, 3601, 5399, 5401):
    res[age] = bss.execute_security_case(at_age(age))
    print(f"ticket, tip_age = {age:5d}s -> {res[age]}")

# What the inner call actually returned at tip_age 3601 (same verifier configuration as the runner):
c = at_age(3601)
inp = c["inputs"]
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True,
                     enabled_modules=["core", "artifact-notarization"])
ne = inp["ticket"]["notarizations"][0]
hcp = ne.get("head_checkpoint", ne.get("checkpoint"))
htx = ne.get("head_checkpoint_txid", ne.get("checkpoint_txid"))
r_in = v.verify_log_checkpoint(hcp, htx, sv.ChainView(inp["chain"]), expected_log_id=hcp["payload"]["log_id"])
print(f"inner verify_log_checkpoint(notarizations[0].head_checkpoint) at tip_age 3601 -> {r_in.verdict} {r_in.refusal_code}")
print(f"outer check_chain_observation(risk_class=2) at tip_age 3601 -> {v.check_chain_observation(sv.ChainView(inp['chain']), risk_class=2)}")

ok = (res[3590] == ("ADMIT", None) and res[3601] == ("REFUSE", "TICKET_PROOF_INVALID")
      and res[5399] == ("REFUSE", "TICKET_PROOF_INVALID") and res[5401] == ("REFUSE", "CHAIN_TIP_STALE")
      and r_in.refusal_code == "CHAIN_TIP_STALE")
print("RESULT: CONFIRMED inner CHAIN_TIP_STALE (class-1 cutoff) is rewritten to TICKET_PROOF_INVALID inside a class-2 "
      "gatekeeper admission, contradicting the normative verbatim-propagation rule" if ok else "RESULT: NOT CONFIRMED")
