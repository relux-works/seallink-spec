#!/usr/bin/env python3
"""PoC (noted, not freeze-blocking): one block producer controls nTime within (MTP, now + 7200] (nc28.0
validation.cpp ContextualCheckBlockHeader: time-too-old / MAX_FUTURE_BLOCK_TIME).  SPEC-02 §4 item 3 makes every
Tier-1 verifier refuse a consensus-valid, freshly first-seen tip when (a) nTime > now + S (S = 600) or
(b) now - nTime > cutoff (tip_age = max(now - header_time, now - first_sight)), while the Tier-2 page verifier in the
same spec accepts nTime up to now + 7200.  Drives the real check_chain_observation on the hardened ticket fixture.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
base = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]

def run(header_dt: int, risk_note: str):
    c = copy.deepcopy(base)
    ch = c["inputs"]["chain"]
    ch["tip_header_time"] = ch["now"] + header_dt     # miner-chosen nTime of the (just first-seen) tip
    ch["tip_first_sight"] = ch["now"] - 5             # tip observed 5 s ago: genuinely fresh
    r = bss.execute_security_case(c)
    print(f"tip nTime = now {header_dt:+6d}s ({risk_note}) -> {r}")
    return r

r0 = run(-10, "honest")
r1 = run(+601, "consensus-valid future stamp <= now+7200")
r2 = run(+7199, "consensus-valid future stamp")
r3 = run(-5401, "consensus-valid if > MTP(11); Gatekeeper risk class 2")
ok = r0[0] == "ADMIT" and r1 == ("REFUSE", "CHAIN_CLOCK_ERROR") and r2 == ("REFUSE", "CHAIN_CLOCK_ERROR") and r3 == ("REFUSE", "CHAIN_TIP_STALE")
print("RESULT: CONFIRMED a single block producer can make every Tier-1 gatekeeper refuse until the next block" if ok
      else "RESULT: NOT CONFIRMED")
