#!/usr/bin/env python3
"""PoC (F-2): the "Tier-2 SPV Gatekeeper" of PROFILE-artifact-v1 is not a complete verification procedure.

Part A  seallink-ticket/1 cannot be verified by a light (Tier-2) or offline gatekeeper:
        verify_artifact_ticket hard-requires a live Tier-1 observation (txindex, comparison peer, tip_age <= 5400 s),
        the closed ArtifactTicket schema carries only bare anchor txids (no headers / Merkle branches), and nothing
        consumes verify_tier2_name_history_page output -- while SPEC-02 §1.1 permits Tier 2 for artifact-notarization
        and registry/object-types.json calls the ticket "Offline-verifiable".
Part B  a Tier-2 page is never bound to the mandatory current_time: an arbitrarily old page (or a prefix page that
        stops before a later transfer) is ADMITted, so "unconditional tip liveness & expiry" is relative to a
        presenter-chosen tip and the profile gives no k>=2 reconciliation rule.
"""
import argparse
import ast
import copy
import inspect
import json
import sys
import textwrap

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

ok = True
cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
base = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]

print("=== Part A: ticket verification needs a live Tier-1 node ===")
r0 = bss.execute_security_case(copy.deepcopy(base))
print(f"[A0] baseline hardened 2-of-3 ticket (Tier-1 ChainView)                -> {r0}")
ok &= r0 == ("ADMIT", None)

def mut(fn):
    c = copy.deepcopy(base)
    fn(c["inputs"]["chain"])
    return bss.execute_security_case(c)

r1 = mut(lambda ch: ch.__setitem__("txindex", False))
print(f"[A1] light client: no txindex                                         -> {r1}")
r2 = mut(lambda ch: ch.__setitem__("comparison_peers", []))
print(f"[A2] offline / no comparison peer                                    -> {r2}")
def later(ch):
    ch["now"] = ch["tip_header_time"] + 5401          # same ticket verified 90 min after the snapshot (offline media)
r3 = mut(later)
print(f"[A3] same bundle verified offline 5401 s later                        -> {r3}")
ok &= r1 == ("REFUSE", "CHAIN_UNHEALTHY") and r2 == ("REFUSE", "CHAIN_UNHEALTHY") and r3 == ("REFUSE", "CHAIN_TIP_STALE")

schema = json.load(open(a.repo + "/schemas/profile-artifact.schema.json"))
for dname in ("ArtifactTicket", "NotarizationTicketEntry", "AbsentNotaryProof"):
    d = schema["$defs"][dname]
    tprops = sorted(d["properties"])
    spv_like = [p for p in tprops if any(s in p for s in ("header", "branch", "merkle", "spv", "tier2", "auxpow", "name_history"))]
    print(f"[A4] {dname}: additionalProperties={d['additionalProperties']}, SPV-capable members: {spv_like or 'NONE'}; "
          f"chain anchors are bare Hex64 txids: {[p for p in tprops if p.endswith('_txid')]}")
    ok &= not spv_like and d["additionalProperties"] is False

sig = inspect.signature(sv.Tier1Verifier.verify_artifact_ticket)
src = textwrap.dedent(inspect.getsource(sv.Tier1Verifier.verify_artifact_ticket))
calls = {n.func.attr for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
print(f"[A5] verify_artifact_ticket params: {list(sig.parameters)[1:]}")
print(f"[A5] verify_artifact_ticket calls check_chain_observation: {'check_chain_observation' in calls}; "
      f"calls verify_tier2_name_history_page: {'verify_tier2_name_history_page' in calls}")
ok &= "check_chain_observation" in calls and "verify_tier2_name_history_page" not in calls
reg = json.load(open(a.repo + "/registry/object-types.json"))
tdesc = next(t["description"] for t in reg["types"] if t["type"] == "seallink-ticket/1")
print(f"[A6] registry/object-types.json seallink-ticket/1: '{tdesc[:60]}...'")
ok &= tdesc.startswith("Offline-verifiable")

print("\n=== Part B: Tier-2 page freshness is presenter-chosen ===")
fx = json.load(open(a.repo + "/conformance/traces-regtest/trace-07-tier2-spv-fixture.json"))
K, M = fx["expected_initial_owner_policy"], fx["expected_final_owner_policy"]
tc = fx["trusted_checkpoint"]
v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=fx["genesis"], enforce_schemas=True,
                     require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
page = fx["full_page"]
last_ntime = 1796205208                    # nTime of headers[-1] (height 661)
TEN_YEARS = 10 * 365 * 86400
r = v.verify_tier2_name_history_page(page, K, trusted_checkpoint=tc, current_time=last_ntime + TEN_YEARS)
print(f"[B1] full page, current_time = tip nTime + 10 years (name long expired: D=30) -> {r.verdict} {r.refusal_code}; "
      f"verified_tip_height={r.details.get('verified_tip_height') if r.details else None}")
ok &= r.verdict == "ADMIT"

# Prefix page that stops at height 658, i.e. BEFORE the K -> 2-of-2 transfer confirmed at 659.
pre = copy.deepcopy(page)
pre["headers"] = [h for h in pre["headers"] if h["height"] <= 658]
pre["updates"] = pre["updates"][:2]
pre["has_more"] = False
r = v.verify_tier2_name_history_page(pre, K, trusted_checkpoint=tc, current_time=last_ntime)
fop = (r.details or {}).get("final_owner_policy")
print(f"[B2] prefix page withholding the 659 transfer, current_time = real tip time -> {r.verdict} {r.refusal_code}; "
      f"final_owner_policy == pre-transfer K: {fop == K}")
ok &= r.verdict == "ADMIT" and fop == K

# Tier-1 has a tip-age rule for the very same situation (CHAIN_TIP_STALE); Tier-2 has none.
t1 = mut(lambda ch: ch.__setitem__("now", ch["tip_header_time"] + TEN_YEARS))
print(f"[B3] Tier-1 analogue (tip header 10 years old)                       -> {t1}")
ok &= t1[1] == "CHAIN_TIP_STALE"
print(f"[B4] Tier-2 result members (no registration outpoint, no tip-age/staleness signal): {sorted(r.details)}")

print("RESULT: CONFIRMED Tier-2 gatekeeper path is incomplete (ticket needs live Tier-1, Tier-2 output unconsumed, "
      "page freshness unbound to current_time)" if ok else "RESULT: NOT CONFIRMED")
