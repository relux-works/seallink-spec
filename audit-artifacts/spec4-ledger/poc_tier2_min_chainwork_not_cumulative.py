#!/usr/bin/env python3
"""PoC (MEDIUM): the mainnet "height == 0 + minimum_chainwork" anchor is a per-page threshold, never a cumulative one.

Claim under test (profiles/PROFILE-artifact-v1.md §3, line 46):
    "Never waive trusted_checkpoint at height == 0 without verifying cumulative chainwork >= minimum_chainwork,
     preventing low-difficulty ASIC chain forgeries from genesis."

Reality (tools/seallink_verifier.py):
  * line 8016/8070: `total_chainwork` is summed over the headers of THIS page only;
  * line 8076: it is compared with `minimum_chainwork` only when `trusted_checkpoint is None`;
  * lines 8080-8086 + schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint: the hand-over object
    `next_header_checkpoint` has no chainwork member, so accumulated work cannot be carried to the next page;
  * schemas/profile-artifact.schema.json Tier2NameHistoryPage.headers.maxItems == 5000.
Consequences:
  (1) the threshold constrains at most the first 5000 headers after genesis; every later page is verified against a
      self-derived checkpoint with NO chainwork requirement (shown below: minimum_chainwork = 2**200 is ignored);
  (2) the largest chainwork ANY consensus-valid 5000-header page starting at the Namecoin genesis can carry is about
      2**55.6 (difficulty 512 at genesis, at most x4 at heights 2016 and 4032) — while Namecoin Core nc28.0 itself pins
      nMinimumChainWork ~ 2**94. So a threshold that means anything can never be met by the honest chain (the mode is
      unusable), and every threshold that CAN be met costs an attacker <= 2**55.6 hashes (minutes on one SHA-256d ASIC).

Honest limitation: a complete forged mainnet page needs ~2**41 hashes per header and is not mined here; (1) is executed
against the repository's own mainnet genesis vector, (2) is computed with the reference retarget code. Exit 0 == reproduced.
"""
from __future__ import annotations

import copy
import json
import math
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASES = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]}
base = CASES["d16-b09-tier2-mainnet-height0-exact-work-admit"]["inputs"]
page1, pol, now = base["page"], base["expected_owner_policy"], base["current_time"]
W = int(base["minimum_chainwork"])
v = sv.Tier1Verifier(pinned_network="main", enabled_modules={"core", "artifact-notarization"})
ok = True


def vd(r: sv.VerifierResult) -> str:
    return f"{r.verdict}/{r.refusal_code}"


print("== (1) the threshold binds page 1 only")
r_ok = v.verify_tier2_name_history_page(page1, pol, trusted_checkpoint=None, current_time=now, minimum_chainwork=W)
r_lo = v.verify_tier2_name_history_page(page1, pol, trusted_checkpoint=None, current_time=now, minimum_chainwork=W + 1)
r_zero = v.verify_tier2_name_history_page(page1, pol, trusted_checkpoint=None, current_time=now, minimum_chainwork=0)
print(f"  page 1 (mainnet genesis header), minimum_chainwork = W = 2**{math.log2(W):.2f}        -> {vd(r_ok)}")
print(f"  control: minimum_chainwork = W + 1                                          -> {vd(r_lo)}")
print(f"  control: minimum_chainwork = 0 and no checkpoint                            -> {vd(r_zero)}")
ok &= r_ok.verdict == "ADMIT" and r_lo.refusal_code == "TICKET_PROOF_INVALID" and r_zero.refusal_code == "TICKET_PROOF_INVALID"

ckpt = r_ok.details["next_header_checkpoint"]
print(f"  hand-over object returned by page 1: {sorted(ckpt)}   (no chainwork member)")
ok &= not any("work" in k for k in ckpt)
schema = json.loads((ROOT / "schemas" / "profile-artifact.schema.json").read_text())["$defs"]
thc_props = sorted(schema["TrustedHeaderCheckpoint"]["properties"])
max_headers = schema["Tier2NameHistoryPage"]["properties"]["headers"]["maxItems"]
print(f"  TrustedHeaderCheckpoint schema members: {thc_props}; Tier2NameHistoryPage.headers.maxItems = {max_headers}")
ok &= not any("work" in k for k in thc_props) and max_headers == 5000

page2 = copy.deepcopy(page1)  # the continuation page starts at the checkpoint header (here: a header-only bridging page)
r_p2 = v.verify_tier2_name_history_page(page2, pol, trusted_checkpoint=ckpt, current_time=now, minimum_chainwork=2 ** 200)
print(f"  continuation page under the page-1 checkpoint with minimum_chainwork = 2**200 -> {vd(r_p2)}   "
      f"(threshold silently ignored)")
ok &= r_p2.verdict == "ADMIT"

print()
print("== (2) the most chainwork any consensus-valid 5000-header page from the Namecoin genesis can carry")
bits = int.from_bytes(bytes.fromhex(page1["headers"][0]["header_hex"])[72:76], "little")
work = lambda b: (1 << 256) // (sl.bits_to_target(b) + 1)  # noqa: E731
total, cur = 0, bits
for h in range(0, max_headers):
    if h and h % 2016 == 0:
        # fastest possible difficulty increase: actual_timespan clamped to the minimum (x4 harder per retarget)
        cur = sl.compute_namecoin_next_bits(cur, 0, 0, network="main")
    total += work(cur)
core_min = int("000000000000000000000000000000000000000046d80250c23dc3262365e60c", 16)  # nc28.0 chainparams.cpp:144
print(f"  genesis nBits = {bits:08x} (work/header = 2**{math.log2(work(bits)):.2f}); bits after max-rate retargets: {cur:08x}")
print(f"  upper bound of page-1 chainwork            = 2**{math.log2(total):.2f}")
print(f"  Namecoin Core nc28.0 nMinimumChainWork      = 2**{math.log2(core_min):.2f}")
print(f"  => any minimum_chainwork > 2**{math.log2(total):.2f} can never ADMIT (honest sync impossible);")
print(f"     any minimum_chainwork that can ADMIT costs a forger <= {total:.3e} hashes "
      f"(~{total / 2e14 / 60:.1f} min on one 200 TH/s SHA-256d ASIC)")
ok &= total < core_min and math.log2(total) < 56

print()
if ok:
    print("[CONFIRMED] minimum_chainwork is enforced per page (<= 5000 headers) and is not carried by next_header_checkpoint; "
          "the genesis anchor is either unsatisfiable or forgeable for <= 2**55.6 hashes")
    sys.exit(0)
print("[NOT-REPRODUCED]")
sys.exit(1)
