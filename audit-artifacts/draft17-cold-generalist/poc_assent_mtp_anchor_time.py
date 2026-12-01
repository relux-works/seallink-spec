#!/usr/bin/env python3
"""PoC: anchored-contract assent freshness is evaluated against the anchor tx `block_time`,
which the reference adapter fills with BIP-113 MTP (tools/nc_rpc_adapter.py:756-758), while
SPEC-05 §2.2 (spec/SPEC-05-contracts-and-credentials.md:46) only says "confirmed block_time"
and SPEC-02 §2.2 never defines ChainViewTx.block_time (Namecoin RPC `blocktime` = header nTime).

Consequences demonstrated on the reference verifier with an otherwise-ADMIT vector:
  (a) honest flow: parties sign assents with issued_at = wall-clock now and anchor 0x07 in the
      next block.  MTP(anchor block) ~= header_time - ~5 block intervals  <  issued_at
      => CONTRACT_ASSENT_INVALID forever for that anchor (anchor time is immutable).
  (b) two conformant adapters (MTP vs RPC `blocktime`) give different verdicts on identical chain data.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_assent_mtp_anchor_time.py
"""
import copy, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

cases = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
base = next(c for c in cases if c["id"] == "d7-r1c-multi-ward-contract-assents-admit")
issued_at = base["inputs"]["assents"][0]["payload"]["issued_at"]

def run(anchor_time):
    c = copy.deepcopy(base)
    c["inputs"]["anchor_time"] = anchor_time
    if c.get("module") == "core" and "enabled_modules" not in c["inputs"]:
        c["inputs"]["enabled_modules"] = ["core"]
    return bss.execute_security_case(c, require_jsonschema=True)

BLOCK = 600                     # nominal Namecoin block interval (s)
header_time = issued_at + BLOCK  # anchor mined one block after signing (wall clock)
mtp = header_time - 5 * BLOCK    # BIP-113 median of last 11 headers ~ 5 intervals behind

r_vec = run(base["inputs"]["anchor_time"])
r_hdr = run(header_time)
r_mtp = run(mtp)
print(f"issued_at={issued_at}")
print(f"vector anchor_time={base['inputs']['anchor_time']:>11} -> {r_vec}")
print(f"header-time adapter ={header_time:>11} -> {r_hdr}")
print(f"MTP adapter (ref)   ={mtp:>11} -> {r_mtp}")
if r_hdr[0] == "ADMIT" and r_mtp == ("REFUSE", "CONTRACT_ASSENT_INVALID"):
    print("\nCONFIRMED: same chain, same objects -> verdict depends on undefined block_time semantics; "
          "the reference (MTP) adapter permanently refuses promptly-anchored assents.")
    sys.exit(1)
print("not reproduced")
