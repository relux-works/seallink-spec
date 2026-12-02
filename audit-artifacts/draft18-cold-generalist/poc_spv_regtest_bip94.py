#!/usr/bin/env python3
"""PoC (F-3): Namecoin Core nc28.0 REGTEST enforces BIP94's timewarp rule (kernel/chainparams.cpp:660-664:
nPowTargetTimespan = 1 day -> DifficultyAdjustmentInterval = 144, enforce_BIP94 = true; validation.cpp:4309-4316:
at nHeight % 144 == 0 reject if block.nTime < prev.nTime - MAX_TIMEWARP(600)).  PROFILE-artifact-v1 §3.1 lists the
regtest consensus parameters without this rule and verify_tier2_name_history_page never checks it, so the reference
Tier-2 verifier ADMITs a regtest header chain that nc28.0 rejects ("time-timewarp-attack").
Headers are mined with real regtest PoW (nBits 0x207fffff, chain_id 1, base version 4, non-AuxPoW).
"""
import argparse
import struct
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
NBITS = 0x207FFFFF
TGT = sl.bits_to_target(NBITS)

def mine(prev_le: bytes, ntime: int, salt: int) -> bytes:
    mr = sl.sha256(b"poc-bip94-%d" % salt)
    for nonce in range(1 << 20):
        h = struct.pack("<I", 0x00010004) + prev_le + mr + struct.pack("<III", ntime, NBITS, nonce)
        if int.from_bytes(sl.dsha256(h), "little") <= TGT:
            return h
    raise RuntimeError("no nonce")

def nc28_bip94_ok(height: int, ntime: int, prev_ntime: int) -> bool:
    # verbatim predicate of nc28.0 validation.cpp:4309-4316 with regtest DifficultyAdjustmentInterval() == 86400/600
    return not (height % (86400 // 600) == 0 and ntime < prev_ntime - 600)

def build(delta_at_144: int):
    T0 = 1796000000
    times = {h: T0 + 600 * (h - 132) for h in range(132, 144)}
    times[144] = times[143] - delta_at_144
    times[145] = times[143] + 600
    hdrs, prev = {}, sl.sha256(b"poc-bip94-prev-141")
    for h in range(142, 146):
        hdrs[h] = mine(prev, times[h], h * 10 + delta_at_144)
        prev = sl.dsha256(hdrs[h])
    bh = {h: sl.dsha256(x)[::-1].hex() for h, x in hdrs.items()}
    tc = {"height": 142, "block_hash": bh[142], "nbits_hex": f"{NBITS:08x}", "epoch_start_time": T0,
          "recent_11_times": [times[h] for h in range(132, 143)]}
    nhc = {"height": 145, "block_hash": bh[145], "nbits_hex": f"{NBITS:08x}", "epoch_start_time": T0,
           "recent_11_times": [times[h] for h in range(135, 146)]}
    page = {"type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_RT, "name": "id/poc-bip94",
            "registration": {"txid": "11" * 32, "vout": 0}, "limit": 1,
            "headers": [{"height": h, "header_hex": hdrs[h].hex()} for h in range(142, 146)],
            "updates": [], "has_more": True, "next_header_checkpoint": nhc}
    return page, tc, times

v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, enforce_schemas=True, require_jsonschema=True,
                     enabled_modules=["core", "artifact-notarization"])
pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc-bip94"))}
res = {}
for label, delta in (("control: nTime(144) = nTime(143) - 600", 600), ("timewarp: nTime(144) = nTime(143) - 601", 601)):
    page, tc, times = build(delta)
    mtp = sorted(times[h] for h in range(133, 144))[5]
    r = v.verify_tier2_name_history_page(page, pol, trusted_checkpoint=tc, current_time=times[145] + 60)
    nc_ok = all(nc28_bip94_ok(h, times[h], times[h - 1]) for h in range(143, 146))
    res[delta] = (r.verdict, nc_ok)
    print(f"{label}: nTime(144) > MTP ({times[144]} > {mtp}) = {times[144] > mtp}; "
          f"SealLink Tier-2 -> {r.verdict} {r.refusal_code} (bridged={bool((r.details or {}).get('bridged_pre_registration'))}); "
          f"nc28.0 regtest BIP94 -> {'accept' if nc_ok else 'REJECT time-timewarp-attack'}")
ok = res[600] == ("ADMIT", True) and res[601] == ("ADMIT", False)
print("RESULT: CONFIRMED Tier-2 verifier admits a regtest header chain nc28.0 rejects (missing BIP94 timewarp rule)" if ok
      else "RESULT: NOT CONFIRMED")
