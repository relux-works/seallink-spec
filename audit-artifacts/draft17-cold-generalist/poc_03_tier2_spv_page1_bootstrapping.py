#!/usr/bin/env python3
"""PoC for BLOCKER-03: Tier-2 SPV Mainnet Bootstrapping Deadlock / Prose vs Schema & Verifier Contradiction.

Demonstrates that:
  1. profiles/PROFILE-artifact-v1.md:54,57,62,65 normatively FORBIDS Page 1
     (expected_cursor == null) from having `updates: []`, mandates `updates[0]`
     be `OP_NAME_FIRSTUPDATE`, mandates `headers[0].height == trusted_checkpoint.height`
     with contiguous headers, and caps each page at 1 MiB (~400 AuxPoW headers).
     Obeying the prose makes mainnet Tier-2 SPV impossible for any name registered
     more than ~400 blocks after the local release-pinned `trusted_checkpoint`.
  2. In direct contradiction to the prose, BOTH `schemas/profile-artifact.schema.json:178-190`
     AND `tools/seallink_verifier.py:9386-9573` explicitly ADMIT a Page-1 header-only
     bridging page (`expected_cursor=None`, `updates=[]`, `has_more=True`,
     `next_header_checkpoint` present, `next_cursor` absent).
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _mine_regtest_header(prev_hash_be: str, ntime: int, nbits: int = 0x207FFFFF) -> tuple[str, str]:
    target = sl.bits_to_target(nbits)
    prev_le = bytes.fromhex(prev_hash_be)[::-1]
    merkle = hashlib.sha256(f"bridge-{ntime}".encode()).digest()
    version = (1 << 16) | 4  # chain_id=1, base_ver=4, non-AuxPoW
    for nonce in range(100000):
        hdr = struct.pack("<I32s32sIII", version, prev_le, merkle, ntime, nbits, nonce)
        h_raw = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()
        if int.from_bytes(h_raw, "little") <= target:
            return hdr.hex(), h_raw[::-1].hex()
    raise RuntimeError("Failed to mine regtest header")


def main() -> None:
    # 1. Confirm normative prose prohibition in profiles/PROFILE-artifact-v1.md
    prof_lines = (ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text(encoding="utf-8").splitlines()
    assert "Page 1 (`expected_cursor == null`) MUST NOT have empty `updates[]`" in prof_lines[56]  # line 57
    assert "Page 1 MUST be non-empty (`len(updates) >= 1`)" in prof_lines[61]  # line 62
    assert "empty `updates[]` MUST refuse `TICKET_PROOF_INVALID`" in prof_lines[61]  # line 62

    # 2. Construct a 3-header Page-1 header-only bridging page (expected_cursor=None, updates=[], has_more=True)
    regtest_genesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    h0_hex, h0_hash = _mine_regtest_header(regtest_genesis, ntime=1700000100)
    h1_hex, h1_hash = _mine_regtest_header(h0_hash, ntime=1700000110)
    h2_hex, h2_hash = _mine_regtest_header(h1_hash, ntime=1700000120)

    trusted_cp = {
        "height": 1,
        "block_hash": h0_hash,
        "nbits_hex": "207fffff",
        "epoch_start_time": 1700000000,
        "recent_11_times": [1700000000, 1700000100],
    }
    next_hc = {
        "height": 3,
        "block_hash": h2_hash,
        "nbits_hex": "207fffff",
        "epoch_start_time": 1700000000,
        "recent_11_times": [1700000000, 1700000100, 1700000110, 1700000120],
    }

    # Valid secp256k1 compressed pubkey
    priv = hashlib.sha256(b"poc03-owner").digest()
    pub_comp = sl.compressed_pubkey(priv)
    owner_pol = {"kind": "key", "pk": pub_comp}

    page1_bridge = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": regtest_genesis,
        "name": "d/mainnet-example",
        "registration": {"txid": "aa" * 32, "vout": 0},
        "limit": 10,
        "has_more": True,
        "headers": [
            {"height": 1, "header_hex": h0_hex},
            {"height": 2, "header_hex": h1_hex},
            {"height": 3, "header_hex": h2_hex},
        ],
        "updates": [],
        "next_header_checkpoint": next_hc,
    }

    # 3. Validate against Draft 2020-12 schema: schemas/profile-artifact.schema.json
    schema_err = sv.validate_against_schema(
        "schemas/profile-artifact.schema.json", page1_bridge, require_jsonschema=True
    )
    print(f"Schema validation (schemas/profile-artifact.schema.json): {schema_err or 'VALID'}")
    assert schema_err is None, f"Expected schema VALID, got {schema_err}"

    # 4. Execute Tier1Verifier.verify_tier2_name_history_page with expected_cursor=None (Page 1)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=regtest_genesis,
        enabled_modules={"core", "artifact-notarization"},
        require_jsonschema=True,
    )
    res = v.verify_tier2_name_history_page(
        page1_bridge,
        expected_owner_policy=owner_pol,
        trusted_checkpoint=trusted_cp,
        expected_cursor=None,
        current_time=1700000200,
    )
    print(f"Tier1Verifier.verify_tier2_name_history_page (expected_cursor=None, updates=[]): {res.verdict} (refusal={res.refusal_code})")
    print(f"  returned next_header_checkpoint.height = {res.details['next_header_checkpoint']['height']}")
    print(f"  returned has 'next_cursor'?            = {'next_cursor' in res.details}")

    assert res.verdict == "ADMIT", f"Expected ADMIT from reference verifier, got {res}"
    assert "next_cursor" not in res.details
    assert res.details["next_header_checkpoint"]["height"] == 3

    # 5. Also verify mainnet 1 MiB page cap arithmetic
    max_page_bytes = 1048576
    auxpow_header_json_bytes = 2400  # PROFILE-artifact-v1.md:57 (~2.4 KB each)
    max_headers_per_page = max_page_bytes // auxpow_header_json_bytes
    print()
    print(f"Mainnet capacity math: 1 MiB ({max_page_bytes} B) / ~{auxpow_header_json_bytes} B AuxPoW header ~= {max_headers_per_page} blocks/page.")
    print("Under PROFILE-artifact-v1.md:57,62,65 prose (forbidding Page-1 updates=[]), any name")
    print(f"registered > ~{max_headers_per_page} blocks after trusted_checkpoint is UNVERIFIABLE on mainnet.")
    print()
    print("CONFIRMED BLOCKER-03: PROFILE-artifact-v1.md:57,62,65 directly contradicts schema,")
    print("reference verifier, regtest trace builder, and mainnet Tier-2 SPV bootstrapping.")


if __name__ == "__main__":
    main()
