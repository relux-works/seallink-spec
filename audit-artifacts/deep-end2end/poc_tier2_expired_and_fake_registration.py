#!/usr/bin/env python3
"""PoC — Tier-2 SPV page verifier vs Tier-1 resolve_name parity (PROFILE-artifact-v1 §3, SL-ARTF-005).

(1) EXPIRED-AT-TIP: verify_tier2_name_history_page (seallink_verifier.py:7971) never compares the verified
    tip height with the last verified update + name_expiry_blocks (the only expiry-at-tip check, :8217, is in the
    `next_cursor` + zero-update branch).  A page whose headers run past expiry still ADMITs and returns the old
    owner as `final_owner_policy`, while Tier-1 resolve_name (:2154) refuses NAME_EXPIRED on the same history.
    The expiry is derivable from the page's own headers, so no tail-completeness assumption is involved.

(2) UNPROVEN REGISTRATION: with no cursor, updates[0] may be an OP_NAME_UPDATE "spending registration", but
    verify_segwit_name_update_proof (seallink_ref.py:3542) accepts a prevout that is itself an OP_NAME_UPDATE.
    So `registration` can be any mid-history name outpoint: the page ADMITs an identity (name, X) whose X is not
    an OP_NAME_FIRSTUPDATE, which Tier-1 can never resolve (resolve_name requires updates[0] == registration).

Runs on regtest headers (trivial PoW, like the shipped tier2 vectors).
usage: python3 -I poc_tier2_expired_and_fake_registration.py <seallink-spec checkout>
"""
from __future__ import annotations

import copy
import struct
import sys

ROOT = sys.argv[1]
sys.path.insert(0, ROOT + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_draft11_suite as b11  # noqa: E402
import build_draft13_suite as b13  # noqa: E402

NAME = "d/poc-t2"
H0 = 750010
EXPIRY = sv.DEFAULT_BINDING_PROFILES["regtest"].name_expiry_blocks  # 30
owner_sk = sl.deterministic_privkey("poc-t2-owner")
owner_pol = {"kind": "key", "pk": sl.compressed_pubkey(owner_sk)}
V = sv.Tier1Verifier(pinned_network="regtest", enabled_modules={"core", "artifact-notarization"})


def extend_headers(first_hdr: bytes, first_h: int, n: int) -> list[dict]:
    hdrs = [{"header_hex": first_hdr.hex(), "height": first_h}]
    prev, t = first_hdr, struct.unpack("<I", first_hdr[68:72])[0]
    for i in range(n):
        t += 600
        nh = b13._mine_regtest_hdr((1 << 16) | 4, sl.dsha256(prev), sl.sha256(f"poc-mr-{i}".encode()), t)
        hdrs.append({"header_hex": nh.hex(), "height": first_h + 1 + i})
        prev = nh
    return hdrs


def tier1_resolve(tip_h: int, upd_out_hex: str, txid: str, op: str) -> tuple:
    """Tier-1 view of the same one-update history (firstupdate_self_funded as the adapter derives it)."""
    chain = {
        "genesis": V.pinned_genesis, "network": "regtest", "now": 1795300000, "tip_hash": "00" * 32, "tip_height": tip_h,
        "names": {NAME: {"registration": {"txid": txid, "vout": 0}, "updates": [{
            "confirmed_height": H0, "firstupdate_self_funded": True, "op": op, "output_script_hex": upd_out_hex,
            "owner_policy": owner_pol, "txid": txid, "vout": 0}]}},
    }
    rec, err = V.resolve_name(NAME, sv.ChainView(chain), expected_owner_policy=owner_pol,
                              expected_registration={"txid": txid, "vout": 0})
    return ("ADMIT" if err is None else "REFUSE"), err


# ---------------------------------------------------------------- (1) expired at tip
fu_proof, fu_hdr = b11._build_synthetic_spv_proof("poc-t2-exp", owner_pol, [owner_sk], NAME, "{}", block_height=H0,
                                                   op_kind="NAME_FIRSTUPDATE")
fu_tx = sl.parse_raw_tx(bytes.fromhex(fu_proof["tx_hex"]))
fu_out = fu_tx["vout"][0]["script_pubkey"].hex()
print("[1] OP_NAME_FIRSTUPDATE at h=%d, regtest name_expiry_blocks=%d" % (H0, EXPIRY))
res1 = {}
for extra in (EXPIRY - 1, EXPIRY, EXPIRY + 500):
    page = b13._mk_t2_page(NAME, [fu_proof], headers=extend_headers(fu_hdr, H0, extra))
    r = V.verify_tier2_name_history_page(copy.deepcopy(page), owner_pol)
    tip = H0 + extra
    t1 = tier1_resolve(tip, fu_out, fu_tx["txid"], "NAME_FIRSTUPDATE")
    res1[extra] = (r.verdict, t1)
    fop = (r.details or {}).get("final_owner_policy")
    print(f"    tip={tip} (tip - last_update = {extra:>3}): Tier-2 {r.verdict} {r.refusal_code} verified_tip={r.details.get('verified_tip_height') if r.details else None}"
          f" final_owner_policy={'owner' if fop == owner_pol else fop} | Tier-1 resolve_name: {t1}")

# ---------------------------------------------------------------- (2) registration = mid-history NAME_UPDATE outpoint
mid_spk = sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(owner_pol)[0], name=NAME.encode(), value=b"{}")
mid_raw = b11._encode_raw_tx(0x7100, [{"prev_txid": sl.sha256(b"poc-t2-earlier").hex(), "prev_vout": 0, "script_sig": b""}],
                             [(1_000_000, mid_spk)], witnesses=[[b"\x30" + b"\x00" * 8, bytes.fromhex(owner_pol["pk"])]])
mid = sl.parse_raw_tx(mid_raw)
up_proof, up_hdr = b11._build_synthetic_spv_proof("poc-t2-reg", owner_pol, [owner_sk], NAME, "{}", block_height=H0,
                                                   op_kind="NAME_UPDATE", prev_raw_override=mid_raw)
fake_reg = {"txid": mid["txid"], "vout": 0}
page2 = b13._mk_t2_page(NAME, [up_proof], registration=fake_reg, headers=[{"header_hex": up_hdr.hex(), "height": H0}])
r2 = V.verify_tier2_name_history_page(copy.deepcopy(page2), owner_pol)
up_tx = sl.parse_raw_tx(bytes.fromhex(up_proof["tx_hex"]))
print("\n[2] registration := outpoint of an OP_NAME_UPDATE (never a NAME_FIRSTUPDATE)")
print(f"    prevout op at 'registration': {sl.parse_name_output(mid['vout'][0]['script_pubkey'])['op']}")
print(f"    Tier-2 page: {r2.verdict} {r2.refusal_code} | verified ops: {[u['op'] for u in (r2.details or {}).get('verified_updates', [])]}")
# Tier-1 contrast: nc_rpc_adapter._discover_name_lineages opens a lineage ONLY at OP_NAME_FIRSTUPDATE
# (nc_rpc_adapter.py:1036-1040) and sets registration = updates[0] (:1175); a NAME_UPDATE with no preceding
# FIRSTUPDATE lineage is recorded as truncated pre-lineage history (:1063-1065, :1192-1199).  Model that output:
adapter_like = {
    "genesis": V.pinned_genesis, "network": "regtest", "now": 1795300000, "tip_hash": "00" * 32, "tip_height": H0 + 1,
    "names": {NAME: {"first_error_height": H0, "history_truncated": True, "registration": {"txid": "0" * 64, "vout": 0}, "updates": []}},
}
_, t1_err = V.resolve_name(NAME, sv.ChainView(adapter_like), expected_owner_policy=owner_pol, expected_registration=fake_reg)
print(f"    Tier-1 (adapter-derived ChainView) resolve_name(registration=that outpoint): REFUSE {t1_err}")
print("    note: resolve_name itself never asserts updates[0].op == NAME_FIRSTUPDATE (:2128-2130); it relies on the adapter")

ok1 = res1[EXPIRY][0] == "ADMIT" and res1[EXPIRY][1] == ("REFUSE", "NAME_EXPIRED") and res1[EXPIRY + 500][0] == "ADMIT"
ok2 = r2.verdict == "ADMIT"
print(f"\nRESULT (1) expired-at-tip parity gap: {'CONFIRMED' if ok1 else 'NOT REPRODUCED'}")
print(f"RESULT (2) non-FIRSTUPDATE registration admitted: {'CONFIRMED' if ok2 else 'NOT REPRODUCED'}")
