#!/usr/bin/env python3
"""PoC (LOW): Tier-1 silently drops owner-authored 0x0b / 0x13 frames on updates[0]; Tier-2 honours them.

SPEC-02 §5.2 ("Name-history SLNK criticality"): "When walking confirmed name history (resolve_name, covering EVERY
confirmed entry from updates[0] OP_NAME_FIRSTUPDATE through the tip) ... All semantic SLNK effects on name history —
including 0x0b, 0x10, 0x13 ... — require an owner-authored SIGHASH_ALL update".
SPEC-02 §3.3(3): a self-funded SIGHASH_ALL OP_NAME_FIRSTUPDATE "is already owner-authored".
PROFILE-artifact-v1 §3: Tier-2 SLNK handling is "matching Tier-1 parity".

Code:
  Tier-1  tools/seallink_verifier.py:2261-2262  `if idx == 0: continue`  -> 0x0b / 0x10 / 0x13 on an owner-authored
          FIRSTUPDATE never reach _compromised_breaks / _voluntary_rebinds (syntax is still checked above).
  Tier-2  tools/seallink_verifier.py:8148-8163  the same frame is authorized (`owner_authored`), 0x13 refuses
          ORIGIN_STATUS_INCOMPLETE and 0x0b is surfaced as `slnk_frame`.
The SAME transaction therefore yields different verdicts in the two tiers, and Tier-1 ignores a key-compromise break
that the owner signed. Exit 0 == reproduced.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from spv_kit import (  # noqa: E402
    REGTEST_GENESIS, extend, firstupdate_tx, key, name_new_tx, p2wpkh_spk, page, regtest_chain_start, sl, sv,
    tier2_verifier, verdict,
)

NAME = "id/poc-parity"
sk, pk = key("spec4-parity-owner")
spk = p2wpkh_spk(pk)
POL = {"kind": "key", "pk": pk}
rand = b"\x0a" * 20
nn = name_new_tx(spk, NAME, rand)  # NAME_NEW pays the owner's own script -> the FIRSTUPDATE below is self-funded
v = tier2_verifier()


def both_tiers(action: int, **kw: int):
    frame = sl.encode_opreturn(action, "cd" * 32, **kw)
    fu = firstupdate_tx(nn, sk, pk, spk, NAME, rand, b"{}", extra_outputs=[(0, frame)])  # SIGHASH_ALL by the owner
    chain = regtest_chain_start(100)
    extend(chain, 4, txs_at={101: [fu]})
    blocks = {b.height: b for b in chain}
    parsed = sl.parse_raw_tx(fu)
    reg = {"txid": parsed["txid"], "vout": 0}
    r2 = v.verify_tier2_name_history_page(page(NAME, reg, [b.header_entry() for b in chain], [blocks[101].proof(0, nn)]), POL)
    t2_frames = [u.get("slnk_frame", {}).get("action") for u in r2.details.get("verified_updates", [])]
    upd = {
        "txid": parsed["txid"], "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 101,
        "output_script_hex": parsed["vout"][0]["script_pubkey"].hex(), "owner_policy": POL,
        "firstupdate_self_funded": True,
        "opreturns": [{"script_pubkey_hex": frame.hex(), "value_sat": 0, "vout": 1}],
    }
    cv = sv.ChainView({"network": "regtest", "genesis": REGTEST_GENESIS, "tip_height": 104, "tip_hash": blocks[104].hash_hex,
                       "now": 1_800_003_000,
                       "names": {NAME: {"registration": reg, "history_truncated": False, "updates": [upd]}}})
    nrec, err = v.resolve_name(NAME, cv, expected_owner_policy=POL, expected_registration=reg)
    t1 = ("ADMIT", None) if err is None else ("REFUSE", err)
    t1_state = None if nrec is None else (nrec["_compromised_breaks"], nrec["_voluntary_rebinds"])
    return t1, t1_state, (r2.verdict, r2.refusal_code), t2_frames


ok = True
for action, kw, label in ((0x13, {}, "0x13 VOLUNTARY_REBIND"), (0x0B, {"h_c": 100}, "0x0b KEY_COMPROMISE_BREAK")):
    t1, t1_state, t2, t2_frames = both_tiers(action, **kw)
    print(f"{label} inside a self-funded SIGHASH_ALL OP_NAME_FIRSTUPDATE (updates[0]):")
    print(f"   Tier-1 resolve_name            -> {t1}  (breaks, voluntary_rebinds) = {t1_state}")
    print(f"   Tier-2 name-history page       -> {t2}  frames surfaced = {t2_frames}")
    ok &= t1 == ("ADMIT", None) and t1_state == ([], [])
    if action == 0x13:
        ok &= t2 == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    else:
        ok &= t2 == ("ADMIT", None) and t2_frames == ["0x0b"]

print()
if ok:
    print("[CONFIRMED] Tier-1 ignores owner-authored 0x0b / 0x13 on updates[0]; Tier-2 enforces them (parity claim broken)")
    sys.exit(0)
print("[NOT-REPRODUCED]")
sys.exit(1)
