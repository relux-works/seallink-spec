#!/usr/bin/env python3
"""N-03 — a reorg that lowers the inclusion height of an owner's 0x0b below its h_c (Class I).

Spec: SPEC-02:156 / :271 and PROFILE:71 — "outer 50B frame syntax and upper bound h_c <= confirmed_height
are ALWAYS checked FIRST (CHAIN_FRAME_INVALID)"; SPEC-02:269 malformed owner frames act forward-only;
SPEC-05:111 only requires "reg_h <= h_c <= inclusion_height" -- the inclusion height is unknown when the
owner signs, and no wallet margin rule exists.  registry: CHAIN_FRAME_INVALID retryable=false.
Reference: tools/seallink_verifier.py:4445-4451 (resolve_name returns CHAIN_FRAME_INVALID for every live
or at_height >= inclusion evaluation), :4903 (_scan_confirmed_0x0b_breaks silently drops the frame).

Scenario (Tier-1 ChainView = the verifier's own node after a real 2-block reorg; fixture derived from the
published vector d21-fix28-bnd-0x0b-break-at-exact-cred-height-refuse):
  * issuer id/d21-cred-iss (link.cred = K) notices a compromise at tip T = 749900 and broadcasts an
    owner-authored SIGHASH_ALL self-update u_brk carrying 0x0b(role=cred, h_c = T)  ("revoke from now on").
  * no reorg   : u_brk confirms at T+1 = 749901 -> valid break.
  * 2-blk reorg: a pool rebuilds from T-2 and mines u_brk at T-1 = 749899 (h_c = T > inclusion).
Positive exploit assertions (reorg world):
  (E1) live resolve_name of the issuer -> CHAIN_FRAME_INVALID, and still so 5,000 blocks later (permanent
       identity brick; every role of the registration is dead: revocable creds, new issuance, ...).
  (E2) a legitimate eternal credential anchored at 749899 (< h_c: pre-cutoff by the owner's intent) is
       ADMITTED without the reorg but refused CHAIN_FRAME_INVALID after it (over-revocation).
  (E3) the published credential anchored at 749900 is refused either way (CRED_ISSUER_CLOSED vs
       CHAIN_FRAME_INVALID): the hypothesised "revival of forged pre-frame items" does NOT happen, since
       h_c > inclusion makes [h_c, inclusion) empty.
Negative controls: same reorg but owner chose h_c = T-2 (<= new inclusion) -> name resolves and the break
applies normally (CRED_ISSUER_CLOSED from h_c); no-reorg world -> name resolves.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-03")

BASE = H.case("d21-fix28-bnd-0x0b-break-at-exact-cred-height-refuse")
ISS = "id/d21-cred-iss"
T = 749900
ANCHOR = BASE["inputs"]["anchor_txid"]
OLD_BLK = BASE["inputs"]["chain"]["txs"][ANCHOR]["block_hash"]   # block T (shared by u_brk & anchor in the vector)


def frame(chain, h_c):
    rec = chain["names"][ISS]
    ub = rec["updates"][2]
    rp = BASE["inputs"]["credential"]["payload"]["issuer"]["role_policy"]
    brk = {
        "compromised_policy": sv._normalize_policy(rp), "genesis": chain["genesis"], "h_c": h_c,
        "issuer": {"name": ISS, "registration": rec["registration"]},
        "name_input": {"txid": ub["prev_input"]["txid"], "vout": ub["prev_input"]["vout"]},
        "role": "cred", "type": "seallink-credential-break/1",
    }
    return sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()


def world(*, brk_h, h_c, anchor_h):
    """Return a ChainView where u_brk confirmed at brk_h with 0x0b(h_c) and the credential anchor at anchor_h."""
    c = copy.deepcopy(BASE)
    ch = c["inputs"]["chain"]
    ch["blocks"].pop(OLD_BLK, None)                     # block T as originally mined is orphaned/re-hashed
    for h in {brk_h, anchor_h}:
        ch["blocks"][U.h32(f"n03-blk-{h}-{brk_h}")] = h
    ub = ch["names"][ISS]["updates"][2]
    ub.update(confirmed_height=brk_h, block_hash=U.h32(f"n03-blk-{brk_h}-{brk_h}"), opreturn_hex=frame(ch, h_c))
    ub["block_time"] = 1795216295 + (brk_h - T) * 600
    at = ch["txs"][ANCHOR]
    at.update(confirmed_height=anchor_h, block_hash=U.h32(f"n03-blk-{anchor_h}-{brk_h}"))
    at["block_time"] = 1795216295 + (anchor_h - T) * 600
    tx_b = ch["txs"].get(ub["txid"])
    if tx_b is not None:  # keep the node's raw tx view consistent with the re-mined u_brk
        tx_b.update(confirmed_height=brk_h, block_hash=ub["block_hash"], block_time=ub["block_time"])
        for o in tx_b.get("outputs", {}).values():
            if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0b"):
                o["script_pubkey_hex"] = ub["opreturn_hex"]
        if "opreturn_hex" in tx_b:
            tx_b["opreturn_hex"] = ub["opreturn_hex"]
    return c


def resolve_live(c, tip_bump=0):
    ch = copy.deepcopy(c["inputs"]["chain"])
    if tip_bump:
        U.bd11.rm.sync_chain_tip(ch, height=ch["tip_height"] + tip_bump)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=ch["genesis"], enforce_schemas=True, require_jsonschema=True)
    reg = ch["names"][ISS]["registration"]
    pol = BASE["inputs"]["credential"]["payload"]["issuer"]["owner_policy"]
    _, err = v.resolve_name(ISS, sv.ChainView(ch), expected_owner_policy=pol, expected_registration=reg)
    return err


# ---- worlds ------------------------------------------------------------------------------------
no_reorg_E2 = world(brk_h=T + 1, h_c=T, anchor_h=T - 1)        # legit cred anchored before h_c
reorg_E2 = world(brk_h=T - 1, h_c=T, anchor_h=T - 1)            # same, after the pool re-mines u_brk at T-1
no_reorg_E3 = world(brk_h=T + 1, h_c=T, anchor_h=T)
reorg_E3 = world(brk_h=T - 1, h_c=T, anchor_h=T)
ctrl_reorg_safe_hc = world(brk_h=T - 1, h_c=T - 2, anchor_h=T)  # owner chose h_c <= tip-2

R.check("no-reorg: issuer resolves live", resolve_live(no_reorg_E2), None)
R.check("(E1) reorg: live resolve_name -> CHAIN_FRAME_INVALID", resolve_live(reorg_E2), "CHAIN_FRAME_INVALID")
R.check("(E1) reorg: still CHAIN_FRAME_INVALID 5000 blocks later (permanent brick)", resolve_live(reorg_E2, tip_bump=5000), "CHAIN_FRAME_INVALID")
R.check("(E2) no-reorg: legit cred anchored at T-1 (< h_c) ADMIT", H.run(no_reorg_E2), ("ADMIT", None))
R.check("(E2) reorg: same legit cred anchored at T-1 -> CHAIN_FRAME_INVALID (over-revocation)", H.run(reorg_E2), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("(E3) no-reorg: cred anchored at T (>= h_c) -> CRED_ISSUER_CLOSED", H.run(no_reorg_E3), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("(E3) reorg: cred anchored at T -> still refused (no forgery revival)", H.run(reorg_E3)[0], "REFUSE")
R.check("control: reorg + h_c=T-2 -> issuer resolves live", resolve_live(ctrl_reorg_safe_hc), None)
R.check("control: reorg + h_c=T-2 -> break applies (CRED_ISSUER_CLOSED)", H.run(ctrl_reorg_safe_hc), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.note("refined claim: permanent identity brick + over-revocation of [inclusion, h_c); the 'forged items revive' part of the hypothesis is refuted")
R.finish("CLASS I MEDIUM CONFIRMED")
