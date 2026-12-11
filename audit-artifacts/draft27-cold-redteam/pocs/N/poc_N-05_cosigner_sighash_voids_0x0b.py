#!/usr/bin/env python3
"""N-05 — one cosigner's non-0x01 sighash on the emergency rotation voids the owner's 0x0b (Class I).

Spec: SPEC-02:153 (owner-authored/authorized only if EVERY authorizing signature ends with 0x01),
SPEC-02:155 + SPEC-05:111 (MANDATED two-tx emergency: tx1 rotates old->new, tx2 new->new carries 0x0b),
SPEC-02:156 (a transfer whose prev_input failed SIGHASH_ALL is a custody break; any later 0x0b with
h_c < current_h_seg is "strictly inert"; custody_broken latches monotonically), SPEC-05:128/:170
(require_custody_chain defaults to true).  No wallet/PSBT rule forbids a non-0x01 cosigner sighash.
Reference: tools/seallink_verifier.py:3893-3896 (any non-0x01 byte -> 'no'), :4052-4060 (transfer +
not prev_all -> custody_broken), :4452-4454 (h_c < h_seg -> continue), :5156-5165 (custody walk).

Scenario (Tier-1 ChainView from the verifier's own node; every tx is a real, consensus-valid
Namecoin spend — SIGHASH_ALL|ANYONECANPAY (0x81) commits to all outputs, so the co-signed tx is
byte-identical in outputs/txid-semantics to what the honest cosigner reviewed):
  owner policy P1 = 2-of-2 {A, I}  (I = insider: HSM / MPC share / PSBT coordinator), link.cred = K
  749100  K is stolen; the thief anchors a forged eternal credential at 749200
  749300  tx1: emergency rotation P1 -> P2, signed by A (0x01) and I (0x81)
  749310  tx2: P2 self-update carrying 0x0b(role=cred, compromised_policy=K, h_c=749100), link.cred=K2
Positive exploit: the forged credential (anchored 749200 >= h_c) is ADMITTED; the owner's later
legitimate K2 credential is refused NAME_WRITER_UNVERIFIED forever (custody_broken latched).
Negative control: identical history with I signing 0x01 -> forged credential CRED_ISSUER_CLOSED,
K2 credential ADMIT.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-05")

A, INS, A2, B2 = U.kp("n05-A"), U.kp("n05-insider"), U.kp("n05-A2"), U.kp("n05-B2")
P1 = U.pol_ms(2, [A, INS])
P2 = U.pol_ms(2, [A2, B2])
H_C, H_FORGED, H_TX1, H_TX2, H_K2CRED = 749100, 749200, 749300, 749310, 749400


def world(insider_sighash: int):
    iss = U.T1Issuer(f"n05-{insider_sighash:02x}", P1)
    k_pol = iss.role_pol
    K2 = U.kp(f"n05-K2-{insider_sighash:02x}")
    # sighash_bytes are listed in witness order; A and INS sign tx1, INS with `insider_sighash`
    order = [A, INS] if A["comp"] < INS["comp"] else [INS, A]
    tx1_sh = [0x01 if k is A else insider_sighash for k in order]
    tx1 = iss.add_update("tx1-rotate", H_TX1, {"link": {"cred": iss.role["xonly"]}}, owner_policy=P2, witness_policy=P1, sighash_bytes=tx1_sh)
    iss.add_update(
        "tx2-0x0b", H_TX2, {"link": {"cred": K2["xonly"]}}, owner_policy=P2, witness_policy=P2, sighash_bytes=[0x01, 0x01],
        opreturn_hex=U.opret_0x0b(iss.name, iss.reg, "cred", sv._normalize_policy(k_pol), {"txid": tx1["txid"], "vout": 0}, H_C),
    )
    iss.cred("legit-pre", 749050)                    # honest K credential before h_c
    iss.cred("forged", H_FORGED)                     # thief's K credential after h_c
    iss.cred("k2-post", H_K2CRED, signer=K2, owner_pol=P2)   # owner's new K2 credential after recovery
    return iss, iss.chain()


iss_c, ch_c = world(0x01)
iss_a, ch_a = world(0x81)
R.check("control (I signs 0x01): legit pre-h_c credential ADMIT", H.run(iss_c.cred_case("legit-pre", ch_c)), ("ADMIT", None))
R.check("control (I signs 0x01): forged credential -> CRED_ISSUER_CLOSED", H.run(iss_c.cred_case("forged", ch_c)), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("control (I signs 0x01): owner's new K2 credential ADMIT", H.run(iss_c.cred_case("k2-post", ch_c)), ("ADMIT", None))
R.check("attack (I signs 0x81): legit pre-h_c credential ADMIT", H.run(iss_a.cred_case("legit-pre", ch_a)), ("ADMIT", None))
R.check("EXPLOIT (I signs 0x81): forged credential ADMITTED (0x0b inert, h_c < h_seg)", H.run(iss_a.cred_case("forged", ch_a)), ("ADMIT", None))
R.check("EXPLOIT (I signs 0x81): owner's new K2 credential -> NAME_WRITER_UNVERIFIED (custody_broken latched)",
        H.run(iss_a.cred_case("k2-post", ch_a)), ("REFUSE", "NAME_WRITER_UNVERIFIED"))
rec_a, err_a = iss_a.resolve(ch_a, expected_owner_policy=P2)
R.check("attack: resolve_name records the 0x0b as post-break inert (no _compromised_breaks)", (err_a, rec_a and rec_a.get("_compromised_breaks")), (None, []))
rec_c, _ = iss_c.resolve(ch_c, expected_owner_policy=P2)
R.check("control: resolve_name carries the 0x0b break", [b["h_c"] for b in rec_c["_compromised_breaks"]], [H_C])
R.note("the only difference between the two worlds is ONE cosigner's sighash byte on tx1 (0x01 vs 0x81)")
R.finish("CLASS I MEDIUM CONFIRMED")
