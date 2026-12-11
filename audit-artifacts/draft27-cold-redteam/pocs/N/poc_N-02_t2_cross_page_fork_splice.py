#!/usr/bin/env python3
"""N-02 — Tier-2 cross-page fork splice (Class I).

Spec (PROFILE-artifact-v1.md:68): a continuation page binds `expected_cursor.last_block_hash` to
`headers[height]` ONLY "whenever trusted_checkpoint == null OR height >= headers[0].height"; :70 applies
tip-age freshness ONLY on terminal pages (has_more == false); :63 lets the caller take each page's
`trusted_checkpoint` from its own header syncer.  Reference: tools/seallink_verifier.py:17173 (same
condition), :17446 (freshness only when not has_more).  Nothing binds page 2's header chain to the
chain page 1 was verified on.

Scenario (regtest, real PoW, consensus-shaped SegWit proofs):
  honest chain : h1 FIRSTUPDATE(V)  h2 u1{link.grant=K_a}  h6 u2'{link.grant=K_c}  ...  h20 (fresh tip)
  owner history: before u2' confirmed, the owner had signed+broadcast u2{link.grant=K_b} and RBF-replaced
                 it with u2' (K_b's device was compromised).  u2 never confirms on the honest chain.
  attacker     : mines ONE stale private block 6' (parent = honest h5, old timestamp, at leisure)
                 containing the public owner-signed u2, then serves
                   page 1 (has_more=true) : headers 0..6' + [FIRSTUPDATE, u1, u2]   (fork tip, no freshness)
                   page 2 (has_more=false): honest headers 10..20 + []              (fresh, from client TC@10)
Client follows the documented protocol: page 1 with no checkpoint (regtest genesis), page 2 with
expected_cursor = page-1 next_cursor and trusted_checkpoint = its OWN honest syncer checkpoint @10.

Positive exploit : page 2 ADMITs (writer_verified, tip_value_validated, final owner V) => the client
                   accepts link.grant = K_b, a state that NEVER existed on the honest chain, as fresh.
Negative controls: (N1) the same fork as ONE terminal page -> CHAIN_TIP_STALE (freshness would catch it);
                   (N2) page 2 anchored at an honest checkpoint <= cursor height -> TICKET_PROOF_INVALID
                        (the last_block_hash binding catches it whenever it is evaluated);
                   (N3) honest presentation -> ADMIT with K_c.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("N-02")

NM = "id/n02-victim"
V = U.kp("n02-V")
POL = U.pol_key(V)
K_a, K_b, K_c = U.kp("n02-Ka"), U.kp("n02-Kb-compromised"), U.kp("n02-Kc")


def val(k):
    return sl.jcs_encode({"link": {"grant": k["xonly"]}})


def owner_wit(u, v):
    return U.honest_witness(POL, [V["sk"]], u, v)


# ---- honest chain ----------------------------------------------------------------------------
honest = U.Chain()
fu = U.make_firstupdate("n02", NM, POL, [V["sk"]], b"{}")
honest.add_block([fu])                                     # h1
u1 = U.make_update(fu, NM, POL, val(K_a), witness_fn=owner_wit)
honest.add_block([u1])                                     # h2
honest.add_empty(3)                                        # h3..h5
u2_replaced = U.make_update(u1, NM, POL, val(K_b), witness_fn=owner_wit)   # signed+broadcast, then RBF-replaced
u2_honest = U.make_update(u1, NM, POL, val(K_c), witness_fn=owner_wit)     # the replacement that confirms
assert u2_replaced.txid != u2_honest.txid
honest.add_block([u2_honest])                              # h6
honest.add_empty(14)                                       # h7..h20
TIP = honest.tip
NOW = honest.time_of(TIP) + 60                             # client wall clock: honest tip is fresh
REG = {"txid": fu.txid, "vout": 0}

# ---- attacker's stale private fork: one block 6' on top of honest h5 ----------------------------
fork = honest.fork(5)
fork.add_block([u2_replaced], ntime=honest.time_of(5) + 600, tag="fork")   # 6' (old timestamp, mined at leisure)
assert fork.block_hash(6) != honest.block_hash(6)


def p1_cursor(chain, last_tx):
    return {
        "custody_broken": False, "entries_seen": 3, "h_seg": 1, "height": 6,
        "last_block_hash": chain.block_hash(6), "last_tx_index": 1, "name": NM, "owner_policy": POL,
        "registration": REG, "registration_height": 1, "tip_value_validated": True,
        "txid": last_tx.txid, "vout": 0, "writer_verified": True,
    }


def page1(chain, last_tx):
    ups = [chain.proofs[fu.txid], chain.proofs[u1.txid], chain.proofs[last_tx.txid]]
    return U.page(NM, REG, chain.header_entries(0, 6), ups, has_more=True, extra={"next_cursor": p1_cursor(chain, last_tx)})


def page2(lo, cursor):
    return U.page(NM, REG, honest.header_entries(lo, TIP), [], has_more=False,
                  extra={"cursor_txid": cursor["txid"], "cursor_vout": cursor["vout"], "cursor_height": cursor["height"]})


# ---- EXPLOIT -------------------------------------------------------------------------------------
c1 = U.t2_case(page1(fork, u2_replaced), POL, require_writer=True, expected_registration=REG)
R.check("page 1 over the stale fork (has_more=true) ADMITs (no freshness on non-terminal pages)", U.run(c1), ("ADMIT", None))
d1 = U.t2_details(c1).details
cursor = d1["next_cursor"]                      # verifier-carried, exactly as the protocol prescribes
R.check("verifier-computed next_cursor.last_block_hash is the FORK block 6'", cursor["last_block_hash"], fork.block_hash(6))
R.check("page-1 tip value is link.grant=K_b (never confirmed on the honest chain)", d1["verified_updates"][-1]["value"], val(K_b).decode())

tc10 = honest.checkpoint(10)                    # client's OWN honest header-syncer checkpoint
c2 = U.t2_case(page2(10, cursor), POL, require_writer=True, require_custody_chain=True, expected_registration=REG,
               expected_cursor=cursor, trusted_checkpoint=tc10, current_time=NOW)
R.check("EXPLOIT: page 2 (honest fresh headers from client TC@10, updates=[]) ADMITs the forked state", U.run(c2), ("ADMIT", None))
d2 = U.t2_details(c2).details
R.check("EXPLOIT: writer_verified / tip_value_validated / custody_broken", (d2["writer_verified"], d2["tip_value_validated"], d2["custody_broken"]), (True, True, False))
R.check("EXPLOIT: verified_tip_height is the honest fresh tip", d2["verified_tip_height"], TIP)

# ---- NEGATIVE CONTROLS ---------------------------------------------------------------------------
single = U.page(NM, REG, fork.header_entries(0, 6), [fork.proofs[fu.txid], fork.proofs[u1.txid], fork.proofs[u2_replaced.txid]])
R.check("N1: same fork as ONE terminal page -> CHAIN_TIP_STALE",
        U.run(U.t2_case(single, POL, require_writer=True, expected_registration=REG, current_time=NOW)), ("REFUSE", "CHAIN_TIP_STALE"))
tc5 = honest.checkpoint(5)
c2_cov = U.t2_case(page2(5, cursor), POL, require_writer=True, expected_registration=REG,
                   expected_cursor=cursor, trusted_checkpoint=tc5, current_time=NOW)
R.check("N2: page 2 from honest TC@5 (<= cursor height 6) -> TICKET_PROOF_INVALID", U.run(c2_cov), ("REFUSE", "TICKET_PROOF_INVALID"))
c1h = U.t2_case(page1(honest, u2_honest), POL, require_writer=True, expected_registration=REG)
cur_h = U.t2_details(c1h).details["next_cursor"]
c2h = U.t2_case(page2(10, cur_h), POL, require_writer=True, expected_registration=REG,
                expected_cursor=cur_h, trusted_checkpoint=tc10, current_time=NOW)
R.check("N3: honest two-page presentation ADMITs", (U.run(c1h), U.run(c2h)), (("ADMIT", None), ("ADMIT", None)))
R.check("N3: honest state is link.grant=K_c", U.t2_details(c1h).details["verified_updates"][-1]["value"], val(K_c).decode())
R.note("the spliced page 2 never sees block 6' or 6: cursor.height(6) < headers[0].height(10) skips the last_block_hash binding")
R.finish("CLASS I MEDIUM CONFIRMED")
