#!/usr/bin/env python3
"""C-08 — Provisional notary gossip vetoes that can never be overridden (artifact-release DoS by
any relayer replaying public, validly signed revocations).

Base: published vector d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit (trusted,
pinned notary N is present in the ticket with a fresh verified head whose SMT shows the act
REINSTATED at state_seq 2; gossip = N's old revocation rev1 at state_seq 1 -> superseded -> ADMIT).
Exploit: a relayer submits instead a revocation of the SAME act signed by N's current link.notary
key but carrying (b) the log_id of another (retired / fresh-root / parallel) log of N, or (c) an
implausible state_seq = 2^53-1.  Notary gossip is matched across ANY log_id, but supersession
requires gossip.log_id in the verified lineage and head_state_seq > gossip.state_seq, so both are
permanent ARTIFACT_POLICY_DENIED although N's own fresh head says the act is reinstated.
Negative controls: no gossip -> ADMIT; same-lineage stale gossip -> superseded -> ADMIT.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, bd11, h32, sl  # noqa: E402

R = H.Result("C-08")
base = H.case("d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit")
eco_gk = bd11._build_log_ecosystem("d20-gk", role="notary", with_4_checkpoints=False)  # deterministic: same notary key as the vector
g = base["inputs"]["provisional_revocations"][0]
assert sl.verify_signature_set(sl.signing_digest(g["payload"]), g["signatures"], expected_policy={"m": 1, "pks": [eco_gk["iss_role"]["xonly"]]}, obj_type=g["payload"]["type"])[0]


def with_gossip(gossip: list, tag: str) -> tuple:
    c = copy.deepcopy(base)
    c["inputs"]["provisional_revocations"] = gossip
    c["inputs"]["journal"]["journal_id"] = h32(f"c08-{tag}")
    return H.run(c)


def resign(**over) -> dict:
    return sl.sign_envelope({**g["payload"], **over}, [eco_gk["iss_role"]["sk"]])


R.check("CONTROL: no gossip -> ADMIT", with_gossip([], "none"), ("ADMIT", None))
R.check("CONTROL: same-lineage stale gossip (seq 1 < head seq 2) superseded -> ADMIT", with_gossip([g], "same"), ("ADMIT", None))
R.check("EXPLOIT (b): same act revocation from N's other (retired/fresh-root) log_id -> permanent DENY",
        with_gossip([resign(log_id=h32("c08-retired-root-log"))], "foreign"), ("REFUSE", "ARTIFACT_POLICY_DENIED"))
R.check("EXPLOIT (c): revocation with state_seq = 2^53-1 in N's own log -> permanent DENY",
        with_gossip([resign(state_seq=2**53 - 1, prev_record_id=h32("c08-prev"))], "max"), ("REFUSE", "ARTIFACT_POLICY_DENIED"))
R.note("spec: PROFILE-artifact-v1.md:30 (notary gossip matched across ANY epoch; override only if log_id in valid_log_ids AND head_state_seq > state_seq), :39 (absent proofs only for pinned logs)")
R.note("code: tools/seallink_verifier.py:16199-16238 (gossip pre-validation: notary log_id never lineage-filtered), 16806-16818 (supersession needs g_lid in head_vlids and head_sseq > g_sseq)")
R.finish("CLASS I LOW CONFIRMED")
