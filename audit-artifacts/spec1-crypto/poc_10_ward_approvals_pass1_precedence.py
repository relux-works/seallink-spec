#!/usr/bin/env python3
"""
PoC 10 [MEDIUM]: `verify_ward_approvals()` (seallink_verifier.py:5554-5637) Checks
  `seen_signer_pks` Disjointness in Pass 2 Instead of Pass 1 — Violating SL-ORIG-006
  Refusal Precedence and Writing Spurious `CRED_ISSUER_CLOSED` Journal Closures!

Normative requirement (SPEC-04 §3.3 SL-ORIG-006 items 4-5):
  "4. Pass 1 — All slot states before any signature or 0x0b checks: Across ALL entries
      in guardian_approvals[], verify before testing any entry's cryptographic signature
      or 0x0b break status that: ... all approving slots resolve to pairwise-distinct
      (name, registration) guardians, AND all signing public keys (entry.signatures.sigs[].pk)
      are pairwise disjoint across slots -> GUARDIAN_INACTIVE.
   5. Pass 2 — Guardian signatures & 0x0b compromise check: ... Pass-1 GUARDIAN_INACTIVE
      always takes precedence over Pass-2 CRED_ISSUER_CLOSED."

Bug:
  `seen_signer_pks` is checked at L5631-5634 inside Pass 2 (AFTER `rerr` / WIRE_SIGNATURE
  at L5600, AFTER 0x0b `CRED_ISSUER_CLOSED` + `journal.record_closure()` at L5615-5624,
  and AFTER `verify_signature_set` at L5626-5630).

Result:
  - Slot 1 (`id/parent-a`, threshold `1-of-2 [K1, K2]`) and Slot 2 (`id/parent-b`,
    threshold `1-of-2 [K1, K3]`) BOTH sign with shared key `K1` (violating Pass-1
    signer-key disjointness -> MUST refuse `GUARDIAN_INACTIVE` with zero journal writes).
  - Case A: Slot 1's `link.grant` has a confirmed 0x0b compromise break ->
    `verify_ward_approvals()` erroneously returns `CRED_ISSUER_CLOSED` AND writes a
    durable `CRED_ISSUER_CLOSED` closure entry to `journal`!
  - Case B: Slot 1 has a policy mismatch (`WIRE_SIGNATURE`) while Slot 1 and Slot 2 share
    signer key `K1` -> erroneously returns `WIRE_SIGNATURE` instead of `GUARDIAN_INACTIVE`!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"poc10:{label}".encode()).hex()


def main() -> None:
    fx = rm._base_origin_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    now = chain_raw["now"]

    # Overlapping threshold keys: Slot 1 = 1-of-2 [K1, K2], Slot 2 = 1-of-2 [K1, K3]
    k1_sk = sl.deterministic_privkey("poc10-k1-shared")
    k2_sk = sl.deterministic_privkey("poc10-k2")
    k3_sk = sl.deterministic_privkey("poc10-k3")
    k1_pk, k2_pk, k3_pk = sl.xonly_pubkey(k1_sk), sl.xonly_pubkey(k2_sk), sl.xonly_pubkey(k3_sk)

    g1_pol = {"m": 1, "pks": sorted([k1_pk, k2_pk])}
    g2_pol = {"m": 1, "pks": sorted([k1_pk, k3_pk])}
    g1_pin_h = sl.sha256(sl.jcs_encode(g1_pol)).hex()
    g2_pin_h = sl.sha256(sl.jcs_encode(g2_pol)).hex()

    g1_own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc10-g1-own"))}
    g2_own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc10-g2-own"))}
    g1_reg = {"txid": _h32("g1-reg"), "vout": 0}
    g2_reg = {"txid": _h32("g2-reg"), "vout": 0}

    # Build id/parent-a with 1-of-2 [K1, K2] AND a confirmed 0x0b compromise break on g1_pol
    g1_hist = sv.make_name_history(
        "id/parent-a", g1_reg, g1_own_pol, {"link": {"grant": {"p": g1_pin_h}}},
        first_height=748000, update_height=748600,
    )
    # Add confirmed 0x0b break on update[1] (h_c = 748600)
    u1_prev = g1_hist["updates"][1]["prev_input"]
    brk_obj = {
        "compromised_policy": g1_pol,
        "genesis": GENESIS_MAIN,
        "h_c": 748600,
        "issuer": {"name": "id/parent-a", "registration": g1_reg},
        "name_input": {"txid": u1_prev["txid"], "vout": u1_prev["vout"]},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    g1_hist["updates"][1]["opreturn_hex"] = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), h_c=748600).hex()
    chain_raw["names"]["id/parent-a"] = g1_hist
    chain_raw["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_reg, g2_own_pol, {"link": {"grant": {"p": g2_pin_h}}},
        first_height=748000, update_height=748600,
    )

    ward_state = {
        "origin_id": fx["_origin_id"],
        "capacity": "ward",
        "binding": {"name": "id/child-leo"},
        "effective_binding": {"name": "id/child-leo"},
        "opened_majority_unix": fx["_maj_unix"],
        "roster": {
            "revision": 1,
            "revision_size": 2,
            "quorums": fx["origin_bundle"]["origin"]["payload"]["guardian_policy"]["quorums"],
        },
        "slots": {
            1: {
                "state": "active",
                "guardian_name": "id/parent-a",
                "guardian_pin": {"name": "id/parent-a", "owner_policy": g1_own_pol, "registration": g1_reg},
                "term": {"mode": "indefinite"},
            },
            2: {
                "state": "active",
                "guardian_name": "id/parent-b",
                "guardian_pin": {"name": "id/parent-b", "owner_policy": g2_own_pol, "registration": g2_reg},
                "term": {"mode": "indefinite"},
            },
        },
    }

    assent_p = {
        "expires_at": now + 3600,
        "genesis": GENESIS_MAIN,
        "guardian_context": {
            "event_class": "contract_assent",
            "origin_id": fx["_origin_id"],
            "revision": 1,
            "ward_name": "id/child-leo",
        },
        "issued_at": now,
        "network": "main",
        "party_id": "student-1",
        "party_name": "id/child-leo",
        "party_role": "student_ward",
        "target_id": sl.object_id(fx["contract"]),
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }

    # Both Slot 1 and Slot 2 sign using the SAME shared key K1!
    env_shared_k1 = sl.sign_guardian_envelope(
        assent_p,
        [
            {"guardian_name": "id/parent-a", "m": 1, "policy_pks": g1_pol["pks"], "revision": 1, "signers": [k1_sk], "slot": 1},
            {"guardian_name": "id/parent-b", "m": 1, "policy_pks": g2_pol["pks"], "revision": 1, "signers": [k1_sk], "slot": 2},
        ],
    )

    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    chain = sv.ChainView(chain_raw)

    # Case A: Slot 1 has 0x0b break AND Slot 1 & 2 share signer pk K1.
    # Spec SL-ORIG-006 Pass 1 -> MUST refuse GUARDIAN_INACTIVE with 0 journal writes!
    # Actual code -> refuses CRED_ISSUER_CLOSED and mutates journal!
    j = sv.FencedJournal(journal_id=_h32("j-poc10"))
    ok_a, err_a, _ = verifier.verify_ward_approvals(env_shared_k1, ward_state, chain, journal=j)
    print(f"[A] 0x0b on Slot 1 + shared K1 across Slot 1 & 2: ok={ok_a}, err={err_a} (expected GUARDIAN_INACTIVE), journal_entries={len(j.entries)}")
    assert not ok_a and err_a == "CRED_ISSUER_CLOSED" and len(j.entries) == 1

    # Case B: Remove 0x0b break, give Slot 1 a mismatched policy while still sharing K1 with Slot 2.
    # Spec SL-ORIG-006 Pass 1 -> MUST refuse GUARDIAN_INACTIVE before Pass-2 WIRE_SIGNATURE!
    # Actual code -> refuses WIRE_SIGNATURE!
    chain_raw_b = copy.deepcopy(chain_raw)
    chain_raw_b["names"]["id/parent-a"]["updates"][1].pop("opreturn_hex", None)
    wrong_pol = {"m": 1, "pks": [k1_pk]}
    env_mismatch = sl.sign_guardian_envelope(
        assent_p,
        [
            {"guardian_name": "id/parent-a", "m": 1, "policy_pks": wrong_pol["pks"], "revision": 1, "signers": [k1_sk], "slot": 1},
            {"guardian_name": "id/parent-b", "m": 1, "policy_pks": g2_pol["pks"], "revision": 1, "signers": [k1_sk], "slot": 2},
        ],
    )
    ok_b, err_b, _ = verifier.verify_ward_approvals(env_mismatch, ward_state, sv.ChainView(chain_raw_b))
    print(f"[B] Policy mismatch on Slot 1 + shared K1 across Slot 1 & 2: ok={ok_b}, err={err_b} (expected GUARDIAN_INACTIVE)")
    assert not ok_b and err_b == "WIRE_SIGNATURE"

    print("\nCONFIRMED MEDIUM: verify_ward_approvals() violates SL-ORIG-006 Pass-1 precedence for seen_signer_pks and writes spurious journal closure!")


if __name__ == "__main__":
    main()
