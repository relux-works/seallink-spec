#!/usr/bin/env python3
"""
PoC ORIG-05 (LOW) — Refusal-code determinism: `verify_ward_approvals` evaluates the SL-ORIG-006
Pass-1 rule "all signing public keys are pairwise disjoint across slots -> GUARDIAN_INACTIVE"
inside Pass 2, AFTER the per-slot policy-equality / `0x0b` / signature checks. A presentation that
violates both therefore yields `WIRE_SIGNATURE` or `CRED_ISSUER_CLOSED` instead of the normative
first refusal `GUARDIAN_INACTIVE`.

Normative text (spec/SPEC-04-origin-and-guardianship.md)
  * line 102, Pass 1: "Across ALL entries in `guardian_approvals[]` ... verify before testing any
    entry's cryptographic signature or `0x0b` break status that: ... all approving slots resolve to
    pairwise-distinct `(name, registration)` guardians, AND all signing public keys
    (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots -> **`GUARDIAN_INACTIVE`**."
  * line 103, Pass 2: "(... Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2
    `CRED_ISSUER_CLOSED`)" ... policy equality / signatures -> `WIRE_SIGNATURE`.
  * line 84 (`SL-ORIG-005` distinct signer-key rule) and CONFORMANCE.md §2 item 1 (deterministic
    refusal ordering).

Verifier (tools/seallink_verifier.py `verify_ward_approvals`)
  * Pass 1 loop l.5556-5596 never looks at `item["signatures"]["sigs"][].pk`.
  * Pass 2 loop l.5599-5636: `rerr` -> `WIRE_SIGNATURE` (l.5600), `0x0b` -> `CRED_ISSUER_CLOSED`
    (l.5609-5624), signature (l.5625-5630) and only then `slot_pks.isdisjoint(seen_signer_pks)`
    -> `GUARDIAN_INACTIVE` (l.5631-5633).

Inputs (ward needs 2-of-2 for `contract_assent`)
  V1  a single guardian below quorum signs BOTH slot entries with his own key (the forged entry
      for the other slot names that key as its policy): shared signer pk + policy mismatch.
  V2  both guardians publish the same `link.grant` key and guardian #1 has an on-chain `0x0b`
      compromise break for it: shared signer pk + compromised role key.

Controls
  * POSITIVE: two guardians, two distinct keys -> ADMIT.
  * NEGATIVE: shared key, nothing else wrong -> `GUARDIAN_INACTIVE` (rule is implemented).
  * NEGATIVE: distinct keys, guardian #1 `0x0b`-compromised -> `CRED_ISSUER_CLOSED` (Pass 2 alone).

Exit status: 0 iff V1 or V2 returns a code other than the spec-mandated `GUARDIAN_INACTIVE`
while the controls behave as stated.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN


def build(*, g1_grant: dict[str, Any] | None = None, g2_grant: dict[str, Any] | None = None, g1_break: bool = False) -> dict[str, Any]:
    """Base ward fixture with BOTH initial slots activated (0x12); optional shared grant keys and 0x0b on guardian #1."""
    fx = rm._base_origin_fixture()
    k1 = g1_grant or fx["_keys"]["g1_gr"]
    k2 = g2_grant or fx["_keys"]["g2_gr"]
    fx["_k1"], fx["_k2"] = k1, k2
    wop = fx["origin_bundle"]["origin"]["payload"]
    g1_pin = fx["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]
    # guardian #1 name history (re-built so its link.grant can be chosen; same heights as the base fixture)
    extra = None
    if g1_break:
        base_hist = sv.make_name_history("id/parent-a", g1_pin["registration"], g1_pin["owner_policy"], {"link": {"grant": k1["xonly"]}}, first_height=748000, update_height=748600)
        prev_u = base_hist["updates"][-1]
        h_c = 749700
        brk = {
            "compromised_policy": {"m": 1, "pks": [k1["xonly"]]}, "genesis": G, "h_c": h_c,
            "issuer": {"name": "id/parent-a", "registration": g1_pin["registration"]},
            "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]}, "role": "grant",
            "type": "seallink-credential-break/1",
        }
        extra = [{
            "txid": rm._h32("orig05-g1-0x0b"), "confirmed_height": 749800, "value": {"link": {"grant": k1["xonly"]}},
            "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), 0x00, h_c=h_c).hex(),
        }]
    fx["chain"]["names"]["id/parent-a"] = sv.make_name_history(
        "id/parent-a", g1_pin["registration"], g1_pin["owner_policy"], {"link": {"grant": k1["xonly"]}},
        first_height=748000, update_height=748600, extra_updates=extra)
    if g1_grant is not None:  # incoming-guardian assent of slot 1 must be re-signed by the chosen key
        a0 = fx["origin_bundle"]["guardian_assents"][0]
        fx["origin_bundle"]["guardian_assents"][0] = sl.sign_envelope(a0["payload"], [k1["sk"]])
    # guardian #2 (id/parent-b) initial activation of slot 2
    g2_own, g2_seal = rm._kp("o-g2-own"), rm._kp("orig05-g2-seal")
    g2_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    act2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(fx["_keys"]["disp"]["comp"], g2_seal["comp"])}
    rec_p = {
        "active_policy": act2, "active_vout": 0, "activation_mode": "initial", "genesis": G, "guardian": g2_pin,
        "issuer": wop["issuer"], "network": "main", "origin_id": fx["_origin_id"],
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 1, "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": fx["_maj_unix"]}, "type": "seallink-guardian/1",
    }
    rec = sl.sign_envelope(rec_p, [fx["_keys"]["reg_cred"]["sk"]])
    ass = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": G, "issued_at": 1795220000, "network": "main", "nonce": rm._h32("orig05-g2a"),
        "party_id": "slot-2", "party_name": "id/parent-b", "party_role": "guardian", "target_id": sl.object_id(rec_p),
        "target_type": "seallink-guardian/1", "type": "seallink-assent/1"}, [k2["sk"]])
    tx = rm._h32("orig05-g2-0x12")
    fx["chain"]["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin["registration"], g2_pin["owner_policy"], {"link": {"grant": k2["xonly"]}}, first_height=748000, update_height=748600)
    fx["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = tx
    fx["chain"]["txs"][tx] = {"confirmed_height": 749020, "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(rec)).hex(),
                              "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(act2)}}}
    fx["origin_bundle"]["guardian_records"].append(rec)
    fx["origin_bundle"]["guardian_assents"].append(ass)
    fx["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin, "salt_hex": rm._h32("salt-g2")}
    return fx


def ward_assent(fx: dict[str, Any], sk_slot1: bytes, sk_slot2: bytes) -> dict[str, Any]:
    p = {
        "expires_at": 1795400000, "genesis": G,
        "guardian_context": {"event_class": "contract_assent", "origin_id": fx["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issued_at": 1795220000, "network": "main", "nonce": rm._h32("orig05-wa"), "party_id": "student-1",
        "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(fx["contract"]),
        "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    return sl.sign_guardian_envelope(p, [
        {"guardian_name": "id/parent-a", "revision": 1, "signers": [sk_slot1], "slot": 1},
        {"guardian_name": "id/parent-b", "revision": 1, "signers": [sk_slot2], "slot": 2},
    ])


def verdict(fx: dict[str, Any], env: dict[str, Any]) -> str:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    # the envelope itself is wire-valid (every per-slot SignatureSet verifies under its own embedded policy)
    assert v._verify_object_wire(env, expected_type="seallink-assent/1")[0], "fixture error: envelope must pass Step 1-9b"
    r = v.verify_assent(env, fx["contract"], fx["origin_bundle"], sv.ChainView(fx["chain"]))
    return r.refusal_code or r.verdict


def main() -> int:
    ok = True

    def expect(label: str, got: str, want: str) -> None:
        nonlocal ok
        good = got == want
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:84s} observed={got}")

    fx = build()
    expect("POSITIVE: slot 1 signed by K1, slot 2 signed by K2 (distinct keys)", verdict(fx, ward_assent(fx, fx["_k1"]["sk"], fx["_k2"]["sk"])), "ADMIT")

    shared = rm._kp("orig05-shared-grant")
    fx = build(g1_grant=shared, g2_grant=shared)
    expect("NEGATIVE: both guardians publish the SAME link.grant key and both sign with it", verdict(fx, ward_assent(fx, shared["sk"], shared["sk"])), "GUARDIAN_INACTIVE")

    fx = build(g1_break=True)
    expect("NEGATIVE: distinct keys, guardian #1 link.grant 0x0b-compromised (h_c=749700)", verdict(fx, ward_assent(fx, fx["_k1"]["sk"], fx["_k2"]["sk"])), "CRED_ISSUER_CLOSED")

    print("\nDEVIATIONS (spec-mandated first refusal in both cases: GUARDIAN_INACTIVE — Pass 1, shared signer pk)")
    fx = build()
    v1 = verdict(fx, ward_assent(fx, fx["_k2"]["sk"], fx["_k2"]["sk"]))
    print(f"  [{'DEVIATION' if v1 != 'GUARDIAN_INACTIVE' else 'conform  '}] V1 guardian #2 signs slot 2 AND forges the slot-1 entry with his own key K2   observed={v1}")
    fx = build(g1_grant=shared, g2_grant=shared, g1_break=True)
    v2 = verdict(fx, ward_assent(fx, shared["sk"], shared["sk"]))
    print(f"  [{'DEVIATION' if v2 != 'GUARDIAN_INACTIVE' else 'conform  '}] V2 shared link.grant key + 0x0b break on guardian #1                            observed={v2}")

    reproduced = ok and (v1 != "GUARDIAN_INACTIVE" or v2 != "GUARDIAN_INACTIVE") and v1 != "ADMIT" and v2 != "ADMIT"
    print("\nRESULT:", "DEVIATION REPRODUCED — signer-key disjointness is evaluated in Pass 2, not Pass 1" if reproduced else "not reproduced")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
