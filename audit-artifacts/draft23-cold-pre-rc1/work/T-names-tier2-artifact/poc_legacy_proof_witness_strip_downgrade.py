#!/usr/bin/env python3
"""PoC T-03: presenter-side downgrade of an owner-authored SegWit OP_NAME_FIRSTUPDATE to a non-authorizing
`LegacyFirstUpdateProof` by stripping its witness (the txid, and therefore the txid Merkle proof, is unchanged).

PROFILE-artifact-v1:75 requires of a LegacyFirstUpdateProof only: witnessless tx (no 00 01 marker),
txid_branch + coinbase_merkle_branch "working in blocks both with AND without a BIP-141 coinbase witness
commitment", spend of prevout_tx's exact OP_NAME_NEW output (HASH160(rand||name)), a native SegWit FIRSTUPDATE
output, and "ALWAYS marks owner_authored = false".  Nothing requires the spent OP_NAME_NEW to be non-SegWit, the
name input to carry a scriptSig, or the FIRSTUPDATE to be non-self-funded ("witnessless non-self-funded legacy
registrar" at :67/:73 only describes when the variant MAY be used).  PROFILE:71 evaluates SLNK frames "strictly
when owner_authored == true", so stripping makes every frame on the registration inert.
Scenarios (consensus-valid synthetic regtest chain, own keys, real BIP-143 sigs, real witness commitment):
  S1 self-funded FIRSTUPDATE(A) + critical forward-only 0x15 frame, then owner self-update  -> honest SegWit proof
     must REFUSE ORIGIN_STATUS_INCOMPLETE (PROFILE:71, SPEC-02:269)
  S2 same with an active 0x13 VOLUNTARY_REBIND frame                                          -> ORIGIN_STATUS_INCOMPLETE
  S3 same with a malformed SLNK frame (version 0x02)                                          -> TICKET_PROOF_INVALID
  S4 FIRSTUPDATE-only page, owner value violates name-value schema ({"link":{}})              -> TICKET_PROOF_INVALID
  S5 FIRSTUPDATE value '{ }' (not Restricted JCS; superseded-value rule PROFILE:71) + owner update -> TICKET_PROOF_INVALID
Each is re-presented with updates[0] converted to a LegacyFirstUpdateProof (witness stripped).
CONFIRMED iff every honest page refuses and every stripped page ADMITs.  Exit 0 / 1 / 2.
"""
import os, sys, struct
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
try:
    import t2verify as T, t2lib as L, t2synth as S
    prof = open("profiles/PROFILE-artifact-v1.md").read().split("\n")
    a1 = "working in blocks both with AND without a BIP-141 coinbase witness commitment!" in prof[74] and "ALWAYS marks **`owner_authored = false`**" in prof[74]
    a2 = "`SLNK` frames are evaluated strictly when `owner_authored == true`" in prof[70]
    print("anchors PROFILE:75 legacy rules present:", a1, "| PROFILE:71 frames only when owner_authored:", a2)
    A = {"kind": "key", "pk": S.pub(S.priv("A")).hex()}
    f15 = {"value": 0, "spk": S.slnk_frame(0x15, b"\x01" + b"\x33" * 32 + b"\x00")}
    f13 = {"value": 0, "spk": S.slnk_frame(0x13, b"\x01" + b"\x44" * 32 + b"\x55" * 32 + struct.pack("<II", 0, 144) + b"\x00")}
    fbad = {"value": 0, "spk": S.slnk_frame(0x01, b"\x02" + b"\x66" * 32 + b"\x00")}
    scen = [("S1 0x15 critical frame on FIRSTUPDATE", dict(fu_extra_outputs=[f15]), [{"kind": "self", "key_from": "A"}]),
            ("S2 0x13 rebind frame on FIRSTUPDATE", dict(fu_extra_outputs=[f13]), [{"kind": "self", "key_from": "A"}]),
            ("S3 malformed SLNK on FIRSTUPDATE", dict(fu_extra_outputs=[fbad]), [{"kind": "self", "key_from": "A"}]),
            ("S4 schema-invalid owner value, FU only", dict(value=b'{"link":{}}'), []),
            ("S5 non-JCS superseded FU value + update", dict(value=b'{ }'), [{"kind": "self", "key_from": "A", "value": b"{}"}])]
    allok = a1 and a2
    for label, kw, steps in scen:
        st = steps if steps else [{"kind": "self", "key_from": "A"}]
        ch, ups, meta = S.build_history(steps=st, **kw)
        if not steps: ups = ups[:1]
        hi = ups[-1]["block_height"]
        base = {"pinned_network": "regtest", "pinned_genesis": ch.genesis, "expected_owner_policy": A}
        honest = T.verify(dict(base, page=S.page(ch, "id/slice-t", meta, ups, hi=hi)), "artifact-notarization")
        stripped_ups = [S.to_legacy_proof(ups[0])] + ups[1:]
        tx_h = L.parse_tx(bytes.fromhex(ups[0]["tx_hex"])); tx_s = L.parse_tx(bytes.fromhex(stripped_ups[0]["tx_hex"]))
        stripped = T.verify(dict(base, page=S.page(ch, "id/slice-t", meta, stripped_ups, hi=hi)), "artifact-notarization")
        st_state = stripped[2].get("state", {})
        print("%-42s honest=%s %-26s | stripped(txid %s)=%s %s wv=%s tvv=%s" % (
            label, honest[0], honest[1], "same" if tx_h["txid"] == tx_s["txid"] else "DIFFERENT", stripped[0], stripped[1],
            st_state.get("writer_verified"), st_state.get("tip_value_validated")))
        allok &= honest[0] == "REFUSE" and stripped[0] == "ADMIT" and tx_h["txid"] == tx_s["txid"]
    # with require_writer=True the S4 downgrade is caught, S1-S3 are not (later owner update restores writer_verified)
    print("RESULT: %s %s" % ("CONFIRMED" if allok else "NOT-CONFIRMED",
          "stripping the witness of an owner-authored SegWit FIRSTUPDATE turns 5/5 fail-closed refusals (0x15, 0x13, malformed SLNK, invalid tip value, non-JCS superseded value) into ADMIT under PROFILE:75 as written"
          if allok else "downgrade not reproduced"))
    sys.exit(0 if allok else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
