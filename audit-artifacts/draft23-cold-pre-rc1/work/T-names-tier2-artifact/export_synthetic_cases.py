#!/usr/bin/env python3
"""Export the synthetic, consensus-valid regtest Tier-2 scenarios used by T-01 and T-03 as
security-conformance-style case objects (runner tier2_name_history) so a non-clean-room party can run them
through the reference (`execute_security_case`).  expected_* fields carry the TEXT-derived outcome per reading.
Writes synthetic_cases.json; prints a summary and the clean-room verdict for each."""
import os, sys, json, struct
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2verify as T, t2synth as S
cases = []
def add(cid, inputs, exp, note):
    v = T.verify(inputs, "artifact-notarization")
    cases.append({"id": cid, "runner": "tier2_name_history", "module": "artifact-notarization", "inputs": inputs,
                  "expected_verdict": exp[0], "expected_refusal": exp[1], "note": note, "rules": ["SL-ARTF-005"],
                  "cleanroom_literal_verdict": [v[0], v[1]]})
    print("%-60s text=%s clean-room(literal)=%s" % (cid, exp, v[:2]))
A = {"kind": "key", "pk": S.pub(S.priv("A")).hex()}; B = {"kind": "key", "pk": S.pub(S.priv("B")).hex()}
# T-01 intersection
ch, ups, meta = S.build_history(steps=[{"kind": "self", "key_from": "A"}, {"kind": "transfer", "key_from": "A", "key_to": "B", "hashtype": 0x02},
                                       {"kind": "self", "key_from": "B", "frame_hc": 0}])
add("slice-t-T01-postbreak-0x0b-hc-below-reg", {"page": S.page(ch, "id/slice-t", meta, ups), "pinned_network": "regtest",
    "pinned_genesis": ch.genesis, "expected_owner_policy": B}, ("UNDETERMINED", "TICKET_PROOF_INVALID (PROFILE:71) | ADMIT (SPEC-02:153)"),
    "T-01: SIGHASH_NONE transfer A->B at h3 (custody break), B self-update at h4 carries 0x0b(h_c=0 < reg_h=1)")
# T-03 witness-strip downgrade (S1 0x15 frame)
f15 = {"value": 0, "spk": S.slnk_frame(0x15, b"\x01" + b"\x33" * 32 + b"\x00")}
ch, ups, meta = S.build_history(steps=[{"kind": "self", "key_from": "A"}], fu_extra_outputs=[f15])
base = {"pinned_network": "regtest", "pinned_genesis": ch.genesis, "expected_owner_policy": A}
add("slice-t-T03-segwit-firstupdate-0x15-honest", dict(base, page=S.page(ch, "id/slice-t", meta, ups)), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"),
    "T-03 control: self-funded SegWit FIRSTUPDATE carrying a critical forward-only 0x15 frame, honest SegWitNameUpdateProof")
add("slice-t-T03-segwit-firstupdate-0x15-witness-stripped", dict(base, page=S.page(ch, "id/slice-t", meta, [S.to_legacy_proof(ups[0])] + ups[1:])),
    ("REFUSE", "TICKET_PROOF_INVALID (expected after fix; literal PROFILE:75 admits)"),
    "T-03: same registration, updates[0] presented as LegacyFirstUpdateProof (witness stripped, txid unchanged)")
json.dump(cases, open(os.path.join(W, "synthetic_cases.json"), "w"), indent=1)
print("wrote %d cases to synthetic_cases.json" % len(cases))
