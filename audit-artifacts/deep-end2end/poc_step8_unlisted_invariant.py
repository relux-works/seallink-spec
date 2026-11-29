#!/usr/bin/env python3
"""PoC — reference Step 8 enforces an invariant that SPEC-01 §7 Step 8 does not list (clean-room divergence).

SPEC-01 §7 Step 8 enumerates exactly four post-schema WIRE_MEMBER invariants (receipt refusal_code registered, contract
party_id distinct, notary contract-ruling target == contract_id, manifest (service_type,label) distinct).
seallink_verifier.py:1503-1508 (_check_wire_semantics_step8_member) adds a fifth for seallink-journal-entry/1
(kind="settlement", outcome="uncertain" => every settlements[].released == "0"), and FencedJournal.append (:981-984)
repeats it.  schemas/invocation.schema.json#/$defs/JournalEntry does not express it.  A runner implementing SPEC-01
literally admits the object at wire level where the reference refuses WIRE_MEMBER.

usage: python3 -I poc_step8_unlisted_invariant.py <seallink-spec checkout>
"""
from __future__ import annotations

import copy
import sys

ROOT = sys.argv[1]
sys.path.insert(0, ROOT + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

h = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731
line = {"account": "own", "bucket_id": "term", "grant_id": h("g"), "quota_kind": "seallink/count", "released": "0",
        "resource": "mailbox:id/alice:work", "settled": "1", "unit": "requests", "window": "term"}
entry = {"body": {"grant_id": h("g"), "invocation_id": h("i"), "outcome": "uncertain", "receipt_sha256": h("r"),
                  "recorded_at": 1795220000, "settlements": [line]},
         "journal_id": h("j"), "kind": "settlement", "pos": 1, "prev_commitment": sl.journal_commit_init(h("j")),
         "type": "seallink-journal-entry/1"}
bad = copy.deepcopy(entry)
bad["body"]["settlements"][0]["released"] = "1"
bad["body"]["settlements"][0]["settled"] = "0"
v = sv.Tier1Verifier()
schema_ref = sv.registered_types()["seallink-journal-entry/1"]["schema"]
for label, obj in (("released=0", entry), ("released=1", bad)):
    sch = sv.validate_against_schema(schema_ref, obj)
    ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    print(f"{label}: Draft 2020-12 schema -> {sch or 'PASS'} | reference verify_wire_bytes -> {'ADMIT' if ok else res}")
sch_bad = sv.validate_against_schema(schema_ref, bad)
ok_bad, res_bad = v.verify_wire_bytes(sl.jcs_encode(bad))
print(f"\nRESULT: {'CONFIRMED' if sch_bad is None and not ok_bad and res_bad == 'WIRE_MEMBER' else 'NOT REPRODUCED'} — "
      "schema-valid object refused WIRE_MEMBER by an invariant absent from SPEC-01 §7 Step 8")
