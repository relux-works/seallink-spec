#!/usr/bin/env python3
"""PoC for H-59 [Class I — HIGH]:
`FencedJournal.check_continuity()` (`seallink_verifier.py` L1501-1513) completes a crash-restart
`Pending` 1-entry tail (`store.pos == witness.pos + 1`) checking ONLY hash-step continuity and
permanently advancing `external_witness["pos"]` and `external_witness["commitment"]` WITHOUT
validating `entries[-1]`'s schema, `enabled_modules`, or semantic invariants!
Confirmed:
  (1) A schema-invalid, disabled-module (`session-state` under `enabled_modules={"core"}`) tail
      entry returns `check_continuity() == None`, permanently poisons the append-only external CAS
      witness to `(pos=1, commitment=c_bogus)`, and permanently bricks subsequent cold restarts
      (`replay_persisted_entries` fails closed `JOURNAL_LOST`);
  (2) Negative control: a corrupted hash-step commitment on `entries[-1]` returns `JOURNAL_LOST`
      leaving `external_witness["pos"] == 0` untouched.
"""
from __future__ import annotations

import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h59:{lbl}".encode()).hex()


def main() -> int:
    jid = h32("jid-59")
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules={"core"})
    c0 = j.commitment
    ew["commitment"] = c0

    # Craft a schema-invalid AND disabled-module (`session-state` under core-only!) persisted WAL tail entry
    # whose hash-chain step c1 = journal_commit_step(c0, bogus_entry) matches store.commitment!
    bogus_entry = {
        "type": "seallink-journal-entry/1",
        "journal_id": jid,
        "pos": 1,
        "prev_commitment": c0,
        "kind": "session-state",
        "body": {"bogus_schema_invalid_field": True},
    }
    c_bogus = sl.journal_commit_step(c0, bogus_entry)
    # Simulate WAL crash where store persisted bogus_entry at pos=1 while external witness is still at pos=0
    j.pos = 1
    j.commitment = c_bogus
    j.entries.append(bogus_entry)

    # POSITIVE EXPLOIT: check_continuity() advances external_witness to (1, c_bogus) & returns None!
    err = j.check_continuity()
    assert err is None, f"Expected check_continuity() to return None on Pending tail, got {err!r}"
    assert ew["pos"] == 1 and ew["commitment"] == c_bogus, f"Expected poisoned external witness, got {ew}"
    print(f"PASS [positive 1]: check_continuity() returned None and POISONED external_witness pos 0 -> {ew['pos']} with schema-invalid/disabled-module entry")

    # Confirm cold restart is now PERMANENTLY BRICKED (replay_persisted_entries marks store unreadable -> JOURNAL_LOST)!
    j_replayed = sv.FencedJournal.replay_persisted_entries(
        jid,
        j.entries,
        chain_scope=("main", GENESIS),
        write_token=1,
        external_witness=ew,
        enabled_modules={"core"},
    )
    assert j_replayed.check_continuity() == "JOURNAL_LOST", f"Expected cold restart to fail closed JOURNAL_LOST, got {j_replayed.check_continuity()!r}"
    print("PASS [positive 2]: cold restart against poisoned witness permanently bricked with JOURNAL_LOST")

    # NEGATIVE CONTROL: Corrupted hash-step commitment does NOT advance external_witness and returns JOURNAL_LOST!
    jid_n = h32("jid-59-neg")
    ew_n = {"journal_id": jid_n, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j_n = sv.FencedJournal(journal_id=jid_n, chain_scope=("main", GENESIS), write_token=1, external_witness=ew_n, enabled_modules={"core"})
    ew_n["commitment"] = j_n.commitment
    j_n.pos = 1
    j_n.commitment = h32("wrong-commitment")
    j_n.entries.append({**bogus_entry, "journal_id": jid_n, "prev_commitment": ew_n["commitment"]})
    err_n = j_n.check_continuity()
    assert err_n == "JOURNAL_LOST" and ew_n["pos"] == 0, f"Expected JOURNAL_LOST & witness untouched, got {err_n!r} ew={ew_n}"
    print(f"PASS [negative control]: corrupted hash-step commitment returns {err_n} with external_witness pos={ew_n['pos']} untouched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
