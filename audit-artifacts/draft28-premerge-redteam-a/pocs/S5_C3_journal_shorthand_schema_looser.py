#!/usr/bin/env python3
"""S5 contradiction #3: the closed runner-contract `JournalEntryShorthand` is looser than the canonical
`JournalEntry` it claims to match, so schema-valid conformance seeds are "corrupted storage" to the verifier.

ID:        S5-C3 (HYPOTHESES.md §9 "Clean-room contradictions confirmed from documents alone", item 3)
Class:     II (schema vs schema/prose divergence; the reference follows the canonical schema + SPEC-06 §6)
Severity:  LOW (conformance-harness contract only; no live-wire or security impact)

Claim
-----
schemas/runner-contract.schema.json#/$defs/JournalEntryShorthand says it is a "Closed kind-discriminated
shorthand initial_entries item matching schemas/invocation.schema.json#/$defs/JournalEntry bodies", but it
types `reservation.body.op`, `session-use.body.op` and `statement-head.body.statement_kind` as free strings
(1..64 chars) whereas the canonical JournalEntry restricts them to enums (`start|checkpoint|halt`, the 8
statement kinds).  A `JournalSeed` such as `{initial_entries: [{kind: "reservation", body: {..., op:
"pause"}}]}` therefore passes the closed runner contract, but SPEC-06:218/227 require every persisted /
replayed entry to pass full SPEC-01 §7 + schema validation, so the reference imports it as corrupted storage
(`JOURNAL_LOST`).  A clean-room harness that validates seeds only against the runner contract (which is the
closed schema written for that purpose) diverges.

Spec anchors:  schemas/runner-contract.schema.json#/$defs/JournalEntryShorthand (description + `op` /
               `statement_kind`), schemas/invocation.schema.json#/$defs/JournalEntry,
               spec/SPEC-06-grants-and-delegation.md:218 and :227, vectors/RUNNERS.md:104 (seed
               `initial_entries` = oneOf full JournalEntry OR shorthand).
Code anchors:  tools/seallink_verifier.py:1396-1404 (`from_dict` replays seed entries through `append`,
               marking `store_readable=False` on any failure), :1802-1813 (canonical schema validation in
               `append`).
Minimal fix:   Reuse the canonical enums (or `$ref` the canonical body definitions) inside
               JournalEntryShorthand; fix its statement-head description (4-tuple + per-class heads).
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "S5-C3"


def check(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        sys.exit(1)
    print(f"ok: {msg}")


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


SCOPE = ("main", bss.GENESIS_MAIN)


def seed(op: str) -> dict:
    return {"journal_id": h("s5-c3"), "initial_entries": [{"kind": "reservation", "body": {
        "invocation_id": h("inv"), "grant_id": h("grant"), "action": "agent/session", "nonce": h("nonce"),
        "expires_at": 1795220100, "recorded_at": 1795220000, "reservations": [], "op": op}}]}


def entry(op: str) -> dict:
    j = sv.FencedJournal(h("s5-c3"), chain_scope=SCOPE)
    return {"body": seed(op)["initial_entries"][0]["body"], "journal_id": j.journal_id, "kind": "reservation",
            "pos": 1, "prev_commitment": j.commitment, "type": "seallink-journal-entry/1"}


for op, label in (("halt", "control"), ("pause", "divergent")):
    rc_err = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/JournalSeed", seed(op),
                                        require_jsonschema=True)
    canon_err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", entry(op),
                                           require_jsonschema=True)
    j = sv.FencedJournal.from_dict(seed(op), default_chain_scope=SCOPE)
    cont = j.check_continuity()
    print(f"   op={op!r}: runner-contract JournalSeed err={rc_err!r}; canonical JournalEntry err={'set' if canon_err else None}; "
          f"reference from_dict continuity={cont!r}")
    if label == "control":
        check(rc_err is None and canon_err is None and cont is None and j.pos == 1,
              "[control] enum value: both schemas accept and the reference imports the seed (pos 1, continuity ok)")
    else:
        check(rc_err is None, "[divergence] closed runner-contract JournalSeed ACCEPTS reservation op 'pause'")
        check(canon_err is not None, "[divergence] canonical JournalEntry schema REJECTS the same body")
        check(cont == "JOURNAL_LOST" and j.pos == 0,
              "[divergence] reference treats the schema-valid seed as corrupted storage -> JOURNAL_LOST")

# The same looseness for statement-head.statement_kind (shorthand free string vs canonical enum).
sh_body = {"issuer_name": "id/c3", "issuer_registration": {"txid": h("reg"), "vout": 0}, "statement_kind": "not-a-kind",
           "signer_class": "role", "scope_key": "c3", "seq": 1, "statement_id": h("stmt")}
rc_sh = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/JournalEntryShorthand",
                                   {"kind": "statement-head", "body": sh_body}, require_jsonschema=True)
check(rc_sh is None, "[divergence] shorthand also accepts statement_kind 'not-a-kind' (canonical enum has 8 kinds)")

print(f"RESULT: CONFIRMED {ID}")
sys.exit(0)
