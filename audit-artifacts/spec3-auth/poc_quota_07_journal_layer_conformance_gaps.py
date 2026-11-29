#!/usr/bin/env python3
"""
PoC QUOTA-07 (LOW) - four SPEC-06 §6 / §7 journal rules are not what the reference `FencedJournal` does:

(A) Partition binding is lost by the (mandatory) restart path.
    SPEC-06 §6 item 1: "`journal_id` bound strictly to ONE `(network, genesis)` partition (a journal
    initialized for one ledger MUST refuse cross-chain reuse with `CHAIN_MISMATCH` / `JOURNAL_LOST`)".
    `FencedJournal.replay_persisted_entries` (tools/seallink_verifier.py l.794-868) rebuilds the
    journal with `chain_scope = None`; journal entries carry no network/genesis; `bind_chain`
    (l.720-726) then binds the replayed journal to whichever chain touches it first. After a restart
    a verifier pinned to ANOTHER ledger is accepted - and the original ledger is then locked out.

(B) Attended recovery is not gated.
    SPEC-06 §6 item 5: "Record `recovery` entry with `fenced_at`, **wait** for a confirmed ledger
    block `boundary` whose `header_time > fenced_at + 7200s`, and conservatively treat all
    pre-fencing uncertain reservations as consumed."
    `schemas/invocation.schema.json#/$defs/JournalEntry` defines `kind = "recovery"` / `"boundary"`,
    but `FencedJournal.append` (l.951-1140) has no transition for either kind and no admission path
    consults them: an invocation is admitted and a `reservation` is appended 5 seconds after
    `fenced_at`, with no `boundary` entry at all.

(C) Append-time CAS: wrong refusal code for a concurrently advanced head.
    SPEC-06 §6 item 2: "Every `append` MUST perform an atomic CAS check against the external witness
    `(write_token, expected_head_pos)` and refuse **`JOURNAL_FENCED`** if another replica holds a
    newer `write_token` **or advanced the head concurrently**."
    `FencedJournal.append` l.995-996 raises `RuntimeError("JOURNAL_LOST")` for the head-position CAS
    miss (and vector `d8-mk-write-race-cas-lost` pins `JOURNAL_LOST`) -> spec text and
    code/vector disagree on the code for one and the same event.

(D) A CAS failure while writing a CLOSURE escapes as a raw Python exception.
    SPEC-06 §7: "If writing a newly observed `SEAL_SPENT` closure to the journal fails, the verifier
    MUST refuse admission"; §6 item 2: refuse `JOURNAL_FENCED`. `record_closure` (l.895-930) calls
    `self.append(...)` directly, not `_append_journal_checked`, so the `PermissionError` /
    `RuntimeError` raised by the CAS check propagates out of `verify_invocation` - no
    `VerifierResult`, no registered refusal code. The identical fault at `reservation` time is mapped
    correctly (vectors `d8-mk-write-race-cas-fenced` / `-lost`); the PoC uses the same `write_race`
    fault injection as the official `invocation` runner (tools/build_security_suite.py l.129-143).

All inputs are verifier-local journal state (RUNNERS.md) - these are spec<->code conformance gaps in
the anti-rollback layer, not presenter-driven bypasses.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_quota_07_journal_layer_conformance_gaps.py
Exit status: 0 iff all four gaps reproduce.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402  (imported as a module only; nothing is rebuilt)

GEN_MAIN = brm.GENESIS_MAIN
GEN_OTHER = brm._h32("poc-quota-07-some-other-ledger-genesis")


def verifier(network: str = "main", genesis: str = GEN_MAIN) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network=network, pinned_genesis=genesis, operator_min_depth=1, allow_window_only=False,
        enforce_schemas=True, require_jsonschema=True,
    )


def admit(f: dict[str, Any], journal: sv.FencedJournal) -> str:
    res = verifier().verify_invocation(
        f["invocation"], f["bundle"], sv.ChainView(f["chain"]), journal, f["executor_cfg"],
        actual_message_meta=f["actual_message_meta"],
    )
    return res.verdict if res.verdict != "REFUSE" else str(res.refusal_code)


def part_a() -> bool:
    print("== (A) (network, genesis) partition binding across witness-verified restart")
    f = brm._base_invocation_fixture()
    live = sv.FencedJournal.from_dict(f["journal"])
    v_main, v_other = verifier(), verifier("regtest", GEN_OTHER)
    first = admit(f, live)
    print("   live journal: mainnet invocation                       ->", first, "| chain_scope =", live.chain_scope[0])
    ctl = v_other._check_journal(live)
    print("   control: live journal offered to a regtest verifier    ->", ctl)

    # Mandatory restart path: replay persisted entries, verified against the external CAS witness head.
    replayed = sv.FencedJournal.replay_persisted_entries(
        live.journal_id, copy.deepcopy(live.entries), witness_pos=live.pos, witness_commitment=live.commitment,
    )
    same_state = (replayed.pos, replayed.commitment) == (live.pos, live.commitment) and replayed.check_continuity() is None
    print("   restart replay reproduces pos/commitment, continuity   ->", same_state, "| chain_scope =", replayed.chain_scope)
    att = v_other._check_journal(replayed)
    print("   ATTACK: replayed journal offered to the regtest verifier->", att, "(spec: CHAIN_MISMATCH / JOURNAL_LOST)")
    lock = v_main._check_journal(replayed)
    print("   ... and afterwards its own mainnet verifier gets        ->", lock, "| chain_scope =", replayed.chain_scope[0])
    return first == "ADMIT" and ctl == "CHAIN_MISMATCH" and same_state and att is None and lock == "CHAIN_MISMATCH"


def part_b() -> bool:
    print("== (B) attended-recovery gate (`recovery` entry without a later `boundary`)")
    f = brm._base_invocation_fixture()
    now = f["chain"]["now"]
    base = admit(f, sv.FencedJournal.from_dict(f["journal"]))
    print("   positive control: fresh journal                        ->", base)

    jcfg = dict(f["journal"])
    jcfg["initial_entries"] = [
        {"kind": "recovery", "body": {"fenced_at": now - 5, "new_write_token": 2, "prev_write_token": 1}}
    ]
    journal = sv.FencedJournal.from_dict(jcfg)  # schema-valid `recovery` entry accepted at pos 1
    got = admit(f, journal)
    kinds = [e["kind"] for e in journal.entries]
    print(f"   journal = [recovery(fenced_at = now-5s)], no boundary    -> {got} | entries now = {kinds}")
    print(f"   tip header_time - fenced_at = {f['chain']['tip_header_time'] - (now - 5)} s  (spec requires a confirmed boundary block > fenced_at + 7200 s)")
    return base == "ADMIT" and got == "ADMIT" and kinds == ["recovery", "reservation"]


def part_c() -> bool:
    print("== (C) append-time CAS against a shared external witness (two replicas, SAME write_token)")
    jid = brm._h32("poc-quota-07-cas-journal")

    def closure(tag: str) -> dict[str, Any]:
        return {"cause": "SEAL_SPENT", "observed_at": 1795220010, "subject": {"subject_id": brm._h32(tag), "subject_kind": "grant"}}

    witness: dict[str, Any] = {}
    rep_a = sv.FencedJournal(jid, external_witness=witness, write_token=1)
    rep_b = sv.FencedJournal(jid, external_witness=witness, write_token=1)
    _, err_a = sv._append_journal_checked(rep_a, "closure", closure("a"))      # replica A advances the head 0 -> 1
    _, err_b = sv._append_journal_checked(rep_b, "closure", closure("b"))      # replica B still expects head 0
    print("   replica A append                                       ->", err_a or "ok", "| witness.pos =", witness["pos"])
    print("   replica B append after A advanced the head concurrently ->", err_b, "(spec §6.2: JOURNAL_FENCED)")

    witness2: dict[str, Any] = {}
    rep_c = sv.FencedJournal(jid, external_witness=witness2, write_token=1)
    witness2["active_write_token"] = 2                                          # another replica took a newer token
    _, err_c = sv._append_journal_checked(rep_c, "closure", closure("c"))
    print("   control: newer write_token held elsewhere              ->", err_c)
    return err_a is None and err_b == "JOURNAL_LOST" and err_c == "JOURNAL_FENCED" and rep_b.pos == 0


def part_d() -> bool:
    print("== (D) CAS fence hits between the continuity check and a CLOSURE write (revoked grant seal)")

    def attempt(kind_hit: str, spend_seal: bool) -> str:
        f = brm._base_invocation_fixture()
        if spend_seal:  # issuer revoked: the verifier must journal a SEAL_SPENT closure before refusing
            f["chain"]["txs"][brm._h32("alice-seal-tx")]["outputs"]["0"]["spent_by_txid"] = brm._h32("poc-q07-revoke-tx")
        jid = brm._h32(f"poc-quota-07-d-{kind_hit}-{spend_seal}")
        journal = sv.FencedJournal.from_dict({"journal_id": jid})
        journal.external_witness = {
            "active_write_token": 1, "commitment": sv.FencedJournal(jid).commitment, "journal_id": jid, "pos": 0,
        }
        journal.write_token = 1
        orig_append = journal.append

        def racy_append(kind: str, body: dict[str, Any], **kw: Any) -> dict[str, Any]:
            if kind == kind_hit:  # another replica takes a newer fencing token right before this write
                journal.external_witness["active_write_token"] += 1
            return orig_append(kind, body, **kw)

        journal.append = racy_append  # type: ignore[method-assign]
        try:
            res = verifier().verify_invocation(
                f["invocation"], f["bundle"], sv.ChainView(f["chain"]), journal, f["executor_cfg"],
                actual_message_meta=f["actual_message_meta"],
            )
            return res.verdict if res.verdict != "REFUSE" else str(res.refusal_code)
        except Exception as exc:  # noqa: BLE001 - the unhandled exception IS the finding
            return f"UNHANDLED {type(exc).__name__}({exc})"

    no_race = attempt("none", True)
    ctl = attempt("reservation", False)
    att = attempt("closure", True)
    print("   control: seal spent, no race                           ->", no_race)
    print("   control: fence at RESERVATION write                    ->", ctl)
    print("   ATTACK : fence at CLOSURE write                        ->", att, "(spec: REFUSE JOURNAL_FENCED)")
    return no_race == "SEAL_SPENT" and ctl == "JOURNAL_FENCED" and att.startswith("UNHANDLED PermissionError")


def main() -> int:
    a = part_a()
    b = part_b()
    c = part_c() and part_d()
    print()
    print("observed     : (A) replayed journal silently re-binds to a different ledger; (B) admission + reservation")
    print("               5 s after a `recovery` entry with no `boundary`; (C) JOURNAL_LOST for a concurrent head advance;")
    print("               (D) PermissionError escapes verify_invocation when the fence hits a closure write")
    print("spec-expected: (A) CHAIN_MISMATCH / JOURNAL_LOST on cross-chain reuse, also after restart;")
    print("               (B) no admission until a confirmed `boundary` with header_time > fenced_at + 7200 s;")
    print("               (C) JOURNAL_FENCED ('... or advanced the head concurrently');")
    print("               (D) REFUSE JOURNAL_FENCED as a VerifierResult, never a raw exception")
    ok = a and b and c
    print("RESULT:", "DEVIATION REPRODUCED" if ok else f"not reproduced (A={a}, B={b}, C+D={c})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
