#!/usr/bin/env python3
"""H-S4-14 Counterexample: JournalEntry(log-head) & LogHeadSeed schema-vs-prose vout/seq contradictions (Badge I, tier-2).

Demonstrates:
  1. SPEC-05 §6(2) L180-181 normatively mandates `next_log_vout: const 1` and `handover_next_vout: const 1`
     (`vout 0` is ALWAYS the `0x14 OP_RETURN` commitment!).
  2. Yet `schemas/invocation.schema.json#/$defs/JournalEntry` (`kind == "log-head"`, L969 & L973) permits
     `next_log_outpoint.vout == 0` (`minimum: 0, maximum: 1`) and arbitrary `handover_next_outpoint.vout == 7`
     (`$ref: Outpoint` -> `Vout`), AND unmodified `FencedJournal.append("log-head", ...)` +
     `FencedJournal.replay_persisted_entries(...)` ADMIT both corrupt entries instead of refusing
     `WIRE_MEMBER` / `JOURNAL_LOST`!
  3. Similarly, `schemas/runner-contract.schema.json#/$defs/LogHeadSeed` accepts `max_seq = 5000 > 4096`
     and `confirmed_height = 0`, contradicting `JournalEntry(log-head)` (`maximum: 4096`, `minimum: 1`)
     and `SPEC-05 §6(1)` (`1 <= seq <= 4096`).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-14:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-14:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _base_lh_body(seal_pol: dict[str, Any], *, terminal: bool, outpoint_vout: int) -> dict[str, Any]:
    body: dict[str, Any] = {
        "block_hash": _h32("blk:100"),
        "checkpoint_id": _h32("cp-id"),
        "checkpoint_object_id": _h32("cp-oid"),
        "checkpoint_state_id": _h32("cp-sid"),
        "checkpoint_txid": _h32("cp-txid"),
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": 100,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": "id/issuer",
        "issuer_registration": {"txid": _h32("reg"), "vout": 0},
        "log_id": _h32("lid"),
        "log_root_height": 100,
        "max_seq": 1,
        "role": "cred",
        "root_log_id": _h32("lid"),
        "terminal": terminal,
    }
    if not terminal:
        body["next_log_outpoint"] = {"txid": _h32("cp-txid"), "vout": outpoint_vout}
        body["next_log_policy"] = seal_pol
    else:
        body["handover_next_outpoint"] = {"txid": _h32("cp-txid"), "vout": outpoint_vout}
        body["handover_next_policy"] = seal_pol
    return body


def test_regression_control() -> None:
    k_seal = _kp("seal")
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    jid = _h32("j-ok")

    # 1. Valid canonical vout == 1 (non-terminal & terminal handover) append and replay cleanly!
    j = sv.FencedJournal(jid, chain_scope=("main", GENESIS_MAIN))
    j.append("log-head", _base_lh_body(seal_pol, terminal=False, outpoint_vout=1))
    j.append("log-head", _base_lh_body(seal_pol, terminal=True, outpoint_vout=1))
    jr = sv.FencedJournal.replay_persisted_entries(
        jid, j.entries, chain_scope=("main", GENESIS_MAIN), witness_pos=j.pos, witness_commitment=j.commitment
    )
    assert jr.check_continuity() is None, f"Valid vout==1 replay control failed: {jr.check_continuity()}"

    # 2. next_log_outpoint.vout == 2 IS rejected by JournalEntry schema (WIRE_MEMBER)
    j2 = sv.FencedJournal(_h32("j-v2"), chain_scope=("main", GENESIS_MAIN))
    try:
        j2.append("log-head", _base_lh_body(seal_pol, terminal=False, outpoint_vout=2))
        raise AssertionError("Expected WIRE_MEMBER on next_log_outpoint.vout == 2")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER", f"Unexpected error on vout==2: {exc}"


def test_demonstration_gap() -> None:
    k_seal = _kp("seal")
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    jid = _h32("j-corrupt")

    # Corrupt entries violating SPEC-05 §6(2) L180-181 (vout == 1 mandatory; vout 0 is ALWAYS OP_RETURN!):
    bad_next_v0 = _base_lh_body(seal_pol, terminal=False, outpoint_vout=0)
    bad_ho_v7 = _base_lh_body(seal_pol, terminal=True, outpoint_vout=7)

    j = sv.FencedJournal(jid, chain_scope=("main", GENESIS_MAIN))
    accepted_v0 = False
    accepted_v7 = False
    try:
        j.append("log-head", bad_next_v0)
        accepted_v0 = True
    except ValueError:
        pass
    try:
        j.append("log-head", bad_ho_v7)
        accepted_v7 = True
    except ValueError:
        pass

    replay_ok = False
    if j.entries:
        jr = sv.FencedJournal.replay_persisted_entries(
            jid, j.entries, chain_scope=("main", GENESIS_MAIN), witness_pos=j.pos, witness_commitment=j.commitment
        )
        replay_ok = jr.check_continuity() is None

    # Also check LogHeadSeed schema permitting max_seq > 4096 and confirmed_height == 0
    bad_seed = {
        "block_hash": _h32("blk"),
        "checkpoint_id": _h32("cid"),
        "checkpoint_object_id": _h32("coid"),
        "checkpoint_state_id": _h32("csid"),
        "checkpoint_txid": _h32("ctx"),
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": 0,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": "id/issuer",
        "issuer_registration": {"txid": _h32("reg"), "vout": 0},
        "log_id": _h32("lid"),
        "log_root_height": 100,
        "max_seq": 5000,
        "role": "cred",
        "terminal": True,
    }
    seed_err = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LogHeadSeed", bad_seed, require_jsonschema=True)

    assert (not accepted_v0) and (not accepted_v7) and (seed_err is not None), (
        f"H-S4-14 GAP: JournalEntry(log-head) schema + FencedJournal.append/replay_persisted_entries "
        f"ACCEPTED illegal non-vout-1 outpoints contradicting SPEC-05 §6(2) L180-181: "
        f"next_log_outpoint.vout=0 accepted={accepted_v0}, handover_next_outpoint.vout=7 accepted={accepted_v7}, "
        f"replay_continuity_ok={replay_ok}; AND LogHeadSeed accepted max_seq=5000 & confirmed_height=0 (err={seed_err})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)
