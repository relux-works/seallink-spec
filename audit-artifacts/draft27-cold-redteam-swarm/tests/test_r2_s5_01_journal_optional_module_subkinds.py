#!/usr/bin/env python3
"""
R2-S5-01 (Badge I, tier-2 — NEW Round-2 Code Bug): `FencedJournal.append()` and
`replay_persisted_entries()` fail to enforce `SPEC-01 §7 Step 7b` optional-module
gating on 3 discriminated `seallink-journal-entry/1` sub-kinds:
  1. `statement-head` with `statement_kind ∈ {"migration-accept", "migration-fence"}` (`service-migration`)
  2. `reservation` with `reservations[].account == "session"` (`bearer-sessions`)
  3. `settlement` with `settlements[].account == "session"` (`bearer-sessions`)

Root cause:
- `SPEC-06 §6(1)` L211 requires every `entry_n` to pass full `SPEC-01 §7` wire
  validation on both live append (`ACTION_UNSUPPORTED`) and restart replay (`JOURNAL_LOST`).
- `SPEC-01 §7 Step 7b` L215 AND `Tier1Verifier.verify_wire_bytes` (L2784-2798)
  explicitly gate all 3 sub-kinds above under `service-migration` / `bearer-sessions`.
- However, `FencedJournal.append` (`tools/seallink_verifier.py:1578-1586`) only
  checks `session-state`, `session-use`, `nonce(scope="session-open")`, and
  `migration-applied`, completely omitting those 3 discriminated sub-kinds!
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"r2-s5-01:{label}".encode("utf-8")).hex()


def _make_entry(jid: str, pos: int, prev_c: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
    e = {
        "body": copy.deepcopy(body),
        "journal_id": jid,
        "kind": kind,
        "pos": pos,
        "prev_commitment": prev_c,
        "type": "seallink-journal-entry/1",
    }
    err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", e, require_jsonschema=True)
    assert err is None, f"Crafted JournalEntry({kind}) failed schema validation: {err}"
    return e


def _sample_bodies() -> dict[str, tuple[str, dict[str, Any]]]:
    gid = _h32("gid")
    inv_id = _h32("inv")
    return {
        "migration_applied": (
            "migration-applied",
            {
                "holder_name": "id/alice",
                "holder_registration": {"txid": _h32("hreg"), "vout": 0},
                "inventory_sha256": _h32("invsha"),
                "label": "work",
                "migration_id": _h32("mid"),
                "recorded_at": 1770000000,
                "service_type": "mail",
                "source_journal_pos": 1,
                "source_name": "id/oldprov",
                "source_registration": {"txid": _h32("sreg"), "vout": 0},
            },
        ),
        "stmt_head_mig_fence": (
            "statement-head",
            {
                "issuer_name": "id/oldprov",
                "issuer_registration": {"txid": _h32("sreg"), "vout": 0},
                "scope_key": _h32("scope"),
                "seq": 1,
                "signer_class": "role",
                "statement_id": _h32("sid"),
                "statement_kind": "migration-fence",
            },
        ),
        "res_session_acct": (
            "reservation",
            {
                "action": "mail/send",
                "expires_at": 1770000300,
                "grant_id": gid,
                "invocation_id": inv_id,
                "nonce": _h32("n1"),
                "recorded_at": 1770000000,
                "reservations": [
                    {
                        "account": "session",
                        "amount": "1",
                        "bucket_id": "term",
                        "grant_id": gid,
                        "quota_kind": "seallink/count",
                        "resource": "mailbox:id/alice:work",
                        "unit": "messages",
                        "window": "term",
                    }
                ],
            },
        ),
        "set_session_acct": (
            "settlement",
            {
                "grant_id": gid,
                "invocation_id": inv_id,
                "outcome": "executed",
                "receipt_sha256": _h32("rsha"),
                "recorded_at": 1770000001,
                "settlements": [
                    {
                        "account": "session",
                        "bucket_id": "term",
                        "grant_id": gid,
                        "quota_kind": "seallink/count",
                        "released": "0",
                        "resource": "mailbox:id/alice:work",
                        "settled": "1",
                        "unit": "messages",
                        "window": "term",
                    }
                ],
            },
        ),
    }


def test_regression_control() -> None:
    """Core-only Tier1Verifier.verify_wire_bytes rejects ALL 3 sub-kinds with ACTION_UNSUPPORTED, and FencedJournal rejects migration-applied."""
    v_core = sv.Tier1Verifier("main", GENESIS, enabled_modules={"core"}, require_jsonschema=True)
    jid = _h32("jid-ctrl")
    c0 = sl.journal_commit_init(jid, "main", GENESIS)
    bodies = _sample_bodies()

    # Tier1Verifier.verify_wire_bytes obeys SPEC-01 §7 Step 7b on ALL 4 entries!
    for name, (kind, body) in bodies.items():
        ent = _make_entry(jid, 1, c0, kind, body)
        ok, code = v_core.verify_wire_bytes(sl.jcs_encode(ent))
        assert not ok and code == "ACTION_UNSUPPORTED", f"verify_wire_bytes should reject {name} with ACTION_UNSUPPORTED, got {(ok, code)}"

    # FencedJournal DOES reject migration-applied when service-migration is disabled
    j = sv.FencedJournal(jid, external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core"})
    try:
        j.append(*bodies["migration_applied"])
        raise AssertionError("Expected ACTION_UNSUPPORTED on migration-applied")
    except ValueError as exc:
        assert str(exc) == "ACTION_UNSUPPORTED", f"Unexpected error: {exc}"


def test_demonstration_gap() -> None:
    """
    Intended invariant (SPEC-01 §7 Step 7b + SPEC-06 §6(1) L211):
    A core-only `FencedJournal(enabled_modules={"core"})` MUST refuse
    `ACTION_UNSUPPORTED` on live `append()` (and `JOURNAL_LOST` on
    `replay_persisted_entries()`) for:
      - `statement-head` with `statement_kind == "migration-fence"`
      - `reservation` with `account == "session"`
      - `settlement` with `account == "session"`
    """
    jid = _h32("jid-gap")
    bodies = _sample_bodies()
    accepted_live: list[str] = []

    j = sv.FencedJournal(jid, external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core"})
    for label in ("stmt_head_mig_fence", "res_session_acct", "set_session_acct"):
        kind, body = bodies[label]
        try:
            j.append(kind, body)
            accepted_live.append(label)
        except ValueError as exc:
            assert str(exc) == "ACTION_UNSUPPORTED", f"Expected ACTION_UNSUPPORTED for {label}, got {exc}"

    # Also test replay_persisted_entries on core-only journal
    ew_snap = copy.deepcopy(j.external_witness)
    j_rep = sv.FencedJournal.replay_persisted_entries(
        jid, copy.deepcopy(j.entries), chain_scope=("main", GENESIS), external_witness=ew_snap, write_token=1, enabled_modules={"core"}
    )
    rep_err = j_rep.check_continuity()

    assert not accepted_live and rep_err == "JOURNAL_LOST", (
        f"R2-S5-01 Badge I CONFIRMED: core-only FencedJournal(enabled_modules={{'core'}}) "
        f"admitted disabled-module Step-7b journal sub-kinds {accepted_live!r} on live append "
        f"AND replayed them with check_continuity()={rep_err!r} instead of ACTION_UNSUPPORTED / JOURNAL_LOST!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
