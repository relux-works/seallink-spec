#!/usr/bin/env python3
"""
H-S5-02 (Badge II, tier-2): `agent/session` `zero_debit_halt_counts` keying
contradiction in `SPEC-06 §2.2` L69 and `PROFILE-agent-v1 §6` L107.

Root cause:
- `tools/seallink_verifier.py:1886-1898, 2071-2089, 20003-20012, 23027-23084`
  defends cleanly by keying `zero_debit_halt_counts` by
  `(scope, (quota_kind, resource, unit, window), bucket_id)` with
  `scope = f"session:{sid}"` when `account == "session"`.
- BOTH `SPEC-06 §2.2` L69 AND `PROFILE-agent-v1 §6` L107 explicitly specify the
  wrong 6-tuple key `(account, grant_id, [row_ordinal], resource, window, bucket_id)`
  — omitting BOTH `quota_kind`/`unit` AND `session_id`!
- A clean-room implementation following the literal spec tuple:
  (A) double-counts a single `agent/session op="halt"` that carries BOTH
      `seallink/count(starts)` AND `seallink/duration` on the same `(resource, window, bucket_id)`,
      hitting `count == 2 > max(1, 2)` prematurely on Halt #2 (or failing the
      second line of Halt #1 when `starts_ceiling == 1`!);
  (B) merges `account == "session"` across two distinct bearer sessions `S1` and
      `S2` on the same `grant_id`, causing halting `S1` to brick emergency halt
      of `S2` with `QUOTA_EXCEEDED`!
"""
from __future__ import annotations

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
    return sl.sha256(f"h-s5-02:{label}".encode("utf-8")).hex()


def _make_halt_reservation_body(gid: str, inv_id: str, nonce: str, target: str) -> dict[str, Any]:
    return {
        "action": "agent/session",
        "op": "halt",
        "expires_at": 1770000300,
        "grant_id": gid,
        "invocation_id": inv_id,
        "nonce": nonce,
        "recorded_at": 1770000000,
        "reservations": [
            {
                "account": "own",
                "amount": "0",
                "bucket_id": "term",
                "grant_id": gid,
                "quota_kind": "seallink/count",
                "resource": target,
                "unit": "starts",
                "window": "term",
            },
            {
                "account": "own",
                "amount": "0",
                "bucket_id": "term",
                "grant_id": gid,
                "quota_kind": "seallink/duration",
                "resource": target,
                "unit": "seconds",
                "window": "term",
            },
        ],
    }


def _make_halt_session_use_body(sid: str, gid: str, target: str) -> dict[str, Any]:
    return {
        "action": "agent/session",
        "op": "halt",
        "grant_id": gid,
        "recorded_at": 1770000000,
        "session_id": sid,
        "debits": [
            {
                "account": "session",
                "amount": "0",
                "bucket_id": "term",
                "grant_id": gid,
                "quota_kind": "seallink/count",
                "resource": target,
                "unit": "starts",
                "window": "term",
            },
            {
                "account": "own",
                "amount": "0",
                "bucket_id": "term",
                "grant_id": gid,
                "quota_kind": "seallink/count",
                "resource": target,
                "unit": "starts",
                "window": "term",
            },
        ],
    }


def test_regression_control() -> None:
    """Reference FencedJournal keys zero_debit_halt_counts with (quota_kind, unit) AND session_id, avoiding both collisions."""
    gid = _h32("gid")
    target = "station:id/alice:slot1"
    j = sv.FencedJournal(
        _h32("jid-ctrl"),
        external_witness={},
        write_token=1,
        chain_scope=("main", GENESIS),
        enabled_modules={"core", "bearer-sessions"},
    )
    # 1. Halt #1 with BOTH starts + duration on same (resource, window="term", bucket_id="term")
    rb1 = _make_halt_reservation_body(gid, _h32("inv1"), _h32("n1"), target)
    j.append("reservation", rb1)
    k_starts = (f"own:{gid}", ("seallink/count", target, "starts", "term"), "term")
    k_dur = (f"own:{gid}", ("seallink/duration", target, "seconds", "term"), "term")
    assert j.zero_debit_halt_counts[k_starts] == 1, f"Reference must count starts=1 (not 2!), got {j.zero_debit_halt_counts}"
    assert j.zero_debit_halt_counts[k_dur] == 1

    # 2. Halt in Session S1 vs Session S2 on the SAME grant_id
    s1, s2 = _h32("sess1"), _h32("sess2")
    j.append("session-use", _make_halt_session_use_body(s1, gid, target))
    j.append("session-use", _make_halt_session_use_body(s2, gid, target))
    ks1 = (f"session:{s1}", ("seallink/count", target, "starts", "term"), "term")
    ks2 = (f"session:{s2}", ("seallink/count", target, "starts", "term"), "term")
    assert j.zero_debit_halt_counts[ks1] == 1 and j.zero_debit_halt_counts[ks2] == 1


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariant:
    `SPEC-06 §2.2` L69 and `PROFILE-agent-v1 §6` L107 MUST include `quota_kind`/`unit`
    and `session_id` (for `account == "session"`) in the `zero_debit_halt_counts`
    key tuple so a literal clean-room implementation does not double-count
    same-window `starts`+`duration` or merge distinct bearer sessions `S1`/`S2`.
    """
    gid = _h32("gid")
    target = "station:id/alice:slot1"
    starts_ceiling = 2

    # Simulate literal SPEC-06 §2.2 L69 / PROFILE-agent-v1 §6 L107 6-tuple key:
    # (account, grant_id, row_ordinal, resource, window, bucket_id)
    cr_counts: dict[tuple[Any, ...], int] = {}
    rb1 = _make_halt_reservation_body(gid, _h32("inv1"), _h32("n1"), target)
    # Validate entry schema
    e_probe = {
        "type": "seallink-journal-entry/1",
        "journal_id": _h32("jid-gap"),
        "pos": 1,
        "prev_commitment": sl.journal_commit_init(_h32("jid-gap"), "main", GENESIS),
        "kind": "reservation",
        "body": rb1,
    }
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", e_probe, require_jsonschema=True) is None

    for ln in rb1["reservations"]:
        k6 = (ln["account"], ln["grant_id"], ln.get("row_ordinal"), ln["resource"], ln["window"], ln["bucket_id"])
        cr_counts[k6] = cr_counts.get(k6, 0) + 1
    k6_own = ("own", gid, None, target, "term", "term")
    # After ONLY 1 halt, literal 6-tuple already reached 2 -> Halt #2 (allowed under starts_ceiling=2!) is REFUSED QUOTA_EXCEEDED!
    cr_allows_halt2 = (cr_counts[k6_own] + 1) <= max(1, starts_ceiling)

    # Probe B: Two distinct sessions S1, S2 with session starts_ceiling=1 on same grant_id
    s1, s2 = _h32("sess1"), _h32("sess2")
    cr_sess_counts: dict[tuple[Any, ...], int] = {}
    for ln in _make_halt_session_use_body(s1, gid, target)["debits"]:
        if ln["account"] == "session":
            k6s = (ln["account"], ln["grant_id"], ln.get("row_ordinal"), ln["resource"], ln["window"], ln["bucket_id"])
            cr_sess_counts[k6s] = cr_sess_counts.get(k6s, 0) + 1
    k6_sess = ("session", gid, None, target, "term", "term")
    cr_allows_s2_halt = (cr_sess_counts.get(k6_sess, 0) + 1) <= 1

    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    agent_prof = (REPO_ROOT / "profiles" / "PROFILE-agent-v1.md").read_text(encoding="utf-8")
    has_bad_6tuple = "(account, grant_id, [row_ordinal], resource, window, bucket_id)" in spec06 and (
        "(account, grant_id, [row_ordinal], resource, window, bucket_id)" in agent_prof
    )

    assert cr_allows_halt2 and cr_allows_s2_halt and not has_bad_6tuple, (
        f"H-S5-02 Badge II CONFIRMED: SPEC-06 §2.2 L69 & PROFILE-agent-v1 §6 L107 specify the wrong 6-tuple "
        f"`(account, grant_id, [row_ordinal], resource, window, bucket_id)` (present={has_bad_6tuple}): "
        f"(A) same-window starts+duration double-counts 1 halt as {cr_counts[k6_own]} -> Halt #2 under max=2 "
        f"refused (cr_allows_halt2={cr_allows_halt2}); (B) account=='session' omits session_id so halting S1 "
        f"bricks S2 (cr_allows_s2_halt={cr_allows_s2_halt}), diverging from tools/seallink_verifier.py!"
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
