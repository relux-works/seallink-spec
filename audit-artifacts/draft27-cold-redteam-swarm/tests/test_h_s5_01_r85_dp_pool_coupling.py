#!/usr/bin/env python3
"""
H-S5-01 (Badge II, tier-2): R8.5 Step 2 DP -> Step 3 `matched_js` non-uniqueness,
parent-order non-confluence, and residual-bucket collapse coupling omission in
`SPEC-06 §3` L107-108.

Root cause:
- `tools/seallink_ref.py:3625-3728` (`check_whole_parent_budget_r85`) defends
  against non-confluence by: (i) precomputing `pcap_pool_sig[j]` for every parent
  capability `j` and including it in the DP symmetry/memoization state key
  `(mbit, fmask, capped, pcap_pool_sig[j])`, and (ii) checking Step 3
  `_pools_valid_for_mask(mmask)` INSIDE the Step 2 DP leaf so the DP backtracks
  across feasible assignments until one also satisfies Step 3.
- `SPEC-06 §3` L107-108 omits BOTH mechanisms: Step 2 specifies a capacity-only
  DP collapsing identical residual `pcap` buckets, and Step 3 evaluates pools
  separately on `matched_js`. A conforming clean-room implementation reading
  `SPEC-06 §3` literally picks `P_0` (`max=10`) over `P_1` (`max=20`) when
  `rows=5, tcap.max=1, pool.max=20` (and collapses `P_0` with `P_1` because
  `min(10, 5) == min(20, 5) == 5`), returning `GRANT_CHILD_WIDER` on `[P_0, P_1]`
  while returning `ADMIT` on `[P_1, P_0]`, diverging from `tools/seallink_verifier.py`!
"""
from __future__ import annotations

import json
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
    return sl.sha256(f"h-s5-01:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-01:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _build_delegating_grant(reverse_parent_caps: bool) -> dict[str, Any]:
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    bob = _kp("bob")
    exec_k = _kp("exec")
    del_k = _kp("del-k")
    cseal_k = _kp("cseal-k")
    row_k = _kp("row-k")
    seal_k = _kp("seal-k")
    target = "mailbox:id/alice:work"

    # P_0 has max=10, P_1 has max=20 on the SAME quota 4-tuple.
    # Both authorize tcap (folder="Work/Ops", max="1", rows=5 -> total demand 5).
    # delegate.pools declares max="20", which is valid iff tcap is assigned to P_1 (matched_js={1}),
    # NOT P_0 (matched_js={0} -> 20 > 10)!
    p0 = {
        "action": "mail/send",
        "target": target,
        "where": {"subject": {"prefix": "Work"}},
        "quotas": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "seconds:86400", "max": "10"}],
    }
    p1 = {
        "action": "mail/send",
        "target": target,
        "where": {"subject": {"prefix": "Work/"}},
        "quotas": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "seconds:86400", "max": "20"}],
    }
    pcaps = [p1, p0] if reverse_parent_caps else [p0, p1]

    tcap = {
        "action": "mail/send",
        "target": target,
        "where": {"subject": {"eq": "Work/Ops"}},
        "quotas": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "seconds:86400", "max": "1"}],
    }
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "registration": {"txid": _h32("alice-reg"), "vout": 0},
            "owner_policy": alice_own["owner_pol"],
            "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]},
        },
        "recipient": {"mode": "key", "key": bob["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _h32("blk-749980"),
        "not_before_height": 749990,
        "not_after_height": 750100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": _h32("seal-tx"), "vout": 0, "script_policy": seal_k["owner_pol"]},
        },
        "capabilities": pcaps,
        "delegate": {
            "key": del_k["xonly"],
            "child_seal_key": cseal_k["pk33"],
            "pools": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "seconds:86400", "max": "20"}],
            "groups": [
                {
                    "template": {
                        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
                        "recipient_rule": {"mode": "exact_key", "key": bob["xonly"]},
                        "notary_mode": "none",
                        "capabilities": [tcap],
                    },
                    "ranges": [{"txid": _h32("row-tx"), "first": 0, "count": 5, "script_policy": row_k["owner_pol"]}],
                }
            ],
        },
    }
    env = sl.sign_envelope(grant_payload, [alice_grant["sk"]], m=1)
    err = sv.validate_against_schema("schemas/grant.schema.json", env, require_jsonschema=True)
    assert err is None, f"Grant failed Draft 2020-12 schema validation: {err}"
    return env


def _cleanroom_literal_spec_r85(delegate: dict[str, Any], parent_caps: list[dict[str, Any]]) -> bool:
    """
    Literal implementation of SPEC-06 §3 L107-108 (Step 2 capacity-only DP
    collapsing residual pcap buckets WITHOUT pcap_pool_sig, followed by Step 3
    pool check on the resulting matched_js).
    """
    pools = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in delegate["pools"]}
    pcap_q = [{(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in pc.get("quotas", [])} for pc in parent_caps]
    # Step 2: find first assignment satisfying capacity (5 <= 10 for j=0, 5 <= 20 for j=1)
    tcap = delegate["groups"][0]["template"]["capabilities"][0]
    rows = sum(r["count"] for r in delegate["groups"][0]["ranges"])
    tcap_q = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in tcap["quotas"]}
    cands = [
        j for j, pc in enumerate(parent_caps)
        if sl.capability_narrows(tcap, pc, arg_types={"subject": "string"})
        and all(rows * tcap_q[qk] <= pmax for qk, pmax in pcap_q[j].items())
    ]
    if not cands:
        return False
    # Step 2 returns first feasible assignment j_chosen = cands[0] (and even with
    # residual-bucket collapse WITHOUT pcap_pool_sig, min(10, 5) == min(20, 5) == 5
    # treats j=0 and j=1 as identical buckets!)
    matched_js = {cands[0]}
    # Step 3: evaluate pools on matched_js
    for qk, pval in pools.items():
        js_q = [j for j in matched_js if qk in pcap_q[j]]
        if js_q and pval > max(pcap_q[j][qk] for j in js_q):
            return False
    return True


def test_regression_control() -> None:
    """Reference tools/seallink_ref.py defends cleanly: ADMITs both [P_0, P_1] and [P_1, P_0] order-independently."""
    g_ab = _build_delegating_grant(reverse_parent_caps=False)
    g_ba = _build_delegating_grant(reverse_parent_caps=True)
    ok_ab, _ = sl.check_whole_parent_budget_r85(
        g_ab["payload"]["delegate"],
        parent_capabilities=g_ab["payload"]["capabilities"],
        arg_types_by_action={"mail/send": {"subject": "string"}},
    )
    ok_ba, _ = sl.check_whole_parent_budget_r85(
        g_ba["payload"]["delegate"],
        parent_capabilities=g_ba["payload"]["capabilities"],
        arg_types_by_action={"mail/send": {"subject": "string"}},
    )
    assert ok_ab is True and ok_ba is True, f"Reference R8.5 must ADMIT both orders, got {(ok_ab, ok_ba)}"


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariant:
    `SPEC-06 §3` L107-108 must unambiguously specify (1) coupling Step 3 pool
    checks inside the Step 2 DP leaf and (2) including parent pool-cap signatures
    (`pcap_pool_sig`) in the residual-bucket collapse key so a literal clean-room
    implementation matches `tools/seallink_ref.py` under all capability orderings.
    """
    g_ab = _build_delegating_grant(reverse_parent_caps=False)
    g_ba = _build_delegating_grant(reverse_parent_caps=True)

    ref_ab, _ = sl.check_whole_parent_budget_r85(
        g_ab["payload"]["delegate"],
        parent_capabilities=g_ab["payload"]["capabilities"],
        arg_types_by_action={"mail/send": {"subject": "string"}},
    )
    cr_ab = _cleanroom_literal_spec_r85(g_ab["payload"]["delegate"], g_ab["payload"]["capabilities"])
    cr_ba = _cleanroom_literal_spec_r85(g_ba["payload"]["delegate"], g_ba["payload"]["capabilities"])

    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    spec_mentions_pool_sig = ("pcap_pool_sig" in spec06) or ("pool-cap signature" in spec06)

    assert cr_ab == ref_ab and cr_ab == cr_ba and spec_mentions_pool_sig, (
        f"H-S5-01 Badge II CONFIRMED: tools/seallink_ref.py returns ADMIT ({ref_ab}) for [P_0, P_1], "
        f"while literal SPEC-06 §3 L107-108 returns REFUSE ({cr_ab}) for [P_0, P_1] and ADMIT ({cr_ba}) "
        f"for [P_1, P_0] (non-confluent!), and SPEC-06 omits both leaf Step-3 backtracking and pcap_pool_sig "
        f"(spec_mentions_pool_sig={spec_mentions_pool_sig})!"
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
