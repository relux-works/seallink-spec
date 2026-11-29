#!/usr/bin/env python3
"""PoC F-07: a registration becomes permanently unresolvable after `max_history_steps` (4096) updates.

  * SPEC-02 §7 (`spec/SPEC-02-ledger-and-names.md:293`): "Verifiers MUST enforce a configurable maximum
    step bound when walking a name's update chain; hitting the bound refuses NAME_HISTORY_UNAVAILABLE".
  * `vectors/RUNNERS.md:40` fixes the conformance default `max_history_steps = 4096`;
    `tools/seallink_verifier.py:2126` applies it to the TOTAL confirmed history of the registration
    (`len(updates) > max_history_steps`), not to the walk back to `recent_block`.
  * SPEC-03 §1.1 / §3: every manifest change (any `sets.{auth,devices,certs,members}` head, `providers[]`,
    card, role policy hint) changes `m.h`/`m.s` and therefore costs one OP_NAME_UPDATE. History only grows;
    v1.0 defines no checkpoint / compaction, and every NamePin in live grants, contracts, `providers[]`,
    `sets.members`, credentials and guardian slots commits to the `registration` outpoint.

So an actively managed name (an organization maintaining `sets.members`, a provider, an issuer) simply
runs out: after update #4096 every grant, contract assent, credential and statement of that registration
refuses for every verifier that uses the conformance default, forever -- while a verifier configured with
a larger bound still admits (the two conforming verifiers disagree on the same chain).
At ~11 manifest updates per day the cliff is reached in one year.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN


def fixture_with_history(total_updates: int) -> dict:
    """Base ADMIT fixture whose issuer name id/alice has `total_updates` confirmed, clean, owner-authored updates."""
    fx = rm._base_invocation_fixture()
    val = {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}}
    extra = [
        {"txid": sl.sha256(f"poc-routine-update-{i}".encode()).hex(), "confirmed_height": 700020 + 10 * i, "value": val}
        for i in range(total_updates - 2)
    ]
    # FIRSTUPDATE @700000, first own update @700010, then one identical routine update every 10 blocks;
    # the last one is the on-time renewal that keeps the name live at tip 750010.
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], val, first_height=700000, update_height=700010, extra_updates=extra,
    )
    assert len(fx["chain"]["names"]["id/alice"]["updates"]) == total_updates
    assert fx["chain"]["names"]["id/alice"]["updates"][-1]["confirmed_height"] < 749990
    return fx


def run(fx: dict, max_steps: int | None) -> tuple[str, str | None, float]:
    kw = {} if max_steps is None else {"max_history_steps": max_steps}
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                         enforce_schemas=True, require_jsonschema=True, **kw)
    t0 = time.time()
    r = v.verify_invocation(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]),
                            sv.FencedJournal.from_dict(fx["journal"]), fx["executor_cfg"],
                            actual_message_meta=fx["actual_message_meta"])
    return r.verdict, r.refusal_code, time.time() - t0


def main() -> int:
    default_bound = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS).max_history_steps
    print("conformance default max_history_steps:", default_bound)
    at_cap = run(fixture_with_history(default_bound), None)
    over = fixture_with_history(default_bound + 1)
    over_default = run(over, None)
    over_bigger = run(over, 2 * default_bound)
    print(f"{default_bound} updates, default verifier          -> {at_cap[0]} {at_cap[1]}  ({at_cap[2]:.1f}s)")
    print(f"{default_bound + 1} updates, default verifier          -> {over_default[0]} {over_default[1]}  ({over_default[2]:.1f}s)")
    print(f"{default_bound + 1} updates, verifier with bound {2 * default_bound}  -> {over_bigger[0]} {over_bigger[1]}  ({over_bigger[2]:.1f}s)")
    ok = (
        at_cap[:2] == ("ADMIT", None)
        and over_default[:2] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
        and over_bigger[:2] == ("ADMIT", None)
    )
    print()
    if ok:
        print("One more routine owner-authored update than the bound turns a healthy issuer into a permanently")
        print("unresolvable one for default-configured verifiers; the owner cannot shrink history, and verifiers")
        print("with different (all conforming) bounds return different verdicts for the same confirmed chain.")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
