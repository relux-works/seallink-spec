#!/usr/bin/env python3
"""
PoC ADM-03 — `recent_block` is never validated for `window_only` grants, which disables the
`link.grant` continuity walk (SL-IDEN-004) and the epoch-scoped `NAME_ROLE_CHANGED` closure for
exactly the grant class that has no other chain anchor.

Normative text
  * SPEC-02 §4 item 4: "Grant `recent_block` `R` MUST lie on the active chain
    (`getblockhash(R.height) == R.hash`) ... else `CHAIN_RECENCY_INVALID`."
  * SPEC-06 §1.4 (`SL-GRNT-004`): `recent_block_height <= not_before_height < not_after_height`.
  * SPEC-03 §1.2 (`SL-IDEN-004`): `link.grant` "MUST remain unchanged across every step from the
    grant's `recent_block` through the tip (detecting even `K1 -> K2 -> K1` rotations for grants
    issued before the rotation ...)"; the closure is "pinned by `retired_before_height` — so grants
    with `recent_block < retired_before_height` remain closed permanently".

Verifier
  * `_verify_backing_grant_chain`: `root_recent_h = chain.raw["blocks"].get(recent_block)`;
    the only "unknown block" refusal (`CHAIN_RECENCY_INVALID`) lives inside the
    `revocation.mode == "seal"` branch of Step 10c. For `window_only`, `root_recent_h is None`
    silently turns `resolve_role_policy(..., recent_block_height=None)` into a tip-only check and
    makes the Step 6c closure test `root_recent_h is not None and root_recent_h < ex_rbh` false.
  * No code path compares `recent_block` height with `not_before_height` (any revocation mode).

Scenario (executor opted in to `window_only` for `agent/brief`, the one registry action with
`require_seal = false`): the issuer's grant key K1 was exposed, the owner rotated K1 -> K2 and
later returned to K1 (the A -> B -> A case the spec explicitly designs for). A `window_only` grant
pre-signed under K1 during the exposure for a FUTURE 12-block window must stay dead.

Exit status: 0 iff the pre-rotation grant is refused with a real `recent_block` but admitted with
a `recent_block` hash that is not on the active chain.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN
TGT = "station:id/station-a:slot1"
H_ROTATE_AWAY = 750003  # K1 -> K2
H_ROTATE_BACK = 750006  # K2 -> K1


def _h32(label: str) -> str:
    return sl.sha256(f"poc-adm03:{label}".encode("utf-8")).hex()


def base(rotated: bool) -> dict[str, Any]:
    f = rm._base_invocation_fixture()
    f["executor_cfg"]["name"] = "id/station-a"
    f["executor_cfg"].pop("pin", None)
    f["executor_cfg"]["station_slot_bindings"] = {
        TGT: [{"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}]
    }
    f["chain"]["blocks"][_h32("block-750007")] = 750007  # a real active-chain block after the return to K1
    if rotated:
        cur = f["chain"]["names"]["id/alice"]
        val = sl.jcs_validate(sl.parse_name_output(bytes.fromhex(cur["updates"][-1]["output_script_hex"]))["value"].encode(), max_bytes=520)[1]
        k1 = val["link"]["grant"]
        k2 = sl.xonly_pubkey(sl.deterministic_privkey("poc-adm03-k2"))
        val_k2 = {**val, "link": {**val["link"], "grant": k2}}
        f["chain"]["names"]["id/alice"] = sv.make_name_history(
            "id/alice",
            f["_alice_reg"],
            f["_alice_owner_pol"],
            val,
            first_height=cur["updates"][0]["confirmed_height"],
            update_height=cur["updates"][-1]["confirmed_height"],
            extra_updates=[
                {"confirmed_height": H_ROTATE_AWAY, "txid": _h32("upd-k2"), "value": val_k2},
                {"confirmed_height": H_ROTATE_BACK, "txid": _h32("upd-k1-again"), "value": {**val, "link": {**val["link"], "grant": k1}}},
            ],
        )
    return f


def window_only(f: dict[str, Any], recent_block: str) -> dict[str, Any]:
    """Root `window_only` agent/brief grant signed by K1 for the 12-block window around the current tip."""
    g = copy.deepcopy(f)
    tip = g["chain"]["tip_height"]
    gp = copy.deepcopy(g["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": g["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    gp["revocation"] = {"mode": "window_only"}
    gp["not_before_height"] = tip - 2
    gp["not_after_height"] = tip + 5
    gp["recent_block"] = recent_block
    gp["capabilities"] = [{
        "action": "agent/brief",
        "quotas": [{"kind": "seallink/count", "max": "3", "resource": TGT, "unit": "starts", "window": "term"}],
        "target": TGT,
    }]
    env = sl.sign_envelope(gp, [g["_keys"]["alice_gr"]["sk"]])  # K1
    inv_p = copy.deepcopy(g["invocation"]["payload"])
    inv_p.update({
        "action": "agent/brief",
        "arguments": {"brief_sha256": _h32("brief"), "max_duration_sec": "60", "task_id": "t1"},
        "executor": gp["executor"],
        "proof_path": [{"grant_id": sl.object_id(gp)}],
        "target": TGT,
    })
    g["invocation"] = sl.sign_envelope(inv_p, [g["_keys"]["agent_req"]["sk"]])
    g["bundle"]["grants"] = [env]
    return g


def run(fx: dict[str, Any], journal: sv.FencedJournal | None = None, *, allow_window_only: bool = True) -> str:
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        operator_min_depth=1,
        allow_window_only=allow_window_only,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=None,
    )
    res = v.verify_invocation(
        fx["invocation"],
        copy.deepcopy(fx["bundle"]),
        sv.ChainView(copy.deepcopy(fx["chain"])),
        journal or sv.FencedJournal.from_dict({"journal_id": _h32("journal")}),
        fx["executor_cfg"],
        actual_message_meta=fx.get("actual_message_meta"),
    )
    return res.refusal_code or res.verdict


def show(label: str, got: str, spec: str) -> bool:
    print(f"  [{'ok' if got == spec else '!!'}] {label:<86} -> {got:<22} (spec: {spec})")
    return got == spec


def main() -> int:
    plain = base(rotated=False)
    rot = base(rotated=True)
    pre_rotation_block = plain["bundle"]["grants"][0]["payload"]["recent_block"]  # real block @749990
    post_return_block = _h32("block-750007")
    off_chain_block = _h32("not-on-the-active-chain")

    print("== Controls ==")
    ok = show("window_only without executor opt-in", run(window_only(plain, pre_rotation_block), allow_window_only=False), "GRANT_SEAL_REQUIRED")
    ok &= show("window_only, opt-in, no rotation, real recent_block", run(window_only(plain, pre_rotation_block)), "ADMIT")
    ok &= show("A->B->A history: grant pinned to REAL pre-rotation recent_block (h=749990)", run(window_only(rot, pre_rotation_block)), "NAME_ROLE_CHANGED")
    ok &= show("A->B->A history: genuinely new grant pinned to REAL post-return block (h=750007)", run(window_only(rot, post_return_block)), "ADMIT")
    sealed = copy.deepcopy(plain)
    gp = copy.deepcopy(sealed["bundle"]["grants"][0]["payload"])
    gp["recent_block"] = off_chain_block
    rm._reanchor_grant(sealed, gp)
    sealed["executor_cfg"] = rm._base_invocation_fixture()["executor_cfg"]
    ok &= show("sealed grant with off-chain recent_block (rule exists for mode='seal')", run(sealed), "CHAIN_RECENCY_INVALID")

    print("== Attack: the same K1-signed window_only grant, recent_block := hash NOT on the active chain ==")
    a1 = run(window_only(rot, off_chain_block))
    hit = not show("A->B->A history, off-chain recent_block, fresh journal", a1, "CHAIN_RECENCY_INVALID")

    # Stateful executor that has ALREADY journaled the epoch-scoped NAME_ROLE_CHANGED closure for K1.
    j = sv.FencedJournal.from_dict({"journal_id": _h32("stateful-journal")})
    first = run(window_only(rot, pre_rotation_block), j)
    has_closure = any(c.get("cause") == "NAME_ROLE_CHANGED" for c in j.closures.values())
    print(f"  (stateful) first presentation with real recent_block -> {first}; durable NAME_ROLE_CHANGED closure journaled: {has_closure}")
    a2 = run(window_only(rot, off_chain_block), j)
    hit &= not show("same journal, off-chain recent_block (Step 6c closure bypass)", a2, "CHAIN_RECENCY_INVALID")

    print("== Related LOW: recent_block_height <= not_before_height is not enforced (sealed grant) ==")
    back = rm._base_invocation_fixture()
    gp2 = copy.deepcopy(back["bundle"]["grants"][0]["payload"])
    rh = back["chain"]["blocks"][gp2["recent_block"]]
    gp2["not_before_height"] = rh - 500
    rm._reanchor_grant(back, gp2)
    b = run(back)
    low = not show(f"sealed grant, not_before_height = recent_block_height - 500 ({rh - 500} < {rh})", b, "GRANT_WINDOW_CLOSED")

    print()
    print(f"controls ok={ok}  unknown-recent_block bypass={hit and a1 == 'ADMIT' and a2 == 'ADMIT'}  window-precedes-recent admitted={low and b == 'ADMIT'}")
    if ok and hit and a1 == "ADMIT" and a2 == "ADMIT":
        print("VULNERABLE: an off-chain recent_block revives a pre-rotation window_only grant after K1 -> K2 -> K1.")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
