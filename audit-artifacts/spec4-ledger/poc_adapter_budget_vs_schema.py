#!/usr/bin/env python3
"""PoC ADP-05 — the adapter's default A-12 outpoint budget (4096) is far below what a schema-valid
`seallink-grant/1` delegation legitimately references, and it eagerly expands every row/stop coin; such
grants make `build_chain_view` raise a raw `ValueError` (not a registered refusal code).

Slice: tools/nc_rpc_adapter.py `_collect_wire_hints` ("Delegate ranges (bounded to SL-GRNT-010 count <= 2048)")
and the budget check in `build_chain_view` (`raise ValueError("Presenter hint budget exceeded (A-12)")`).

SPEC-06 §3 / schemas/grant.schema.json: `delegate.groups` holds 1..16 groups, each with 1..16 `ranges` of
1..2048 row coins, optionally mirrored by the same number of stop coins. A single maximal range with
`optional_stop` is already 2048 rows + 2048 stops = 4096 outpoints, and every grant also carries at least the
issuer registration outpoint and the seal, so the default budget is exceeded by ONE schema-valid range; the
schema maximum is 16*16*2048*2 = 1,048,576 outpoints. The verifier itself only ever looks at the single
row/stop coin of the presented child (seallink_verifier.py: `row_outpoint` / `stop_outpoint`).

Reachability: no chain activity; an honest issuer publishes a delegation grant with one range of 2048 row
coins and stop coins. Control: the same grant fragment with count=2047 observes fine.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapter_poc_kit import MockNode, banner, k, observer, sv  # noqa: E402

RANGE_ITEM_REF = "schemas/grant.schema.json#/$defs/GrantPayload/properties/delegate/properties/groups/items/properties/ranges/items"


def grant_fragment(count: int) -> dict:
    _sk, pk = k.key("adp05-row")
    row_pol = {"kind": "key", "pk": pk}
    rng = {
        "count": count,
        "first": 0,
        "script_policy": row_pol,
        "stop_first": 0,
        "stop_script_policy": row_pol,
        "stop_txid": "22" * 32,
        "txid": "11" * 32,
    }
    assert sv.validate_against_schema(RANGE_ITEM_REF, rng) is None, "range item must be schema-valid"
    # the two other outpoints every grant payload carries: issuer NamePin registration + grant seal
    return {
        "issuer": {"name": "id/adp05-issuer", "registration": {"txid": "33" * 32, "vout": 0}},
        "seal": {"txid": "44" * 32, "vout": 0, "script_policy": row_pol},
        "delegate": {"groups": [{"ranges": [rng]}]},
    }


def main() -> int:
    banner("ADP-05  default A-12 outpoint budget (4096) < one schema-valid delegation range with stop coins")
    schema = json.loads((ROOT / "schemas/grant.schema.json").read_text())
    grp = schema["$defs"]["GrantPayload"]["properties"]["delegate"]["properties"]["groups"]
    rngs = grp["items"]["properties"]["ranges"]
    cnt = rngs["items"]["properties"]["count"]
    print(f"schema: delegate.groups maxItems={grp['maxItems']}, ranges maxItems={rngs['maxItems']}, count maximum={cnt['maximum']} "
          f"-> up to {grp['maxItems'] * rngs['maxItems'] * cnt['maximum'] * 2:,} row+stop outpoints per grant")

    node = MockNode(start_height=50)

    def observe(count: int):
        wire = grant_fragment(count)
        try:
            cv = observer(node).build_chain_view(wire_objects=[wire])
            return "view", cv["observation_bracket"]["consistent"]
        except Exception as exc:  # noqa: BLE001 - the point is the raw exception type
            return type(exc).__name__, str(exc)

    ctl = observe(2047)
    att = observe(2048)
    print(f"[control] one range, count=2047 (+2047 stop coins, +2 pins = 4096 outpoints): {ctl}")
    print(f"[attack ] one range, count=2048 (+2048 stop coins, +2 pins = 4098 outpoints): {att}")
    codes = {c["code"] for c in json.loads((ROOT / "registry/refusal-codes.json").read_text())["codes"]}
    registered = any(code in att[1] for code in codes) if att[0] != "view" else True
    print(f"exception text names a registered refusal code: {registered}")

    # Second raw-exception path on untrusted wire input: `for s_item in payload.get("slots", [])` (nc_rpc_adapter.py:234)
    # iterates a presenter-controlled value without a type check.
    def observe_obj(wire: dict):
        try:
            observer(node).build_chain_view(wire_objects=[wire])
            return "view", ""
        except Exception as exc:  # noqa: BLE001
            return type(exc).__name__, str(exc)

    ros_ctl = observe_obj({"payload": {"type": "seallink-guardian-roster/1", "slots": []}})
    ros_att = observe_obj({"payload": {"type": "seallink-guardian-roster/1", "slots": 1}})
    print(f"[control] untyped roster-shaped object, slots=[]: {ros_ctl}")
    print(f"[attack ] untyped roster-shaped object, slots=1 : {ros_att}")

    bug = (ctl == ("view", True) and att[0] == "ValueError" and "hint budget exceeded" in att[1] and not registered
           and ros_ctl[0] == "view" and ros_att[0] == "TypeError")
    print()
    if bug:
        print("[CONFIRMED] ADP-05: a schema-valid delegation grant with a single maximal range (2048 rows + stop coins) "
              "cannot be observed with the reference adapter defaults; build_chain_view raises a raw ValueError instead "
              "of a registered refusal, and the schema maximum is 256x the budget; a malformed roster hint raises a raw TypeError.")
        return 0
    print("[NOT REPRODUCED] ADP-05")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
