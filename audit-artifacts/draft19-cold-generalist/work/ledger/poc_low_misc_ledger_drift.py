#!/usr/bin/env python3
"""
LEDGER-09 (LOW, collected) — small prose / schema / registry / reference / vector drifts in the ledger slice.

  a. tools/seallink_verifier.py:2250-2251  `_is_bracket_consistent` calls `rb.get(...)` on a non-dict `rebracket_tip`
     -> uncaught AttributeError from `check_chain_observation`, although `check_rebracket` (2341-2343) maps the same
     input to CHAIN_CLOCK_ERROR and vector `d17-mut-rebracket-non-dict-refuse` (runner path `rebracket: true` only)
     expects a refusal.  spec/SPEC-02-ledger-and-names.md:56 "omitted or malformed fields fail closed".
  b. tools/seallink_verifier.py:1617-1619  `tip_height` is coerced with int(): a JSON string "750000" passes
     check_chain_observation although chainview.schema.json types it Uint53 (malformed field accepted).
  c. conformance/schemas/chainview.schema.json:155-168  `ChainViewLineage.required = [registration, updates]` while
     spec/SPEC-02-ledger-and-names.md:69 lists `history_truncated` without `?`; the verifier defaults an omitted
     flag to False (tools/seallink_verifier.py:2964) and the schema keeps `expired` / `expires_at_height` that
     neither tools/seallink_verifier.py nor tools/nc_rpc_adapter.py ever reads or writes.
  d. tools/seallink_verifier.py:2179 reads `opreturn_value_sat` and :2349 reads `rebracket_tip.clock_watermark`;
     neither key exists in the closed chainview schema (a schema-valid snapshot can never carry them).
  e. registry/opreturn-actions.json:17-18 carries two keys for the same range (`critical_forward_only_reserved_range`
     and the stale alias `critical_reserved_range`).
  f. vectors/security-conformance.json case id `d17-mut-iss-anchor-0x02-sibling-linkage-same-h-admit` expects REFUSE.
  g. spec/SPEC-02-ledger-and-names.md:200 + :259: a 0x02 grant batch needs one linkage INPUT of `A` per leaf, yet the
     batch size is specified as `1 <= N <= 65536`; at ~272 WU per P2WPKH input the 400,000 WU standard-tx limit
     allows about 1,470 leaves and the 4,000,000 WU block limit about 14,700.
  h. spec/SPEC-02-ledger-and-names.md:173 requires a "durable monotonic UTC clock watermark" and durably recorded
     first_sight; conformance/schemas/chainview.schema.json:264 + tools/nc_rpc_adapter.py:734 define
     clock_source = "operational_memory" (no state_path, nothing durable) and the verifier accepts it on `main`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

h32 = lambda s: sl.sha256(("ledger-poc:" + s).encode()).hex()  # noqa: E731


def base_chain(tip: int = 750000) -> dict:
    th, now = h32(f"tip-{tip}"), 1795220700
    return {"network": "main", "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "tip_height": tip, "tip_hash": th,
            "tip_header_time": now - 10, "tip_median_time_past": now - 3000, "tip_first_sight": now - 5, "now": now, "clock_watermark": now - 1000,
            "clock_source": "operational_persisted", "in_ibd": False, "txindex": True, "node_reachable": True, "best_header_height": tip,
            "observation_bracket": {"consistent": True, "start": {"hash": th, "height": tip}, "end": {"hash": th, "height": tip}},
            "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip, "hash_at_tip": th}],
            "blocks": {th: tip}, "block_times": {}, "txs": {}, "names": {}, "name_registrations": {}}


def main() -> int:
    v = sv.Tier1Verifier()
    res = {}

    # a. non-dict rebracket_tip
    ch = base_chain()
    ch["rebracket_tip"] = ["not", "a", "dict"]
    try:
        r = v.check_chain_observation(sv.ChainView(ch))
    except Exception as e:  # noqa: BLE001
        r = f"EXCEPTION {type(e).__name__}: {e}"
    r2 = v.check_rebracket(sv.ChainView(ch))
    print(f"a. rebracket_tip = list: check_chain_observation -> {r} | check_rebracket -> {r2}")
    res["a"] = isinstance(r, str) and r.startswith("EXCEPTION AttributeError") and r2 == "CHAIN_CLOCK_ERROR"

    # b. tip_height as JSON string
    ch = base_chain()
    ch["tip_height"] = "750000"
    rb = v.check_chain_observation(sv.ChainView(ch))
    print(f"b. tip_height = \"750000\" (string): check_chain_observation -> {rb or 'None (accepted)'}")
    res["b"] = rb is None

    # c/d. schema facts
    cvs = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text())
    lin = cvs["$defs"]["ChainViewLineage"]
    vsrc = (ROOT / "tools" / "seallink_verifier.py").read_text()
    asrc = (ROOT / "tools" / "nc_rpc_adapter.py").read_text()
    dead = [k for k in ("expired", "expires_at_height") if k in lin["properties"] and f'"{k}"' not in vsrc and f'"{k}"' not in asrc]
    print(f"c. ChainViewLineage.required = {lin['required']}; properties never read/written by verifier or adapter: {dead}")
    res["c"] = "history_truncated" not in lin["required"] and dead == ["expired", "expires_at_height"]
    tx_props = cvs["$defs"]["ChainViewTx"]["properties"]
    rb_props = cvs["$defs"]["ChainViewSnapshot"]["properties"]["rebracket_tip"]["properties"]
    d1 = '"opreturn_value_sat"' in vsrc and "opreturn_value_sat" not in tx_props and cvs["$defs"]["ChainViewTx"]["additionalProperties"] is False
    d2 = 'rb.get("clock_watermark"' in vsrc and "clock_watermark" not in rb_props
    print(f"d. reference reads tx.opreturn_value_sat (not in closed ChainViewTx): {d1}; reads rebracket_tip.clock_watermark (not in closed schema): {d2}")
    res["d"] = d1 and d2

    # e. registry alias
    reg = json.loads((ROOT / "registry" / "opreturn-actions.json").read_text())
    print(f"e. registry keys: critical_forward_only_reserved_range={reg.get('critical_forward_only_reserved_range')!r}, critical_reserved_range={reg.get('critical_reserved_range')!r}")
    res["e"] = reg.get("critical_forward_only_reserved_range") == reg.get("critical_reserved_range") == "0x15..0x1f"

    # f. stale vector id
    cases = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]}
    c = cases["d17-mut-iss-anchor-0x02-sibling-linkage-same-h-admit"]
    print(f"f. case id '...-same-h-admit' expects ({c['expected_verdict']}, {c['expected_refusal']})")
    res["f"] = c["expected_verdict"] == "REFUSE"

    # g. physical ceiling of a 0x02 grant batch
    wu_per_p2wpkh_in = 41 * 4 + (1 + 1 + 72 + 1 + 33)   # non-witness 41 B * 4 + witness (count, len+sig, len+pk)
    std, blk = 400_000 // wu_per_p2wpkh_in, 4_000_000 // wu_per_p2wpkh_in
    spec = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text().splitlines()
    g_txt = "spent directly by an input of `A`" in spec[199] and "`1 <= N <= 65536`" in spec[258]
    print(f"g. one linkage input per leaf ({wu_per_p2wpkh_in} WU each): <= {std} leaves in a standard tx, <= {blk} in a full block, spec allows N <= 65536 (prose present: {g_txt})")
    res["g"] = g_txt and std < 65536 and blk < 65536

    # h. non-durable clock source accepted on a non-regtest profile
    ch = base_chain()
    ch["clock_source"] = "operational_memory"
    rh = v.check_chain_observation(sv.ChainView(ch))
    spec173 = "durable monotonic UTC clock watermark" in spec[172]
    print(f"h. clock_source = operational_memory on main: check_chain_observation -> {rh or 'None (accepted)'}; SPEC-02:173 demands durability: {spec173}")
    res["h"] = rh is None and spec173

    print("sub-checks:", res)
    if all(res.values()):
        print("CONFIRMED: eight low-severity ledger-slice drifts reproduce (non-dict rebracket_tip crash, string tip_height accepted, schema/prose/reference field drift, duplicate registry key, stale vector id, physically unreachable 0x02 grant batch size, non-durable clock source accepted on main)")
        return 0
    print("NOT REPRODUCED: " + ", ".join(k for k, ok in res.items() if not ok))
    return 1


if __name__ == "__main__":
    sys.exit(main())
