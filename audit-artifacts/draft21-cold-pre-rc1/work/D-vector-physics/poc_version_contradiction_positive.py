#!/usr/bin/env python3
"""PoC (slice D, claim 5): a POSITIVE vector's verdict depends on an internally contradictory / unmineable name tx.

Case: security-conformance.json `d19-mc3-v13-u13-version2-rejected` (origin_status, expected ADMIT_AUTONOMOUS).
The 0x13 T_rebind update 7e22c968.. of id/alice-v1 carries `version: 2` in names[..].updates[], while the SAME txid in
txs{} carries `version: 28928` (0x7100).

Anchors:
  spec/SPEC-02-ledger-and-names.md:51  "Namecoin OP_NAME_* transactions use transaction version 0x7100 (NAMECOIN_TX_VERSION)"
  spec/SPEC-04-origin-and-guardianship.md:234,239  0x13 flow uses "nVersion = 0x7100"
  conformance/schemas/chainview.schema.json:107,130,215  `version` exists on BOTH ChainViewConfirmedNameUpdate and ChainViewTx;
      spec/SPEC-02-ledger-and-names.md:69 does not even list `version` among the name-update fields; no precedence rule exists.
  CHANGELOG.md:47 (draft.19) "every positive conformance fixture ... 100% physically mineable single active Namecoin UTXO chain"
Physical fact: Namecoin consensus rejects any tx with name inputs/outputs whose nVersion != 0x7100, so a version-2 NAME_UPDATE
cannot be mined.  The only snapshot that is both internally consistent AND mineable sets version 0x7100 on both sides.
Exit 0 = CONFIRMED (verdict depends on the contradiction), 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import copy
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
CID = "d19-mc3-v13-u13-version2-rejected"


def main() -> int:
    import oracle
    sec = json.loads((pathlib.Path.cwd() / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    case = next(c for c in sec["cases"] if c["id"] == CID)
    ch = case["inputs"]["chain"]
    hits = [(nm, ui, u) for nm, lin in ch["names"].items() for ui, u in enumerate(lin["updates"])
            if isinstance(u.get("version"), int) and isinstance(ch["txs"].get(u["txid"], {}).get("version"), int)
            and u["version"] != ch["txs"][u["txid"]]["version"]]
    if not hits:
        print("RESULT: NOT-CONFIRMED no names-vs-txs version contradiction")
        return 1
    nm, ui, u = hits[0]
    print(f"{CID}: expected={(case['expected_verdict'], case['expected_refusal'])} note={case['note']!r}")
    print(f"  {nm}.updates[{ui}] txid={u['txid'][:16]} names.version={u['version']} txs.version={ch['txs'][u['txid']]['version']} "
          f"opreturn={u.get('opreturn_hex', '')[:16]}..")
    exp = (case["expected_verdict"], case["expected_refusal"])
    base = oracle.run_sec(case)
    a = copy.deepcopy(case)
    a["inputs"]["chain"]["names"][nm]["updates"][ui]["version"] = 0x7100
    mineable = oracle.run_sec(a)
    b = copy.deepcopy(case)
    b["inputs"]["chain"]["txs"][u["txid"]]["version"] = 2
    unmineable = oracle.run_sec(b)
    c = copy.deepcopy(case)
    c["inputs"]["chain"]["names"][nm]["updates"][ui].pop("version")
    tx_only = oracle.run_sec(c)
    print(f"  baseline (contradictory)              -> {base}")
    print(f"  consistent + mineable (both 0x7100)   -> {mineable}")
    print(f"  consistent + UNMINEABLE (both 2)      -> {unmineable}")
    print(f"  name-update version omitted (txs only)-> {tx_only}")
    if base == exp and mineable != exp and unmineable == exp:
        print(f"RESULT: CONFIRMED positive verdict {exp[0]} holds only if the 0x13 name tx is version 2 (unmineable) or the snapshot "
              f"contradicts itself; the consistent mineable snapshot yields {mineable}")
        return 0
    print("RESULT: NOT-CONFIRMED verdict does not depend on the contradiction")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
