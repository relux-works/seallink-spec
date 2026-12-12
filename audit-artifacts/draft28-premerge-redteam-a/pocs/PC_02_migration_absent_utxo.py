#!/usr/bin/env python3
"""PC-02 / S5-H05: migration activation evidence for spent predecessor grant seals is specified two ways.

ID:        PC-02 (also covers S5-H05)
Class:     II (normative-text contradiction; the reference and the pinned vector follow SPEC-07)
Severity:  LOW (SL-ARCH-010 release defect in normative text; the security impact for a clean-room
           implementer is neutralized by the pinned vector `d28-migration-bare-absence`)

Claim
-----
SPEC-07 §2.2(4)(a) (spec/SPEC-07-services-and-portability.md:40) requires an explicit, confirmed Profile W
spender for every attested predecessor grant seal, resolved through `spent_by_txid` or
`predecessor_seal_spend_hints`, and says "Absence from the UTXO set, creation age and mempool spends alone
MUST refuse `SERVICE_MIGRATION_INVALID`".  The normative runner contract vectors/RUNNERS.md:277 (`migration`
row, §4.6 — not covered by the §3.3-only precedence note at RUNNERS.md:178) still says activation needs
"confirmed `absent_from_utxo` or `predecessor_seal_spend_hints` on `predecessor_grant_seals`
[`D26-FORK-8(3)`]", i.e. bare confirmed UTXO absence is listed as sufficient evidence.

Diverging input: `verify_migration(mode="activate")` where the only fenced predecessor seal output is
`{"absent_from_utxo": true}` on a confirmed creation tx, with no `spent_by_txid` and no hint.  A RUNNERS:277
implementation ADMITs (and appends `migration-applied`); SPEC-07 and the reference REFUSE
`SERVICE_MIGRATION_INVALID` with zero writes.  The PoC shows every other activation proof passes on that
exact input (control: add only the spender hint -> ADMIT), so the predecessor-evidence rule is the sole
deciding difference.  The hint variants (depth, wrong outpoint, mismatching backlink, 256 cap) are pinned by
vectors d10-l1-*, d26m-s7-*, d28-migration-inconsistent-hint, d28-migration-full-hint-map (Class III).

Spec anchors:  spec/SPEC-07-services-and-portability.md:40 vs vectors/RUNNERS.md:277 (precedence note
               RUNNERS.md:178 applies only to the §3.3 summary table); spec/SPEC-00-architecture.md:113
               (SL-ARCH-010: disagreement between normative texts/vectors is a release defect).
Code anchors:  tools/seallink_verifier.py:23899-23925 (`verify_migration` resolves `p_sp_id` only from
               `spent_by_txid` or a hint; `p_sp_tx is None` -> SERVICE_MIGRATION_INVALID);
               vector security-conformance-03 `d28-migration-bare-absence` (D28-FORK-3).
Minimal fix:   Edit vectors/RUNNERS.md:277 to "confirmed Profile W spender resolved via `spent_by_txid` or
               `predecessor_seal_spend_hints` (bare `absent_from_utxo` refuses, `D28-FORK-3`)".
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402,F401

ID = "PC-02"


def check(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        sys.exit(1)
    print(f"ok: {msg}")


# 1. The two normative texts.
runners = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()
spec07 = (ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8").splitlines()
r277, s40, r178 = runners[276], spec07[39], runners[177]
check(r277.startswith("| `migration` |")
      and "confirmed `absent_from_utxo` or `predecessor_seal_spend_hints` on `predecessor_grant_seals`" in r277,
      "RUNNERS.md:277 lists confirmed `absent_from_utxo` as sufficient predecessor-spend evidence")
check("Absence from the UTXO set, creation age and mempool spends alone MUST refuse `SERVICE_MIGRATION_INVALID`" in s40
      and "Resolve the spender through `spent_by_txid` or `predecessor_seal_spend_hints`" in s40,
      "SPEC-07:40 requires an explicit spender and refuses bare absence")
check("summary table" in r178, "RUNNERS.md:178 precedence note covers only the §3.3 summary table (not the §4.6 runner row)")

# 2. Diverging input, executed through the official public runner (strict schemas on).
vec = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
cases = {c["id"]: c for c in vec["cases"]}
bare = copy.deepcopy(cases["d28-migration-bare-absence"])
admit_ref = cases["d26-fix16-fork8-migration-absent-utxo-confirmed-admit"]
inp = bare["inputs"]
pred = inp["export_bundle"]["fencing_statement"]["payload"]["subject"]["predecessor_grant_seals"]
check(len(pred) == 1, "exactly one attested predecessor grant seal")
p = pred[0]
p_tx = inp["chain"]["txs"][p["txid"]]
p_out = p_tx["outputs"][str(p["vout"])]
check(p_out.get("absent_from_utxo") is True and "spent_by_txid" not in p_out
      and "predecessor_seal_spend_hints" not in inp and "predecessor_seal_spend_hints" not in inp["export_bundle"]
      and isinstance(p_tx.get("confirmed_height"), int) and inp["chain"]["blocks"].get(p_tx["block_hash"]) == p_tx["confirmed_height"],
      "input = confirmed predecessor creation tx whose output is only `absent_from_utxo: true` (no spender, no hint)")

verdict = bss.execute_security_case(copy.deepcopy(bare))
check(verdict == ("REFUSE", "SERVICE_MIGRATION_INVALID"),
      f"[divergence] reference follows SPEC-07: bare confirmed absence -> {verdict} with zero writes (RUNNERS:277 reading would ADMIT)")

# 3. Control on the same input and code path: supplying ONLY an explicit confirmed spender via the hint map
#    (the second evidence form both texts accept) turns the verdict into ADMIT, proving every other proof passes.
spender_id = admit_ref["inputs"]["chain"]["txs"][p["txid"]]["outputs"][str(p["vout"])]["spent_by_txid"]
ctl = copy.deepcopy(bare)
ctl["inputs"].pop("expect_zero_writes", None)
ctl["inputs"]["chain"]["txs"][spender_id] = copy.deepcopy(admit_ref["inputs"]["chain"]["txs"][spender_id])
check(ctl["inputs"]["chain"]["blocks"].get(ctl["inputs"]["chain"]["txs"][spender_id]["block_hash"])
      == ctl["inputs"]["chain"]["txs"][spender_id]["confirmed_height"], "grafted spender is confirmed on the same active chain")
ctl_absent_only = copy.deepcopy(ctl)
check(bss.execute_security_case(ctl_absent_only) == ("REFUSE", "SERVICE_MIGRATION_INVALID"),
      "[control] spender merely materialized but not referenced -> still refused (absence alone is never evidence)")
ctl["inputs"]["predecessor_seal_spend_hints"] = {f"{p['txid']}:{p['vout']}": spender_id}
check(bss.execute_security_case(ctl) == ("ADMIT", None),
      "[control] identical input + `predecessor_seal_spend_hints` -> ADMIT (only the predecessor-evidence rule differs)")

print(f"RESULT: CONFIRMED {ID}")
sys.exit(0)
