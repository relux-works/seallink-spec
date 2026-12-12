#!/usr/bin/env python3
"""S3-H06: `0x0f retain_active` eligibility depends on whether a verifier saw the halt in its mempool
before eff_h(R+1) -- two verifiers with the same confirmed chain disagree on the slot permanently.

Class: II (SPEC-04:132 "... and no later confirmation above eff_h(R + 1)" vs SPEC-04:159 "including
          when the current spend confirms above the cutoff"; the reference follows :159, which makes
          the slot state observer-dependent; no vector pins the case)
Severity: MEDIUM (guardian-authority split between honest verifiers on one confirmed chain: the
          observer that persisted the closure burns the slot (successors never recognised, GUARDIAN_INACTIVE
          on their approvals until a corrective 0x0f new_vacant), a fresh observer retains it and
          follows the confirmed halt to `vacant`.  Triggered by any halt broadcast in the last block
          before eff_h(R+1) that confirms one block late -- no special privilege beyond the halting
          guardian/disposer, and possible without malice.)

Claim
-----
Roster R+1 (`retain_active` for slot 1) takes effect at eff_h(R+1) = 749744.  A clean active->vacant
halt of slot 1 is seen in V1's mempool before eff_h (V1 persists the durable SEAL_SPENT closure with
observed_height <= eff_h) and confirms at 749800 > eff_h.  V2 starts later with an empty journal.
  * V1: snapshot at eff_h -> `halted` (closure) -> retain_active ineligible -> slot `contested_burned`
  * V2: snapshot at eff_h -> `active` -> retained -> confirmed halt at 749800 -> slot `vacant`
Control: the same halt confirmed at 749744 (<= eff_h) -> both observers: `contested_burned`.
Under the SPEC-04:132 reading ("no later confirmation above eff_h") V1 would also retain the slot,
matching V2.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:132 (contested_burned only with "no later confirmation above eff_h(R + 1)")
  spec/SPEC-04-origin-and-guardianship.md:159 ("including when the current spend confirms above the cutoff")
  spec/SPEC-00-architecture.md:51 (confirmed chain state is the deterministic fact shared across observers)
Code anchors
  tools/seallink_verifier.py:10466-10486 (trace_slot active branch: `closed` + `h_stx_a > limit_h -> halted if closed`)
  tools/seallink_verifier.py:10673-10688 (roster snapshot at roster_eff_h; only active/zero_authority are retainable)
  tools/seallink_verifier.py:10708-10722 (retain_active -> contested_burned when not in prev_active_by_op)

Proposed minimal fix
  Adopt the SPEC-04:132 rule: in the eff_h(R+1) snapshot, a durable evicted-halt closure burns the
  slot only if the active outpoint has no confirmed clean spend at all; when the spend later confirms
  above eff_h, carry the slot as active and let R+1 apply the confirmed halt (vacant).  Delete the
  :159 clause and pin a vector with the halt confirmed at eff_h + 1 and a pre-eff_h closure.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S3-H06"
CASE_ID = "d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit"
EFF_H = 749744
DUMMY_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return sl.sha256(("audit-s3-h06:" + label).encode()).hex()


def build(base: dict, halt_h: int, closure_h: int | None) -> dict:
    inp = copy.deepcopy(base["inputs"])
    ch = inp["chain"]
    rr = inp["origin_bundle"]["roster_records"][0]["payload"]
    act = rr["slots"][0]
    assert act["action"] == "retain_active" and act["slot"] == 1
    act_op = act["active_outpoint"]
    act_tx = ch["txs"][act_op["txid"]]
    # the 0x12 input reveals the slot's vacant both_of_2 script; the active either_of_2 witness script comes from the guardian record
    vac_spk = act_tx["inputs"][0]["prevout_script_pubkey_hex"]
    grec = next(g for g in inp["origin_bundle"]["guardian_records"] if sl.object_id(g["payload"]) == act["guardian_id"])
    ws = sl.compile_script_policy(grec["payload"]["active_policy"])[1].hex()
    htx, bh = h32(f"halt{halt_h}"), h32(f"blk{halt_h}")
    ch["blocks"][bh] = halt_h
    act_tx["outputs"][str(act_op["vout"])]["spent_by_txid"] = htx
    ch["txs"][htx] = {"block_hash": bh, "block_time": 1795219000, "confirmed_height": halt_h,
                      "inputs": [{"prev_txid": act_op["txid"], "prev_vout": act_op["vout"], "script_sig_hex": "",
                                  "prevout_script_pubkey_hex": act_tx["outputs"][str(act_op["vout"])]["script_pubkey_hex"],
                                  "witness": ["", DUMMY_SIG, ws]}],
                      "outputs": {"0": {"script_pubkey_hex": vac_spk}}}
    key = next(iter(inp["journal"]["closures"]))
    if closure_h is None:
        inp["journal"]["closures"] = {}
    else:
        inp["journal"]["closures"][key]["observed_height"] = closure_h
    return inp


def slot1(inp: dict) -> str:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis),
                                   enabled_modules=v.enabled_modules)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=j)
    if err:
        return "REFUSE:" + err
    return st["slots"][1]["state"]


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    rr = base["inputs"]["origin_bundle"]["roster_records"][0]["payload"]
    assert rr["effective_delay_blocks"] == 144
    ok = True

    v1 = slot1(build(base, 749800, EFF_H))
    v1b = slot1(build(base, 749800, EFF_H - 44))
    v2 = slot1(build(base, 749800, None))
    print(f"[defect ] halt confirmed at 749800 > eff_h={EFF_H}: V1 (closure obs_h={EFF_H}) slot1={v1}; "
          f"V1' (obs_h={EFF_H - 44}) slot1={v1b}; V2 (fresh journal) slot1={v2}")
    ok &= v1 == "contested_burned" and v1b == "contested_burned" and v2 == "vacant"

    c1 = slot1(build(base, EFF_H, EFF_H))
    c2 = slot1(build(base, EFF_H, None))
    print(f"[control] halt confirmed at {EFF_H} (<= eff_h): V1 slot1={c1}; V2 slot1={c2}")
    ok &= c1 == c2 == "contested_burned"

    if ok:
        print("Same confirmed chain, two honest verifiers, permanently different guardian slot states.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
