#!/usr/bin/env python3
"""CUSTODY-09 — custody-determining rules that exist only in the reference + published vectors and are absent
from (or contradict) the normative prose. A prose-following clean-room implementation reaches a DIFFERENT
definitive custody state on the same confirmed chain.

(i)   B_2 pre-offer history. Prose scopes the B_2 invariant to `[h_offer, h_13 + D]` ("un-expired,
      writer-verified (SL-LDGR-007) ... pre-offer key rotations strictly before h_offer are permitted") and the
      inertness list is closed. SL-LDGR-007 rule 4: an ownership transfer resets writer_verified only "until the
      incoming owner signs a subsequent clean SIGHASH_ALL self-update". Vector
      `d19-mc3-b2inv-pre-offer-custody-broken-rejected`: B_2 changed hands by a SIGHASH_NONE transfer at 749420,
      the new owner's clean SIGHASH_ALL self-update at 749450 IS the T_offer, 0x13 at 749500, Step 3 at 749644 ->
      vector demands "rejected", B_1 stays active. Prose reading: B_2 promoted and activated.
(ii)  `recovery_burned`. Prose: it "triggers strictly from confirmed on-chain T_rec defects: Witness Profile W
      failure, missing/invalid 0x0c OP_RETURN frame, or count of both_of_2(...) continuation outputs != 1".
      Vector `d17-b03-concurrent-0x0c-while-pending-burns-recovery` burns recovery on a second, on-chain-VALID
      T_rec that merely confirms while the first 0x0c is still pending (a 4th trigger, no table row).
(iii) Binding-count cap. `_validate_0x13_onchain` makes every 0x13 inert once
      `len(seen_binding_regs) >= min(257, max(2, max_automaton_steps))`. Prose knows only "cycle prevention
      (seen_binding_regs)" and a 1024 event-height budget whose exhaustion is ORIGIN_STATUS_INCOMPLETE - not an
      inert (definitive!) rejection, and not coupled to the step-budget knob.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:234      Step 1 / B_2 conditions over [h_offer, h_13 + D]
* spec/SPEC-04-origin-and-guardianship.md:237-242  closed inertness list
* spec/SPEC-04-origin-and-guardianship.md:243      maturity invariant "across [h_offer, h_13 + delay_blocks]"
* spec/SPEC-02-ledger-and-names.md:146-147         writer_verified recovery; custody continuity rule
* spec/SPEC-04-origin-and-guardianship.md:208      recovery_burned "strictly" three on-chain defects
* spec/SPEC-04-origin-and-guardianship.md:221-226  recovery seal table (no row for a 2nd valid spend while pending)
* spec/SPEC-04-origin-and-guardianship.md:212,253  seen_binding_regs = cycle prevention; MAX_AUTOMATON_STEPS = 1024
* tools/seallink_verifier.py:4966-4984             `_check_b2_onchain_invariant` walks B_2 from updates[0]
* tools/seallink_verifier.py:6406-6418             2nd spend while pending -> recovery_burned
* tools/seallink_verifier.py:5916                  binding-count cap
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402


def status(case: dict[str, Any], **override: Any) -> Any:
    inp = copy.deepcopy(case["inputs"])
    inp.update(override)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], max_automaton_steps=inp.get("max_automaton_steps", 1024))
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), at_height=inp.get("at_height"))
    if err is not None:
        return err
    return {
        "capacity": st["capacity"], "active": (st.get("binding") or {}).get("name"), "recovery_burned": st.get("recovery_burned"),
        "recovery_events": [e["outcome"] for e in st.get("recovery_events") or []],
        "rebind_events": [e["outcome"] for e in st.get("voluntary_rebind_events") or []],
    }


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    v0 = sv.Tier1Verifier()
    ok = True

    print("== (i) pre-offer custody break on B_2 ==")
    c = cases["d19-mc3-b2inv-pre-offer-custody-broken-rejected"]
    b2 = c["inputs"]["chain"]["names"]["id/alice-v2"]["updates"]
    rows = []
    for i, u in enumerate(b2):
        cls = v0._classify_name_update_authorship(b2, i)
        val = sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))["value"]
        rows.append((u["confirmed_height"], (u.get("prev_input") or {}).get("sighash_bytes"), cls["owner_authored"], cls["custody_broken"], "link.origin" if "origin" in val else "-"))
        print(f"   B_2 update h={rows[-1][0]} sighash={rows[-1][1]} owner_authored={rows[-1][2]} custody_broken={rows[-1][3]} value:{rows[-1][4]}")
    h_13 = next(u["confirmed_height"] for u in c["inputs"]["chain"]["names"]["id/alice-v1"]["updates"] if u.get("opreturn_hex", "").startswith("6a05534c4e4b13") or any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b13") for o in u.get("opreturns") or []))
    got_i = bss.execute_security_case(c)
    st_i = status(c)
    print(f"   0x13 @{h_13}; T_offer = clean SIGHASH_ALL self-update @749450 by the incoming owner; Step 3 @749644")
    print("   published expectation:", c["expected_verdict"], c["inputs"].get("expect_active_name"), c["inputs"].get("expect_rebind_outcome"), "| reference:", got_i, st_i)
    # control: identical B_2 but the 749420 transfer is owner-authored (SIGHASH_ALL) -> promoted + activated
    c_ctl = copy.deepcopy(c)
    c_ctl["inputs"]["chain"]["names"]["id/alice-v2"]["updates"][1]["prev_input"]["sighash_bytes"] = [1]
    st_ctl = status(c_ctl)
    print("   control (same history, 749420 transfer signed SIGHASH_ALL):", st_ctl)
    cond_i = (
        rows[1][3] is True and rows[2][2] is True and rows[2][3] is False and rows[1][0] < 749450 <= rows[2][0]
        and got_i == ("ADMIT_AUTONOMOUS", None) and isinstance(st_i, dict) and st_i["active"] == "id/alice-v1" and st_i["rebind_events"] == ["rejected"]
        and isinstance(st_ctl, dict) and st_ctl["active"] == "id/alice-v2"
    )
    ok = ok and cond_i

    print("== (ii) second on-chain-valid T_rec while the first 0x0c is pending ==")
    c = cases["d17-b03-concurrent-0x0c-while-pending-burns-recovery"]
    ch = sv.ChainView(c["inputs"]["chain"])
    nr = c["inputs"]["origin_bundle"]["origin"]["payload"]["name_recovery"]
    rec_spk = sl.compile_script_policy(nr["recovery_seal"]["script_policy"])[0].hex()
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=c["inputs"]["trusted_origin_issuer_pins"])
    seal = (nr["recovery_seal"]["txid"], nr["recovery_seal"]["vout"])
    chain_txs = []
    for _ in range(2):
        out = ch.get_output(*seal)
        tid = out["spent_by_txid"]
        tx = ch.get_tx(tid)
        dec = v._decode_opreturn_tx(tx, chain=ch, expected_action="0x0c")
        conts = [int(k) for k, o in tx["outputs"].items() if o["script_pubkey_hex"] == rec_spk]
        chain_txs.append((tid[:8], tx["confirmed_height"], dec is not None, v._tx_satisfies_witness_w(tx, ch), len(conts)))
        seal = (tid, conts[0])
    for t in chain_txs:
        print(f"   T_rec {t[0]} @h={t[1]}: valid 0x0c frame={t[2]} WitnessProfileW={t[3]} continuation_outputs={t[4]}")
    st_ii = status(c)
    print("   delay_blocks =", nr["delay_blocks"], "-> first 0x0c pending during [%d, %d)" % (chain_txs[0][1], chain_txs[0][1] + nr["delay_blocks"]))
    print("   published expectation: expect_recovery_burned =", c["inputs"].get("expect_recovery_burned"), "| reference:", st_ii)
    cond_ii = (
        all(t[2] and t[3] and t[4] == 1 for t in chain_txs) and chain_txs[1][1] < chain_txs[0][1] + nr["delay_blocks"]
        and c["inputs"].get("expect_recovery_burned") is True and isinstance(st_ii, dict) and st_ii["recovery_burned"] is True
    )
    ok = ok and cond_ii

    print("== (iii) 0x13 becomes inert at a binding-count cap coupled to the step-budget knob ==")
    c = cases["d19-mc3-v13-seen-binding-regs-exact-cap-rejected"]
    st_2 = status(c)                                   # vector as published: max_automaton_steps = 2
    st_3 = status(c, max_automaton_steps=3)
    st_def = status(c, max_automaton_steps=1024)
    print("   vector as published (max_automaton_steps=2, at_height=749750):", st_2)
    print("   same chain, max_automaton_steps=3                            :", st_3)
    print("   same chain, default max_automaton_steps=1024                 :", st_def)
    print("   cap formula in reference: min(257, max(2, max_automaton_steps)) -> 257 bindings at defaults; prose: none")
    cond_iii = isinstance(st_2, dict) and st_2["active"] == "id/alice-v2" and st_2["rebind_events"][-1] == "rejected" and st_3 == "RECOVERY_FORBIDDEN" and st_def == "RECOVERY_FORBIDDEN"
    ok = ok and cond_iii

    print()
    if ok:
        print("CONFIRMED: published vectors pin three custody rules missing from/contradicting prose: (i) pre-offer custody break on B_2 voids 0x13, (ii) a valid 2nd T_rec during a pending 0x0c burns recovery, (iii) 0x13 turns inert at a binding-count cap tied to max_automaton_steps")
        return 0
    print("NOT REPRODUCED: i=%s ii=%s iii=%s" % (cond_i, cond_ii, cond_iii))
    return 1


if __name__ == "__main__":
    sys.exit(main())
