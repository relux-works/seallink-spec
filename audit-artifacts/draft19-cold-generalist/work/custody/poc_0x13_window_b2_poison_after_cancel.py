#!/usr/bin/env python3
"""CUSTODY-02 — after ANY accepted 0x13, the holder of b2_reg keeps a kill switch over the origin until h_13+D-1,
even when the rebind was ALREADY cancelled (0x10) or intercepted (0x0c) on chain.

Claim
-----
While `pending_reb` is open the reference looks AHEAD over the whole window `[h_13, min(h_13+D-1, eval_h)]` of the
`b2_reg` lineage *before* it processes any earlier 0x10 cancel or 0x0c intercept. Any of the following on `b2_reg`
at a height <= h_13+D-1 therefore returns `ORIGIN_STATUS_INCOMPLETE` for every later evaluation, forever:
  * an owner-authored reserved-critical frame `0x15..0x1f`,
  * `history_truncated` (one unparseable `name_update`, see CUSTODY-01),
  * an "unavailable"-authorship update.
The cancel / intercept that the prose says resolves the rebind "immediately" is never reached, B_1 is not
restored, and a valid 0x0c recovery cannot mature. Three published vectors MANDATE this outcome with the 0x10
cancel confirmed 50..93 blocks BEFORE the poison. The `0x15..0x1f` test is not even bounded below: a reserved
frame that sits in B_2's history BEFORE T_offer (S6/S7) kills the origin the moment the 0x13 confirms. And the
prose-mandated "truncated b2_reg at h_13 -> fail closed" test (SPEC-04 lines 237, 260; verifier 5946-5947) runs
BEFORE the consent test, so an UNCONSENTED 0x13 naming any stranger registration whose lineage is truncated
has the same effect (S8): one transaction by the P_1 holder, zero cooperation, recovery blocked forever.

Attack (ADR-021's own threat model): thief with hot key P_1 emits T_offer on his own B_2 + T_rebind (0x13).
Owner cancels with 0x10 / institutions intercept with 0x0c exactly as designed. Thief then publishes ONE 0x15
frame (or unparseable update) on his B_2 before h_13+D (D up to 35000 blocks). Origin is dead for all verifiers.
The same applies to an honest owner who cancels his own rebind and later reuses B_2.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:237  a non-qualifying 0x13 is "completely inert ... (causing no state
                                                transition and no DoS)"
* spec/SPEC-04-origin-and-guardianship.md:251  "(a) ... a valid 0x0c ... intercepts 0x13 cleanly ... (b) under all
                                                modes, an owner-authored 0x10(cand_id) on B_1 ... OR on b2_reg
                                                immediately aborts 0x13 and restores B_1."
* spec/SPEC-04-origin-and-guardianship.md:257  Phase 3 applies intercept/cancel for H < deadline
* spec/SPEC-04-origin-and-guardianship.md:260  only "truncated b2_reg history at h_13" is said to fail closed
* decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md:18  "Ensure a thief who steals hot
                                                owner_policy P_1 cannot permanently brick emergency 0x0c recovery"
* tools/seallink_verifier.py:6199-6212         look-ahead over win_end_r = min(deadline-1, eval_h) BEFORE Phase 3
* tools/seallink_verifier.py:6370-6402         Phase 3 (never reached)
* vectors/security-conformance.json            d19-mc3-pending-reb-b2-truncated-in-window-incomplete,
                                                d19-mc3-pending-reb-b2-fwd-0x15-exact-win-end-incomplete,
                                                d19-mc3-pending-reb-b2-unavail-exact-win-end-incomplete
                                                (all: 0x13 @749500, B_1 0x10 cancel @749550, B_2 poison later,
                                                expected REFUSE ORIGIN_STATUS_INCOMPLETE)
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
import build_refusal_matrix as rm  # noqa: E402
import build_draft11_suite as bd11  # noqa: E402
import build_security_suite as bss  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(("custody-02-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def run(inputs: dict[str, Any]) -> tuple[str, str | None]:
    inp = copy.deepcopy(rm._strip_private(inputs))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


def frame_op(u: dict[str, Any]) -> str | None:
    hx = u.get("opreturn_hex")
    if not hx and u.get("opreturns"):
        hx = u["opreturns"][0].get("script_pubkey_hex")
    if not hx:
        return None
    return "0x%02x" % bytes.fromhex(hx)[6]


def part_published_vectors() -> bool:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    ok = True
    print("== Part 1: published vectors mandate the kill switch (cancel is BEFORE the B_2 poison) ==")
    for cid in (
        "d19-mc3-pending-reb-b2-truncated-in-window-incomplete",
        "d19-mc3-pending-reb-b2-fwd-0x15-exact-win-end-incomplete",
        "d19-mc3-pending-reb-b2-unavail-exact-win-end-incomplete",
    ):
        c = cases[cid]
        ch = c["inputs"]["chain"]
        b1, b2 = ch["names"]["id/alice-v1"], ch["names"]["id/alice-v2"]
        h_13 = next(u["confirmed_height"] for u in b1["updates"] if frame_op(u) == "0x13")
        h_cancel = next(u["confirmed_height"] for u in b1["updates"] if frame_op(u) == "0x10")
        if b2.get("history_truncated"):
            poison = ("history_truncated first_error_height", b2.get("first_error_height"))
        else:
            lu = b2["updates"][-1]
            poison = ("B_2 update %s frame=%s owner_policy.kind=%s" % (lu["txid"][:8], frame_op(lu), lu["owner_policy"].get("kind")), lu["confirmed_height"])
        got = bss.execute_security_case(c)
        # remove ONLY the B_2-side poison: the already-confirmed cancel must restore B_1
        c2 = copy.deepcopy(c)
        b2c = c2["inputs"]["chain"]["names"]["id/alice-v2"]
        if b2c.get("history_truncated"):
            b2c.pop("history_truncated")
            b2c.pop("first_error_height", None)
        else:
            b2c["updates"].pop()
        c2["inputs"]["expect_active_name"] = "id/alice-v1"
        c2["inputs"]["expect_rebind_outcome"] = "cancelled_restored"
        got2 = bss.execute_security_case(c2)
        print(f"{cid}")
        print(f"   0x13 @{h_13}, owner 0x10 cancel on B_1 @{h_cancel}, {poison[0]} @{poison[1]}")
        print(f"   published expectation: {c['expected_verdict']} {c['expected_refusal']} | reference: {got}")
        print(f"   same vector without the later B_2 event: {got2}  (active B_1, rebind 'cancelled_restored')")
        ok = ok and h_cancel < int(poison[1]) and got == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and got2 == ("ADMIT_AUTONOMOUS", None)
        ok = ok and c["expected_verdict"] == "REFUSE" and c["expected_refusal"] == "ORIGIN_STATUS_INCOMPLETE"
    return ok


def base(mode: str = "dual_party_delayed") -> dict[str, Any]:
    # autonomous origin, valid T_offer @749450, T_rebind 0x13 @749500 (D=144 -> deadline 749644), B_2 not activated
    return bd11._build_autonomous_origin_rebind_fixture("c02", recovery_mode=mode, h_offer=749450, h_13=749500, h_act=None, tip_h=749800)


def add_b1_cancel(fx: dict[str, Any], h: int) -> None:
    ups = fx["chain"]["names"]["id/alice-v1"]["updates"]
    prev = ups[-1]
    ups.append({
        "confirmed_height": h, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, fx["_b2_id"]).hex(),
        "output_script_hex": prev["output_script_hex"], "owner_policy": fx["_eff_pol_1"],
        "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": fx["_eff_pol_1"]},
        "txid": h32(f"cancel-{h}"), "vout": 0,
    })


def add_b2_0x15(fx: dict[str, Any], h: int) -> None:
    ups = fx["chain"]["names"]["id/alice-v2"]["updates"]
    prev = ups[-1]
    fr = (bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 0x22, 0x01]) + bytes.fromhex(h32("c15")) + bytes([0x00])).hex()
    ups.append({
        "confirmed_height": h, "op": "NAME_UPDATE", "opreturn_hex": fr,
        "output_script_hex": prev["output_script_hex"], "owner_policy": fx["_b2_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": fx["_b2_pol"]},
        "txid": h32(f"b2-0x15-{h}"), "vout": 0,
    })


def insert_pre_offer_0x15(fx: dict[str, Any], h: int) -> None:
    """B_2 history: FIRSTUPDATE @749400 -> [owner-authored 0x15 frame @h] -> T_offer @749450 (poison predates the offer)."""
    ups = fx["chain"]["names"]["id/alice-v2"]["updates"]
    fu, offer = ups[0], ups[1]
    fr = (bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 0x22, 0x01]) + bytes.fromhex(h32("old-c15")) + bytes([0x00])).hex()
    tx = h32("b2-pre-offer-0x15")
    ups.insert(1, {
        "confirmed_height": h, "op": "NAME_UPDATE", "opreturn_hex": fr,
        "output_script_hex": offer["output_script_hex"], "owner_policy": fx["_b2_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": fu["txid"], "vout": fu["vout"], "witness_policy": fx["_b2_pol"]},
        "txid": tx, "vout": 0,
    })
    offer["prev_input"] = {"sighash_bytes": [1], "txid": tx, "vout": 0, "witness_policy": fx["_b2_pol"]}


def add_intercept(fx: dict[str, Any], h: int) -> None:
    sk = sl.deterministic_privkey("custody-02:rescue")
    pol3 = {"kind": "key", "pk": sl.compressed_pubkey(sk)}
    reg3 = {"txid": h32("rescue-reg"), "vout": 0}
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg3, pol3, {"link": {"origin": fx["_oid"]}}, first_height=h - 8, update_height=h - 7)
    b3 = {
        "binding_mode": "recovery", "genesis": GEN, "name": "id/alice-rescue", "network": "main",
        "next_recovery_policy": fx["_rec_pol"], "next_recovery_vout": 0, "origin_id": fx["_oid"],
        "owner_policy": pol3, "registration": reg3, "seq": 2, "supersedes_binding_id": fx["_b1_id"],
        "type": "seallink-name-binding/1",
    }
    t = h32("t-rec")
    fx["chain"]["txs"][fx["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = t
    fx["chain"]["txs"][t] = {
        "confirmed_height": h, "inputs": [rm.make_policy_input(fx["_rec_seal_tx"], 0, fx["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b3)).hex(),
        "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
    }
    fx["chain"]["block_times"][str(h + 144)] = 1795214950
    fx["origin_bundle"]["recovery_bindings"] = [b3]


def unconsented_0x13_to_truncated_stranger(*, truncated: bool) -> dict[str, Any]:
    """P_1 holder writes ONE owner-authored 0x13 (delay 144) naming a stranger's registration; no T_offer, no consent input."""
    fx = base()
    pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-02:stranger"))}
    reg = {"txid": h32("stranger-reg"), "vout": 0}
    fx["chain"]["names"]["d/stranger"] = sv.make_name_history("d/stranger", reg, pol, {}, first_height=749100, update_height=749200)
    if truncated:  # e.g. the stranger once wrote a binary value / moved the name to a legacy script at 749300
        fx["chain"]["names"]["d/stranger"].update({"history_truncated": True, "first_error_height": 749300})
    frame = sl.encode_opreturn(0x13, h32("arbitrary-cand"), b2_reg_txid_hex=reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    fx["chain"]["names"]["id/alice-v1"]["updates"][-1]["opreturn_hex"] = frame
    tx13 = fx["chain"]["txs"][fx["_t_rebind_txid"]]
    tx13["opreturn_hex"] = frame
    tx13["inputs"] = [i for i in tx13["inputs"] if i["prev_txid"] != fx["_t_offer_txid"]]
    fx["chain"]["txs"][fx["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    return fx


def inp(fx: dict[str, Any], **kw: Any) -> dict[str, Any]:
    d = {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}
    d.update(kw)
    return d


def part_attack() -> bool:
    print()
    print("== Part 2: thief-of-P_1 scenario (0x13 @749500, D=144, original deadline 749644, tip 749800) ==")
    res: dict[str, tuple[str, str | None]] = {}
    fx = base(); add_b1_cancel(fx, 749510)
    res["C1"] = run(inp(fx, expect_active_name="id/alice-v1", expect_rebind_outcome="cancelled_restored"))
    print("C1 control : owner 0x10 cancel on B_1 @749510                                   ->", res["C1"])
    fx = base(); add_b1_cancel(fx, 749510); add_b2_0x15(fx, 749520)
    res["S1"] = run(inp(fx, expect_active_name="id/alice-v1"))
    print("S1 attack  : + ONE 0x15 frame on B_2 @749520 (10 blocks AFTER the cancel)       ->", res["S1"])
    fx = base(); add_b1_cancel(fx, 749510)
    fx["chain"]["names"]["id/alice-v2"].update({"history_truncated": True, "first_error_height": 749643})
    res["S2"] = run(inp(fx, expect_active_name="id/alice-v1"))
    print("S2 attack  : + unparseable B_2 update @749643 (133 blocks after the cancel)     ->", res["S2"])
    fx = base("none"); add_b1_cancel(fx, 749510); add_b2_0x15(fx, 749520)
    res["S3"] = run(inp(fx, expect_active_name="id/alice-v1"))
    print("S3 attack  : S1 under name_recovery.mode = none                                 ->", res["S3"])
    fx = base(); add_intercept(fx, 749510)
    res["C2"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("C2 control : valid 0x0c intercept @749510, matured @749654                      ->", res["C2"])
    fx = base(); add_intercept(fx, 749510); add_b2_0x15(fx, 749520)
    res["S4"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("S4 attack  : + ONE 0x15 frame on B_2 @749520 (after the intercept)              ->", res["S4"])
    fx = base(); add_intercept(fx, 749510)
    fx["chain"]["names"]["id/alice-v2"].update({"history_truncated": True, "first_error_height": 749643})
    res["S5"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("S5 attack  : + unparseable B_2 update @749643 (last block of the old window)    ->", res["S5"])
    fx = base(); add_intercept(fx, 749510)
    fx["chain"]["names"]["id/alice-v2"].update({"history_truncated": True, "first_error_height": 749644})
    res["C3"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("C3 control : same B_2 corruption one block later (@749644 = h_13+D)             ->", res["C3"])
    print("-- one-shot variant: the thief's B_2 already carries a 0x15 frame @749420, i.e. BEFORE T_offer @749450 --")
    fx = base(); insert_pre_offer_0x15(fx, 749420); add_b1_cancel(fx, 749510)
    res["S6"] = run(inp(fx, expect_active_name="id/alice-v1"))
    print("S6 attack  : 0x13 @749500, owner 0x10 cancel @749510                            ->", res["S6"])
    fx = base(); insert_pre_offer_0x15(fx, 749420); add_intercept(fx, 749510)
    res["S7"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("S7 attack  : 0x13 @749500, valid 0x0c intercept @749510                         ->", res["S7"])
    fx = base(); insert_pre_offer_0x15(fx, 749420); add_b1_cancel(fx, 749510)
    res["C4"] = run(inp(fx, at_height=749499))
    print("C4 control : same chain evaluated at_height 749499 (one block before the 0x13)  ->", res["C4"])
    print("-- zero-consent variant (prose-mandated, SPEC-04:237/260): an UNCONSENTED 0x13 naming any registration whose lineage is truncated <= h_13 --")
    fx = unconsented_0x13_to_truncated_stranger(truncated=True); add_intercept(fx, 749510)
    res["S8"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("S8 attack  : 0x13 @749500 (no T_offer, stranger's name truncated @749300) + valid 0x0c @749510 ->", res["S8"])
    fx = unconsented_0x13_to_truncated_stranger(truncated=False); add_intercept(fx, 749510)
    res["C5"] = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("C5 control : same, stranger's lineage complete (0x13 inert: no consent) + valid 0x0c @749510   ->", res["C5"])
    inc = ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    adm = ("ADMIT_AUTONOMOUS", None)
    return all(res[k] == adm for k in ("C1", "C2", "C3", "C4", "C5")) and all(res[k] == inc for k in ("S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8"))


def main() -> int:
    ok1 = part_published_vectors()
    ok2 = part_attack()
    print()
    if ok1 and ok2:
        print("CONFIRMED: a B_2-side 0x15 frame (anywhere <= h_13+D-1, even before T_offer) or unparseable update inside the window bricks the origin (ORIGIN_STATUS_INCOMPLETE) even after the 0x13 was already cancelled by 0x10 or intercepted by a valid 0x0c; 3 published vectors mandate it")
        return 0
    print("NOT REPRODUCED: part1=%s part2=%s" % (ok1, ok2))
    return 1


if __name__ == "__main__":
    sys.exit(main())
