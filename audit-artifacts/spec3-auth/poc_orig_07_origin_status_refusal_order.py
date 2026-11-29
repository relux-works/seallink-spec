#!/usr/bin/env python3
"""
PoC ORIG-07 (LOW) — Refusal-code determinism of `verify_origin_and_status`: the code interleaves
the majority / time-boundary checks between the status-spine walk and the binding automaton /
roster walk, so doubly-defective presentations return a different FIRST refusal than the strict
order SPEC-06 §4 step 7b prescribes for origin-certified issuers.

Normative text
  * spec/SPEC-06-grants-and-delegation.md:148 (step 7b): "If origin-certified: ... then check in
    strict order: `ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`,
    `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`".
  * CONFORMANCE.md §2 item 1: "A conforming verifier MUST emit the exact first refusal code
    prescribed by ... `SPEC-06 §4` for every test vector".
  * SPEC-04 §2.1 item 5 (line 38): wrong majority opening -> `ORIGIN_UNVERIFIED`;
    §4 `SL-ORIG-010` (line 171): straddling interval -> `GUARDIAN_TIME_BOUNDARY`;
    §5.1 State 3 (line 185): capacity/1 before handover -> `GUARDIAN_TRANSFER_PENDING`;
    §3.5 item 4 (line 155): spent `roster_seal` without presented roster -> `ORIGIN_STATUS_INCOMPLETE`.

Verifier (tools/seallink_verifier.py `verify_origin_and_status`)
  status spine l.4026-4124 (`ORIGIN_STATUS_INCOMPLETE` / `SUBJECT_ENDED`)
  -> majority opening + time boundary l.4126-4165 (`ORIGIN_UNVERIFIED` / `GUARDIAN_TIME_BOUNDARY`)
  -> binding automaton l.4606-4947 (`ORIGIN_STATUS_INCOMPLETE` / `ORIGIN_BINDING_INVALID` / ...)
  -> emancipation l.4953-4975 (`GUARDIAN_TRANSFER_PENDING`)
  -> roster walk l.5363-5421 (`ORIGIN_STATUS_INCOMPLETE`).

Each deviation combines two independently verified single defects (controls) and shows that the
code returns the LATER code of the normative order.

Exit status: 0 iff at least one order deviation reproduces and every single-defect control
returns its own code.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
ORDER = ["ORIGIN_UNVERIFIED", "ORIGIN_BINDING_INVALID", "ORIGIN_STATUS_INCOMPLETE", "SUBJECT_ENDED",
         "GUARDIAN_TRANSFER_PENDING", "GUARDIAN_TIME_BOUNDARY"]


def run(fx: dict[str, Any]) -> str:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(fx["chain"]))
    return err or f"ADMIT({st['capacity']})"


# ---- single defects --------------------------------------------------------------------------
def d_time_boundary(fx: dict[str, Any]) -> None:  # credible UTC interval straddles majority T
    maj = fx["_maj_unix"]
    fx["chain"]["credible_utc_interval"] = [maj - 10, maj + 10]


def d_roster_incomplete(fx: dict[str, Any]) -> None:  # roster_seal spent, 0x0f tx / roster record not available
    fx["chain"]["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rm._h32("orig07-unknown-0x0f")


def d_status_incomplete(fx: dict[str, Any]) -> None:  # status_seal spent by an unknown transaction
    fx["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = rm._h32("orig07-unknown-status-spend")


def d_wrong_majority_opening(fx: dict[str, Any]) -> None:  # presented opening does not match claims.majority_commitment
    fx["origin_bundle"]["opened_majority_unix"] += 1


def d_transfer_pending(fx: dict[str, Any]) -> None:  # confirmed capacity/1 (emancipation trigger) but no handover yet
    op = fx["origin_bundle"]["origin"]["payload"]
    next_pol = {"kind": "key", "pk": rm._kp("orig07-next-status")["comp"]}
    cp = {
        "basis_sha256": rm._h32("orig07-cap-basis"), "genesis": G, "issued_at": 1795000000,
        "issuer": {**op["capacity_authority"], "role_policy": op["issuer"]["role_policy"]}, "network": "main",
        "next_status_policy": next_pol, "next_status_vout": 0, "origin_id": fx["_origin_id"],
        "status_prev_outpoint": {"txid": op["status_seal"]["txid"], "vout": op["status_seal"]["vout"]},
        "subject_new_owner_policy": {"kind": "key", "pk": rm._kp("orig07-subject-new")["comp"]},
        "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cp, [fx["_keys"]["reg_cred"]["sk"]])
    ctx = rm._h32("orig07-cap-tx")
    fx["chain"]["txs"][op["status_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = ctx
    fx["chain"]["txs"][ctx] = {
        "confirmed_height": 750000, "inputs": [sv.make_segwit_input(op["status_seal"]["txid"], op["status_seal"]["vout"])],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
        "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(next_pol)}},
    }
    fx["origin_bundle"]["capacity_record"] = cap_env


def main() -> int:
    ok = True
    base = rm._base_origin_fixture()
    got = run(copy.deepcopy(base))
    print(f"POSITIVE CONTROL  base ward fixture -> {got}")
    ok = ok and got == "ADMIT(ward)"

    singles: dict[str, tuple[Callable[[dict[str, Any]], None], str]] = {
        "time boundary (interval straddles T)": (d_time_boundary, "GUARDIAN_TIME_BOUNDARY"),
        "roster_seal spent, roster withheld": (d_roster_incomplete, "ORIGIN_STATUS_INCOMPLETE"),
        "status_seal spent by unknown tx": (d_status_incomplete, "ORIGIN_STATUS_INCOMPLETE"),
        "wrong majority opening": (d_wrong_majority_opening, "ORIGIN_UNVERIFIED"),
        "capacity/1 confirmed, no handover": (d_transfer_pending, "GUARDIAN_TRANSFER_PENDING"),
    }
    print("\nSingle-defect controls (each defect alone yields its own code)")
    for label, (fn, want) in singles.items():
        fx = copy.deepcopy(base)
        fn(fx)
        got = run(fx)
        good = got == want
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:42s} -> {got}")

    print("\nDouble-defect presentations (normative first refusal = earlier code in the SPEC-06 §4 step 7b order)")
    combos = [
        ("roster_seal spent, roster withheld", "time boundary (interval straddles T)"),
        ("capacity/1 confirmed, no handover", "time boundary (interval straddles T)"),
        ("wrong majority opening", "status_seal spent by unknown tx"),
    ]
    deviations = 0
    for a, b in combos:
        fx = copy.deepcopy(base)
        singles[a][0](fx)
        singles[b][0](fx)
        got = run(fx)
        want = min((singles[a][1], singles[b][1]), key=ORDER.index)
        dev = got != want
        deviations += int(dev)
        print(f"  [{'DEVIATION' if dev else 'conform  '}] {a} + {b}\n{'':14s}observed={got}   spec-expected={want}")

    reproduced = ok and deviations >= 1
    print("\nRESULT:", f"DEVIATION REPRODUCED ({deviations}/3 combinations return the later code)" if reproduced else "not reproduced")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
