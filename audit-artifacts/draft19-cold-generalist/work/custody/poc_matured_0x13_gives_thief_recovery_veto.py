#!/usr/bin/env python3
"""CUSTODY-11 — "cleanly rescuing" a hostile voluntary rebind by 0x0c only works against a PASSIVE thief: once a
0x13 has matured, the owner of `b2_reg` holds the 0x10 veto over every later dual-party recovery.

Claim
-----
SPEC-04 §6.1 says a subsequent 0x0c recovery "evaluates 0x10 cancellation against active_reg = b2_reg 100%
deterministically across all verifiers, cleanly rescuing even if a thief withheld or corrupted off-chain B_2
JSON!", and ADR-021 lists "zero stolen-P_1 recovery deadlock" as a benefit (Variant A was rejected because it
"turned theft of hot P_1 into a permanent origin kill-switch ... wait 24 hours ... and lock out 0x0c recovery
forever"). But `active_reg = b2_reg` is the THIEF's registration: an owner-authored 0x10(H) on b2_reg inside the
recovery delay window cancels the recovery, every time. Theft of hot P_1 that goes unnoticed for
`D = max(144, nr.delay_blocks)` blocks (>= ~24 h) therefore still locks the origin away from 0x0c recovery for as
long as the thief keeps answering with one cheap transaction per attempt (only `seallink-end/1` remains).

Scenario: autonomous dual_party_delayed origin. Thief with P_1 + own name B_2: T_offer @749450, 0x13 @749500
(D = 144), matured @749644, thief's Step-3 activation @749650. Institutions execute a valid rescue 0x0c @749700
(`supersedes = cand_id`, `seq = 3`, exactly as the prose prescribes).
  * no reaction by the thief   -> recovery promoted @749844, origin on `id/alice-rescue`;
  * thief writes 0x10(H) on B_2 @749710 -> recovery "cancelled_restored", origin stays on the thief's `id/alice-v2`.

Citations (tag v1.0.0-draft.19)
--------------------------------
* spec/SPEC-04-origin-and-guardianship.md:249  "... cleanly rescuing even if a thief withheld or corrupted off-chain B_2 JSON!"
* spec/SPEC-04-origin-and-guardianship.md:214  the live `active_reg` owner may veto any pending 0x0c with 0x10
* decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md:18,23,41  driver / rejected Variant A / "zero stolen-P_1 recovery deadlock"
* tools/seallink_verifier.py:6077-6101         `_apply_0x10_cancel_rec` scans `active_name/active_reg` (= b2_reg after promotion)
"""
from __future__ import annotations

import argparse
import copy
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


def h32(label: str) -> str:
    return sl.sha256(("custody-10-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def status(fx: dict[str, Any]) -> Any:
    inp = copy.deepcopy(rm._strip_private({"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    if err is not None:
        return err
    return {"verdict": "ADMIT_" + st["capacity"].upper(), "active": st["binding"]["name"],
            "rebind_events": [e["outcome"] for e in st["voluntary_rebind_events"]], "recovery_events": [e["outcome"] for e in st["recovery_events"]]}


def build(thief_vetoes: bool) -> dict[str, Any]:
    fx = bd11._build_autonomous_origin_rebind_fixture("c10", h_offer=749450, h_13=749500, h_act=749650, tip_h=749950)
    pol3 = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-10:rescue"))}
    reg3 = {"txid": h32("rescue-reg"), "vout": 0}
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg3, pol3, {"link": {"origin": fx["_oid"]}}, first_height=749660, update_height=749670)
    b3 = {
        "binding_mode": "recovery", "genesis": rm.GENESIS_MAIN, "name": "id/alice-rescue", "network": "main",
        "next_recovery_policy": fx["_rec_pol"], "next_recovery_vout": 0, "origin_id": fx["_oid"],
        "owner_policy": pol3, "registration": reg3, "seq": 3, "supersedes_binding_id": fx["_b2_id"],
        "type": "seallink-name-binding/1",
    }
    t = h32("t-rec")
    fx["chain"]["txs"][fx["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = t
    fx["chain"]["txs"][t] = {
        "confirmed_height": 749700, "inputs": [rm.make_policy_input(fx["_rec_seal_tx"], 0, fx["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b3)).hex(),
        "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
    }
    fx["chain"]["block_times"][str(749844)] = 1795216000
    fx["origin_bundle"]["recovery_bindings"] = [b3]
    if thief_vetoes:
        ups = fx["chain"]["names"]["id/alice-v2"]["updates"]
        prev = ups[-1]
        ups.append({
            "confirmed_height": 749710, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(b3)).hex(),
            "output_script_hex": prev["output_script_hex"], "owner_policy": fx["_b2_pol"],
            "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": fx["_b2_pol"]},
            "txid": h32("thief-veto"), "vout": 0,
        })
    return fx


def main() -> int:
    r_passive = status(build(False))
    r_active = status(build(True))
    print("hostile 0x13 matured @749644; rescue 0x0c (supersedes cand_id, seq 3) @749700; tip 749950")
    print("   thief passive                       :", r_passive)
    print("   thief writes 0x10(H) on B_2 @749710 :", r_active)
    ok = (
        isinstance(r_passive, dict) and r_passive["active"] == "id/alice-rescue" and r_passive["recovery_events"] == ["promoted"]
        and isinstance(r_active, dict) and r_active["active"] == "id/alice-v2" and r_active["recovery_events"] == ["cancelled_restored"]
    )
    print()
    if ok:
        print("CONFIRMED: after a hostile 0x13 matures, the b2_reg owner cancels the prescribed rescue 0x0c with a single 0x10 (recovery 'cancelled_restored', origin stays on the thief's name) - the prose/ADR 'cleanly rescuing' / 'zero stolen-P_1 recovery deadlock' only hold against a passive thief")
        return 0
    print("NOT REPRODUCED: see output")
    return 1


if __name__ == "__main__":
    sys.exit(main())
