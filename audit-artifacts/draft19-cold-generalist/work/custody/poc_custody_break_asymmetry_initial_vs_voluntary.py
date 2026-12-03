#!/usr/bin/env python3
"""CUSTODY-10 — the same on-chain event on the ACTIVE bound name gives opposite definitive verdicts depending on
how the binding was entered (initial/recovery `0x0c` vs voluntary `0x13`), and neither matches the one rule the
prose states.

Event: a non-owner-authored transfer of the bound name (previous owner signed without SIGHASH_ALL, e.g. the
SIGHASH_SINGLE|ANYONECANPAY 0x83 used by Namecoin atomic name trades, or SIGHASH_NONE) to a stranger policy X,
followed by X's clean SIGHASH_ALL self-update.

* Prose: SPEC-02 §3.3 rule 4/5 - custody continuity breaks, but `writer_verified` recovers at the incoming
  owner's clean self-update. SPEC-04 §6.1 Step 3 - B_2 "MUST continue writer-verified / non-expired through
  eval_h (updating effective_binding.owner_policy to the current writer-verified policy on B_2)". SPEC-04 §5.1 -
  State 4 is sticky "across all subsequent owner-authored key rotations" (silent on non-owner-authored ones).
* Reference, initial (or recovery) binding B_1: origin stays ADMIT_AUTONOMOUS and `effective_binding.owner_policy`
  becomes X - the certified origin identity follows whoever captured the name.
* Reference, voluntary binding B_2 (already Step-3 activated by the legitimate owner): permanent
  ORIGIN_BINDING_INVALID (`_check_b2_step3_activated_onchain` rejects ANY custody break in the whole lineage);
  under `name_recovery.mode = "none"` the origin is dead for good (0x13 needs an unbroken chain too).

Also shown: name expiry is `ORIGIN_BINDING_INVALID` for a voluntary binding but ADMIT_AUTONOMOUS (origin_status
runner) for an initial binding whose name resolves `NAME_EXPIRED`.

Citations (tag v1.0.0-draft.19)
--------------------------------
* spec/SPEC-02-ledger-and-names.md:146-147     rules 4 and 5
* spec/SPEC-04-origin-and-guardianship.md:193  sticky State 4 across "owner-authored key rotations"
* spec/SPEC-04-origin-and-guardianship.md:252  Step 3 / live admission under B_2
* tools/seallink_verifier.py:5031-5046         voluntary: any `custody_broken` or expiry -> (False, None)
* tools/seallink_verifier.py:6552-6560         -> ORIGIN_BINDING_INVALID
* tools/seallink_verifier.py:6628-6646         initial/recovery: `resolve_name(...)` result adopted, errors ignored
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
    return sl.sha256(("custody-08-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


X = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-08:stranger-x"))}


def run(fx: dict[str, Any]) -> Any:
    inp = copy.deepcopy(rm._strip_private({"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
    ch = sv.ChainView(inp["chain"])
    st, err = v.verify_origin_and_status(inp["origin_bundle"], ch)
    if err is not None:
        return err
    eff = st["effective_binding"]["owner_policy"]
    who = "X (stranger)" if eff == X else "original owner key"
    name_err = v.resolve_name(st["binding"]["name"], ch, expected_registration=st["binding"]["registration"])[1]
    return {"capacity": st["capacity"], "active": st["binding"]["name"], "effective_owner": who, "resolve_name": name_err or "ok"}


def initial_fixture(tip: int = 749800) -> dict[str, Any]:
    fx = bd11._build_autonomous_origin_rebind_fixture("c08i", h_offer=749450, h_13=749500, h_act=None, tip_h=tip)
    fx["chain"]["names"]["id/alice-v1"]["updates"].pop()  # no 0x13: B_1 (initial 0x0c binding) stays active
    fx["chain"]["txs"].pop(fx["_t_rebind_txid"])
    fx["chain"]["txs"][fx["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    return fx


def voluntary_fixture(tip: int = 749800) -> dict[str, Any]:
    # B_1 -> B_2 voluntary rebind fully completed (Step 3 by the legitimate owner at 749644)
    return bd11._build_autonomous_origin_rebind_fixture("c08v", h_offer=749450, h_13=749500, h_act=749644, tip_h=tip)


def capture(fx: dict[str, Any], name: str, pol_from: dict[str, Any], h: int, sighash: int) -> None:
    ups = fx["chain"]["names"][name]["updates"]
    prev = ups[-1]
    val = sl.parse_name_output(bytes.fromhex(prev["output_script_hex"]))["value"].encode()
    out_x = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk(X)), name=name.encode(), value=val).hex()
    a, b = h32(name + "-xfer"), h32(name + "-self")
    ups.append({"confirmed_height": h, "op": "NAME_UPDATE", "output_script_hex": out_x, "owner_policy": X,
                "prev_input": {"sighash_bytes": [sighash], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol_from}, "txid": a, "vout": 0})
    ups.append({"confirmed_height": h + 1, "op": "NAME_UPDATE", "output_script_hex": out_x, "owner_policy": X,
                "prev_input": {"sighash_bytes": [1], "txid": a, "vout": 0, "witness_policy": X}, "txid": b, "vout": 0})


def main() -> int:
    print("== non-owner-authored transfer (sighash 0x83) of the ACTIVE bound name to stranger X + X's clean self-update ==")
    fx = initial_fixture()
    r_i0 = run(fx)
    capture(fx, "id/alice-v1", fx["_b1_pol"], 749700, 0x83)
    r_i1 = run(fx)
    print("initial binding   B_1: before", r_i0)
    print("initial binding   B_1: after ", r_i1)
    fx = voluntary_fixture()
    r_v0 = run(fx)
    capture(fx, "id/alice-v2", fx["_b2_pol"], 749700, 0x83)
    r_v1 = run(fx)
    print("voluntary binding B_2: before", r_v0)
    print("voluntary binding B_2: after ", r_v1)
    fx = voluntary_fixture()
    capture(fx, "id/alice-v2", fx["_b2_pol"], 749700, 0x01)
    r_v2 = run(fx)
    print("voluntary binding B_2, same transfer but owner-authored (SIGHASH_ALL):", r_v2)

    print("== name expiry of the active bound name (D = 36000) ==")
    r_e_i = run(initial_fixture(tip=749015 + 36000))      # B_1 last updated at 749015
    r_e_v = run(voluntary_fixture(tip=749644 + 36000))    # B_2 last updated at 749644
    print("initial binding   B_1 at tip = last_update + 36000:", r_e_i)
    print("voluntary binding B_2 at tip = last_update + 36000:", r_e_v)

    ok = (
        isinstance(r_i1, dict) and r_i1["capacity"] == "autonomous" and r_i1["effective_owner"] == "X (stranger)"
        and isinstance(r_v0, dict) and r_v1 == "ORIGIN_BINDING_INVALID"
        and isinstance(r_v2, dict) and r_v2["effective_owner"] == "X (stranger)"
        and isinstance(r_e_i, dict) and r_e_i["resolve_name"] == "NAME_EXPIRED" and r_e_v == "ORIGIN_BINDING_INVALID"
    )
    print()
    if ok:
        print("CONFIRMED: after an identical custody-breaking transfer + clean self-update the reference admits the origin under the stranger for an initial binding but permanently refuses ORIGIN_BINDING_INVALID for a voluntary binding (prose: 'writer-verified' in both cases); expiry is likewise ADMIT vs ORIGIN_BINDING_INVALID")
        return 0
    print("NOT REPRODUCED: see output")
    return 1


if __name__ == "__main__":
    sys.exit(main())
