#!/usr/bin/env python3
"""
PoC ORIG-02 (HIGH) — Permanent recovery griefing: the holder of an OLD name key makes the origin
`ORIGIN_STATUS_INCOMPLETE` forever with one non-SegWit `OP_NAME_UPDATE` on the old registration.

 (A) State 3: a former guardian whose `0x10` recovery-cancel veto is locked out (calendar majority
     reached) still blocks the adult's governed `0x0c` recovery — the explicit `0x10` is ignored,
     but corrupting the superseded lineage inside `[h_rec, h_rec + delay)` bricks the automaton.
 (B) Finality: after B_1 -(0x0c)-> B_2 -(0x0c)-> B_3 has fully promoted, whoever holds the keys of
     the superseded recovery binding B_2 corrupts ITS lineage at any later height and every
     subsequent verification of the origin fails.

Normative text
  * SPEC-04 §5.1 State 3 (spec/SPEC-04-origin-and-guardianship.md:185): "former guardians lose
    `0x10` recovery-cancel veto immediately upon entering State 3 ... so a hostile former guardian
    cannot block handover recovery."  (also line 170: "immediately revoking former-guardian `0x10`
    recovery-cancel veto").
  * SPEC-04 §6 state table (line 215): `pending_recovery(B_{k+1})` + tip reaches `h_rec + delay`
    with no valid `0x10` -> `active_binding(B_{k+1})`.
  * SPEC-04 §6.1 item 4 (line 234): "`first_error_height` bounds history walks for superseded `B_1`
    at `H > cutoff` so post-rebind corruption of `B_1` NEVER poisons completed `B_2`".
  * SPEC-02 §2.2 (spec/SPEC-02-ledger-and-names.md:66): `first_error_height` = "earliest height
    where an unparseable/non-SegWit update corrupted that lineage".

Verifier (tools/seallink_verifier.py, `verify_origin_and_status`)
  * l.4656-4660: while `pending_rec` is open, `not _binding_history_ok_until(B_k lineage, win_end)`
    -> `ORIGIN_STATUS_INCOMPLETE`, with no regard to the State-3 lockout that already voids every
    `0x10` the truncated range could hide. The automaton is replayed from `h_bind` on every call,
    so the refusal is permanent (a second `0x0c` cannot get past the first window).
  * l.4338-4345 (`_try_open_0x0c`): `cand_nrec_0c.get("history_truncated")` is tested WITHOUT
    `first_error_height` scoping although only `updates[0]` (`h_fu <= h_rec`) is needed, so a
    corruption years after promotion/supersession still returns `ORIGIN_STATUS_INCOMPLETE`.

Attacker capability: only the old name keys they already hold (former guardians keep the ward
name's `owner_policy`; a thief keeps the keys of the recovered-away name). They broadcast one
`OP_NAME_UPDATE` of that name whose trailing script is not native SegWit (e.g. P2PKH) — consensus
valid on Namecoin, unparseable for SealLink. The reference adapter then reports
`history_truncated = true`, `first_error_height = h` (tools/nc_rpc_adapter.py l.1022-1031).

Controls
  * POSITIVE (A): post-majority `0x0c` recovery promotes -> capacity "autonomous".
  * NEGATIVE (A): the former guardian's explicit `0x10` inside the window is ignored (lockout works).
  * NEGATIVE (A): the same corruption at/after the deadline does not poison the promoted binding.
  * POSITIVE (B): B_1 -> B_2 -> B_3 admits with B_3 active.
  * NEGATIVE (B): corrupting the superseded INITIAL binding B_1 afterwards is correctly isolated.

Exit status: 0 iff both griefing attacks reproduce while all controls behave as stated.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
WARD_NAME = "id/child-leo"


def verifier(fx: dict[str, Any]) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
        enforce_schemas=True, require_jsonschema=True,
    )


def status(fx: dict[str, Any]) -> str:
    st, err = verifier(fx).verify_origin_and_status(fx["origin_bundle"], sv.ChainView(fx["chain"]))
    if err:
        return err
    assert st is not None
    return f"{st['capacity']}:{st['binding']['name']}"


def add_recovery(fx: dict[str, Any], prev_binding: dict[str, Any], seal_txid: str, seal_vout: int, h_rec: int, name: str, tag: str, seq: int) -> tuple[dict[str, Any], str]:
    """disposer+arbiter spend the live recovery seal with 0x0c committing a recovery binding to a fresh registration."""
    k_pol = {"kind": "key", "pk": rm._kp(f"orig02-{tag}-owner")["comp"]}
    reg = {"txid": rm._h32(f"orig02-{tag}-reg"), "vout": 0}
    rec_pol = fx["_rec_pol"]
    b = {
        "binding_mode": "recovery", "genesis": G, "name": name, "network": "main",
        "next_recovery_policy": rec_pol, "next_recovery_vout": 0, "origin_id": fx["_origin_id"],
        "owner_policy": k_pol, "registration": reg, "seq": seq,
        "supersedes_binding_id": sl.object_id(prev_binding), "type": "seallink-name-binding/1",
    }
    rtx = rm._h32(f"orig02-{tag}-rtx")
    fx["chain"]["txs"][seal_txid]["outputs"][str(seal_vout)]["spent_by_txid"] = rtx
    fx["chain"]["txs"][rtx] = {
        "confirmed_height": h_rec,
        "inputs": [sv.make_segwit_input(seal_txid, seal_vout)],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b)).hex(),
        "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(rec_pol)}},
    }
    fx["origin_bundle"].setdefault("recovery_bindings", []).append(b)
    # fresh registration: FIRSTUPDATE commits link.origin, then a subject-authored SIGHASH_ALL self-update
    fx["chain"]["names"][name] = sv.make_name_history(
        name, reg, k_pol, {"link": {"origin": fx["_origin_id"]}}, first_height=h_rec - 10, update_height=h_rec + 2
    )
    return b, rtx


def corrupt(fx: dict[str, Any], name: str, height: int) -> None:
    """What the reference adapter reports after an unparseable (non-SegWit) NAME_UPDATE of `name` at `height`."""
    fx["chain"]["names"][name]["history_truncated"] = True
    fx["chain"]["names"][name]["first_error_height"] = height


# ------------------------------------------------------------------ scenario A (State 3)
H_REC = 749600
DELAY = 144


def scenario_a() -> tuple[dict[str, Any], dict[str, Any], str]:
    fx = rm._base_origin_fixture()
    b1 = fx["origin_bundle"]["name_binding"]
    rs = fx["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2, rtx = add_recovery(fx, b1, rs["txid"], rs["vout"], H_REC, "id/leo-adult", "a", 2)
    maj = fx["_maj_unix"]
    # Calendar majority T has passed (credible interval strictly above T) -> State 3; promotion block time >= T
    fx["chain"]["block_times"] = {str(H_REC + DELAY): maj + 100}
    fx["chain"]["credible_utc_interval"] = [maj + 600, maj + 660]
    fx["chain"]["tip_median_time_past"] = maj + 600
    return fx, b2, rtx


def former_guardian_0x10(fx: dict[str, Any], b2: dict[str, Any], height: int) -> None:
    upds = fx["chain"]["names"][WARD_NAME]["updates"]
    prev = upds[-1]
    pol = prev["owner_policy"]
    spk = sl.compile_script_policy(pol)[0]
    upds.append({
        "block_time": fx["_maj_unix"] + 50,  # after T -> locked out
        "confirmed_height": height, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(b2)).hex(),
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", spk, name=WARD_NAME.encode(), value=sl.jcs_encode({"link": {"origin": fx["_origin_id"]}})
        ).hex(),
        "owner_policy": pol,
        "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol},
        "txid": rm._h32("orig02-a-0x10"), "vout": 0,
    })


# ------------------------------------------------------------------ scenario B (finality)
def scenario_b() -> dict[str, Any]:
    fx = rm._base_origin_fixture()  # childhood: majority not reached, capacity stays "ward"
    b1 = fx["origin_bundle"]["name_binding"]
    rs = fx["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    b2, rtx1 = add_recovery(fx, b1, rs["txid"], rs["vout"], 749200, "id/leo-2", "b1", 2)
    add_recovery(fx, b2, rtx1, 0, 749500, "id/leo-3", "b2", 3)
    fx["chain"]["block_times"] = {str(749200 + DELAY): fx["_maj_unix"] - 5000, str(749500 + DELAY): fx["_maj_unix"] - 4000}
    return fx


def main() -> int:
    ok = True

    def expect(label: str, got: str, want: str) -> None:
        nonlocal ok
        good = got == want
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:74s} observed={got}")

    # The attacker's on-chain action really is unparseable for SealLink:
    p2pkh = bytes.fromhex("76a914" + "11" * 20 + "88ac")
    legacy_update = sl.encode_name_output("NAME_UPDATE", p2pkh, name=WARD_NAME.encode(), value=b"{}")
    try:
        sl.parse_name_output(legacy_update)
        unparseable = False
    except ValueError as exc:
        unparseable = True
        print(f"non-SegWit OP_NAME_UPDATE -> parse_name_output raises {exc} (adapter: history_truncated + first_error_height)")
    ok = ok and unparseable

    print("\n(A) State 3 — former guardian vs the adult's governed 0x0c recovery "
          f"(h_rec={H_REC}, deadline={H_REC + DELAY})")
    fx, b2, rtx = scenario_a()
    expect("POSITIVE: post-majority recovery, no interference", status(fx), "autonomous:id/leo-adult")
    fx, b2, rtx = scenario_a()
    former_guardian_0x10(fx, b2, H_REC + 10)
    expect("NEGATIVE: former guardian broadcasts 0x10 in window (locked out)", status(fx), "autonomous:id/leo-adult")
    fx, b2, rtx = scenario_a()
    corrupt(fx, WARD_NAME, H_REC + DELAY)
    expect("NEGATIVE: old lineage corrupted AT the deadline (isolated)", status(fx), "autonomous:id/leo-adult")

    fx, b2, rtx = scenario_a()
    corrupt(fx, WARD_NAME, H_REC + 10)
    a1 = status(fx)
    print(f"  [{'VULN' if a1 == 'ORIGIN_STATUS_INCOMPLETE' else 'safe'}] {'ATTACK: former guardian corrupts old lineage inside the window':74s} observed={a1}"
          "   spec-expected=autonomous:id/leo-adult")
    fx, b2, rtx = scenario_a()
    corrupt(fx, WARD_NAME, H_REC + DELAY - 1)
    a2 = status(fx)
    print(f"  [{'VULN' if a2 == 'ORIGIN_STATUS_INCOMPLETE' else 'safe'}] {'ATTACK: same, in the LAST block of the window':74s} observed={a2}")
    # Permanence: 10,000 blocks later, and after disposer+arbiter retry with a second 0x0c on the continuation seal
    def retry_fixture(corrupted: bool) -> dict[str, Any]:
        fx_r, b2_r, rtx_r = scenario_a()
        if corrupted:
            corrupt(fx_r, WARD_NAME, H_REC + 10)
        add_recovery(fx_r, b2_r, rtx_r, 0, 755000, "id/leo-adult-retry", "a-retry", 3)
        fx_r["chain"]["block_times"][str(755000 + DELAY)] = fx_r["_maj_unix"] + 5000
        rm.sync_chain_tip(fx_r["chain"], 760000)
        return fx_r

    expect("NEGATIVE: retry scenario (2nd 0x0c @755000, tip 760000) WITHOUT corruption", status(retry_fixture(False)), "autonomous:id/leo-adult-retry")
    a3 = status(retry_fixture(True))
    print(f"  [{'VULN' if a3 == 'ORIGIN_STATUS_INCOMPLETE' else 'safe'}] {'ATTACK: 10k blocks later, after a second 0x0c retry (still bricked)':74s} observed={a3}")

    print("\n(B) Finality — B_1 -(0x0c@749200)-> B_2 -(0x0c@749500)-> B_3, both promoted (B_3 active from 749644)")
    fx = scenario_b()
    expect("POSITIVE: chain of two promoted recoveries", status(fx), "ward:id/leo-3")
    fx = scenario_b()
    corrupt(fx, WARD_NAME, 749900)
    expect("NEGATIVE: superseded INITIAL binding B_1 corrupted @749900 (isolated)", status(fx), "ward:id/leo-3")
    fx = scenario_b()
    corrupt(fx, "id/leo-2", 749900)
    b1r = status(fx)
    print(f"  [{'VULN' if b1r == 'ORIGIN_STATUS_INCOMPLETE' else 'safe'}] {'ATTACK: superseded recovery binding B_2 corrupted @749900 (after B_3)':74s} observed={b1r}"
          "   spec-expected=ward:id/leo-3")

    vuln = ok and all(x == "ORIGIN_STATUS_INCOMPLETE" for x in (a1, a2, a3, b1r))
    print("\nRESULT:", "VULNERABLE — old-key holder permanently bricks the origin / defeats State-3 lockout" if vuln else "not reproduced")
    return 0 if vuln else 1


if __name__ == "__main__":
    sys.exit(main())
