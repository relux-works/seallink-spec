#!/usr/bin/env python3
"""CUSTODY-05a — inert/rejected 0x13 frames consume the automaton's hidden `8 x max_automaton_steps` iteration
cap; 8190 of them (default budget) permanently brick the origin INCLUDING every later 0x0c recovery.

Claim
-----
Prose: verifiers "schedule ONLY relevant state-transition heights ... NEVER ordinary ward renewals, routine
updates, or discarded/malformed frames" and enforce `MAX_AUTOMATON_STEPS = 1024` "distinct scheduled event
heights". The reference schedules EVERY owner-authored well-formed 0x13 frame on the active name (also the
ones it then rejects as inert: bad delay, ward not autonomous, pending transition, unconsented, ...), charges
only state-changing steps against 1024, and additionally enforces an undocumented loop cap
`max_total_iters = max_automaton_steps * 8` (= 8192). A published vector pins that cap
(`d17-mut-automaton-max-total-iters-refuse`, with `max_automaton_steps = 1`).

Because the walk restarts at `h_bind` on every evaluation and proceeds in ascending height, 8190 inert frames on
B_1 placed before `h_rec + D` make the automaton run out of iterations before it can promote a fully valid
recovery: `ORIGIN_STATUS_INCOMPLETE` forever. Cost: 8190 minimal name updates (~57 days of blocks, a few NMC) by
whoever holds B_1's key at the time: guardians during an 18-year wardship (their frames are "rejected" but still
scheduled), a hot-key thief, or the owner.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:253  scheduling rule + `MAX_AUTOMATON_STEPS = 1024` (no 8x cap)
* spec/SPEC-04-origin-and-guardianship.md:210  hostile B_1 "MUST NEVER block maturation/promotion of a valid 0x0c"
* spec/SPEC-04-origin-and-guardianship.md:37   guardians "can never permanently lock a ward's identity"
* vectors/RUNNERS.md:41                         "Max 0x13 automaton steps | max_automaton_steps | 1024"
* tools/seallink_verifier.py:6141-6142         `max_total_iters = self.max_automaton_steps * 8`
* tools/seallink_verifier.py:6214-6216         every 0x13 event height is added to h_cands
* tools/seallink_verifier.py:6443-6453         rejected frame: no state change, iteration still consumed
* tools/seallink_verifier.py:6509-6510         `if not automaton_completed: return None, "ORIGIN_STATUS_INCOMPLETE"`
* vectors/security-conformance.json            d17-mut-automaton-max-total-iters-refuse

Scenario (verifier defaults, `max_automaton_steps = 1024`)
----------------------------------------------------------
Autonomous `dual_party_delayed` origin. B_1 carries N owner-authored 0x13 frames with `delay_blocks = 1`
(inert by the first inertness test) at N consecutive heights. Then disposer+arbiter execute a perfectly valid
0x0c recovery onto a clean name which matures un-cancelled.
N = 8189 -> ADMIT_AUTONOMOUS under the recovered name. N = 8190 -> REFUSE ORIGIN_STATUS_INCOMPLETE.
(Runtime ~20 s: the reference loop is O(N^2).)
"""
from __future__ import annotations

import argparse
import copy
import sys
import time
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
    return sl.sha256(("custody-04a-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def run(inputs: dict[str, Any]) -> tuple[str, str | None]:
    inp = copy.deepcopy(rm._strip_private(inputs))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})  # runner default max_automaton_steps = 1024


def scenario(n_junk: int) -> dict[str, Any]:
    h0 = 749016
    h_rec = h0 + n_junk + 10
    tip = h_rec + 144 + 20
    fx = bd11._build_autonomous_origin_rebind_fixture("c04a", h_offer=749450, h_13=749500, h_act=None, tip_h=tip)
    fx["chain"]["names"]["id/alice-v1"]["updates"].pop()  # drop the fixture's own 0x13
    fx["chain"]["txs"].pop(fx["_t_rebind_txid"])
    fx["chain"]["txs"][fx["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    ups = fx["chain"]["names"]["id/alice-v1"]["updates"]
    prev = ups[-1]
    junk = sl.encode_opreturn(0x13, h32("junk-cand"), b2_reg_txid_hex=h32("junk-reg"), b2_reg_vout=0, delay_blocks=1).hex()
    for i in range(n_junk):
        u = {
            "confirmed_height": h0 + i, "op": "NAME_UPDATE", "opreturn_hex": junk,
            "output_script_hex": prev["output_script_hex"], "owner_policy": fx["_b1_pol"],
            "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": fx["_b1_pol"]},
            "txid": h32(f"junk-{i}"), "vout": 0,
        }
        ups.append(u)
        prev = u
    pol2 = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-04a:rescue"))}
    reg2 = {"txid": h32("rescue-reg"), "vout": 0}
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg2, pol2, {"link": {"origin": fx["_oid"]}}, first_height=h_rec - 5, update_height=h_rec - 4)
    b2 = {
        "binding_mode": "recovery", "genesis": GEN, "name": "id/alice-rescue", "network": "main",
        "next_recovery_policy": fx["_rec_pol"], "next_recovery_vout": 0, "origin_id": fx["_oid"],
        "owner_policy": pol2, "registration": reg2, "seq": 2, "supersedes_binding_id": fx["_b1_id"],
        "type": "seallink-name-binding/1",
    }
    t = h32("trec")
    fx["chain"]["txs"][fx["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = t
    fx["chain"]["txs"][t] = {
        "confirmed_height": h_rec, "inputs": [rm.make_policy_input(fx["_rec_seal_tx"], 0, fx["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
        "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
    }
    fx["chain"]["block_times"][str(h_rec + 144)] = 1795214900
    fx["origin_bundle"]["recovery_bindings"] = [b2]
    return {
        "chain": fx["chain"], "origin_bundle": fx["origin_bundle"],
        "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"], "expect_active_name": "id/alice-rescue",
    }


def main() -> int:
    v_default = sv.Tier1Verifier()
    print("Tier1Verifier defaults: max_automaton_steps =", v_default.max_automaton_steps, "-> hidden iteration cap =", v_default.max_automaton_steps * 8)
    res: dict[int, tuple[str, str | None]] = {}
    for n in (0, 8189, 8190):
        t0 = time.time()
        res[n] = run(scenario(n))
        print(f"N = {n:5d} inert owner-authored 0x13 frames on B_1, then a valid matured 0x0c recovery -> {res[n]}   [{time.time() - t0:.1f}s]", flush=True)
    ok = res[0] == ("ADMIT_AUTONOMOUS", None) and res[8189] == ("ADMIT_AUTONOMOUS", None) and res[8190] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    print()
    if ok:
        print("CONFIRMED: 8190 inert (never state-changing) 0x13 frames exhaust the undocumented 8x1024 iteration cap; the valid 0x0c recovery that prose says a hostile B_1 can never block is permanently ORIGIN_STATUS_INCOMPLETE (8189 frames: ADMIT)")
        return 0
    print("NOT REPRODUCED:", res)
    return 1


if __name__ == "__main__":
    sys.exit(main())
