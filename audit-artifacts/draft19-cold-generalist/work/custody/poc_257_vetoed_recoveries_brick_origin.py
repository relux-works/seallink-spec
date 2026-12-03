#!/usr/bin/env python3
"""CUSTODY-04b — 257 recovery-seal spends hit an undocumented hop cap: a colluding disposer+arbiter pair
permanently bricks an origin whose owner correctly vetoes EVERY hostile 0x0c with 0x10.

Claim
-----
`_inspect_active_rec_seal` returns `ORIGIN_STATUS_INCOMPLETE` once `len(seen_rec_ops) == 257`, i.e. after the
257th confirmed spend of the (continued) `recovery_seal`, no matter whether those recoveries were promoted or
cancelled. The prose defines `256 transitions / <= 257 seals` walk bounds only for the status spine, roster and
guardian slots; for the recovery seal it defines only `MAX_AUTOMATON_STEPS = 1024` event heights. The cap is pinned
by vector `d19-mc3-rec-seal-257-hops-incomplete` (257 *promoted* recoveries).

Griefing/kill path: the pair broadcasts an on-chain-valid T_rec with an arbitrary digest, the live owner
vetoes it with an owner-authored 0x10 one block later ("permanently aborts ... immediately restores admission
under B_k, and preserves the continued recovery_seal ... for any genuine future recovery"), the pair spends the
continuation seal again, ... After 257 rounds (257 txs by the pair, >= 514 blocks) the origin is
`ORIGIN_STATUS_INCOMPLETE` for every verifier forever although B_1 never stopped being the active binding and
the owner never missed a veto. The owner cannot escape (a 0x13 rebind keeps the same origin and seal chain).

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:214  valid 0x10 "permanently aborts the pending (or unknown-preimage)
                                                0x0c recovery, immediately restores admission under B_k, and
                                                preserves the continued recovery_seal"
* spec/SPEC-04-origin-and-guardianship.md:226  only an on-chain-defective spend burns recovery and then
                                                "B_k continues admitting normally"
* spec/SPEC-04-origin-and-guardianship.md:47,130  257-seal bounds are stated for status / slot / roster walks only
* spec/SPEC-04-origin-and-guardianship.md:253  the only automaton bound in prose: 1024 scheduled event heights
* spec/SPEC-04-origin-and-guardianship.md:271  owner 0x10 sovereignty is meant to defeat disposer+arbiter collusion
* decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md:32  257 bound listed for
                                                status_seal, roster_seal and guardian slots (not recovery_seal)
* tools/seallink_verifier.py:5572-5581         `or len(seen_rec_ops) == 257` -> "ORIGIN_STATUS_INCOMPLETE"
* tools/seallink_verifier.py:5601              every opened 0x0c adds to seen_rec_ops (cancelled ones too)
* vectors/security-conformance.json            d19-mc3-rec-seal-257-hops-incomplete

Scenario (verifier defaults): autonomous dual_party_delayed origin, R rounds of
[hostile T_rec @h, owner 0x10(H) on B_1 @h+1]. R = 256 -> ADMIT_AUTONOMOUS (B_1). R = 257 -> ORIGIN_STATUS_INCOMPLETE.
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


def h32(label: str) -> str:
    return sl.sha256(("custody-04b-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def run(inputs: dict[str, Any]) -> tuple[str, Any]:
    inp = copy.deepcopy(rm._strip_private(inputs))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])  # all defaults (max_automaton_steps = 1024)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    if err is not None:
        return "REFUSE", err
    outcomes = [e["outcome"] for e in st["recovery_events"]]
    return "ADMIT_" + st["capacity"].upper(), {
        "active": st["binding"]["name"], "recovery_burned": st["recovery_burned"],
        "cancelled_restored": outcomes.count("cancelled_restored"), "other_events": sorted(set(outcomes) - {"cancelled_restored"}),
    }


def scenario(rounds: int) -> dict[str, Any]:
    h0 = 749100
    fx = bd11._build_autonomous_origin_rebind_fixture("c04b", h_offer=749450, h_13=749500, h_act=None, tip_h=h0 + 2 * rounds + 50)
    fx["chain"]["names"]["id/alice-v1"]["updates"].pop()  # no voluntary rebind in this scenario
    fx["chain"]["txs"].pop(fx["_t_rebind_txid"])
    fx["chain"]["txs"][fx["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    ups = fx["chain"]["names"]["id/alice-v1"]["updates"]
    prev = ups[-1]
    seal_txid = fx["_rec_seal_tx"]
    for i in range(rounds):
        h = h0 + 2 * i
        digest = h32(f"hostile-digest-{i}")           # attacker withholds / never had a preimage
        t = h32(f"trec-{i}")
        fx["chain"]["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = t
        fx["chain"]["txs"][t] = {                      # on-chain-valid T_rec: Profile W, 0x0c frame, exactly one continuation output
            "confirmed_height": h, "inputs": [rm.make_policy_input(seal_txid, 0, fx["_rec_pol"])],
            "opreturn_hex": sl.encode_opreturn(0x0C, digest).hex(),
            "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
        }
        seal_txid = t
        u = {                                          # owner's timely veto: owner-authored SIGHASH_ALL 0x10(digest) on B_1
            "confirmed_height": h + 1, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, digest).hex(),
            "output_script_hex": prev["output_script_hex"], "owner_policy": fx["_b1_pol"],
            "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": fx["_b1_pol"]},
            "txid": h32(f"veto-{i}"), "vout": 0,
        }
        ups.append(u)
        prev = u
    return {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}


def main() -> int:
    res: dict[int, tuple[str, Any]] = {}
    for r in (1, 256, 257):
        t0 = time.time()
        res[r] = run(scenario(r))
        print(f"{r:3d} hostile 0x0c spends, each vetoed by the owner's 0x10 one block later -> {res[r]}   [{time.time() - t0:.1f}s]", flush=True)
    ok = (
        res[1][0] == "ADMIT_AUTONOMOUS" and res[256][0] == "ADMIT_AUTONOMOUS"
        and res[256][1]["active"] == "id/alice-v1" and res[256][1]["cancelled_restored"] == 256 and res[256][1]["recovery_burned"] is False
        and res[257] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    )
    print()
    if ok:
        print("CONFIRMED: the 257th recovery_seal spend makes the origin permanently ORIGIN_STATUS_INCOMPLETE although the owner vetoed all 257 hostile 0x0c (256 rounds: ADMIT under B_1, recovery_burned = False)")
        return 0
    print("NOT REPRODUCED:", res)
    return 1


if __name__ == "__main__":
    sys.exit(main())
