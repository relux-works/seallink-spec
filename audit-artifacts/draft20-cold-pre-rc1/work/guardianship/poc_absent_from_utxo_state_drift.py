#!/usr/bin/env python3
"""GUARD-06 PoC: slot state for an `active` seal observed `absent_from_utxo` (or spent to a non-template script
only in the mempool) is not the one the prose table prescribes, and it changes with the verifier's own history.

Prose (SPEC-04 §3.4 table row `active`/`zero_authority`): "... OR `absent_from_utxo` (persisting durable SEAL_SPENT)"
-> **`halted`**; and SPEC-04:130 reserves `contested_burned` "strictly for confirmed on-chain UTXO/script structural
defects".  Reference: first observation -> `contested_burned` (+ closure), every later evaluation with the same journal
-> `halted`; a cold verifier (no journal) -> `contested_burned` forever.  Same for an UNCONFIRMED non-clean spend.

Base: vectors/security-conformance.json `d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit` (slot 1 active).
Offline, read-only.
"""
import argparse
import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("NOT REPRODUCED: could not locate repo root")
        d = nd


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
REPO = os.path.abspath(ap.parse_args().repo or find_repo(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

spec = open(os.path.join(REPO, "spec", "SPEC-04-origin-and-guardianship.md"), encoding="utf-8").read().split("\n")
row = next((i for i, l in enumerate(spec, 1) if l.startswith("| `active` or `zero_authority` | Mempool or shallow")), None)
ok_row = row is not None and "OR `absent_from_utxo` (persisting durable `SEAL_SPENT`)" in spec[row - 1] and "| **`halted`** |" in spec[row - 1]
strict = next((i for i, l in enumerate(spec, 1) if "reserving `contested_burned` strictly for confirmed on-chain UTXO/script structural defects" in l), None)
print(f"SPEC-04:{row} table: active/zero_authority + absent_from_utxo -> halted  ({'found' if ok_row else 'MISSING'})")
print(f"SPEC-04:{strict} 'reserving contested_burned strictly for confirmed on-chain UTXO/script structural defects'")

CASE = "d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit"
base = next(c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"] if c["id"] == CASE)
inp = base["inputs"]
pins = inp["trusted_origin_issuer_pins"]


def verifier():
    return sv.Tier1Verifier(trusted_origin_issuer_pins=pins, operator_min_depth=inp.get("operator_min_depth", 1), enforce_schemas=True)


def evaluate(chain, journal):
    st, err = verifier().verify_origin_and_status(copy.deepcopy(inp["origin_bundle"]), sv.ChainView(copy.deepcopy(chain)), journal=journal)
    return err or st["slots"][1]["state"], st


s0, st0 = evaluate(inp["chain"], None)
aop = st0["slots"][1]["active_outpoint"]
print(f"baseline slot 1: {s0} at {aop['txid'][:16]}…:{aop['vout']}")

# (a) active outpoint reported absent_from_utxo by the node (no spending tx known)
ch_a = copy.deepcopy(inp["chain"])
ch_a["txs"][aop["txid"]]["outputs"][str(aop["vout"])]["absent_from_utxo"] = True
cold = [evaluate(ch_a, None)[0] for _ in range(2)]
_v = verifier()
SCOPE = (_v.pinned_network, _v.pinned_genesis)
j = sv.FencedJournal(sl.sha256(b"guard06-a").hex(), chain_scope=SCOPE)
warm = [evaluate(ch_a, j)[0] for _ in range(3)]
print(f"(a) absent_from_utxo   cold verifier x2      -> {cold}")
print(f"(a) absent_from_utxo   same journal x3       -> {warm}")

# (b) unconfirmed spend of the active seal to a non-template script (mempool only)
ch_b = copy.deepcopy(inp["chain"])
mtx = "ee" * 32
ch_b["txs"][aop["txid"]]["outputs"][str(aop["vout"])]["spent_by_txid"] = mtx
ch_b["txs"][mtx] = {"in_mempool": True, "inputs": [{"txid": aop["txid"], "vout": aop["vout"]}],
                    "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20}}}
b_cold = evaluate(ch_b, None)[0]
jb = sv.FencedJournal(sl.sha256(b"guard06-b").hex(), chain_scope=SCOPE)
b_warm = [evaluate(ch_b, jb)[0]]
ch_b2 = copy.deepcopy(inp["chain"])  # mempool tx evicted afterwards
b_warm.append(evaluate(ch_b2, jb)[0])
print(f"(b) mempool non-clean spend, cold            -> {b_cold}")
print(f"(b) same journal: while in mempool, after eviction -> {b_warm}")

if ok_row and cold == ["contested_burned", "contested_burned"] and warm[0] == "contested_burned" and warm[1:] == ["halted", "halted"]:
    print("CONFIRMED: an active seal seen absent_from_utxo is contested_burned on first sight / for cold verifiers and halted on "
          "re-evaluation with a journal, whereas the SPEC-04 §3.4 table prescribes halted; the derived slot state depends on "
          "the verifier's observation history and on whether a journal is attached.")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
