#!/usr/bin/env python3
"""
LEDGER-08 — Refusal code for "on-chain seal script != compile(ScriptPolicy)" is specified twice with different
answers, the reference picks a third reading, and no vector pins it.

CITATIONS
  * spec/SPEC-02-ledger-and-names.md:134  §3.2(2) pre-spend verification: "requires byte-for-byte equality with the
    trailing scriptPubKey extracted from the on-chain output. Mismatch or unknown template MUST refuse with
    CHAIN_SCRIPT_UNSUPPORTED (non-closing; never inferred as a transfer)."
  * spec/SPEC-02-ledger-and-names.md:282  §6.1 row `unavailable`: "Creation tx unknown, unconfirmed, depth <
    effective_depth, script mismatches ScriptPolicy, or node read inconclusive" ->
    "SEAL_UNAVAILABLE (or CHAIN_DEPTH_INSUFFICIENT / CHAIN_SCRIPT_UNSUPPORTED)"  (three codes, five conditions, no mapping)
  * tools/seallink_verifier.py:2627-2628 (evaluate_seal) and 2680-2681 (evaluate_single_use_seal):
    script mismatch -> SEAL_UNAVAILABLE
  * vectors/RUNNERS.md:116 (§3.3) promises "100% deterministic refusal-code agreement across independent
    clean-room implementations"
  * vectors/security-conformance.json: none of the 47 `seal` / `single_use_seal` cases has an on-chain script that
    differs from the compiled policy (only *uncompilable* policies are covered -> CHAIN_SCRIPT_UNSUPPORTED).

SCENARIO
  Published positive vector `bnd-seal-depth-exact-required-admit`; the only change is that the seal output on chain
  pays to a different (valid) P2WPKH script than the one compiled from `seal.script_policy`.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402


def main() -> int:
    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]
    by_id = {c["id"]: c for c in cases}
    base = by_id["bnd-seal-depth-exact-required-admit"]
    seal = base["inputs"]["seal"]
    exp_spk = sl.compile_script_policy(seal["script_policy"])[0].hex()
    other_spk = sl.compile_script_policy({"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:other-seal-key"))})[0].hex()
    c = copy.deepcopy(base)
    out = c["inputs"]["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    assert out["script_pubkey_hex"] == exp_spk
    out["script_pubkey_hex"] = other_spk
    r_base, r_mis = bss.execute_security_case(base), bss.execute_security_case(c)
    print(f"baseline (on-chain script == compile(policy))            : {r_base}")
    print(f"on-chain script {other_spk} != compile(policy) {exp_spk}")
    print(f"reference evaluate_seal                                   : {r_mis}")
    print("SPEC-02 §3.2(2) (line 134) mandates                       : ('REFUSE', 'CHAIN_SCRIPT_UNSUPPORTED')")

    covered = []
    n_seal = 0
    for cc in cases:
        if cc["runner"] not in ("seal", "single_use_seal"):
            continue
        n_seal += 1
        try:
            s = cc["inputs"]["seal"]
            e = sl.compile_script_policy(s["script_policy"])[0].hex()
            o = cc["inputs"]["chain"]["txs"][s["txid"]]["outputs"][str(s["vout"])]["script_pubkey_hex"]
        except Exception:  # noqa: BLE001  (uncompilable policy / missing tx cases)
            continue
        if o != e:
            covered.append((cc["id"], cc["expected_refusal"]))
    print(f"published seal/single_use_seal cases: {n_seal}; cases where a compilable policy mismatches the on-chain script: {covered}")

    spec = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text().splitlines()
    l134 = "Mismatch or unknown template MUST refuse with `CHAIN_SCRIPT_UNSUPPORTED`" in spec[133]
    l282 = "script mismatches `ScriptPolicy`" in spec[281] and "`SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_SCRIPT_UNSUPPORTED`)" in spec[281]
    print(f"SPEC-02:134 wording present: {l134}; SPEC-02:282 wording present: {l282}")

    if r_base == ("ADMIT", None) and r_mis == ("REFUSE", "SEAL_UNAVAILABLE") and not covered and l134 and l282:
        print("CONFIRMED: seal script mismatch returns SEAL_UNAVAILABLE in the reference while SPEC-02 §3.2(2) says MUST refuse CHAIN_SCRIPT_UNSUPPORTED (and §6.1 allows either); no published vector decides it")
        return 0
    print("NOT REPRODUCED: reference/prose/vector state differs from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())
