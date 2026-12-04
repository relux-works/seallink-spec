#!/usr/bin/env python3
"""PoC LEDGER-02: updates that SPEC-02 §3.3 declares inert "in Tier-1 ... and in Tier-2 SPV" permanently brick the
registration for Tier-2 while Tier-1 admits it (Tier-1 ADMIT / Tier-2 REFUSE on the same confirmed chain).

Fixture fixture_tier1_tier2_split_live_regtest.json.gz was captured from a private loopback-only Namecoin Core nc28.0
regtest node (all transactions mined through the normal wallet/RPC path).  Each scenario carries the Tier-1 ChainView
produced by the reference ColdNamecoinObserver (tools/nc_rpc_adapter.py) and the Tier-2 page of the same registration:

  S1  owner A transfers the name to buyer B with value bytes ff fe (non-UTF-8) on the TRANSFER (non-owner-authored,
      new_spk != prev_spk); B then self-updates cleanly.
  S1c identical flow with a clean `{}` value on the transfer (control).
  S2  owner A transfers through a legacy P2PKH output; that P2PKH owner transfers on to B (P2WPKH); B self-updates.

The PoC drives the real reference (Tier1Verifier.resolve_name and verify_tier2_name_history_page) and shows the root
cause for S1 by swapping ONLY the strict output parser used inside sl.verify_segwit_name_update_proof for the
binary-safe one the Tier-1 adapter already uses (sl.parse_name_output_raw): the Tier-2 page is then admitted.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("NOT REPRODUCED: repo root not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=None)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    repo = args.repo.resolve() if args.repo else find_repo(here)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import seallink_ref as sl  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    fxs = json.load(gzip.open(here / "fixture_tier1_tier2_split_live_regtest.json.gz", "rt"))
    spec02 = (repo / "spec/SPEC-02-ledger-and-names.md").read_text().splitlines()
    prof = (repo / "profiles/PROFILE-artifact-v1.md").read_text().splitlines()

    def cite(lines, path, needle):
        for i, ln in enumerate(lines, 1):
            if needle in ln:
                j = ln.index(needle)
                print(f"  {path}:{i}: ...{ln[max(0, j - 60): j + len(needle) + 80]}...")
                return True
        print(f"  MISSING {path}: {needle!r}")
        return False

    print("(1) Normative text")
    ok = cite(spec02, "spec/SPEC-02-ledger-and-names.md", "are **completely inert** (both in Tier-1")
    ok &= cite(spec02, "spec/SPEC-02-ledger-and-names.md", "MUST enforce ONE unified authorship and custody continuity rule")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "render values and `SLNK` frames completely inert without bricking the name")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "complete `SPEC-02 §2.1` push/drop grammar (`parse_name_output`)")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "**normatively scoped to `owner_policy.kind ∈ {\"key\", \"multisig\"}`**")

    def tier1(fx, v):
        ch = sv.ChainView(copy.deepcopy(fx["chain_view"]))
        assert v.check_chain_observation(ch) is None
        _, err = v.resolve_name(fx["name"], ch, expected_owner_policy=fx["expected_owner_policy"], require_writer=True)
        return "ADMIT" if err is None else f"REFUSE/{err}"

    def tier2(fx, v):
        r = v.verify_tier2_name_history_page(copy.deepcopy(fx["page"]), fx["expected_owner_policy"],
                                             trusted_checkpoint=fx["trusted_checkpoint"], require_writer=True)
        return f"{r.verdict}" + ("" if r.verdict == "ADMIT" else f"/{r.refusal_code}")

    res = {}
    print("(2) Live nc28.0 regtest scenarios through the reference (require_writer=true in both tiers)")
    for lab, fx in fxs.items():
        v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=fx["genesis"], enabled_modules=["core", "artifact-notarization"])
        lin = fx["chain_view"]["names"][fx["name"]]
        hops = [(u["confirmed_height"], u["owner_policy"]["kind"]) for u in lin["updates"]]
        res[lab] = (tier1(fx, v), tier2(fx, v))
        print(f"  {lab:32s} Tier-1 {res[lab][0]:8s} Tier-2 {res[lab][1]:28s} history={hops} truncated={lin.get('history_truncated', False)}")
    # the offending update in S1 really is a transfer carrying non-UTF-8 bytes
    s1 = fxs["S1_nonutf8_value_on_transfer"]
    bad = None
    for u in s1["page"]["updates"]:
        tx = sl.parse_raw_tx(bytes.fromhex(u["tx_hex"]), allow_empty_vout=True)
        for vo in tx["vout"]:
            p = sl.parse_name_output_raw(vo["script_pubkey"])
            if p and p.get("value_bytes") == b"\xff\xfe":
                bad = (u["block_height"], p["trailing_script_pubkey"])
    prev_spk = None
    for u in s1["chain_view"]["names"][s1["name"]]["updates"]:
        if bad and u["confirmed_height"] == bad[0] - 1:
            prev_spk = sl.parse_name_output_raw(bytes.fromhex(u["output_script_hex"]))["trailing_script_pubkey"]
    print(f"  S1 offending update: height {bad[0] if bad else None}, value=fffe, new_spk={bad[1] if bad else None} "
          f"!= prev_spk={prev_spk} -> ownership transfer (non-owner-authored, SPEC-02 §3.3(2))")
    ok &= bad is not None and prev_spk is not None and bad[1] != prev_spk

    # root cause: strict parser inside verify_segwit_name_update_proof
    orig = sl.parse_name_output

    def binary_safe(spk):
        try:
            return orig(spk)
        except ValueError:
            p = sl.parse_name_output_raw(spk)
            if p is None or p.get("op") not in ("NAME_FIRSTUPDATE", "NAME_UPDATE"):
                raise
            out = {"op": p["op"], "name": p["name_bytes"].decode("utf-8", "surrogateescape"),
                   "value": p["value_bytes"].decode("utf-8", "surrogateescape"), "trailing_script_pubkey": p["trailing_script_pubkey"]}
            if "rand_bytes" in p:
                out["rand"] = p["rand_bytes"].hex()
            return out
    sl.parse_name_output = binary_safe
    try:
        v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=s1["genesis"], enabled_modules=["core", "artifact-notarization"])
        patched = tier2(s1, v)
    finally:
        sl.parse_name_output = orig
    print(f"(3) S1 Tier-2 with ONLY the strict parse_name_output swapped for a binary-safe parser: {patched}")

    ok &= res["S1_nonutf8_value_on_transfer"] == ("ADMIT", "REFUSE/TICKET_PROOF_INVALID")
    ok &= res["S1c_control_clean_transfer"] == ("ADMIT", "ADMIT")
    ok &= res["S2_alien_p2pkh_hop"] == ("ADMIT", "REFUSE/TICKET_PROOF_INVALID")
    ok &= patched == "ADMIT"
    if ok:
        print("CONFIRMED: a previous owner's non-UTF-8 value on a transfer (S1) or a transfer through a P2PKH hop (S2) -- both inert "
              "and ADMITTED by Tier-1 -- makes every Tier-2 page of the registration REFUSE TICKET_PROOF_INVALID forever "
              "(S1 solely because Tier-2 parses non-owner-authored outputs with the strict grammar)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
