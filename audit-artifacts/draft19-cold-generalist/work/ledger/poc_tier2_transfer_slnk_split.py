#!/usr/bin/env python3
"""
LEDGER-02 — Tier-1 vs Tier-2 split on SLNK frames carried by a SIGHASH_ALL ownership-transfer OP_NAME_UPDATE.

CLAIM
  The "ONE unified authorship and custody continuity rule" (spec/SPEC-02-ledger-and-names.md:139) says that values
  and SLNK frames carried on an ownership transfer (`new_spk != prev_spk`) are "completely inert ... and MUST NEVER
  permanently brick the name" (SPEC-02:145) and that "All semantic SLNK effects on name history — including 0x0b,
  0x10, 0x13 ... require an owner-authored SIGHASH_ALL update" where owner-authored requires `new_spk == prev_spk`
  (SPEC-02:144, SPEC-02:250).

  * Tier-1 reference (tools/seallink_verifier.py:3081-3082, resolve_name) follows that: frames on a transfer are
    skipped.
  * Tier-2 reference (tools/seallink_verifier.py:11105, verify_tier2_name_history_page) authorises SLNK frames on
    OP_NAME_UPDATE by `prev_owner_sighash_all` (true for a SIGHASH_ALL transfer signed by the DEPARTING owner) and
    only exempts 0x13 / 0x15..0x1f when `owner_rotated` (11114-11125).  Therefore on a transfer update:
      - a malformed / reserved-0x06 SLNK frame  -> TICKET_PROOF_INVALID for the whole lineage, forever (11110-11113);
      - a well-formed 0x0b / 0x10 frame          -> surfaced to the caller as `slnk_frame` of a non-owner-authored
                                                    update (11117-11127, 11150-11151).
  * The profile prose contradicts itself in one paragraph (profiles/PROFILE-artifact-v1.md:71): "ownership transfer
    owner_rotated == true ... render values and SLNK frames inert without bricking the name" vs "SLNK frames are
    evaluated when authorized (... prev_owner_sighash_all on OP_NAME_UPDATE)".

SCENARIO
  Lineage: ... P1 update -> [P1 -> P2 transfer, SIGHASH_ALL, optional SLNK OP_RETURN chosen by departing P1]
           -> clean SIGHASH_ALL self-update by P2.   Same chain facts are shown to both tiers.
  The departing owner P1 (a *previous* owner from P2's point of view) decides whether P2's name is verifiable by
  every Tier-2 SPV verifier, and can plant a 0x0b compromise break that Tier-1 ignores and Tier-2 reports.
"""
from __future__ import annotations

import argparse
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

import build_draft11_suite as bd11  # noqa: E402  (repo's own consensus-exact SegWitNameUpdateProof builder)
import build_draft13_suite as bd13  # noqa: E402  (repo's own Tier-2 page builder)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = bd13.GENESIS_MAIN


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey("ledger-poc:" + label)
    return {"sk": sk, "comp": sl.compressed_pubkey(sk)}


O1, O2 = kp("xfer-o1"), kp("xfer-o2")
POL1 = {"kind": "key", "pk": O1["comp"]}
POL2 = {"kind": "key", "pk": O2["comp"]}
h32 = lambda s: sl.sha256(("ledger-poc:" + s).encode()).hex()  # noqa: E731

FRAMES = [
    ("no OP_RETURN (control)", None),
    ("reserved action 0x06 frame", bytes.fromhex("6a05534c4e4b06") + bytes([34]) + b"\x01" + b"\xaa" * 32 + b"\x00"),
    ("truncated 0x0b frame", bytes.fromhex("6a05534c4e4b0b") + bytes([11]) + b"\x01" + b"\x00" * 10),
    ("well-formed 0x0b (h_c = cursor height)", sl.encode_opreturn(0x0B, "11" * 32, h_c=750009)),
    ("well-formed 0x10 RECOVERY_CANCEL", sl.encode_opreturn(0x10, "22" * 32)),
]


def tier2(opret: bytes | None):
    name = "id/t2-xfer"
    pr_tr, hdr_tr = bd11._build_synthetic_spv_proof("lp-xfer", POL1, [O1["sk"]], name, "{}", block_height=750010, block_time=1795220000,
                                                   new_owner_pol=POL2, opreturns=[opret] if opret else None)
    pr_u2, hdr_u2 = bd11._build_synthetic_spv_proof("lp-p2", POL2, [O2["sk"]], name, "{}", block_height=750011, block_time=1795220600,
                                                   prev_raw_override=bytes.fromhex(pr_tr["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr_tr))
    prev_txid = sl.parse_raw_tx(bytes.fromhex(pr_tr["prevout_tx_hex"]))["txid"]
    reg = {"txid": prev_txid, "vout": 0}
    cursor = {"height": 750009, "name": name, "owner_policy": POL1, "registration": reg, "registration_height": 750009, "txid": prev_txid, "vout": 0}
    page = bd13._mk_t2_page(name, [pr_tr, pr_u2], registration=reg,
                            headers=[{"header_hex": hdr_tr.hex(), "height": 750010}, {"header_hex": hdr_u2.hex(), "height": 750011}],
                            cursor_height=750009, cursor_txid=prev_txid, cursor_vout=0, cursor_owner_policy=POL1, has_more=False)
    page["final_owner_policy"] = POL2
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GEN, enabled_modules=["core", "artifact-notarization"])
    res = v.verify_tier2_name_history_page(page, POL2, expected_cursor=cursor)
    vu = (res.details or {}).get("verified_updates") or []
    return res.verdict, res.refusal_code, [(u["owner_authored"], u["owner_rotated"], (u.get("slnk_frame") or {}).get("action")) for u in vu]


def tier1(opret: bytes | None):
    name = "id/t1-xfer"
    tip, now = 750011, 1795220700
    th = h32("tip")
    ch = {"network": "main", "genesis": GEN, "tip_height": tip, "tip_hash": th, "tip_header_time": now - 10, "tip_median_time_past": now - 3000,
          "tip_first_sight": now - 5, "now": now, "clock_watermark": now - 1000, "clock_source": "operational_persisted", "in_ibd": False,
          "txindex": True, "node_reachable": True, "best_header_height": tip,
          "observation_bracket": {"consistent": True, "start": {"hash": th, "height": tip}, "end": {"hash": th, "height": tip}},
          "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip, "hash_at_tip": th}],
          "blocks": {th: tip}, "block_times": {}, "txs": {}, "names": {}, "name_registrations": {}}
    reg = {"txid": h32("t1-reg"), "vout": 0}
    xfer = {"txid": h32("t1-xfer"), "confirmed_height": 750010, "value": {}, "owner_policy": POL2}          # P1 -> P2, sighash_bytes [0x01]
    if opret is not None:
        xfer["opreturn_hex"] = opret.hex()
    p2u = {"txid": h32("t1-p2u"), "confirmed_height": 750011, "value": {}, "owner_policy": POL2, "witness_policy": POL2}
    rec = sv.make_name_history(name, reg, POL1, {}, first_height=749000, update_height=750009, extra_updates=[xfer, p2u])
    for u in rec["updates"]:
        u["block_hash"] = h32(f"blk-{u['confirmed_height']}") if u["confirmed_height"] != tip else th
        ch["blocks"][u["block_hash"]] = u["confirmed_height"]
    ch["names"][name] = rec
    v = sv.Tier1Verifier()
    cv = sv.ChainView(ch)
    assert v.check_chain_observation(cv) is None
    out, err = v.resolve_name(name, cv, expected_owner_policy=POL2, expected_registration=reg)
    return ("ADMIT", None, (len(out["_compromised_breaks"]), len(out["_recovery_cancels"]))) if err is None else ("REFUSE", err, None)


def tier2_extra_output(extra_spk: bytes | None, transfer: bool):
    """Second, independent parity break: tools/seallink_ref.py:4044-4054 counts every non-witness-program output whose
    script starts with 0x51/0x52/0x53 as a "name output" and requires exactly one that parses.  A bare multisig output
    (`OP_1 <pk> OP_1 OP_CHECKMULTISIG` = 51 21 .. 51 ae) in the same tx therefore kills the Tier-2 proof, although the
    profile prose never states such a rule and Tier-1 identifies the name output by `name_history` (txid, vout) —
    ChainViewConfirmedNameUpdate cannot even represent the other outputs of the transaction."""
    name = "id/t2-bare"
    pr, hdr = bd11._build_synthetic_spv_proof("lp-bare", POL1, [O1["sk"]], name, "{}", block_height=750010, block_time=1795220000,
                                             new_owner_pol=(POL2 if transfer else None), opreturns=[extra_spk] if extra_spk else None)
    prev_txid = sl.parse_raw_tx(bytes.fromhex(pr["prevout_tx_hex"]))["txid"]
    reg = {"txid": prev_txid, "vout": 0}
    cursor = {"height": 750009, "name": name, "owner_policy": POL1, "registration": reg, "registration_height": 750009, "txid": prev_txid, "vout": 0}
    page = bd13._mk_t2_page(name, [pr], registration=reg, headers=[{"header_hex": hdr.hex(), "height": 750010}],
                            cursor_height=750009, cursor_txid=prev_txid, cursor_vout=0, cursor_owner_policy=POL1, has_more=False)
    if transfer:
        page["final_owner_policy"] = POL2
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GEN, enabled_modules=["core", "artifact-notarization"])
    r = v.verify_tier2_name_history_page(page, POL2 if transfer else POL1, expected_cursor=cursor)
    return r.verdict, r.refusal_code


def main() -> int:
    bare = bytes([0x51, 0x21]) + bytes.fromhex(O1["comp"]) + bytes([0x51, 0xAE])
    b_ctrl, b_self, b_xfer = tier2_extra_output(None, False), tier2_extra_output(bare, False), tier2_extra_output(bare, True)
    print("extra output in the name-update tx: bare 1-of-1 multisig `51 21 <pk> 51 ae` (starts with 0x51 like OP_NAME_NEW)")
    print(f"  Tier-2: control {b_ctrl} | self-update + bare multisig output {b_self} | TRANSFER + bare multisig output {b_xfer}")
    print("  Tier-1: name output is addressed by (txid, vout); ChainViewConfirmedNameUpdate has no field for sibling outputs -> unaffected")
    bare_ok = b_ctrl == ("ADMIT", None) and b_self == ("REFUSE", "TICKET_PROOF_INVALID") and b_xfer == ("REFUSE", "TICKET_PROOF_INVALID")
    print("transfer tx = SIGHASH_ALL OP_NAME_UPDATE P1 -> P2 authored by departing owner P1; then clean SIGHASH_ALL self-update by P2")
    rows = {}
    for label, fr in FRAMES:
        t1, t2 = tier1(fr), tier2(fr)
        rows[label] = (t1, t2)
        print(f"  {label:40s} Tier-1 resolve_name: {t1[0]} {t1[1] or ''} (0x0b breaks, 0x10 cancels)={t1[2]} | Tier-2 page: {t2[0]} {t2[1] or ''} (owner_authored, owner_rotated, slnk_frame)={t2[2]}")
    ok = (
        bare_ok
        and rows["no OP_RETURN (control)"][0][0] == "ADMIT" and rows["no OP_RETURN (control)"][1][0] == "ADMIT"
        and all(rows[k][0][:2] == ("ADMIT", None) for k in rows)                                   # Tier-1: inert in every case
        and rows["reserved action 0x06 frame"][1][:2] == ("REFUSE", "TICKET_PROOF_INVALID")
        and rows["truncated 0x0b frame"][1][:2] == ("REFUSE", "TICKET_PROOF_INVALID")
        and rows["well-formed 0x0b (h_c = cursor height)"][0][2] == (0, 0)
        and rows["well-formed 0x0b (h_c = cursor height)"][1][2][0] == (False, True, "0x0b")
        and rows["well-formed 0x10 RECOVERY_CANCEL"][1][2][0] == (False, True, "0x10")
    )
    if ok:
        print("CONFIRMED: on the same confirmed chain facts Tier-1 treats SLNK frames on a SIGHASH_ALL ownership transfer as inert (ADMIT) while Tier-2 refuses TICKET_PROOF_INVALID on a malformed frame and surfaces 0x0b/0x10 frames from the non-owner-authored transfer — the departing owner can brick the name for every Tier-2 verifier")
        return 0
    print("NOT REPRODUCED: Tier-1/Tier-2 verdicts did not diverge as claimed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
