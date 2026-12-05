#!/usr/bin/env python3
"""PoC (slice D): trace-03 / trace-04 chain_patch rewrites already-observed history at an unchanged tip.

  trace-03: S0 (tip 750110 = a47486..) reports use tx f686.. as mempool; confirm_use_tx_patch then confirms it
            INSIDE the same already-observed tip block a47486.. (h=750110) -- a block's contents cannot change.
  trace-04: S0 (tip 750010) reports output 7bf643..:0 unspent; step-3 chain_patch inserts its spender d621cb..
            (0x12 activation) at h=749025 < unchanged tip 750010 -- history rewrite without any reorg.
Rules: SPEC-02:68 (blocks 1-to-1 active chain; confirmed spends at h <= tip), SPEC-02:186-188 (bracketed observation),
RUNNERS.md:323 (traces execute against a stateful ChainView updated by RFC 7396 chain_patch).

The PoC (1) proves the contradictions mechanically and (2) re-runs the reference verifier on a physically
consistent timeline (the new tx goes into a NEW tip block h=tip+1) to decide whether the published step verdicts
depend on the rewrite (load-bearing) or not.
Prints exactly one RESULT line. Exit 0 = CONFIRMED (contradiction present), 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import pathlib
import sys

ROOT = pathlib.Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from pc_primitives import merge_patch  # noqa: E402


def advance_tip(ch: dict, txid: str) -> dict:
    """Return a copy where `txid` is confirmed in a brand-new block at tip+1 (tip, peers, bracket advanced)."""
    c = copy.deepcopy(ch)
    nh = c["tip_height"] + 1
    nhash = hashlib.sha256(f"slice-D-new-tip-{nh}".encode()).hexdigest()
    c["blocks"][nhash] = nh
    c["tip_height"], c["tip_hash"] = nh, nhash
    c["best_header_height"] = max(c.get("best_header_height", nh), nh)
    c["tip_header_time"] = c["tip_header_time"] + 1
    c["tip_first_sight"] = c["now"]
    for k in ("start", "end"):
        c["observation_bracket"][k] = {"hash": nhash, "height": nh}
    for p in c["comparison_peers"]:
        if p.get("healthy"):
            p["height"], p["hash_at_tip"] = nh, nhash
    tx = c["txs"][txid]
    old_bh = tx.get("block_hash")
    tx["confirmed_height"], tx["block_hash"] = nh, nhash
    tx["block_time"] = c.get("tip_median_time_past", tx.get("block_time"))
    tx.pop("mempool", None)
    tx.pop("in_mempool", None)
    if old_bh and old_bh != nhash and old_bh not in [t.get("block_hash") for k, t in c["txs"].items() if k != txid]:
        if c["blocks"].get(old_bh) not in (None, nh) and old_bh != ch.get("tip_hash"):
            c["blocks"].pop(old_bh, None)
    return c


def main() -> int:
    import build_refusal_matrix  # noqa: F401  (import order as in speclint)
    import seallink_verifier as sv
    out = {}
    # ---------------- trace-03
    t3 = json.loads((ROOT / "vectors/trace-03-delegation-pool-single-use.json").read_text())
    s0 = t3["initial_chain_state"]
    s1 = merge_patch(s0, t3["confirm_use_tx_patch"])
    use = "f686ffb8f3cd5781e5d8c78801a331d6e71e0be7f847c62788b295be3272a2bb"
    c03 = (s0["tip_hash"] == s1["txs"][use]["block_hash"] and s0["txs"][use].get("mempool") is True
           and s0["tip_height"] == s1["tip_height"] == s1["txs"][use]["confirmed_height"])
    out["trace03_contradiction"] = c03

    def run_t3(ch_after: dict) -> list:
        v = sv.Tier1Verifier(require_jsonschema=True)
        ch_a = sv.ChainView(copy.deepcopy(s0))
        jr_a = sv.FencedJournal.from_dict({"journal_id": t3["station_a_journal_id"]})
        c1t = t3["child_1_trace"]
        bundle = {"grants": [t3["parent_grant"]["object"], t3["child_1_single_use"]["object"]]}
        raw = bytes.fromhex(c1t["raw_input_hex"]) if "raw_input_hex" in c1t else None
        kw = dict(use_txid=c1t["use_txid_wrapper"], actual_quota_usage=c1t.get("actual_quota_usage"), raw_input_bytes=raw)
        with contextlib.redirect_stdout(io.StringIO()):
            ra = v.verify_invocation(c1t["invocation"]["object"], bundle, ch_a, jr_a, t3["station_a_config"], **kw)
            ch_b = sv.ChainView(copy.deepcopy(ch_after))
            exp_c = c1t["step_c_confirmed_execute"]
            rc = v.verify_invocation(c1t["invocation"]["object"], bundle, ch_b, jr_a, t3["station_a_config"],
                                     receipt_env_for_cache=exp_c["receipt"]["object"], **kw)
        return [(ra.verdict, ra.refusal_code), (rc.verdict, rc.refusal_code, len(rc.journal_writes))]
    pub3 = run_t3(s1)
    phys3 = run_t3(advance_tip(s0, use))
    out["trace03_published_step1_step3"] = pub3
    out["trace03_physical_timeline_step1_step3"] = phys3
    # ---------------- trace-04
    t4 = json.loads((ROOT / "vectors/trace-04-agent-guardian-intake.json").read_text())
    s0 = t4["initial_chain_state"]
    patch = t4["steps"][2]["chain_patch"]
    s1 = merge_patch(s0, patch)
    spent, spender = "7bf64331dd48de92f8115ab2bae19ee3f72a3a538ef0347e46198e29e1a580b2", "d621cbb145ea3122382a7680230f2ffd372d8b70b7fbc52b87200b0da55fee02"
    c04 = ("spent_by_txid" not in s0["txs"][spent]["outputs"]["0"] and s1["txs"][spender]["confirmed_height"] < s0["tip_height"]
           and s0["tip_hash"] == s1["tip_hash"])
    out["trace04_contradiction"] = c04

    def run_t4(states: list[dict]) -> list:
        v = sv.Tier1Verifier(trusted_origin_issuer_pins=t4.get("trusted_origin_issuer_pins"), require_jsonschema=True)
        jr = sv.FencedJournal.from_dict(t4["initial_journal_state"])
        ob = {"origin": t4["origin"]["object"], "origin_anchor_txid": t4["origin_anchor_txid"],
              "name_binding": t4["name_binding"]["object"], "name_binding_txid": t4["name_binding_txid"],
              "guardian_records": [g["object"] for g in t4["guardian_records"]],
              "guardian_assents": [ga["object"] for ga in t4["guardian_assents"]], "roster_records": [],
              "initial_guardian_disclosures": t4["initial_guardian_disclosures"]}
        raw = t4["raw_message_utf8"].encode("utf-8")
        res = []
        for st, chs in zip(t4["steps"], states):
            ch = sv.ChainView(copy.deepcopy(chs))
            rc = st["receipt"]["object"] if "receipt" in st else None
            with contextlib.redirect_stdout(io.StringIO()):
                r = v.verify_invocation(st["invocation"]["object"], {"grants": [t4[st["grant_ref"]]["object"]], "origin_bundle": ob}, ch, jr,
                                        t4["executor_config"], receipt_env_for_cache=rc, raw_message_bytes=raw)
            res.append((r.verdict, r.refusal_code))
        return res
    pub4 = run_t4([s0, s0, s1, s1])
    s1p = advance_tip(merge_patch(s0, {"txs": {spender: patch["txs"][spender], spent: patch["txs"][spent]}, "blocks": patch["blocks"]}), spender)
    phys4 = run_t4([s0, s0, s1p, s1p])
    out["trace04_expected"] = [(s.get("expected_verdict"), s.get("expected_refusal")) for s in t4["steps"]]
    out["trace04_published"] = pub4
    out["trace04_physical_timeline"] = phys4
    print(json.dumps(out, indent=1, default=str))
    lb3 = [tuple(x[:2]) for x in pub3] != [tuple(x[:2]) for x in phys3]
    lb4 = pub4 != phys4
    if c03 and c04:
        print(f"RESULT: CONFIRMED trace-03 and trace-04 rewrite already-observed history at an unchanged tip "
              f"(load-bearing: trace-03={lb3}, trace-04={lb4} under a new-tip-block physical timeline)")
        return 0
    print("RESULT: NOT-CONFIRMED contradiction not reproduced")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
