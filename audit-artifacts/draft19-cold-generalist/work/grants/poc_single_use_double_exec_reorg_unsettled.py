#!/usr/bin/env python3
"""GRANTS-11 PoC: one `single_use` grant yields TWO admitted effects when the 0x11 spend is re-orged to a
different invocation while the first invocation's reservation is still unsettled (effect running, or
"uncertain" after a crash).  Single-use consumption is journaled only by the Phase-2 `settlement`
entry; a Phase-1 `reservation` carrying `single_use: true` does not block a DIFFERENT invocation_id.

Normative citations
-------------------
* spec/SPEC-02-ledger-and-names.md:294       `ready_once` = branch-0 spend with matching 0x11 at >= effective_depth "NOT yet settled in journal"
                                             -> "Execute at most once"; consumption is defined by the settlement entry
* spec/SPEC-02-ledger-and-names.md:295       `consumed` = "already recorded as single_use_consumed: true in journal settlement"
* spec/SPEC-06-grants-and-delegation.md:69   Phase-1 reservation records "single_use: true, use_txid" (but nothing consults it for other invocations)
* spec/SPEC-06-grants-and-delegation.md:83   crash after Phase 1: "MUST NOT refund or allow a second execution"
* spec/SPEC-06-grants-and-delegation.md:146-148  Step 5.6 looks up unsettled reservations by invocation_id only; Step 6a only knows closures
* spec/SPEC-06-grants-and-delegation.md:212  only an attended `recovery` entry turns unsettled single_use reservations into consumption
* decisions/ADR-030-...md:17                 driver: "Guarantee at-most-once execution for single_use (0x11) ... across process crashes and retries"
* tools/seallink_verifier.py:12420           unsettled lookup keyed by inv_id
* tools/seallink_verifier.py:13097-13103     Step 6a: closure lookup only
* tools/seallink_verifier.py:2712-2724       evaluate_single_use_seal: matching 0x11 at depth -> ready_once
* tools/seallink_verifier.py:1338-1346       SINGLE_USE_CONSUMED closure is derived from `settlement` only

Scenario (default depths: grant.min_depth omitted = 1, operator_min_depth = 1)
----------------------------------------------------------------------------
1. Grantee signs I1 and I2, creates conflicting branch-0 spends T1 (0x11 -> I1) and T2 (0x11 -> I2).
2. T1 confirms in the tip block.  Executor admits I1 (reservation, single_use: true, use_txid = T1) and starts
   the effect (or crashes: after restart a retry of I1 correctly answers UNCERTAIN).
3. A 1-block reorg replaces the tip; the winning block carries T2 instead of T1.
4. Grantee presents I2 + T2.  Nothing in the journal refers to the GRANT, only to invocation I1 -> ADMIT.
Controls: the same I2 is refused INVOKE_REPLAY once I1 has ANY settlement, or once a `recovery` entry burned I1.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32 = rm._h32
META = {"folder": "Invoices"}


def build():
    fx = rm._base_invocation_fixture()
    k = fx["_keys"]
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": k["agent_own"]["comp"], "issuer": k["alice_seal"]["comp"]}}
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    seal_tx = _h32("poc11-su-seal")
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": su_pol, "txid": seal_tx, "vout": 0}}
    rm._reanchor_grant(fx, gp)
    fx["chain"]["txs"][seal_tx] = {
        "confirmed_height": 749995, "inputs": [sv.make_segwit_input(_h32("poc11-su-fund"), 0)],
        "outputs": {"0": {"script_pubkey_hex": su_spk.hex()}, "1": {"script_pubkey_hex": rm._spk_hex(fx["_alice_owner_pol"])}},
    }
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["inputs"] = [sv.make_segwit_input(seal_tx, 1)]
    inv1 = fx["invocation"]
    inv2 = sl.sign_envelope(dict(copy.deepcopy(inv1["payload"]), nonce=_h32("poc11-n2"), arguments={"folder": "Invoices", "message_id": "msg-2"}), [k["agent_req"]["sk"]])
    tip = fx["chain"]["tip_height"]

    def use_tx(inv):
        return {"confirmed_height": tip,
                "inputs": [{"prev_txid": seal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["30440220" + "11" * 32 + "0220" + "22" * 32 + "01", "", su_ws.hex()]}],
                "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv)).hex(), "outputs": {}}

    t1, t2 = _h32("poc11-T-use-1"), _h32("poc11-T-use-2")
    ch_a = copy.deepcopy(fx["chain"])
    ch_a["txs"][seal_tx]["outputs"]["0"]["spent_by_txid"] = t1
    ch_a["txs"][t1] = use_tx(inv1)
    rm.normalize_chain_fixture(ch_a)
    ch_b = copy.deepcopy(fx["chain"])           # after the 1-block reorg: different tip block, T2 instead of T1
    ch_b["txs"][seal_tx]["outputs"]["0"]["spent_by_txid"] = t2
    ch_b["txs"][t2] = use_tx(inv2)
    rm.sync_chain_tip(ch_b, tip, _h32("poc11-reorged-tip"))
    rm.normalize_chain_fixture(ch_b)
    return fx, sl.object_id(gp), inv1, inv2, (t1, ch_a), (t2, ch_b)


def restart(j):
    j2 = sv.FencedJournal.replay_persisted_entries(j.journal_id, json.loads(json.dumps(j.entries)), chain_scope=j.chain_scope,
                                                   receipt_store=json.loads(json.dumps(j.receipt_store)),
                                                   witness_pos=j.witness_pos, witness_commitment=j.witness_commitment)
    assert j2.check_continuity() is None
    return j2


def main() -> int:
    fx, gid, inv1, inv2, (t1, ch_a), (t2, ch_b) = build()
    k = fx["_keys"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    cfg = fx["executor_cfg"]
    print(f"single_use grant {gid[:12]}..  tip height {ch_a['tip_height']}; chain A tip {ch_a['tip_hash'][:10]}.. has T1; chain B tip {ch_b['tip_hash'][:10]}.. has T2")

    # --- attack path
    j = sv.FencedJournal(_h32("poc11-j"), chain_scope=("main", G))
    r1 = v.admit_and_reserve(inv1, fx["bundle"], sv.ChainView(ch_a), j, cfg, use_txid=t1, actual_message_meta=META)
    print(f"1. I1 + T1 on chain A                         -> {r1.verdict} {r1.refusal_code} ({r1.outcome}); effect #1 starts")
    j = restart(j)                                        # executor crashes in the effect window and restarts
    r1b = v.admit_and_reserve(inv1, fx["bundle"], sv.ChainView(ch_a), j, cfg, use_txid=t1, actual_message_meta=META)
    print(f"2. crash + witness-verified restart, retry I1  -> {r1b.verdict} {r1b.refusal_code} (as specified)")
    r_noreorg = v.admit_and_reserve(inv2, fx["bundle"], sv.ChainView(ch_a), j, cfg, use_txid=t1, actual_message_meta=META)
    print(f"   I2 while chain still shows T1               -> {r_noreorg.verdict} {r_noreorg.refusal_code}")
    r2 = v.admit_and_reserve(inv2, fx["bundle"], sv.ChainView(ch_b), j, cfg, use_txid=t2, actual_message_meta=META)
    su_res = [(e["body"]["invocation_id"][:10], e["body"]["use_txid"][:10]) for e in j.entries if e["kind"] == "reservation" and e["body"].get("single_use")]
    print(f"3. 1-block reorg (T2 wins), I2 + T2 on chain B -> {r2.verdict} {r2.refusal_code} ({r2.outcome}); effect #2 starts")
    print(f"   journal now holds {len(su_res)} single_use reservations for the same grant: {su_res}")

    # --- control (a): I1 has a settlement (even an 'uncertain' one) before the reorg
    ja = sv.FencedJournal(_h32("poc11-ja"), chain_scope=("main", G))
    ra = v.admit_and_reserve(inv1, fx["bundle"], sv.ChainView(ch_a), ja, cfg, use_txid=t1, actual_message_meta=META)
    rcpt = sl.sign_envelope({"action": "mail/read", "executor_name": cfg["name"], "genesis": G, "grant_id": gid, "invocation_id": ra.details["invocation_id"],
                             "network": "main", "outcome": "uncertain", "recorded_at": ch_a["now"], "settlements": [],
                             "tip_hash": ch_a["tip_hash"], "tip_height": ch_a["tip_height"], "type": "seallink-receipt/1"}, [k["host_rcpt"]["sk"]])
    ca = v.commit_result(rcpt, ja, cfg, invocation_id=ra.details["invocation_id"], grant_id=gid)
    r2a = v.admit_and_reserve(inv2, fx["bundle"], sv.ChainView(ch_b), ja, cfg, use_txid=t2, actual_message_meta=META)
    print(f"control a: uncertain settlement of I1 committed ({ca.verdict}), then reorg + I2 -> {r2a.verdict} {r2a.refusal_code}")

    # --- control (b): attended recovery burns the unsettled single_use reservation
    jb = sv.FencedJournal(_h32("poc11-jb"), chain_scope=("main", G))
    v.admit_and_reserve(inv1, fx["bundle"], sv.ChainView(ch_a), jb, cfg, use_txid=t1, actual_message_meta=META)
    bt = inv2["payload"]["iat"]                            # cut-off exactly at I2.iat so only the burn (not the iat rule) decides
    jb.append("recovery", {"boundary_header_time": bt, "boundary_height": ch_a["tip_height"] - 1, "fenced_at": bt - 7201, "new_write_token": 2, "prev_write_token": 1})
    r2b = v.admit_and_reserve(inv2, fx["bundle"], sv.ChainView(ch_b), jb, cfg, use_txid=t2, actual_message_meta=META)
    print(f"control b: recovery entry after I1's reservation, then reorg + I2                -> {r2b.verdict} {r2b.refusal_code}")

    ok = (
        (r1.verdict, r1b.verdict) == ("ADMIT", "UNCERTAIN")
        and (r_noreorg.verdict, r_noreorg.refusal_code) == ("REFUSE", "SEAL_SPENT")
        and (r2.verdict, r2.outcome) == ("ADMIT", "reserved")
        and len(su_res) == 2
        and (r2a.verdict, r2a.refusal_code) == ("REFUSE", "INVOKE_REPLAY")
        and (r2b.verdict, r2b.refusal_code) == ("REFUSE", "INVOKE_REPLAY")
    )
    if ok:
        print("CONFIRMED: while invocation I1 of a single_use grant is reserved-but-unsettled, a re-orged 0x11 spend lets a second invocation I2 be admitted (two effects, one single_use grant)")
        return 0
    print("NOT REPRODUCED: " + repr(((r1.verdict, r1b.verdict), (r_noreorg.verdict, r_noreorg.refusal_code), (r2.verdict, r2.refusal_code), len(su_res), (r2a.verdict, r2a.refusal_code), (r2b.verdict, r2b.refusal_code))))
    return 1


if __name__ == "__main__":
    sys.exit(main())
