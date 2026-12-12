#!/usr/bin/env python3
"""S5-H06: stripping/omitting the unsigned `use_txid` permanently closes a legitimately used single-use grant.

ID:        S5-H06
Class:     I (spec + reference implementation; draft.28 regression in the reference observer/verifier pair)
Severity:  HIGH (permanent, keyless, targeted denial of a legitimately paid single-use authorization; reachable
           by any holder of a copy of the signed invocation AND by an honest client using the spec-permitted
           `use_txid` omission/auto-derivation (SPEC-06:64) whenever T_use confirms > 256 blocks after the seal
           creation; no forgery, no authority escalation, recoverable only by re-issuance)
Same root cause as S2-H06 (ledger-side twin); this PoC adds the draft.27 -> draft.28 observer regression.

Claim
-----
A grantee spends its `single_use_1_of_2` seal via branch 0 (`T_use`, `OP_RETURN 0x11` committing the
invocation) and delivers `(invocation, use_txid)`. `use_txid` travels in the *unsigned* transport envelope
(SPEC-06:61-64) and SPEC-06:64 explicitly lets the grantee omit it (auto-derivation). If the copy that reaches
the executor first carries no `use_txid` (relay/MITM strips it, or an honest client relies on
auto-derivation) and `T_use` confirmed more than 256 blocks after the seal's creation, then:

  A. the reference cold observer (`ColdNamecoinObserver.build_chain_view` / `pre_effect_recheck`), having no
     spend hint, misses `T_use` in its bounded <=256-block spend scan and reports the seal output as
     `absent_from_utxo: true` with `node_reachable: true` (no spender body).  Draft.27 failed closed here
     (`SPENDER_SCAN_LIMIT_EXCEEDED` for `require_spender_tx` single-use outpoints); draft.28 commit 3fc3368
     (D28-FIX-05/06) removed that and now says "The consumer must still demand the spend body";
  B. the verifier does NOT demand the spend body: `evaluate_single_use_seal` classifies the authenticated
     request as "absent from UTXO with unknown branch", durably writes a permanent `grant` closure
     (`SEAL_SPENT`) and refuses.  It never uses the presented `use_txid` to locate `T_use`;
  C. the genuine delivery (with `use_txid`, which lets the observer resolve `spent_by_txid = T_use`) is then
     refused `GRANT_CLOSED` forever (also after restart replay), although the single use was legitimate and
     its effect never ran.  Control: the same genuine delivery on a journal that did not see the stripped
     copy is ADMITted.

Spec anchors
------------
- spec/SPEC-06-grants-and-delegation.md:61-64 (use_txid never signed; transport-only; omission allowed with
  auto-derivation only when `spent_by_txid` resolves).
- spec/SPEC-02-ledger-and-names.md:68 (observer emits `absent_from_utxo = true` when bounded cold spend
  scanning (<= 256 blocks) finds no spending tx; "A bounded scan miss affects only that outpoint. It cannot
  authorize a transition requiring a spend body"; `require_spender_tx = true` for single_use_1_of_2 seals).
- spec/SPEC-02-ledger-and-names.md:315 (single-use: "absent from UTXO with unknown branch" -> `revoked`,
  write permanent `closure(SEAL_SPENT, subject_kind=grant)`)  <- tension with :68 above.
- spec/SPEC-06-grants-and-delegation.md:168 (Step 10c single_use `revoked` -> write closure).
- Regression: at draft.27 (bff3788) SPEC-02:68 required failing closed `CHAIN_UNHEALTHY`
  (`SPENDER_SCAN_LIMIT_EXCEEDED`) when an unhinted "`single_use_1_of_2` seal spend scan exceeds `256`
  blocks"; draft.28 Wave 2 (3fc3368, D28-FIX-05/06) replaced that clause with "including on state-carrying
  outputs. A bounded scan miss affects only that outpoint ..." and removed the matching observer raise.

Code anchors
------------
- tools/nc_rpc_adapter.py:1225-1254 (`_find_spender_cold`: scan miss returns `(None, True)` even when
  `require_spender_tx`; comment "The consumer must still demand the spend body"), :2310-2324 and
  :3086-3118 (absence stamped on single-use outpoints in build_chain_view / pre_effect_recheck).
- tools/seallink_verifier.py:4095-4117 (`evaluate_single_use_seal`: `absent_from_utxo` -> `spend_tx=None`
  -> `dec_11=None` -> `_record_closure_checked(grant, SEAL_SPENT)`; `use_txid` is only compared, never used
  as a locator), :21674-21680 (Step 10c call site), :21128-21135 (Step 6a GRANT_CLOSED on later deliveries).

Minimal fix
-----------
Verifier: in `evaluate_single_use_seal`, when the output is `absent_from_utxo` and no spender body is
available, return a NON-closing `("unavailable", "SEAL_UNAVAILABLE", None)` (the grant is still refused, so a
branch-1 revocation stays effective) instead of writing a permanent closure; optionally attribute the branch
from `chain.get_tx(use_txid)` when a presented `use_txid` spends the outpoint.  Observer: restore fail-closed
(`node_reachable = false` / CHAIN_UNHEALTHY) for single-use outpoints whose spender is not found, as before
draft.28.  Spec: make SPEC-02:315 "absent with unknown branch" non-closing for single_use_1_of_2 (consistent
with SPEC-02:68).
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nra  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S5-H06"
CASE_ID = "d19-mc2-su-recovery-boundary-eq"  # authenticated single-use mail/read invocation with use_txid


def check(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        sys.exit(1)
    print(f"ok: {msg}")


# ---------------------------------------------------------------------------
# Part A: the reference cold observer (public ColdNamecoinObserver, fake read-only RPC injected through
# its documented constructor parameter) reports bounded-scan-miss absence for a single-use seal.
# ---------------------------------------------------------------------------
TIP, NOW = 600, 1795220000


def _bh(h: int) -> str:
    return hashlib.sha256(f"s5h06-blk-{h}".encode()).hexdigest()


BH2H = {_bh(h): h for h in range(TIP + 1)}
K_ISS, K_GR, K_FEE = (sl.deterministic_privkey(f"s5h06-{n}") for n in ("issuer", "grantee", "fee"))
SU_POL = {"kind": "branch", "template": "single_use_1_of_2",
          "keys": {"issuer": sl.compressed_pubkey(K_ISS), "grantee": sl.compressed_pubkey(K_GR)}}
SU_SPK, SU_WS = sl.compile_script_policy(SU_POL)
FEE_POL = {"kind": "key", "pk": sl.compressed_pubkey(K_FEE)}
FEE_SPK = sl.compile_script_policy(FEE_POL)[0]
FAKE_SIG = "3044" + "0220" + "11" * 32 + "0220" + "22" * 32 + "01"


def _tx(tid: str, h: int, vin: list, vout: list) -> dict:
    return {"txid": tid, "version": 2, "blockhash": _bh(h), "confirmations": TIP - h + 1, "vin": vin, "vout": vout}


def make_rpc(create_h: int, use_h: int):
    t_cb = hashlib.sha256(b"s5h06-cb").hexdigest()
    t_create = hashlib.sha256(b"s5h06-create").hexdigest()
    t_use = hashlib.sha256(f"s5h06-use-{use_h}".encode()).hexdigest()
    txs = {
        t_cb: _tx(t_cb, 100, [{"coinbase": "0101"}],
                  [{"n": 0, "value_sat": 500000, "scriptPubKey": {"hex": FEE_SPK.hex()}}]),
        t_create: _tx(t_create, create_h,
                      [{"txid": t_cb, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG, FEE_POL["pk"]]}],
                      [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": SU_SPK.hex()}}]),
        # grantee branch 0 spend: witness [sig_grantee, "", witnessScript] + OP_RETURN 0x11
        t_use: _tx(t_use, use_h,
                   [{"txid": t_create, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG, "", SU_WS.hex()]}],
                   [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x11, "ab" * 32).hex()}},
                    {"n": 1, "value_sat": 9000, "scriptPubKey": {"hex": FEE_SPK.hex()}}]),
    }

    def rpc(m: str, *a):
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": TIP, "headers": TIP, "bestblockhash": _bh(TIP),
                    "initialblockdownload": False, "mediantime": NOW - 300, "time": NOW}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": TIP}}
        if m == "getrawmempool":
            return []
        if m == "getblockhash":
            return _bh(int(a[0]))
        if m in ("getblockheader", "getblock"):
            h = BH2H[a[0]]
            hdr = {"hash": a[0], "height": h, "confirmations": TIP - h + 1,
                   "time": NOW - (TIP - h) * 600, "mediantime": NOW - (TIP - h) * 600 - 300}
            if m == "getblock":
                hdr["tx"] = [td if (len(a) > 1 and a[1] == 2) else t for t, td in txs.items() if td["blockhash"] == a[0]]
            return hdr
        if m == "getrawtransaction":
            if a[0] in txs:
                return txs[a[0]]
            raise RuntimeError("RPC error -5: No such mempool or blockchain transaction")
        if m == "gettxout":
            return None  # seal output is spent: absent from the UTXO set in both gettxout modes
        if m == "gettxspendingprevout":
            return [{"txid": a[0][0]["txid"], "vout": a[0][0]["vout"]}]  # no mempool spender (T_use is confirmed)
        if m == "name_history":
            return []
        raise RuntimeError(f"unexpected RPC {m} {a}")

    return rpc, t_create, t_use


def observe(create_h: int, use_h: int, hint: bool | str, recheck: bool) -> tuple[dict, bool, str]:
    rpc, t_create, t_use = make_rpc(create_h, use_h)

    def obs():
        return nra.ColdNamecoinObserver(rpc, [("peer-a", rpc)], network="regtest",
                                        clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)

    if hint == "rewritten":  # relay replaces use_txid with an unrelated (existing) txid
        hints = {(t_create, 0): hashlib.sha256(b"s5h06-cb").hexdigest()}
    else:
        hints = {(t_create, 0): t_use} if hint else None
    cv = obs().build_chain_view(extra_outpoints=[(t_create, 0)], extra_policies=[SU_POL], extra_spend_hints=hints)
    if recheck:
        cv = obs().pre_effect_recheck(cv, [(t_create, 0)], extra_policies=[SU_POL], extra_spend_hints=hints)
    out = {k: v for k, v in cv["txs"][t_create]["outputs"]["0"].items() if k != "script_pubkey_hex"}
    return out, cv["node_reachable"], t_use


print("== Part A: reference cold observer, single_use_1_of_2 seal created at h=200, T_use confirmed at h=500 ==")
for recheck in (False, True):
    stage = "pre_effect_recheck" if recheck else "build_chain_view"
    out_nohint, reach_nohint, _ = observe(200, 500, hint=False, recheck=recheck)
    print(f"   {stage} without use_txid hint -> {out_nohint}, node_reachable={reach_nohint}")
    check(out_nohint.get("absent_from_utxo") is True and "spent_by_txid" not in out_nohint and reach_nohint is True,
          f"[defect precondition] {stage}: stripped use_txid + T_use beyond 256-block scan -> absent_from_utxo, no spender, node reachable")
    out_hint, reach_hint, t_use = observe(200, 500, hint=True, recheck=recheck)
    check(out_hint.get("spent_by_txid") == t_use and reach_hint is True,
          f"[control] {stage}: same chain WITH use_txid hint -> spent_by_txid = T_use")
out_rw, reach_rw, _ = observe(200, 500, hint="rewritten", recheck=False)
check(out_rw.get("absent_from_utxo") is True and "spent_by_txid" not in out_rw and reach_rw is True,
      "[defect precondition] rewritten (non-spending) use_txid hint -> same absent_from_utxo observation")
out_win, _, t_use_win = observe(200, 300, hint=False, recheck=False)
check(out_win.get("spent_by_txid") == t_use_win,
      "[control] without hint but T_use inside the 256-block scan window -> spender found (window is the trigger)")

# ---------------------------------------------------------------------------
# Part B: the verifier turns that absence into a permanent closure of a legitimately used grant.
# ---------------------------------------------------------------------------
print("== Part B: Tier1Verifier (strict schemas) on an authenticated single-use invocation ==")
vec = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
case = copy.deepcopy(next(c for c in vec["cases"] if c["id"] == CASE_ID))
inp = case["inputs"]
v = sv.Tier1Verifier(pinned_network=inp.get("pinned_network", "main"),
                     pinned_genesis=inp.get("pinned_genesis", bss.GENESIS_MAIN),
                     operator_min_depth=inp.get("operator_min_depth", 1),
                     enforce_schemas=True, require_jsonschema=True)
scope = (v.pinned_network, v.pinned_genesis)
grant_id = inp["invocation"]["payload"]["proof_path"][-1]["grant_id"]
seal = inp["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
use_txid = inp["use_txid"]

chain_hinted = copy.deepcopy(inp["chain"])  # observer output when use_txid was supplied as hint
check(chain_hinted["txs"][seal["txid"]]["outputs"][str(seal["vout"])].get("spent_by_txid") == use_txid,
      "vector chain view = hinted observer output (seal spent_by_txid == use_txid)")
chain_miss = copy.deepcopy(inp["chain"])  # observer output on a bounded scan miss (Part A shape)
s_out = chain_miss["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
s_out.pop("spent_by_txid")
s_out["absent_from_utxo"] = True
chain_miss["txs"].pop(use_txid)


def fresh_journal() -> sv.FencedJournal:
    # no attended-recovery boundary (the vector's recovery seed is dropped so the honest use is admissible)
    return sv.FencedJournal.from_dict({"journal_id": inp["journal"]["journal_id"]}, default_chain_scope=scope,
                                      enabled_modules=v.enabled_modules)


def deliver(journal, chain, utx):
    return v.verify_invocation(copy.deepcopy(inp["invocation"]), copy.deepcopy(inp["bundle"]), sv.ChainView(copy.deepcopy(chain)),
                               journal, copy.deepcopy(inp["executor_cfg"]), use_txid=utx,
                               actual_message_meta=copy.deepcopy(inp["actual_message_meta"]))


# Honest control: genuine delivery first.
j0 = fresh_journal()
r0 = deliver(j0, chain_hinted, use_txid)
kinds0 = [e["kind"] for e in j0.entries]
check((r0.verdict, r0.refusal_code) == ("ADMIT", None) and not j0.closures
      and kinds0.count("reservation") == 1 and "closure" not in kinds0,
      f"[control] genuine delivery (use_txid, hinted view) on a clean journal -> ADMIT, 1 reservation, 0 closures (got {(r0.verdict, r0.refusal_code)}, entries {kinds0})")

# Attack: stripped copy first.
j1 = fresh_journal()
r1 = deliver(j1, chain_miss, None)
cl_entries = [e for e in j1.entries if e["kind"] == "closure"]
check((r1.verdict, r1.refusal_code) == ("REFUSE", "SEAL_SPENT") and len(cl_entries) == 1
      and cl_entries[0]["body"]["subject"] == {"subject_id": grant_id, "subject_kind": "grant"}
      and cl_entries[0]["body"]["cause"] == "SEAL_SPENT",
      f"[DEFECT] stripped copy (no use_txid, scan-miss view) -> {(r1.verdict, r1.refusal_code)} + durable grant closure {cl_entries[0]['body'] if cl_entries else None}")
r2 = deliver(j1, chain_hinted, use_txid)
check((r2.verdict, r2.refusal_code) == ("REFUSE", "GRANT_CLOSED"),
      f"[DEFECT] later genuine delivery (use_txid, hinted view) -> {(r2.verdict, r2.refusal_code)} (control gave ADMIT)")
j1r = sv.FencedJournal.replay_persisted_entries(j1.journal_id, json.loads(json.dumps(j1.entries)), chain_scope=scope,
                                                witness_pos=j1.pos, witness_commitment=j1.commitment,
                                                enabled_modules=v.enabled_modules)
check(j1r.check_continuity() is None, "restart replay of the poisoned journal is clean")
r3 = deliver(j1r, chain_hinted, use_txid)
check((r3.verdict, r3.refusal_code) == ("REFUSE", "GRANT_CLOSED"),
      f"[DEFECT] after restart the genuine delivery is still {(r3.verdict, r3.refusal_code)} (permanent)")

# The verifier does not use a presented use_txid to attribute the branch when the view lacks the spender.
j2 = fresh_journal()
chain_miss_with_tuse = copy.deepcopy(inp["chain"])
o2 = chain_miss_with_tuse["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
o2.pop("spent_by_txid")
o2["absent_from_utxo"] = True
r4 = deliver(j2, chain_miss_with_tuse, use_txid)
check((r4.verdict, r4.refusal_code) == ("REFUSE", "SEAL_SPENT") and len(j2.closures) >= 1,
      "[DEFECT detail] even with use_txid presented and T_use materialized, an absent view closes the grant (use_txid never used as locator)")

print(f"RESULT: CONFIRMED {ID}")
sys.exit(0)
