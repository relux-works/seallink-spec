#!/usr/bin/env python3
"""S2-H06 -- an unauthenticated (rewritten or stripped) `use_txid` transport hint permanently closes a
legitimately consumed `single_use_1_of_2` grant once T_use is > 256 blocks after seal creation.

ID(s):     S2-H06
Class:     I (live in spec + reference; the spec mandates the closing outcome)
Severity:  HIGH (permanent, keyless, targeted DoS of a single-use grant; bounded to that grant,
           recoverable only by re-issuance; no forgery / no fail-open)

Claim
-----
The cold observer finds a seal spender only via (a) the presenter hint, (b) the live mempool,
(c) previously cached bodies, or (d) a scan of at most 256 blocks after seal creation. When the
grantee's branch-0 `0x11` spend T_use confirmed more than 256 blocks after the seal, a bogus or
missing `use_txid` makes the observer emit `absent_from_utxo = true` (a healthy, schema-valid
observation: node_reachable stays true). `evaluate_single_use_seal` maps "absent from UTXO with
unknown branch" to a *closing* SEAL_SPENT and writes a durable `grant:<grant_id>` closure, after
which the honest request (correct use_txid, complete observation) is refused GRANT_CLOSED forever.
`use_txid` is unauthenticated transport data (SPEC-06:61-64 "NEVER embeds use_txid"; transport may
even omit it), so any relay/party holding a copy of the genuine signed invocation can trigger this,
and a spec-permitted honest omission self-bricks the grant.

Spec anchors
------------
- spec/SPEC-06-grants-and-delegation.md:61,64 (use_txid only in the transport envelope; may be omitted)
- spec/SPEC-02-ledger-and-names.md:68 (propagate use_txid as spend hint; bounded `<= 256`-block cold scan;
  scan miss + dual gettxout null => `absent_from_utxo = true`, node_reachable unaffected)
- spec/SPEC-02-ledger-and-names.md:315 (§6.2 row 2: "absent from UTXO with unknown branch" => write
  permanent closure(SEAL_SPENT, grant)); :316 non-closing exception only for a *witnessed* foreign 0x11
- internal tension: SPEC-02:310 ("MUST NOT be folded blindly into SEAL_SPENT") and SPEC-02:68 ("A bounded scan
  miss ... cannot authorize a transition requiring a spend body"); the adapter's own intent comments
  (tools/nc_rpc_adapter.py:1243-1245 "The consumer must still demand the spend body", :3071-3072 "Require a
  spend body for single-use policies") are not honoured by the verifier
- registry/refusal-codes.json GRANT_CLOSED / SEAL_SPENT (creates_closure=true, retryable=false)

Code anchors
------------
- tools/nc_rpc_adapter.py:1162-1168 (hint used only if it spends the outpoint), :1230-1254 (256-block scan
  miss + dual gettxout null => (None, True)), :2301-2324 / :3079-3118 (absent emitted per outpoint)
- tools/seallink_verifier.py:4094-4117 (absent or missing spend body => closing SEAL_SPENT + journal closure)
- tools/seallink_verifier.py:21674-21681 (verify_invocation persists that closure)

Proposed minimal fix
--------------------
Spec + verifier: an unwitnessed single-use spend (absent_from_utxo, or spent_by_txid without a body) must
refuse WITHOUT a durable closure (e.g. SEAL_UNAVAILABLE/non-closing SEAL_SPENT); write the grant closure only
for a witnessed branch-1 spend or a witnessed branch-0 spend lacking a valid 0x11. (Optionally the observer
should scan single-use seals up to the grant's not_after_height instead of 256 blocks.)

Run: <venv>/bin/python -I S2_H06_use_txid_hint_closure.py   (offline, deterministic)
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

PID = "S2-H06"
CV_SCHEMA = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
NOT_FOUND = "error code: -5\nerror message:\nNo such mempool or blockchain transaction. Use gettransaction for wallet transactions."


def h32(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def check_cv(cv: dict[str, Any], what: str) -> None:
    err = sv.validate_against_schema(CV_SCHEMA, cv)
    assert err is None, f"{what}: ChainView fails conformance/schemas/chainview.schema.json ({err})"


class FakeNode:
    """In-process nc28.0-shaped read-only node (dependency-injected as ColdNamecoinObserver.read_rpc)."""

    def __init__(self, tip_h: int, label: str, base_time: int = 1_800_000_000) -> None:
        self.tip_h = tip_h
        self.base_time = base_time
        self.hashes = {h: h32(f"{label}-blk-{h}") for h in range(tip_h + 1)}
        self.by_hash = {bh: h for h, bh in self.hashes.items()}
        self.txs: dict[str, dict[str, Any]] = {}
        self.tx_height: dict[str, int] = {}
        self.block_txs: dict[int, list[str]] = {}
        self.spent: dict[tuple[str, int], str] = {}

    def hdr_time(self, h: int) -> int:
        return self.base_time + 600 * h

    def mtp(self, h: int) -> int:
        ts = sorted(self.hdr_time(i) for i in range(max(0, h - 10), h + 1))
        return ts[len(ts) // 2]

    def add_tx(self, txid: str, height: int, vin: list[dict[str, Any]], vout: list[dict[str, Any]]) -> None:
        self.txs[txid] = {"txid": txid, "version": 2, "vin": vin, "vout": vout}
        self.tx_height[txid] = height
        self.block_txs.setdefault(height, []).append(txid)
        for i in vin:
            self.spent[(i["txid"], int(i["vout"]))] = txid

    def rpc(self, method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip_h, "headers": self.tip_h, "initialblockdownload": False,
                    "bestblockhash": self.hashes[self.tip_h], "mediantime": self.mtp(self.tip_h)}
        if method == "getblockhash":
            if args[0] in self.hashes:
                return self.hashes[args[0]]
            raise RuntimeError("error code: -8\nerror message:\nBlock height out of range")
        if method == "getblockheader":
            if args[0] not in self.by_hash:
                raise RuntimeError("error code: -5\nerror message:\nBlock not found")
            h = self.by_hash[args[0]]
            return {"hash": args[0], "height": h, "time": self.hdr_time(h), "mediantime": self.mtp(h),
                    "confirmations": self.tip_h - h + 1}
        if method == "getblock":
            h = self.by_hash[args[0]]
            return {"hash": args[0], "height": h, "tx": [copy.deepcopy(self.txs[t]) for t in self.block_txs.get(h, [])]}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip_h}}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if args[0] not in self.txs:
                raise RuntimeError(NOT_FOUND)
            t = copy.deepcopy(self.txs[args[0]])
            t["blockhash"] = self.hashes[self.tx_height[args[0]]]
            t["confirmations"] = self.tip_h - self.tx_height[args[0]] + 1
            return t
        if method == "gettxout":
            txid, vout = args[0], args[1]
            if txid not in self.txs or (txid, vout) in self.spent:
                return None
            o = next((x for x in self.txs[txid]["vout"] if x["n"] == vout), None)
            if o is None:
                return None
            return {"bestblock": self.hashes[self.tip_h], "confirmations": self.tip_h - self.tx_height[txid] + 1,
                    "value": o["value_sat"] / 1e8, "scriptPubKey": {"hex": o["scriptPubKey"]["hex"]}}
        if method == "gettxspendingprevout":  # mempool-only on nc28.0; our mempool is empty
            return [{"txid": q["txid"], "vout": q["vout"]} for q in args[0]]
        raise RuntimeError(f"error code: -32601\nerror message:\nMethod not found ({method})")

    def compare_rpc(self, method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip_h, "headers": self.tip_h,
                    "bestblockhash": self.hashes[self.tip_h], "initialblockdownload": False}
        if method == "getblockhash":
            return self.hashes[args[0]]
        raise RuntimeError("error code: -32601\nerror message:\nMethod not found")


# ---------------------------------------------------------------------------------------------
# Part A: the real cold observer + verifier on a synthetic chain (T_use at seal_height + gap)
# ---------------------------------------------------------------------------------------------
PK_I = sl.compressed_pubkey(sl.deterministic_privkey("poc-s2h06-issuer"))
PK_G = sl.compressed_pubkey(sl.deterministic_privkey("poc-s2h06-grantee"))
PK_F = sl.compressed_pubkey(sl.deterministic_privkey("poc-s2h06-funder"))
SU_POL = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": PK_G, "issuer": PK_I}}
SU_SPK, SU_WS = sl.compile_script_policy(SU_POL)
F_SPK = sl.compile_script_policy({"kind": "key", "pk": PK_F})[0].hex()
G_SPK = sl.compile_script_policy({"kind": "key", "pk": PK_G})[0].hex()
FAKE_SIG = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"  # structural BIP-66 DER + SIGHASH_ALL
INV_CA = h32("poc-s2h06-invocation-content-addr")
GRANT_ID = h32("poc-s2h06-grant-id")
SEAL_H = 101


def chain_with_use_gap(gap: int) -> tuple[FakeNode, str, str]:
    node = FakeNode(tip_h=SEAL_H + gap + 9, label=f"poc-s2h06-{gap}")
    f_tx, seal_tx, use_tx = h32(f"F-{gap}"), h32(f"S-{gap}"), h32(f"U-{gap}")
    node.add_tx(f_tx, SEAL_H - 1, [], [{"n": 0, "value_sat": 50_000, "scriptPubKey": {"hex": F_SPK}}])
    node.add_tx(seal_tx, SEAL_H,
                [{"txid": f_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG, PK_F], "sequence": 0xFFFFFFFF}],
                [{"n": 0, "value_sat": 10_000, "scriptPubKey": {"hex": SU_SPK.hex()}}])
    # Grantee branch 0 (empty selector) + 0x11 committing the invocation content address.
    node.add_tx(use_tx, SEAL_H + gap,
                [{"txid": seal_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG, "", SU_WS.hex()], "sequence": 0xFFFFFFFF}],
                [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x11, INV_CA).hex()}},
                 {"n": 1, "value_sat": 9_000, "scriptPubKey": {"hex": G_SPK}}])
    return node, seal_tx, use_tx


def observe(node: FakeNode, seal_tx: str, hint: str | None) -> dict[str, Any]:
    obs = nca.ColdNamecoinObserver(node.rpc, [("peer-a", node.compare_rpc)], network="regtest",
                                   clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    hints = {} if hint is None else {(seal_tx, 0): hint}
    return obs.build_chain_view(extra_outpoints=[(seal_tx, 0)], extra_policies=[SU_POL], extra_spend_hints=hints)


def evaluate(cv: dict[str, Any], seal_tx: str, use_txid: str | None) -> tuple[tuple[Any, ...], int]:
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    ch = sv.ChainView(cv)
    assert v.check_chain_observation(ch) is None, "observation must be healthy (not CHAIN_UNHEALTHY)"
    j = sv.FencedJournal(h32("poc-s2h06-journal-a"), chain_scope=("regtest", cv["genesis"]), enabled_modules=v.enabled_modules)
    res = v.evaluate_single_use_seal({"txid": seal_tx, "vout": 0, "script_policy": SU_POL}, use_txid, INV_CA, 1, ch,
                                     journal=j, grant_id=GRANT_ID)
    return res, len(j.closures)


def part_a() -> dict[str, bool]:
    out: dict[str, bool] = {}
    bogus = h32("attacker-chosen-non-spending-txid")
    # Defect: T_use confirmed 300 blocks after the seal; rewritten / stripped hint.
    node, seal_tx, use_tx = chain_with_use_gap(300)
    for label, hint in (("bogus", bogus), ("stripped", None)):
        cv = observe(node, seal_tx, hint)
        check_cv(cv, f"A/{label}")
        o = cv["txs"][seal_tx]["outputs"]["0"]
        (state, code, jw), n_cl = evaluate(cv, seal_tx, hint)
        print(f"[A] gap=300 hint={label:8s}: output={{absent_from_utxo:{o.get('absent_from_utxo')}, spent_by_txid:{o.get('spent_by_txid')}}} "
              f"node_reachable={cv['node_reachable']} -> {state}/{code} closures={n_cl}")
        out[f"defect_{label}"] = (o.get("absent_from_utxo") is True and "spent_by_txid" not in o and use_tx not in cv["txs"]
                                  and cv["node_reachable"] is True and state == "revoked" and code == "SEAL_SPENT"
                                  and jw is not None and n_cl == 1)
    # Control A1: same chain, honest hint -> spend body found, ready_once, no closure.
    cv = observe(node, seal_tx, use_tx)
    check_cv(cv, "A/honest")
    o = cv["txs"][seal_tx]["outputs"]["0"]
    (state, code, _), n_cl = evaluate(cv, seal_tx, use_tx)
    print(f"[A] gap=300 hint=honest  : output.spent_by_txid==T_use:{o.get('spent_by_txid') == use_tx} -> {state}/{code} closures={n_cl}")
    out["control_honest"] = o.get("spent_by_txid") == use_tx and state == "ready_once" and code is None and n_cl == 0
    # Control A2: T_use within the 256-block window -> scan finds the body; bogus hint is non-closing (anti-DoS row).
    node2, seal2, use2 = chain_with_use_gap(200)
    cv = observe(node2, seal2, bogus)
    check_cv(cv, "A/in-window-bogus")
    o = cv["txs"][seal2]["outputs"]["0"]
    (state, code, jw), n_cl = evaluate(cv, seal2, bogus)
    print(f"[A] gap=200 hint=bogus   : output.spent_by_txid==T_use:{o.get('spent_by_txid') == use2} -> {state}/{code} closures={n_cl}")
    out["control_in_window"] = o.get("spent_by_txid") == use2 and state == "revoked" and code == "SEAL_SPENT" and jw is None and n_cl == 0
    # The pre-effect recheck path behaves identically: a correct earlier view is overwritten by the bogus hint.
    cv_good = observe(node, seal_tx, use_tx)
    obs = nca.ColdNamecoinObserver(node.rpc, [("peer-a", node.compare_rpc)], network="regtest",
                                   clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_re = obs.pre_effect_recheck(cv_good, [(seal_tx, 0)], extra_policies=[SU_POL], extra_spend_hints={(seal_tx, 0): bogus})
    check_cv(cv_re, "A/pre_effect_recheck")
    o = cv_re["txs"][seal_tx]["outputs"]["0"]
    print(f"[A] pre_effect_recheck(bogus) on a correct view: absent_from_utxo={o.get('absent_from_utxo')} spent_by_txid={o.get('spent_by_txid')}")
    out["defect_recheck"] = o.get("absent_from_utxo") is True and "spent_by_txid" not in o and cv_re["node_reachable"] is True
    return out


# ---------------------------------------------------------------------------------------------
# Part B: verify_invocation on the official single-use fixture (G7-05 anti-DoS vector)
# ---------------------------------------------------------------------------------------------
def part_b() -> dict[str, bool]:
    out: dict[str, bool] = {}
    doc = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c["id"] == "d8-g7-05-foreign-0x11-does-not-close-single-use-grant")
    assert bss.execute_security_case(case) == ("ADMIT", None), "official fixture must pass unchanged"
    inp = case["inputs"]
    seal = inp["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    assert seal["script_policy"]["template"] == "single_use_1_of_2"
    good = inp["good_use_txid"]
    bogus = h32("attacker-chosen-non-spending-txid")
    full = copy.deepcopy(inp["chain"])
    check_cv(full, "B/full")
    # Exactly the per-outpoint shape Part A shows the observer emitting on a >256-block scan miss:
    absent = copy.deepcopy(full)
    o = absent["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    assert o.pop("spent_by_txid") == good
    o["absent_from_utxo"] = True
    absent["txs"].pop(good)  # the observer never fetched T_use
    check_cv(absent, "B/absent")

    v = sv.Tier1Verifier(pinned_network=inp.get("pinned_network", "main"), pinned_genesis=inp.get("pinned_genesis", bss.GENESIS_MAIN),
                         enforce_schemas=True, require_jsonschema=True)

    def journal() -> Any:
        return sv.FencedJournal(inp["journal_id"], chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)

    def invoke(ch: dict[str, Any], j: Any, use_txid: str | None) -> Any:
        return v.verify_invocation(inp["good_invocation"], inp["bundle"], sv.ChainView(ch), j, inp["executor_cfg"],
                                   use_txid=use_txid, actual_message_meta=inp.get("actual_message_meta"))

    for label, hint in (("bogus", bogus), ("stripped", None)):
        j = journal()
        r1 = invoke(absent, j, hint)
        n1 = len(j.closures)
        r2 = invoke(full, j, good)  # honest retry: correct use_txid, complete observation
        print(f"[B] attacker({label:8s}) -> {r1.verdict}/{r1.refusal_code} closures={n1}; "
              f"honest retry -> {r2.verdict}/{r2.refusal_code} closures={len(j.closures)}")
        out[f"defect_{label}"] = (r1.verdict == "REFUSE" and r1.refusal_code == "SEAL_SPENT" and n1 == 1
                                  and r2.verdict == "REFUSE" and r2.refusal_code == "GRANT_CLOSED")
    # Control B1: no attacker -> the honest request ADMITs on the same fixture.
    j = journal()
    r = invoke(full, j, good)
    print(f"[B] control honest only        -> {r.verdict}/{r.refusal_code}")
    out["control_honest"] = r.verdict == "ADMIT" and r.refusal_code is None
    # Control B2: bogus hint against a COMPLETE observation is the non-closing anti-DoS path; honest still ADMITs.
    j = journal()
    r1 = invoke(full, j, bogus)
    n1 = len(j.closures)
    r2 = invoke(full, j, good)
    print(f"[B] control bogus+complete view -> {r1.verdict}/{r1.refusal_code} closures={n1}; honest -> {r2.verdict}/{r2.refusal_code}")
    out["control_nonclosing"] = r1.refusal_code == "SEAL_SPENT" and n1 == 0 and r2.verdict == "ADMIT"
    return out


def main() -> int:
    try:
        a = part_a()
        b = part_b()
    except AssertionError as exc:
        print(f"harness assertion failed: {exc}")
        print(f"RESULT: NOT-REPRODUCED {PID}")
        return 1
    print("part A:", a)
    print("part B:", b)
    if all(a.values()) and all(b.values()):
        print(f"RESULT: CONFIRMED {PID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {PID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
