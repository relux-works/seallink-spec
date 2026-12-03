#!/usr/bin/env python3
"""CUSTODY-05 — `0x13` "fail-closed missing b2_reg" (D19-DEC-2C): (1) the prose evaluation ORDER contradicts
published vectors and SPEC-02; (2) the positive-evidence list has holes (mempool-only / stale-block txid) that
turn an inert frame into an unrecoverable `ORIGIN_STATUS_INCOMPLETE`.

Claim 1 (prose <-> vectors/reference order)
-------------------------------------------
SPEC-04 §6.1 item 2.1 says: "First, check positive existence/non-existence of b2_reg ... if b2_reg is omitted
from ChainView without positive non-existence evidence ..., fail closed ORIGIN_STATUS_INCOMPLETE! Otherwise, a
0x13 frame is completely inert ... if ANY of the following hold: [non-SIGHASH_ALL / not autonomous /
awaiting_activation / no T_offer / delay out of range]". Read literally, a frame authored on a ward's name, during
`awaiting_activation`, or with a nonsense delay yields INCOMPLETE whenever its `b2_reg_txid` cannot be proven
absent. The reference applies authorship, State-4, pending/awaiting and delay tests FIRST, and published vectors
require ADMIT for frames whose b2_reg is unknown to the ChainView with NO `absent_txids` evidence.
SPEC-02 §5.2 also says non-owner-authored frames "MUST NOT trigger ... ORIGIN_STATUS_INCOMPLETE".

Claim 2 (evidence holes)
------------------------
A frame that passes those tests and names a txid that the node knows only as an UNCONFIRMED mempool tx (or only
from a stale/orphaned block: `getrawtransaction` returns it with a non-active blockhash, so neither RPC -5 nor
confirmed) is neither "absent" nor "confirmed not-a-FIRSTUPDATE at <= h_13": the reference returns
ORIGIN_STATUS_INCOMPLETE at h_13 and the automaton never reaches a later, valid 0x0c recovery. Yet for every tip
>= h_13 such a txid can never become "an OP_NAME_FIRSTUPDATE confirmed at <= h_13": it is conclusively inert.
Verifiers whose node does not hold that tx (RPC -5 -> `absent_txids`) return a definitive ADMIT.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:237-242  inertness filter, "First, check ..."
* spec/SPEC-02-ledger-and-names.md:250             non-owner-authored / non-SIGHASH_ALL frames MUST NOT trigger INCOMPLETE
* spec/SPEC-02-ledger-and-names.md:68              `absent_txids` populated strictly on JSON-RPC -5
* decisions/ADR-021-...md:18                       stolen P_1 must not be able to brick emergency 0x0c recovery
* tools/seallink_verifier.py:6443-6453             preconditions evaluated before `_validate_0x13_onchain`
* tools/seallink_verifier.py:5913-5917             delay range tested before b2_reg existence
* tools/seallink_verifier.py:5919-5943             missing lineage: absent -> inert; confirmed > h_13 / not FIRSTUPDATE
                                                    -> inert; otherwise (incl. unconfirmed) -> incomplete
* tools/nc_rpc_adapter.py:886-905                  `_get_raw_tx`: orphaned-block tx -> None (not absent);
                                                    unconfirmed-in-mempool tx -> returned unconfirmed
* vectors/security-conformance.json                d12-h1-unknown-preimage-0x13-ignored-on-ward-admit,
                                                    d11-0x13-awaiting-activation-forbids-second-0x13
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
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
import nc_rpc_adapter as nca  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_draft11_suite as bd11  # noqa: E402
import build_security_suite as bss  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(("custody-05-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def frames_0x13(chain: dict[str, Any]) -> list[tuple[str, int, dict[str, Any], list[int]]]:
    out = []
    recs = list((chain.get("names") or {}).items())
    for nm, lst in (chain.get("name_registrations") or {}).items():
        recs += [(nm, r) for r in lst]
    for nm, r in recs:
        for u in r.get("updates") or []:
            hx = u.get("opreturn_hex") or next((o.get("script_pubkey_hex") for o in (u.get("opreturns") or [])), None)
            if not hx:
                continue
            try:
                dec = sl.decode_opreturn(bytes.fromhex(hx))
            except ValueError:
                continue
            if dec["action"] == "0x13":
                out.append((nm, u["confirmed_height"], dec, (u.get("prev_input") or {}).get("sighash_bytes")))
    return out


def part1() -> bool:
    print("== Part 1: published vectors require ADMIT where the literal prose order says ORIGIN_STATUS_INCOMPLETE ==")
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    ok = True
    for cid in ("d12-h1-unknown-preimage-0x13-ignored-on-ward-admit", "d11-0x13-awaiting-activation-forbids-second-0x13"):
        c = cases[cid]
        ch = c["inputs"]["chain"]
        regs = set()
        for r in list((ch.get("names") or {}).values()) + [x for lst in (ch.get("name_registrations") or {}).values() for x in lst]:
            regs.add((r["registration"]["txid"], r["registration"]["vout"]))
        unknown = []
        for nm, h, dec, sh in frames_0x13(ch):
            b2 = (dec["b2_reg_txid"], dec["b2_reg_vout"])
            if b2 not in regs:
                unknown.append({
                    "on": nm, "h_13": h, "sighash": sh, "delay": dec["delay_blocks"],
                    "b2_reg_lineage_in_chainview": False,
                    "b2_txid_in_txs": dec["b2_reg_txid"] in (ch.get("txs") or {}),
                    "b2_txid_in_absent_txids": dec["b2_reg_txid"] in (ch.get("absent_txids") or []),
                })
        got = bss.execute_security_case(c)
        print(cid)
        for u in unknown:
            print("   owner-authored 0x13 with unprovable b2_reg:", u)
        print("   published expectation:", c["expected_verdict"], c["expected_refusal"], "| reference:", got)
        ok = ok and bool(unknown) and all(not u["b2_txid_in_txs"] and not u["b2_txid_in_absent_txids"] for u in unknown)
        ok = ok and c["expected_verdict"].startswith("ADMIT") and got[0] == c["expected_verdict"]
    return ok


def run(inputs: dict[str, Any]) -> tuple[str, str | None]:
    inp = copy.deepcopy(rm._strip_private(inputs))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


def scenario(evidence: str) -> dict[str, Any]:
    # autonomous dual_party_delayed origin; thief with hot P_1 writes an owner-authored 0x13 (delay 144) @749500 naming T_x;
    # institutions then run a fully valid 0x0c recovery @749600 (matures @749744); tip 749800.
    fx = bd11._build_autonomous_origin_rebind_fixture("c05", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    t_x = h32("b2-reg-txid-known-only-unconfirmed")
    frame = sl.encode_opreturn(0x13, h32("cand"), b2_reg_txid_hex=t_x, b2_reg_vout=0, delay_blocks=144).hex()
    u13 = fx["chain"]["names"]["id/alice-v1"]["updates"][-1]
    u13["opreturn_hex"] = frame
    fx["chain"]["txs"][fx["_t_rebind_txid"]]["opreturn_hex"] = frame
    fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    if evidence == "absent":
        fx["chain"]["absent_txids"] = [t_x]
    elif evidence == "mempool":
        b2_pol = fx["_b2_pol"]
        fx["chain"]["txs"][t_x] = {
            "in_mempool": True,
            "inputs": [rm.make_policy_input(h32("funding"), 0, b2_pol)],
            "outputs": {"0": {"script_pubkey_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(spk(b2_pol)), name=b"id/never-confirms", rand=b"\x05" * 20, value=b"{}").hex()}},
        }
    pol2 = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-05:rescue"))}
    reg2 = {"txid": h32("rescue-reg"), "vout": 0}
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg2, pol2, {"link": {"origin": fx["_oid"]}}, first_height=749590, update_height=749595)
    b2 = {
        "binding_mode": "recovery", "genesis": GEN, "name": "id/alice-rescue", "network": "main",
        "next_recovery_policy": fx["_rec_pol"], "next_recovery_vout": 0, "origin_id": fx["_oid"],
        "owner_policy": pol2, "registration": reg2, "seq": 2, "supersedes_binding_id": fx["_b1_id"],
        "type": "seallink-name-binding/1",
    }
    t = h32("trec")
    fx["chain"]["txs"][fx["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = t
    fx["chain"]["txs"][t] = {
        "confirmed_height": 749600, "inputs": [rm.make_policy_input(fx["_rec_seal_tx"], 0, fx["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
        "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
    }
    fx["chain"]["block_times"][str(749744)] = 1795214900
    fx["origin_bundle"]["recovery_bindings"] = [b2]
    return {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"], "expect_active_name": "id/alice-rescue"}


def part2() -> bool:
    print()
    print("== Part 2: same chain, three node-local views of b2_reg_txid; a valid 0x0c recovery follows the 0x13 ==")
    r_abs = run(scenario("absent"))
    r_mem = run(scenario("mempool"))
    r_none = run(scenario("none"))
    print("node answers RPC -5 (txid in absent_txids)                  ->", r_abs, "(0x13 inert, recovery promoted)")
    print("node holds the tx UNCONFIRMED in its mempool (in txs)       ->", r_mem)
    print("node holds it only in a stale block (adapter emits nothing) ->", r_none)

    # adapter half: what ColdNamecoinObserver._get_raw_tx reports for those three node answers
    tip = 300
    blocks = {h: h32(f"blk-{h}") for h in range(tip + 1)}
    stale_bh = h32("stale-block-at-250")
    t_absent, t_mem, t_stale = h32("t-absent"), h32("t-mempool"), h32("t-stale")
    raw = {
        t_mem: {"txid": t_mem, "vin": [], "vout": []},
        t_stale: {"txid": t_stale, "blockhash": stale_bh, "confirmations": 0, "vin": [], "vout": []},
    }

    def rpc(method: str, *a: Any) -> Any:
        if method == "getrawtransaction":
            if a[0] in raw:
                return raw[a[0]]
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
        if method == "getblockheader":
            if a[0] == stale_bh:
                return {"hash": stale_bh, "height": 250, "confirmations": -1}
            h = next(k for k, v in blocks.items() if v == a[0])
            return {"hash": a[0], "height": h, "confirmations": tip - h + 1}
        if method == "getblockhash":
            return blocks[a[0]]
        raise RuntimeError("unexpected RPC " + method)

    obs = nca.ColdNamecoinObserver(rpc, [], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    absent: set[str] = set()
    got_absent = obs._get_raw_tx(t_absent, allow_mempool=True, mempool_set={t_mem}, absent_txids_out=absent)
    got_mem = obs._get_raw_tx(t_mem, allow_mempool=True, mempool_set={t_mem}, absent_txids_out=absent)
    got_stale = obs._get_raw_tx(t_stale, allow_mempool=True, mempool_set={t_mem}, absent_txids_out=absent)
    print("adapter _get_raw_tx: RPC -5 ->", got_absent, "| absent_txids =", [x[:8] for x in sorted(absent)], "(only the -5 txid)")
    print("adapter _get_raw_tx: mempool tx -> returned unconfirmed:", isinstance(got_mem, dict) and "blockhash" not in got_mem)
    print("adapter _get_raw_tx: tx known only from a non-active block ->", got_stale, "and NOT in absent_txids:", t_stale not in absent)
    inc = ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    return (
        r_abs == ("ADMIT_AUTONOMOUS", None) and r_mem == inc and r_none == inc
        and got_absent is None and absent == {t_absent} and isinstance(got_mem, dict) and got_stale is None
    )


def main() -> int:
    ok1 = part1()
    ok2 = part2()
    print()
    if ok1 and ok2:
        print("CONFIRMED: (1) vectors/reference evaluate 0x13 preconditions before b2_reg existence, contradicting the 'First, check ...' order of SPEC-04 §6.1; (2) a b2_reg_txid known only unconfirmed/stale is neither absent nor inert -> ORIGIN_STATUS_INCOMPLETE that also blocks a valid 0x0c recovery, while a node answering RPC -5 admits")
        return 0
    print("NOT REPRODUCED: part1=%s part2=%s" % (ok1, ok2))
    return 1


if __name__ == "__main__":
    sys.exit(main())
