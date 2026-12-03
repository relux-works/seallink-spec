#!/usr/bin/env python3
"""
LEDGER-04 — A non-UTF-8 name VALUE (2 bytes, consensus-valid, relay-standard, `name_update ... valueEncoding=hex`)
is treated by the reference as an unparseable name SCRIPT: the cold adapter truncates the whole registration
lineage, which bricks the name permanently AND retroactively — even when the value sits on a non-owner-authored
ownership transfer written by the departing (previous) owner.

PROSE
  * spec/SPEC-02-ledger-and-names.md:125-131  name grammar: `OP_NAME_UPDATE <name> <value> OP_2DROP OP_DROP <spk>`
    with minimal pushes; no charset is required of `<value>` (521..1023-byte values "pass script parsing and
    refuse value validation with NAME_VALUE_INVALID").
  * spec/SPEC-02-ledger-and-names.md:145      "Values and SLNK frames — including invalid JSON ... — carried on ANY
    non-owner-authored update (... ownership transfers new_spk != prev_spk ...) are completely inert for the
    incoming/current owner and MUST NEVER permanently brick the name".
  * spec/SPEC-03-identity-and-custody.md:44   owner-authored updates "MUST pass the exact Namecoin prefix grammar and
    520-byte JCS rules, failing closed CHAIN_SCRIPT_UNSUPPORTED / NAME_VALUE_INVALID on corruption" (a value
    problem is a forward-only NAME_VALUE_INVALID, cf. tools/seallink_verifier.py:3034-3035, 3052-3055).
REFERENCE
  * tools/seallink_ref.py:2486,2489-2490   parse_name_output: `val.decode("utf-8")` -> UnicodeDecodeError ->
    ValueError("CHAIN_SCRIPT_UNSUPPORTED")  (script-level failure for a value-level defect)
  * tools/nc_rpc_adapter.py:1418-1424,1428-1437  unparseable entry -> `lin_truncated[-1] = True`, entry dropped
  * tools/seallink_verifier.py:2963-2965   `history_truncated` -> NAME_HISTORY_UNAVAILABLE before at_height is
    even looked at (published vector d11-bnd-resolve-name-truncated-at-height-lt-feh-unavailable mandates that)
  * tools/seallink_ref.py:4046-4049        Tier-2: same parse failure -> TICKET_PROOF_INVALID for the page

SCENARIO (reference cold adapter driven by a mock read-only RPC; then Tier-2 SPV page)
  self-funded registration by P1 at h=125, clean update h=150, then at h=280 an update whose value is b"\\xff\\xfe":
    (a) written by P1 as a self-update, followed by a clean P1 update at h=290;
    (b) written by departing P1 inside the P1->P2 transfer, followed by a clean SIGHASH_ALL self-update of P2.
  Control rows use the JSON-invalid but UTF-8 value b"hello" (handled exactly as prose says).
"""
from __future__ import annotations

import argparse
import hashlib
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

import build_draft11_suite as bd11  # noqa: E402
import build_draft13_suite as bd13  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def h32(s: str) -> str:
    return hashlib.sha256(("ledger-poc:" + s).encode()).hexdigest()


class MockNode:
    """Tiny deterministic read-only Namecoin RPC mock (only the calls ColdNamecoinObserver issues)."""

    def __init__(self, tip: int) -> None:
        self.tip = tip
        self.bh = {h: h32(f"blk-{h}") for h in range(tip + 1)}
        self.h_of = {v: k for k, v in self.bh.items()}
        self.txs: dict[str, dict] = {}
        self.h_tx: dict[str, int] = {}
        self.spent: dict[tuple[str, int], str] = {}
        self.names: dict[str, list[tuple[str, int]]] = {}

    def add(self, txid, vin, vout, height, version=0x7100):
        self.txs[txid] = {"txid": txid, "version": version, "vin": vin, "vout": [dict(o, n=i) for i, o in enumerate(vout)]}
        self.h_tx[txid] = height
        for i in vin:
            self.spent[(i["txid"], i["vout"])] = txid

    def _hdr(self, bh):
        h = self.h_of[bh]
        t = 1795200000 + 600 * h
        return {"hash": bh, "height": h, "time": t, "mediantime": t - 3000, "confirmations": self.tip - h + 1}

    def _tx(self, txid):
        t = dict(self.txs[txid])
        t["blockhash"] = self.bh[self.h_tx[txid]]
        t["confirmations"] = self.tip - self.h_tx[txid] + 1
        return t

    def rpc(self, m, *a):
        if m == "getblockchaininfo":
            bh = self.bh[self.tip]
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": bh, "initialblockdownload": False, "mediantime": self._hdr(bh)["mediantime"]}
        if m == "getblockhash":
            if a[0] not in self.bh:
                raise RuntimeError("error code: -8: Block height out of range")
            return self.bh[a[0]]
        if m == "getblockheader":
            return self._hdr(a[0])
        if m == "getblock":
            h = self.h_of[a[0]]
            return {"hash": a[0], "height": h, "tx": [self._tx(t) for t, th in self.h_tx.items() if th == h]}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip}}
        if m == "getrawmempool":
            return []
        if m == "getrawtransaction":
            if a[0] not in self.txs:
                raise RuntimeError("error code: -5: No such mempool or blockchain transaction.")
            return self._tx(a[0])
        if m == "gettxout":
            if a[0] not in self.txs or (a[0], a[1]) in self.spent or a[1] >= len(self.txs[a[0]]["vout"]):
                return None
            return {"confirmations": self.tip - self.h_tx[a[0]] + 1, "scriptPubKey": {"hex": self.txs[a[0]]["vout"][a[1]]["scriptPubKey"]["hex"]}}
        if m == "gettxspendingprevout":
            return [{"txid": q["txid"], "vout": q["vout"]} for q in a[0]]
        if m == "name_history":
            if a[0] not in self.names:
                raise RuntimeError("error code: -4: name not found")
            return [{"name": a[0], "txid": t, "vout": v, "height": self.h_tx[t]} for t, v in self.names[a[0]]]
        raise RuntimeError(f"unexpected mock RPC {m}")

    def peer(self, m, *a):
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": self.bh[self.tip], "initialblockdownload": False}
        if m == "getblockhash":
            return self.bh[a[0]]
        raise RuntimeError(f"unexpected mock peer RPC {m}")


def _der(tag: str) -> str:
    def part(x: str) -> str:
        b = bytearray(hashlib.sha256((tag + x).encode()).digest())
        b[0] = (b[0] & 0x7F) | 0x01
        return bytes(b).hex()
    return "30440220" + part("r") + "0220" + part("s") + "01"


KP = {k: sl.deterministic_privkey("ledger-poc:nu8-" + k) for k in ("p1", "p2")}
PK1, PK2 = sl.compressed_pubkey(KP["p1"]), sl.compressed_pubkey(KP["p2"])
POL1, POL2 = {"kind": "key", "pk": PK1}, {"kind": "key", "pk": PK2}
SPK1, SPK2 = sl.compile_script_policy(POL1)[0], sl.compile_script_policy(POL2)[0]
NAME = b"id/bin"
RAND = b"\x07" * 20


def tier1(mid_value: bytes, transfer: bool):
    n = MockNode(300)
    fund, new, fu, u1, u2, u3 = (h32(x) for x in ("fund", "new", "fu", "u1", "u2", "u3"))
    vin = lambda prev, tag, pk: {"txid": prev, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der(tag), pk], "sequence": 0xFFFFFFFF}  # noqa: E731
    nout = lambda op, spk, **kw: {"scriptPubKey": {"hex": sl.encode_name_output(op, spk, **kw).hex()}, "value": 0.01}  # noqa: E731
    n.add(fund, [], [{"scriptPubKey": {"hex": SPK1.hex()}, "value": 1.0}], 100, version=2)
    n.add(new, [vin(fund, "new", PK1)], [nout("NAME_NEW", SPK1, hash20=sl.hash160(RAND + NAME))], 110)
    n.add(fu, [vin(new, "fu", PK1)], [nout("NAME_FIRSTUPDATE", SPK1, name=NAME, rand=RAND, value=b"{}")], 125)
    n.add(u1, [vin(fu, "u1", PK1)], [nout("NAME_UPDATE", SPK1, name=NAME, value=b"{}")], 150)
    if transfer:
        n.add(u2, [vin(u1, "u2", PK1)], [nout("NAME_UPDATE", SPK2, name=NAME, value=mid_value)], 280)   # departing P1 chooses the value
        n.add(u3, [vin(u2, "u3", PK2)], [nout("NAME_UPDATE", SPK2, name=NAME, value=b"{}")], 290)       # clean self-update by P2
    else:
        n.add(u2, [vin(u1, "u2", PK1)], [nout("NAME_UPDATE", SPK1, name=NAME, value=mid_value)], 280)
        n.add(u3, [vin(u2, "u3", PK1)], [nout("NAME_UPDATE", SPK1, name=NAME, value=b"{}")], 290)
    n.names[NAME.decode()] = [(fu, 0), (u1, 0), (u2, 0), (u3, 0)]
    reg = {"txid": fu, "vout": 0}
    obs = nca.ColdNamecoinObserver(n.rpc, [("peer-a", n.peer)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv = obs.build_chain_view(extra_names=[NAME.decode()], extra_policies=[POL1, POL2])
    ch = sv.ChainView(cv)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=h32("blk-0"))
    assert v.check_chain_observation(ch) is None
    lin = cv["names"][NAME.decode()]
    _, e_live = v.resolve_name(NAME.decode(), ch, expected_owner_policy=(POL2 if transfer else POL1), expected_registration=reg)
    _, e_hist = v.resolve_name(NAME.decode(), ch, expected_owner_policy=POL1, expected_registration=reg, at_height=151)   # 129 blocks BEFORE the odd value
    return len(lin["updates"]), lin.get("history_truncated"), lin.get("first_error_height"), e_live or "ADMIT", e_hist or "ADMIT"


class _RawValue(str):
    """str whose .encode() yields raw bytes, so the repo's own SPV proof builder can embed a binary name value."""
    raw = b""

    def encode(self, *a, **k):  # type: ignore[override]
        return self.raw


def tier2(mid_value: bytes):
    name = "id/t2-bin"
    val = _RawValue("x")
    val.raw = mid_value
    o1, o2 = KP["p1"], KP["p2"]
    pr_tr, hdr_tr = bd11._build_synthetic_spv_proof("lp-bin-x", POL1, [o1], name, val, block_height=750010, block_time=1795220000, new_owner_pol=POL2)
    pr_u2, hdr_u2 = bd11._build_synthetic_spv_proof("lp-bin-p2", POL2, [o2], name, "{}", block_height=750011, block_time=1795220600,
                                                   prev_raw_override=bytes.fromhex(pr_tr["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr_tr))
    prev_txid = sl.parse_raw_tx(bytes.fromhex(pr_tr["prevout_tx_hex"]))["txid"]
    reg = {"txid": prev_txid, "vout": 0}
    cursor = {"height": 750009, "name": name, "owner_policy": POL1, "registration": reg, "registration_height": 750009, "txid": prev_txid, "vout": 0}
    page = bd13._mk_t2_page(name, [pr_tr, pr_u2], registration=reg,
                            headers=[{"header_hex": hdr_tr.hex(), "height": 750010}, {"header_hex": hdr_u2.hex(), "height": 750011}],
                            cursor_height=750009, cursor_txid=prev_txid, cursor_vout=0, cursor_owner_policy=POL1, has_more=False)
    page["final_owner_policy"] = POL2
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=bd13.GENESIS_MAIN, enabled_modules=["core", "artifact-notarization"])
    r = v.verify_tier2_name_history_page(page, POL2, expected_cursor=cursor)
    return r.verdict, r.refusal_code


def main() -> int:
    script = sl.encode_name_output("NAME_UPDATE", SPK2, name=NAME, value=b"\xff\xfe")
    try:
        sl.parse_name_output(script)
        perr = None
    except ValueError as e:
        perr = str(e)
    print(f"name script {script.hex()}\n  = OP_NAME_UPDATE <id/bin> <ff fe> OP_2DROP OP_DROP <P2WPKH>  (exact SPEC-02 §3.2 grammar, minimal pushes)")
    print(f"  seallink_ref.parse_name_output -> {perr}")

    rows = {}
    for label, val, transfer in (
        ("self-update  value b'hello' (invalid JSON, control)", b"hello", False),
        ("self-update  value ff fe (non-UTF-8)", b"\xff\xfe", False),
        ("TRANSFER     value b'hello' (invalid JSON, control)", b"hello", True),
        ("TRANSFER     value ff fe (non-UTF-8)", b"\xff\xfe", True),
    ):
        rows[label] = tier1(val, transfer)
        n_u, trunc, feh, live, hist = rows[label]
        print(f"  Tier-1 cold adapter | {label:52s} updates kept={n_u}/4 history_truncated={trunc} first_error_height={feh} | live={live} | historical at_height=151={hist}")
    t2_ctrl, t2_bin = tier2(b"hello"), tier2(b"\xff\xfe")
    print(f"  Tier-2 SPV page     | TRANSFER value b'hello' -> {t2_ctrl} ; TRANSFER value ff fe -> {t2_bin}")

    ok = (
        perr == "CHAIN_SCRIPT_UNSUPPORTED"
        and rows["self-update  value b'hello' (invalid JSON, control)"][3:] == ("NAME_VALUE_INVALID", "ADMIT")          # forward-only, as prose says
        and rows["self-update  value ff fe (non-UTF-8)"][1] is True
        and rows["self-update  value ff fe (non-UTF-8)"][3:] == ("NAME_HISTORY_UNAVAILABLE", "NAME_HISTORY_UNAVAILABLE")  # retroactive
        and rows["TRANSFER     value b'hello' (invalid JSON, control)"][3:] == ("ADMIT", "ADMIT")                        # inert, as prose says
        and rows["TRANSFER     value ff fe (non-UTF-8)"][3:] == ("NAME_HISTORY_UNAVAILABLE", "NAME_HISTORY_UNAVAILABLE")  # previous owner bricks the name
        and t2_ctrl == ("ADMIT", None) and t2_bin == ("REFUSE", "TICKET_PROOF_INVALID")
    )
    if ok:
        print("CONFIRMED: a 2-byte non-UTF-8 name value written by the departing owner in the transfer tx permanently and retroactively bricks the incoming owner's name in the reference (Tier-1 NAME_HISTORY_UNAVAILABLE live+historical, Tier-2 TICKET_PROOF_INVALID), although SPEC-02 §3.3(3) says values on non-owner-authored updates are inert and MUST NEVER brick the name")
        return 0
    print("NOT REPRODUCED: behaviour differs from the claim (see rows above)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
