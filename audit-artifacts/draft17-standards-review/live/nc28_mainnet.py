#!/usr/bin/env python3
"""Live, read-only consensus-parity checks of the SealLink draft.17 reference against a synced Namecoin Core nc28.0 mainnet node.

Oracle: the node itself (every block it serves passed nc28.0 consensus) plus independent re-implementations in this
file (transaction / AuxPoW / name-script parsers, Merkle branches, compact targets, GetMedianTimePast, GetBlockProof).
The reference (`tools/seallink_ref.py`, `tools/seallink_verifier.py`) is only ever the object under test.

Only read-only JSON-RPC methods are called (READ_ONLY); authentication uses the node's cookie file; no wallet, no
broadcast, nothing is written to the node. The output is a point-in-time observation (tip height/hash recorded), not a
deterministic snapshot.

    python3 nc28_mainnet.py --repo <checkout> --datadir ~/.namecoin --out live-mainnet.json [--only a,b] [--seed 17]

Probes
  node             chain/IBD/txindex/prune state of the oracle node
  genesis_fixture  SPEC-02 genesis pin and fixtures/namecoin-mainnet-headers.json vs the live chain
  header_sweep     sl.verify_namecoin_auxpow / verify_namecoin_header_pow on real headers (full last epoch, era
                   boundaries, seeded random sample) + independent CAuxPow::check + negative controls
  mtp_parity       Core `mediantime` vs independent GetMedianTimePast; time(h) > MTP(h-1) on every contiguous header
  retarget_parity  sl.compute_namecoin_next_bits + namecoin_retarget_ancestor_height vs nBits at EVERY mainnet
                   retarget boundary (control: Bitcoin-style ancestor H-2016)
  chainwork_parity verifier work formula vs Core chainwork deltas over the contiguous range
  name_expiry      Core name_scan `expired` vs the reference predicate eval_h >= h_update + D at the boundary
  segwit_proofs    sl.verify_segwit_name_update_proof on recent real P2WPKH OP_NAME_UPDATE transactions
  tier2_e2e        multi-page Tier-2 SPV proofs for real names, FIRSTUPDATE -> tip, chained through the verifier's
                   own next_header_checkpoint / next_cursor, plus negative controls
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import http.client
import json
import random
import re
import struct
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
READ_ONLY = {
    "getblockchaininfo", "getnetworkinfo", "getindexinfo", "getblockcount", "getbestblockhash", "getblockhash",
    "getblockheader", "getblock", "getrawtransaction", "name_scan", "name_history", "name_show",
}
D_MAIN = 36000
INTERVAL = 2016
AUXPOW_START = 19200
POW_LIMIT = (1 << 224) - 1
TIMESPAN = 14 * 24 * 3600
PAGE_BUDGET = 1_000_000  # bytes of JCS per Tier-2 page, below SL-WIRE-001 / registry max_bytes 1048576
FOREIGN_PK = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"  # valid point (G), not the owner


# ------------------------------------------------------------------------------------------------ RPC (read-only)
class Rpc:
    def __init__(self, datadir: Path, port: int = 8336) -> None:
        cookie = (datadir / ".cookie").read_text().strip()
        self.auth = "Basic " + base64.b64encode(cookie.encode()).decode()
        self.port = port
        self.calls = 0

    def batch(self, calls: list[tuple[str, list]], chunk: int = 1000) -> list[Any]:
        out: list[Any] = []
        for i in range(0, len(calls), chunk):
            part = calls[i:i + chunk]
            for m, _ in part:
                if m not in READ_ONLY:
                    raise PermissionError(f"refusing non-read-only RPC {m}")
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=900)
            body = json.dumps([{"jsonrpc": "1.0", "id": j, "method": m, "params": p} for j, (m, p) in enumerate(part)])
            c.request("POST", "/", body, {"Authorization": self.auth, "Content-Type": "application/json"})
            resp = json.loads(c.getresponse().read())
            c.close()
            resp.sort(key=lambda x: x["id"])
            for x in resp:
                if x.get("error"):
                    raise RuntimeError(f"RPC error {x['error']}")
                out.append(x["result"])
            self.calls += len(part)
        return out

    def one(self, m: str, *p: Any) -> Any:
        return self.batch([(m, list(p))])[0]


class Chain:
    """Caching accessor over the oracle node."""

    def __init__(self, rpc: Rpc) -> None:
        self.rpc = rpc
        self.hash: dict[int, str] = {}
        self.raw: dict[int, bytes] = {}
        self.verbose: dict[int, dict] = {}

    def hashes(self, hs) -> None:
        need = sorted({h for h in hs if h not in self.hash})
        for h, x in zip(need, self.rpc.batch([("getblockhash", [h]) for h in need], chunk=2000)):
            self.hash[h] = x

    def raws(self, hs) -> None:
        self.hashes(hs)
        need = sorted({h for h in hs if h not in self.raw})
        for h, x in zip(need, self.rpc.batch([("getblockheader", [self.hash[h], False]) for h in need], chunk=1000)):
            self.raw[h] = bytes.fromhex(x)

    def verboses(self, hs) -> None:
        self.hashes(hs)
        need = sorted({h for h in hs if h not in self.verbose})
        for h, x in zip(need, self.rpc.batch([("getblockheader", [self.hash[h], True]) for h in need], chunk=1000)):
            self.verbose[h] = x

    def time(self, h: int) -> int:
        if h in self.raw:
            return struct.unpack_from("<I", self.raw[h], 68)[0]
        self.verboses([h])
        return int(self.verbose[h]["time"])


# ------------------------------------------------------------------------------------------------ independent primitives
def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact_to_target(bits: int) -> int:
    exp, mant = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("negative compact")
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


def target_to_compact(t: int) -> int:
    """arith_uint256::GetCompact."""
    size = (t.bit_length() + 7) // 8
    comp = t << (8 * (3 - size)) if size <= 3 else t >> (8 * (size - 3))
    if comp & 0x00800000:
        comp >>= 8
        size += 1
    return comp | (size << 24)


def block_proof(bits: int) -> int:
    return (1 << 256) // (compact_to_target(bits) + 1)


def mtp(times: list[int]) -> int:
    w = sorted(times[-11:])
    return w[len(w) // 2]


def core_next_bits(last_bits: int, first_time: int, last_time: int) -> int:
    """nc28.0 CalculateNextWorkRequired (mainnet)."""
    span = min(max(last_time - first_time, TIMESPAN // 4), TIMESPAN * 4)
    return target_to_compact(min(POW_LIMIT, compact_to_target(last_bits) * span // TIMESPAN))


def core_first_height(H: int) -> int:
    """nc28.0 GetNextWorkRequired: nBlocksBack = interval, but interval-1 before AuxPoW start or for the first retarget."""
    last = H - 1
    back = INTERVAL if (last >= AUXPOW_START and H > INTERVAL) else INTERVAL - 1
    return last - back


def varint(b: bytes, o: int) -> tuple[int, int]:
    x = b[o]
    if x < 0xFD:
        return x, o + 1
    n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[x]
    return int.from_bytes(b[o + 1:o + 1 + n], "little"), o + 1 + n


def parse_tx(b: bytes, o: int = 0) -> dict[str, Any]:
    start = o
    ver = struct.unpack_from("<I", b, o)[0]
    o += 4
    segwit = b[o] == 0 and b[o + 1] != 0
    if segwit:
        o += 2
    io_start = o
    nin, o = varint(b, o)
    vin = []
    for _ in range(nin):
        prev = b[o:o + 32][::-1].hex()
        pvout = struct.unpack_from("<I", b, o + 32)[0]
        sl_, o = varint(b, o + 36)
        script = b[o:o + sl_]
        o += sl_
        seq = struct.unpack_from("<I", b, o)[0]
        o += 4
        vin.append({"prev_txid": prev, "prev_vout": pvout, "script_sig": script, "sequence": seq, "witness": []})
    nout, o = varint(b, o)
    vout = []
    for _ in range(nout):
        val = struct.unpack_from("<q", b, o)[0]
        sl_, o = varint(b, o + 8)
        vout.append({"value": val, "spk": b[o:o + sl_]})
        o += sl_
    io_end = o
    if segwit:
        for v in vin:
            n, o = varint(b, o)
            for _ in range(n):
                ln, o = varint(b, o)
                v["witness"].append(b[o:o + ln])
                o += ln
    lock = b[o:o + 4]
    o += 4
    stripped = b[start:start + 4] + b[io_start:io_end] + lock
    return {"version": ver, "vin": vin, "vout": vout, "segwit": segwit, "end": o,
            "txid": dsha(stripped)[::-1].hex(), "wtxid": dsha(b[start:o])[::-1].hex(), "raw": b[start:o]}


def script_ops(s: bytes) -> list[tuple[int, bytes | None, int]]:
    """(opcode, push data or None, end offset) for each script element."""
    out, i = [], 0
    while i < len(s):
        op = s[i]
        i += 1
        if 1 <= op <= 75:
            out.append((op, s[i:i + op], i + op))
            i += op
        elif op in (0x4C, 0x4D, 0x4E):
            n = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            ln = int.from_bytes(s[i:i + n], "little")
            i += n
            out.append((op, s[i:i + ln], i + ln))
            i += ln
        elif op == 0:
            out.append((op, b"", i))
        else:
            out.append((op, None, i))
    return out


def parse_name_script(spk: bytes) -> dict[str, Any] | None:
    """Namecoin name prefix: OP_1 <h> OP_2DROP | OP_2 <name> <rand> <value> OP_2DROP OP_2DROP | OP_3 <name> <value> OP_2DROP OP_DROP."""
    if not spk or spk[0] not in (0x51, 0x52, 0x53):
        return None
    n_args, tail = {0x51: (1, [0x6D]), 0x52: (3, [0x6D, 0x6D]), 0x53: (2, [0x6D, 0x75])}[spk[0]]
    ops = script_ops(spk)
    args, tl = ops[1:1 + n_args], ops[1 + n_args:1 + n_args + len(tail)]
    if len(args) != n_args or any(d is None for _, d, _ in args) or [o for o, _, _ in tl] != tail:
        return None
    op = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}[spk[0]]
    name = args[0][1] if op != "NAME_NEW" else None
    value = args[-1][1] if op != "NAME_NEW" else None
    return {"op": op, "name": name.decode("latin-1") if name is not None else None,
            "value": value.decode("utf-8", "replace") if value is not None else None, "address_spk": spk[tl[-1][2]:].hex()}


def merkle_branch(leaves_le: list[bytes], idx: int) -> tuple[list[str], bytes]:
    level, i, branch = list(leaves_le), idx, []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        branch.append(level[i ^ 1][::-1].hex())
        level = [dsha(level[k] + level[k + 1]) for k in range(0, len(level), 2)]
        i >>= 1
    return branch, level[0]


def fold(leaf_le: bytes, branch_be: list[str], idx: int) -> bytes:
    cur = leaf_le
    for h in branch_be:
        sib = bytes.fromhex(h)[::-1]
        cur = dsha(sib + cur) if idx & 1 else dsha(cur + sib)
        idx >>= 1
    return cur


def expected_index(nonce: int, chain_id: int, h: int) -> int:
    r = (nonce * 1103515245 + 12345) & 0xFFFFFFFF
    r = (r + chain_id) & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFF
    return r % (1 << h)


def parse_auxpow(raw: bytes) -> dict[str, Any]:
    """nc28.0 CAuxPow serialisation after the 80-byte header: coinbase tx, hashBlock, vMerkleBranch, nIndex,
    vChainMerkleBranch, nChainIndex, parentBlock."""
    o = 80
    cb = parse_tx(raw, o)
    o = cb["end"]
    o += 32  # hashBlock (unused by consensus)
    n, o = varint(raw, o)
    mb = [raw[o + 32 * k:o + 32 * (k + 1)] for k in range(n)]
    o += 32 * n
    n_index = struct.unpack_from("<i", raw, o)[0]
    o += 4
    n, o = varint(raw, o)
    cmb = [raw[o + 32 * k:o + 32 * (k + 1)] for k in range(n)]
    o += 32 * n
    chain_index = struct.unpack_from("<i", raw, o)[0]
    o += 4
    parent = raw[o:o + 80]
    o += 80
    if o != len(raw):
        raise ValueError(f"trailing bytes after auxpow: {len(raw) - o}")
    return {"coinbase": cb, "merkle_branch": mb, "n_index": n_index, "chain_branch": cmb,
            "chain_index": chain_index, "parent": parent}


def auxpow_dict(hdr80: bytes, ap: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the PROFILE-artifact-v1 AuxPowProof from the raw serialisation and run nc28.0 CAuxPow::check
    independently (returns the dict and the independent check report)."""
    chain_be = [h[::-1].hex() for h in ap["chain_branch"]]
    cb_be = [h[::-1].hex() for h in ap["merkle_branch"]]
    root = fold(dsha(hdr80), chain_be, ap["chain_index"])[::-1]  # big-endian as embedded in the coinbase
    ss = ap["coinbase"]["vin"][0]["script_sig"] if ap["coinbase"]["vin"] else b""
    pc = ss.find(root)
    size, nonce = struct.unpack_from("<II", ss, pc + 32) if pc >= 0 and len(ss) >= pc + 40 else (None, None)
    magic = b"\xfa\xbe\x6d\x6d"
    head = ss.find(magic)
    bits = struct.unpack_from("<I", hdr80, 72)[0]
    pver = struct.unpack_from("<I", ap["parent"], 0)[0]
    chk = {
        "n_index_zero": ap["n_index"] == 0,
        "parent_not_auxpow": not (pver & 0x100),
        "parent_chain_id_not_ours": (pver >> 16) != 1,
        "chain_branch_le_30": len(chain_be) <= 30,
        "coinbase_in_parent": fold(bytes.fromhex(ap["coinbase"]["txid"])[::-1], cb_be, 0) == ap["parent"][36:68],
        "coinbase_has_input": bool(ap["coinbase"]["vin"]),
        "root_in_coinbase": pc >= 0,
        "mm_header_rule": (head == -1 and 0 <= pc <= 20) or (head >= 0 and head + 4 == pc and ss.find(magic, head + 1) == -1),
        "size_matches": size == (1 << len(chain_be)),
        "index_matches": nonce is not None and ap["chain_index"] == expected_index(nonce, 1, len(chain_be)),
        "parent_pow": int.from_bytes(dsha(ap["parent"]), "little") <= compact_to_target(bits),
    }
    d = {"chain_branch": chain_be, "chain_merkle_nonce": nonce if nonce is not None else 0,
         "chain_merkle_size": 1 << len(chain_be), "coinbase_branch": cb_be,
         "parent_coinbase_hex": ap["coinbase"]["raw"].hex(), "parent_header_hex": ap["parent"].hex()}
    return d, {"all": all(chk.values()), **chk}


def header_entry(chain: Chain, h: int) -> dict[str, Any]:
    raw = chain.raw[h]
    hdr = raw[:80]
    ent: dict[str, Any] = {"header_hex": hdr.hex(), "height": h}
    if struct.unpack_from("<I", hdr, 0)[0] & 0x100:
        ent["auxpow"], _ = auxpow_dict(hdr, parse_auxpow(raw))
    return ent


# ------------------------------------------------------------------------------------------------ harness
class Ctx:
    def __init__(self, repo: Path, datadir: Path, seed: int) -> None:
        sys.path.insert(0, str(repo / "tools"))
        import seallink_ref as sl  # noqa: E402
        import seallink_verifier as sv  # noqa: E402

        self.sl, self.sv, self.repo = sl, sv, repo
        self.rpc = Rpc(datadir)
        self.chain = Chain(self.rpc)
        self.rng = random.Random(seed)
        info = self.rpc.one("getblockchaininfo")
        self.tip = int(info["blocks"])
        self.tip_hash = info["bestblockhash"]
        self.now = int(time.time())

    def verifier(self):
        return self.sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN,
                                     enabled_modules=["core", "artifact-notarization"],
                                     enforce_schemas=True, require_jsonschema=True)

    def contiguous(self) -> tuple[int, int]:
        last_b = (self.tip // INTERVAL) * INTERVAL
        return core_first_height(last_b) - 11, self.tip


def p_node(c: Ctx) -> dict:
    bi = c.rpc.one("getblockchaininfo")
    ni = c.rpc.one("getnetworkinfo")
    return {
        "chain": bi["chain"], "blocks": bi["blocks"], "headers": bi["headers"], "bestblockhash": bi["bestblockhash"],
        "initialblockdownload": bi["initialblockdownload"], "pruned": bi["pruned"],
        "verificationprogress": bi["verificationprogress"], "chainwork": bi["chainwork"],
        "txindex": c.rpc.one("getindexinfo").get("txindex"),
        "subversion": ni["subversion"], "version": ni["version"],
        "observed_at_unix": c.now,
        "tip_age_seconds": c.now - int(c.rpc.one("getblockheader", bi["bestblockhash"])["time"]),
    }


def p_genesis_fixture(c: Ctx) -> dict:
    spec02 = (c.repo / "spec/SPEC-02-ledger-and-names.md").read_text()
    pinned = re.search(r"`main`: genesis `([0-9a-f]{64})`", spec02).group(1)
    fx = json.loads((HERE.parent / "fixtures/namecoin-mainnet-headers.json").read_text())
    hs = [int(e["h"]) for e in fx["headers"]]
    c.chain.raws(hs)
    c.chain.verboses(hs)
    mism = []
    for e in fx["headers"]:
        h = int(e["h"])
        v = c.chain.verbose[h]
        live = {"hex": c.chain.raw[h][:80].hex(), "hash": c.chain.hash[h], "time": v["time"], "bits": v["bits"],
                "mediantime": v["mediantime"], "chainwork": v["chainwork"]}
        for k, lv in live.items():
            if k in e and e[k] != lv:
                mism.append({"h": h, "field": k, "fixture": e[k], "live": lv})
    return {"getblockhash_0": c.chain.hash[0], "spec02_pin": pinned, "genesis_matches_pin": c.chain.hash[0] == pinned == GENESIS_MAIN,
            "fixture_heights": hs, "fixture_fields_compared": ["hex", "hash", "time", "bits", "mediantime", "chainwork"],
            "mismatches": mism}


def _sweep_heights(c: Ctx) -> tuple[list[int], list[int], list[int]]:
    if getattr(c, "_sweep", None):
        return c._sweep
    lo, hi = c.contiguous()
    contiguous = list(range(lo, hi + 1))
    boundaries = [1, 2015, 2016, 2017, 19199, 19200, 19201, 249999, 250000, 250001, 474999, 475000, 475001]
    rnd = sorted(c.rng.sample(range(1, lo), 300))
    c._sweep = (contiguous, boundaries, rnd)
    return c._sweep


def p_header_sweep(c: Ctx) -> dict:
    sl = c.sl
    contiguous, boundaries, rnd = _sweep_heights(c)
    hs = sorted(set(contiguous + boundaries + rnd))
    c.chain.raws(hs)
    stats = {"headers": 0, "auxpow": 0, "legacy": 0, "ref_true": 0, "indep_true": 0, "ref_false": [], "indep_false": [],
             "max_chain_branch": 0, "max_coinbase_branch": 0, "json_bytes": []}
    parent_ids: dict[str, int] = {}
    first_aux = None
    for h in hs:
        raw = c.chain.raw[h]
        hdr = raw[:80]
        is_aux = bool(struct.unpack_from("<I", hdr, 0)[0] & 0x100)
        stats["headers"] += 1
        if is_aux:
            first_aux = h if first_aux is None else min(first_aux, h)
            stats["auxpow"] += 1
            ap = parse_auxpow(raw)
            d, chk = auxpow_dict(hdr, ap)
            ok_ref = sl.verify_namecoin_auxpow(hdr.hex(), d, network="main", height=h)
            ok_ind = chk["all"]
            stats["max_chain_branch"] = max(stats["max_chain_branch"], len(d["chain_branch"]))
            stats["max_coinbase_branch"] = max(stats["max_coinbase_branch"], len(d["coinbase_branch"]))
            pid = f"{struct.unpack_from('<I', ap['parent'], 0)[0] >> 16:#06x}"
            parent_ids[pid] = parent_ids.get(pid, 0) + 1
            stats["json_bytes"].append(len(json.dumps({"auxpow": d, "header_hex": hdr.hex(), "height": h}, separators=(",", ":"))))
        else:
            stats["legacy"] += 1
            ok_ref = sl.verify_namecoin_header_pow(hdr.hex(), network="main", height=h)
            ok_ind = int.from_bytes(dsha(hdr), "little") <= compact_to_target(struct.unpack_from("<I", hdr, 72)[0])
        if ok_ref:
            stats["ref_true"] += 1
        else:
            stats["ref_false"].append(h)
        if ok_ind:
            stats["indep_true"] += 1
        else:
            stats["indep_false"].append(h)
    jb = stats.pop("json_bytes")
    # parser cross-check against Core's own decoded auxpow (getblock verbosity 1) on a sample
    is_aux = lambda h: bool(struct.unpack_from("<I", c.chain.raw[h], 0)[0] & 0x100)  # noqa: E731
    stats["non_auxpow_after_19200"] = sum(1 for h in hs if h >= AUXPOW_START and not is_aux(h))
    sample = [h for h in rnd if h >= AUXPOW_START and is_aux(h)][:25] + [h for h in contiguous if is_aux(h)][-5:]
    blocks = c.rpc.batch([("getblock", [c.chain.hash[h], 1]) for h in sample], chunk=50)
    xmis = []
    for h, b in zip(sample, blocks):
        ap = parse_auxpow(c.chain.raw[h])
        a = b["auxpow"]
        mine = {"tx": ap["coinbase"]["txid"], "mb": [x[::-1].hex() for x in ap["merkle_branch"]],
                "cmb": [x[::-1].hex() for x in ap["chain_branch"]], "ci": ap["chain_index"], "ph": dsha(ap["parent"])[::-1].hex()}
        core = {"tx": a["tx"]["txid"], "mb": a["merklebranch"], "cmb": a["chainmerklebranch"], "ci": a["chainindex"], "ph": a["parentblock"]["hash"]}
        if mine != core:
            xmis.append(h)
    # negative controls on five real AuxPoW headers
    neg = []
    for h in [h for h in contiguous if is_aux(h)][-5:]:
        raw = c.chain.raw[h]
        hdr = raw[:80]
        d, _ = auxpow_dict(hdr, parse_auxpow(raw))

        def mut(fn):
            dd = copy.deepcopy(d)
            fn(dd)
            return sl.verify_namecoin_auxpow(hdr.hex(), dd, network="main", height=h)

        ph = bytearray(bytes.fromhex(d["parent_header_hex"]))
        ph[79] ^= 1
        neg.append({
            "height": h,
            "genuine": sl.verify_namecoin_auxpow(hdr.hex(), d, network="main", height=h),
            "parent_nonce_bitflip": mut(lambda x: x.__setitem__("parent_header_hex", bytes(ph).hex())),
            "chain_merkle_nonce_plus1": mut(lambda x: x.__setitem__("chain_merkle_nonce", (x["chain_merkle_nonce"] + 1) & 0xFFFFFFFF)),
            "coinbase_branch_0_flip": mut(lambda x: x["coinbase_branch"].__setitem__(0, ("0" if x["coinbase_branch"][0][0] != "0" else "1") + x["coinbase_branch"][0][1:])),
            "at_height_19199": sl.verify_namecoin_auxpow(hdr.hex(), d, network="main", height=AUXPOW_START - 1),
            "header_time_plus1": sl.verify_namecoin_auxpow((hdr[:68] + struct.pack("<I", struct.unpack_from("<I", hdr, 68)[0] + 1) + hdr[72:]).hex(), d, network="main", height=h),
        })
    return {
        "ranges": {"contiguous": [contiguous[0], contiguous[-1]], "era_boundaries": boundaries, "random_sample": len(rnd)},
        **stats, "first_auxpow_height_in_sample": first_aux, "parent_version_high_words": {"distinct": len(parent_ids), "equal_0x0001_namecoin_chain_id": parent_ids.get("0x0001", 0)},
        "auxpow_header_json_bytes": {"mean": round(sum(jb) / len(jb)), "max": max(jb), "headers_per_1MiB_page_at_mean": 1048576 // round(sum(jb) / len(jb))},
        "parser_vs_core_getblock_auxpow": {"compared": len(sample), "mismatches": xmis},
        "negative_controls": neg,
        "all_genuine_accepted_by_reference": not stats["ref_false"],
        "all_negative_controls_rejected": all(not v for n in neg for k, v in n.items() if k not in ("height", "genuine")) and all(n["genuine"] for n in neg),
    }


def p_mtp_parity(c: Ctx) -> dict:
    contiguous, boundaries, rnd = _sweep_heights(c)
    sample = sorted(set(list(range(0, 13)) + boundaries + rnd + contiguous[11:]))
    need = sorted({k for h in sample for k in range(max(0, h - 10), h + 1)})
    c.chain.verboses(need)
    bad = [h for h in sample if mtp([c.chain.verbose[k]["time"] for k in range(max(0, h - 10), h + 1)]) != c.chain.verbose[h]["mediantime"]]
    rule_viol = [h for h in contiguous[12:] if not c.chain.verbose[h]["time"] > c.chain.verbose[h - 1]["mediantime"]]
    short = [h for h in range(0, 10) if mtp([c.chain.verbose[k]["time"] for k in range(0, h + 1)]) == c.chain.verbose[h]["mediantime"]]
    return {"heights_compared": len(sample), "mismatches": bad, "short_window_heights_exact": short,
            "contiguous_time_gt_parent_mtp_violations": rule_viol, "contiguous_checked": len(contiguous) - 12}


def p_retarget_parity(c: Ctx) -> dict:
    sl = c.sl
    bs = list(range(INTERVAL, c.tip + 1, INTERVAL))
    anc_ref = {B: sl.namecoin_retarget_ancestor_height(B, network="main") for B in bs}
    need = sorted({x for B in bs for x in (B, B - 1, anc_ref[B], B - INTERVAL, core_first_height(B))})
    c.chain.verboses(need)
    v = c.chain.verbose
    ref_bad, ind_bad, anc_diff, ctl_bad = [], [], [], 0
    for B in bs:
        actual = int(v[B]["bits"], 16)
        last_bits, last_t = int(v[B - 1]["bits"], 16), int(v[B - 1]["time"])
        if anc_ref[B] != core_first_height(B):
            anc_diff.append(B)
        if sl.compute_namecoin_next_bits(last_bits, int(v[anc_ref[B]]["time"]), last_t, network="main") != actual:
            ref_bad.append(B)
        if core_next_bits(last_bits, int(v[core_first_height(B)]["time"]), last_t) != actual:
            ind_bad.append(B)
        if core_next_bits(last_bits, int(v[B - INTERVAL]["time"]), last_t) != actual:
            ctl_bad += 1
    pre_aux = [B for B in bs if B - 1 < AUXPOW_START]
    return {"boundaries": len(bs), "first": bs[0], "last": bs[-1], "reference_mismatches": ref_bad,
            "independent_mismatches": ind_bad, "ancestor_rule_differs_from_independent": anc_diff,
            "pre_auxpow_boundaries_nBlocksBack_2015": pre_aux,
            "control_bitcoin_style_ancestor_H_minus_2016_mismatches": ctl_bad}


def p_chainwork_parity(c: Ctx) -> dict:
    sl = c.sl
    contiguous, _, _ = _sweep_heights(c)
    c.chain.verboses(contiguous)
    v = c.chain.verbose
    bad_ref, bad_ind = [], []
    tot = 0
    for h in contiguous[1:]:
        bits = int(v[h]["bits"], 16)
        delta = int(v[h]["chainwork"], 16) - int(v[h - 1]["chainwork"], 16)
        w_ref = (1 << 256) // (sl.bits_to_target(bits) + 1)  # formula used at seallink_verifier.py:9353
        tot += w_ref
        if w_ref != delta:
            bad_ref.append(h)
        if block_proof(bits) != delta:
            bad_ind.append(h)
    span = int(v[contiguous[-1]]["chainwork"], 16) - int(v[contiguous[0]]["chainwork"], 16)
    return {"heights": len(contiguous) - 1, "reference_mismatches": bad_ref, "independent_mismatches": bad_ind,
            "cumulative_equal": tot == span}


def p_name_expiry(c: Ctx) -> dict:
    T = c.tip
    D = c.sv.DEFAULT_BINDING_PROFILES["main"].name_expiry_blocks
    rows = c.rpc.one("name_scan", "", 200000, {"minConf": D - 1500, "maxConf": D + 1500})
    out, bad = {}, []
    for n in rows:
        h = int(n["height"])
        core_exp = bool(n["expired"])
        ref_exp = T >= h + D  # seallink_verifier.py:2616 `eval_h >= target_h + D` / :9519
        key = T - h - D
        out.setdefault(key, {"n": 0, "core_expired": set(), "ref_expired": set()})
        out[key]["n"] += 1
        out[key]["core_expired"].add(core_exp)
        out[key]["ref_expired"].add(ref_exp)
        if core_exp != ref_exp or int(n["expires_in"]) != h + D - T:
            bad.append(n.get("name"))
    tbl = {str(k): {"names": v["n"], "core_expired": sorted(v["core_expired"]), "reference_expired": sorted(v["ref_expired"])}
           for k, v in sorted(out.items()) if -3 <= k <= 3}
    near = sorted(out, key=abs)[:6]
    return {"tip": T, "D": D, "window_conf": [D - 1500, D + 1500], "names_compared": len(rows),
            "expired_true": sum(1 for n in rows if n["expired"]), "mismatches": bad, "by_tip_minus_h_minus_D": tbl,
            "closest_offsets_present": sorted(near)}


def _spv_proof(c: Ctx, txid: str, block_cache: dict) -> dict[str, Any]:
    rt = c.rpc.one("getrawtransaction", txid, True)
    bh = rt["blockhash"]
    if bh not in block_cache:
        block_cache[bh] = c.rpc.one("getblock", bh, 2)
    b = block_cache[bh]
    txs = b["tx"]
    idx = next(i for i, t in enumerate(txs) if t["txid"] == txid)
    txids_le = [bytes.fromhex(t["txid"])[::-1] for t in txs]
    wtx_le = [b"\x00" * 32] + [bytes.fromhex(t["hash"])[::-1] for t in txs[1:]]
    t_br, t_root = merkle_branch(txids_le, idx)
    cb_br, _ = merkle_branch(txids_le, 0)
    w_br, _ = merkle_branch(wtx_le, idx)
    wcb_br, _ = merkle_branch(wtx_le, 0)
    hdr = bytes.fromhex(c.rpc.one("getblockheader", bh, False))[:80]
    assert t_root == hdr[36:68], "independent merkle root mismatch"
    tx = parse_tx(bytes.fromhex(rt["hex"]))
    assert tx["txid"] == txid
    prev_hex = None
    for vin in tx["vin"]:
        cand = bytes.fromhex(c.rpc.one("getrawtransaction", vin["prev_txid"], False))
        pt = parse_tx(cand)
        if vin["prev_vout"] < len(pt["vout"]) and parse_name_script(pt["vout"][vin["prev_vout"]]["spk"]):
            prev_hex = cand.hex()
            break
    return {"block_hash": bh, "block_header_hex": hdr.hex(), "block_height": int(b["height"]),
            "coinbase_merkle_branch": cb_br, "coinbase_tx_hex": txs[0]["hex"], "prevout_tx_hex": prev_hex,
            "tx_hex": rt["hex"], "tx_index": idx, "txid_branch": t_br, "wtxid_branch": w_br,
            "wtxid_coinbase_branch": wcb_br}


def _name_out(tx: dict) -> tuple[int, dict]:
    for i, o in enumerate(tx["vout"]):
        p = parse_name_script(o["spk"])
        if p and p["op"] != "NAME_NEW":
            return i, p
    raise ValueError("no name output")


def _revealed_key(c: Ctx, txid: str, vout: int, spender_txid: str | None) -> dict | None:
    if spender_txid is None:
        return None
    sp = parse_tx(bytes.fromhex(c.rpc.one("getrawtransaction", spender_txid, False)))
    for vin in sp["vin"]:
        if vin["prev_txid"] == txid and vin["prev_vout"] == vout and len(vin["witness"]) == 2 and len(vin["witness"][1]) == 33:
            return {"kind": "key", "pk": vin["witness"][1].hex()}
    return None


def p_segwit_proofs(c: Ctx) -> dict:
    sl = c.sl
    res, cache, tried = [], {}, 0
    for h in range(c.tip - 2, c.tip - 400, -1):
        if len(res) >= 40:
            break
        b = c.rpc.one("getblock", c.rpc.one("getblockhash", h), 2)
        cache[b["hash"]] = b
        for t in b["tx"][1:]:
            if len(res) >= 40:
                break
            tx = parse_tx(bytes.fromhex(t["hex"]))
            try:
                vo, p = _name_out(tx)
            except ValueError:
                continue
            if p["op"] != "NAME_UPDATE" or tx["version"] != 0x7100:
                continue
            nin = None
            for vin in tx["vin"]:
                pt = parse_tx(bytes.fromhex(c.rpc.one("getrawtransaction", vin["prev_txid"], False)))
                if vin["prev_vout"] < len(pt["vout"]) and parse_name_script(pt["vout"][vin["prev_vout"]]["spk"]):
                    nin = (vin, pt["vout"][vin["prev_vout"]]["spk"])
                    break
            if nin is None or len(nin[0]["witness"]) != 2 or len(nin[0]["witness"][1]) != 33:
                continue
            pol = {"kind": "key", "pk": nin[0]["witness"][1].hex()}
            tried += 1
            proof = _spv_proof(c, tx["txid"], cache)
            ok, det = sl.verify_segwit_name_update_proof(proof, pol, p["name"])
            bad = copy.deepcopy(proof)
            bad["txid_branch"][0] = ("0" if bad["txid_branch"][0][0] != "0" else "1") + bad["txid_branch"][0][1:]
            ok_bad, _ = sl.verify_segwit_name_update_proof(bad, pol, p["name"])
            wrong_pol, _ = sl.verify_segwit_name_update_proof(proof, {"kind": "key", "pk": FOREIGN_PK}, p["name"])
            res.append({"txid": tx["txid"], "height": h, "name": p["name"], "ok": ok,
                        "op": det.get("parsed_update", {}).get("op") if isinstance(det, dict) else det,
                        "owner_authored": det.get("owner_authored") if isinstance(det, dict) else None,
                        "tampered_txid_branch_rejected": not ok_bad, "wrong_policy_rejected": not wrong_pol})
    return {"proofs": len(res), "all_ok": all(r["ok"] for r in res),
            "all_tamper_rejected": all(r["tampered_txid_branch_rejected"] and r["wrong_policy_rejected"] for r in res),
            "owner_authored_true": sum(1 for r in res if r["owner_authored"]), "results": res}


# ------------------------------------------------------------------------------------------------ Tier-2 end-to-end
def _jcs_len(obj: Any) -> int:
    return len(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())


def _history(c: Ctx, name: str) -> list[dict]:
    h = c.rpc.one("name_history", name)
    start = max(j for j in range(len(h)) if j == 0 or h[j]["height"] - h[j - 1]["height"] >= D_MAIN)
    return h[start:]


def _build_pages(c: Ctx, name: str) -> dict[str, Any]:
    hist = _history(c, name)
    h0 = int(hist[0]["height"])
    upd_heights = [int(e["height"]) for e in hist]
    cache: dict = {}
    proofs = [_spv_proof(c, e["txid"], cache) for e in hist]
    txs = [parse_tx(bytes.fromhex(p["tx_hex"])) for p in proofs]
    outs = [_name_out(t) for t in txs]
    ops = [o[1]["op"] for o in outs]
    # owner policy of each name output, revealed by the witness of the next update that spends it
    pols = [_revealed_key(c, e["txid"], outs[i][0], hist[i + 1]["txid"] if i + 1 < len(hist) else None) for i, e in enumerate(hist)]
    last_known = pols[-1] is not None or (len(hist) >= 2 and outs[-1][1]["address_spk"] == outs[-2][1]["address_spk"] and pols[-2] is not None)
    if pols[-1] is None and last_known:
        pols[-1] = pols[-2]
    end_h = c.tip if last_known else upd_heights[-1]
    hs = list(range(h0, end_h + 1))
    c.chain.raws(hs + list(range(max(0, h0 - 10), h0)))
    reg = {"txid": hist[0]["txid"], "vout": outs[0][0]}
    # first retarget boundary after h0 uses nTime(nHeightFirst) of that boundary (profile §3, line 56)
    b_next = (h0 // INTERVAL + 1) * INTERVAL
    anc = c.sl.namecoin_retarget_ancestor_height(b_next, network="main")
    c.chain.raws([anc, b_next - INTERVAL])
    tc = {"block_hash": c.chain.hash[h0], "epoch_start_time": c.chain.time(anc), "height": h0,
          "nbits_hex": f"{struct.unpack_from('<I', c.chain.raw[h0], 72)[0]:08x}",
          "recent_11_times": [c.chain.time(k) for k in range(max(0, h0 - 10), h0 + 1)]}
    base = {"genesis": GENESIS_MAIN, "limit": 64, "name": name, "network": "main", "registration": reg,
            "type": "seallink-tier2-name-history/1"}
    pages: list[dict] = []
    i, ui = 0, 0
    entries: list[dict] = []
    while True:
        start = hs[i]
        page = dict(base, headers=[], updates=[], has_more=True)
        size = _jcs_len(page) + 4000
        while i < len(hs):
            e = header_entry(c.chain, hs[i])
            add = _jcs_len(e) + 1
            u_add = []
            while ui + len(u_add) < len(proofs) and proofs[ui + len(u_add)]["block_height"] == hs[i]:
                u_add.append(proofs[ui + len(u_add)])
            add += sum(_jcs_len(u) + 1 for u in u_add)
            if page["headers"] and size + add > PAGE_BUDGET:
                break
            page["headers"].append(e)
            page["updates"].extend(u_add)
            ui += len(u_add)
            size += add
            i += 1
        last = i >= len(hs)
        page["has_more"] = not last
        pages.append(page)
        entries.append({"first": start, "last": page["headers"][-1]["height"], "updates": len(page["updates"])})
        if last:
            break
        i -= 1  # next page starts at this page's last header (checkpoint overlap)
    return {"name": name, "history_heights": upd_heights, "ops": ops, "pages": pages, "page_spans": entries,
            "trusted_checkpoint": tc, "expected_owner_policy": pols[0], "policies": pols,
            "final_policy_known": last_known, "end_height": end_h, "first_boundary": b_next,
            "naive_epoch_start_time": c.chain.time(b_next - INTERVAL)}


def _decorate(pages: list[dict], k: int, cursor: dict | None, upd_hist: list[dict], pols: list[dict | None]) -> dict:
    """Fill cursor / next_cursor fields of page k from the (independently derived) update lineage."""
    p = copy.deepcopy(pages[k])
    if cursor is not None:
        p.update({"cursor_txid": cursor["txid"], "cursor_vout": cursor["vout"], "cursor_height": cursor["height"]})
    if p["has_more"]:
        done = [u for pg in pages[:k + 1] for u in pg["updates"]]
        j = len(done) - 1
        p["next_cursor"] = {"height": upd_hist[j]["height"], "owner_policy": pols[j], "txid": upd_hist[j]["txid"], "vout": upd_hist[j]["vout"]}
    return p


def _ckpt_at(c: Ctx, h: int) -> dict[str, Any]:
    b_next = (h // INTERVAL + 1) * INTERVAL
    anc = c.sl.namecoin_retarget_ancestor_height(b_next, network="main")
    c.chain.raws(list(range(max(0, h - 10), h + 1)) + [anc])
    return {"block_hash": c.chain.hash[h], "epoch_start_time": c.chain.time(anc), "height": h,
            "nbits_hex": f"{struct.unpack_from('<I', c.chain.raw[h], 72)[0]:08x}",
            "recent_11_times": [c.chain.time(k) for k in range(max(0, h - 10), h + 1)]}


def _bridge(c: Ctx, v, b: dict, back: int, upd_hist: list[dict]) -> dict[str, Any]:
    """PROFILE-artifact-v1:57 forbids header-only pages while expected_cursor == null (page 1). With a trusted checkpoint
    `back` blocks before FIRSTUPDATE, header-only pages are the only way to reach the registration within 1 MiB pages."""
    h0 = b["trusted_checkpoint"]["height"]
    start = h0 - back
    hs = list(range(start, h0 + 1))
    c.chain.raws(hs)
    tc = _ckpt_at(c, start)
    base = {"genesis": GENESIS_MAIN, "limit": 64, "name": b["name"], "network": "main",
            "registration": {"txid": upd_hist[0]["txid"], "vout": upd_hist[0]["vout"]}, "type": "seallink-tier2-name-history/1"}
    verdicts, i, pages = [], 0, 0
    while True:
        page = dict(base, headers=[], updates=[], has_more=True)
        size = _jcs_len(page) + 200
        while i < len(hs):
            e = header_entry(c.chain, hs[i])
            if page["headers"] and size + _jcs_len(e) + 1 > PAGE_BUDGET:
                break
            page["headers"].append(e)
            size += _jcs_len(e) + 1
            i += 1
        # shape of the published ADMIT vector d14-b08-tier2-bridging-next-header-checkpoint-admit: has_more + no cursor
        # + next_header_checkpoint (computed here independently from the headers, profile line 56 carry rule)
        page["next_header_checkpoint"] = _ckpt_at(c, page["headers"][-1]["height"])
        r = v.verify_tier2_name_history_page(page, b["expected_owner_policy"], trusted_checkpoint=tc, current_time=c.now)
        pages += 1
        verdicts.append(f"{r.verdict}:{r.refusal_code}" if r.verdict != "ADMIT" else "ADMIT")
        if r.verdict != "ADMIT":
            break
        tc = r.details["next_header_checkpoint"]
        if i >= len(hs):
            break
        i -= 1
    carried_eq = tc == b["trusted_checkpoint"]
    p1 = _decorate(b["pages"], 0, None, upd_hist, b["policies"])
    r1 = v.verify_tier2_name_history_page(p1, b["expected_owner_policy"], trusted_checkpoint=tc, current_time=c.now)
    return {"checkpoint_height": start, "firstupdate_height": h0, "header_only_pages_with_null_cursor": pages,
            "header_only_verdicts": sorted(set(verdicts)), "prose_PROFILE_artifact_v1_57_expects": "REFUSE:TICKET_PROOF_INVALID",
            "admit_final_owner_policy_is_unverified_expected_policy": r.verdict == "ADMIT" and r.details.get("final_owner_policy") == b["expected_owner_policy"] and not r.details.get("verified_updates"),
            "carried_checkpoint_equals_independent_h0_checkpoint": carried_eq,
            "firstupdate_page_after_bridge": f"{r1.verdict}:{r1.refusal_code}" if r1.verdict != "ADMIT" else "ADMIT",
            "max_prose_compliant_distance_blocks_approx": len(b["pages"][0]["headers"]) - 1}


def p_tier2_e2e(c: Ctx, names: tuple[str, ...] = ("d/jk1", "u/jonaldomo"), bridge_back: int = 1000) -> dict:
    sv_v = c.verifier()
    out: dict[str, Any] = {}
    for name in names:
        t0 = time.time()
        b = _build_pages(c, name)
        pages = b["pages"]
        upd_hist = []
        for pg in pages:
            for u in pg["updates"]:
                tx = parse_tx(bytes.fromhex(u["tx_hex"]))
                vo, _ = _name_out(tx)
                upd_hist.append({"height": u["block_height"], "txid": tx["txid"], "vout": vo})
        tc, cursor, verdicts, res = copy.deepcopy(b["trusted_checkpoint"]), None, [], None
        sizes, all_vu = [], []
        for k in range(len(pages)):
            pg = _decorate(pages, k, cursor, upd_hist, b["policies"])
            sizes.append(_jcs_len(pg))
            res = sv_v.verify_tier2_name_history_page(pg, b["expected_owner_policy"], trusted_checkpoint=tc,
                                                      expected_cursor=cursor, current_time=c.now)
            verdicts.append(res.verdict if res.verdict == "ADMIT" else f"{res.verdict}:{res.refusal_code}@page{k}")
            if res.verdict != "ADMIT":
                break
            all_vu.extend(res.details.get("verified_updates", []))
            tc = res.details["next_header_checkpoint"]
            cursor = res.details.get("next_cursor")
        ok = all(v == "ADMIT" for v in verdicts) and len(verdicts) == len(pages)
        d = res.details if ok else {}
        # negative controls on the first page that crosses a retarget boundary
        ctl: dict[str, Any] = {}
        kb = next((k for k, pg in enumerate(pages) if any(h["height"] % INTERVAL == 0 and h["height"] > pg["headers"][0]["height"] for h in pg["headers"])), None)
        if ok and kb is not None:
            tc_k, cur_k = copy.deepcopy(b["trusted_checkpoint"]), None
            for k in range(kb):
                r = sv_v.verify_tier2_name_history_page(_decorate(pages, k, cur_k, upd_hist, b["policies"]), b["expected_owner_policy"],
                                                        trusted_checkpoint=tc_k, expected_cursor=cur_k, current_time=c.now)
                tc_k, cur_k = r.details["next_header_checkpoint"], r.details.get("next_cursor")
            pg = _decorate(pages, kb, cur_k, upd_hist, b["policies"])
            good = sv_v.verify_tier2_name_history_page(pg, b["expected_owner_policy"], trusted_checkpoint=tc_k, expected_cursor=cur_k, current_time=c.now)
            B = next(h["height"] for h in pg["headers"] if h["height"] % INTERVAL == 0 and h["height"] > pg["headers"][0]["height"])
            naive = dict(tc_k, epoch_start_time=c.chain.time(B - INTERVAL))
            r_naive = sv_v.verify_tier2_name_history_page(pg, b["expected_owner_policy"], trusted_checkpoint=naive, expected_cursor=cur_k, current_time=c.now)
            bad = copy.deepcopy(pg)
            mid = len(bad["headers"]) // 2
            ph = bytearray(bytes.fromhex(bad["headers"][mid]["auxpow"]["parent_header_hex"]))
            ph[79] ^= 1
            bad["headers"][mid]["auxpow"]["parent_header_hex"] = bytes(ph).hex()
            r_bad = sv_v.verify_tier2_name_history_page(bad, b["expected_owner_policy"], trusted_checkpoint=tc_k, expected_cursor=cur_k, current_time=c.now)
            gap = copy.deepcopy(pg)
            gap["headers"].pop(mid)
            r_gap = sv_v.verify_tier2_name_history_page(gap, b["expected_owner_policy"], trusted_checkpoint=tc_k, expected_cursor=cur_k, current_time=c.now)
            ctl = {"boundary_page": kb, "boundary_heights": [h["height"] for h in pg["headers"] if h["height"] % INTERVAL == 0],
                   "carried_epoch_start_time_equals_nTime_B_minus_2017": tc_k["epoch_start_time"] == c.chain.time(B - INTERVAL - 1),
                   "genuine": good.verdict, "epoch_start_naive_H_minus_2016": f"{r_naive.verdict}:{r_naive.refusal_code}",
                   "auxpow_parent_bitflip": f"{r_bad.verdict}:{r_bad.refusal_code}", "header_gap": f"{r_gap.verdict}:{r_gap.refusal_code}"}
        if ok:
            p1 = _decorate(pages, 0, None, upd_hist, b["policies"])
            r_wrong = sv_v.verify_tier2_name_history_page(p1, {"kind": "key", "pk": FOREIGN_PK}, trusted_checkpoint=b["trusted_checkpoint"], current_time=c.now)
            r_late = sv_v.verify_tier2_name_history_page(p1, b["expected_owner_policy"], trusted_checkpoint=dict(b["trusted_checkpoint"], recent_11_times=b["trusted_checkpoint"]["recent_11_times"][1:]), current_time=c.now)
            ctl.update({"wrong_expected_owner_policy": f"{r_wrong.verdict}:{r_wrong.refusal_code}",
                        "recent_11_times_len_10": f"{r_late.verdict}:{r_late.refusal_code}"})
        if ok and bridge_back:
            ctl["pre_registration_bridging"] = _bridge(c, sv_v, b, bridge_back, upd_hist)
        out[name] = {
            "history_heights": b["history_heights"], "ops": b["ops"], "pages": len(pages),
            "headers": sum(len(p["headers"]) for p in pages) - (len(pages) - 1),
            "header_range": [pages[0]["headers"][0]["height"], pages[-1]["headers"][-1]["height"]],
            "page_jcs_bytes_max": max(sizes) if sizes else None, "updates_per_page": [s["updates"] for s in b["page_spans"] if s["updates"]],
            "final_policy_known": b["final_policy_known"], "verdicts_summary": sorted(set(verdicts)), "all_pages_admit": ok,
            "verified_tip_height": d.get("verified_tip_height"), "final_owner_policy": d.get("final_owner_policy"),
            "page_jcs_bytes_total": sum(sizes),
            "verified_updates": [{k: u[k] for k in ("block_height", "op", "owner_authored", "owner_rotated", "txid")} for u in all_vu],
            "controls": ctl, "seconds": round(time.time() - t0, 1),
        }
    return out


PROBES = {
    "node": p_node, "genesis_fixture": p_genesis_fixture, "header_sweep": p_header_sweep, "mtp_parity": p_mtp_parity,
    "retarget_parity": p_retarget_parity, "chainwork_parity": p_chainwork_parity, "name_expiry": p_name_expiry,
    "segwit_proofs": p_segwit_proofs, "tier2_e2e": p_tier2_e2e,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--datadir", type=Path, default=Path.home() / ".namecoin")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only")
    ap.add_argument("--seed", type=int, default=17)
    a = ap.parse_args()
    c = Ctx(a.repo.resolve(), a.datadir, a.seed)
    out: dict[str, Any] = {"tip_height": c.tip, "tip_hash": c.tip_hash, "observed_at_unix": c.now, "seed": a.seed}
    for n in (a.only.split(",") if a.only else PROBES):
        t0 = time.time()
        try:
            out[n] = PROBES[n](c)
        except Exception as exc:  # report, do not hide
            import traceback
            out[n] = {"error": repr(exc), "trace": traceback.format_exc()[-3000:]}
        print(f"{n}: {round(time.time() - t0, 1)} s", file=sys.stderr, flush=True)
    out["rpc_calls"] = c.rpc.calls
    a.out.write_text(json.dumps(out, indent=2, sort_keys=True, default=str) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
