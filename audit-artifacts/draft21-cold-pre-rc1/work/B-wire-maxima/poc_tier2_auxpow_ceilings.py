#!/usr/bin/env python3
"""PoC (slice B, tasks 3+4): Namecoin consensus ceilings vs SealLink Tier-2 transport caps.

Normative anchors (SealLink):
  profiles/PROFILE-artifact-v1.md:50  "All Tier-2 byte ceilings (4 MiB page cap, 2,000,070-hex transaction bounds,
      coinbase_branch <= 1024) ... are profile transport bounds with mandatory Tier-1 full-node fallback ... any
      registration whose updates exceed Tier-2 byte limits ... MUST fall back to Tier-1"
  profiles/PROFILE-artifact-v1.md:54  headers[] / BlockHeaderProof caps; contiguous headers; PoW & CAuxPow::check on
      EVERY header
  profiles/PROFILE-artifact-v1.md:97  "len(chain_branch) <= 30 ... coinbase_branch carries no CAuxPow::check 32-step
      cap and uses the schema profile transport ceiling <= 1024"
  schemas/profile-artifact.schema.json AuxPowProof (coinbase_branch maxItems 1024, chain_branch maxItems 30,
      parent_coinbase_hex maxLength 2000070), SegWitNameUpdateProof (tx_hex/prevout_tx_hex/coinbase_tx_hex <= 2000070)
Namecoin Core nc28.0 (tag commit a08218ef2d44b81c53d25c399898e59271f4b642), embedded rules re-implemented here:
  src/auxpow.cpp:40-140   CAuxPow::check: vChainMerkleBranch.size() > 30 rejected; vMerkleBranch (coinbase branch)
                          has NO length check; CheckMerkleBranch(coinbaseTx->GetHash(), vMerkleBranch, 0) == parent root
  src/auxpow.cpp:168-185  CheckMerkleBranch: plain fold, no length limit
  src/auxpow.h:100        READWRITE(TX_WITH_WITNESS(obj.coinbaseTx), hashBlock, vMerkleBranch, nIndex) -> parent coinbase
                          always serialized WITH witness inside the header
  src/primitives/block.h:37-50,89-92  CBlockHeader serializes auxpow; CBlock = header (incl. auxpow) + vtx
  src/validation.cpp:4136 CheckBlock: GetSerializeSize(TX_NO_WITNESS(block)) * 4 > MAX_BLOCK_WEIGHT -> bad-blk-length
  src/validation.cpp:4391 GetBlockWeight(block) > MAX_BLOCK_WEIGHT -> bad-blk-weight
  src/consensus/consensus.h:15 MAX_BLOCK_WEIGHT = 4000000; src/policy/policy.h:27 MAX_STANDARD_TX_WEIGHT = 400000
  src/validation.cpp:1958-2012 CheckProofOfWork: parent !IsAuxpow, parent PoW <= nBits target, auxpow->check
  src/kernel/chainparams.cpp:659 regtest powLimit 7fff...; :147-150 mainnet nAuxpowChainId=1, fStrictChainId
  src/net_processing.cpp:122-132 MAX_HEADERS_SIZE 6 MiB "very large headers (due to auxpow)"

What the PoC does (offline, deterministic):
 1. Builds a Namecoin regtest merge-mined header whose AuxPoW has a 1,025-entry coinbase_branch (fake parent
    block), mines the parent header to regtest target, and verifies it with a line-by-line re-implementation of
    nc28.0 CheckProofOfWork + CAuxPow::check AND of SealLink PROFILE-artifact-v1 §3.1/§3.2.
 2. Serializes the full Namecoin block per nc28.0 and checks bad-blk-length / bad-blk-weight -> consensus-valid.
 3. Wraps the header in a schema-valid Tier2NameHistoryPage; 1,024 entries validate, 1,025 -> WIRE_MEMBER.
 4. Computes the consensus maximum coinbase_branch length and parent-coinbase / coinbase / tx sizes from the
    block-weight rule, their JSON footprint, and page-level fits.
RESULT: CONFIRMED iff a consensus-valid Namecoin header exists that no Tier2NameHistoryPage can carry.
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import schema_errors, size, hex64, write_json, result, OBJECT_TYPES, WORKDIR

PAGE_CAP = OBJECT_TYPES["seallink-tier2-name-history/1"]["max_bytes"]
MAX_BLOCK_WEIGHT = 4000000
MAX_STANDARD_TX_WEIGHT = 400000
REGTEST_POWLIMIT = int("7fff" + "f" * 60, 16)
CHAIN_ID = 1
MM_MAGIC = bytes.fromhex("fabe6d6d")


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def cs(n):  # CompactSize
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_tx(version, vin, vout, locktime, witness=None):
    """vin: list of (prev32, idx, scriptSig, seq); vout: list of (value, spk). witness: list per input of stack list."""
    body_in = cs(len(vin)) + b"".join(p + struct.pack("<I", i) + cs(len(s)) + s + struct.pack("<I", q) for p, i, s, q in vin)
    body_out = cs(len(vout)) + b"".join(struct.pack("<q", v) + cs(len(s)) + s for v, s in vout)
    stripped = struct.pack("<i", version) + body_in + body_out + struct.pack("<I", locktime)
    if witness is None:
        return stripped, stripped
    wit = b"".join(cs(len(st)) + b"".join(cs(len(x)) + x for x in st) for st in witness)
    full = struct.pack("<i", version) + b"\x00\x01" + body_in + body_out + wit + struct.pack("<I", locktime)
    return stripped, full


def compact_from_target(t):
    nb = (t.bit_length() + 7) // 8
    if nb <= 3:
        mant = t << (8 * (3 - nb))
    else:
        mant = t >> (8 * (nb - 3))
    if mant & 0x00800000:
        mant >>= 8
        nb += 1
    return (nb << 24) | mant


def target_from_compact(c):
    nb, mant = c >> 24, c & 0x007fffff
    return mant >> (8 * (3 - nb)) if nb <= 3 else mant << (8 * (nb - 3))


def header80(version, prev, merkle, t, bits, nonce):
    return struct.pack("<i", version) + prev + merkle + struct.pack("<III", t, bits, nonce)


def fold(leaf, branch, index):  # nc28.0 CAuxPow::CheckMerkleBranch (internal byte order)
    h = leaf
    for sib in branch:
        h = dsha(sib + h) if index & 1 else dsha(h + sib)
        index >>= 1
    return h


def expected_index(nonce, chain_id, h):  # nc28.0 auxpow.cpp:142-166
    mod = 1 << h
    r = nonce
    r = (r * 1103515245 + 12345) % mod
    r += chain_id
    r = (r * 1103515245 + 12345) % mod
    return r


def parse_tx_stripped(raw):
    """Minimal parser: returns (vin list with scriptSig, txid) supporting segwit marker; txid on stripped form."""
    p = 4
    segwit = raw[4:6] == b"\x00\x01"
    if segwit:
        p = 6

    def rcs(p):
        c = raw[p]
        if c < 0xfd:
            return c, p + 1
        if c == 0xfd:
            return struct.unpack("<H", raw[p + 1:p + 3])[0], p + 3
        if c == 0xfe:
            return struct.unpack("<I", raw[p + 1:p + 5])[0], p + 5
        return struct.unpack("<Q", raw[p + 1:p + 9])[0], p + 9
    nin, p = rcs(p)
    vin = []
    for _ in range(nin):
        prev, idx = raw[p:p + 32], raw[p + 32:p + 36]
        p += 36
        ls, p = rcs(p)
        ss = raw[p:p + ls]
        p += ls + 4
        vin.append((prev, idx, ss))
    nout, p = rcs(p)
    for _ in range(nout):
        p += 8
        ls, p = rcs(p)
        p += ls
    end_io = p
    if segwit:
        for _ in range(nin):
            n, p = rcs(p)
            for _ in range(n):
                l, p = rcs(p)
                p += l
    stripped = raw[:4] + (raw[6:end_io] if segwit else raw[4:end_io]) + raw[p:p + 4]
    return vin, dsha(stripped)


def nc28_check_auxpow(aux_header, parent_header, parent_cb_raw, cb_branch, chain_branch, chain_index, params_strict=True):
    """nc28.0 validation.cpp CheckProofOfWork (auxpow part) + auxpow.cpp CAuxPow::check, internal byte order."""
    pver = struct.unpack("<i", parent_header[:4])[0]
    if pver & 0x100:
        return False, "auxpow parent block has auxpow version"
    bits = struct.unpack("<I", aux_header[72:76])[0]
    if int.from_bytes(dsha(parent_header), "little") > target_from_compact(bits):
        return False, "AUX proof of work failed"
    if params_strict and (pver >> 16) == CHAIN_ID:
        return False, "Aux POW parent has our chain ID"
    if len(chain_branch) > 30:
        return False, "Aux POW chain merkle branch too long"
    root = fold(dsha(aux_header), chain_branch, chain_index)
    root_be = root[::-1]
    vin, txid = parse_tx_stripped(parent_cb_raw)
    if fold(txid, cb_branch, 0) != parent_header[36:68]:
        return False, "Aux POW merkle root incorrect"
    if not vin:
        return False, "Aux POW coinbase has no inputs"
    script = vin[0][2]
    pc_head = script.find(MM_MAGIC)
    pc = script.find(root_be)
    if pc < 0:
        return False, "missing chain merkle root"
    if pc_head >= 0:
        if script.find(MM_MAGIC, pc_head + 1) >= 0:
            return False, "Multiple merged mining headers"
        if pc_head + 4 != pc:
            return False, "MM header not just before root"
    elif pc > 20:
        return False, "root must start in first 20 bytes"
    pc += 32
    if len(script) - pc < 8:
        return False, "missing size and nonce"
    n_size, n_nonce = struct.unpack("<II", script[pc:pc + 8])
    if n_size != (1 << len(chain_branch)):
        return False, "merkle branch size mismatch"
    if chain_index != expected_index(n_nonce, CHAIN_ID, len(chain_branch)):
        return False, "wrong index"
    return True, "ok"


def seallink_check_auxpow(aux_header, ap):
    """SealLink PROFILE-artifact-v1 §3.1 AuxPoW bullet + §3.2 annex (display-order Hex64 siblings)."""
    ph = bytes.fromhex(ap["parent_header_hex"])
    pcb = bytes.fromhex(ap["parent_coinbase_hex"])
    if (struct.unpack("<i", ph[:4])[0] & 0x100) != 0:
        return False, "parent IsAuxpow"
    if (struct.unpack("<i", ph[:4])[0] >> 16) == 1:
        return False, "parent chain id"
    if len(ap["chain_branch"]) > 30:
        return False, "chain_branch > 30"
    bits = struct.unpack("<I", aux_header[72:76])[0]
    if int.from_bytes(dsha(ph), "little") > target_from_compact(bits):
        return False, "parent PoW"
    vin, txid = parse_tx_stripped(pcb)
    if not vin:
        return False, "parent_coinbase.vin.empty()"
    cur, idx = txid, 0
    for hbe in ap["coinbase_branch"]:
        sib = bytes.fromhex(hbe)[::-1]
        cur = dsha(cur + sib)
        idx >>= 1
    if cur != ph[36:68]:
        return False, "coinbase_branch root"
    msize = 1 << len(ap["chain_branch"])
    if msize != ap["chain_merkle_size"]:
        return False, "merkle_size"
    ei = expected_index(ap["chain_merkle_nonce"], 1, len(ap["chain_branch"]))
    cur, idx = dsha(aux_header), ei
    for hbe in ap["chain_branch"]:
        sib = bytes.fromhex(hbe)[::-1]
        cur = dsha(sib + cur) if idx & 1 else dsha(cur + sib)
        idx >>= 1
    aux_root_be = cur[::-1]
    ss = vin[0][2]
    pc = ss.find(aux_root_be)
    if pc < 0:
        return False, "aux root not found"
    mpos = ss.find(MM_MAGIC)
    if mpos >= 0:
        if ss.find(MM_MAGIC, mpos + 4) != -1 or mpos + 4 != pc:
            return False, "magic placement"
    elif pc > 20:
        return False, "pc > 20"
    if len(ss) < pc + 40:
        return False, "short ss"
    gs, gn = struct.unpack("<II", ss[pc + 32:pc + 40])
    if gs != ap["chain_merkle_size"] or gn != ap["chain_merkle_nonce"]:
        return False, "size/nonce"
    return True, "ok"


def build_block(n_branch, parent_cb_pad=0, name_tx=None, cb_pad=0, mine=True, height=1):
    """Namecoin regtest block: merge-mined header + AuxPoW(coinbase_branch n_branch, parent coinbase padded) + vtx."""
    bits = compact_from_target(REGTEST_POWLIMIT)
    # Namecoin coinbase (BIP34 height push), 1 output; optional padding in an OP_RETURN output
    cb_spk = b"\x51"
    outs = [(5000000000, cb_spk)]
    if cb_pad:
        outs.append((0, b"\x6a" + b"\x4e" + struct.pack("<I", cb_pad) + b"\x00" * cb_pad))
    cb_strip, cb_full = ser_tx(1, [(b"\x00" * 32, 0xffffffff, b"\x01" + bytes([height]), 0xffffffff)], outs, 0)
    vtx = [cb_full] + ([name_tx] if name_tx else [])
    txids = [dsha(cb_strip)] + ([dsha(name_tx)] if name_tx else [])
    # block merkle root
    layer = txids
    while len(layer) > 1:
        if len(layer) % 2:
            layer = layer + [layer[-1]]
        layer = [dsha(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    nversion = 4 | 0x100 | (CHAIN_ID << 16)
    aux_hdr = header80(nversion, dsha(b"prev"), layer[0], 1700000000, bits, 0)
    aux_hash = dsha(aux_hdr)
    nonce_mm = 7
    script = b"\x03\x01\x00\x00" + MM_MAGIC + aux_hash[::-1] + struct.pack("<II", 1, nonce_mm)
    if parent_cb_pad:
        script += b"\x00" * parent_cb_pad
    pcb_strip, pcb_full = ser_tx(1, [(b"\x00" * 32, 0xffffffff, script, 0xffffffff)], [(0, b"")], 0)
    branch = [dsha(b"sib%d" % i) for i in range(n_branch)]
    proot = fold(dsha(pcb_strip), branch, 0)
    pver = 0x20000000
    pn = 0
    while True:
        ph = header80(pver, dsha(b"parent-prev"), proot, 1700000000, 0x1d00ffff, pn)
        if not mine or int.from_bytes(dsha(ph), "little") <= REGTEST_POWLIMIT:
            break
        pn += 1
    auxpow = (pcb_full + b"\x00" * 32 + cs(len(branch)) + b"".join(branch) + struct.pack("<i", 0) +
              cs(0) + struct.pack("<i", 0) + ph)
    block_nowit = aux_hdr + auxpow + cs(len(vtx)) + b"".join(vtx)  # no tx carries witness here
    weight = len(block_nowit) * 3 + len(block_nowit)
    return {"aux_hdr": aux_hdr, "parent_header": ph, "parent_cb": pcb_full, "branch": branch, "auxpow_bytes": len(auxpow),
            "block_stripped": len(block_nowit), "weight": weight, "nonce_mm": nonce_mm, "cb_full": cb_full}


def header_proof(b, height=1):
    return {"height": height, "header_hex": b["aux_hdr"].hex(),
            "auxpow": {"parent_header_hex": b["parent_header"].hex(), "parent_coinbase_hex": b["parent_cb"].hex(),
                       "coinbase_branch": [x[::-1].hex() for x in b["branch"]], "chain_branch": [],
                       "chain_merkle_nonce": b["nonce_mm"], "chain_merkle_size": 1}}


def page_with(headers):
    return {"type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": hex64("genesis"),
            "name": "d/victim", "registration": {"txid": hex64("reg"), "vout": 0}, "limit": 1,
            "headers": headers, "updates": [], "has_more": True,
            "next_header_checkpoint": {"height": headers[-1]["height"], "block_hash": hex64("bh"), "nbits_hex": "207fffff",
                                       "epoch_start_time": 1700000000, "recent_11_times": [1700000000]}}


def max_n(fn, lo, hi):
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fn(mid):
            lo = mid
        else:
            hi = mid - 1
    return lo


def main():
    out = {}
    # 1-3: consensus-valid header with 1025-entry coinbase branch
    b1025 = build_block(1025)
    ok_nc, why_nc = nc28_check_auxpow(b1025["aux_hdr"], b1025["parent_header"], b1025["parent_cb"], b1025["branch"], [], 0)
    hp1025 = header_proof(b1025)
    ok_sl, why_sl = seallink_check_auxpow(b1025["aux_hdr"], hp1025["auxpow"])
    consensus_ok = ok_nc and b1025["block_stripped"] * 4 <= MAX_BLOCK_WEIGHT and b1025["weight"] <= MAX_BLOCK_WEIGHT
    e1025 = schema_errors(page_with([hp1025]), "seallink-tier2-name-history/1")
    b1024 = build_block(1024)
    e1024 = schema_errors(page_with([header_proof(b1024)]), "seallink-tier2-name-history/1")
    out["header_1025"] = {"nc28_CheckProofOfWork_and_CAuxPow_check": [ok_nc, why_nc],
                          "seallink_profile_auxpow_algorithm_ignoring_cap": [ok_sl, why_sl],
                          "block_stripped_bytes": b1025["block_stripped"], "block_weight": b1025["weight"],
                          "consensus_valid": consensus_ok, "page_schema_errors": e1025[:2],
                          "header_json_bytes": size(hp1025)}
    out["header_1024_page_schema_valid"] = not e1024
    print(f"[1] 1025-entry coinbase_branch AuxPoW: nc28 check={ok_nc} ({why_nc}); SealLink §3.2 algorithm={ok_sl} ({why_sl});"
          f" block stripped={b1025['block_stripped']} B weight={b1025['weight']} (<= {MAX_BLOCK_WEIGHT}) consensus_valid={consensus_ok}")
    print(f"    page with that header: schema errors -> {e1025[:1]} => WIRE_MEMBER (Step 8)")
    print(f"    page with 1024-entry branch: schema_valid={not e1024}")

    # 4a: consensus max coinbase_branch length (minimal parent coinbase, minimal Namecoin coinbase, no other tx)
    def fits_branch(n):
        b = build_block(n, mine=False)
        return b["block_stripped"] * 4 <= MAX_BLOCK_WEIGHT
    nmax = max_n(fits_branch, 1024, 40000)
    bmax = build_block(nmax, mine=False)
    hpmax = header_proof(bmax)
    out["consensus_max_coinbase_branch"] = {"entries": nmax, "block_stripped": bmax["block_stripped"],
                                            "header_json_bytes": size(hpmax),
                                            "single_header_page_bytes": size(page_with([hpmax]))}
    print(f"[2] consensus max coinbase_branch (block weight bound, empty other content): {nmax} entries; "
          f"BlockHeaderProof JSON = {size(hpmax)} B; 1-header page = {size(page_with([hpmax]))} B (cap {PAGE_CAP})")

    # 4b: consensus max parent coinbase (with empty branch)
    def fits_pcb(pad):
        b = build_block(0, parent_cb_pad=pad, mine=False)
        return b["block_stripped"] * 4 <= MAX_BLOCK_WEIGHT
    pad = max_n(fits_pcb, 0, 1100000)
    bp = build_block(0, parent_cb_pad=pad, mine=False)
    out["consensus_max_parent_coinbase"] = {"bytes": len(bp["parent_cb"]), "hex_chars": 2 * len(bp["parent_cb"]),
                                            "schema_cap_hex": 2000070, "fits_cap": 2 * len(bp["parent_cb"]) <= 2000070,
                                            "header_json_bytes": size(header_proof(bp))}
    print(f"[3] consensus max parent coinbase: {len(bp['parent_cb'])} B = {2 * len(bp['parent_cb'])} hex (cap 2000070) "
          f"fits={2 * len(bp['parent_cb']) <= 2000070}; header JSON {size(header_proof(bp))} B")

    # 4c: Namecoin coinbase and name-tx ceilings (analytic from the same weight rule)
    # coinbase with BIP-141 commitment carries exactly one 32-byte witness item (+2 marker/flag +1 count +1 len)
    min_name_tx_stripped = 4 + 1 + 36 + 1 + 4 + 1 + (8 + 1 + 3 + 1 + 1 + 1 + 1 + 22) + 4  # 1-in 1-out tiny name op
    min_name_tx_wit = 2 + 1 + 1 + 72 + 1 + 33
    cb_wit = 2 + 1 + 1 + 32
    cb_max_stripped = (MAX_BLOCK_WEIGHT - cb_wit - min_name_tx_wit) // 4 - 80 - 1 - min_name_tx_stripped
    cb_max_full = cb_max_stripped + cb_wit
    min_cb_stripped = 4 + 1 + 36 + 1 + 2 + 4 + 1 + 9 + 4
    tx_max_full_consensus = (MAX_BLOCK_WEIGHT - 4 * (80 + 1 + min_cb_stripped) - cb_wit) - 3 * min_name_tx_stripped
    tx_max_full_standard = MAX_STANDARD_TX_WEIGHT - 3 * min_name_tx_stripped
    out["namecoin_coinbase_tx_max_full_bytes"] = {"bytes": cb_max_full, "hex": 2 * cb_max_full, "fits_cap": 2 * cb_max_full <= 2000070}
    out["name_tx_max_full_bytes_consensus"] = {"bytes": tx_max_full_consensus, "hex": 2 * tx_max_full_consensus,
                                               "fits_cap": 2 * tx_max_full_consensus <= 2000070,
                                               "who_controls": "name owner (+ miner for non-standard > 400 kWU)"}
    out["name_tx_max_full_bytes_standard"] = {"bytes": tx_max_full_standard, "hex": 2 * tx_max_full_standard,
                                              "fits_cap": 2 * tx_max_full_standard <= 2000070}
    print(f"[4] Namecoin coinbase max full = {cb_max_full} B -> {2 * cb_max_full} hex (fits 2000070: {2 * cb_max_full <= 2000070});"
          f" name tx consensus max full = {tx_max_full_consensus} B -> {2 * tx_max_full_consensus} hex (fits: "
          f"{2 * tx_max_full_consensus <= 2000070}); standard (400 kWU) max = {tx_max_full_standard} B -> {2 * tx_max_full_standard} hex")

    # 4d: page overlap: next page headers[0] == previous headers[-1] (PROFILE-artifact-v1:56,58)
    two = size(page_with([dict(header_proof(bp), height=1), dict(header_proof(bp), height=2)]))
    out["two_max_parent_coinbase_headers_page_bytes"] = two
    print(f"[5] page with 2 consensus-max AuxPoW headers (overlap header + 1 new) = {two} B "
          f"(cap {PAGE_CAP}, headroom {PAGE_CAP - two} B for updates[])")
    write_json(os.path.join(WORKDIR, "measurements_tier2_auxpow.json"), out)
    confirmed = consensus_ok and ok_sl and bool(e1025) and not e1024 and any("coinbase_branch" in e for e in e1025)
    result(confirmed, f"consensus-valid AuxPoW header with 1025-entry coinbase_branch (block weight {b1025['weight']}) is "
                      f"unrepresentable (schema maxItems 1024 -> WIRE_MEMBER); consensus bound is {nmax} entries "
                      f"({size(hpmax)} B JSON, fits a 4 MiB page)" if confirmed else "not reproduced")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED -- error")
        sys.exit(2)
