#!/usr/bin/env python3
"""
ARTF-04 PoC - Tier-2 wire caps are tighter than Namecoin consensus: consensus-valid headers / name transactions that no
schema-valid `seallink-tier2-name-history/1` page can carry (permanent Tier-2 liveness failure; Tier-1 unaffected).

Claim
-----
schemas/profile-artifact.schema.json caps
  :12  AuxPowProof.parent_coinbase_hex  maxLength 200000 hex chars  (= 100,000 bytes)
  :15  AuxPowProof.coinbase_branch      maxItems 32
  :69  SegWitNameUpdateProof.tx_hex     maxLength 400000 hex chars  (= 200,000 bytes; :70 prevout_tx_hex, :71 coinbase_tx_hex)
registry/object-types.json:451          seallink-tier2-name-history/1 max_bytes 1048576
are not Namecoin consensus bounds.  CAuxPow::check (profile §3.1, profiles/PROFILE-artifact-v1.md:97) only bounds
`len(chain_branch) <= 30`; the parent coinbase / parent Merkle branch are unbounded there, and a standard-policy
(<= 400,000 WU) name transaction can serialize to ~400 kB with witness data.  Yet the page requires contiguous headers
(profiles/PROFILE-artifact-v1.md:54) and a proof for EVERY update since registration (profiles/PROFILE-artifact-v1.md:69), so one
unrepresentable header or update makes the header chain / the name history unverifiable for Tier-2 forever.

Scenario (regtest):
  [A] AuxPoW header whose parent (Bitcoin) coinbase is 101 kB (a pool paying ~3,260 outputs in its coinbase): the spec's
      own CAuxPow::check (sl.verify_namecoin_auxpow) accepts; the page refuses WIRE_MEMBER. 99 kB control admits.
  [B] AuxPoW header whose parent-coinbase Merkle branch has 33 hashes: CAuxPow::check accepts; page refuses WIRE_MEMBER.
  [C] An ownership-transfer name update funded with 64 fat-witness P2WSH inputs (full size > 200,000 bytes, weight
      < 400,000 WU): all 7 SegWitNameUpdateProof checks pass (sl.verify_segwit_name_update_proof), Tier-1 (real adapter +
      resolve_name) ADMITs the history, but every Tier-2 page containing that update refuses WIRE_MEMBER.
"""
import argparse, copy, json, os, struct, sys

def _find_repo() -> str:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found (pass --repo)")
        d = nd

REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def finish(ok: bool, msg: str, why: str = "") -> None:
    if ok:
        print("CONFIRMED: " + msg)
        sys.exit(0)
    print("NOT REPRODUCED: " + (why or msg))
    sys.exit(1)


def load_cases() -> dict:
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        return {c["id"]: c for c in json.load(fh)["cases"]}


def read_lines(rel: str) -> list:
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read().split("\n")

# ---------------------------------------------------------------------------------------------------------------------
# Regtest fixture helpers (real raw txs, real BIP-143 ECDSA signatures, real Merkle/witness trees, real regtest PoW).
# ---------------------------------------------------------------------------------------------------------------------

def kp(label):
    sk = sl.deterministic_privkey("audit-d19-artifact:" + label)
    return {"sk": sk, "comp": sl.compressed_pubkey(sk), "xonly": sl.xonly_pubkey(sk)}


def h32(label):
    return sl.sha256(("audit-d19-artifact-hex:" + label).encode()).hex()


def ecdsa_sign(msg32, sk, sighash_byte=0x01):
    d = int.from_bytes(sk, "big")
    z = int.from_bytes(msg32, "big")
    k = int.from_bytes(sl.sha256(b"audit-k:" + sk + msg32), "big") % (sl._N - 1) + 1
    r = sl._point_mul(sl._G, k)[0] % sl._N
    s = (pow(k, sl._N - 2, sl._N) * (z + r * d)) % sl._N
    if s > sl._N // 2:
        s = sl._N - s

    def di(v):
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = di(r) + di(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash_byte])


def enc_tx(version, vins, vouts, witnesses=None, locktime=0):
    out = bytearray(struct.pack("<I", version))
    if witnesses is not None:
        out += b"\x00\x01"
    out += sl._encode_varint(len(vins))
    for v in vins:
        ss = v.get("script_sig", b"")
        out += bytes.fromhex(v["prev_txid"])[::-1] + struct.pack("<I", v["prev_vout"])
        out += sl._encode_varint(len(ss)) + ss + struct.pack("<I", v.get("sequence", 0xFFFFFFFF))
    out += sl._encode_varint(len(vouts))
    for val, spk in vouts:
        out += struct.pack("<Q", val) + sl._encode_varint(len(spk)) + spk
    if witnesses is not None:
        for st in witnesses:
            out += sl._encode_varint(len(st))
            for it in st:
                out += sl._encode_varint(len(it)) + it
    out += struct.pack("<I", locktime)
    return bytes(out)


def merkle(leaves_le):
    n = len(leaves_le)
    branches = [[] for _ in range(n)]
    level = list(leaves_le)
    idxs = list(range(n))
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        for i in range(n):
            branches[i].append(level[idxs[i] ^ 1][::-1].hex())
            idxs[i] >>= 1
        level = [sl.dsha256(level[j] + level[j + 1]) for j in range(0, len(level), 2)]
    return level[0], branches


def mine_header(version, prev_le, merkle_le, ntime, nbits=0x207FFFFF):
    tgt = sl.bits_to_target(nbits)
    for nonce in range(1 << 22):
        cand = struct.pack("<I", version) + prev_le + merkle_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(cand), "little") <= tgt:
            return cand
    raise RuntimeError("no nonce")


def mine_block(height, prev_le, raw_txs, ntime, version=0x00010004, cb_extra_vouts=()):
    """Mine a regtest block [coinbase, *raw_txs(, dummy)] with BIP-141 witness commitment; return header + SPV proof skeletons."""
    raw_txs = list(raw_txs)
    if len(raw_txs) < 2:
        raw_txs.append(enc_tx(2, [{"prev_txid": h32("dummy-%d" % height), "prev_vout": 0, "script_sig": b"\x02\x03\x04"}],
                              [(100_000, b"\x00\x14" + b"\x40" * 20)]))
    txs = [sl.parse_raw_tx(r) for r in raw_txs]
    wroot, wbr = merkle([b"\x00" * 32] + [t["wtxid_le"] for t in txs])
    wres = b"\x00" * 32
    cb_raw = enc_tx(
        2,
        [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x03" + struct.pack("<I", height)[:3] + b"audit"}],
        [(5_000_000_000, b"\x00\x14" + b"\x55" * 20)] + list(cb_extra_vouts) + [(0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot + wres))],
        witnesses=[[wres]],
    )
    cb = sl.parse_raw_tx(cb_raw)
    troot, tbr = merkle([cb["txid_le"]] + [t["txid_le"] for t in txs])
    hdr = mine_header(version, prev_le, troot, ntime)
    bh_le = sl.dsha256(hdr)
    proofs = []
    for i, raw in enumerate(raw_txs):
        proofs.append({
            "block_hash": bh_le[::-1].hex(), "block_header_hex": hdr.hex(), "block_height": height,
            "coinbase_merkle_branch": tbr[0], "coinbase_tx_hex": cb_raw.hex(), "tx_hex": raw.hex(), "tx_index": i + 1,
            "txid_branch": tbr[i + 1], "wtxid_branch": wbr[i + 1], "wtxid_coinbase_branch": wbr[0],
        })
    return {"header": hdr, "hash_le": bh_le, "hash": bh_le[::-1].hex(), "height": height, "ntime": ntime, "proofs": proofs}


def spk_of(pol):
    return sl.compile_script_policy(pol)[0]


def name_new_tx(name, rand, trailing_spk, label):
    h20 = sl.hash160(rand + name.encode())
    spk = bytes([sl.OP_NAME_NEW, 20]) + h20 + bytes([sl.OP_2DROP]) + trailing_spk
    return enc_tx(0x7100, [{"prev_txid": h32("fund-" + label), "prev_vout": 0, "script_sig": b"\x01\x01"}],
                  [(1_000_000, spk), (500_000, b"\x00\x14" + b"\x22" * 20)])


def name_op_tx(op, name, value_bytes, prev_raw, prev_vout, signer_pol, signer_sks, out_pol, *, rand=b"", opreturns=(),
               extra_vouts=(), extra_vins=(), extra_wits=None, sighash_byte=0x01, legacy_script_sig=None):
    """Build + sign (BIP-143, P2WPKH or P2WSH multisig) a Namecoin 0x7100 NAME_FIRSTUPDATE / NAME_UPDATE transaction."""
    prev = sl.parse_raw_tx(prev_raw)
    out_spk = spk_of(out_pol)
    if op == "NAME_FIRSTUPDATE":
        nspk = sl.encode_name_output("NAME_FIRSTUPDATE", out_spk, name=name.encode(), rand=rand, value=value_bytes)
    else:
        nspk = sl.encode_name_output("NAME_UPDATE", out_spk, name=name.encode(), value=value_bytes)
    vins = [{"prev_txid": prev["txid"], "prev_vout": prev_vout, "script_sig": legacy_script_sig or b""}] + list(extra_vins)
    vouts = [(1_000_000, nspk), (400_000, b"\x00\x14" + b"\x33" * 20)] + [(0, o) for o in opreturns] + list(extra_vouts)
    unsigned = enc_tx(0x7100, vins, vouts)
    if legacy_script_sig is not None:
        return enc_tx(0x7100, vins, vouts, witnesses=[[]] + list(extra_wits)) if extra_wits else unsigned
    utx = sl.parse_raw_tx(unsigned)
    value = prev["vout"][prev_vout]["value_sat"]
    _, ws = sl.compile_script_policy(signer_pol)
    if signer_pol["kind"] == "key":
        pk = bytes.fromhex(signer_pol["pk"])
        sc = b"\x76\xa9\x14" + sl.hash160(pk) + b"\x88\xac"
        wit = [ecdsa_sign(sl.compute_bip143_sighash(utx, 0, sc, value, sighash_byte), signer_sks[0], sighash_byte), pk]
    else:
        sh = sl.compute_bip143_sighash(utx, 0, ws, value, sighash_byte)
        wit = [b""] + [ecdsa_sign(sh, k, sighash_byte) for k in signer_sks] + [ws]
    return enc_tx(0x7100, vins, vouts, witnesses=[wit] + (list(extra_wits) if extra_wits else [[] for _ in extra_vins]))


def hdr_entry(blk):
    return {"height": blk["height"], "header_hex": blk["header"].hex()}


def upd_proof(blk, idx, prev_raw):
    p = dict(blk["proofs"][idx])
    p["prevout_tx_hex"] = prev_raw.hex()
    return p


def t2_page(name, reg, headers, updates, has_more=False, limit=10, **extra):
    p = {"type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GENESIS_MAIN, "name": name,
         "registration": reg, "limit": limit, "headers": headers, "updates": updates, "has_more": has_more}
    p.update(extra)
    return p


def new_verifier(**kw):
    return sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_MAIN,
                            enabled_modules=["core", "artifact-notarization"], **kw)

# ---------------------------------------------------------------------------------------------------------------------
# Tier-1 side: drive the REAL tools/nc_rpc_adapter.ColdNamecoinObserver._discover_name_lineages() with a mock
# Namecoin Core RPC serving the very same raw transactions/blocks, then the REAL Tier1Verifier.resolve_name().
# ---------------------------------------------------------------------------------------------------------------------
import nc_rpc_adapter as nca  # noqa: E402


def _verbose_tx(raw, blk, tip_h):
    tx = sl.parse_raw_tx(raw)
    d = {"txid": tx["txid"], "version": tx["version"], "vin": [], "vout": []}
    for v in tx["vin"]:
        e = {"txid": v["prev_txid"], "vout": v["prev_vout"], "scriptSig": {"hex": v["script_sig"].hex()}, "sequence": v["sequence"]}
        if v["witness"]:
            e["txinwitness"] = [w.hex() for w in v["witness"]]
        d["vin"].append(e)
    for o in tx["vout"]:
        d["vout"].append({"n": o["n"], "value": o["value_sat"] / 1e8, "scriptPubKey": {"hex": o["script_pubkey"].hex()}})
    if blk is not None:
        d["blockhash"] = blk["hash"]
        d["confirmations"] = tip_h - blk["height"] + 1
    return d


def tier1_resolve(verifier, name, history, extra_txs, expected_pol, reg, seed_policies=()):
    """history: [(raw_tx, block)] in chain order; extra_txs: [(raw_tx, block)] (e.g. the NAME_NEW tx).
    Returns (lineage_built_by_real_adapter, resolve_name_record, resolve_name_error)."""
    tip = history[-1][1]
    tip_h = tip["height"]
    txs, blocks = {}, {}
    for raw, blk in list(history) + list(extra_txs):
        blocks[blk["hash"]] = blk
        t = _verbose_tx(raw, blk, tip_h)
        txs[t["txid"]] = t
    by_h = {b["height"]: b for b in blocks.values()}

    def rpc(method, *params):
        if method == "name_history":
            out = []
            for raw, blk in history:
                tx = sl.parse_raw_tx(raw)
                # Namecoin Core reports the consensus name output (txid, vout, height) of every confirmed name operation.
                for o in tx["vout"]:
                    spk = o["script_pubkey"]
                    if spk[:1] in (b"\x52", b"\x53") and name.encode() in spk[:3 + len(name)]:
                        out.append({"name": name, "txid": tx["txid"], "vout": o["n"], "height": blk["height"]})
                        break
            return out
        if method == "getrawtransaction":
            if params[0] in txs:
                return txs[params[0]]
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
        if method == "getblockheader":
            b = blocks[params[0]]
            return {"hash": b["hash"], "height": b["height"], "confirmations": tip_h - b["height"] + 1, "mediantime": b["ntime"]}
        if method == "getblockhash":
            if params[0] in by_h:
                return by_h[params[0]]["hash"]
            raise RuntimeError("error code: -8 Block height out of range")
        if method == "gettxout":
            return None
        raise RuntimeError("unexpected rpc " + method)

    obs = nca.ColdNamecoinObserver(rpc, [], network="regtest", clock_mode="regtest_deterministic")
    seeds = {sl.compile_script_policy(p)[0].hex(): p for p in seed_policies}   # ScriptPolicy preimages from wire pins
    lins = obs._discover_name_lineages(name, seeds, {}, {})
    assert len(lins) == 1, lins
    lin = lins[0]
    chain = sv.ChainView({
        "network": "regtest", "genesis": GENESIS_MAIN, "tip_height": tip_h, "tip_hash": tip["hash"], "now": tip["ntime"] + 10,
        "names": {name: lin}, "blocks": {b["hash"]: b["height"] for b in blocks.values()},
    })
    rec, err = verifier.resolve_name(name, chain, expected_owner_policy=expected_pol, expected_registration=reg)
    return lin, rec, err


# ---------------------------------------------------------------------------------------------------------------------
# PoC body
# ---------------------------------------------------------------------------------------------------------------------
H, T = 750010, 1795220000
P1, P2 = kp("p1"), kp("p2")
POL1, POL2 = {"kind": "key", "pk": P1["comp"]}, {"kind": "key", "pk": P2["comp"]}
v = new_verifier()


def auxpow_header(label, parent_cb_outputs=1, branch_len=0):
    """Regtest AuxPoW Namecoin header (chain_id 1, bit 0x100) merge-mined by a parent block with the requested coinbase."""
    for nonce in range(1 << 16):
        hdr = struct.pack("<I", 0x00010104) + bytes(32) + sl.sha256(label.encode()) + struct.pack("<III", T, 0x207FFFFF, nonce)
        root_be = sl.dsha256(hdr)[::-1]                        # chain_branch == [] -> aux Merkle root == block hash
        ss = b"\x03" + struct.pack("<I", 840000)[:3] + b"\xfa\xbe\x6d\x6d" + root_be + struct.pack("<II", 1, 0)
        vouts = [(0, b"\x00\x14" + struct.pack("<H", i) + b"\x77" * 18) for i in range(parent_cb_outputs)]
        pcb = enc_tx(1, [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": ss}], vouts)
        cur, branch = sl.parse_raw_tx(pcb)["txid_le"], []
        for i in range(branch_len):
            sib = sl.sha256(b"sibling-%d" % i)
            branch.append(sib[::-1].hex())
            cur = sl.dsha256(cur + sib)
        tgt = sl.bits_to_target(0x207FFFFF)
        for pn in range(64):
            ph = struct.pack("<I", 0x20000000) + bytes(32) + cur + struct.pack("<III", T, 0x1D00FFFF, pn)
            if int.from_bytes(sl.dsha256(ph), "little") <= tgt:
                return hdr, {"parent_header_hex": ph.hex(), "parent_coinbase_hex": pcb.hex(), "coinbase_branch": branch,
                             "chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1}
    raise RuntimeError("no pow")


def header_case(label, **kw):
    hdr, aux = auxpow_header(label, **kw)
    consensus_ok = sl.verify_namecoin_auxpow(hdr.hex(), aux, network="regtest", height=H)
    r11 = [T - 600 * (10 - i) for i in range(11)]
    tc = {"height": H, "block_hash": sl.dsha256(hdr)[::-1].hex(), "nbits_hex": "207fffff", "epoch_start_time": T, "recent_11_times": r11}
    page = t2_page("id/audit-caps", {"txid": h32("reg"), "vout": 0}, [{"height": H, "header_hex": hdr.hex(), "auxpow": aux}], [],
                   has_more=True, next_header_checkpoint=dict(tc))
    r = v.verify_tier2_name_history_page(page, POL1, trusted_checkpoint=tc)
    print(f"[{label:22s}] parent coinbase {len(aux['parent_coinbase_hex']) // 2:>7,d} B, coinbase_branch {len(aux['coinbase_branch']):>2d} | "
          f"CAuxPow::check={consensus_ok} | header-bridge page -> {r.verdict} {r.refusal_code}")
    return consensus_ok, r.verdict, r.refusal_code


a_ctl = header_case("A-control-99kB-coinbase", parent_cb_outputs=3200)
a_bad = header_case("A-101kB-coinbase", parent_cb_outputs=3260)
b_ctl = header_case("B-control-branch-32", branch_len=32)
b_bad = header_case("B-branch-33", branch_len=33)

# [C] seller-built transfer whose full serialization exceeds 200,000 bytes while staying under 400,000 WU
name, rand = "id/audit-fat-transfer", b"\x07" * 20
nn = name_new_tx(name, rand, spk_of(POL1), "fat")
fu = name_op_tx("NAME_FIRSTUPDATE", name, b"{}", nn, 0, POL1, [P1["sk"]], POL1, rand=rand)
b0 = mine_block(H, b"\x00" * 32, [fu], T)
fat_ws = (b"\x4d\x08\x02" + b"\xaa" * 520 + b"\x75") * 6 + b"\x51"      # 6 x (PUSHDATA2 520B, OP_DROP) + OP_1 = 3,145 B (<= 3,600)
N_IN = 64
tr = name_op_tx("NAME_UPDATE", name, b"{}", fu, 0, POL1, [P1["sk"]], POL2,
                extra_vins=[{"prev_txid": h32("fat-fund-%d" % i), "prev_vout": 0} for i in range(N_IN)],
                extra_wits=[[fat_ws] for _ in range(N_IN)])
trp = sl.parse_raw_tx(tr)
weight = 3 * len(trp["non_witness_bytes"]) + len(tr)
b1 = mine_block(H + 1, b0["hash_le"], [tr], T + 600)
u2 = name_op_tx("NAME_UPDATE", name, b"{}", tr, 0, POL2, [P2["sk"]], POL2)
b2 = mine_block(H + 2, b1["hash_le"], [u2], T + 1200)
u3 = name_op_tx("NAME_UPDATE", name, b"{}", u2, 0, POL2, [P2["sk"]], POL2)
b3 = mine_block(H + 3, b2["hash_le"], [u3], T + 1800)
reg = {"txid": sl.parse_raw_tx(fu)["txid"], "vout": 0}
proof_ok, _ = sl.verify_segwit_name_update_proof(upd_proof(b1, 0, fu), POL1, name)
page = t2_page(name, reg, [hdr_entry(b) for b in (b0, b1, b2, b3)],
               [upd_proof(b0, 0, nn), upd_proof(b1, 0, fu), upd_proof(b2, 0, tr), upd_proof(b3, 0, u2)])
r2 = v.verify_tier2_name_history_page(page, POL2, expected_registration=reg)
nn_blk = {"hash": h32("nnblk-fat"), "height": H - 20, "ntime": T - 12000}
lin, rec, err = tier1_resolve(v, name, [(fu, b0), (tr, b1), (u2, b2), (u3, b3)], [(nn, nn_blk)], POL2, reg)
print(f"[C-fat-transfer        ] transfer tx: {len(tr):,d} B serialized, weight {weight:,d} WU (standard limit 400,000), "
      f"{N_IN} x {len(fat_ws):,d}-byte witnessScripts")
print(f"{'':25s}7-check SegWitNameUpdateProof (sl.verify_segwit_name_update_proof) = {proof_ok}")
print(f"{'':25s}Tier-1 resolve_name -> {'ADMIT' if err is None else 'REFUSE ' + err} | Tier-2 page ({len(sl.jcs_encode(page)):,d} B) -> {r2.verdict} {r2.refusal_code}")

ok = (
    a_ctl == (True, "ADMIT", None) and a_bad == (True, "REFUSE", "WIRE_MEMBER")
    and b_ctl == (True, "ADMIT", None) and b_bad == (True, "REFUSE", "WIRE_MEMBER")
    and len(tr) > 200_000 and weight < 400_000 and proof_ok is True and err is None
    and (r2.verdict, r2.refusal_code) == ("REFUSE", "WIRE_MEMBER")
)
finish(ok, "consensus-valid AuxPoW headers (101 kB parent coinbase; 33-hash parent Merkle branch) and a standard-weight "
           "205 kB name transfer pass the spec's own consensus checks but cannot be carried by any schema-valid Tier-2 "
           "page (WIRE_MEMBER), while Tier-1 admits the same history")
