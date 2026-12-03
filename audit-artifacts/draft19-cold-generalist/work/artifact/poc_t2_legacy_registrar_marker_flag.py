#!/usr/bin/env python3
"""
ARTF-07 PoC - SegWitNameUpdateProof check #1 ("tx MUST carry SegWit marker/flag 00 01") contradicts check #6 / D19-DEC-9A
("legacy non-SegWit registrar OP_NAME_NEW parity"); the reference follows #6, and no vector exercises either reading.

Claim
-----
  profiles/PROFILE-artifact-v1.md:73  ("Every individual SegWitNameUpdateProof MUST pass all 7 ... checks (any failure
                                       refuses TICKET_PROOF_INVALID)")
  profiles/PROFILE-artifact-v1.md:75  (check 1: "`tx` MUST carry SegWit marker/flag `00 01`" - unconditional)
  profiles/PROFILE-artifact-v1.md:81  (check 6: non-self-funded registrar OP_NAME_NEW: "allow any consensus-valid registrar
                                       script (including legacy non-SegWit registrar P2PKH/P2SH inputs ...) - achieving 100%
                                       Tier-1/Tier-2 parity!")
  tools/seallink_ref.py:3963-3975     (reference check 1: 64-byte + nVersion only; comment: has_witness "is enforced in
                                       Step 6 for all native SegWit name inputs")
  tools/seallink_ref.py:4078          (marker/flag required only when the spent NAME_NEW is native SegWit)
A registrar that funds OP_NAME_FIRSTUPDATE purely from legacy (P2PKH) coins produces a transaction that CANNOT carry the
marker/flag (BIP-144: no witness data -> legacy serialization).  A prose-following implementation refuses such a
registration forever (check 1), the reference admits it (owner_authored=false), Tier-1 admits it.

Scenario (regtest): NAME_NEW locked to the registrar's P2PKH; FIRSTUPDATE spends it via scriptSig and creates the name
at the owner's P2WPKH.  Variant A: all inputs legacy (no marker/flag).  Variant B: one extra SegWit fee input (marker/flag
present).  Then scan every published tier2_name_history vector for (i) an update tx without marker/flag and (ii) a
NAME_NEW prevout with a non-SegWit trailing script.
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
P1, REG = kp("p1"), kp("registrar")
POL1 = {"kind": "key", "pk": P1["comp"]}
H, T = 750010, 1795220000
reg_pk = bytes.fromhex(REG["comp"])
p2pkh = b"\x76\xa9\x14" + sl.hash160(reg_pk) + b"\x88\xac"
dummy_sig = b"\x30\x44\x02\x20" + b"\x11" * 32 + b"\x02\x20" + b"\x22" * 32 + b"\x01"   # legacy inputs are not re-verified by SPV
script_sig = bytes([len(dummy_sig)]) + dummy_sig + bytes([33]) + reg_pk


def scenario(label, mixed):
    name, rand = "id/audit-" + label, b"\x07" * 20
    nn = name_new_tx(name, rand, p2pkh, label)
    if mixed:
        fu = name_op_tx("NAME_FIRSTUPDATE", name, b"{}", nn, 0, None, None, POL1, rand=rand, legacy_script_sig=script_sig,
                        extra_vins=[{"prev_txid": h32("fee-" + label), "prev_vout": 0}], extra_wits=[[dummy_sig, reg_pk]])
    else:
        fu = name_op_tx("NAME_FIRSTUPDATE", name, b"{}", nn, 0, None, None, POL1, rand=rand, legacy_script_sig=script_sig)
    txp = sl.parse_raw_tx(fu)
    b0 = mine_block(H, b"\x00" * 32, [fu], T)
    u1 = name_op_tx("NAME_UPDATE", name, b"{}", fu, 0, POL1, [P1["sk"]], POL1)       # owner's first clean self-update
    b1 = mine_block(H + 1, b0["hash_le"], [u1], T + 600)
    u2 = name_op_tx("NAME_UPDATE", name, b"{}", u1, 0, POL1, [P1["sk"]], POL1)
    b2 = mine_block(H + 2, b1["hash_le"], [u2], T + 1200)
    reg = {"txid": txp["txid"], "vout": 0}
    v = new_verifier()
    page = t2_page(name, reg, [hdr_entry(b) for b in (b0, b1, b2)], [upd_proof(b0, 0, nn), upd_proof(b1, 0, fu), upd_proof(b2, 0, u1)])
    r = v.verify_tier2_name_history_page(page, POL1, expected_registration=reg)
    oa = [u["owner_authored"] for u in (r.details or {}).get("verified_updates", [])]
    nn_blk = {"hash": h32("nnblk-" + label), "height": H - 20, "ntime": T - 12000}
    lin, rec, err = tier1_resolve(v, name, [(fu, b0), (u1, b1), (u2, b2)], [(nn, nn_blk)], POL1, reg)
    print(f"[{label:26s}] FIRSTUPDATE bytes[4:6]={fu[4:6].hex()} marker/flag present={txp['has_witness']}")
    print(f"{'':29s}Tier-1 resolve_name -> {'ADMIT' if err is None else 'REFUSE ' + err} | Tier-2 reference -> {r.verdict} "
          f"{r.refusal_code} owner_authored={oa} | Tier-2 prose check #1 -> "
          f"{'pass' if txp['has_witness'] else 'REFUSE TICKET_PROOF_INVALID'}")
    return txp["has_witness"], r.verdict, oa, err


a = scenario("legacy-registrar-all-legacy", False)
b = scenario("legacy-registrar-mixed", True)

n_updates = n_nowit = n_namenew = n_legacy_new = 0
for c in load_cases().values():
    if c["runner"] != "tier2_name_history" or not isinstance(c["inputs"].get("page"), dict):
        continue
    for u in c["inputs"]["page"].get("updates", []):
        try:
            tx = sl.parse_raw_tx(bytes.fromhex(u["tx_hex"]))
            pv = sl.parse_raw_tx(bytes.fromhex(u["prevout_tx_hex"]))
        except (ValueError, KeyError):
            continue
        n_updates += 1
        n_nowit += 0 if tx["has_witness"] else 1
        for vo in pv["vout"]:
            try:
                p = sl.parse_name_new_prefix(vo["script_pubkey"])
            except ValueError:
                continue
            n_namenew += 1
            t = p["trailing_script_pubkey"]
            if not ((len(t) == 44 and t.startswith("0014")) or (len(t) == 68 and t.startswith("0020"))):
                n_legacy_new += 1
print(f"published tier2_name_history vectors: {n_updates} parseable update proofs, {n_nowit} without marker/flag, "
      f"{n_namenew} NAME_NEW prevouts, {n_legacy_new} with a legacy (non-SegWit) registrar script")
line75 = read_lines("profiles/PROFILE-artifact-v1.md")[74]
print("profile:75 unconditional wording present:", "`tx` MUST carry SegWit marker/flag `00 01`" in line75)

ok = (
    a == (False, "ADMIT", [False, True, True], None) and b == (True, "ADMIT", [False, True, True], None) and n_nowit == 0 and n_legacy_new == 0 and n_namenew > 0
    and "`tx` MUST carry SegWit marker/flag `00 01`" in line75
)
finish(ok, "the reference ADMITs a legacy-registrar OP_NAME_FIRSTUPDATE whose tx has no SegWit marker/flag although prose "
           "check #1 makes the marker/flag mandatory for every proof; 0 published vectors cover a legacy registrar NAME_NEW "
           "or a marker-less tx, so neither reading is pinned")
