#!/usr/bin/env python3
"""
ARTF-16 PoC - a Tier-2 terminal ADMIT is not equivalent to a Tier-1 `resolve_name` ADMIT: Tier-2 has no writer-verified
requirement and no single-`link.origin` history rule, and the verifier-carried cursor cannot transport that state.

Claim
-----
  spec/SPEC-06-grants-and-delegation.md:153 (Tier-1 resolution order: "... SIGHASH_ALL writer check (NAME_WRITER_UNVERIFIED) ...")
  tools/seallink_verifier.py:3012-3013     (resolve_name: `require_writer and not owner_authored` -> NAME_WRITER_UNVERIFIED)
  tools/seallink_verifier.py:3061-3062     (resolve_name: > 1 distinct owner-authored link.origin -> ORIGIN_UNVERIFIED)
  profiles/PROFILE-artifact-v1.md:70-71    (terminal page: only expiry, tip age and final_owner_policy == expected_owner_policy;
                                            non-owner-authored updates are "inert" - no refusal, no result contract)
  tools/seallink_verifier.py:11215-11238   (terminal ADMIT; `owner_authored` is only a per-update detail flag)
  schemas/profile-artifact.schema.json:98-112 (NameHistoryCursor has no writer_verified / last-value member)
The profile never says what a consumer must check beyond the verdict, so "Tier-1 parity" (profiles/PROFILE-artifact-v1.md:65,
:71, :81) does not hold for the verdict itself.

Scenario (regtest, real transactions; Tier-1 lineage from the real ColdNamecoinObserver):
  A  registrar-funded FIRSTUPDATE only                      Tier-1 NAME_WRITER_UNVERIFIED   Tier-2 ADMIT
  B  SIGHASH_ALL transfer P1->P2, P2 has not self-updated    Tier-1 NAME_WRITER_UNVERIFIED   Tier-2 ADMIT
  C  latest update signed SIGHASH_SINGLE                    Tier-1 NAME_WRITER_UNVERIFIED   Tier-2 ADMIT
  D  two different owner-authored link.origin values        Tier-1 ORIGIN_UNVERIFIED        Tier-2 ADMIT
  E  history B served as 2 pages (updates page + header-only terminal page): the terminal result has verified_updates == []
     and the cursor it was reached through has no authorship member - the non-authored state is not recoverable from it.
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
P1, P2, REG = kp("p1"), kp("p2"), kp("registrar")
POL1, POL2, POLREG = {"kind": "key", "pk": P1["comp"]}, {"kind": "key", "pk": P2["comp"]}, {"kind": "key", "pk": REG["comp"]}
H, T = 750010, 1795220000


def build(label, steps, registrar=False):
    """steps: [(signer_pol, signer_sk, out_pol, value, sighash_byte)]; returns chain material."""
    name, rand = "id/audit-" + label, b"\x07" * 20
    s0 = steps[0]
    nn = name_new_tx(name, rand, spk_of(POLREG if registrar else s0[2]), label)
    raws = [name_op_tx("NAME_FIRSTUPDATE", name, s0[3], nn, 0, POLREG if registrar else s0[0], [REG["sk"]] if registrar else [s0[1]],
                       s0[2], rand=rand, sighash_byte=s0[4])]
    blocks = [mine_block(H, b"\x00" * 32, [raws[0]], T)]
    for i, s in enumerate(steps[1:], 1):
        raws.append(name_op_tx("NAME_UPDATE", name, s[3], raws[-1], 0, s[0], [s[1]], s[2], sighash_byte=s[4]))
        blocks.append(mine_block(H + i, blocks[-1]["hash_le"], [raws[-1]], T + 600 * i))
    reg = {"txid": sl.parse_raw_tx(raws[0])["txid"], "vout": 0}
    return name, nn, raws, blocks, reg


def both(label, steps, final_pol, registrar=False):
    name, nn, raws, blocks, reg = build(label, steps, registrar)
    v = new_verifier()
    page = t2_page(name, reg, [hdr_entry(b) for b in blocks], [upd_proof(b, 0, p) for b, p in zip(blocks, [nn] + raws[:-1])])
    r2 = v.verify_tier2_name_history_page(page, final_pol, expected_registration=reg)
    nn_blk = {"hash": h32("nnblk-" + label), "height": H - 20, "ntime": T - 12000}
    lin, rec, err = tier1_resolve(v, name, list(zip(raws, blocks)), [(nn, nn_blk)], final_pol, reg, seed_policies=[final_pol])
    oa = [u["owner_authored"] for u in (r2.details or {}).get("verified_updates", [])]
    print(f"[{label:28s}] Tier-1 resolve_name -> {'ADMIT' if err is None else 'REFUSE ' + err:30s} | Tier-2 -> {r2.verdict} "
          f"{r2.refusal_code} owner_authored={oa}")
    return err, (r2.verdict, r2.refusal_code), (name, nn, raws, blocks, reg)


S = lambda pol, k, out, val=b"{}", sh=0x01: (pol, k["sk"], out, val, sh)  # noqa: E731
a = both("a-registrar-firstupdate", [S(POL1, P1, POL1)], POL1, registrar=True)
b = both("b-transfer-no-self-update", [S(POL1, P1, POL1), S(POL1, P1, POL2)], POL2)
c = both("c-latest-sighash-single", [S(POL1, P1, POL1), S(POL1, P1, POL1, sh=0x03)], POL1)
d = both("d-two-link-origins", [S(POL1, P1, POL1, val=b'{"link":{"origin":"%s"}}' % (b"aa" * 32)),
                                S(POL1, P1, POL1, val=b'{"link":{"origin":"%s"}}' % (b"bb" * 32)), S(POL1, P1, POL1)], POL1)
ctl = both("control-clean-self-updates", [S(POL1, P1, POL1), S(POL1, P1, POL1)], POL1)

# E: history B as [page 1: both updates, has_more] + [page 2: header-only terminal page]
name, nn, raws, blocks, reg = b[2]
tip = mine_block(H + 2, blocks[-1]["hash_le"], [], T + 1200)
v = new_verifier()
cur_claim = {"name": name, "registration": reg, "txid": sl.parse_raw_tx(raws[1])["txid"], "vout": 0, "height": H + 1,
             "owner_policy": POL2, "registration_height": H}
p1 = t2_page(name, reg, [hdr_entry(x) for x in blocks], [upd_proof(blocks[0], 0, nn), upd_proof(blocks[1], 0, raws[0])],
             has_more=True, next_cursor=cur_claim)
r1 = v.verify_tier2_name_history_page(p1, POL2, expected_registration=reg)
cursor = r1.details.get("next_cursor")
p2 = t2_page(name, reg, [hdr_entry(blocks[1]), hdr_entry(tip)], [], cursor_txid=cursor["txid"], cursor_vout=cursor["vout"],
             cursor_height=cursor["height"])
r2 = v.verify_tier2_name_history_page(p2, POL2, expected_cursor=cursor, expected_registration=reg)
print(f"[e-paged-transfer            ] page 1 -> {r1.verdict}; verifier cursor keys = {sorted(cursor)}")
print(f"{'':31s}terminal header-only page -> {r2.verdict} {r2.refusal_code}; verified_updates={r2.details.get('verified_updates')}; "
      f"final_owner_policy==P2: {r2.details.get('final_owner_policy') == POL2}")

ok = (
    a[0] == b[0] == c[0] == "NAME_WRITER_UNVERIFIED" and d[0] == "ORIGIN_UNVERIFIED"
    and all(x[1] == ("ADMIT", None) for x in (a, b, c, d)) and ctl[0] is None and ctl[1] == ("ADMIT", None)
    and (r2.verdict, r2.refusal_code) == ("ADMIT", None) and r2.details.get("verified_updates") == []
    and not any(k in cursor for k in ("writer_verified", "owner_authored", "value"))
)
finish(ok, "4 confirmed histories where Tier-1 resolve_name refuses (3x NAME_WRITER_UNVERIFIED, 1x ORIGIN_UNVERIFIED) are "
           "terminal ADMITs in Tier-2; on a paged walk the terminal result and the cursor carry no authorship state")
