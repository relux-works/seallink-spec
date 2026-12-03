#!/usr/bin/env python3
"""
ARTF-05 PoC - the consensus name-history cap (`max_name_history_entries`, 16384) exists only in Tier-1; Tier-2 pagination
has no cumulative bound and `NameHistoryCursor` carries no counter, so the two tiers split on long-lived names.

Claim
-----
  spec/SPEC-02-ledger-and-names.md:38   (`max_name_history_entries` is a "normative consensus parameter = 16384 ... NOT an
                                         operator-divergent constructor knob")
  spec/SPEC-03-identity-and-custody.md:44 (history walk "bounded by consensus profile.max_name_history_entries = 16384")
  tools/seallink_verifier.py:2964       (Tier-1: `len(updates) > self.max_history_steps` -> NAME_HISTORY_UNAVAILABLE)
  profiles/PROFILE-artifact-v1.md:65-71 (Tier-2 pagination rules: no mention of any history bound)
  schemas/profile-artifact.schema.json:98-112 (NameHistoryCursor = {name, registration, height, txid, vout, owner_policy,
                                         registration_height}; additionalProperties:false - no update counter)
  tools/seallink_verifier.py:10821-11238 (verify_tier2_name_history_page never reads max_history_steps /
                                         max_name_history_entries)

Scenario: building 16,385 signed updates is too slow for a PoC, so the SAME verifier instance is constructed with the
history bound scaled down to 3 (the constructor argument that the binding-profile value feeds, tools/seallink_verifier.py:1766)
and given a 5-update history: Tier-1 resolve_name refuses NAME_HISTORY_UNAVAILABLE, Tier-2 admits it both as one page and
as a verifier-carried 3-page cursor walk; a source scan confirms the Tier-2 function has no reference to the bound and the
cursor schema has no field that could carry a running count.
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
import inspect  # noqa: E402

P1 = kp("p1")
POL1 = {"kind": "key", "pk": P1["comp"]}
H, T, N, CAP = 750010, 1795220000, 5, 3
name, rand = "id/audit-cap", b"\x07" * 20
nn = name_new_tx(name, rand, spk_of(POL1), "cap")
raws = [name_op_tx("NAME_FIRSTUPDATE", name, b"{}", nn, 0, POL1, [P1["sk"]], POL1, rand=rand)]
blocks = [mine_block(H, b"\x00" * 32, [raws[0]], T)]
for i in range(1, N):
    raws.append(name_op_tx("NAME_UPDATE", name, b"{}", raws[-1], 0, POL1, [P1["sk"]], POL1))
    blocks.append(mine_block(H + i, blocks[-1]["hash_le"], [raws[-1]], T + 600 * i))
reg = {"txid": sl.parse_raw_tx(raws[0])["txid"], "vout": 0}
prevs = [nn] + raws[:-1]

v = new_verifier(max_history_steps=CAP)
print(f"verifier: max_history_steps={v.max_history_steps} (default profile.max_name_history_entries="
      f"{v.binding_profile.max_name_history_entries}); history has {N} confirmed updates")
nn_blk = {"hash": h32("nnblk-cap"), "height": H - 20, "ntime": T - 12000}
lin, rec, err = tier1_resolve(v, name, list(zip(raws, blocks)), [(nn, nn_blk)], POL1, reg)
print(f"Tier-1 resolve_name ({len(lin['updates'])} updates > cap {CAP}) -> {'ADMIT' if err is None else 'REFUSE ' + err}")

one = t2_page(name, reg, [hdr_entry(b) for b in blocks], [upd_proof(b, 0, p) for b, p in zip(blocks, prevs)])
r_one = v.verify_tier2_name_history_page(one, POL1, expected_registration=reg)
print(f"Tier-2 single page with {N} updates -> {r_one.verdict} {r_one.refusal_code}")

cursor, total, i, paged_ok = None, 0, 0, True
while i < N:
    idxs = list(range(i, min(i + 2, N)))
    last = idxs[-1] == N - 1
    extra = {}
    if cursor is not None:
        extra.update(cursor_txid=cursor["txid"], cursor_vout=cursor["vout"], cursor_height=cursor["height"])
    if not last:
        extra["next_cursor"] = {"name": name, "registration": reg, "txid": sl.parse_raw_tx(raws[idxs[-1]])["txid"], "vout": 0,
                                "height": blocks[idxs[-1]]["height"], "owner_policy": POL1, "registration_height": H}
    pg = t2_page(name, reg, [hdr_entry(blocks[j]) for j in idxs], [upd_proof(blocks[j], 0, prevs[j]) for j in idxs],
                 has_more=not last, limit=2, **extra)
    r = v.verify_tier2_name_history_page(pg, POL1, expected_cursor=cursor, expected_registration=reg)
    print(f"Tier-2 page updates {idxs} (expected_cursor={'set' if cursor else 'None'}) -> {r.verdict} {r.refusal_code}")
    if r.verdict != "ADMIT":
        paged_ok = False
        break
    total += len(r.details["verified_updates"])
    cursor = r.details.get("next_cursor")
    i = idxs[-1] + 1
print(f"Tier-2 verifier-carried cursor walk verified {total} updates; returned cursor keys carry no counter")

src = inspect.getsource(sv.Tier1Verifier.verify_tier2_name_history_page)
no_cap_ref = ("max_history_steps" not in src) and ("max_name_history_entries" not in src)
with open(os.path.join(REPO, "schemas", "profile-artifact.schema.json")) as fh:
    cur_def = json.load(fh)["$defs"]["NameHistoryCursor"]
cursor_fields = sorted(cur_def["properties"].keys())
profile_txt = "\n".join(read_lines("profiles/PROFILE-artifact-v1.md"))
print(f"verify_tier2_name_history_page references the history bound: {not no_cap_ref}")
print(f"NameHistoryCursor fields: {cursor_fields} (additionalProperties={cur_def['additionalProperties']})")
print(f"PROFILE-artifact-v1.md mentions 16384 / max_name_history_entries: {'16384' in profile_txt or 'max_name_history_entries' in profile_txt}")

ok = (
    err == "NAME_HISTORY_UNAVAILABLE" and (r_one.verdict, r_one.refusal_code) == ("ADMIT", None) and paged_ok and total == N
    and no_cap_ref and cur_def["additionalProperties"] is False and "16384" not in profile_txt
    and "max_name_history_entries" not in profile_txt
)
finish(ok, "Tier-1 refuses a history longer than the name-history bound (NAME_HISTORY_UNAVAILABLE) while Tier-2 admits it "
           "(single page and cursor walk); the Tier-2 prose, verifier and cursor schema have no cumulative bound")
