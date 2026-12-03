#!/usr/bin/env python3
"""
ARTF-01 PoC - Tier-1 / Tier-2 split on SLNK frames carried by a SIGHASH_ALL ownership transfer (cold owner_policy rotation).

Claim
-----
For an OP_NAME_UPDATE that changes owner_policy (new_spk != prev_spk) and is signed SIGHASH_ALL by the previous owner:
  * Core / Tier-1 treats every SLNK frame on it as completely inert (never a compromise break, never a brick):
      spec/SPEC-02-ledger-and-names.md:145  (§3.3 item 3: "0x0b ... carried on ANY non-owner-authored update (... ownership
                                             transfers new_spk != prev_spk ...) are completely inert ... MUST NEVER
                                             permanently brick the name")
      spec/SPEC-02-ledger-and-names.md:250  (§5.2: "All semantic SLNK effects ... including 0x0b ... require an owner-authored
                                             SIGHASH_ALL update")
      spec/SPEC-02-ledger-and-names.md:139  (the ONE rule binds "Tier-1 verifiers, and Tier-2 SPV verifiers")
      tools/seallink_verifier.py:3081       (resolve_name: `if ... not cls_u["owner_authored"]: continue`)
  * PROFILE-artifact-v1 / Tier-2 evaluates them whenever the previous owner signed SIGHASH_ALL, transfer or not:
      profiles/PROFILE-artifact-v1.md:71    ("SLNK frames are evaluated when authorized (owner_authored on OP_NAME_FIRSTUPDATE,
                                             prev_owner_sighash_all on OP_NAME_UPDATE): 0x0b requires registration_height <=
                                             h_c <= block_height on EVERY page (TICKET_PROOF_INVALID, 100% Tier-1 parity)")
      tools/seallink_verifier.py:11105      (`slnk_authorized = ... else spv_res["prev_owner_sighash_all"]`)
      tools/seallink_verifier.py:11118      (0x0b range failure -> TICKET_PROOF_INVALID)

Scenario (regtest; real raw transactions, BIP-143 signatures, Merkle/witness proofs and PoW; the Tier-1 lineage is built by
the real ColdNamecoinObserver._discover_name_lineages from a mock RPC serving the same transactions):
  u0 FIRSTUPDATE (P1, self-funded) -> u1 rotation P1->P2 (SIGHASH_ALL by P1) + OP_RETURN SLNK frame -> u2,u3 P2 self-updates.
  (a) valid 0x0b            : Tier-1 ignores the break, Tier-2 reports it as an authorized 0x0b frame.
  (b) 0x0b with bad h_c     : Tier-1 ADMIT, Tier-2 REFUSE TICKET_PROOF_INVALID - for every later page, forever.
  (c) malformed / 0x06 frame: Tier-1 ADMIT, Tier-2 REFUSE TICKET_PROOF_INVALID - a seller/previous owner bricks Tier-2.
  (d) Core consequence      : published vector d11-release-0x0b-break-exact-hc-closed flips from CRED_ISSUER_CLOSED to
                              ADMIT when the very same owner-signed 0x0b update also rotates the owner key.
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
P1, P2 = kp("p1"), kp("p2")
POL1, POL2 = {"kind": "key", "pk": P1["comp"]}, {"kind": "key", "pk": P2["comp"]}
H, T = 750010, 1795220000


def scenario(label, opret):
    """u0 FIRSTUPDATE self-funded by P1 @H; u1 = P1 -> P2 rotation signed SIGHASH_ALL by P1 carrying `opret` @H+1;
    u2, u3 = clean SIGHASH_ALL self-updates by P2 @H+2, @H+3."""
    name, rand = "id/audit-" + label, b"\x07" * 20
    nn = name_new_tx(name, rand, spk_of(POL1), label)
    fu = name_op_tx("NAME_FIRSTUPDATE", name, b"{}", nn, 0, POL1, [P1["sk"]], POL1, rand=rand)
    b0 = mine_block(H, b"\x00" * 32, [fu], T)
    tr = name_op_tx("NAME_UPDATE", name, b"{}", fu, 0, POL1, [P1["sk"]], POL2, opreturns=[opret])
    b1 = mine_block(H + 1, b0["hash_le"], [tr], T + 600)
    u2 = name_op_tx("NAME_UPDATE", name, b"{}", tr, 0, POL2, [P2["sk"]], POL2)
    b2 = mine_block(H + 2, b1["hash_le"], [u2], T + 1200)
    u3 = name_op_tx("NAME_UPDATE", name, b"{}", u2, 0, POL2, [P2["sk"]], POL2)
    b3 = mine_block(H + 3, b2["hash_le"], [u3], T + 1800)
    reg = {"txid": sl.parse_raw_tx(fu)["txid"], "vout": 0}
    v = new_verifier()
    page = t2_page(name, reg, [hdr_entry(b) for b in (b0, b1, b2, b3)],
                   [upd_proof(b0, 0, nn), upd_proof(b1, 0, fu), upd_proof(b2, 0, tr), upd_proof(b3, 0, u2)])
    r2 = v.verify_tier2_name_history_page(page, POL2, expected_registration=reg)
    nn_blk = {"hash": h32("nnblk-" + label), "height": H - 20, "ntime": T - 12000}
    lin, rec, err = tier1_resolve(v, name, [(fu, b0), (tr, b1), (u2, b2), (u3, b3)], [(nn, nn_blk)], POL2, reg)
    t2_breaks = [u["slnk_frame"]["action"] for u in (r2.details or {}).get("verified_updates", []) if "slnk_frame" in u]
    t1_breaks = None if rec is None else [b["h_c"] for b in rec["_compromised_breaks"]]
    print(f"[{label}] OP_RETURN on the P1->P2 SIGHASH_ALL rotation: {opret.hex()}")
    print(f"    Tier-1 (real adapter lineage, history_truncated={lin.get('history_truncated')}) resolve_name -> "
          f"{'ADMIT' if err is None else 'REFUSE ' + err}; _compromised_breaks={t1_breaks}")
    print(f"    Tier-2 verify_tier2_name_history_page -> {r2.verdict} {r2.refusal_code}; authorized slnk frames={t2_breaks}")
    return (err, t1_breaks), (r2.verdict, r2.refusal_code, t2_breaks)


dig = h32("break-digest")
res = {}
res["valid-0x0b"] = scenario("valid-0x0b", sl.encode_opreturn(0x0B, dig, h_c=H + 1))
res["0x0b-hc-above-inclusion"] = scenario("0x0b-hc-above-inclusion", sl.encode_opreturn(0x0B, dig, h_c=H + 500))
res["0x0b-hc-below-registration"] = scenario("0x0b-hc-below-registration", sl.encode_opreturn(0x0B, dig, h_c=H - 1))
res["malformed-slnk"] = scenario("malformed-slnk", b"\x6a\x05SLNK\x0b\x02\x01\x02")
res["reserved-0x06"] = scenario("reserved-0x06", b"\x6a\x05SLNK\x06" + bytes([34]) + b"\x01" + bytes(32) + b"\x00")

# --- Core-side consequence of the same rule (Tier-1 only): a 0x0b break that also rotates the cold owner key is void.
print()
cases = load_cases()
import build_security_suite as bss  # noqa: E402
c = cases["d11-release-0x0b-break-exact-hc-closed"]
base = bss.execute_security_case(c)
cc = copy.deepcopy(c)
nm = cc["inputs"]["release"]["payload"]["issuer"]["name"]
u = cc["inputs"]["chain"]["names"][nm]["updates"][2]          # the owner-authored SIGHASH_ALL update carrying 0x0b
old = sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))
u["owner_policy"] = POL2                                          # same tx now also rotates owner_policy P1 -> P2
u["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", spk_of(POL2), name=nm.encode(), value=old["value"].encode()).hex()
rot = bss.execute_security_case(cc)
print("published vector d11-release-0x0b-break-exact-hc-closed (0x0b on a self-update)      ->", base)
print("same vector, the 0x0b update additionally rotates owner_policy (still SIGHASH_ALL)  ->", rot)

ok = (
    res["valid-0x0b"][0] == (None, []) and res["valid-0x0b"][1] == ("ADMIT", None, ["0x0b"])
    and all(res[k][0][0] is None and res[k][1][:2] == ("REFUSE", "TICKET_PROOF_INVALID")
            for k in ("0x0b-hc-above-inclusion", "0x0b-hc-below-registration", "malformed-slnk", "reserved-0x06"))
    and base == ("REFUSE", "CRED_ISSUER_CLOSED") and rot == ("ADMIT", None)
)
finish(ok, "SLNK frames on a SIGHASH_ALL owner_policy rotation are inert in Tier-1 (resolve_name ADMIT, 0x0b break ignored, "
           "release at h_anchor>=h_c ADMITs) but evaluated in Tier-2 (0x0b surfaced; bad h_c / malformed / reserved frame "
           "=> permanent TICKET_PROOF_INVALID)")
