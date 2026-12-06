#!/usr/bin/env python3
"""Synthetic, fully consensus-valid regtest Tier-2 page builder (slice T, clean-room).

Builds real transactions (BIP-143 ECDSA signatures from fixed test keys), real blocks (coinbase
+ one name tx, BIP-141 witness commitment, PoW ground against regtest nBits 0x207fffff) and a
`seallink-tier2-name-history/1` page, so that scenarios that no published vector covers can be
run through the clean-room verifier t2verify.py.  Deterministic and offline.
"""
import struct, hashlib
import t2lib as L

def priv(tag):  # deterministic test key
    return int.from_bytes(hashlib.sha256(b"slice-T-key/" + tag.encode()).digest(), "big") % L.N or 1

def pub(d):
    x, y = L._aff(L._jmul(d, L.G))
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

def der(r, s):
    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80: b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body

def sign(d, h32, hashtype):
    z = int.from_bytes(h32, "big")
    k = int.from_bytes(hashlib.sha256(d.to_bytes(32, "big") + h32 + b"k").digest(), "big") % L.N or 1
    R = L._aff(L._jmul(k, L.G)); r = R[0] % L.N
    s = (L._inv(k, L.N) * (z + r * d)) % L.N
    if s > L.N // 2: s = L.N - s
    return der(r, s) + bytes([hashtype])

def p2wpkh(pk): return b"\x00\x14" + L.hash160(pk)
def push(b):
    n = len(b)
    if n == 0: return b"\x00"
    if n <= 75: return bytes([n]) + b
    if n <= 255: return b"\x4c" + bytes([n]) + b
    return b"\x4d" + struct.pack("<H", n) + b

def name_new(hash20, tail): return b"\x51" + push(hash20) + b"\x6d" + tail
def name_firstupdate(name, rand, value, tail): return b"\x52" + push(name) + push(rand) + push(value) + b"\x6d\x6d" + tail
def name_update(name, value, tail, run=b"\x6d\x75"): return b"\x53" + push(name) + push(value) + run + tail

def ser_tx(version, vin, vout, locktime=0, witness=True):
    nw = L.ser_tx_nonwit(version, vin, vout, locktime)
    if not witness or not any(x["witness"] for x in vin): return nw
    out = struct.pack("<I", version) + b"\x00\x01" + nw[4:-4]
    for x in vin:
        out += L.ser_varint(len(x["witness"])) + b"".join(L.ser_varint(len(w)) + w for w in x["witness"])
    return out + struct.pack("<I", locktime)

def mk_in(prev_txid, prev_vout, seq=0xfffffffe):
    return {"prev_txid": prev_txid, "prev_vout": prev_vout, "script_sig": b"", "sequence": seq, "witness": []}

def sign_p2wpkh_input(version, vin, vout, idx, d, amount, hashtype=1):
    pk = pub(d)
    tx = {"version": version, "vin": vin, "vout": vout, "locktime": 0}
    sc = b"\x76\xa9\x14" + L.hash160(pk) + b"\x88\xac"
    h = L.bip143_sighash(tx, idx, sc, amount, hashtype)
    vin[idx]["witness"] = [sign(d, h, hashtype), pk]

class Chain:
    """Minimal regtest chain: genesis + one name tx per block (tx_index 1)."""
    BITS = 0x207fffff
    def __init__(self, t0=1795220000):
        self.headers = []; self.t = t0
        g = self._mine(1, "00" * 32, b"\x00" * 32, 0)
        self.genesis = g["hash"]
    def _mine(self, version, prev, mroot_le, height):
        tgt = L.bits_to_target(self.BITS)
        for nonce in range(1 << 20):
            h80 = struct.pack("<I", version) + bytes.fromhex(prev)[::-1] + mroot_le + struct.pack("<III", self.t, self.BITS, nonce)
            if int.from_bytes(L.sha256d(h80), "little") <= tgt:
                rec = {"height": height, "header_hex": h80.hex(), "hash": L.sha256d(h80)[::-1].hex(), "time": self.t}
                self.headers.append(rec); self.t += 60
                return rec
        raise RuntimeError("no nonce")
    def add_block(self, txraw):
        height = len(self.headers)
        tx = L.parse_tx(txraw)
        reserved = b"\x00" * 32
        wroot = L.sha256d(b"\x00" * 32 + L.sha256d(tx["full"]))
        com = L.sha256d(wroot + reserved)
        cb_vin = [{"prev_txid": "00" * 32, "prev_vout": 0xffffffff, "script_sig": bytes([1, height & 0xff]) + b"\x00" * 3 + b"T",
                   "sequence": 0xffffffff, "witness": [reserved]}]
        cb_vout = [{"value": 50 * 10**8, "spk": b"\x00\x14" + b"\x11" * 20},
                   {"value": 0, "spk": bytes.fromhex("6a24aa21a9ed") + com}]
        cb_raw = ser_tx(2, cb_vin, cb_vout)
        cb = L.parse_tx(cb_raw)
        cb_le = L.sha256d(cb["nonwit"]); tx_le = L.sha256d(tx["nonwit"])
        mroot = L.sha256d(cb_le + tx_le)
        hdr = self._mine(0x00010004, self.headers[-1]["hash"], mroot, height)
        upd = {"block_height": height, "block_hash": hdr["hash"], "block_header_hex": hdr["header_hex"], "tx_index": 1,
               "tx_hex": txraw.hex(), "coinbase_tx_hex": cb_raw.hex(),
               "coinbase_merkle_branch": [tx_le[::-1].hex()], "txid_branch": [cb_le[::-1].hex()],
               "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [L.sha256d(tx["full"])[::-1].hex()]}
        return upd, tx
    def headers_wire(self, lo=0, hi=None):
        hi = len(self.headers) - 1 if hi is None else hi
        return [{"height": h["height"], "header_hex": h["header_hex"]} for h in self.headers[lo:hi + 1]]

def slnk_0x0b(h_c, digest=b"\x42" * 32):
    body = b"\x01" + digest + struct.pack("<Q", h_c) + b"\x00"
    return b"\x6a\x05SLNK\x0b" + bytes([len(body)]) + body

def slnk_frame(action, body):
    return b"\x6a\x05SLNK" + bytes([action, len(body)]) + body

def build_history(name=b"id/slice-t", steps=None, value=b"{}", fu_extra_outputs=None):
    """steps: list of dicts {kind: 'self'|'transfer', key_from, key_to, hashtype, frame_hc} applied after a
    self-funded FIRSTUPDATE by steps[0]['key_from'].  Returns (chain, updates, txs, meta)."""
    ch = Chain(); V = 0x7100; amt = 1_000_000
    owner = steps[0]["key_from"]; d0 = priv(owner); pk0 = pub(d0)
    rand = b"\x07" * 20
    # funding NAME_NEW (not block-included; only its tx is needed as prevout_tx)
    nn_vin = [mk_in("ab" * 32, 0)]; nn_vout = [{"value": amt, "spk": name_new(L.hash160(rand + name), p2wpkh(pk0))}]
    sign_p2wpkh_input(V, nn_vin, nn_vout, 0, d0, 5_000_000)
    nn_raw = ser_tx(V, nn_vin, nn_vout); nn = L.parse_tx(nn_raw)
    fu_vin = [mk_in(nn["txid"], 0)]; fu_vout = [{"value": amt, "spk": name_firstupdate(name, rand, value, p2wpkh(pk0))}] + list(fu_extra_outputs or [])
    sign_p2wpkh_input(V, fu_vin, fu_vout, 0, d0, amt)
    fu_raw = ser_tx(V, fu_vin, fu_vout)
    upd, fu = ch.add_block(fu_raw); upd["prevout_tx_hex"] = nn_raw.hex()
    updates = [upd]; prev_raw = fu_raw; prev = fu; cur_key = owner; meta = {"reg_h": upd["block_height"], "heights": [upd["block_height"]]}
    for st in steps:
        d = priv(cur_key); to_key = st.get("key_to", cur_key) if st["kind"] == "transfer" else cur_key
        vout = [{"value": amt, "spk": name_update(name, st.get("value", value), p2wpkh(pub(priv(to_key))))}]
        if st.get("frame_hc") is not None: vout.append({"value": 0, "spk": slnk_0x0b(st["frame_hc"])})
        vin = [mk_in(prev["txid"], 0)]
        sign_p2wpkh_input(V, vin, vout, 0, d, amt, st.get("hashtype", 1))
        raw = ser_tx(V, vin, vout)
        u, t = ch.add_block(raw); u["prevout_tx_hex"] = prev_raw.hex()
        updates.append(u); prev_raw = raw; prev = t; cur_key = to_key; meta["heights"].append(u["block_height"])
    meta["final_key"] = cur_key; meta["registration"] = {"txid": fu["txid"], "vout": 0}
    return ch, updates, meta

def page(ch, name, meta, updates, has_more=False, next_cursor=None, lo=0, hi=None, limit=64, cursor=None):
    p = {"type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": ch.genesis, "name": name,
         "registration": meta["registration"], "limit": limit, "headers": ch.headers_wire(lo, hi), "updates": updates, "has_more": has_more}
    if next_cursor is not None: p["next_cursor"] = next_cursor
    if cursor is not None:
        p.update({"cursor_txid": cursor["txid"], "cursor_vout": cursor["vout"], "cursor_height": cursor["height"]})
    return p

def to_legacy_proof(upd):
    """Present a SegWit update as LegacyFirstUpdateProof: strip witness (txid unchanged), drop wtxid branches."""
    t = L.parse_tx(bytes.fromhex(upd["tx_hex"]))
    u = {k: v for k, v in upd.items() if k not in ("wtxid_branch", "wtxid_coinbase_branch")}
    u["tx_hex"] = t["nonwit"].hex(); u["proof_kind"] = "legacy_firstupdate"
    return u
