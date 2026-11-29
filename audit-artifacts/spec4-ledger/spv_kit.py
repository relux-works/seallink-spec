#!/usr/bin/env python3
"""Shared builders for the spec4-ledger PoCs (audit of SealLink v1.0.0-draft.16).

Builds consensus-shaped Namecoin blocks (coinbase + BIP-141 witness commitment + txid/wtxid
Merkle trees), native SegWit name transactions (OP_NAME_NEW / OP_NAME_FIRSTUPDATE /
OP_NAME_UPDATE, nVersion 0x7100) with real BIP-143 ECDSA signatures, and
`seallink-tier2-name-history/1` pages. Nothing here patches the code under audit: every PoC
calls the unmodified `tools/seallink_ref.py` / `tools/seallink_verifier.py` /
`tools/nc_rpc_adapter.py` from this checkout.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

REGTEST_BITS = 0x207FFFFF
NAME_TX_VERSION = 0x7100
BLOCK_VERSION = 0x00010004  # chain_id 1, base version 4, no AuxPoW flag
NAME_COIN = 1_000_000  # 0.01 NMC locked in the name output


# --------------------------------------------------------------------------- keys / ECDSA

def key(label: str) -> tuple[bytes, str]:
    sk = sl.deterministic_privkey(label)
    return sk, sl.compressed_pubkey(sk)


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign(z32: bytes, sk: bytes, sighash_type: int = 0x01) -> bytes:
    """Deterministic strict-DER ECDSA signature + sighash byte (secp256k1)."""
    d = int.from_bytes(sk, "big")
    k = int.from_bytes(sl.sha256(b"spec4-ledger-poc:" + sk + z32), "big") % (sl._N - 1) + 1
    r_pt = sl._point_mul(sl._G, k)
    assert r_pt is not None
    r = r_pt[0] % sl._N
    s = (pow(k, sl._N - 2, sl._N) * (int.from_bytes(z32, "big") + r * d)) % sl._N
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash_type])


# --------------------------------------------------------------------------- raw transactions

Vin = tuple[bytes, int, bytes, int, list[bytes]]  # (prev_txid_le, prev_vout, script_sig, sequence, witness)


def raw_tx(version: int, vins: list[Vin], vouts: list[tuple[int, bytes]], locktime: int = 0) -> bytes:
    has_w = any(w for *_, w in vins)
    out = bytearray(struct.pack("<I", version))
    if has_w:
        out += b"\x00\x01"
    out += sl._encode_varint(len(vins))
    for ptx_le, pv, ss, seq, _w in vins:
        out += ptx_le + struct.pack("<I", pv) + sl._encode_varint(len(ss)) + ss + struct.pack("<I", seq)
    out += sl._encode_varint(len(vouts))
    for val, spk in vouts:
        out += struct.pack("<Q", val) + sl._encode_varint(len(spk)) + spk
    if has_w:
        for *_, w in vins:
            out += sl._encode_varint(len(w))
            for it in w:
                out += sl._encode_varint(len(it)) + it
    out += struct.pack("<I", locktime)
    return bytes(out)


def p2wpkh_spk(pk_hex: str) -> bytes:
    return sl.compile_script_policy({"kind": "key", "pk": pk_hex})[0]


def sign_p2wpkh_input(version: int, vins: list[Vin], vouts: list[tuple[int, bytes]], in_idx: int,
                      sk: bytes, pk_hex: str, value_sat: int, sighash_type: int = 0x01) -> list[bytes]:
    unsigned = sl.parse_raw_tx(raw_tx(version, [(a, b, c, d, []) for a, b, c, d, _ in vins], vouts))
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk_hex)) + b"\x88\xac"
    z = sl.compute_bip143_sighash(unsigned, in_idx, sc, value_sat, sighash_type)
    return [ecdsa_sign(z, sk, sighash_type), bytes.fromhex(pk_hex)]


def name_new_tx(owner_spk: bytes, name: str, rand: bytes, funding_tag: bytes = b"\x22") -> bytes:
    h20 = sl.hash160(rand + name.encode())
    spk = sl.encode_name_output("NAME_NEW", owner_spk, hash20=h20)
    # The funding input of NAME_NEW is irrelevant to every check under audit (it is hash-bound only).
    return raw_tx(NAME_TX_VERSION, [(funding_tag * 32, 0, b"", 0xFFFFFFFF, [])], [(NAME_COIN, spk)])


def firstupdate_tx(prev_raw: bytes, signer_sk: bytes, signer_pk: str, new_owner_spk: bytes, name: str,
                   rand: bytes, value: bytes, extra_outputs: list[tuple[int, bytes]] | None = None,
                   sighash_type: int = 0x01) -> bytes:
    prev = sl.parse_raw_tx(prev_raw)
    spk = sl.encode_name_output("NAME_FIRSTUPDATE", new_owner_spk, name=name.encode(), rand=rand, value=value)
    vouts = [(NAME_COIN, spk)] + list(extra_outputs or [])
    vins: list[Vin] = [(prev["txid_le"], 0, b"", 0xFFFFFFFF, [])]
    wit = sign_p2wpkh_input(NAME_TX_VERSION, vins, vouts, 0, signer_sk, signer_pk, NAME_COIN, sighash_type)
    return raw_tx(NAME_TX_VERSION, [(prev["txid_le"], 0, b"", 0xFFFFFFFF, wit)], vouts)


def update_tx(prev_raw: bytes, prev_vout: int, signer_sk: bytes, signer_pk: str, new_owner_spk: bytes,
              name: str, value: bytes, extra_outputs: list[tuple[int, bytes]] | None = None,
              sighash_type: int = 0x01) -> bytes:
    prev = sl.parse_raw_tx(prev_raw)
    spk = sl.encode_name_output("NAME_UPDATE", new_owner_spk, name=name.encode(), value=value)
    vouts = [(NAME_COIN, spk)] + list(extra_outputs or [])
    vins: list[Vin] = [(prev["txid_le"], prev_vout, b"", 0xFFFFFFFF, [])]
    wit = sign_p2wpkh_input(NAME_TX_VERSION, vins, vouts, 0, signer_sk, signer_pk,
                            prev["vout"][prev_vout]["value_sat"], sighash_type)
    return raw_tx(NAME_TX_VERSION, [(prev["txid_le"], prev_vout, b"", 0xFFFFFFFF, wit)], vouts)


# --------------------------------------------------------------------------- Merkle trees / blocks

def _merkle_levels(leaves_le: list[bytes]) -> list[list[bytes]]:
    levels = [list(leaves_le)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2:
            cur = cur + [cur[-1]]
        levels.append([sl.dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels


def merkle_root(leaves_le: list[bytes]) -> bytes:
    return _merkle_levels(leaves_le)[-1][0]


def merkle_branch(leaves_le: list[bytes], index: int) -> list[str]:
    """Bitcoin Merkle branch as big-endian hex strings (the wire form `verify_btc_merkle_branch` expects)."""
    out: list[str] = []
    idx = index
    for lvl in _merkle_levels(leaves_le)[:-1]:
        cur = lvl + [lvl[-1]] if len(lvl) % 2 else lvl
        out.append(cur[idx ^ 1][::-1].hex())
        idx >>= 1
    return out


def coinbase_tx(height: int, wtxids_le: list[bytes]) -> bytes:
    reserved = b"\x00" * 32
    w_root = merkle_root([b"\x00" * 32] + wtxids_le)
    commit = sl.dsha256(w_root + reserved)
    h_push = height.to_bytes(max(1, (height.bit_length() + 8) // 8), "little")
    script_sig = bytes([len(h_push)]) + h_push + b"\x00"
    return raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, script_sig, 0xFFFFFFFF, [reserved])],
                  [(50 * 100_000_000, b"\x51"), (0, b"\x6a\x24\xaa\x21\xa9\xed" + commit)])


def header_bytes(version: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int, nbits: int, nonce: int) -> bytes:
    return struct.pack("<I", version) + prev_hash_le + merkle_root_le + struct.pack("<III", ntime, nbits, nonce)


def mine(version: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int, nbits: int, start_nonce: int = 0) -> bytes:
    """Brute-force a nonce (only practical for regtest-grade targets; main-difficulty headers are pre-mined)."""
    target = sl.bits_to_target(nbits)
    nonce = start_nonce
    while True:
        hdr = header_bytes(version, prev_hash_le, merkle_root_le, ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
        nonce += 1


class Block:
    def __init__(self, height: int, prev_hash_le: bytes, ntime: int, txs_raw: list[bytes] | None = None,
                 nbits: int = REGTEST_BITS, version: int = BLOCK_VERSION, nonce: int | None = None) -> None:
        self.height = height
        self.txs_raw = list(txs_raw or [])
        parsed = [sl.parse_raw_tx(t) for t in self.txs_raw]
        self.coinbase_raw = coinbase_tx(height, [p["wtxid_le"] for p in parsed])
        cb = sl.parse_raw_tx(self.coinbase_raw)
        self.txids_le = [cb["txid_le"]] + [p["txid_le"] for p in parsed]
        self.wtxids_le = [b"\x00" * 32] + [p["wtxid_le"] for p in parsed]
        self.merkle_root_le = merkle_root(self.txids_le)
        if nonce is None:
            self.header = mine(version, prev_hash_le, self.merkle_root_le, ntime, nbits)
        else:
            self.header = header_bytes(version, prev_hash_le, self.merkle_root_le, ntime, nbits, nonce)
        self.hash_le = sl.dsha256(self.header)
        self.hash_hex = self.hash_le[::-1].hex()
        self.ntime = ntime
        self.nbits = nbits

    def header_entry(self) -> dict[str, Any]:
        return {"header_hex": self.header.hex(), "height": self.height}

    def proof(self, tx_pos: int, prevout_tx_raw: bytes) -> dict[str, Any]:
        """SegWitNameUpdateProof for the `tx_pos`-th non-coinbase tx (block tx_index = tx_pos + 1)."""
        idx = tx_pos + 1
        return {
            "block_hash": self.hash_hex,
            "block_header_hex": self.header.hex(),
            "block_height": self.height,
            "coinbase_merkle_branch": merkle_branch(self.txids_le, 0),
            "coinbase_tx_hex": self.coinbase_raw.hex(),
            "prevout_tx_hex": prevout_tx_raw.hex(),
            "tx_hex": self.txs_raw[tx_pos].hex(),
            "tx_index": idx,
            "txid_branch": merkle_branch(self.txids_le, idx),
            "wtxid_branch": merkle_branch(self.wtxids_le, idx),
            "wtxid_coinbase_branch": merkle_branch(self.wtxids_le, 0),
        }


def extend(chain: list[Block], n: int, *, step_s: int = 600, txs_at: dict[int, list[bytes]] | None = None,
           times: dict[int, int] | None = None) -> list[Block]:
    """Append `n` regtest blocks to `chain` (optionally placing txs / forcing timestamps at given heights)."""
    for _ in range(n):
        prev = chain[-1]
        h = prev.height + 1
        t = (times or {}).get(h, prev.ntime + step_s)
        chain.append(Block(h, prev.hash_le, t, (txs_at or {}).get(h)))
    return chain


def regtest_chain_start(height: int = 100, ntime: int = 1_800_000_000) -> list[Block]:
    return [Block(height, b"\x11" * 32, ntime)]


# --------------------------------------------------------------------------- pages / verifier

REGTEST_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def page(name: str, registration: dict[str, Any], headers: list[dict[str, Any]], updates: list[dict[str, Any]], *,
         network: str = "regtest", genesis: str = REGTEST_GENESIS, has_more: bool = False, limit: int = 64,
         **extra: Any) -> dict[str, Any]:
    pg: dict[str, Any] = {
        "genesis": genesis,
        "has_more": has_more,
        "headers": headers,
        "limit": limit,
        "name": name,
        "network": network,
        "registration": registration,
        "type": "seallink-tier2-name-history/1",
        "updates": updates,
    }
    pg.update(extra)
    return pg


def tier2_verifier(network: str = "regtest", genesis: str = REGTEST_GENESIS, **kw: Any) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network=network, pinned_genesis=genesis,
                            enabled_modules={"core", "artifact-notarization"}, **kw)


def slnk(action: int, commitment_hex: str = "ab" * 32) -> bytes:
    return sl.encode_opreturn(action, commitment_hex)


def banner(title: str) -> None:
    print("=" * 100)
    print(title)
    print("=" * 100)


def verdict(res: sv.VerifierResult) -> str:
    return f"{res.verdict}/{res.refusal_code}"
