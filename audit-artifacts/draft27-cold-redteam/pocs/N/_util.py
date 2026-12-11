"""Shared helpers for surface-N PoCs (draft.27 cold red-team, Phase 2).

Builds regtest-style Namecoin Tier-2 SPV material (headers with real regtest PoW,
coinbase + BIP-141 witness commitment, txid/wtxid Merkle branches, consensus
BIP-143 P2WPKH / P2WSH m-of-n witnesses) and ChainView fixtures, and drives them
through the UNMODIFIED reference verifier in tools/.  Reuses the repo's own
builder primitives from tools/build_draft11_suite.py (read-only import).

Never edits any repository file.
"""
from __future__ import annotations

import copy
import os
import struct
import sys
from typing import Any, Callable

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.dirname(HERE)
if POCS not in sys.path:
    sys.path.insert(0, POCS)

import _harness as H  # noqa: E402

sl = H.sl
sv = H.sv
import build_draft11_suite as bd11  # noqa: E402  (repo builder helpers, read-only)

GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
NBITS_RT = 0x207FFFFF
HDR_VER = (0x0001 << 16) | 4  # Namecoin chain_id = 1, base version 4 (regtest h >= 1)
GEN_TIME = 1296688602
NAME_LOCK = 1_000_000


def genesis_header() -> bytes:
    hdr = struct.pack(
        "<I32s32sIII",
        1,
        b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        GEN_TIME,
        NBITS_RT,
        2,
    )
    assert sl.dsha256(hdr)[::-1].hex() == GENESIS_REGTEST
    return hdr


def h32(label: str) -> str:
    return sl.sha256(f"N-poc-hex:{label}".encode("utf-8")).hex()


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"N-poc:{label}")
    return {"sk": sk, "comp": sl.compressed_pubkey(sk), "xonly": sl.xonly_pubkey(sk)}


def pol_key(k: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "key", "pk": k["comp"]}


def pol_ms(m: int, keys: list[dict[str, Any]]) -> dict[str, Any]:
    return {"kind": "multisig", "m": m, "pks": sorted(k["comp"] for k in keys)}


def spk(pol: dict[str, Any]) -> bytes:
    return sl.compile_script_policy(pol)[0]


def wscript(pol: dict[str, Any]) -> bytes | None:
    return sl.compile_script_policy(pol)[1]


def script_code(pol: dict[str, Any]) -> bytes:
    if pol["kind"] == "key":
        return b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pol["pk"])) + b"\x88\xac"
    ws = wscript(pol)
    assert ws is not None
    return ws


def ecdsa(msg32: bytes, sk: bytes, *, sighash_byte: int = 0x01, high_s: bool = False, nonce_tag: bytes = b"") -> bytes:
    """BIP-66 DER ECDSA (+sighash byte).  nonce_tag != b"" yields a different (still valid) nonce."""
    if not nonce_tag:
        return bd11._ecdsa_sign_bip66(msg32, sk, high_s=high_s, sighash_byte=sighash_byte)
    d = int.from_bytes(sk, "big")
    z = int.from_bytes(msg32, "big")
    k = int.from_bytes(sl.sha256(b"N-poc-k:" + nonce_tag + sk + msg32), "big") % (sl._N - 1) + 1
    r = sl._point_mul(sl._G, k)[0] % sl._N
    s = (pow(k, sl._N - 2, sl._N) * (z + r * d)) % sl._N
    if s > sl._N // 2:
        s = sl._N - s

    def _der_int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash_byte])


def enc_tx(version: int, vins: list[dict[str, Any]], vouts: list[tuple[int, bytes]], witnesses: list[list[bytes]] | None = None) -> bytes:
    return bd11._encode_raw_tx(version, vins, vouts, witnesses=witnesses)


def name_out(op: str, owner_spk: bytes, name: str, value: bytes, rand: bytes | None = None) -> bytes:
    if op == "NAME_FIRSTUPDATE":
        return sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=name.encode(), rand=rand, value=value)
    return sl.encode_name_output("NAME_UPDATE", owner_spk, name=name.encode(), value=value)


def sighash(unsigned_raw: bytes, in_idx: int, sc: bytes, value: int, sht: int = 0x01) -> bytes:
    return sl.compute_bip143_sighash(sl.parse_raw_tx(unsigned_raw), in_idx, sc, value, sht)


def honest_witness(pol: dict[str, Any], sks: list[bytes], unsigned_raw: bytes, value: int, *, sht: int = 0x01, in_idx: int = 0) -> list[bytes]:
    sh = sighash(unsigned_raw, in_idx, script_code(pol), value, sht)
    if pol["kind"] == "key":
        return [ecdsa(sh, sks[0], sighash_byte=sht), bytes.fromhex(pol["pk"])]
    # sigs MUST follow pubkey order of the (sorted) witnessScript
    pk_of = {sl.compressed_pubkey(sk): sk for sk in sks}
    ordered = [pk_of[pk] for pk in pol["pks"] if pk in pk_of]
    return [b""] + [ecdsa(sh, sk, sighash_byte=sht) for sk in ordered] + [wscript(pol)]


class NameTx:
    """A raw name transaction with its prevout raw tx (needed for Tier-2 prevout_tx_hex)."""

    def __init__(self, raw: bytes, prev_raw: bytes):
        self.raw = raw
        self.prev_raw = prev_raw
        self.p = sl.parse_raw_tx(raw)
        self.txid = self.p["txid"]


def make_firstupdate(label: str, name: str, owner_pol: dict[str, Any], owner_sks: list[bytes], value: bytes = b"{}", *, registrar: dict[str, Any] | None = None) -> NameTx:
    """Self-funded (or registrar-funded when `registrar` key given) OP_NAME_NEW -> OP_NAME_FIRSTUPDATE."""
    rand = sl.sha256(f"N-poc-rand-{label}".encode())[:20]
    h20 = sl.hash160(rand + name.encode())
    new_owner_spk = spk(owner_pol)
    fund_pol = pol_key(registrar) if registrar is not None else owner_pol
    nn_raw = enc_tx(
        0x7100,
        [{"prev_txid": h32(f"fund-{label}"), "prev_vout": 0, "script_sig": b"\x01\x01"}],
        [(NAME_LOCK, sl.encode_name_output("NAME_NEW", spk(fund_pol), hash20=h20)), (500_000, b"\x00\x14" + b"\x22" * 20)],
    )
    nn = sl.parse_raw_tx(nn_raw)
    vins = [{"prev_txid": nn["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    vouts = [(NAME_LOCK, name_out("NAME_FIRSTUPDATE", new_owner_spk, name, value, rand)), (400_000, b"\x00\x14" + b"\x33" * 20)]
    unsigned = enc_tx(0x7100, vins, vouts)
    wit = honest_witness(fund_pol, [registrar["sk"]] if registrar is not None else owner_sks, unsigned, NAME_LOCK)
    return NameTx(enc_tx(0x7100, vins, vouts, witnesses=[wit]), nn_raw)


def make_update(
    prev: NameTx,
    name: str,
    new_owner_pol: dict[str, Any],
    value: bytes,
    *,
    prev_vout: int = 0,
    witness_fn: Callable[[bytes, int], list[bytes]],
    opreturns: list[bytes] | None = None,
    new_spk_override: bytes | None = None,
) -> NameTx:
    """OP_NAME_UPDATE spending (prev.txid, prev_vout); witness_fn(unsigned_raw, prev_value) builds the witness."""
    prev_val = prev.p["vout"][prev_vout]["value_sat"]
    vins = [{"prev_txid": prev.txid, "prev_vout": prev_vout, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    out_spk = new_spk_override if new_spk_override is not None else spk(new_owner_pol)
    vouts: list[tuple[int, bytes]] = [(NAME_LOCK, name_out("NAME_UPDATE", out_spk, name, value))]
    for o in opreturns or []:
        vouts.append((0, o))
    unsigned = enc_tx(0x7100, vins, vouts)
    wit = witness_fn(unsigned, prev_val)
    return NameTx(enc_tx(0x7100, vins, vouts, witnesses=[wit]), prev.raw)


def mine_header(prev_hdr: bytes, merkle_le: bytes, ntime: int, *, version: int = HDR_VER, nbits: int = NBITS_RT) -> bytes:
    tgt = sl.bits_to_target(nbits)
    prev_le = sl.dsha256(prev_hdr)
    for nonce in range(1 << 20):
        cand = struct.pack("<I", version) + prev_le + merkle_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(cand), "little") <= tgt:
            return cand
    raise RuntimeError("mining failed")


class Chain:
    """A regtest header chain (genesis at height 0) with blocks carrying arbitrary name txs."""

    def __init__(self, headers: list[bytes] | None = None, *, t0: int = GEN_TIME, dt: int = 600):
        self.headers: list[bytes] = list(headers) if headers else [genesis_header()]
        self.proofs: dict[str, dict[str, Any]] = {}  # txid -> SegWitNameUpdateProof
        self.dt = dt
        self.t0 = t0

    def fork(self, at_height: int) -> "Chain":
        """New chain sharing headers[0..at_height] (a private branch from that block)."""
        c = Chain(self.headers[: at_height + 1], t0=self.t0, dt=self.dt)
        c.proofs = {k: v for k, v in self.proofs.items() if v["block_height"] <= at_height}
        return c

    @property
    def tip(self) -> int:
        return len(self.headers) - 1

    def time_of(self, h: int) -> int:
        return struct.unpack("<I", self.headers[h][68:72])[0]

    def add_block(self, txs: list[NameTx] | None = None, *, ntime: int | None = None, tag: str = "") -> int:
        txs = txs or []
        height = len(self.headers)
        if ntime is None:
            ntime = self.time_of(height - 1) + self.dt
        parsed = [t.p for t in txs]
        wtx = [b"\x00" * 32] + [p["wtxid_le"] for p in parsed]
        wroot, wbr = bd11._btc_merkle_root_and_branches(wtx)
        wres = b"\x00" * 32
        cb_raw = enc_tx(
            2,
            [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x03" + struct.pack("<I", height)[:3] + b"Npoc" + tag.encode()}],
            [(5_000_000_000, b"\x00\x14" + b"\x55" * 20), (0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot + wres))],
            witnesses=[[wres]],
        )
        cbp = sl.parse_raw_tx(cb_raw)
        troot, tbr = bd11._btc_merkle_root_and_branches([cbp["txid_le"]] + [p["txid_le"] for p in parsed])
        hdr = mine_header(self.headers[-1], troot, ntime)
        self.headers.append(hdr)
        bhash = sl.dsha256(hdr)[::-1].hex()
        for i, t in enumerate(txs):
            self.proofs[t.txid] = {
                "block_hash": bhash,
                "block_header_hex": hdr.hex(),
                "block_height": height,
                "coinbase_merkle_branch": tbr[0],
                "coinbase_tx_hex": cb_raw.hex(),
                "prevout_tx_hex": t.prev_raw.hex(),
                "tx_hex": t.raw.hex(),
                "tx_index": i + 1,
                "txid_branch": tbr[i + 1],
                "wtxid_branch": wbr[i + 1],
                "wtxid_coinbase_branch": wbr[0],
            }
        return height

    def add_empty(self, n: int) -> None:
        for _ in range(n):
            self.add_block([])

    def header_entries(self, lo: int, hi: int) -> list[dict[str, Any]]:
        return [{"header_hex": self.headers[h].hex(), "height": h} for h in range(lo, hi + 1)]

    def block_hash(self, h: int) -> str:
        return sl.dsha256(self.headers[h])[::-1].hex()

    def checkpoint(self, h: int) -> dict[str, Any]:
        """TrustedHeaderCheckpoint for headers[h] (what an honest local header-syncer would hold)."""
        r11 = [self.time_of(x) for x in range(max(0, h - 10), h + 1)]
        return {
            "block_hash": self.block_hash(h),
            "epoch_start_time": self.time_of(0),
            "height": h,
            "nbits_hex": f"{NBITS_RT:08x}",
            "recent_11_times": r11,
        }


def page(
    name: str,
    registration: dict[str, Any],
    headers: list[dict[str, Any]],
    updates: list[dict[str, Any]],
    *,
    has_more: bool = False,
    limit: int = 16,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    pg: dict[str, Any] = {
        "genesis": GENESIS_REGTEST,
        "has_more": has_more,
        "headers": headers,
        "limit": limit,
        "name": name,
        "network": "regtest",
        "registration": registration,
        "type": "seallink-tier2-name-history/1",
        "updates": updates,
    }
    if extra:
        pg.update(extra)
    return pg


def t2_case(page_obj: dict[str, Any], expected_owner_policy: dict[str, Any], **inputs: Any) -> dict[str, Any]:
    inp = {
        "expected_owner_policy": expected_owner_policy,
        "page": page_obj,
        "pinned_genesis": GENESIS_REGTEST,
        "pinned_network": "regtest",
    }
    inp.update(inputs)
    return {"id": "N-poc-adhoc", "runner": "tier2_name_history", "module": "artifact-notarization", "inputs": inp}


def t2_verifier() -> Any:
    """Same Tier1Verifier construction as build_security_suite.execute_security_case for these cases."""
    return sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=GENESIS_REGTEST,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=["core", "artifact-notarization"],
    )


def t2_details(case_obj: dict[str, Any]) -> Any:
    """Direct call (same arguments as the tier2_name_history runner) to read VerifierResult.details."""
    inp = case_obj["inputs"]
    return t2_verifier().verify_tier2_name_history_page(
        copy.deepcopy(inp["page"]),
        inp["expected_owner_policy"],
        trusted_checkpoint=inp.get("trusted_checkpoint"),
        expected_cursor=inp.get("expected_cursor"),
        expected_registration=inp.get("expected_registration"),
        current_time=inp.get("current_time"),
        max_tip_age_seconds=int(inp.get("max_tip_age_seconds", 5400)),
        minimum_chainwork=int(inp.get("minimum_chainwork", 0)),
        allow_unresolved_voluntary_rebind=inp.get("allow_unresolved_voluntary_rebind", False),
        require_writer=inp.get("require_writer", False),
        require_custody_chain=inp.get("require_custody_chain", False),
        at_height=inp.get("at_height"),
    )


def run(case_obj: dict[str, Any]) -> tuple[str, str | None]:
    return H.run(copy.deepcopy(case_obj))


# =================================================================================================
# Tier-1 ChainView fixtures (the verifier's OWN node view), built with the repo's own fixture
# helpers (sv.make_name_history + build_refusal_matrix.normalize_chain_fixture), exactly like the
# published vector builders do for ADMIT-shaped snapshots.
# =================================================================================================
import build_refusal_matrix as rm  # noqa: E402

GENESIS_MAIN = rm.GENESIS_MAIN


def opret_0x0b(name: str, reg: dict[str, Any], role: str, comp_pol: dict[str, Any] | None, name_input: dict[str, Any], h_c: int, *, log_id: str | None = None) -> str:
    brk: dict[str, Any] = {
        "genesis": GENESIS_MAIN, "h_c": h_c, "issuer": {"name": name, "registration": reg},
        "name_input": name_input, "role": role, "type": "seallink-credential-break/1",
    }
    if comp_pol is not None:
        brk["compromised_policy"] = comp_pol
    if log_id is not None:
        brk["log_id"] = log_id
    return sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()


class T1Issuer:
    """A credential issuer `id/<tag>-iss` with link.cred = role key, plus extra owner updates."""

    def __init__(self, tag: str, owner_pol: dict[str, Any], *, first_height: int = 748000, update_height: int = 749000):
        self.tag = tag
        self.fx0 = rm._base_invocation_fixture()
        self.name = f"id/{tag}-iss"
        self.reg = {"txid": h32(f"{tag}-reg"), "vout": 0}
        self.owner_pol = owner_pol
        self.role = kp(f"{tag}-role")
        self.role_pol = {"m": 1, "pks": [self.role["xonly"]]}
        self.extra: list[dict[str, Any]] = []
        self.first_height, self.update_height = first_height, update_height
        self.creds: dict[str, tuple[str, dict[str, Any], int]] = {}

    def last_txid(self) -> str:
        if self.extra:
            return self.extra[-1]["txid"]
        return sl.sha256(f"seallink-upd1:{self.name}:{self.reg['txid']}".encode("utf-8")).hex()

    def add_update(self, label: str, height: int, value: Any, **kw: Any) -> dict[str, Any]:
        eu = {"txid": h32(f"{self.tag}-{label}"), "confirmed_height": height, "value": value}
        eu.update(kw)
        self.extra.append(eu)
        return eu

    def cred(self, label: str, anchor_height: int, *, signer: dict[str, Any] | None = None, owner_pol: dict[str, Any] | None = None, role_pol: dict[str, Any] | None = None) -> None:
        s = signer or self.role
        pin = {"name": self.name, "owner_policy": owner_pol or self.owner_pol, "registration": self.reg, "role_policy": role_pol or {"m": 1, "pks": [s["xonly"]]}}
        env = sl.sign_envelope(
            {
                "claims": {"label": label}, "credential_kind": "org.seallink/membership-v1",
                "genesis": GENESIS_MAIN, "issued_at": self.fx0["chain"]["now"] - 10,
                "issuer": pin, "lifecycle": "eternal", "network": "main",
                "not_after_height": 760000, "not_before_height": 749000,
                "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": self.fx0["_alice_owner_pol"], "registration": self.fx0["_alice_reg"]}},
                "type": "seallink-credential/1",
            },
            [s["sk"]],
        )
        self.creds[label] = (h32(f"{self.tag}-0x09-{label}"), env, anchor_height)

    def chain(self, mutate: Callable[[dict[str, Any]], None] | None = None, **mnh_kw: Any) -> dict[str, Any]:
        ch = copy.deepcopy(self.fx0["chain"])
        ch["names"][self.name] = sv.make_name_history(
            self.name, self.reg, self.owner_pol, {"link": {"cred": self.role["xonly"]}},
            first_height=self.first_height, update_height=self.update_height, extra_updates=copy.deepcopy(self.extra), **mnh_kw,
        )
        if mutate is not None:
            mutate(ch["names"][self.name])
        for _lbl, (atx, env, ah) in self.creds.items():
            ch["txs"][atx] = {"confirmed_height": ah, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(env)).hex(), "outputs": {}}
        rm.normalize_chain_fixture(ch, wire_context={"chain": ch}, upgrade_witness_w=True, strip_bare_opreturn=True)
        return ch

    def cred_case(self, label: str, chain: dict[str, Any] | None = None, **extra_inputs: Any) -> dict[str, Any]:
        atx, env, _ = self.creds[label]
        inp = {"anchor_txid": atx, "chain": copy.deepcopy(chain) if chain is not None else self.chain(), "credential": copy.deepcopy(env)}
        inp.update(extra_inputs)
        return {"id": f"N-poc-{self.tag}-{label}", "runner": "credential", "inputs": inp}

    def resolve(self, chain: dict[str, Any], *, at_height: int | None = None, expected_owner_policy: dict[str, Any] | None = None, **kw: Any):
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
        return v.resolve_name(self.name, sv.ChainView(copy.deepcopy(chain)), expected_owner_policy=expected_owner_policy or self.owner_pol,
                              expected_registration=self.reg, at_height=at_height, **kw)


def advance_tip(ch: dict[str, Any], new_h: int, tag: str = "adv") -> None:
    """Move a ChainView's active tip to new_h with a consistent tip hash / bracket / peers (verifier's own node)."""
    th = h32(f"tip-{tag}-{new_h}")
    rm.sync_chain_tip(ch, height=new_h, tip_hash=th)
    if isinstance(ch.get("blocks"), dict):
        ch["blocks"][th] = new_h
    for p in ch.get("comparison_peers", []) or []:
        if isinstance(p, dict):
            p["height"] = new_h
            p["hash_at_tip"] = th
