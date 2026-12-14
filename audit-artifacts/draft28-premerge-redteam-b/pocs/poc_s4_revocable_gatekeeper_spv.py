#!/usr/bin/env python3
"""Phase-2 Surface S4 Part 3: Empirical public-API verification of
H-S4-09, H-S4-06 (= H-S2-01), H-S4-13 (all 5 parts), NB-S4-05, NB-S4-06.
Strict Draft 2020-12 jsonschema active; PUBLIC APIs only; ZERO monkey-patching."""
import copy
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from lib_s4_common import (
    DER_SIG_ALL,
    GEN,
    H,
    NET,
    WT,
    add_name_history,
    add_tx,
    make_base_chain,
    make_key,
    make_opret,
    make_w_input,
    sign_bip340,
    sl,
    sv,
)

import jsonschema
assert hasattr(jsonschema, "Draft202012Validator"), "jsonschema Draft202012Validator MUST be active!"


MODS = frozenset({"core", "artifact-notarization"})


def new_verifier(*, net: str = NET, genesis: str = GEN, min_depth: int = 1) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network=net,
        pinned_genesis=genesis,
        operator_min_depth=min_depth,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=MODS,
    )


# ---------------------------------------------------------------------------
# Pure-public-API regtest Bitcoin/Namecoin serialization & Tier-2 SPV helpers
# ---------------------------------------------------------------------------
REGTEST_GEN = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
REGTEST_NBITS = 0x207FFFFF


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _ser_tx(version: int, vins: list[dict], vouts: list[tuple[int, bytes]],
            *, witness: list[list[bytes]] | None = None, locktime: int = 0) -> bytes:
    has_wit = witness is not None
    out = bytearray(struct.pack("<I", version))
    if has_wit:
        out += b"\x00\x01"
    out += _varint(len(vins))
    for v in vins:
        out += bytes.fromhex(v["prev_txid"])[::-1]
        out += struct.pack("<I", v["prev_vout"])
        ss = v.get("script_sig", b"")
        out += _varint(len(ss)) + ss
        out += struct.pack("<I", v.get("sequence", 0xFFFFFFFF))
    out += _varint(len(vouts))
    for val, spk in vouts:
        out += struct.pack("<Q", val) + _varint(len(spk)) + spk
    if has_wit:
        for w in witness:
            out += _varint(len(w))
            for item in w:
                out += _varint(len(item)) + item
    out += struct.pack("<I", locktime)
    return bytes(out)


def _mine_regtest_header(version: int, prev_hash_hex: str, merkle_root_le: bytes,
                         ntime: int, nbits: int = REGTEST_NBITS) -> tuple[str, str]:
    prev_le = bytes.fromhex(prev_hash_hex)[::-1]
    target = sl.bits_to_target(nbits)
    for nonce in range(100000):
        hdr = struct.pack("<I", version) + prev_le + merkle_root_le + struct.pack("<III", ntime, nbits, nonce)
        bhash_le = sl.dsha256(hdr)
        if int.from_bytes(bhash_le, "little") <= target:
            return hdr.hex(), bhash_le[::-1].hex()
    raise RuntimeError("failed to mine regtest header")


def _btc_merkle_root_and_branch(leaves_le: list[bytes], idx: int) -> tuple[bytes, list[str]]:
    layer = list(leaves_le)
    branch: list[str] = []
    pos = idx
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        sib = layer[pos ^ 1]
        branch.append(sib[::-1].hex())
        nxt = []
        for i in range(0, len(layer), 2):
            nxt.append(sl.dsha256(layer[i] + layer[i + 1]))
        layer = nxt
        pos >>= 1
    return layer[0], branch


def _make_coinbase_with_wtxid(height: int, wtxid_leaves_le: list[bytes]) -> tuple[bytes, bytes, list[str]]:
    # wtxid_leaves_le[0] MUST be 32 zero bytes; len >= 2
    wrv = b"\x00" * 32
    wroot_le, cb_wbranch = _btc_merkle_root_and_branch(wtxid_leaves_le, 0)
    wcommit = sl.dsha256(wroot_le + wrv)
    commit_spk = bytes.fromhex("6a24aa21a9ed") + wcommit
    # Pad coinbase scriptSig so non-witness length is never 64 bytes
    h_bytes = struct.pack("<I", height)
    cb_ss = bytes([len(h_bytes)]) + h_bytes + b"seallink-p2-regtest-cb-pad-000000"
    cb_raw = _ser_tx(
        1,
        [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": cb_ss}],
        [(50_0000_0000, bytes.fromhex("0014" + "11" * 20)), (0, commit_spk)],
        witness=[[wrv]],
    )
    cb_parsed = sl.parse_raw_tx(cb_raw)
    return cb_raw, bytes.fromhex(cb_parsed["txid"])[::-1], cb_wbranch


def _make_empty_regtest_block(height: int, prev_hash_hex: str, ntime: int) -> tuple[str, str]:
    cb_ss = struct.pack("<BI", 4, height) + b"empty-regtest-blk-pad-00000000000"
    cb_raw = _ser_tx(
        1,
        [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": cb_ss}],
        [(50_0000_0000, bytes.fromhex("0014" + "11" * 20))],
    )
    cb_txid_le = bytes.fromhex(sl.parse_raw_tx(cb_raw)["txid"])[::-1]
    ver = (1 << 16) | 4  # chain_id=1, base_ver=4
    return _mine_regtest_header(ver, prev_hash_hex, cb_txid_le, ntime)


def _load_regtest_genesis_header() -> dict:
    # Reuse the exact real Namecoin regtest genesis block header from conformance-02
    d = json.loads((WT / "vectors" / "security-conformance-02-logs-contracts-spv.json").read_text())
    for c in d["cases"]:
        if c["id"] == "d21-fix28-t2-page1-valid-admit":
            h0 = copy.deepcopy(c["inputs"]["page"]["headers"][0])
            assert h0["height"] == 0
            return h0
    raise RuntimeError("genesis vector missing")


def _ec_secp256k1_mul(k: int) -> tuple[int, int]:
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
    def _add(p1, p2):
        if p1 is None: return p2
        if p2 is None: return p1
        x1, y1 = p1; x2, y2 = p2
        if x1 == x2:
            if (y1 + y2) % P == 0: return None
            lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
        else:
            lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
        x3 = (lam * lam - x1 - x2) % P
        return (x3, (lam * (x1 - x3) - y1) % P)
    res, cur = None, G
    while k:
        if k & 1: res = _add(res, cur)
        cur = _add(cur, cur)
        k >>= 1
    assert res is not None
    return res


def _sign_p2wpkh_ecdsa_der(tx_bytes_unsigned: bytes, in_idx: int, prev_val: int, key: dict, sht: int = 0x01) -> bytes:
    parsed = sl.parse_raw_tx(tx_bytes_unsigned)
    sc = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(key["cpk"])) + b"\x88\xac"
    sh = sl.compute_bip143_sighash(parsed, in_idx, sc, prev_val, sht)
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    d_int = int.from_bytes(key["sk"], "big")
    z = int.from_bytes(sh, "big") % N
    k = (int.from_bytes(sl.sha256(key["sk"] + sh + b"ecdsa-k"), "big") % (N - 1)) + 1
    R = _ec_secp256k1_mul(k)
    r = R[0] % N
    s = (pow(k, N - 2, N) * (z + r * d_int)) % N
    if s > N // 2:
        s = N - s
    def _der_int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    rb, sb = _der_int(r), _der_int(s)
    return b"\x30" + bytes([len(rb) + len(sb)]) + rb + sb + bytes([sht])


def _build_regtest_firstupdate_block(
    height: int, prev_hash_hex: str, ntime: int, name: str, val_bytes: bytes,
    owner_k: dict, *, reg_prev_spk: bytes | None = None, reg_witness: list[bytes] | None = None
) -> dict:
    """Build a valid regtest block containing OP_NAME_FIRSTUPDATE at tx_index=1."""
    rand = bytes.fromhex(H(f"rand-{name}-{height}")[:40])
    hash20 = sl.hash160(rand + name.encode("utf-8"))
    owner_spk = sl.compile_script_policy(owner_k["owner_pol"])[0]
    prev_trailing = reg_prev_spk if reg_prev_spk is not None else owner_spk
    name_new_spk = sl.encode_name_output("NAME_NEW", prev_trailing, hash20=hash20)
    # prevout_tx (make sure != 64 bytes)
    prev_tx_raw = _ser_tx(
        0x7100,
        [{"prev_txid": H(f"fund-{name}-{height}"), "prev_vout": 0, "script_sig": b"\x00" * 20}],
        [(1000000, name_new_spk), (500000, bytes.fromhex("0014" + "22" * 20))],
    )
    prev_parsed = sl.parse_raw_tx(prev_tx_raw)
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=name.encode("utf-8"), rand=rand, value=val_bytes)
    vins = [{"prev_txid": prev_parsed["txid"], "prev_vout": 0, "script_sig": b""}]
    vouts = [(1000000, fu_spk), (400000, bytes.fromhex("0014" + "33" * 20))]
    if reg_witness is not None:
        wit = [reg_witness]
    else:
        unsigned = _ser_tx(0x7100, vins, vouts, witness=[[b""]])
        sig = _sign_p2wpkh_ecdsa_der(unsigned, 0, 1000000, owner_k, 0x01)
        wit = [[sig, bytes.fromhex(owner_k["cpk"])]]
    fu_raw = _ser_tx(0x7100, vins, vouts, witness=wit)
    fu_parsed = sl.parse_raw_tx(fu_raw)
    fu_txid_le = bytes.fromhex(fu_parsed["txid"])[::-1]
    fu_wtxid_le = bytes.fromhex(fu_parsed["wtxid"])[::-1]
    cb_raw, cb_txid_le, wtxid_cb_branch = _make_coinbase_with_wtxid(height, [b"\x00" * 32, fu_wtxid_le])
    mroot_le, cb_branch = _btc_merkle_root_and_branch([cb_txid_le, fu_txid_le], 0)
    _, txid_branch = _btc_merkle_root_and_branch([cb_txid_le, fu_txid_le], 1)
    _, wtxid_branch = _btc_merkle_root_and_branch([b"\x00" * 32, fu_wtxid_le], 1)
    ver = (1 << 16) | 4
    hdr_hex, bhash_hex = _mine_regtest_header(ver, prev_hash_hex, mroot_le, ntime)
    proof = {
        "block_height": height,
        "block_hash": bhash_hex,
        "block_header_hex": hdr_hex,
        "tx_index": 1,
        "tx_hex": fu_raw.hex(),
        "prevout_tx_hex": prev_tx_raw.hex(),
        "coinbase_tx_hex": cb_raw.hex(),
        "coinbase_merkle_branch": cb_branch,
        "txid_branch": txid_branch,
        "wtxid_branch": wtxid_branch,
        "wtxid_coinbase_branch": wtxid_cb_branch,
    }
    return {
        "header": {"height": height, "header_hex": hdr_hex},
        "block_hash": bhash_hex,
        "proof": proof,
        "txid": fu_parsed["txid"],
        "vout": 0,
        "tx_raw": fu_raw,
    }


# ---------------------------------------------------------------------------
# Pure-public-API log & ticket helpers
# ---------------------------------------------------------------------------
def build_single_cp_log(
    ch: dict, *, role: str, name: str, reg: dict, owner_k: dict, role_k: dict, log_seal_k: dict,
    item_env: dict, denial_key: str, cp_h: int = 30, state_recs: list[dict] | None = None,
    label: str = "log1", extra_vout2_k: dict | None = None, terminal: bool = False,
    handover_next_k: dict | None = None
) -> dict:
    """Build a 1-checkpoint (or multi-state) valid 0x14 log with canonical SMT proofs."""
    gen_txid = H(f"gen-{label}")
    add_tx(
        ch, gen_txid, h=15,
        inputs=[make_w_input(H(f"fund-{label}"), 0, log_seal_k)],
        outputs={"0": {"script_pubkey_hex": log_seal_k["p2wpkh_spk"], "value_sat": 100000}},
    )
    gen_op = {"txid": gen_txid, "vout": 0}
    log_id = sl.compute_log_id(NET, GEN, role, name, reg, gen_op)

    # Batch leaves: item + optional state records
    item_dig = sl.log_entry_digest(1, sl.content_addr(item_env))
    digs = [item_dig]
    for sr in (state_recs or []):
        kb = 2 if sr["payload"]["type"] == "seallink-log-revocation/1" else 3
        digs.append(sl.log_entry_digest(kb, sl.content_addr(sr)))
    batch_root, proofs_by_dig = sl.build_log_batch_root(digs)
    item_batch_proof = proofs_by_dig[item_dig]

    # SMT denials_root
    smt_entries: dict[str, str] = {}
    for sr in (state_recs or []):
        smt_entries[sr["payload"]["denial_key"]] = sl.content_addr(sr)
    smt_root = sl.smt_root(smt_entries)
    smt_proof = sl.smt_prove(smt_entries, denial_key)

    issuer_pin = {
        "name": name,
        "registration": reg,
        "owner_policy": copy.deepcopy(owner_k["owner_pol"]),
        "role_policy": copy.deepcopy(role_k["bip340_pol"]),
    }
    cp_p: dict = {
        "type": "seallink-log-checkpoint/1",
        "network": NET,
        "genesis": GEN,
        "log_id": log_id,
        "role": role,
        "issuer": issuer_pin,
        "seq": 1,
        "genesis_seal_outpoint": gen_op,
        "prev_log_outpoint": gen_op,
        "batch_root": batch_root,
        "denials_root": smt_root,
        "batch_count": len(digs),
        "cumulative_entries_count": len(digs),
        "terminal": terminal,
    }
    if not terminal:
        cp_p["next_log_policy"] = copy.deepcopy(log_seal_k["owner_pol"])
        cp_p["next_log_vout"] = 1
    elif handover_next_k is not None:
        cp_p["handover_next_vout"] = 1
        cp_p["handover_next_policy"] = copy.deepcopy(handover_next_k["owner_pol"])
    cp_p["checkpoints_root"] = sl.EMPTY_CHECKPOINTS_ROOT
    cp_env = sign_bip340(cp_p, role_k)
    cp_txid = H(f"cp1-{label}")
    cp_outs = {
        "0": {"script_pubkey_hex": make_opret(0x14, sl.content_addr(cp_env)), "value_sat": 0},
    }
    if not terminal:
        cp_outs["1"] = {"script_pubkey_hex": log_seal_k["p2wpkh_spk"], "value_sat": 100000}
    elif handover_next_k is not None:
        cp_outs["1"] = {"script_pubkey_hex": handover_next_k["p2wpkh_spk"], "value_sat": 100000}
    if extra_vout2_k is not None:
        cp_outs["2"] = {"script_pubkey_hex": extra_vout2_k["p2wpkh_spk"], "value_sat": 100000}
    add_tx(ch, cp_txid, h=cp_h, inputs=[make_w_input(gen_txid, 0, log_seal_k)], outputs=cp_outs)
    ch["txs"][gen_txid]["outputs"]["0"]["spent_by_txid"] = cp_txid
    return {
        "log_id": log_id,
        "cp_env": cp_env,
        "cp_txid": cp_txid,
        "batch_proof": item_batch_proof,
        "smt_proof": smt_proof,
        "smt_entries": smt_entries,
    }


# ===========================================================================
# 1. H-S4-09: Revocable 0x09 / 0x04 A->B->A backdating bypass +
#             h_anchor < first_active_height code + 0x0b precedence (C-S4-05)
# ===========================================================================
def test_h_s4_09():
    print("\n=== H-S4-09: Revocable 0x09 / 0x04 A->B->A backdating, pre-activation code & C-S4-05 ===")
    v = new_verifier(min_depth=1)
    ow = make_key("s409-owner")
    k0 = make_key("s409-k0")
    k1 = make_key("s409-k1")
    k2 = make_key("s409-k2")
    nk1 = make_key("s409-nk1")
    nk2 = make_key("s409-nk2")
    sub_k = make_key("s409-subj")
    seal_k = make_key("s409-seal")

    # ---- Part 1: A -> B -> A backdating bypass (Class I HIGH) ----
    # h=10: K1/NK1 active; h=50: rotated to K2/NK2 (K1/NK1 inactive!); h=70: 0x09 & 0x04 anchored while K2/NK2 active;
    # h=100: K1/NK1 reactivated; h=110/115: 0x0b(K1/NK1, h_c=90) (cutoff > 70).
    ch = make_base_chain(tip_h=200)
    reg = add_name_history(ch, "id/iss09", [
        {"h": 10, "owner_k": ow, "val": {"link": {"cred": k1["xpk"], "notary": nk1["xpk"]}}},
        {"h": 50, "owner_k": ow, "val": {"link": {"cred": k2["xpk"], "notary": nk2["xpk"]}}},
        {"h": 100, "owner_k": ow, "val": {"link": {"cred": k1["xpk"], "notary": nk1["xpk"]}}},
        {"h": 110, "owner_k": ow, "val": {"link": {"cred": k1["xpk"], "notary": nk1["xpk"]}},
         "0x0b_role": "cred", "0x0b_pol": k1["bip340_pol"], "0x0b_hc": 90},
        {"h": 115, "owner_k": ow, "val": {"link": {"cred": k1["xpk"], "notary": nk1["xpk"]}},
         "0x0b_role": "notary", "0x0b_pol": nk1["bip340_pol"], "0x0b_hc": 90},
    ])
    seal_tx = H("s409-seal-tx")
    add_tx(ch, seal_tx, h=65, inputs=[make_w_input(H("s409-fund"), 0, seal_k)],
           outputs={"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 100000},
                    "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 100000}})
    iss_pin = {"name": "id/iss09", "registration": reg, "owner_policy": ow["owner_pol"], "role_policy": k1["bip340_pol"]}
    not_pin = {"name": "id/iss09", "registration": reg, "owner_policy": ow["owner_pol"], "role_policy": nk1["bip340_pol"]}

    # Revocable 0x09 credential signed by K1, anchored at h=70 (when link.cred == K2!)
    cred_rev_p = {
        "type": "seallink-credential/1", "network": NET, "genesis": GEN,
        "credential_kind": "org/member", "issuer": iss_pin,
        "subject": {"mode": "key", "key": sub_k["xpk"]},
        "claims": {"role": "auditor"}, "lifecycle": "revocable",
        "revocation_seal": {"txid": seal_tx, "vout": 0, "script_policy": seal_k["owner_pol"]},
        "not_before_height": 70, "issued_at": ch["block_times"]["70"],
    }
    cred_rev = sign_bip340(cred_rev_p, k1)
    tx_09_rev = H("s409-0x09-rev")
    add_tx(ch, tx_09_rev, h=70, inputs=[make_w_input(H("f-09-r"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(cred_rev)), "value_sat": 0}})

    # Paired control: ETERNAL 0x09 credential with identical K1 and h_anchor=70
    cred_et_p = copy.deepcopy(cred_rev_p)
    cred_et_p["lifecycle"] = "eternal"
    del cred_et_p["revocation_seal"]
    cred_et = sign_bip340(cred_et_p, k1)
    tx_09_et = H("s409-0x09-et")
    add_tx(ch, tx_09_et, h=70, inputs=[make_w_input(H("f-09-e"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(cred_et)), "value_sat": 0}})

    # Revocable 0x04 notary act signed by NK1, anchored at h=70 (when link.notary == NK2!)
    na_rev_p = {
        "type": "seallink-notary/1", "network": NET, "genesis": GEN,
        "act_kind": "fact-attestation", "notary": not_pin,
        "lifecycle": "revocable",
        "notary_seal": {"txid": seal_tx, "vout": 1, "script_policy": seal_k["owner_pol"]},
        "target_sha256": H("fact-09"),
        "details": {"kind": "fact-attestation", "fact_sha256": H("fact-09"), "fact_schema": "test/v1"},
        "tip_height": 70, "tip_hash": H("blk-70"), "attested_at": ch["block_times"]["70"],
    }
    na_rev = sign_bip340(na_rev_p, nk1)
    tx_04_rev = H("s409-0x04-rev")
    add_tx(ch, tx_04_rev, h=70, inputs=[make_w_input(H("f-04-r"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x04, sl.content_addr(na_rev)), "value_sat": 0}})

    # Paired control: ETERNAL 0x04 notary act at identical h_anchor=70
    na_et_p = copy.deepcopy(na_rev_p)
    na_et_p["lifecycle"] = "eternal"
    del na_et_p["notary_seal"]
    na_et = sign_bip340(na_et_p, nk1)
    tx_04_et = H("s409-0x04-et")
    add_tx(ch, tx_04_et, h=70, inputs=[make_w_input(H("f-04-e"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x04, sl.content_addr(na_et)), "value_sat": 0}})

    cv = sv.ChainView(ch)
    r_cred_rev = v.verify_credential(cred_rev, tx_09_rev, cv)
    r_cred_et = v.verify_credential(cred_et, tx_09_et, cv)
    r_na_rev = v.verify_notary_act(na_rev, tx_04_rev, cv)
    r_na_et = v.verify_notary_act(na_et, tx_04_et, cv)
    print(f"  Part 1 (A->B->A @ h=70): cred_rev={r_cred_rev.verdict}/{r_cred_rev.refusal_code} (control eternal={r_cred_et.verdict}/{r_cred_et.refusal_code})")
    print(f"                           notary_rev={r_na_rev.verdict}/{r_na_rev.refusal_code} (control eternal={r_na_et.verdict}/{r_na_et.refusal_code})")
    assert r_cred_rev.verdict == "ADMIT", f"expected A->B->A bypass ADMIT, got {r_cred_rev}"
    assert r_cred_et.verdict == "REFUSE" and r_cred_et.refusal_code == "WIRE_SIGNATURE"
    assert r_na_rev.verdict == "ADMIT", f"expected A->B->A notary bypass ADMIT, got {r_na_rev}"
    assert r_na_et.verdict == "REFUSE" and r_na_et.refusal_code == "WIRE_SIGNATURE"

    # ---- Part 2: h_anchor < first_active_height refusal code ----
    # h=10: K0; h=20: 0x09 anchored (signed by K1); h=30: K1 first active!
    ch2 = make_base_chain(tip_h=200)
    reg2 = add_name_history(ch2, "id/iss09b", [
        {"h": 10, "owner_k": ow, "val": {"link": {"cred": k0["xpk"]}}},
        {"h": 30, "owner_k": ow, "val": {"link": {"cred": k1["xpk"]}}},
    ])
    seal2 = H("s409-seal2")
    add_tx(ch2, seal2, h=15, inputs=[make_w_input(H("s409-f2"), 0, seal_k)],
           outputs={"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 100000}})
    iss2 = {"name": "id/iss09b", "registration": reg2, "owner_policy": ow["owner_pol"], "role_policy": k1["bip340_pol"]}
    c2_p = {
        "type": "seallink-credential/1", "network": NET, "genesis": GEN,
        "credential_kind": "org/member", "issuer": iss2,
        "subject": {"mode": "key", "key": sub_k["xpk"]},
        "claims": {"role": "auditor"}, "lifecycle": "revocable",
        "revocation_seal": {"txid": seal2, "vout": 0, "script_policy": seal_k["owner_pol"]},
        "not_before_height": 20, "issued_at": ch2["block_times"]["20"],
    }
    c2 = sign_bip340(c2_p, k1)
    tx_c2_early = H("s409-c2-early")
    add_tx(ch2, tx_c2_early, h=20, inputs=[make_w_input(H("f-c2e"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(c2)), "value_sat": 0}})
    tx_c2_ok = H("s409-c2-ok")
    add_tx(ch2, tx_c2_ok, h=35, inputs=[make_w_input(H("f-c2o"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(c2)), "value_sat": 0}})
    r_pre_live = v.verify_credential(c2, tx_c2_early, sv.ChainView(ch2))
    r_post_live = v.verify_credential(c2, tx_c2_ok, sv.ChainView(ch2))

    # Now rotate K1 -> K2 at h=50 with 0x0b(K1, h_c=10): pre-activation h=20 flips code from CRED_ANCHOR_MISSING -> NAME_ROLE_CHANGED!
    ch2_rot = make_base_chain(tip_h=200)
    reg2r = add_name_history(ch2_rot, "id/iss09b", [
        {"h": 10, "owner_k": ow, "val": {"link": {"cred": k0["xpk"]}}},
        {"h": 30, "owner_k": ow, "val": {"link": {"cred": k1["xpk"]}}},
        {"h": 50, "owner_k": ow, "val": {"link": {"cred": k2["xpk"]}},
         "0x0b_role": "cred", "0x0b_pol": k1["bip340_pol"], "0x0b_hc": 10},
    ])
    assert reg2r == reg2
    add_tx(ch2_rot, seal2, h=15, inputs=[make_w_input(H("s409-f2"), 0, seal_k)],
           outputs={"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 100000}})
    add_tx(ch2_rot, tx_c2_early, h=20, inputs=[make_w_input(H("f-c2e"), 0, ow)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(c2)), "value_sat": 0}})
    r_pre_rot = v.verify_credential(c2, tx_c2_early, sv.ChainView(ch2_rot))
    print(f"  Part 2 (h_anchor=20 < first_active=30): live={r_pre_live.verdict}/{r_pre_live.refusal_code}, "
          f"post_rot+0x0b={r_pre_rot.verdict}/{r_pre_rot.refusal_code} (control h=35={r_post_live.verdict})")
    assert r_pre_live.verdict == "REFUSE" and r_pre_live.refusal_code == "CRED_ANCHOR_MISSING"
    assert r_pre_rot.verdict == "REFUSE" and r_pre_rot.refusal_code == "WIRE_SIGNATURE"
    assert r_post_live.verdict == "ADMIT"

    # ---- Part 3: C-S4-05 (0x0b CRED_ISSUER_CLOSED BEFORE NAME_ROLE_CHANGED / WIRE_SIGNATURE) ----
    # h=10: K1; h=50: link.cred removed (NAME_ROLE_CHANGED) + 0x0b(K1, h_c=40); revocable 0x09 anchored at h=60
    ch3 = make_base_chain(tip_h=200)
    reg3 = add_name_history(ch3, "id/iss09c", [
        {"h": 10, "owner_k": ow, "val": {"link": {"cred": k1["xpk"]}}},
        {"h": 50, "owner_k": ow, "val": {},
         "0x0b_role": "cred", "0x0b_pol": k1["bip340_pol"], "0x0b_hc": 40},
    ])
    ch3_nob = make_base_chain(tip_h=200)
    reg3_nob = add_name_history(ch3_nob, "id/iss09c", [
        {"h": 10, "owner_k": ow, "val": {"link": {"cred": k1["xpk"]}}},
        {"h": 50, "owner_k": ow, "val": {}},
    ])
    assert reg3 == reg3_nob
    seal3 = H("s409-seal3")
    for c_m in (ch3, ch3_nob):
        add_tx(c_m, seal3, h=55, inputs=[make_w_input(H("s409-f3"), 0, seal_k)],
               outputs={"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 100000}})
    iss3 = {"name": "id/iss09c", "registration": reg3, "owner_policy": ow["owner_pol"], "role_policy": k1["bip340_pol"]}
    c3_p = {
        "type": "seallink-credential/1", "network": NET, "genesis": GEN,
        "credential_kind": "org/member", "issuer": iss3,
        "subject": {"mode": "key", "key": sub_k["xpk"]},
        "claims": {"role": "auditor"}, "lifecycle": "revocable",
        "revocation_seal": {"txid": seal3, "vout": 0, "script_policy": seal_k["owner_pol"]},
        "not_before_height": 60, "issued_at": ch3["block_times"]["60"],
    }
    c3 = sign_bip340(c3_p, k1)
    tx_c3 = H("s409-c3")
    for c_m in (ch3, ch3_nob):
        add_tx(c_m, tx_c3, h=60, inputs=[make_w_input(H("f-c3"), 0, ow)],
               outputs={"0": {"script_pubkey_hex": make_opret(0x09, sl.content_addr(c3)), "value_sat": 0}})
    j3 = sv.FencedJournal(H("j-s409-3"), chain_scope=(NET, GEN), enabled_modules=MODS)
    j3_nob = sv.FencedJournal(H("j-s409-3n"), chain_scope=(NET, GEN), enabled_modules=MODS)
    r_c3 = v.verify_credential(c3, tx_c3, sv.ChainView(ch3), journal=j3)
    r_c3_nob = v.verify_credential(c3, tx_c3, sv.ChainView(ch3_nob), journal=j3_nob)
    print(f"  Part 3 (C-S4-05 precedence): with 0x0b={r_c3.verdict}/{r_c3.refusal_code} closures={len(j3.closures)}; "
          f"control no-0x0b={r_c3_nob.verdict}/{r_c3_nob.refusal_code} closures={len(j3_nob.closures)}")
    assert r_c3.verdict == "REFUSE" and r_c3.refusal_code == "CRED_ISSUER_CLOSED" and len(j3.closures) >= 1
    assert r_c3_nob.verdict == "REFUSE" and r_c3_nob.refusal_code == "NAME_ROLE_CHANGED" and len(j3_nob.closures) == 0


# ===========================================================================
# 2. H-S4-06 (= H-S2-01): Tier-2 SPV immediate-successor rule bricks multi-page
#                         header bridges and pages with >= 2 trailing headers
# ===========================================================================
def test_h_s4_06():
    print("\n=== H-S4-06 (= H-S2-01): Tier-2 SPV multi-page header bridge bricking ===")
    v_reg = new_verifier(net="regtest", genesis=REGTEST_GEN)
    ow = make_key("s406-owner")
    h0 = _load_regtest_genesis_header()
    t0 = struct.unpack("<I", bytes.fromhex(h0["header_hex"])[68:72])[0]
    b0_hash = REGTEST_GEN

    # Build contiguous regtest blocks h=0, 1, 2, 3, 4 with OP_NAME_FIRSTUPDATE at h=1
    b1 = _build_regtest_firstupdate_block(1, b0_hash, t0 + 600, "id/t2bridge", sl.jcs_encode({}), ow)
    h2_hex, b2_hash = _make_empty_regtest_block(2, b1["block_hash"], t0 + 1200)
    h3_hex, b3_hash = _make_empty_regtest_block(3, b2_hash, t0 + 1800)
    h4_hex, b4_hash = _make_empty_regtest_block(4, b3_hash, t0 + 2400)
    h2 = {"height": 2, "header_hex": h2_hex}
    h3 = {"height": 3, "header_hex": h3_hex}
    h4 = {"height": 4, "header_hex": h4_hex}
    reg = {"txid": b1["txid"], "vout": b1["vout"]}

    # ---- Scenario A: Page 1 ([0,1] FU@1) -> Page 2 ([1,2,3] header bridge) -> Page 3 ([3,4] terminal) ----
    p1 = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/t2bridge", "registration": reg, "limit": 64,
        "headers": [h0, b1["header"]], "updates": [b1["proof"]], "has_more": True,
        "next_cursor": {
            "name": "id/t2bridge", "registration": reg, "height": 1, "txid": b1["txid"], "vout": 0,
            "owner_policy": ow["owner_pol"], "registration_height": 1, "h_seg": 1,
            "last_block_hash": b1["block_hash"], "last_tx_index": 1, "entries_seen": 1,
            "writer_verified": True, "tip_value_validated": True, "custody_broken": False,
        },
    }
    r1 = v_reg.verify_tier2_name_history_page(p1, ow["owner_pol"])
    assert r1.verdict == "ADMIT", f"Page 1 failed: {r1}"
    nc1 = r1.details["next_cursor"]
    nhc1 = r1.details["next_header_checkpoint"]

    p2_bridge = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/t2bridge", "registration": reg, "limit": 64,
        "cursor_height": nc1["height"], "cursor_txid": nc1["txid"], "cursor_vout": nc1["vout"],
        "headers": [b1["header"], h2, h3], "updates": [], "has_more": True,
        "next_cursor": copy.deepcopy(nc1),
    }
    r2 = v_reg.verify_tier2_name_history_page(p2_bridge, ow["owner_pol"], trusted_checkpoint=nhc1, expected_cursor=nc1)
    assert r2.verdict == "ADMIT", f"Page 2 bridge failed: {r2}"
    nc2 = r2.details["next_cursor"]
    nhc2 = r2.details["next_header_checkpoint"]
    assert nc2["height"] == 1 and nhc2["height"] == 3

    p3_after_bridge = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/t2bridge", "registration": reg, "limit": 64,
        "cursor_height": nc2["height"], "cursor_txid": nc2["txid"], "cursor_vout": nc2["vout"],
        "headers": [h3, h4], "updates": [], "has_more": False,
    }
    r3_bricked = v_reg.verify_tier2_name_history_page(
        p3_after_bridge, ow["owner_pol"], trusted_checkpoint=nhc2, expected_cursor=nc2
    )

    # Paired honest control: same chain without the bridge split (Page 2 starts at h=1, covering [1,2,3,4])
    p2_direct = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/t2bridge", "registration": reg, "limit": 64,
        "cursor_height": nc1["height"], "cursor_txid": nc1["txid"], "cursor_vout": nc1["vout"],
        "headers": [b1["header"], h2, h3, h4], "updates": [], "has_more": False,
    }
    r2_direct = v_reg.verify_tier2_name_history_page(p2_direct, ow["owner_pol"], trusted_checkpoint=nhc1, expected_cursor=nc1)
    print(f"  Scenario A (post-FU bridge): Page1={r1.verdict}, Page2_bridge={r2.verdict} (nc.h=1, nhc.h=3), "
          f"Page3={r3_bricked.verdict}/{r3_bricked.refusal_code} (control unbridged Page2={r2_direct.verdict})")
    assert r3_bricked.verdict == "REFUSE" and r3_bricked.refusal_code == "TICKET_PROOF_INVALID"
    assert r2_direct.verdict == "ADMIT"

    # ---- Scenario B: Repo's own passing vector d14-b08-tier2-post-fu-bridging-before-expiry-admit -> Page 3 ----
    d = json.loads((WT / "vectors" / "security-conformance-02-logs-contracts-spv.json").read_text())
    vec = next(c for c in d["cases"] if c["id"] == "d14-b08-tier2-post-fu-bridging-before-expiry-admit")
    vi = vec["inputs"]
    v_vec = new_verifier(net=vi["pinned_network"], genesis=vi["page"]["genesis"])
    rv2 = v_vec.verify_tier2_name_history_page(
        vi["page"], vi["expected_owner_policy"],
        trusted_checkpoint=vi["trusted_checkpoint"], expected_cursor=vi["expected_cursor"],
    )
    assert rv2.verdict == "ADMIT", f"vec page2 failed: {rv2}"
    vnc = rv2.details["next_cursor"]
    vnhc = rv2.details["next_header_checkpoint"]
    last_hdr = vi["page"]["headers"][-1]
    vp3 = {
        "type": "seallink-tier2-name-history/1", "network": vi["page"]["network"], "genesis": vi["page"]["genesis"],
        "name": vi["page"]["name"], "registration": vi["page"]["registration"], "limit": 64,
        "cursor_height": vnc["height"], "cursor_txid": vnc["txid"], "cursor_vout": vnc["vout"],
        "headers": [last_hdr], "updates": [], "has_more": False,
    }
    rv3 = v_vec.verify_tier2_name_history_page(
        vp3, vi["expected_owner_policy"], trusted_checkpoint=vnhc, expected_cursor=vnc
    )
    print(f"  Scenario B (conformance vector d14-b08): Page2={rv2.verdict} (nc.h={vnc['height']}, nhc.h={vnhc['height']}), "
          f"Page3(terminal @ 750011)={rv3.verdict}/{rv3.refusal_code}")
    assert rv3.verdict == "REFUSE" and rv3.refusal_code == "TICKET_PROOF_INVALID"

    # ---- Scenario C: Page 1 with 2 trailing headers ([0,1,2,3], FU@1) -> Page 2 ([3,4]) bricked ----
    p1_trail = copy.deepcopy(p1)
    p1_trail["headers"] = [h0, b1["header"], h2, h3]
    r1_tr = v_reg.verify_tier2_name_history_page(p1_trail, ow["owner_pol"])
    assert r1_tr.verdict == "ADMIT", f"Page 1 trailing failed: {r1_tr}"
    p2_after_trail = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/t2bridge", "registration": reg, "limit": 64,
        "cursor_height": r1_tr.details["next_cursor"]["height"],
        "cursor_txid": r1_tr.details["next_cursor"]["txid"],
        "cursor_vout": r1_tr.details["next_cursor"]["vout"],
        "headers": [h3, h4], "updates": [], "has_more": False,
    }
    r2_tr = v_reg.verify_tier2_name_history_page(
        p2_after_trail, ow["owner_pol"],
        trusted_checkpoint=r1_tr.details["next_header_checkpoint"],
        expected_cursor=r1_tr.details["next_cursor"],
    )
    print(f"  Scenario C (Page1 with 2 trailing headers h=1..3): Page1={r1_tr.verdict}, Page2(h=3..4)={r2_tr.verdict}/{r2_tr.refusal_code}")
    assert r2_tr.verdict == "REFUSE" and r2_tr.refusal_code == "TICKET_PROOF_INVALID"


# ===========================================================================
# 3. H-S4-13 (all 5 parts) + NB-S4-05 + NB-S4-06
# ===========================================================================
def _make_art_id(label: str = "app-v1") -> tuple[dict, str]:
    aid = {"scheme": "sha256", "digest": H(label)}
    return aid, sl.artifact_target_id(aid)


def _make_art_notary_act(name: str, reg: dict, ow: dict, nk: dict, log_id: str,
                         aid: dict, tid: str, ch: dict, h: int = 25,
                         claim_id: str = "build/ok", verdict: str = "pass") -> dict:
    p = {
        "type": "seallink-notary/1", "network": NET, "genesis": GEN,
        "act_kind": "artifact-notarization",
        "notary": {"name": name, "registration": reg, "owner_policy": ow["owner_pol"], "role_policy": nk["bip340_pol"]},
        "lifecycle": "log_tracked", "log_id": log_id,
        "target_sha256": tid,
        "details": {"kind": "artifact-notarization", "artifact_identity": aid,
                    "claims": [{"claim_id": claim_id, "verdict": verdict}]},
        "tip_height": h, "tip_hash": H(f"blk-{h}"), "attested_at": ch["block_times"][str(h)],
    }
    return sign_bip340(p, nk)


def test_h_s4_13_and_nb_s4_05_06():
    print("\n=== H-S4-13 (Parts 1-5) + NB-S4-05 + NB-S4-06 ===")
    v = new_verifier(min_depth=1)
    aid, tid = _make_art_id("pkg-1.0")

    # Shared keys for Notary A & Notary B
    ow_a, nk_a, lsk_a = make_key("na-ow"), make_key("na-nk"), make_key("na-lsk")
    ow_b, nk_b, lsk_b = make_key("nb-ow"), make_key("nb-nk"), make_key("nb-lsk")

    # ---- H-S4-13 Part 1: LOG_COMPROMISED vs valid provisional gossip veto (Class III Defended) ----
    ch1 = make_base_chain(tip_h=200)
    reg_a = add_name_history(ch1, "id/notary-a", [{"h": 10, "owner_k": ow_a, "val": {"link": {"notary": nk_a["xpk"]}}}])
    reg_b = add_name_history(ch1, "id/notary-b", [{"h": 10, "owner_k": ow_b, "val": {"link": {"notary": nk_b["xpk"]}}}])
    # Precompute log_ids by creating genesis seals first
    gen_a_tx = H("gen-p1-a")
    add_tx(ch1, gen_a_tx, h=15, inputs=[make_w_input(H("f-p1-a"), 0, lsk_a)],
           outputs={"0": {"script_pubkey_hex": lsk_a["p2wpkh_spk"], "value_sat": 100000}})
    lid_a = sl.compute_log_id(NET, GEN, "notary", "id/notary-a", reg_a, {"txid": gen_a_tx, "vout": 0})
    gen_b_tx = H("gen-p1-b")
    add_tx(ch1, gen_b_tx, h=15, inputs=[make_w_input(H("f-p1-b"), 0, lsk_b)],
           outputs={"0": {"script_pubkey_hex": lsk_b["p2wpkh_spk"], "value_sat": 100000}})
    lid_b = sl.compute_log_id(NET, GEN, "notary", "id/notary-b", reg_b, {"txid": gen_b_tx, "vout": 0})

    act_a = _make_art_notary_act("id/notary-a", reg_a, ow_a, nk_a, lid_a, aid, tid, ch1)
    act_b = _make_art_notary_act("id/notary-b", reg_b, ow_b, nk_b, lid_b, aid, tid, ch1)

    def _finish_log_from_gen(ch_m, gen_tx, lid, name, reg, ow, nk, lsk, act_env, h_cp=30, lbl="a", state_recs=None):
        item_dig = sl.log_entry_digest(1, sl.content_addr(act_env))
        digs = [item_dig]
        for sr in (state_recs or []):
            kb = 2 if sr["payload"]["type"] == "seallink-log-revocation/1" else 3
            digs.append(sl.log_entry_digest(kb, sl.content_addr(sr)))
        broot, proofs_by_d = sl.build_log_batch_root(digs)
        smt_map = {sr["payload"]["denial_key"]: sl.content_addr(sr) for sr in (state_recs or [])}
        cp_p = {
            "type": "seallink-log-checkpoint/1", "network": NET, "genesis": GEN,
            "log_id": lid, "role": "notary",
            "issuer": {"name": name, "registration": reg, "owner_policy": ow["owner_pol"], "role_policy": nk["bip340_pol"]},
            "seq": 1, "genesis_seal_outpoint": {"txid": gen_tx, "vout": 0},
            "prev_log_outpoint": {"txid": gen_tx, "vout": 0},
            "next_log_policy": lsk["owner_pol"], "next_log_vout": 1,
            "batch_root": broot, "denials_root": sl.smt_root(smt_map),
            "batch_count": len(digs), "cumulative_entries_count": len(digs),
            "terminal": False,
        }
        cp_p["checkpoints_root"] = sl.EMPTY_CHECKPOINTS_ROOT
        cp_env = sign_bip340(cp_p, nk)
        cp_tx = H(f"cp1-{lbl}")
        add_tx(ch_m, cp_tx, h=h_cp, inputs=[make_w_input(gen_tx, 0, lsk)],
               outputs={"0": {"script_pubkey_hex": make_opret(0x14, sl.content_addr(cp_env)), "value_sat": 0},
                        "1": {"script_pubkey_hex": lsk["p2wpkh_spk"], "value_sat": 100000}})
        ch_m["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = cp_tx
        return {
            "cp_env": cp_env, "cp_tx": cp_tx,
            "batch_proof": proofs_by_d[item_dig],
            "act_smt": sl.smt_prove(smt_map, f"act:{sl.object_id(act_env['payload'])}|*"),
            "tgt_smt": sl.smt_prove(smt_map, f"target:{tid}|*"),
            "smt_map": smt_map,
        }

    la = _finish_log_from_gen(ch1, gen_a_tx, lid_a, "id/notary-a", reg_a, ow_a, nk_a, lsk_a, act_a, lbl="p1a")
    lb = _finish_log_from_gen(ch1, gen_b_tx, lid_b, "id/notary-b", reg_b, ow_b, nk_b, lsk_b, act_b, lbl="p1b")
    pol1 = {
        "mode": "standard", "quorum_m": 1, "required_claims": ["build/ok"], "allow_reinstatement": True,
        "trusted_notaries": [
            {"notary_pin": {"name": "id/notary-a", "registration": reg_a}, "log_id": lid_a},
            {"notary_pin": {"name": "id/notary-b", "registration": reg_b}, "log_id": lid_b},
        ],
    }
    tkt1 = {
        "type": "seallink-ticket/1", "network": NET, "genesis": GEN,
        "artifact_identity": aid, "target_sha256": tid,
        "notarizations": [
            {"notary_act": act_a, "checkpoint": la["cp_env"], "checkpoint_txid": la["cp_tx"],
             "batch_proof": la["batch_proof"], "act_smt_proof": la["act_smt"], "target_smt_proof": la["tgt_smt"]},
            {"notary_act": act_b, "checkpoint": lb["cp_env"], "checkpoint_txid": lb["cp_tx"],
             "batch_proof": lb["batch_proof"], "act_smt_proof": lb["act_smt"], "target_smt_proof": lb["tgt_smt"]},
        ],
    }
    gossip_b = sign_bip340({
        "type": "seallink-log-revocation/1", "network": NET, "genesis": GEN,
        "log_id": lid_b, "role": "notary",
        "issuer": {"name": "id/notary-b", "registration": reg_b, "owner_policy": ow_b["owner_pol"], "role_policy": nk_b["bip340_pol"]},
        "denial_key": f"target:{tid}|*", "state_seq": 1,
        "reason_code": "bad-pkg", "issued_at": ch1["block_times"]["40"],
    }, nk_b)

    # Seed durable LOG_COMPROMISED for lid_a in journal
    j_p1 = sv.FencedJournal.from_dict({
        "journal_id": H("j-p1"), "network": NET, "genesis": GEN,
        "closures": {f"log:{lid_a}": {"cause": "LOG_COMPROMISED", "subject": {"log_id": lid_a, "subject_kind": "log"}}},
    }, enabled_modules=MODS)
    r_p1_lc = v.verify_artifact_ticket(tkt1, pol1, sv.ChainView(ch1), journal=j_p1, provisional_revocations=[gossip_b])
    r_p1_ctrl = v.verify_artifact_ticket(tkt1, pol1, sv.ChainView(ch1), provisional_revocations=[gossip_b])
    r_p1_clean = v.verify_artifact_ticket(tkt1, pol1, sv.ChainView(ch1))
    print(f"  Part 1 (gossip vs LOG_COMPROMISED, Class III): compromised+gossip={r_p1_lc.verdict}/{r_p1_lc.refusal_code}, "
          f"gossip_only={r_p1_ctrl.verdict}/{r_p1_ctrl.refusal_code}, clean={r_p1_clean.verdict}/{r_p1_clean.refusal_code}")
    assert r_p1_lc.verdict == "REFUSE" and r_p1_lc.refusal_code == "LOG_COMPROMISED"
    assert r_p1_ctrl.verdict == "REFUSE" and r_p1_ctrl.refusal_code == "ARTIFACT_POLICY_DENIED"
    assert r_p1_clean.verdict == "ADMIT"

    # ---- H-S4-13 Part 3: Wrong-network gossip skipped cleanly (Class III Defended) ----
    gossip_wrong_net = sign_bip340({
        "type": "seallink-log-revocation/1", "network": "regtest", "genesis": REGTEST_GEN,
        "log_id": lid_b, "role": "notary",
        "issuer": {"name": "id/notary-b", "registration": reg_b, "owner_policy": ow_b["owner_pol"], "role_policy": nk_b["bip340_pol"]},
        "denial_key": f"target:{tid}|*", "state_seq": 1,
        "reason_code": "bad-pkg", "issued_at": ch1["block_times"]["40"],
    }, nk_b)
    r_p3 = v.verify_artifact_ticket(tkt1, pol1, sv.ChainView(ch1), provisional_revocations=[gossip_wrong_net])
    print(f"  Part 3 (wrong-network gossip, Class III): result={r_p3.verdict} (control same-net={r_p1_ctrl.verdict}/{r_p1_ctrl.refusal_code})")
    assert r_p3.verdict == "ADMIT"

    # ---- H-S4-13 Part 2 (on-chain 0x0b Defended) + NB-S4-05 (reorged-out journal CRED_ISSUER_CLOSED bypassed!) ----
    # Notary B has 0x0b(notary, nk_b, h_c=50) confirmed at h=60 WITHOUT rotating link.notary (nk_b still live!).
    # Compromised nk_b signs a 2^53-1 gossip veto on target_id.
    # Ticket only carries Notary A (standard mode, quorum_m=1).
    tkt_a_only = copy.deepcopy(tkt1)
    tkt_a_only["notarizations"] = [tkt1["notarizations"][0]]
    gossip_max = sign_bip340({
        "type": "seallink-log-revocation/1", "network": NET, "genesis": GEN,
        "log_id": lid_b, "role": "notary",
        "issuer": {"name": "id/notary-b", "registration": reg_b, "owner_policy": ow_b["owner_pol"], "role_policy": nk_b["bip340_pol"]},
        "denial_key": f"target:{tid}|*", "state_seq": sl.MAX_UINT53,
        "prev_record_id": H("dummy-prev"),
        "reason_code": "lockup", "issued_at": ch1["block_times"]["65"],
    }, nk_b)

    # Pre-reorg chain: 0x0b(notary, nk_b, h_c=50) IS confirmed at h=60 (nk_b still live!)
    ch_pre = copy.deepcopy(ch1)
    reg_b_pre = add_name_history(ch_pre, "id/notary-b", [
        {"h": 10, "owner_k": ow_b, "val": {"link": {"notary": nk_b["xpk"]}}},
        {"h": 60, "owner_k": ow_b, "val": {"link": {"notary": nk_b["xpk"]}},
         "0x0b_role": "notary", "0x0b_pol": nk_b["bip340_pol"], "0x0b_hc": 50},
    ])
    assert reg_b_pre == reg_b
    # Warm verifier observes 0x0b on Notary B (via verify_notary_act on an eternal 0x04 at h=60), persisting durable CRED_ISSUER_CLOSED!
    j_reorg = sv.FencedJournal(H("j-nb05"), chain_scope=(NET, GEN), enabled_modules=MODS)
    na_b_60 = sign_bip340({
        "type": "seallink-notary/1", "network": NET, "genesis": GEN,
        "act_kind": "fact-attestation",
        "notary": {"name": "id/notary-b", "registration": reg_b, "owner_policy": ow_b["owner_pol"], "role_policy": nk_b["bip340_pol"]},
        "lifecycle": "eternal", "target_sha256": H("f60"),
        "details": {"kind": "fact-attestation", "fact_sha256": H("f60"), "fact_schema": "t/v1"},
        "tip_height": 60, "tip_hash": H("blk-60"), "attested_at": ch_pre["block_times"]["60"],
    }, nk_b)
    tx_04_b60 = H("tx-04-b60")
    for cm in (ch_pre, ch1):
        add_tx(cm, tx_04_b60, h=60, inputs=[make_w_input(H("f-b60"), 0, ow_b)],
               outputs={"0": {"script_pubkey_hex": make_opret(0x04, sl.content_addr(na_b_60)), "value_sat": 0}})
    r_seed_cl = v.verify_notary_act(na_b_60, tx_04_b60, sv.ChainView(ch_pre), journal=j_reorg)
    assert r_seed_cl.verdict == "REFUSE" and r_seed_cl.refusal_code == "CRED_ISSUER_CLOSED"
    assert len(j_reorg.closures) >= 1, "durable CRED_ISSUER_CLOSED closure must be persisted in journal"

    # Control 1 (H-S4-13 Part 2 on-chain 0x0b): gossip 2^53-1 is REJECTED and ticket ADMITS!
    r_onchain_0x0b = v.verify_artifact_ticket(tkt_a_only, pol1, sv.ChainView(ch_pre), journal=j_reorg, provisional_revocations=[gossip_max])
    # Control 2 (post-reorg verify_notary_act on ch1 where 0x0b was reorged out): journal STILL enforces CRED_ISSUER_CLOSED!
    r_postreorg_na = v.verify_notary_act(na_b_60, tx_04_b60, sv.ChainView(ch1), journal=j_reorg)
    # EXPLOIT (NB-S4-05): post-reorg verify_artifact_ticket on ch1 with SAME journal passes journal=None at line 16791!
    r_nb05 = v.verify_artifact_ticket(tkt_a_only, pol1, sv.ChainView(ch1), journal=j_reorg, provisional_revocations=[gossip_max])
    print(f"  Part 2 (on-chain 0x0b live-key 2^53-1 gossip, Class III): {r_onchain_0x0b.verdict}")
    print(f"  NB-S4-05 (reorged 0x0b + durable journal closure, Class I): ticket={r_nb05.verdict}/{r_nb05.refusal_code} "
          f"(control verify_notary_act on same chain+journal={r_postreorg_na.verdict}/{r_postreorg_na.refusal_code})")
    assert r_onchain_0x0b.verdict == "ADMIT"
    assert r_postreorg_na.verdict == "REFUSE" and r_postreorg_na.refusal_code == "CRED_ISSUER_CLOSED"
    assert r_nb05.verdict == "REFUSE" and r_nb05.refusal_code == "ARTIFACT_POLICY_DENIED"

    # ---- H-S4-13 Part 4: FencedJournal.from_dict handover_next_outpoint.vout==2 bypass + append txid mismatch (Class I HIGH) ----
    ch4 = make_base_chain(tip_h=200)
    ow4, nk4, lsk1, lsk2_hon, lsk2_rog = make_key("p4-ow"), make_key("p4-nk"), make_key("p4-l1"), make_key("p4-l2h"), make_key("p4-l2r")
    reg4 = add_name_history(ch4, "id/logp4", [{"h": 10, "owner_k": ow4, "val": {"link": {"notary": nk4["xpk"]}}}])
    dummy_act = _make_art_notary_act("id/logp4", reg4, ow4, nk4, H("tmp"), aid, tid, ch4)
    l1 = build_single_cp_log(
        ch4, role="notary", name="id/logp4", reg=reg4, owner_k=ow4, role_k=nk4, log_seal_k=lsk1,
        item_env=dummy_act, denial_key=f"target:{tid}|*", cp_h=30, label="p4-l1",
        terminal=True, handover_next_k=lsk2_hon, extra_vout2_k=lsk2_rog,
    )
    # Build rogue successor L2 spending (l1_cp_txid, vout=2) instead of vout=1!
    l2_id = sl.compute_log_id(
        NET, GEN, "notary", "id/logp4", reg4, {"txid": l1["cp_txid"], "vout": 2},
        predecessor_log_id=l1["log_id"],
        predecessor_terminal_denials_root=l1["cp_env"]["payload"]["denials_root"],
    )
    cp_l2_p = {
        "type": "seallink-log-checkpoint/1", "network": NET, "genesis": GEN,
        "log_id": l2_id, "role": "notary",
        "issuer": {"name": "id/logp4", "registration": reg4, "owner_policy": ow4["owner_pol"], "role_policy": nk4["bip340_pol"]},
        "seq": 1, "genesis_seal_outpoint": {"txid": l1["cp_txid"], "vout": 2},
        "prev_log_outpoint": {"txid": l1["cp_txid"], "vout": 2},
        "next_log_policy": copy.deepcopy(lsk2_rog["owner_pol"]), "next_log_vout": 1,
        "predecessor_log_id": l1["log_id"],
        "predecessor_terminal_denials_root": l1["cp_env"]["payload"]["denials_root"],
        "batch_root": sl.EMPTY_BATCH_ROOT, "denials_root": l1["cp_env"]["payload"]["denials_root"],
        "batch_count": 0, "cumulative_entries_count": 0, "terminal": False,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
    }
    cp_l2 = sign_bip340(cp_l2_p, nk4)
    tx_l2 = H("cp1-p4-l2-rogue")
    add_tx(ch4, tx_l2, h=40, inputs=[make_w_input(l1["cp_txid"], 2, lsk2_rog)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x14, sl.content_addr(cp_l2)), "value_sat": 0},
                    "1": {"script_pubkey_hex": lsk2_rog["p2wpkh_spk"], "value_sat": 100000}})
    ch4["txs"][l1["cp_txid"]]["outputs"]["2"]["spent_by_txid"] = tx_l2

    # Control: cold verification with predecessor_chain REFUSES CHAIN_FRAME_INVALID (enforcing vout == 1)
    r_p4_cold = v.verify_log_checkpoint(
        cp_l2, tx_l2, sv.ChainView(ch4),
        predecessor_chain=[{"checkpoint": l1["cp_env"], "checkpoint_txid": l1["cp_txid"]}],
    )
    # Exploit: FencedJournal.from_dict accepts handover_next_outpoint.vout == 2 with store_readable=True,
    # and verify_log_checkpoint ADMITS the vout=2 rogue handover fork!
    j_p4 = sv.FencedJournal.from_dict({
        "journal_id": H("j-p4-seed"), "network": NET, "genesis": GEN,
        "log_heads": {
            l1["log_id"]: {
                "log_id": l1["log_id"], "max_seq": 1, "checkpoint_txid": l1["cp_txid"],
                "checkpoint_id": sl.content_addr(l1["cp_env"]),
                "checkpoint_object_id": sl.object_id(l1["cp_env"]["payload"]),
                "checkpoint_state_id": sl.checkpoint_state_id(l1["cp_env"]["payload"]),
                "checkpoints_root": l1["cp_env"]["payload"]["checkpoints_root"],
                "checkpoints_peaks": [],
                "denials_root": l1["cp_env"]["payload"]["denials_root"],
                "block_hash": H("blk-30"),
                "confirmed_height": 30, "terminal": True, "cumulative_entries_count": 1,
                "issuer_name": "id/logp4", "issuer_registration": reg4, "role": "notary",
                "root_log_id": l1["log_id"], "log_root_height": 30,
                "handover_next_outpoint": {"txid": l1["cp_txid"], "vout": 2},
                "handover_next_policy": copy.deepcopy(lsk2_rog["owner_pol"]),
            }
        },
    }, enabled_modules=MODS)
    assert j_p4.store_readable is True, "from_dict failed to flag vout==2!"
    r_p4_seed = v.verify_log_checkpoint(cp_l2, tx_l2, sv.ChainView(ch4), journal=j_p4)

    # Also test append("log-head", ...) accepts mismatched handover_next_outpoint.txid != checkpoint_txid
    j_p4_app = sv.FencedJournal(H("j-p4-app"), chain_scope=(NET, GEN), enabled_modules=MODS)
    j_p4_app.append("log-head", {
        "log_id": l1["log_id"], "role": "notary", "issuer_name": "id/logp4", "issuer_registration": reg4,
        "max_seq": 1, "checkpoint_id": sl.content_addr(l1["cp_env"]),
        "checkpoint_object_id": sl.object_id(l1["cp_env"]["payload"]),
        "checkpoint_txid": l1["cp_txid"],
        "checkpoint_state_id": sl.checkpoint_state_id(l1["cp_env"]["payload"]),
        "checkpoints_root": l1["cp_env"]["payload"]["checkpoints_root"],
        "checkpoints_peaks": [],
        "denials_root": l1["cp_env"]["payload"]["denials_root"],
        "block_hash": H("blk-30"), "confirmed_height": 30, "log_root_height": 30,
        "cumulative_entries_count": 1, "terminal": True,
        "handover_next_outpoint": {"txid": H("wrong-txid"), "vout": 1},
        "handover_next_policy": copy.deepcopy(lsk2_hon["owner_pol"]),
    })
    assert j_p4_app.log_heads[l1["log_id"]]["handover_next_outpoint"]["txid"] == H("wrong-txid")
    print(f"  Part 4 (FencedJournal handover vout==2 seed bypass, Class I): store_readable={j_p4.store_readable}, "
          f"warm_vout2={r_p4_seed.verdict} (control cold={r_p4_cold.verdict}/{r_p4_cold.refusal_code}); "
          f"append_mismatched_txid=ACCEPTED")
    assert r_p4_cold.verdict == "REFUSE" and r_p4_cold.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_p4_seed.verdict == "ADMIT"

    # ---- H-S4-13 Part 5 (C-S4-12 Class II): Custom P2WSH registrar OP_NAME_NEW under require_custody_chain=True ----
    v_reg = new_verifier(net="regtest", genesis=REGTEST_GEN)
    h0 = _load_regtest_genesis_header()
    t0 = struct.unpack("<I", bytes.fromhex(h0["header_hex"])[68:72])[0]
    ow_r = make_key("p5-owner")
    # 1-item witness [OP_TRUE] -> P2WSH script 0020 || sha256(0x51)
    ws_1 = b"\x51"
    spk_ws_1 = b"\x00\x20" + sl.sha256(ws_1)
    b1_1item = _build_regtest_firstupdate_block(
        1, REGTEST_GEN, t0 + 600, "id/regp2wsh1", sl.jcs_encode({}), ow_r,
        reg_prev_spk=spk_ws_1, reg_witness=[ws_1],
    )
    pg_1item = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/regp2wsh1", "registration": {"txid": b1_1item["txid"], "vout": 0}, "limit": 64,
        "headers": [h0, b1_1item["header"]], "updates": [b1_1item["proof"]], "has_more": False,
    }
    r_p5_1 = v_reg.verify_tier2_name_history_page(pg_1item, ow_r["owner_pol"], require_custody_chain=True)

    # 2-item witness [0x01, OP_DROP OP_TRUE] -> P2WSH script 0020 || sha256(0x7551)
    ws_2 = b"\x75\x51"
    spk_ws_2 = b"\x00\x20" + sl.sha256(ws_2)
    b1_2item = _build_regtest_firstupdate_block(
        1, REGTEST_GEN, t0 + 600, "id/regp2wsh2", sl.jcs_encode({}), ow_r,
        reg_prev_spk=spk_ws_2, reg_witness=[b"\x01", ws_2],
    )
    pg_2item = {
        "type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": REGTEST_GEN,
        "name": "id/regp2wsh2", "registration": {"txid": b1_2item["txid"], "vout": 0}, "limit": 64,
        "headers": [h0, b1_2item["header"]], "updates": [b1_2item["proof"]], "has_more": False,
    }
    r_p5_2 = v_reg.verify_tier2_name_history_page(pg_2item, ow_r["owner_pol"], require_custody_chain=True)

    # Paired control: post-at_height unresolved P2WSH OP_TRUE in conformance vector d26m-s8-t2-p2wsh-unk-and-sighash02-break-refuse
    # (or verify directly that OP_NAME_UPDATE spending unknown_unspent_spk P2WSH OP_TRUE sets custody_broken=True!)
    d_c2 = json.loads((WT / "vectors" / "security-conformance-02-logs-contracts-spv.json").read_text())
    vec_unk = next(c for c in d_c2["cases"] if c["id"] == "d26m-s8-t2-p2wsh-unk-and-sighash02-break-refuse")
    vi_u = vec_unk["inputs"]
    r_p5_ctrl = v_reg.verify_tier2_name_history_page(
        vi_u["page"], vi_u["expected_owner_policy"],
        trusted_checkpoint=vi_u.get("trusted_checkpoint"), expected_cursor=vi_u.get("expected_cursor"),
        at_height=vi_u.get("at_height"),
    )
    print(f"  Part 5 (C-S4-12 custom P2WSH registrar, Class II): 1-item=[OP_TRUE] -> {r_p5_1.verdict} "
          f"(custody_broken={r_p5_1.details['custody_broken']}, writer_verified={r_p5_1.details['writer_verified']}); "
          f"2-item=[0x01,OP_DROP OP_TRUE] -> {r_p5_2.verdict} (custody_broken={r_p5_2.details['custody_broken']}); "
          f"control post-at_height unk P2WSH custody_broken={r_p5_ctrl.details['custody_broken']}")
    assert r_p5_1.verdict == "ADMIT" and r_p5_1.details["custody_broken"] is False
    assert r_p5_2.verdict == "ADMIT" and r_p5_2.details["custody_broken"] is False
    assert r_p5_ctrl.verdict == "ADMIT" and r_p5_ctrl.details["custody_broken"] is True

    # ---- NB-S4-06 (Class II MEDIUM/HIGH): Gatekeeper gossip clearance applies _supersedes_log_record
    #      at state_seq == gossip.state_seq + 1, contradicting PROFILE-artifact-v1:30 (head_state_seq > gossip.state_seq) ----
    ch6 = make_base_chain(tip_h=200)
    ow6, nk6, lsk6 = make_key("nb6-ow"), make_key("nb6-nk"), make_key("nb6-lsk")
    reg6 = add_name_history(ch6, "id/notary6", [{"h": 10, "owner_k": ow6, "val": {"link": {"notary": nk6["xpk"]}}}])
    gen6_tx = H("gen-nb6")
    add_tx(ch6, gen6_tx, h=15, inputs=[make_w_input(H("f-nb6"), 0, lsk6)],
           outputs={"0": {"script_pubkey_hex": lsk6["p2wpkh_spk"], "value_sat": 100000}})
    lid6 = sl.compute_log_id(NET, GEN, "notary", "id/notary6", reg6, {"txid": gen6_tx, "vout": 0})
    iss6 = {"name": "id/notary6", "registration": reg6, "owner_policy": ow6["owner_pol"], "role_policy": nk6["bip340_pol"]}
    act6 = _make_art_notary_act("id/notary6", reg6, ow6, nk6, lid6, aid, tid, ch6)

    # Gossip G1 (state_seq=1, cause="gossip-alert"), on-chain R1 (state_seq=1, cause="chain-formal"),
    # on-chain Reinst2 (state_seq=2, prev_record_id=ca(R1)) AND Reinst3 (state_seq=3, prev_record_id=ca(R2_other))
    g1 = sign_bip340({
        "type": "seallink-log-revocation/1", "network": NET, "genesis": GEN,
        "log_id": lid6, "role": "notary", "issuer": iss6,
        "denial_key": f"target:{tid}|*", "state_seq": 1,
        "reason_code": "gossip-alert", "issued_at": ch6["block_times"]["28"],
    }, nk6)
    r1_chain = sign_bip340({
        "type": "seallink-log-revocation/1", "network": NET, "genesis": GEN,
        "log_id": lid6, "role": "notary", "issuer": iss6,
        "denial_key": f"target:{tid}|*", "state_seq": 1,
        "reason_code": "chain-formal", "issued_at": ch6["block_times"]["29"],
    }, nk6)
    reinst2 = sign_bip340({
        "type": "seallink-log-reinstatement/1", "network": NET, "genesis": GEN,
        "log_id": lid6, "role": "notary", "issuer": iss6,
        "denial_key": f"target:{tid}|*", "state_seq": 2,
        "prev_record_id": sl.content_addr(r1_chain),
        "reason_code": "cleared-2", "issued_at": ch6["block_times"]["30"],
    }, nk6)
    reinst3 = sign_bip340({
        "type": "seallink-log-reinstatement/1", "network": NET, "genesis": GEN,
        "log_id": lid6, "role": "notary", "issuer": iss6,
        "denial_key": f"target:{tid}|*", "state_seq": 3,
        "prev_record_id": sl.content_addr(reinst2),
        "reason_code": "cleared-3", "issued_at": ch6["block_times"]["30"],
    }, nk6)

    def _run_nb6_ticket(sr_head: dict, gossip_env: dict, tag: str) -> sv.VerifierResult:
        cm = copy.deepcopy(ch6)
        log6 = _finish_log_from_gen(cm, gen6_tx, lid6, "id/notary6", reg6, ow6, nk6, lsk6, act6, h_cp=30, lbl=tag, state_recs=[sr_head])
        pol6 = {
            "mode": "standard", "quorum_m": 1, "required_claims": ["build/ok"], "allow_reinstatement": True,
            "trusted_notaries": [{"notary_pin": {"name": "id/notary6", "registration": reg6}, "log_id": lid6}],
        }
        tkt6 = {
            "type": "seallink-ticket/1", "network": NET, "genesis": GEN,
            "artifact_identity": aid, "target_sha256": tid,
            "notarizations": [{
                "notary_act": act6, "checkpoint": log6["cp_env"], "checkpoint_txid": log6["cp_tx"],
                "batch_proof": log6["batch_proof"], "act_smt_proof": log6["act_smt"],
                "target_smt_proof": log6["tgt_smt"], "target_state_record": sr_head,
            }],
        }
        return v.verify_artifact_ticket(tkt6, pol6, sv.ChainView(cm), provisional_revocations=[gossip_env])

    r_nb6_div = _run_nb6_ticket(reinst2, g1, "nb6-s2-g1")        # state_seq=2, prev_record_id=ca(R1) != ca(G1) -> REFUSE!
    r_nb6_ctrl_eq = _run_nb6_ticket(reinst2, r1_chain, "nb6-s2-r1")  # control: prev_record_id == ca(gossip) -> ADMIT!
    r_nb6_ctrl_s3 = _run_nb6_ticket(reinst3, g1, "nb6-s3-g1")    # control: state_seq=3 (delta=2, != ca(G1)) -> ADMIT!
    print(f"  NB-S4-06 (PROFILE-artifact-v1:30 vs _supersedes_log_record, Class II): "
          f"reinst(seq=2, prev=R1) vs G1={r_nb6_div.verdict}/{r_nb6_div.refusal_code}; "
          f"control reinst(seq=2, prev=R1) vs R1={r_nb6_ctrl_eq.verdict}; "
          f"control reinst(seq=3) vs G1={r_nb6_ctrl_s3.verdict}")
    assert r_nb6_div.verdict == "REFUSE" and r_nb6_div.refusal_code == "ARTIFACT_POLICY_DENIED"
    assert r_nb6_ctrl_eq.verdict == "ADMIT"
    assert r_nb6_ctrl_s3.verdict == "ADMIT"


if __name__ == "__main__":
    test_h_s4_09()
    test_h_s4_06()
    test_h_s4_13_and_nb_s4_05_06()
    print("\nALL PART 3 TESTS PASSED!")
