#!/usr/bin/env python3
"""PoC (F-4): registrar-funded OP_NAME_FIRSTUPDATE whose OP_NAME_NEW is NOT native SegWit v0 (legacy P2PKH registrar
wallet; same for P2SH-wrapped SegWit).  nc28.0-valid; Tier-1 (SPEC-02 §3.3 item 4, nc_rpc_adapter firstupdate_self_funded
= False) treats it as an ordinary registrar-funded registration and ADMITs the name after the owner's first SIGHASH_ALL
self-update, while Tier-2 (PROFILE-artifact-v1 §3 checks 1/6) refuses Page 1 with TICKET_PROOF_INVALID forever ->
permanent Tier-1/Tier-2 disagreement on the same registration.  Control: the identical history with a P2WPKH registrar
NAME_NEW is ADMITted by Tier-2.
"""
import argparse
import struct
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_draft11_suite as b11  # noqa: E402  (tx encoder / ECDSA / merkle helpers used by the official suites)

GEN = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
NAME = "id/poc-legacy-reg"
sk_r, sk_o, sk_f = (sl.deterministic_privkey(f"poc-f4-{x}") for x in ("registrar", "owner", "fee"))
pk_r, pk_o, pk_f = (bytes.fromhex(sl.compressed_pubkey(k)) for k in (sk_r, sk_o, sk_f))
OWNER = {"kind": "key", "pk": pk_o.hex()}
o_spk = sl.compile_script_policy(OWNER)[0]
p2wpkh = lambda pk: b"\x00\x14" + sl.hash160(pk)                      # noqa: E731
p2pkh = lambda pk: b"\x76\xa9\x14" + sl.hash160(pk) + b"\x88\xac"     # noqa: E731

def legacy_sighash_all(txd, in_idx, script_code):
    # pre-SegWit SignatureHash(SIGHASH_ALL): scriptCode in the signed input, empty scripts elsewhere
    out = bytearray(struct.pack("<I", txd["version"])) + sl._encode_varint(len(txd["vin"]))
    for i, v in enumerate(txd["vin"]):
        sc = script_code if i == in_idx else b""
        out += v["prev_txid_le"] + struct.pack("<I", v["prev_vout"]) + sl._encode_varint(len(sc)) + sc + struct.pack("<I", v["sequence"])
    out += sl._encode_varint(len(txd["vout"]))
    for o in txd["vout"]:
        out += struct.pack("<Q", o["value_sat"]) + sl._encode_varint(len(o["script_pubkey"])) + o["script_pubkey"]
    out += struct.pack("<I", txd["locktime"]) + struct.pack("<I", 1)
    return sl.dsha256(bytes(out))

def build(legacy: bool):
    rand = sl.sha256(b"poc-f4-rand")[:20]
    reg_trailing = p2pkh(pk_r) if legacy else p2wpkh(pk_r)
    nn_spk = sl.encode_name_output("NAME_NEW", reg_trailing, hash20=sl.hash160(rand + NAME.encode()))
    nn_raw = b11._encode_raw_tx(0x7100, [{"prev_txid": "ab" * 32, "prev_vout": 0, "script_sig": b"\x01\x01"}],
                                [(1_000_000, nn_spk), (600_000, p2wpkh(pk_r))])
    nn = sl.parse_raw_tx(nn_raw)
    fee_txid = "cd" * 32
    fu_vin = [{"prev_txid": nn["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF},
              {"prev_txid": fee_txid, "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    fu_val = b'{"link":{"notary":"' + sl.xonly_pubkey(sl.deterministic_privkey("poc-f4-role")).encode() + b'"}}'
    fu_out = [(1_000_000, sl.encode_name_output("NAME_FIRSTUPDATE", o_spk, name=NAME.encode(), rand=rand, value=fu_val)),
              (100_000, p2wpkh(pk_f))]
    fu_u = sl.parse_raw_tx(b11._encode_raw_tx(0x7100, fu_vin, fu_out))
    sig_f = b11._ecdsa_sign_bip66(sl.compute_bip143_sighash(fu_u, 1, p2pkh(pk_f), 500_000, 1), sk_f)
    if legacy:
        sig_r = b11._ecdsa_sign_bip66(legacy_sighash_all(fu_u, 0, nn_spk), sk_r)
        fu_vin[0]["script_sig"] = bytes([len(sig_r)]) + sig_r + bytes([33]) + pk_r
        wits = [[], [sig_f, pk_f]]
    else:
        sig_r = b11._ecdsa_sign_bip66(sl.compute_bip143_sighash(fu_u, 0, p2pkh(pk_r), 1_000_000, 1), sk_r)
        wits = [[sig_r, pk_r], [sig_f, pk_f]]
    fu_raw = b11._encode_raw_tx(0x7100, fu_vin, fu_out, witnesses=wits)
    fu = sl.parse_raw_tx(fu_raw)
    # owner's first SIGHASH_ALL self-update (restores writer_verified per SPEC-02 §3.3 item 4)
    up_vin = [{"prev_txid": fu["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    up_out = [(1_000_000, sl.encode_name_output("NAME_UPDATE", o_spk, name=NAME.encode(), value=fu_val))]
    up_u = sl.parse_raw_tx(b11._encode_raw_tx(0x7100, up_vin, up_out))
    sig_o = b11._ecdsa_sign_bip66(sl.compute_bip143_sighash(up_u, 0, p2pkh(pk_o), 1_000_000, 1), sk_o)
    up_raw = b11._encode_raw_tx(0x7100, up_vin, up_out, witnesses=[[sig_o, pk_o]])
    up = sl.parse_raw_tx(up_raw)
    # one regtest block (height 1000) holding coinbase, FIRSTUPDATE, UPDATE; real BIP-141 commitment + regtest PoW
    wroot, wbr = b11._btc_merkle_root_and_branches([b"\x00" * 32, fu["wtxid_le"], up["wtxid_le"]])
    cb_raw = b11._encode_raw_tx(2, [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x02\xe8\x03poc-f4"}],
                                [(5_000_000_000, p2wpkh(pk_f)), (0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot + b"\x00" * 32))],
                                witnesses=[[b"\x00" * 32]])
    cb = sl.parse_raw_tx(cb_raw)
    troot, tbr = b11._btc_merkle_root_and_branches([cb["txid_le"], fu["txid_le"], up["txid_le"]])
    tgt = sl.bits_to_target(0x207FFFFF)
    hdr = next(h for n in range(1 << 20) for h in [struct.pack("<I", 0x00010004) + sl.sha256(b"prev999") + troot
                                                   + struct.pack("<III", 1796000000, 0x207FFFFF, n)]
               if int.from_bytes(sl.dsha256(h), "little") <= tgt)
    bh = sl.dsha256(hdr)[::-1].hex()
    common = {"block_hash": bh, "block_header_hex": hdr.hex(), "block_height": 1000, "coinbase_merkle_branch": tbr[0],
              "coinbase_tx_hex": cb_raw.hex(), "wtxid_coinbase_branch": wbr[0]}
    p0 = {**common, "prevout_tx_hex": nn_raw.hex(), "tx_hex": fu_raw.hex(), "tx_index": 1, "txid_branch": tbr[1], "wtxid_branch": wbr[1]}
    p1 = {**common, "prevout_tx_hex": fu_raw.hex(), "tx_hex": up_raw.hex(), "tx_index": 2, "txid_branch": tbr[2], "wtxid_branch": wbr[2]}
    page = {"type": "seallink-tier2-name-history/1", "network": "regtest", "genesis": GEN, "name": NAME,
            "registration": {"txid": fu["txid"], "vout": 0}, "limit": 2,
            "headers": [{"height": 1000, "header_hex": hdr.hex()}], "updates": [p0, p1], "has_more": False}
    lineage = {"registration": {"txid": fu["txid"], "vout": 0}, "history_truncated": False, "updates": [
        {"txid": fu["txid"], "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 1000, "block_hash": bh, "block_time": 1795999000,
         "output_script_hex": fu_out[0][1].hex(), "owner_policy": OWNER, "firstupdate_self_funded": False},
        {"txid": up["txid"], "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 1000, "block_hash": bh, "block_time": 1795999000,
         "output_script_hex": up_out[0][1].hex(), "owner_policy": OWNER,
         "prev_input": {"txid": fu["txid"], "vout": 0, "sighash_bytes": [1], "witness_policy": OWNER}}]}
    return page, lineage, bh, fu

v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GEN, enforce_schemas=True, require_jsonschema=True,
                     enabled_modules=["core", "artifact-notarization"])
out = {}
for legacy in (False, True):
    page, lineage, bh, fu = build(legacy)
    in0 = fu["vin"][0]
    r = v.verify_tier2_name_history_page(page, OWNER)
    oa = [u["owner_authored"] for u in (r.details or {}).get("verified_updates", [])]
    cv = sv.ChainView({"network": "regtest", "genesis": GEN, "tip_height": 1005, "tip_hash": "ee" * 32,
                       "blocks": {bh: 1000, "ee" * 32: 1005}, "names": {NAME: lineage}})
    _, t1err = v.resolve_name(NAME, cv, expected_owner_policy=OWNER, expected_registration=lineage["registration"])
    tag = "legacy P2PKH registrar NAME_NEW" if legacy else "P2WPKH registrar NAME_NEW (control)"
    print(f"{tag}: FIRSTUPDATE name input scriptSig={len(in0['script_sig'])}B witness_items={len(in0['witness'])}")
    print(f"   Tier-2 Page 1 -> {r.verdict} {r.refusal_code} owner_authored={oa}")
    print(f"   Tier-1 resolve_name(owner) -> {'ADMIT' if t1err is None else 'REFUSE'} {t1err}")
    out[legacy] = (r.verdict, r.refusal_code, t1err)
ok = out[False] == ("ADMIT", None, None) and out[True] == ("REFUSE", "TICKET_PROOF_INVALID", None)
print("RESULT: CONFIRMED Tier-2 permanently refuses a nc28.0-valid registrar-funded registration that Tier-1 admits"
      if ok else "RESULT: NOT CONFIRMED")
