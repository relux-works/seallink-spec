#!/usr/bin/env python3
"""PoC H-09 [Class II — HIGH]: Post-custody-break TrustedOriginIssuerPin forgery via require_custody_chain=False default.

Citations:
  - Spec: spec/SPEC-04-origin-and-guardianship.md §2.1(1),(6) (L35, L43);
          spec/SPEC-05-contracts-and-credentials.md §4.2 Step 6b (L128)
  - Impl: tools/seallink_verifier.py:5129 (verify_issuer_role_at_height defaults require_custody_chain=False),
          tools/seallink_verifier.py:7269,7505,7544,9851,9956,10284 (verify_origin_and_status overrides True)

Demonstrates:
  - Positive (Class II clean-room divergence): A clean-room verifier following SPEC-05 §4.2(6b)
    (which defaults require_custody_chain=False on verify_issuer_role_at_height and lists only
    credential/notary/release/log_checkpoint as True, omitting verify_origin_and_status while
    SPEC-04 never mentions require_custody_chain) ADMITS a forged seallink-origin/1 signed by an
    attacker who stole id/reg via a non-SIGHASH_ALL custody break and self-updated link.cred.
  - Negative control: With require_custody_chain=True (as tools/seallink_verifier.py passes in
    verify_origin_and_status), the exact same forged origin is refused (NAME_WRITER_UNVERIFIED /
    ORIGIN_UNVERIFIED), while an unbroken SIGHASH_ALL rotation is admitted.
"""
from __future__ import annotations

import copy
import sys

import seallink_ref as sl
import seallink_verifier as sv


def _mk_chain(tip_h: int = 125, now: int = 1770000000) -> dict:
    tip_hash = sl.sha256(f"blk-{tip_h}".encode()).hex()
    blocks = {sl.sha256(f"blk-{h}".encode()).hex(): h for h in range(0, tip_h + 1)}
    return {
        "network": "regtest",
        "genesis": "00" * 32,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_memory",
        "tip_header_time": now - 60,
        "tip_first_sight": now - 50,
        "tip_median_time_past": now - 120,
        "credible_utc_interval": [now - 60, now + 60],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "now": now},
        },
        "rebracket_tip": {
            "height": tip_h,
            "hash": tip_hash,
            "now": now,
            "header_time": now - 60,
            "first_sight": now - 50,
        },
        "blocks": blocks,
        "block_times": {str(h): now - 120 - (tip_h - h) * 60 for h in range(0, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
        "manifests": {},
    }


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    sk_reg0 = sl.deterministic_privkey("h09-reg0")
    pol_reg0 = {"kind": "key", "pk": sl.compressed_pubkey(sk_reg0)}
    spk_reg0, _ = sl.compile_script_policy(pol_reg0)

    sk_att = sl.deterministic_privkey("h09-att")
    pol_att = {"kind": "key", "pk": sl.compressed_pubkey(sk_att)}
    spk_att, _ = sl.compile_script_policy(pol_att)

    sk_att_c = sl.deterministic_privkey("h09-att-c")
    pk_att_c = sl.xonly_pubkey(sk_att_c)

    sk_subj = sl.deterministic_privkey("h09-subj")
    pol_subj = {"kind": "key", "pk": sl.compressed_pubkey(sk_subj)}
    spk_subj, _ = sl.compile_script_policy(pol_subj)
    pk_subj_init = sl.xonly_pubkey(sl.deterministic_privkey("h09-subj-init"))

    sk_bs = sl.deterministic_privkey("h09-bs")
    pol_bs = {"kind": "key", "pk": sl.compressed_pubkey(sk_bs)}
    spk_bs, _ = sl.compile_script_policy(pol_bs)

    sk_ss = sl.deterministic_privkey("h09-ss")
    pol_ss = {"kind": "key", "pk": sl.compressed_pubkey(sk_ss)}
    spk_ss, _ = sl.compile_script_policy(pol_ss)

    reg_pin = {"txid": "a0" * 32, "vout": 0}
    u_r0 = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"blk-100").hex(),
        "op": "NAME_FIRSTUPDATE",
        "txid": "a0" * 32,
        "vout": 0,
        "owner_policy": pol_reg0,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output(
            "NAME_FIRSTUPDATE", spk_reg0, name=b"id/reg", rand=b"\x01" * 8, value=b"{}"
        ).hex(),
    }
    # Custody break at h=110: non-SIGHASH_ALL (0x81) theft transfer P_reg0 -> P_att
    u_r1 = {
        "confirmed_height": 110,
        "block_hash": sl.sha256(b"blk-110").hex(),
        "op": "NAME_UPDATE",
        "txid": "a1" * 32,
        "vout": 0,
        "owner_policy": pol_att,
        "prev_input": {"txid": "a0" * 32, "vout": 0, "witness_policy": pol_reg0, "sighash_bytes": [0x81]},
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_att, name=b"id/reg", value=b"{}").hex(),
    }
    # Attacker self-update at h=112 restoring writer_verified=True under P_att with link.cred=pk_att_c
    u_r2 = {
        "confirmed_height": 112,
        "block_hash": sl.sha256(b"blk-112").hex(),
        "op": "NAME_UPDATE",
        "txid": "a2" * 32,
        "vout": 0,
        "owner_policy": pol_att,
        "prev_input": {"txid": "a1" * 32, "vout": 0, "witness_policy": pol_att, "sighash_bytes": [0x01]},
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", spk_att, name=b"id/reg", value=sl.jcs_encode({"link": {"cred": pk_att_c}})
        ).hex(),
    }

    ch = _mk_chain(tip_h=125)
    ch["names"]["id/reg"] = {"registration": reg_pin, "updates": [u_r0, u_r1, u_r2]}
    ch["name_registrations"]["id/reg"] = [ch["names"]["id/reg"]]

    bs_tx, ss_tx, orig_tx, bind_tx, b1_tx, fund_tx = (
        "b1" * 32,
        "b2" * 32,
        "b3" * 32,
        "b4" * 32,
        "b5" * 32,
        "f0" * 32,
    )
    ch["txs"][fund_tx] = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"blk-100").hex(),
        "outputs": {"0": {"script_pubkey_hex": spk_bs.hex(), "value_sat": 10000}},
    }
    ch["txs"][bs_tx] = {
        "confirmed_height": 113,
        "block_hash": sl.sha256(b"blk-113").hex(),
        "inputs": [sv.make_segwit_input(fund_tx, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk_bs.hex(), "value_sat": 546, "spent_by_txid": bind_tx}},
    }
    ch["txs"][ss_tx] = {
        "confirmed_height": 113,
        "block_hash": sl.sha256(b"blk-113").hex(),
        "inputs": [sv.make_segwit_input(fund_tx, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk_ss.hex(), "value_sat": 546}},
    }
    orig_p = {
        "binding_seal": {"script_policy": pol_bs, "txid": bs_tx, "vout": 0},
        "claims": {"intended_name": "id/forged", "intended_owner_policy": pol_subj},
        "genesis": "00" * 32,
        "issuer": {"name": "id/reg", "owner_policy": pol_att, "registration": reg_pin, "role_policy": {"m": 1, "pks": [pk_att_c]}},
        "name_recovery": {"mode": "none"},
        "network": "regtest",
        "origin_class": "person",
        "request_sha256": "55" * 32,
        "status_seal": {"script_policy": pol_ss, "txid": ss_tx, "vout": 0},
        "subject_initial_key": pk_subj_init,
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [sk_att_c])
    oid = sl.object_id(orig_p)
    ch["txs"][orig_tx] = {
        "confirmed_height": 114,
        "block_hash": sl.sha256(b"blk-114").hex(),
        "inputs": [sv.make_segwit_input(fund_tx, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex(), "value_sat": 0}},
    }
    b1_reg = {"txid": b1_tx, "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": "00" * 32,
        "name": "id/forged",
        "network": "regtest",
        "origin_id": oid,
        "owner_policy": pol_subj,
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    ch["txs"][bind_tx] = {
        "confirmed_height": 116,
        "block_hash": sl.sha256(b"blk-116").hex(),
        "inputs": [sv.make_segwit_input(bs_tx, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_tx, reg_vout=0).hex(), "value_sat": 0}},
    }
    u_b1 = {
        "confirmed_height": 115,
        "block_hash": sl.sha256(b"blk-115").hex(),
        "op": "NAME_FIRSTUPDATE",
        "txid": b1_tx,
        "vout": 0,
        "owner_policy": pol_subj,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output(
            "NAME_FIRSTUPDATE", spk_subj, name=b"id/forged", rand=b"\x03" * 8, value=sl.jcs_encode({"link": {"origin": oid}})
        ).hex(),
    }
    ch["names"]["id/forged"] = {"registration": b1_reg, "updates": [u_b1]}
    ch["name_registrations"]["id/forged"] = [ch["names"]["id/forged"]]

    v = sv.Tier1Verifier("regtest", "00" * 32, trusted_origin_issuer_pins=[{"name": "id/reg", "registration": reg_pin}])
    bundle = {"origin": orig_env, "origin_anchor_txid": orig_tx, "name_binding": b1_obj, "name_binding_txid": bind_tx}

    # Positive assertion (Class II): verify_issuer_role_at_height with SPEC-05 §4.2(6b) default
    # require_custody_chain=False ADMITS the post-custody-break forged origin issuer!
    assert v._is_trusted_origin_issuer(orig_p["issuer"], anchor_height=114) is True
    err_default = v.verify_issuer_role_at_height(orig_p["issuer"], orig_env, "cred", 114, sv.ChainView(ch))
    assert err_default is None, f"expected default verify_issuer_role_at_height to admit post-break origin, got {err_default}"
    print("PASS [positive/Class II]: verify_issuer_role_at_height default (require_custody_chain=False per SPEC-05 §4.2(6b)) ADMITS post-custody-break TrustedOriginIssuerPin forged origin")

    # Negative control: tools/seallink_verifier.py overrides require_custody_chain=True inside
    # verify_origin_and_status (and explicit require_custody_chain=True rejects), while unbroken SIGHASH_ALL passes!
    err_strict = v.verify_issuer_role_at_height(
        orig_p["issuer"], orig_env, "cred", 114, sv.ChainView(ch), require_custody_chain=True
    )
    assert err_strict == "NAME_WRITER_UNVERIFIED", f"expected NAME_WRITER_UNVERIFIED, got {err_strict}"
    st_def, err_def = v.verify_origin_and_status(bundle, sv.ChainView(ch))
    assert st_def is None and err_def == "ORIGIN_UNVERIFIED", f"expected ORIGIN_UNVERIFIED, got {(st_def, err_def)}"

    ch_ok = copy.deepcopy(ch)
    ch_ok["names"]["id/reg"]["updates"][1]["prev_input"]["sighash_bytes"] = [0x01]
    ch_ok["name_registrations"]["id/reg"] = [ch_ok["names"]["id/reg"]]
    st_ok, err_ok = v.verify_origin_and_status(bundle, sv.ChainView(ch_ok))
    assert err_ok is None and st_ok is not None and st_ok["origin_id"] == oid
    print("PASS [negative control]: require_custody_chain=True / verify_origin_and_status rejects broken custody (ORIGIN_UNVERIFIED) and admits clean SIGHASH_ALL rotation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
