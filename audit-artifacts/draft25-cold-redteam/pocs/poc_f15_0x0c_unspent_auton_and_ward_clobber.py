#!/usr/bin/env python3
"""PoC for F-15 [HIGH, Class I — H3-01 #4 2nd-order]:
Autonomous 0x0c Emergency Recovery False Bricking on Unspent Target + Ward 0x0c effective_binding Clobber:
  (1) Autonomous path (seallink_verifier.py:8405-8407 & 8431-8433):
      After a valid 0x0c emergency recovery promotes onto a newly-registered unspent
      NAME_FIRSTUPDATE B_2 (whose observed owner_policy is {"kind": "unknown_unspent_spk", ...},
      matching what ColdNamecoinObserver produces before B_2 is ever spent, with
      firstupdate_self_funded=True), the autonomous finalization omits
      `allow_unspent_rec_fu=(active_binding.get("binding_mode") == "recovery")` ->
      _verify_active_binding_custody_and_owner returns ORIGIN_STATUS_INCOMPLETE, falsely
      bricking a legitimate recovered autonomous origin until B_2 performs an extra NAME_UPDATE!
  (2) Ward path (seallink_verifier.py:9145-9152 & 6162):
      Passes allow_unspent_rec_fu=True, which returns {"kind": "unknown_unspent_spk", "spk_hex": ...}
      and unconditionally overwrites eff_binding_w["owner_policy"] — CLOBBERING the verified
      schema-valid OwnerScriptPolicy {"kind": "key", "pk": ...} from active_binding with an
      internal non-schema placeholder dict!
  - NEGATIVE CONTROL: Once B_2 has a single confirmed NAME_UPDATE revealing its SegWit key
    (or owner_policy is resolved), autonomous 0x0c succeeds cleanly AND ward effective_binding
    retains its schema-valid OwnerScriptPolicy!

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    op = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(op)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": op, "spk": spk}


def run_0x0c_case(*, is_ward: bool, b2_unspent_unknown_spk: bool) -> tuple[dict | None, str | None]:
    tag = f"{'w' if is_ward else 'a'}-{'unk' if b2_unspent_unknown_spk else 'rev'}"
    reg_iss_tx = h32(f"f15-reg-iss-{tag}")
    v = sv.Tier1Verifier(
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        trusted_origin_issuer_pins=[
            {"name": "id/f15-reg", "registration": {"txid": reg_iss_tx, "vout": 0}, "valid_from_height": 90}
        ],
    )
    assert v.enforce_schemas is True and v.require_jsonschema is True

    now = int(time.time())
    tip_h = 350
    bhashes = {h: h32(f"f15-b-{tag}-{h}") for h in range(90, tip_h + 1)}
    blocks = {bh: h for h, bh in bhashes.items()}
    btimes = {str(h): now - (tip_h - h) * 600 - 60 for h in bhashes}

    k_reg_own = mk_key(f"f15-reg-own-{tag}")
    k_reg_cred = mk_key(f"f15-reg-cred-{tag}")
    k_subj = mk_key(f"f15-subj-{tag}")
    k_stat = mk_key(f"f15-stat-{tag}")
    k_bind = mk_key(f"f15-bind-{tag}")
    k_rec_d = mk_key(f"f15-rec-d-{tag}")
    k_rec_a = mk_key(f"f15-rec-a-{tag}")
    k_b1 = mk_key(f"f15-b1-{tag}")
    k_b2 = mk_key(f"f15-b2-{tag}")
    k_g1_own = mk_key(f"f15-g1-own-{tag}")
    k_g1_act = mk_key(f"f15-g1-act-{tag}")
    k_chal = mk_key(f"f15-chal-{tag}")
    sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    fund_tx = h32(f"f15-fund-{tag}")
    stat_tx = h32(f"f15-stat-tx-{tag}")
    bind_tx = h32(f"f15-bind-tx-{tag}")
    rec_seal_tx = h32(f"f15-rseal-tx-{tag}")
    orig_anc_tx = h32(f"f15-orig-anc-{tag}")
    b1_reg_tx = h32(f"f15-b1-reg-{tag}")
    bind_0c_tx = h32(f"f15-bind-0c-{tag}")
    b2_reg_tx = h32(f"f15-b2-reg-{tag}")
    b2_u1_tx = h32(f"f15-b2-u1-{tag}")
    rec_0c_tx = h32(f"f15-rec-0c-{tag}")
    vac_tx = h32(f"f15-vac-tx-{tag}")
    roster_tx = h32(f"f15-roster-tx-{tag}")
    g1_reg_tx = h32(f"f15-g1-reg-{tag}")

    rec_seal_pol = {
        "kind": "branch",
        "template": "both_of_2",
        "keys": {"a": min(k_rec_d["pk33"], k_rec_a["pk33"]), "b": max(k_rec_d["pk33"], k_rec_a["pk33"])},
    }
    rec_spk_b, rec_ws = sl.compile_script_policy(rec_seal_pol)
    assert rec_ws is not None
    rec_seal_spk = rec_spk_b.hex()

    maj_salt = h32(f"f15-maj-salt-{tag}")
    maj_unix = now + 10_000_000
    g1_pin = {"name": "id/f15-g1", "registration": {"txid": g1_reg_tx, "vout": 0}, "owner_policy": k_g1_own["owner_pol"]}
    g1_salt = h32(f"f15-g1-salt-{tag}")
    g1_comm = sl.clause_commit(g1_salt, g1_pin)
    orig_p: dict = {
        "type": "seallink-origin/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "origin_class": "person",
        "issuer": {
            "name": "id/f15-reg",
            "registration": {"txid": reg_iss_tx, "vout": 0},
            "owner_policy": k_reg_own["owner_pol"],
            "role_policy": {"m": 1, "pks": [k_reg_cred["xonly"]]},
        },
        "request_sha256": h32(f"f15-req-{tag}"),
        "subject_initial_key": k_subj["xonly"],
        "binding_seal": {"txid": bind_tx, "vout": 0, "script_policy": k_bind["owner_pol"]},
        "status_seal": {"txid": stat_tx, "vout": 0, "script_policy": k_stat["owner_pol"]},
        "claims": {"intended_name": "id/f15-b1", "intended_owner_policy": k_b1["owner_pol"]},
        "name_recovery": {
            "mode": "dual_party_delayed",
            "disposer_pk": k_rec_d["pk33"],
            "arbiter_pk": k_rec_a["pk33"],
            "delay_blocks": 144,
            "recovery_seal": {"txid": rec_seal_tx, "vout": 0, "script_policy": rec_seal_pol},
        },
    }
    if is_ward:
        orig_p["claims"]["majority_commitment"] = sl.clause_commit(maj_salt, {"majority_unix": maj_unix})
        orig_p["guardian_policy"] = {
            "revision": 1,
            "revision_size": 1,
            "disposer_pk": k_rec_d["pk33"],
            "arbiter_pk": k_rec_a["pk33"],
            "challenger_pk": k_chal["pk33"],
            "roster_seal": {"txid": roster_tx, "vout": 0, "script_policy": rec_seal_pol},
            "appointment_delay_blocks": 10,
            "quorums": {
                "routine_read": {"num": 1, "den": 1, "min": 1},
                "effect_grant": {"num": 1, "den": 1, "min": 1},
                "contract_assent": {"num": 1, "den": 1, "min": 1},
                "custody_change": {"num": 1, "den": 1, "min": 1},
            },
            "slots": [{"slot": 1, "initial_guardian_commitment": g1_comm, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        }
    orig_env = sl.sign_envelope(orig_p, [k_reg_cred["sk"]])
    oid = sl.object_id(orig_p)

    b1_p = {
        "type": "seallink-name-binding/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "origin_id": oid,
        "seq": 1,
        "binding_mode": "initial",
        "name": "id/f15-b1",
        "registration": {"txid": b1_reg_tx, "vout": 0},
        "owner_policy": k_b1["owner_pol"],
    }
    b2_p = {
        "type": "seallink-name-binding/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "origin_id": oid,
        "seq": 2,
        "binding_mode": "recovery",
        "name": "id/f15-b2",
        "registration": {"txid": b2_reg_tx, "vout": 0},
        "owner_policy": k_b2["owner_pol"],
        "supersedes_binding_id": sl.object_id(b1_p),
        "next_recovery_vout": 1,
        "next_recovery_policy": rec_seal_pol,
    }

    val_reg = sl.jcs_encode({"link": {"cred": k_reg_cred["xonly"]}})
    val_oid = sl.jcs_encode({"link": {"origin": oid}})
    val_g1 = sl.jcs_encode({"link": {"grant": k_g1_act["xonly"]}})

    def mk_upd(op_s: str, nm: str, txid: str, h: int, spk_h: str, pol: dict, val_b: bytes, rand_b: bytes = b"") -> dict:
        if op_s == "NAME_FIRSTUPDATE":
            osh = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(spk_h), name=nm.encode(), rand=rand_b, value=val_b).hex()
        else:
            osh = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_h), name=nm.encode(), value=val_b).hex()
        return {
            "op": op_s,
            "txid": txid,
            "vout": 0,
            "confirmed_height": h,
            "block_hash": bhashes[h],
            "version": 0x7100,
            "owner_policy": pol,
            "output_script_hex": osh,
            "value_raw": val_b.decode("utf-8"),
            "witness_w": True,
            "firstupdate_self_funded": True,
        }

    b2_fu_pol = {"kind": "unknown_unspent_spk", "spk_hex": k_b2["spk"]} if b2_unspent_unknown_spk else k_b2["owner_pol"]
    b2_updates = [mk_upd("NAME_FIRSTUPDATE", "id/f15-b2", b2_reg_tx, 108, k_b2["spk"], b2_fu_pol, val_oid, b"\x22" * 20)]
    if not b2_unspent_unknown_spk:
        b2_updates.append(
            {
                **mk_upd("NAME_UPDATE", "id/f15-b2", b2_u1_tx, 109, k_b2["spk"], k_b2["owner_pol"], val_oid),
                "prev_input": {"txid": b2_reg_tx, "vout": 0, "sighash_bytes": [1], "witness_policy": k_b2["owner_pol"]},
            }
        )

    txs = {
        fund_tx: {
            "confirmed_height": 94,
            "block_hash": bhashes[94],
            "inputs": [],
            "outputs": {
                "0": {"script_pubkey_hex": k_stat["spk"]},
                "1": {"script_pubkey_hex": k_bind["spk"]},
                "2": {"script_pubkey_hex": k_reg_own["spk"]},
                "3": {"script_pubkey_hex": rec_seal_spk},
                "4": {"script_pubkey_hex": rec_seal_spk},
                "5": {"script_pubkey_hex": rec_seal_spk},
            },
        },
        stat_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_stat["pk33"]]}],
            "outputs": {"0": {"script_pubkey_hex": k_stat["spk"]}},
        },
        bind_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_der, k_bind["pk33"]]}],
            "outputs": {"0": {"script_pubkey_hex": k_bind["spk"], "spent_by_txid": bind_0c_tx}},
        },
        rec_seal_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 3, "script_sig_hex": "", "witness": ["", sig_der, sig_der, rec_ws.hex()]}],
            "outputs": {"0": {"script_pubkey_hex": rec_seal_spk, "spent_by_txid": rec_0c_tx}},
        },
        vac_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 4, "script_sig_hex": "", "witness": ["", sig_der, sig_der, rec_ws.hex()]}],
            "outputs": {"0": {"script_pubkey_hex": rec_seal_spk}},
        },
        roster_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 5, "script_sig_hex": "", "witness": ["", sig_der, sig_der, rec_ws.hex()]}],
            "outputs": {"0": {"script_pubkey_hex": rec_seal_spk}},
        },
        orig_anc_tx: {
            "confirmed_height": 101,
            "block_hash": bhashes[101],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 2, "script_sig_hex": "", "witness": [sig_der, k_reg_own["pk33"]]}],
            "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex(), "value_sat": 0}},
        },
        bind_0c_tx: {
            "confirmed_height": 103,
            "block_hash": bhashes[103],
            "inputs": [{"prev_txid": bind_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_bind["pk33"]]}],
            "outputs": {
                "0": {
                    "script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b1_p), reg_txid_hex=b1_reg_tx, reg_vout=0).hex(),
                    "value_sat": 0,
                }
            },
        },
        rec_0c_tx: {
            "confirmed_height": 110,
            "block_hash": bhashes[110],
            "inputs": [{"prev_txid": rec_seal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_der, sig_der, rec_ws.hex()]}],
            "outputs": {
                "0": {
                    "script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b2_p), reg_txid_hex=b2_reg_tx, reg_vout=0).hex(),
                    "value_sat": 0,
                },
                "1": {"script_pubkey_hex": rec_seal_spk, "value_sat": 1000},
            },
        },
    }

    names = {
        "id/f15-reg": {
            "registration": {"txid": reg_iss_tx, "vout": 0},
            "updates": [mk_upd("NAME_FIRSTUPDATE", "id/f15-reg", reg_iss_tx, 95, k_reg_own["spk"], k_reg_own["owner_pol"], val_reg, b"\x01" * 20)],
        },
        "id/f15-b1": {
            "registration": {"txid": b1_reg_tx, "vout": 0},
            "updates": [mk_upd("NAME_FIRSTUPDATE", "id/f15-b1", b1_reg_tx, 102, k_b1["spk"], k_b1["owner_pol"], val_oid, b"\x11" * 20)],
        },
        "id/f15-b2": {
            "registration": {"txid": b2_reg_tx, "vout": 0},
            "updates": b2_updates,
        },
        "id/f15-g1": {
            "registration": {"txid": g1_reg_tx, "vout": 0},
            "updates": [mk_upd("NAME_FIRSTUPDATE", "id/f15-g1", g1_reg_tx, 96, k_g1_own["spk"], k_g1_own["owner_pol"], val_g1, b"\x33" * 20)],
        },
    }

    cv = {
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "tip_height": tip_h,
        "tip_hash": bhashes[tip_h],
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 600,
        "now": now,
        "clock_watermark": now - 10,
        "tip_first_sight": now - 30,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": bhashes[tip_h]}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bhashes[tip_h]},
            "end": {"height": tip_h, "hash": bhashes[tip_h]},
        },
        "credible_utc_interval": [now - 5, now + 5],
        "blocks": blocks,
        "block_times": btimes,
        "txs": txs,
        "utxos": {},
        "spent_by": {},
        "names": names,
    }
    ob: dict = {
        "origin": orig_env,
        "origin_anchor_txid": orig_anc_tx,
        "name_binding": b1_p,
        "name_binding_txid": bind_0c_tx,
        "recovery_bindings": [b2_p],
    }
    if is_ward:
        ob["opened_majority_unix"] = maj_unix
        ob["majority_salt_hex"] = maj_salt
        ob["initial_guardian_disclosures"] = {"1": {"guardian": g1_pin, "salt_hex": g1_salt}}
    return v.verify_origin_and_status(ob, sv.ChainView(cv))


def main() -> None:
    # --- EXPLOIT (1): Autonomous 0x0c onto unspent self-funded B_2 (unknown_unspent_spk) falsely bricks with ORIGIN_STATUS_INCOMPLETE! ---
    st_a_exp, err_a_exp = run_0x0c_case(is_ward=False, b2_unspent_unknown_spk=True)
    assert st_a_exp is None and err_a_exp == "ORIGIN_STATUS_INCOMPLETE", (st_a_exp, err_a_exp)

    # --- EXPLOIT (2): Ward 0x0c onto identical unspent self-funded B_2 SUCCEEDS, yet CLOBBERS effective_binding.owner_policy with unknown_unspent_spk! ---
    st_w_exp, err_w_exp = run_0x0c_case(is_ward=True, b2_unspent_unknown_spk=True)
    assert err_w_exp is None and st_w_exp is not None, (st_w_exp, err_w_exp)
    assert st_w_exp["binding"]["owner_policy"]["kind"] == "key"
    assert st_w_exp["effective_binding"]["owner_policy"]["kind"] == "unknown_unspent_spk", st_w_exp["effective_binding"]

    # --- NEGATIVE CONTROLS: Once B_2 reveals its key via NAME_UPDATE, BOTH autonomous & ward succeed with schema-valid owner_policy! ---
    st_a_neg, err_a_neg = run_0x0c_case(is_ward=False, b2_unspent_unknown_spk=False)
    assert err_a_neg is None and st_a_neg is not None and st_a_neg["effective_binding"]["name"] == "id/f15-b2", (st_a_neg, err_a_neg)
    assert st_a_neg["effective_binding"]["owner_policy"]["kind"] == "key"

    st_w_neg, err_w_neg = run_0x0c_case(is_ward=True, b2_unspent_unknown_spk=False)
    assert err_w_neg is None and st_w_neg is not None and st_w_neg["effective_binding"]["owner_policy"]["kind"] == "key", (st_w_neg, err_w_neg)

    print(
        "PASS F-15: Confirmed autonomous 0x0c false ORIGIN_STATUS_INCOMPLETE bricking on unspent self-funded B_2 "
        "AND ward 0x0c clobber of effective_binding.owner_policy with unknown_unspent_spk + 2 negative controls."
    )


if __name__ == "__main__":
    main()
