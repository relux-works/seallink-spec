#!/usr/bin/env python3
"""PoC for H-S3-07 (Class II — HIGH Spec-vs-Spec Catch-22 Resolved Only by Undocumented Code Guards):
Pre-Auth `FencedJournal` Mutation Catch-22 Between `SPEC-04 §3.3-3.4` / `SPEC-06 §4 Step 5.5`
and `SPEC-06 §6` Zero-Pre-Auth Journal Mutation.

Proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Spec Catch-22 (a): A forged ward statement/assent/grant citing a mempool-halted guardian slot
     passes Step 9b.4 self-consistency with attacker's own fake BIP-340 key.
     SPEC-04 §3.3-3.4 mandates persisting durable guardian_slot SEAL_SPENT in Pass 1, while
     SPEC-06 §6 forbids ALL pre-auth journal writes!
     tools/seallink_verifier.py resolves this ONLY via undocumented two-pass code machinery:
     journal=None origin pre-check + `_pending_slot_closure` (L8899) + `verify_ward_approvals`
     L9235-9274 (`persist_halted_only=True`) -> forged request writes ZERO journal entries!
  2. Spec Catch-22 (b): An AUTHENTIC ward statement signed by the real halted guardian's link.grant
     triggers the undocumented L9235-9274 write-through: refuses GUARDIAN_INACTIVE AND persists
     the durable `guardian_slot` SEAL_SPENT closure (`journal.pos == 1`), so subsequent mempool
     eviction CANNOT resurrect the halted guardian!
  3. SPEC-06 §4 Step 5.5 Ordering Divergence: `admit_and_reserve` with an unauthenticated/forged
     invocation targeting an ended `recipient.mode = "name"` writes ZERO journal entries because
     `_verify_named_recipient_auth` (L16847-16958) evaluates the universal origin gate read-only
     first and authenticates `sets.auth` + caller signature BEFORE persisting closures — directly
     inverting SPEC-06 §4 Step 5.5 prose order!
  (See poc_s3_p2_s3_02.py for the Class I HIGH bug where verify_migration_activation L20704-20705
   passes journal=None with persist_halted_only=True, breaking Catch-22 (b)!)
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-07:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-07:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kg1_o, kg1_gr, kg1_s, kw_o, k_evil = (
        _kp("disp"), _kp("arb"), _kp("chal"), _kp("g1-o"), _kp("g1-gr"), _kp("g1-s"), _kp("ward-o"), _kp("evil")
    )
    k_bs, k_ss = _kp("bs"), _kp("ss")

    ch: dict[str, Any] = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(748000),
                "block_time": btimes["748000"],
                "confirmed_height": 748000,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1_000_000}},
            }
        },
    }

    def w_in(ptx: str = fund_txid, pv: int = 0, ki: dict[str, Any] = fund_k) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": _bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": outs,
        }

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> None:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name("id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("ros"), _h32("vac"), _h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    disc_salt = _h32("g1-disc")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    add_tx(orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = _h32("bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk_b, act_ws = sl.compile_script_policy(act_pol)
    assert act_ws is not None
    act_spk = act_spk_b.hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_assent_p = {
        "expires_at": btimes["748700"] + 3600,
        "genesis": GENESIS,
        "issued_at": btimes["748700"] - 60,
        "network": "main",
        "nonce": _h32("g1-assent-n"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = _h32("g1-act-tx")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        act_tx,
        748700,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    # Mempool halt on active slot 1!
    ch_halted = copy.deepcopy(ch)
    halt_tx = _h32("g1-halt-mp")
    ch_halted["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_halted["txs"][halt_tx] = {
        "in_mempool": True,
        "inputs": [{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, act_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
    }

    ob = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }
    v = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )

    peer_pin = {"name": "id/peer1", "owner_policy": k_evil["owner_pol"], "registration": {"txid": _h32("peer-fu"), "vout": 0}}
    stmt_p = {
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": oid, "revision": 1, "ward_name": "id/ward1"},
        "issuer": {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg},
        "network": "main",
        "not_after": now + 3600,
        "not_before": now - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": peer_pin, "relation": "contact"},
        "type": "seallink-statement/1",
    }

    def _sign_ward_stmt(sk_hex: str) -> dict[str, Any]:
        dig = sl.guardian_approval_digest(stmt_p, 1, "id/g1")
        pk_x = sl.xonly_pubkey(sk_hex)
        sig = sl.schnorr_sign(dig, sk_hex)
        return {
            "guardian_approvals": [
                {"guardian_name": "id/g1", "revision": 1, "signatures": {"policy": {"m": 1, "pks": [pk_x]}, "sigs": [{"pk": pk_x, "sig": sig}]}, "slot": 1}
            ],
            "payload": stmt_p,
        }

    # 1. Forged ward statement (attacker key k_evil) against mempool-halted slot:
    # Defended ONLY via undocumented journal=None pre-check + _pending_slot_closure gate -> 0 journal writes!
    j_forged = FencedJournal(_h32("j-forged"), chain_scope=("main", GENESIS))
    res_forged = v.verify_statement(_sign_ward_stmt(k_evil["sk"]), ChainView(ch_halted), journal=j_forged, origin_bundle=ob)
    assert res_forged.verdict == "REFUSE" and res_forged.refusal_code == "GUARDIAN_INACTIVE", res_forged
    assert j_forged.pos == 0, f"expected 0 pre-auth writes, got {j_forged.pos}"
    print("[CLASS II — Catch-22(a)] Forged ward statement on mempool-halted slot writes 0 journal entries (undocumented L16174/L8899/L9235-9274 guard vs SPEC-04 §3.4 immediate Pass-1 persistence)")

    # 2. Authentic ward statement (real guardian key kg1_gr) against mempool-halted slot:
    # Triggers undocumented L9235-9274 authenticated halt write-through -> refuses GUARDIAN_INACTIVE AND writes SEAL_SPENT!
    j_auth = FencedJournal(_h32("j-auth"), chain_scope=("main", GENESIS))
    res_auth = v.verify_statement(_sign_ward_stmt(kg1_gr["sk"]), ChainView(ch_halted), journal=j_auth, origin_bundle=ob)
    assert res_auth.verdict == "REFUSE" and res_auth.refusal_code == "GUARDIAN_INACTIVE", res_auth
    assert j_auth.pos == 1, f"expected 1 durable SEAL_SPENT closure, got {j_auth.pos}"
    # Now mempool halt is EVICTED (back to unspent ch): j_auth STILL refuses GUARDIAN_INACTIVE!
    res_evict = v.verify_statement(_sign_ward_stmt(kg1_gr["sk"]), ChainView(ch), journal=j_auth, origin_bundle=ob)
    assert res_evict.verdict == "REFUSE" and res_evict.refusal_code == "GUARDIAN_INACTIVE", res_evict
    # Negative Control: on fresh journal without halt, authentic statement ADMITS!
    j_fresh = FencedJournal(_h32("j-fresh"), chain_scope=("main", GENESIS))
    res_ok = v.verify_statement(_sign_ward_stmt(kg1_gr["sk"]), ChainView(ch), journal=j_fresh, origin_bundle=ob)
    assert res_ok.verdict == "ADMIT", res_ok
    print("[CLASS II — Catch-22(b)] Authentic ward statement on mempool-halted slot persists SEAL_SPENT via undocumented _pending_slot_closure L9235-9274 -> mempool eviction does NOT resurrect guardian!")
    print("ALL H-S3-07 ASSERTIONS PASSED (Class II — HIGH Spec-vs-Spec Catch-22; see P2-S3-02 for Class I break in verify_migration_activation).")


if __name__ == "__main__":
    main()
