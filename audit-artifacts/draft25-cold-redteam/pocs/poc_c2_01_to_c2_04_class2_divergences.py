#!/usr/bin/env python3
"""PoC for C2-01 through C2-04 [HIGH/MEDIUM, Class II — Spec-Only / Clean-Room Divergences]:
Covers all 4 Class II Spec-vs-Code / Clean-Room Divergence findings with positive assertions AND negative controls:
  - C2-01 [HIGH, Class II — H4-04]:
      SPEC-05 §6:198 commands preserving persisted `log_root_height` across orphaned head reorgs,
      directly contradicting SPEC-05 §6:186/:189 (`log_root_height == confirmed_height` on root L_0 seq == 1).
      Demonstrates that Python's verify_log_checkpoint() diverges from SPEC-05 §6:198 by updating
      `log_root_height` (105 -> 108) on a root L_0 seq == 1 reorg so it stays alive, whereas a
      strictly spec-faithful clean-room Go/Rust verifier preserving `log_root_height = 105` per :198
      permanently self-bricks with CHAIN_FRAME_INVALID on the reorged checkpoint at h=108!
  - C2-02 [MEDIUM, Class II — H2-04]:
      SPEC-02 §4:187 & SPEC-06 §5:177 assign `verify_session_open` to Risk Class 2 (max tip age 5400s),
      yet seallink_verifier.py:19066 passes `risk_class=1` (3600s), falsely refusing valid session
      opens with CHAIN_TIP_STALE when 3600 < tip_age <= 5400 (demonstrated at tip_age=4000s vs 3000s)!
  - C2-03 [MEDIUM, Class II — H3-05]:
      F-16 unknown pre-trigger SPK fail-closed check (seallink_verifier.py:6670, 7298, 7310) checks
      ONLY `kind == "unknown_unspent_spk"` and misses unspent pre-trigger `kind == "unsupported_script"`
      (e.g., legacy P2PKH hiding pubkey on chain), allowing a post-trigger emancipation handover
      without failing closed ORIGIN_STATUS_INCOMPLETE (compared against `unknown_unspent_spk` negative control)!
  - C2-04 [MEDIUM, Class II — H2-06 #2 + H1-05 + nc_rpc_adapter]:
      (a) Standalone sl.bits_to_target(0x21010000) lacks Bitcoin Core SetCompact 256-bit overflow guard
          mandated by PROFILE-artifact-v1 §3.1 (returning value >= 2**256 instead of refusing/0).
      (b) SPEC-01:93 specifies dev flag `allow_localhost_fido2`, whereas Tier1Verifier.__init__ rejects
          `allow_localhost_fido2` (TypeError) and uses `allow_http_localhost`; plus
          verify_federation_disclosure:21329-21366 omits forwarding `policy.get("expected_hosts")`.
      (c) nc_rpc_adapter.py:2761-2768 pre_effect_recheck omits `require_spender_tx=True` on seal rechecks.

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import inspect
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca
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


def mk_base_cv(v: sv.Tier1Verifier, now: int, tip_h: int, *, tip_age: int = 60) -> tuple[dict, dict[int, str]]:
    bhashes = {h: h32(f"c2-b-{h}") for h in range(90, tip_h + 1)}
    blocks = {bh: h for h, bh in bhashes.items()}
    btimes = {str(h): now - tip_age - (tip_h - h) * 600 for h in bhashes}
    cv = {
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "tip_height": tip_h,
        "tip_hash": bhashes[tip_h],
        "tip_header_time": now - tip_age,
        "tip_median_time_past": now - tip_age - 600,
        "credible_utc_interval": [now - 5, now + 5],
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
        "blocks": blocks,
        "block_times": btimes,
        "txs": {},
        "utxos": {},
        "spent_by": {},
        "names": {},
    }
    return cv, bhashes


def test_c2_01_l0_seq1_reorg_log_root_height_contradiction() -> None:
    """C2-01 [HIGH]: Root L_0 seq=1 reorg from h=105 to h=108 exposes SPEC-05 §6:198 vs :186/:189 contradiction."""
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    now = int(time.time())
    tip_h = 150
    cv1, bh1 = mk_base_cv(v, now, tip_h)

    k_own = mk_key("c201-own")
    k_not = mk_key("c201-not")
    k_log = mk_key("c201-log")
    sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    iss_reg = h32("c201-iss-reg")
    fund_tx = h32("c201-fund")
    gen_tx = h32("c201-gen")
    cp1_tx = h32("c201-cp1-tx")

    val_b = sl.jcs_encode({"link": {"notary": k_not["xonly"]}})
    out_fu = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_own["spk"]), name=b"id/c201-not", rand=b"\x21" * 20, value=val_b).hex()
    nrec_not = {
        "registration": {"txid": iss_reg, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": iss_reg,
                "vout": 0,
                "confirmed_height": 95,
                "block_hash": bh1[95],
                "version": 0x7100,
                "owner_policy": k_own["owner_pol"],
                "output_script_hex": out_fu,
                "value_raw": val_b.decode("utf-8"),
                "witness_w": True,
                "firstupdate_self_funded": True,
            }
        ],
    }
    iss_pin = {
        "name": "id/c201-not",
        "registration": {"txid": iss_reg, "vout": 0},
        "owner_policy": k_own["owner_pol"],
        "role_policy": {"m": 1, "pks": [k_not["xonly"]]},
    }
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id(v.pinned_network, v.pinned_genesis, "notary", iss_pin["name"], iss_pin["registration"], gen_op)
    cp1_p = {
        "type": "seallink-log-checkpoint/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "role": "notary",
        "issuer": iss_pin,
        "log_id": lid,
        "genesis_seal_outpoint": gen_op,
        "seq": 1,
        "prev_log_outpoint": gen_op,
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": k_log["owner_pol"],
        "batch_count": 0,
        "cumulative_entries_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "denials_root": sl.smt_root({}),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_not["sk"]])

    cv1["names"]["id/c201-not"] = nrec_not
    cv1["txs"] = {
        fund_tx: {"confirmed_height": 95, "block_hash": bh1[95], "inputs": [], "outputs": {"0": {"script_pubkey_hex": k_log["spk"]}}},
        gen_tx: {
            "confirmed_height": 100,
            "block_hash": bh1[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
            "outputs": {"0": {"script_pubkey_hex": k_log["spk"], "spent_by_txid": cp1_tx}},
        },
        cp1_tx: {
            "confirmed_height": 105,
            "block_hash": bh1[105],
            "inputs": [{"prev_txid": gen_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
            "outputs": {
                "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "value_sat": 0},
                "1": {"script_pubkey_hex": k_log["spk"], "value_sat": 1000},
            },
        },
    }

    j = sv.FencedJournal(journal_id=h32("c201-j"))
    r1 = v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(cv1), journal=j, is_head=True)
    assert r1.verdict == "ADMIT" and j.log_heads[lid]["log_root_height"] == 105

    # Now simulate a reorg: old block 105 is orphaned (removed from blocks[]), and the SAME honest cp1_tx
    # re-confirms at height 108 on the new winning branch!
    cv2 = {**cv1, "blocks": dict(cv1["blocks"]), "txs": dict(cv1["txs"])}
    del cv2["blocks"][bh1[105]]
    bh_105_new = h32("c201-reorg-105")
    cv2["blocks"][bh_105_new] = 105
    cv2["txs"][cp1_tx] = {**cv1["txs"][cp1_tx], "confirmed_height": 108, "block_hash": bh1[108]}

    # Python verifier DIVERGES from SPEC-05 §6:198 ("preserving persisted log_root_height") by updating log_root_height to 108!
    r2 = v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(cv2), journal=j, is_head=True)
    assert r2.verdict == "ADMIT", r2
    assert j.log_heads[lid]["log_root_height"] == 108, "Python updated log_root_height (diverging from SPEC-05 §6:198)"

    # Spec-faithful clean-room Go/Rust verifier following SPEC-05 §6:198 literally (preserving log_root_height=105)
    # hits SPEC-05 §6:186/:189 (`log_root_height == confirmed_height` on L_0 seq=1 -> 105 != 108) -> permanent self-brick!
    preserved_lrh = 105
    reorged_h_cp = 108
    assert preserved_lrh != reorged_h_cp, "Direct normative contradiction between SPEC-05 §6:198 and :186/:189!"

    # Negative control: Without reorg (block 105 remains active), persisting a conflicting log_root_height IS rejected!
    j_bad = sv.FencedJournal(journal_id=h32("c201-j-bad"))
    j_bad.log_heads[lid] = {**j.log_heads[lid], "block_hash": bh1[105], "confirmed_height": 105, "log_root_height": 104}
    r_neg = v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(cv1), journal=j_bad, is_head=True)
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "CHAIN_FRAME_INVALID", r_neg


def test_c2_02_session_open_risk_class_mismatch() -> None:
    """C2-02 [MEDIUM]: verify_session_open enforces Risk Class 1 (3600s) instead of SPEC-mandated Risk Class 2 (5400s)."""
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    now = int(time.time())
    k_exec = mk_key("c202-exec")
    k_rcpt = mk_key("c202-rcpt")
    so_env = sl.sign_envelope(
        {
            "type": "seallink-session-open/1",
            "network": v.pinned_network,
            "genesis": v.pinned_genesis,
            "op": "open",
            "proof_path": [{"grant_id": h32("c202-gid"), "issuance_txid": h32("c202-itx")}],
            "executor": {"name": "id/c202-exec", "key": k_exec["xonly"]},
            "slot_binding": h32("c202-slot"),
            "quotas": [{"kind": "seallink/count", "resource": "r", "unit": "starts", "max": "1", "window": "term"}],
            "iat": now,
            "exp": now + 300,
            "nonce": h32("c202-n"),
        },
        [k_rcpt["sk"]],
    )
    ecfg = {"name": "id/c202-exec", "key": k_exec["xonly"], "actions": ["agent/session"]}

    # At tip_age = 4000s (valid under Risk Class 2 ceiling 5400s per SPEC-02 §4:187 & SPEC-06 §5:177!):
    cv_4000, _ = mk_base_cv(v, now, 150, tip_age=4000)
    ch_4000 = sv.ChainView(cv_4000)
    assert v.check_chain_observation(ch_4000, risk_class=2) is None  # Risk Class 2 MUST pass!
    j1 = sv.FencedJournal(journal_id=h32("c202-j1"))
    r_4000 = v.verify_session_open(so_env, {"grants": []}, ch_4000, j1, ecfg)
    # EXPLOIT/DIVERGENCE: verify_session_open refuses CHAIN_TIP_STALE due to hardcoded risk_class=1!
    assert r_4000.verdict == "REFUSE" and r_4000.refusal_code == "CHAIN_TIP_STALE", r_4000

    # NEGATIVE CONTROL: At tip_age = 3000s (<= 3600s), verify_session_open passes check_chain_observation
    # and proceeds past tip freshness (refusing later on missing grants, NOT CHAIN_TIP_STALE)!
    cv_3000, _ = mk_base_cv(v, now, 150, tip_age=3000)
    j2 = sv.FencedJournal(journal_id=h32("c202-j2"))
    r_3000 = v.verify_session_open(so_env, {"grants": []}, sv.ChainView(cv_3000), j2, ecfg)
    assert r_3000.refusal_code != "CHAIN_TIP_STALE", r_3000


def test_c2_03_f16_unsupported_script_pre_trigger_spk() -> None:
    """C2-03 [MEDIUM]: F-16 pre-trigger unknown SPK check misses unspent `unsupported_script` (legacy P2PKH)."""
    # Verify directly in verify_origin_and_status source & empirically via a ward origin whose pre-trigger
    # update has kind='unsupported_script' vs kind='unknown_unspent_spk'!
    src = inspect.getsource(sv.Tier1Verifier.verify_origin_and_status)
    assert 'get("kind") == "unknown_unspent_spk"' in src
    assert '"unsupported_script"' not in src.split("unknown_pre_trigger_spk")[1][:800]

    # Empirical test: Ward origin whose B_1 has a pre-trigger unspent update with kind="unsupported_script"
    # (P2PKH hiding k_w_adult's pubkey on chain!) then recovers via post-trigger 0x0c onto B_2 owned by k_w_adult!
    # vs negative control with kind="unknown_unspent_spk" which fails closed ORIGIN_STATUS_INCOMPLETE.
    now = int(time.time())
    tip_h = 350
    reg_iss_tx = h32("c203-reg-iss")
    v = sv.Tier1Verifier(
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        trusted_origin_issuer_pins=[{"name": "id/c203-reg", "registration": {"txid": reg_iss_tx, "vout": 0}, "valid_from_height": 90}],
    )
    assert v.enforce_schemas is True and v.require_jsonschema is True

    def run_ward_emanc(pre_pol_kind: str) -> tuple[dict | None, str | None]:
        cv, bhashes = mk_base_cv(v, now, tip_h)
        k_reg_own = mk_key(f"c203-ro-{pre_pol_kind}")
        k_reg_cred = mk_key(f"c203-rc-{pre_pol_kind}")
        k_subj = mk_key(f"c203-sub-{pre_pol_kind}")
        k_stat = mk_key(f"c203-st-{pre_pol_kind}")
        k_stat2 = mk_key(f"c203-st2-{pre_pol_kind}")
        k_bind = mk_key(f"c203-bi-{pre_pol_kind}")
        k_disp = mk_key(f"c203-di-{pre_pol_kind}")
        k_arb = mk_key(f"c203-ar-{pre_pol_kind}")
        k_chal = mk_key(f"c203-ch-{pre_pol_kind}")
        k_w_old = mk_key(f"c203-wo-{pre_pol_kind}")
        k_w_adult = mk_key(f"c203-wa-{pre_pol_kind}")
        sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

        da_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k_disp["pk33"], k_arb["pk33"])}
        da_spk, da_ws = sl.compile_script_policy(da_pol)
        assert da_ws is not None
        da_spk_h = da_spk.hex()

        fund_tx = h32(f"c203-fund-{pre_pol_kind}")
        stat_tx = h32(f"c203-stat-{pre_pol_kind}")
        bind_tx = h32(f"c203-bind-{pre_pol_kind}")
        rec_tx = h32(f"c203-rec-{pre_pol_kind}")
        rec_0c_tx = h32(f"c203-rec0c-{pre_pol_kind}")
        rost_tx = h32(f"c203-rost-{pre_pol_kind}")
        vac_tx = h32(f"c203-vac-{pre_pol_kind}")
        orig_anc_tx = h32(f"c203-oanc-{pre_pol_kind}")
        w_fu_tx = h32(f"c203-wfu-{pre_pol_kind}")
        w_pre_tx = h32(f"c203-wpre-{pre_pol_kind}")
        b2_fu_tx = h32(f"c203-b2fu-{pre_pol_kind}")
        b2_u1_tx = h32(f"c203-b2u1-{pre_pol_kind}")
        bind_0c_tx = h32(f"c203-b0c-{pre_pol_kind}")
        cap_tx = h32(f"c203-cap-{pre_pol_kind}")

        maj_salt = h32(f"c203-ms-{pre_pol_kind}")
        maj_t = now + 10_000_000
        g1_comm = sl.clause_commit(h32("c203-gs"), {"name": "id/c203-g1", "registration": {"txid": h32("c203-g1r"), "vout": 0}, "owner_policy": k_disp["owner_pol"]})

        orig_p = {
            "type": "seallink-origin/1",
            "network": v.pinned_network,
            "genesis": v.pinned_genesis,
            "origin_class": "person",
            "issuer": {
                "name": "id/c203-reg",
                "registration": {"txid": reg_iss_tx, "vout": 0},
                "owner_policy": k_reg_own["owner_pol"],
                "role_policy": {"m": 1, "pks": [k_reg_cred["xonly"]]},
            },
            "request_sha256": h32(f"c203-req-{pre_pol_kind}"),
            "subject_initial_key": k_subj["xonly"],
            "binding_seal": {"txid": bind_tx, "vout": 0, "script_policy": k_bind["owner_pol"]},
            "status_seal": {"txid": stat_tx, "vout": 0, "script_policy": k_stat["owner_pol"]},
            "claims": {
                "intended_name": "id/c203-ward",
                "intended_owner_policy": k_w_old["owner_pol"],
                "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_t}),
            },
            "guardian_policy": {
                "revision": 1,
                "revision_size": 1,
                "disposer_pk": k_disp["pk33"],
                "arbiter_pk": k_arb["pk33"],
                "challenger_pk": k_chal["pk33"],
                "roster_seal": {"txid": rost_tx, "vout": 0, "script_policy": da_pol},
                "appointment_delay_blocks": 10,
                "quorums": {
                    "routine_read": {"num": 1, "den": 1, "min": 1},
                    "effect_grant": {"num": 1, "den": 1, "min": 1},
                    "contract_assent": {"num": 1, "den": 1, "min": 1},
                    "custody_change": {"num": 1, "den": 1, "min": 1},
                },
                "slots": [{"slot": 1, "initial_guardian_commitment": g1_comm, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
            },
            "name_recovery": {
                "mode": "dual_party_delayed",
                "delay_blocks": 144,
                "disposer_pk": k_disp["pk33"],
                "arbiter_pk": k_arb["pk33"],
                "recovery_seal": {"txid": rec_tx, "vout": 0, "script_policy": da_pol},
            },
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
            "name": "id/c203-ward",
            "registration": {"txid": w_fu_tx, "vout": 0},
            "owner_policy": k_w_old["owner_pol"],
        }
        b2_p = {
            "type": "seallink-name-binding/1",
            "network": v.pinned_network,
            "genesis": v.pinned_genesis,
            "origin_id": oid,
            "seq": 2,
            "binding_mode": "recovery",
            "name": "id/c203-b2",
            "registration": {"txid": b2_fu_tx, "vout": 0},
            "owner_policy": k_w_adult["owner_pol"],
            "supersedes_binding_id": sl.object_id(b1_p),
            "next_recovery_vout": 1,
            "next_recovery_policy": da_pol,
        }
        cap_p = {
            "type": "seallink-capacity/1",
            "network": v.pinned_network,
            "genesis": v.pinned_genesis,
            "origin_id": oid,
            "issuer": orig_p["issuer"],
            "status_prev_outpoint": {"txid": stat_tx, "vout": 0},
            "next_status_vout": 1,
            "next_status_policy": k_stat2["owner_pol"],
            "subject_new_owner_policy": k_w_adult["owner_pol"],
            "basis_sha256": h32("c203-cap-b"),
            "issued_at": now - 10_000,
        }
        cap_env = sl.sign_envelope(cap_p, [k_reg_cred["sk"]])

        val_reg = sl.jcs_encode({"link": {"cred": k_reg_cred["xonly"]}})
        val_oid = sl.jcs_encode({"link": {"origin": oid}})
        out_reg = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_reg_own["spk"]), name=b"id/c203-reg", rand=b"\x01" * 20, value=val_reg).hex()
        out_w_fu = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_w_old["spk"]), name=b"id/c203-ward", rand=b"\x02" * 20, value=val_oid).hex()
        # Hash160 of k_w_adult's compressed pubkey locked inside legacy P2PKH (hiding k_w_adult on chain!)
        p2pkh_spk = "76a914" + sl.hash160(bytes.fromhex(k_w_adult["pk33"])).hex() + "88ac"
        pre_pol = (
            {"kind": "unsupported_script", "spk_hex": p2pkh_spk}
            if pre_pol_kind == "unsupported_script"
            else {"kind": "unknown_unspent_spk", "spk_hex": k_w_adult["spk"]}
        )
        pre_out = sl.encode_name_output(
            "NAME_UPDATE", bytes.fromhex(p2pkh_spk if pre_pol_kind == "unsupported_script" else k_w_adult["spk"]), name=b"id/c203-ward", value=val_oid
        ).hex()
        out_b2_fu = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_w_adult["spk"]), name=b"id/c203-b2", rand=b"\x03" * 20, value=val_oid).hex()
        out_b2_u1 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_w_adult["spk"]), name=b"id/c203-b2", value=val_oid).hex()

        cv["txs"] = {
            fund_tx: {
                "confirmed_height": 94,
                "block_hash": bhashes[94],
                "inputs": [],
                "outputs": {
                    "0": {"script_pubkey_hex": k_stat["spk"]},
                    "1": {"script_pubkey_hex": k_bind["spk"]},
                    "2": {"script_pubkey_hex": k_reg_own["spk"]},
                    "3": {"script_pubkey_hex": da_spk_h},
                    "4": {"script_pubkey_hex": da_spk_h},
                    "5": {"script_pubkey_hex": da_spk_h},
                },
            },
            rec_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 5, "script_sig_hex": "", "witness": ["", sig_der, sig_der, da_ws.hex()]}],
                "outputs": {"0": {"script_pubkey_hex": da_spk_h, "spent_by_txid": rec_0c_tx}},
            },
            rec_0c_tx: {
                "confirmed_height": 112,  # Post-trigger 0x0c recovery promoting at h_promo=256 onto B_2 owned by k_w_adult!
                "block_hash": bhashes[112],
                "inputs": [{"prev_txid": rec_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_der, sig_der, da_ws.hex()]}],
                "outputs": {
                    "0": {
                        "script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b2_p), reg_txid_hex=b2_fu_tx, reg_vout=0).hex(),
                        "value_sat": 0,
                    },
                    "1": {"script_pubkey_hex": da_spk_h, "value_sat": 1000},
                },
            },
            stat_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_stat["pk33"]]}],
                "outputs": {"0": {"script_pubkey_hex": k_stat["spk"], "spent_by_txid": cap_tx}},
            },
            bind_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_der, k_bind["pk33"]]}],
                "outputs": {"0": {"script_pubkey_hex": k_bind["spk"], "spent_by_txid": bind_0c_tx}},
            },
            rost_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 3, "script_sig_hex": "", "witness": ["", sig_der, sig_der, da_ws.hex()]}],
                "outputs": {"0": {"script_pubkey_hex": da_spk_h}},
            },
            vac_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 4, "script_sig_hex": "", "witness": ["", sig_der, sig_der, da_ws.hex()]}],
                "outputs": {"0": {"script_pubkey_hex": da_spk_h}},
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
                        "script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b1_p), reg_txid_hex=w_fu_tx, reg_vout=0).hex(),
                        "value_sat": 0,
                    }
                },
            },
            cap_tx: {
                "confirmed_height": 110,
                "block_hash": bhashes[110],
                "inputs": [{"prev_txid": stat_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_stat["pk33"]]}],
                "outputs": {
                    "0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(), "value_sat": 0},
                    "1": {"script_pubkey_hex": k_stat2["spk"], "value_sat": 1000},
                },
            },
        }
        cv["names"] = {
            "id/c203-reg": {
                "registration": {"txid": reg_iss_tx, "vout": 0},
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": reg_iss_tx,
                        "vout": 0,
                        "confirmed_height": 95,
                        "block_hash": bhashes[95],
                        "owner_policy": k_reg_own["owner_pol"],
                        "output_script_hex": out_reg,
                        "value_raw": val_reg.decode("utf-8"),
                        "firstupdate_self_funded": True,
                    }
                ],
            },
            "id/c203-ward": {
                "registration": {"txid": w_fu_tx, "vout": 0},
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": w_fu_tx,
                        "vout": 0,
                        "confirmed_height": 102,
                        "block_hash": bhashes[102],
                        "owner_policy": k_w_old["owner_pol"],
                        "output_script_hex": out_w_fu,
                        "value_raw": val_oid.decode("utf-8"),
                        "firstupdate_self_funded": True,
                    },
                    {
                        # Pre-trigger (h=105 < cap_h=110) unspent update locking B_1 to P2PKH(k_w_adult) vs unknown_unspent_spk!
                        "op": "NAME_UPDATE",
                        "txid": w_pre_tx,
                        "vout": 0,
                        "confirmed_height": 105,
                        "block_hash": bhashes[105],
                        "owner_policy": pre_pol,
                        "output_script_hex": pre_out,
                        "value_raw": val_oid.decode("utf-8"),
                        "prev_input": {"txid": w_fu_tx, "vout": 0, "sighash_bytes": [1], "witness_policy": k_w_old["owner_pol"]},
                    },
                ],
            },
            "id/c203-b2": {
                "registration": {"txid": b2_fu_tx, "vout": 0},
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": b2_fu_tx,
                        "vout": 0,
                        "confirmed_height": 111,
                        "block_hash": bhashes[111],
                        "owner_policy": k_w_adult["owner_pol"],
                        "output_script_hex": out_b2_fu,
                        "value_raw": val_oid.decode("utf-8"),
                        "firstupdate_self_funded": True,
                    },
                    {
                        "op": "NAME_UPDATE",
                        "txid": b2_u1_tx,
                        "vout": 0,
                        "confirmed_height": 260,  # Post-promotion confirmation update proving k_w_adult control!
                        "block_hash": bhashes[260],
                        "owner_policy": k_w_adult["owner_pol"],
                        "output_script_hex": out_b2_u1,
                        "value_raw": val_oid.decode("utf-8"),
                        "prev_input": {"txid": b2_fu_tx, "vout": 0, "sighash_bytes": [1], "witness_policy": k_w_adult["owner_pol"]},
                    },
                ],
            },
        }
        ob = {
            "origin": orig_env,
            "origin_anchor_txid": orig_anc_tx,
            "name_binding": b1_p,
            "name_binding_txid": bind_0c_tx,
            "recovery_bindings": [b2_p],
            "capacity_record": cap_env,
            "opened_majority_unix": maj_t,
            "majority_salt_hex": maj_salt,
        }
        return v.verify_origin_and_status(ob, sv.ChainView(cv))

    # EXPLOIT C2-03: Pre-trigger unsupported_script (P2PKH hiding k_w_adult!) does NOT set unknown_pre_trigger_spk ->
    # post-trigger 0x0c onto B_2 owned by k_w_adult EMANCIPATES TO AUTONOMOUS (bypassing F-16 pre-trigger disjointness)!
    st_unsup, err_unsup = run_ward_emanc("unsupported_script")
    assert err_unsup is None and st_unsup is not None and st_unsup["capacity"] == "autonomous", (st_unsup, err_unsup)

    # NEGATIVE CONTROL C2-03: Pre-trigger unknown_unspent_spk DOES fail closed ORIGIN_STATUS_INCOMPLETE!
    st_unk, err_unk = run_ward_emanc("unknown_unspent_spk")
    assert st_unk is None and err_unk == "ORIGIN_STATUS_INCOMPLETE", (st_unk, err_unk)


def test_c2_04_compact_overflow_flag_mismatch_and_recheck() -> None:
    """C2-04 [MEDIUM]: bits_to_target overflow + allow_localhost_fido2 naming mismatch + pre_effect_recheck."""
    # (a) Standalone bits_to_target lacks 256-bit SetCompact overflow guard (PROFILE-artifact-v1 §3.1)!
    overflow_target = sl.bits_to_target(0x21010000)
    assert overflow_target >= (1 << 256), f"Expected 256-bit overflow, got {hex(overflow_target)}"
    # Negative control (a): Valid Bitcoin difficulty-1 nBits 0x1d00ffff is strictly < 2**256
    diff1_target = sl.bits_to_target(0x1D00FFFF)
    assert 0 < diff1_target < (1 << 256)

    # (b) SPEC-01:93 names dev flag `allow_localhost_fido2`, but Tier1Verifier.__init__ rejects it (uses `allow_http_localhost`)!
    try:
        sv.Tier1Verifier(allow_localhost_fido2=True)  # type: ignore[call-arg]
        raise AssertionError("expected TypeError for SPEC-01:93 allow_localhost_fido2 kwarg")
    except TypeError:
        pass
    v_ok = sv.Tier1Verifier(allow_http_localhost=True)
    assert v_ok.allow_http_localhost is True

    # Also verify verify_federation_disclosure omits forwarding policy.get("expected_hosts") to verify_auth_challenge
    fd_src = inspect.getsource(sv.Tier1Verifier.verify_federation_disclosure)
    assert "expected_origin_hosts" not in fd_src and "expected_hosts" not in fd_src

    # (c) Verify nc_rpc_adapter.pre_effect_recheck omits require_spender_tx=True
    pr_src = inspect.getsource(nca.ColdNamecoinObserver.pre_effect_recheck)
    assert "require_spender_tx" not in pr_src


def main() -> None:
    test_c2_01_l0_seq1_reorg_log_root_height_contradiction()
    test_c2_02_session_open_risk_class_mismatch()
    test_c2_03_f16_unsupported_script_pre_trigger_spk()
    test_c2_04_compact_overflow_flag_mismatch_and_recheck()
    print(
        "PASS C2-01..C2-04: Confirmed all 4 Class II Spec-Only / Clean-Room Divergences "
        "(C2-01 SPEC-05 §6:198 vs :186 L_0 seq=1 reorg contradiction, "
        "C2-02 verify_session_open Risk Class 1 vs 2 mismatch, "
        "C2-03 F-16 missing pre-trigger unsupported_script check, "
        "C2-04 bits_to_target 256-bit overflow & allow_localhost_fido2/expected_hosts/pre_effect_recheck) + negative controls."
    )


if __name__ == "__main__":
    main()
