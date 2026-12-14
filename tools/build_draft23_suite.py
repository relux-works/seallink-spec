#!/usr/bin/env python3
"""
v1.0.0-draft.23 Conformance, Security Regression & Coverage-Closure Suite (D23-FIX-01..D23-FIX-14).

Pins every security blocker, governance fork (FORK #1-#6 Option A), Track 3B red-team closure,
clean-room parity rule, and coverage gap ratified in `v1.0.0-draft.23`:
  1. D23-FIX-01 (R22-4 F-01): Gatekeeper global longest-prefix release issuer enforcement
     (specific issuer ADMIT, broad-prefix hijack ARTIFACT_POLICY_DENIED, ambiguous tie ARTIFACT_POLICY_DENIED).
  2. D23-FIX-02 (R22-3 B-01): 0x13 B_1 self-change, thief decoy other-name prevout, and confirmed
     non-FIRSTUPDATE b2_tx remain strictly inert (never bricking emergency 0x0c recovery).
  3. D23-FIX-03 (R22-3 B-02 / FORK #5f): Mode 4 cp_next_raw_hex decoupled origin_bundle verification
     blocking WIRE_DUPLICATE, fake 0x09 WIRE_SIGNATURE, and upstream CA CRED_ISSUER_CLOSED smuggling
     (REFUSE + 0 closures + 0 writes).
  4. D23-FIX-04 (R22-3 B-03 / M-11 / M-12): OP_NOP-only, OP_DROP*3, and non-minimal push CNameScript
     name resolution parity.
  5. D23-FIX-05 (FORK #2 Option A + CAA-1 Trap #2 / BLK-6 / F-07 / M-7): Mandatory TEA.ancestor_log_ids
     for multi-hop TEAs, stop-at-TEA trailing predecessor rejection, non-terminal TEA forged
     prev_checkpoint_id -> LOG_COMPROMISED, TEA ancestor_log_ids invariants, Gatekeeper TEA missing
     ancestor_log_ids, and expected_log_id checks at notary_act & release.
  6. D23-FIX-06 (R22-3 H-01 / L-05 / M-14): Universal pre-auth zero-journal-mutation vectors across
     hardened entrypoints (set_entry, assent, contract_assents, termination, auth_upgrade,
     owner_command, statement, credential, notary_act, log_fraud).
  7. D23-FIX-07 (FORK #3/#4 Option A + CAA-1 Trap #3 / F-03..F-10b / D-02 / D-04 / D23-A11):
     - F-03 / BLK-3: Tier-2 NameHistoryCursor.custody_broken propagation, spoof refusal, require_custody_chain;
     - F-04: Post-custody-break h_seg 0x0b(cred) & 0x0b(log_seal) inertness vs post-break activation;
     - F-05 / D23-A11: Closed/superseded/active cross-session bearer token reuse ban & idempotent extend;
     - F-06 / D-04: All 4 forbidden migration filenames (wallet.dat, id_rsa, id_ed25519, id_ecdsa)
       plus parameterized MIME content_type;
     - D-02: SSRF locator trailing dot, octal IPv4, and integer IPv4 rejection;
     - F-08 / F-09 / F-10a / F-10b: Incoming guardian missing block_time fail-closed, 0x0f retain_active
       closure-height scoping, guardian-less capacity/1 refusal, root-cancel started_height & state checks.
  8. D23-FIX-09 / D23-FIX-12 / D23-FIX-14 (BLK-1, FORK #5d, M-5, M-8, M-15, M-21, M-23, L-3):
     - origin_status stale-tip CHAIN_TIP_STALE;
     - Step-3 0x13 same-block inert non-SIGHASH_ALL positive & post-activation alien link.origin negative;
     - Consistency proof first/second size binding; 4 structured Mode 4 illegal vout 1 vectors;
     - Per-use opener SEAL_SPENT durability; policy-apply expected_config_bytes positive/negative;
     - 7 M-23 fail-closed vectors (root-cancel, root-rotate, ward autonomous session/contract/member);
     - ExecutorCfg.trusted_epoch_anchor + Bundle.notary_log_ctx invocation positive.
"""

from __future__ import annotations

import copy
import json
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft18_suite as bd18
import build_draft22_suite as bd22
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex
P2A_SPK_HEX = "51024e73"


def _corrupt_sig(env: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(env)
    s0 = out["signatures"]["sigs"][0]["sig"]
    b = bytearray.fromhex(s0[:64])
    b[0] ^= 0x01
    out["signatures"]["sigs"][0]["sig"] = b.hex() + s0[64:]
    return out


def _name_upd(
    name: str,
    pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    txid: str,
    height: int,
    prev_txid: str,
    prev_pol: dict[str, Any],
    sighash: list[int] | None = None,
    opreturn_hex: str | None = None,
) -> dict[str, Any]:
    u: dict[str, Any] = {
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", bytes.fromhex(_spk_hex(pol)), name=name.encode("utf-8"), value=sl.jcs_encode(val_obj)
        ).hex(),
        "owner_policy": pol,
        "prev_input": {
            "sighash_bytes": sighash if sighash is not None else [0x01],
            "txid": prev_txid,
            "vout": 0,
            "witness_policy": prev_pol,
        },
        "txid": txid,
        "vout": 0,
        "version": 0x7100,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    return u


def add_draft23_conformance_cases(add_raw: Callable[..., None]) -> None:
    """Register all v1.0.0-draft.23 security regression & coverage-closure cases."""

    def add(
        cid: str,
        rules: list[str],
        runner: str,
        inputs: dict[str, Any],
        expected_verdict: str,
        expected_refusal: str | None,
        note: str,
        **kw: Any,
    ) -> None:
        if isinstance(inputs, dict):
            if isinstance(inputs.get("chain"), dict):
                bd22._populate_blocks(inputs["chain"])
            for lk in ("steps", "pre_restart_steps", "post_restart_steps"):
                if isinstance(inputs.get(lk), list):
                    for st in inputs[lk]:
                        if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                            bd22._populate_blocks(st["chain"])
        add_raw(cid, rules, runner, inputs, expected_verdict, expected_refusal, note, **kw)

    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # =========================================================================
    # SECTION 1: D23-FIX-01 (R22-4 F-01) — Gatekeeper Longest-Prefix Release Issuer
    # =========================================================================
    art_lp = {"digest": _h32("d23-lp-bin"), "scheme": "sha256"}
    tid_lp = sl.artifact_target_id(art_lp)
    _na_lp_tmp = bd22._mk_4cp_log("d23-lp-na", "notary", None)
    _r_broad_tmp = bd22._mk_4cp_log("d23-lp-rel-broad", "release", None)
    _r_spec_tmp = bd22._mk_4cp_log("d23-lp-rel-spec", "release", None)
    na_lp = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": 1795219400,
            "details": {"artifact_identity": art_lp, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": _na_lp_tmp["log_id"], "network": "main",
            "notary": {"name": _na_lp_tmp["iss_name"], "owner_policy": _na_lp_tmp["iss_pol"], "registration": _na_lp_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_na_lp_tmp["iss_role"]["xonly"]]}},
            "target_sha256": tid_lp, "tip_hash": _h32("d23-lp-tip"), "tip_height": 749900, "type": "seallink-notary/1",
        },
        [_na_lp_tmp["iss_role"]["sk"]],
    )
    na_lp_id = sl.object_id(na_lp["payload"])
    rel_spec = sl.sign_envelope(
        {
            "artifact_identity": art_lp, "genesis": GENESIS_MAIN,
            "issuer": {"name": _r_spec_tmp["iss_name"], "owner_policy": _r_spec_tmp["iss_pol"], "registration": _r_spec_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_r_spec_tmp["iss_role"]["xonly"]]}},
            "lifecycle": "log_tracked", "log_id": _r_spec_tmp["log_id"], "network": "main",
            "product_id": "org.example/critical/wallet", "release_seq": 1, "released_at": 1795219400,
            "target_sha256": tid_lp, "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [_r_spec_tmp["iss_role"]["sk"]],
    )
    rel_broad = sl.sign_envelope(
        {
            "artifact_identity": art_lp, "genesis": GENESIS_MAIN,
            "issuer": {"name": _r_broad_tmp["iss_name"], "owner_policy": _r_broad_tmp["iss_pol"], "registration": _r_broad_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_r_broad_tmp["iss_role"]["xonly"]]}},
            "lifecycle": "log_tracked", "log_id": _r_broad_tmp["log_id"], "network": "main",
            "product_id": "org.example/critical/wallet", "release_seq": 1, "released_at": 1795219400,
            "target_sha256": tid_lp, "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [_r_broad_tmp["iss_role"]["sk"]],
    )
    log_lp_na = bd22._mk_4cp_log("d23-lp-na", "notary", na_lp)
    log_lp_spec = bd22._mk_4cp_log("d23-lp-rel-spec", "release", rel_spec, base_chain=log_lp_na["chain"])
    log_lp_broad = bd22._mk_4cp_log("d23-lp-rel-broad", "release", rel_broad, base_chain=log_lp_spec["chain"])
    ch_lp = log_lp_broad["chain"]
    lp_pol = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"org.example/critical/wallet": 1}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": log_lp_na["log_id"], "notary_pin": {"name": log_lp_na["iss_name"], "registration": log_lp_na["iss_reg"]}}],
        "trusted_release_issuers": [
            {"allowed_product_prefixes": ["org.example/"], "issuer_pin": {"name": log_lp_broad["iss_name"], "registration": log_lp_broad["iss_reg"]}, "log_id": log_lp_broad["log_id"]},
            {"allowed_product_prefixes": ["org.example/critical/"], "issuer_pin": {"name": log_lp_spec["iss_name"], "registration": log_lp_spec["iss_reg"]}, "log_id": log_lp_spec["log_id"]},
        ],
    }

    def _mk_lp_ticket(rel_env: dict[str, Any], log_r: dict[str, Any]) -> dict[str, Any]:
        rid = sl.object_id(rel_env["payload"])
        return {
            "absent_notary_proofs": [], "artifact_identity": art_lp, "genesis": GENESIS_MAIN, "network": "main",
            "notarizations": [{
                "act_smt_proof": sl.smt_prove({}, f"act:{na_lp_id}|*"),
                "batch_proof": log_lp_na["batch_proof"],
                "checkpoint": log_lp_na["cps"][0], "checkpoint_txid": log_lp_na["cp_txs"][0],
                "checkpoints_proof": log_lp_na["inc_1_in_4"],
                "head_checkpoint": log_lp_na["cps"][3], "head_checkpoint_txid": log_lp_na["cp_txs"][3],
                "notary_act": na_lp, "target_smt_proof": sl.smt_prove({}, f"target:{tid_lp}|*"),
            }],
            "release": rel_env,
            "release_batch_proof": log_r["batch_proof"],
            "release_checkpoint": log_r["cps"][0], "release_checkpoint_txid": log_r["cp_txs"][0],
            "release_checkpoints_proof": log_r["inc_1_in_4"],
            "release_head_checkpoint": log_r["cps"][3], "release_head_checkpoint_txid": log_r["cp_txs"][3],
            "release_smt_proof": sl.smt_prove({}, f"rel:{rid}|*"),
            "target_sha256": tid_lp, "type": "seallink-ticket/1",
        }

    add(
        "d23-fix01-gatekeeper-longest-prefix-specific-issuer-admit",
        ["SL-ARTF-003"], "artifact_ticket",
        {"chain": ch_lp, "policy": lp_pol, "ticket": _mk_lp_ticket(rel_spec, log_lp_spec)},
        "ADMIT", None,
        "D23-FIX-01 (PROFILE-artifact-v1 §2.3): Specific longest-prefix release issuer ('org.example/critical/') ADMITS for 'org.example/critical/wallet'.",
        module="artifact-notarization",
    )
    add(
        "d23-fix01-gatekeeper-broad-prefix-hijack-refuse",
        ["SL-ARTF-003"], "artifact_ticket",
        {"chain": ch_lp, "policy": lp_pol, "ticket": _mk_lp_ticket(rel_broad, log_lp_broad)},
        "REFUSE", "ARTIFACT_POLICY_DENIED",
        "D23-FIX-01 (PROFILE-artifact-v1 §2.3): Broad-prefix issuer ('org.example/') MUST NOT hijack sub-prefix 'org.example/critical/' delegated to a more specific issuer -> ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )
    lp_pol_tie = copy.deepcopy(lp_pol)
    lp_pol_tie["trusted_release_issuers"][0]["allowed_product_prefixes"] = ["org.example/critical/"]
    add(
        "d23-fix01-gatekeeper-equal-length-tie-refuse",
        ["SL-ARTF-003"], "artifact_ticket",
        {"chain": ch_lp, "policy": lp_pol_tie, "ticket": _mk_lp_ticket(rel_spec, log_lp_spec)},
        "REFUSE", "ARTIFACT_POLICY_DENIED",
        "D23-FIX-01 (PROFILE-artifact-v1 §2.3): Ambiguous equal-length prefix tie between two distinct issuer_pins MUST fail closed ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 2: D23-FIX-02 (R22-3 B-01) — 0x13 B_1 Self-Change & 0x7100 Decoy Inertness
    # =========================================================================
    # (2a) Unconsented 0x13 spending B_1 + a confirmed 0x7100 B_1 self-change prevout against truncated b2_reg -> inert (B_1 preserved!)
    rb_sc = bd11._build_autonomous_origin_rebind_fixture("d23-0x13-sc", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    # Remove replaced id/alice-v2 txs so zero orphan NAME_FIRSTUPDATE/NAME_UPDATE txs remain (M-15)!
    rb_sc["chain"]["txs"].pop(rb_sc["_b2"]["registration"]["txid"], None)
    rb_sc["chain"]["txs"].pop(rb_sc["_t_offer_txid"], None)
    b1_sc_upds = rb_sc["chain"]["names"]["id/alice-v1"]["updates"]
    b1_sc_fu = b1_sc_upds[0]
    b1_sc_prev = b1_sc_upds[-2]
    t13_sc = rb_sc["_t_rebind_txid"]
    b1_sc_pol = rb_sc["_b1_pol"]
    b1_sc_spk = _spk_hex(b1_sc_pol)
    # Materialize B_1's actual preceding NAME_UPDATE (b1_sc_prev) with a real self-change output vout 1 spent by t13_sc!
    rb_sc["chain"]["txs"][b1_sc_prev["txid"]] = {
        "confirmed_height": b1_sc_prev["confirmed_height"], "version": 0x7100,
        "inputs": [{**rm.make_policy_input(b1_sc_fu["txid"], 0, b1_sc_pol), "prevout_script_pubkey_hex": b1_sc_fu["output_script_hex"]}],
        "outputs": {
            "0": {"script_pubkey_hex": b1_sc_prev["output_script_hex"], "spent_by_txid": t13_sc, "value_sat": 1000000},
            "1": {"script_pubkey_hex": b1_sc_spk, "spent_by_txid": t13_sc, "value_sat": 10000},
        },
    }
    b2_trunc_reg = {"txid": _h32("d23-sc-trunc-b2"), "vout": 0}
    op13_sc = sl.encode_opreturn(0x13, _h32("d23-sc-fake-b2-id"), b2_reg_txid_hex=b2_trunc_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    b1_sc_upds[-1]["opreturn_hex"] = op13_sc
    rb_sc["chain"]["txs"][t13_sc]["opreturn_hex"] = op13_sc
    rb_sc["chain"]["txs"][t13_sc]["inputs"] = [
        rm.make_policy_input(b1_sc_prev["txid"], 0, b1_sc_pol),
        rm.make_policy_input(b1_sc_prev["txid"], 1, b1_sc_pol),
    ]
    rb_sc["chain"]["names"]["id/alice-v2"] = {"history_truncated": True, "registration": b2_trunc_reg, "updates": []}
    rb_sc["origin_bundle"]["voluntary_rebind_bindings"] = []
    add(
        "d23-fix02-0x13-b1-self-change-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_sc["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_sc["origin_bundle"], "trusted_origin_issuer_pins": rb_sc["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-02 / D24-FIX-21 (M-15 / SPEC-04 §6.1): Unconsented 0x13 spending B_1 plus a real B_1 self-change 0x7100 prevout against truncated b2_reg MUST remain inert (preserving B_1).",
    )

    # (2b) Confirmed 0x7100 decoy prevout carrying another name ("id/decoy-other") + confirmed b2_tx for "id/victim-b2" -> inert!
    k_sc_chg = _kp("d23-sc-chg")
    pol_sc_chg = {"kind": "key", "pk": k_sc_chg["comp"]}
    tx_sc_prev = _h32("d23-sc-prev-tx")
    nn_dec_tx = _h32("d23-sc-dec-nn")
    nn_dec_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(_spk_hex(pol_sc_chg)), hash20=sl.hash160(b"\x08" * 20 + b"id/decoy-other")).hex()
    dec_fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol_sc_chg)), name=b"id/decoy-other", rand=b"\x08" * 20, value=b"{}").hex()
    rb_dec = copy.deepcopy(rb_sc)
    rb_dec["chain"]["txs"][b1_sc_prev["txid"]]["outputs"].pop("1", None)
    rb_dec["chain"]["txs"][nn_dec_tx] = {
        "confirmed_height": 749388, "version": 0x7100,
        "outputs": {"0": {"script_pubkey_hex": nn_dec_spk, "spent_by_txid": tx_sc_prev, "value_sat": 1000000}},
    }
    rb_dec["chain"]["txs"][tx_sc_prev] = {
        "confirmed_height": 749400, "version": 0x7100,
        "inputs": [{**rm.make_policy_input(nn_dec_tx, 0, pol_sc_chg), "prevout_script_pubkey_hex": nn_dec_spk}],
        "outputs": {
            "0": {"script_pubkey_hex": dec_fu_spk, "value_sat": 1000000},
            "1": {"script_pubkey_hex": _spk_hex(pol_sc_chg), "value_sat": 10000, "spent_by_txid": t13_sc},
        },
    }
    rb_dec["chain"]["txs"][t13_sc]["inputs"] = [
        rm.make_policy_input(b1_sc_prev["txid"], 0, b1_sc_pol),
        rm.make_policy_input(tx_sc_prev, 1, pol_sc_chg),
    ]
    k_vic_b2 = _kp("d23-vic-b2")
    pol_vic_b2 = {"kind": "key", "pk": k_vic_b2["comp"]}
    nn_vic_tx = _h32("d23-vic-b2-nn")
    nn_vic_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(_spk_hex(pol_vic_b2)), hash20=sl.hash160(b"\x07" * 20 + b"id/victim-b2")).hex()
    vic_fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol_vic_b2)), name=b"id/victim-b2", rand=b"\x07" * 20, value=b"{}").hex()
    rb_dec["chain"]["txs"][nn_vic_tx] = {
        "confirmed_height": 749408, "version": 0x7100,
        "outputs": {"0": {"script_pubkey_hex": nn_vic_spk, "spent_by_txid": b2_trunc_reg["txid"], "value_sat": 1000000}},
    }
    rb_dec["chain"]["txs"][b2_trunc_reg["txid"]] = {
        "confirmed_height": 749420, "version": 0x7100,
        "inputs": [{**rm.make_policy_input(nn_vic_tx, 0, pol_vic_b2), "prevout_script_pubkey_hex": nn_vic_spk}],
        "outputs": {"0": {"script_pubkey_hex": vic_fu_spk, "value_sat": 1000000}},
    }
    rb_dec["chain"]["names"].pop("id/alice-v2", None)
    rb_dec["chain"]["names"]["id/victim-b2"] = {"history_truncated": True, "registration": b2_trunc_reg, "updates": []}
    add(
        "d23-fix02-0x13-thief-decoy-other-name-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_dec["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_dec["origin_bundle"], "trusted_origin_issuer_pins": rb_dec["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-02 / D24-FIX-21 (M-15 / SPEC-04 §6.1): Unconsented 0x13 carrying a 0x7100 decoy prevout for a different name ('id/decoy-other' != 'id/victim-b2') MUST remain inert (preserving B_1).",
    )

    # (2c) b2_tx_chk present in txs[] at h < h_13 but NOT a NAME_FIRSTUPDATE (plain P2WPKH output) -> inert!
    rb_nfu = copy.deepcopy(rb_dec)
    rb_nfu["chain"]["names"].pop("id/victim-b2", None)
    rb_nfu["chain"]["txs"].pop(nn_vic_tx, None)
    rb_nfu["chain"]["txs"][b2_trunc_reg["txid"]] = {
        "confirmed_height": 749420, "version": 2,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_vic_b2), "value_sat": 1000000}},
    }
    add(
        "d23-fix02-0x13-b2-tx-not-firstupdate-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_nfu["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_nfu["origin_bundle"], "trusted_origin_issuer_pins": rb_nfu["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-02 / D24-FIX-21 (M-15 / SPEC-04 §6.1): Unconsented 0x13 whose confirmed b2_reg tx is not a valid NAME_FIRSTUPDATE MUST remain inert without returning ORIGIN_STATUS_INCOMPLETE.",
    )

    # =========================================================================
    # SECTION 3: D23-FIX-03 (R22-3 B-02 / FORK #5f) — Mode 4 origin_bundle Smuggling
    # =========================================================================
    eco_m4 = bd11._build_log_ecosystem("d23-m4-smug", role="notary", with_4_checkpoints=False)
    of_m4 = rm._base_origin_fixture()
    m4_oid = sl.object_id(of_m4["origin_bundle"]["origin"]["payload"])
    # Create an origin-bound log issuer name carrying link.origin = m4_oid AND link.notary
    m4_iss_name = of_m4["origin_bundle"]["name_binding"]["name"]
    m4_iss_reg = of_m4["origin_bundle"]["name_binding"]["registration"]
    m4_iss_pol = of_m4["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    k_m4_role = _kp("d23-m4-role")
    k_m4_seal = _kp("d23-m4-seal")
    m4_seal_pol = {"kind": "key", "pk": k_m4_seal["comp"]}
    ch_m4 = copy.deepcopy(of_m4["chain"])
    # Make it an autonomous origin (no guardian_policy) so issuer is autonomous and valid
    aut_m4 = bd11._build_autonomous_origin_rebind_fixture("d23-m4-aut", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    ch_m4 = copy.deepcopy(aut_m4["chain"])
    m4_oid = aut_m4["_oid"]
    m4_iss_name = "id/alice-v1"
    m4_iss_reg = aut_m4["origin_bundle"]["name_binding"]["registration"]
    m4_iss_pol = aut_m4["_b1_pol"]
    # Remove the 0x13 update from aut_m4 and add clean link.origin + link.notary update
    _rm13_m4 = aut_m4["_t_rebind_txid"]
    ch_m4["names"][m4_iss_name]["updates"] = [u for u in ch_m4["names"][m4_iss_name]["updates"] if u["txid"] != _rm13_m4]
    ch_m4["txs"].pop(_rm13_m4, None)
    _u_m4_prev = ch_m4["names"][m4_iss_name]["updates"][-1]
    if _u_m4_prev["txid"] in ch_m4["txs"] and isinstance(ch_m4["txs"][_u_m4_prev["txid"]].get("outputs"), dict):
        for _ov in ch_m4["txs"][_u_m4_prev["txid"]]["outputs"].values():
            if isinstance(_ov, dict) and _ov.get("spent_by_txid") == _rm13_m4:
                _ov.pop("spent_by_txid", None)
    ch_m4["names"][m4_iss_name]["updates"].append(
        _name_upd(m4_iss_name, m4_iss_pol, {"link": {"notary": k_m4_role["xonly"], "origin": m4_oid}}, txid=_h32("d23-m4-not-upd"), height=749550, prev_txid=_u_m4_prev["txid"], prev_pol=m4_iss_pol)
    )
    m4_gen_tx = _h32("d23-m4-gen")
    m4_cp1_tx = _h32("d23-m4-cp1")
    m4_cp2_tx = _h32("d23-m4-cp2")
    m4_gen_op = {"txid": m4_gen_tx, "vout": 0}
    m4_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", m4_iss_name, m4_iss_reg, m4_gen_op)
    m4_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.smt_root({}), "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": m4_gen_op,
        "issuer": {"name": m4_iss_name, "owner_policy": m4_iss_pol, "registration": m4_iss_reg, "role_policy": {"m": 1, "pks": [k_m4_role["xonly"]]}},
        "log_id": m4_lid, "network": "main", "next_log_policy": m4_seal_pol, "next_log_vout": 1,
        "prev_log_outpoint": m4_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    m4_cp1_env = sl.sign_envelope(m4_cp1_p, [k_m4_role["sk"]])
    m4_cp1_sid = sl.checkpoint_state_id(m4_cp1_p)
    m4_cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, m4_cp1_sid)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.smt_root({}), "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": m4_gen_op,
        "issuer": {"name": m4_iss_name, "owner_policy": m4_iss_pol, "registration": m4_iss_reg, "role_policy": {"m": 1, "pks": [k_m4_role["xonly"]]}},
        "log_id": m4_lid, "network": "main", "next_log_policy": m4_seal_pol, "next_log_vout": 1,
        "prev_checkpoint_id": m4_cp1_sid, "prev_log_outpoint": {"txid": m4_cp1_tx, "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    m4_cp2_env = sl.sign_envelope(m4_cp2_p, [k_m4_role["sk"]])
    m4_cp2_raw = sl.jcs_encode(m4_cp2_env).hex()
    ch_m4["txs"][m4_gen_tx] = {"confirmed_height": 749560, "outputs": {"0": {"script_pubkey_hex": _spk_hex(m4_seal_pol), "spent_by_txid": m4_cp1_tx, "value_sat": 10000}}}
    ch_m4["txs"][m4_cp1_tx] = {
        "confirmed_height": 749570,
        "inputs": [rm.make_policy_input(m4_gen_tx, 0, m4_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(m4_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(m4_seal_pol), "spent_by_txid": m4_cp2_tx, "value_sat": 10000}},
    }
    ch_m4["txs"][m4_cp2_tx] = {
        "confirmed_height": 749580,
        "inputs": [rm.make_policy_input(m4_cp1_tx, 1, m4_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(m4_cp2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(m4_seal_pol), "value_sat": 10000}},
    }
    m4_fraud_base = {
        "cp_next_raw_hex": m4_cp2_raw, "cp_next_txid": m4_cp2_tx,
        "cp_prev": m4_cp1_env, "cp_prev_txid": m4_cp1_tx,
        "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": m4_gen_op, "log_id": m4_lid, "network": "main",
        "role": "notary", "type": "seallink-log-fraud/1",
    }
    # (3a) Malformed/forged origin_bundle carrying invalid origin signature (pure-JSON fake 0x09 WIRE_SIGNATURE) -> REFUSE + 0 closures!
    ob_fake_sig = copy.deepcopy(aut_m4["origin_bundle"])
    ob_fake_sig["origin"] = _corrupt_sig(ob_fake_sig["origin"])
    add(
        "d23-fix03-mode4-ob-fake-0x09-wire-signature-nonconvicting-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m4, "expect_zero_closures": True, "expect_zero_writes": True,
            "fraud": m4_fraud_base, "journal": {"journal_id": _h32("d23-m4-j1")},
            "origin_bundle": ob_fake_sig, "trusted_origin_issuer_pins": aut_m4["trusted_origin_issuer_pins"],
        },
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D23-FIX-03 (SPEC-05 §6): Mode 4 cp_next_raw_hex with forged-signature origin_bundle MUST refuse non-convicting with 0 closures.",
    )
    # (3b) Unrelated origin_bundle (wrong origin_id) -> REFUSE ORIGIN_UNVERIFIED + 0 closures!
    ob_wrong_oid = copy.deepcopy(of_m4["origin_bundle"])
    add(
        "d23-fix03-mode4-ob-wrong-oid-nonconvicting-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m4, "expect_zero_closures": True, "expect_zero_writes": True,
            "fraud": m4_fraud_base, "journal": {"journal_id": _h32("d23-m4-j2")},
            "origin_bundle": ob_wrong_oid, "trusted_origin_issuer_pins": aut_m4["trusted_origin_issuer_pins"],
        },
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D23-FIX-03 (SPEC-05 §6): Mode 4 cp_next_raw_hex with mismatched origin_bundle MUST refuse ORIGIN_UNVERIFIED with 0 closures.",
    )
    # (3c) Attacker-supplied origin_bundle with malformed wire origin -> REFUSE ORIGIN_UNVERIFIED + 0 closures!
    ob_bad_wire = copy.deepcopy(aut_m4["origin_bundle"])
    ob_bad_wire["origin"] = {"malformed": True}
    add(
        "d23-fix03-mode4-ob-malformed-wire-nonconvicting-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m4, "expect_zero_closures": True, "expect_zero_writes": True,
            "fraud": m4_fraud_base, "journal": {"journal_id": _h32("d23-m4-j2b")},
            "origin_bundle": ob_bad_wire, "trusted_origin_issuer_pins": aut_m4["trusted_origin_issuer_pins"],
        },
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D23-FIX-03 (SPEC-05 §6): Mode 4 cp_next_raw_hex with wire-malformed origin_bundle MUST refuse ORIGIN_UNVERIFIED with 0 closures.",
    )
    # (3d) Upstream origin issuer CA closed via 0x0b(role="cred") -> REFUSE CRED_ISSUER_CLOSED + 0 closures!
    ch_m4_ca = copy.deepcopy(ch_m4)
    ca_name_m4 = aut_m4["origin_bundle"]["origin"]["payload"]["issuer"]["name"]
    ca_reg_m4 = aut_m4["origin_bundle"]["origin"]["payload"]["issuer"]["registration"]
    ca_pol_m4 = aut_m4["origin_bundle"]["origin"]["payload"]["issuer"]["owner_policy"]
    ca_rpol_m4 = aut_m4["origin_bundle"]["origin"]["payload"]["issuer"]["role_policy"]
    u_ca_prev = ch_m4_ca["names"][ca_name_m4]["updates"][-1]
    op0b_ca = bd13._mk_0b_opret(ca_name_m4, ca_reg_m4, "cred", ca_rpol_m4, u_ca_prev["txid"], 748000)
    ch_m4_ca["names"][ca_name_m4]["updates"].append(
        _name_upd(ca_name_m4, ca_pol_m4, {"link": {"cred": ca_rpol_m4["pks"][0]}}, txid=_h32("d23-m4-ca-0b"), height=749600, prev_txid=u_ca_prev["txid"], prev_pol=ca_pol_m4, opreturn_hex=op0b_ca)
    )
    add(
        "d23-fix03-mode4-ob-upstream-ca-0x0b-nonconvicting-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m4_ca, "expect_zero_closures": True, "expect_zero_writes": True,
            "fraud": m4_fraud_base, "journal": {"journal_id": _h32("d23-m4-j3")},
            "origin_bundle": aut_m4["origin_bundle"], "trusted_origin_issuer_pins": aut_m4["trusted_origin_issuer_pins"],
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D23-FIX-03 (SPEC-05 §6): Mode 4 cp_next_raw_hex with upstream origin CA CRED_ISSUER_CLOSED MUST refuse non-convicting with 0 closures.",
    )

    # =========================================================================
    # SECTION 4: D23-FIX-04 (R22-3 B-03 / M-11 / M-12) — CNameScript OP_NOP, OP_DROP*3, Non-Minimal Push
    # =========================================================================
    k_cn_o, k_cn_g = _kp("d23-cn-o"), _kp("d23-cn-g")
    pol_cn = {"kind": "key", "pk": k_cn_o["comp"]}
    spk_cn = bytes.fromhex(_spk_hex(pol_cn))
    val_cn = sl.jcs_encode({"link": {"grant": k_cn_g["xonly"]}})
    for cn_lbl, cn_spk_b, cn_v, cn_r, cn_note in [
        (
            "op-nop-only",
            bytes([0x53]) + sl._push_data(b"id/d23-cn") + sl._push_data(val_cn) + bytes([0x61]) + spk_cn,
            "ADMIT", None,
            "D23-FIX-04 (R22-3 B-03 / SPEC-02 §3.2): OP_NOP-only separator CNameScript (standard on nc28.0) ADMITS cleanly.",
        ),
        (
            "alt-drop-3x",
            bytes([0x53]) + sl._push_data(b"id/d23-cn") + sl._push_data(val_cn) + bytes([0x75, 0x75, 0x75]) + spk_cn,
            "ADMIT", None,
            "D23-FIX-04 (SPEC-02 §3.2): Alternative OP_DROP*3 separator sequence in consensus CNameScript ADMITS cleanly.",
        ),
        (
            "nonminimal-push",
            bytes([0x53, 0x4C, len(b"id/d23-cn")]) + b"id/d23-cn" + sl._push_data(val_cn) + b"\x6d\x75" + spk_cn,
            "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED",
            "D23-FIX-04 (SPEC-02 §3.2 / M-12): Non-minimal OP_PUSHDATA1 name push in owner-authored CNameScript MUST refuse CHAIN_SCRIPT_UNSUPPORTED.",
        ),
    ]:
        ch_cn = copy.deepcopy(fx0["chain"])
        cn_reg = {"txid": _h32(f"d23-cn-reg-{cn_lbl}"), "vout": 0}
        cn_hist = sv.make_name_history("id/d23-cn", cn_reg, pol_cn, {"link": {"grant": k_cn_g["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        cn_hist["updates"][1]["output_script_hex"] = cn_spk_b.hex()
        ch_cn["names"]["id/d23-cn"] = cn_hist
        add(
            f"d23-fix04-cnamescript-{cn_lbl}-{'admit' if cn_v == 'ADMIT' else 'refuse'}",
            ["SL-LDGR-005", "SL-IDEN-002"], "name_resolve",
            {"chain": ch_cn, "expected_owner_policy": pol_cn, "expected_registration": cn_reg, "name": "id/d23-cn"},
            cn_v, cn_r, cn_note,
        )

    # =========================================================================
    # SECTION 5: D23-FIX-05 (FORK #2 Option A + CAA-1 Trap #2 / BLK-6 / F-07 / M-7)
    # =========================================================================
    ho6 = bd22._mk_6epoch_log_chain("d23-fix05-6ep")
    ep6 = ho6["epochs"]
    tea6_no_anc = {
        "checkpoint_state_id": sl.checkpoint_state_id(ep6[4]["cp_env"]["payload"]),
        "checkpoint_txid": ep6[4]["cp_tx"],
        "checkpoints_root": ep6[4]["cp_env"]["payload"]["checkpoints_root"],
        "denials_root": ep6[4]["cp_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ep6[4]["gen_op"],
        "handover_next_policy": ep6[4]["cp_env"]["payload"]["handover_next_policy"],
        "handover_next_vout": 1,
        "issuer_name": ho6["iss_name"], "issuer_registration": ho6["iss_reg"],
        "log_id": ep6[4]["log_id"], "log_root_height": ep6[0]["h"], "predecessor_log_id": ep6[3]["log_id"],
        "predecessor_terminal_denials_root": ep6[3]["cp_env"]["payload"]["denials_root"],
        "root_log_id": ep6[0]["log_id"], "seq": 1, "terminal": True,
    }
    tea6_full_anc = {**tea6_no_anc, "ancestor_log_ids": [ep6[i]["log_id"] for i in range(4)]}
    pred6_suffix = [{"checkpoint": ep6[4]["cp_env"], "checkpoint_txid": ep6[4]["cp_tx"]}]
    # (5a) BLK-6: Multi-hop TEA omitting ancestor_log_ids with interior L1 0x0b(log_seal) -> CHAIN_FRAME_INVALID!
    ch_6_0b = copy.deepcopy(ho6["chain"])
    u_6_prev = ch_6_0b["names"][ho6["iss_name"]]["updates"][-1]
    brk_6_ls = {
        "genesis": GENESIS_MAIN, "h_c": 749000,
        "issuer": {"name": ho6["iss_name"], "registration": ho6["iss_reg"]},
        "log_id": ep6[1]["log_id"], "name_input": {"txid": u_6_prev["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    ch_6_0b["names"][ho6["iss_name"]]["updates"].append(
        _name_upd(ho6["iss_name"], ho6["iss_pol"], {"link": {"notary": ho6["iss_role"]["xonly"]}}, txid=_h32("d23-6ep-0b-l1"), height=749999, prev_txid=u_6_prev["txid"], prev_pol=ho6["iss_pol"], opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_6_ls).hex(), h_c=749000).hex())
    )
    add(
        "d23-fix05-tea-multihop-no-ancestors-0x0b-l1-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ch_6_0b, "checkpoint": ep6[5]["cp_env"], "checkpoint_txid": ep6[5]["cp_tx"], "predecessor_chain": pred6_suffix, "trusted_epoch_anchor": tea6_no_anc},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (FORK #2 Option A / SPEC-05 §6): Multi-hop TEA omitting ancestor_log_ids when predecessor_log_id != root_log_id MUST refuse CHAIN_FRAME_INVALID (blocks BLK-6 interior 0x0b hiding).",
    )
    # (5b) BLK-6: Multi-hop TEA omitting ancestor_log_ids with durable LOG_COMPROMISED on L1 -> CHAIN_FRAME_INVALID!
    j_6_comp = sv.FencedJournal(_h32("d23-6ep-comp-j"), chain_scope=("main", GENESIS_MAIN))
    j_6_comp.record_closure({"log_id": ep6[1]["log_id"], "role": "notary", "subject_kind": "log"}, "LOG_COMPROMISED", observed_at=1795220000, observed_height=749995)
    add(
        "d23-fix05-tea-multihop-no-ancestors-compromised-l1-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ho6["chain"], "checkpoint": ep6[5]["cp_env"], "checkpoint_txid": ep6[5]["cp_tx"], "journal": {"closures": j_6_comp.closures, "journal_id": j_6_comp.journal_id}, "predecessor_chain": pred6_suffix, "trusted_epoch_anchor": tea6_no_anc},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (FORK #2 Option A / SPEC-05 §6): Multi-hop TEA omitting ancestor_log_ids MUST refuse CHAIN_FRAME_INVALID before hiding durable LOG_COMPROMISED on interior L1.",
    )
    # (5c) CAA-1 Trap #2: Valid multi-hop TEA WITH ancestor_log_ids PLUS trailing L3 entry below TEA -> CHAIN_FRAME_INVALID!
    pred6_trailing = [
        {"checkpoint": ep6[4]["cp_env"], "checkpoint_txid": ep6[4]["cp_tx"]},
        {"checkpoint": ep6[3]["cp_env"], "checkpoint_txid": ep6[3]["cp_tx"]},
    ]
    add(
        "d23-fix05-tea-trailing-pred-below-tea-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ho6["chain"], "checkpoint": ep6[5]["cp_env"], "checkpoint_txid": ep6[5]["cp_tx"], "predecessor_chain": pred6_trailing, "trusted_epoch_anchor": tea6_full_anc},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (CAA-1 Trap #2 / SPEC-05 §6): Pass-1 predecessor walk stops strictly at TEA; trailing entries below TEA MUST refuse CHAIN_FRAME_INVALID.",
    )
    # (5d) TEA ancestor_log_ids semantic invariants (schema-valid arrays): bad-last (!= pred), contains-self, bad-first (!= root_log_id)
    for anc_lbl, bad_anc in [
        ("bad-last", [ep6[0]["log_id"], ep6[1]["log_id"], ep6[2]["log_id"]]),
        ("contains-self", [ep6[0]["log_id"], ep6[4]["log_id"], ep6[3]["log_id"]]),
        ("bad-first", [ep6[1]["log_id"], ep6[2]["log_id"], ep6[3]["log_id"]]),
    ]:
        add(
            f"d23-fix05-tea-ancestors-{anc_lbl}-refuse",
            ["SL-CONT-012"], "log_checkpoint",
            {"chain": ho6["chain"], "checkpoint": ep6[5]["cp_env"], "checkpoint_txid": ep6[5]["cp_tx"], "predecessor_chain": pred6_suffix, "trusted_epoch_anchor": {**tea6_no_anc, "ancestor_log_ids": bad_anc}},
            "REFUSE", "CHAIN_FRAME_INVALID",
            f"D23-FIX-05 (SPEC-05 §6): TEA ancestor_log_ids invariant violation ({anc_lbl}) MUST refuse CHAIN_FRAME_INVALID.",
        )
    # (5e) R22-4 F-07: Direct non-terminal TEA continuation with forged prev_checkpoint_id != TEA.checkpoint_state_id -> LOG_COMPROMISED + closure persisted!
    eco_f07 = bd11._build_log_ecosystem("d23-f07-tea", role="notary", with_4_checkpoints=True)
    tea_f07 = {
        "checkpoint_state_id": sl.checkpoint_state_id(eco_f07["cp2_env"]["payload"]),
        "checkpoint_txid": eco_f07["cp2_tx"],
        "checkpoints_root": eco_f07["cp2_env"]["payload"]["checkpoints_root"],
        "denials_root": eco_f07["cp2_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": eco_f07["gen_op"],
        "issuer_name": eco_f07["iss_name"], "issuer_registration": eco_f07["iss_reg"],
        "log_id": eco_f07["log_id"], "log_root_height": int(eco_f07["chain_at_cp3"]["txs"][eco_f07["cp1_tx"]]["confirmed_height"]),
        "next_log_policy": eco_f07["seal_pol"],
        "next_log_vout": 1, "root_log_id": eco_f07["log_id"], "seq": 2, "terminal": False,
    }
    cp3_f07_p = copy.deepcopy(eco_f07["cp3_env"]["payload"])
    cp3_f07_p["prev_checkpoint_id"] = _h32("d23-f07-forged-prev-sid")
    cp3_f07_env = sl.sign_envelope(cp3_f07_p, [eco_f07["iss_role"]["sk"]])
    ch_f07 = copy.deepcopy(eco_f07["chain_at_cp3"])
    ch_f07["txs"][eco_f07["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_f07_env)).hex()
    add(
        "d23-fix05-tea-nonterminal-forged-prev-cp-id-compromised",
        ["SL-CONT-012", "SL-CONT-013"], "log_checkpoint",
        {"chain": ch_f07, "checkpoint": cp3_f07_env, "checkpoint_txid": eco_f07["cp3_tx"], "expect_closure_written": True, "journal": {"journal_id": _h32("d23-f07-j")}, "trusted_epoch_anchor": tea_f07},
        "REFUSE", "LOG_COMPROMISED",
        "D23-FIX-05 (R22-4 F-07 / SPEC-05 §6): Direct non-terminal TEA continuation with prev_checkpoint_id != TEA.checkpoint_state_id MUST refuse LOG_COMPROMISED and persist closure.",
    )
    # (5f) M-7: Gatekeeper TEA missing ancestor_log_ids on multi-hop notary TEA + expected_log_id mismatch on notary_act & release!
    lp_pol_bad_tea = copy.deepcopy(lp_pol)
    lp_pol_bad_tea["trusted_notaries"][0]["trusted_epoch_anchor"] = {
        "checkpoint_state_id": _h32("gk-tea-csid"), "checkpoint_txid": _h32("gk-tea-tx"),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.smt_root({}), "genesis_seal_outpoint": {"txid": _h32("gk-tea-gen"), "vout": 0},
        "handover_next_policy": log_lp_na["seal_pol"], "handover_next_vout": 1,
        "issuer_name": log_lp_na["iss_name"], "issuer_registration": log_lp_na["iss_reg"],
        "log_id": _h32("gk-tea-l4"), "log_root_height": 749900, "predecessor_log_id": _h32("gk-tea-l3"),
        "predecessor_terminal_denials_root": sl.smt_root({}),
        "root_log_id": _h32("gk-tea-l0"), "seq": 1, "terminal": True,
    }
    add(
        "d23-fix05-gatekeeper-tea-multihop-missing-ancestors-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_lp, "policy": lp_pol_bad_tea, "ticket": _mk_lp_ticket(rel_spec, log_lp_spec)},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D23-FIX-05 (M-7 / PROFILE-artifact-v1 §2.3): Gatekeeper policy carrying a multi-hop notary TEA missing ancestor_log_ids MUST fail closed TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d23-fix05-notary-act-expected-log-id-mismatch-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "notary_act",
        {
            "chain": ch_lp, "expected_log_id": _h32("wrong-notary-lid"),
            "log_ctx": {
                "batch_proof": log_lp_na["batch_proof"],
                "checkpoint": log_lp_na["cps"][0], "checkpoint_txid": log_lp_na["cp_txs"][0],
                "checkpoints_proof": log_lp_na["inc_1_in_4"],
                "head_checkpoint": log_lp_na["cps"][3], "head_checkpoint_txid": log_lp_na["cp_txs"][3],
                "smt_proof": sl.smt_prove({}, f"act:{na_lp_id}|*"),
            },
            "notary": na_lp,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (M-7 / SPEC-05 §5): verify_notary_act MUST refuse CHAIN_FRAME_INVALID when log_ctx checkpoint lineage mismatches expected_log_id.",
    )
    add(
        "d23-fix05-release-expected-log-id-mismatch-refuse",
        ["SL-ARTF-002", "SL-CONT-012"], "release",
        {
            "chain": ch_lp, "expected_log_id": _h32("wrong-release-lid"),
            "log_ctx": {
                "batch_proof": log_lp_spec["batch_proof"],
                "checkpoint": log_lp_spec["cps"][0], "checkpoint_txid": log_lp_spec["cp_txs"][0],
                "checkpoints_proof": log_lp_spec["inc_1_in_4"],
                "head_checkpoint": log_lp_spec["cps"][3], "head_checkpoint_txid": log_lp_spec["cp_txs"][3],
                "smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel_spec['payload'])}|*"),
            },
            "release": rel_spec,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (M-7 / PROFILE-artifact-v1 §2.1): verify_release MUST refuse CHAIN_FRAME_INVALID when log_ctx checkpoint lineage mismatches expected_log_id.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 6: D23-FIX-06 (R22-3 H-01 / L-05 / M-14) — Pre-Auth Zero Journal Mutation
    # =========================================================================
    # (6a) set_entry: forged entry_proof with valid manifest & journal -> REFUSE + 0 writes + 0 closures!
    fx_se = rm._base_invocation_fixture()
    k_se_a, k_se_s = _kp("d23-se-a"), _kp("d23-se-s")
    se_stx = _h32("d23-se-stx")
    fx_se["chain"]["txs"][se_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_se_s["comp"]})}}}
    se_head, se_proofs = rm.make_salted_auth_set("id/alice", [{"key": k_se_a["xonly"], "label": "k1", "owner": "id/alice", "seal": {"script_policy": {"kind": "key", "pk": k_se_s["comp"]}, "txid": se_stx, "vout": 0}}])
    se_man = rm.bind_sets_manifest(fx_se["chain"], "id/alice", fx_se["_alice_owner_pol"], fx_se["_alice_reg"], auth_head=se_head, extra_link={"grant": fx_se["_keys"]["alice_gr"]["xonly"]})
    bad_se_pf = copy.deepcopy(se_proofs[0])
    bad_se_pf["proof"]["steps"][0]["hash"] = _h32("d23-se-bad-sib")
    add(
        "d23-fix06-preauth-set-entry-zero-writes-refuse",
        ["SL-GRNT-008", "SL-IDEN-005"], "set_entry",
        {"chain": fx_se["chain"], "entry_proof": bad_se_pf, "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-se-j")}, "owner_manifest": se_man, "owner_name": "id/alice", "set_kind": "auth"},
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-06 (SPEC-06 §6): Forged set_entry proof MUST NOT write manifest-head or closures to FencedJournal before proof authentication.",
    )
    # (6b) assent: forged assent signature on ward contract with spent 0x0c/status -> REFUSE WIRE_SIGNATURE + 0 closures/writes!
    cfx_pa = rm._contract_fx()
    a_pa_bad = _corrupt_sig(cfx_pa["bundle"]["contract_assents"][0])
    add(
        "d23-fix06-preauth-assent-zero-writes-refuse",
        ["SL-GRNT-008", "SL-CONT-004"], "assent",
        {"assent": a_pa_bad, "chain": cfx_pa["chain"], "contract": cfx_pa["bundle"]["contract"], "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-as-j")}},
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_assent MUST NOT mutate journal before signature verification.",
    )
    # (6c) contract_assents: forged assent signature -> REFUSE CONTRACT_ASSENT_INVALID + 0 closures/writes!
    add(
        "d23-fix06-preauth-contract-assents-zero-writes-refuse",
        ["SL-GRNT-008", "SL-CONT-004"], "contract_assents",
        {"assents": [a_pa_bad, cfx_pa["bundle"]["contract_assents"][1]], "chain": cfx_pa["chain"], "contract": cfx_pa["bundle"]["contract"], "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-ca-j")}},
        "REFUSE", "CONTRACT_ASSENT_INVALID",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_contract_assents MUST NOT mutate journal before signature verification.",
    )
    # (6d) termination: forged termination signature -> REFUSE + 0 closures/writes!
    t_pa_bad = _corrupt_sig(sl.sign_envelope(
        {
            "contract_id": sl.object_id(cfx_pa["bundle"]["contract"]), "genesis": GENESIS_MAIN,
            "issued_at": now0, "network": "main", "reason": "mutual", "termination_branch": "both_together",
            "type": "seallink-termination/1",
        },
        [cfx_pa["_keys"]["alice_gr"]["sk"]],
    ))
    add(
        "d23-fix06-preauth-termination-zero-writes-refuse",
        ["SL-GRNT-008", "SL-CONT-005"], "termination",
        {"chain": cfx_pa["chain"], "contract": cfx_pa["bundle"]["contract"], "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-tm-j")}, "termination": t_pa_bad},
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_termination MUST NOT mutate journal before signature verification.",
    )
    # (6e) auth_upgrade: forged upgrade signature -> REFUSE + 0 writes!
    k_au_p = _kp("d23-au-prov")
    au_n = _h32("d23-au-nonce")
    au_bad = _corrupt_sig(sl.sign_envelope(
        {
            "account_id": "acct-1", "auth_alg": "bip340", "auth_pubkey": k_se_a["xonly"],
            "expires_at": now0 + 60, "firstupdate_txid": fx_se["_alice_reg"]["txid"],
            "genesis": GENESIS_MAIN, "issued_at": now0,
            "name": "id/alice", "network": "main", "nonce": au_n,
            "service_id": "id/mail-host-a", "type": "seallink-auth-upgrade/1",
        },
        [k_se_a["sk"]],
    ))
    add(
        "d23-fix06-preauth-auth-upgrade-zero-writes-refuse",
        ["SL-GRNT-008", "SL-IDEN-010"], "auth_upgrade",
        {
            "auth_proof": se_proofs[0], "chain": fx_se["chain"], "expect_zero_closures": True, "expect_zero_writes": True,
            "expected_account_id": "acct-1", "expected_provisional_auth_alg": "bip340",
            "expected_provisional_auth_pubkey": k_se_a["xonly"], "expected_service_id": "id/mail-host-a",
            "journal": {"auth_nonces": {au_n: {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-upgrade", "service_id": "id/mail-host-a", "used": False}}, "journal_id": _h32("d23-pa-au-j")},
            "manifests": {sl.content_addr(se_man): se_man}, "upgrade": au_bad,
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_auth_upgrade MUST NOT persist manifest-head or closures before signature verification.",
    )
    # (6f) owner_command & statement: forged signature -> REFUSE + 0 writes!
    oc_d_k, oc_ds_k = _kp("d23-oc-d"), _kp("d23-oc-ds")
    oc_dstx = _h32("d23-oc-dstx")
    ch_oc_pa = copy.deepcopy(fx_se["chain"])
    ch_oc_pa["txs"][oc_dstx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": oc_ds_k["comp"]})}}}
    oc_dh, oc_dp = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": oc_d_k["xonly"], "label": "ocdev", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": {"kind": "key", "pk": oc_ds_k["comp"]}, "txid": oc_dstx, "vout": 0}}])
    oc_man = rm.bind_sets_manifest(ch_oc_pa, "id/alice", fx_se["_alice_owner_pol"], fx_se["_alice_reg"], device_head=oc_dh, extra_link={"grant": fx_se["_keys"]["alice_gr"]["xonly"]})
    oc_bad = _corrupt_sig(sl.sign_envelope(
        {
            "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main",
            "nonce": _h32("d23-oc-n"), "owner": "id/alice", "target_executor": "id/mail-host-a",
            "type": "seallink-owner-command/1",
        },
        [oc_d_k["sk"]],
    ))
    add(
        "d23-fix06-preauth-owner-command-zero-writes-refuse",
        ["SL-GRNT-008", "SL-IDEN-011"], "owner_command",
        {
            "chain": ch_oc_pa, "command": oc_bad, "device_proof": oc_dp[0], "expect_zero_closures": True, "expect_zero_writes": True,
            "expected_target_executor": "id/mail-host-a", "is_foreign_service": False,
            "journal": {"journal_id": _h32("d23-pa-oc-j")}, "owner_manifest": oc_man,
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_se["_alice_owner_pol"], "registration": fx_se["_alice_reg"]},
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_owner_command MUST NOT mutate journal before signature verification.",
    )
    st_bad = _corrupt_sig(sl.sign_envelope(
        {
            "body_sha256": _h32("d23-st-b"), "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_se["_alice_owner_pol"], "registration": fx_se["_alice_reg"]},
            "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1,
            "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink.profile/bio"},
            "type": "seallink-statement/1",
        },
        [fx_se["_keys"]["alice_gr"]["sk"]],
    ))
    add(
        "d23-fix06-preauth-statement-zero-writes-refuse",
        ["SL-GRNT-008", "SL-IDEN-011"], "statement",
        {"chain": fx_se["chain"], "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-st-j")}, "owner_manifest": se_man, "statement": st_bad},
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_statement MUST NOT mutate journal before signature verification.",
    )
    # (6g) credential & notary_act: forged issuer sig with 0x0b break on issuer -> REFUSE WIRE_SIGNATURE + 0 closures!
    cr_pa_ch = copy.deepcopy(ch_lp)
    cr_pa_bad = _corrupt_sig(sl.sign_envelope(
        {
            "claims": {"k": "v"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
            "issued_at": 1795219400,
            "issuer": {"name": log_lp_na["iss_name"], "owner_policy": log_lp_na["iss_pol"], "registration": log_lp_na["iss_reg"], "role_policy": {"m": 1, "pks": [log_lp_na["iss_role"]["xonly"]]}},
            "lifecycle": "eternal", "network": "main", "not_before_height": 749000,
            "subject": {"key": _kp("d23-cr-subj")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [log_lp_na["iss_role"]["sk"]],
    ))
    cr_pa_atx = _h32("d23-pa-cr-atx")
    cr_pa_ch["txs"][cr_pa_atx] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cr_pa_bad)).hex(), "outputs": {}}
    add(
        "d23-fix06-preauth-credential-zero-writes-refuse",
        ["SL-GRNT-008", "SL-CONT-008"], "credential",
        {"anchor_txid": cr_pa_atx, "chain": cr_pa_ch, "credential": cr_pa_bad, "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-cr-j")}},
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_credential MUST NOT persist closures to journal before signature verification.",
    )
    na_pa_bad = _corrupt_sig(na_lp)
    na_pa_atx = _h32("d23-pa-na-atx")
    ch_na_pa = copy.deepcopy(ch_lp)
    ch_na_pa["txs"][na_pa_atx] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(na_pa_bad)).hex(), "outputs": {}}
    add(
        "d23-fix06-preauth-notary-act-zero-writes-refuse",
        ["SL-GRNT-008", "SL-CONT-011"], "notary_act",
        {"anchor_txid": na_pa_atx, "chain": ch_na_pa, "expect_zero_closures": True, "expect_zero_writes": True, "journal": {"journal_id": _h32("d23-pa-na-j")}, "notary": na_pa_bad},
        "REFUSE", "WIRE_SIGNATURE",
        "D23-FIX-06 (SPEC-06 §6): Unauthenticated verify_notary_act MUST NOT persist closures to journal before signature verification.",
    )

    # =========================================================================
    # SECTION 7: D23-FIX-07 (F-03..F-10b, D-02, D-04, D23-A11)
    # =========================================================================
    # (7a) D23-FIX-07a (FORK #3 Option A / R22-4 F-03): Tier-2 custody_broken propagation & require_custody_chain!
    k_t2_a, k_t2_b, k_t2_r = _kp("d23-t2-a"), _kp("d23-t2-b"), _kp("d23-t2-r")
    pol_t2_a = {"kind": "key", "pk": k_t2_a["comp"]}
    pol_t2_b = {"kind": "key", "pk": k_t2_b["comp"]}
    hdr_rt0 = struct.pack(
        "<I32s32sIII", 1, b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1296688602, 0x207FFFFF, 2,
    )
    pr_cb_fu, hdr_cb_fu = bd11._build_synthetic_spv_proof(
        "d23-cb-fu", pol_t2_a, [k_t2_a["sk"]], "id/d23-cb", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.dsha256(hdr_rt0),
        header_version=(0x0001 << 16) | 4, block_time=1795220000, sighash_byte=0x01,
    )
    # Custody break: transfer pol_t2_a -> pol_t2_b with SIGHASH_NONE (0x02) -> custody_broken=True!
    pr_cb_brk, hdr_cb_brk = bd11._build_synthetic_spv_proof(
        "d23-cb-brk", pol_t2_a, [k_t2_a["sk"]], "id/d23-cb", "{}",
        block_height=2, op_kind="NAME_UPDATE", prev_raw_override=bytes.fromhex(pr_cb_fu["tx_hex"]),
        prev_block_hash_le=sl.dsha256(hdr_cb_fu), header_version=(0x0001 << 16) | 4,
        block_time=1795220060, new_owner_pol=pol_t2_b, sighash_byte=0x02,
    )
    # Clean SIGHASH_ALL self-update by new owner pol_t2_b on Page 2
    pr_cb_u3, hdr_cb_u3 = bd11._build_synthetic_spv_proof(
        "d23-cb-u3", pol_t2_b, [k_t2_b["sk"]], "id/d23-cb", f'{{"link":{{"notary":"{k_t2_r["xonly"]}"}}}}',
        block_height=3, op_kind="NAME_UPDATE", prev_raw_override=bytes.fromhex(pr_cb_brk["tx_hex"]),
        prev_block_hash_le=sl.dsha256(hdr_cb_brk), header_version=(0x0001 << 16) | 4,
        block_time=1795220120, sighash_byte=0x01,
    )
    cb_fu_txid = sl.parse_raw_tx(bytes.fromhex(pr_cb_fu["tx_hex"]))["txid"]
    cb_brk_txid = sl.parse_raw_tx(bytes.fromhex(pr_cb_brk["tx_hex"]))["txid"]
    cb_reg = {"txid": cb_fu_txid, "vout": 0}
    cur_cb_true = {
        "custody_broken": True, "entries_seen": 2, "h_seg": 2, "height": 2, "last_block_hash": pr_cb_brk["block_hash"], "last_tx_index": 1, "name": "id/d23-cb",
        "owner_policy": pol_t2_b, "registration": cb_reg, "registration_height": 1,
        "tip_value_validated": False, "txid": cb_brk_txid, "vout": 0, "writer_verified": False,
    }
    pg_cb_p1 = {
        **bd13._mk_t2_page(
            "id/d23-cb", [pr_cb_fu, pr_cb_brk], registration=cb_reg,
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_cb_fu.hex(), "height": 1}, {"header_hex": hdr_cb_brk.hex(), "height": 2}],
            has_more=True, next_cursor=cur_cb_true,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d23-fix07a-t2-page1-custody-break-true-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"expect_next_cursor": cur_cb_true, "expected_owner_policy": pol_t2_b, "page": pg_cb_p1, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT", None,
        "D23-FIX-07a (FORK #3 Option A / PROFILE-artifact-v1 §3): Non-SIGHASH_ALL transfer sets next_cursor.custody_broken=True and tip_value_validated=False.",
        module="artifact-notarization",
    )
    pg_cb_spoof = copy.deepcopy(pg_cb_p1)
    pg_cb_spoof["next_cursor"]["custody_broken"] = False
    add(
        "d23-fix07a-t2-page1-spoof-custody-broken-false-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": pol_t2_b, "page": pg_cb_spoof, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D23-FIX-07a (FORK #3 Option A / PROFILE-artifact-v1 §3): Server spoofing next_cursor.custody_broken=False after broken-custody transfer MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    pg_cb_p2 = {
        **bd13._mk_t2_page(
            "id/d23-cb", [pr_cb_u3], registration=cb_reg,
            headers=[{"header_hex": hdr_cb_brk.hex(), "height": 2}, {"header_hex": hdr_cb_u3.hex(), "height": 3}],
            cursor_height=2, cursor_txid=cb_brk_txid, cursor_vout=0, cursor_owner_policy=pol_t2_b, has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d23-fix07a-t2-page2-propagates-custody-broken-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"expected_cursor": cur_cb_true, "expected_owner_policy": pol_t2_b, "page": pg_cb_p2, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": True},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D23-FIX-07a (FORK #3 Option A / PROFILE-artifact-v1 §3): Multi-page Tier-2 continuation propagates custody_broken=True monotonically and refuses NAME_WRITER_UNVERIFIED under require_custody_chain=True.",
        module="artifact-notarization",
    )
    pg_cb_single = {
        **bd13._mk_t2_page(
            "id/d23-cb", [pr_cb_fu, pr_cb_brk, pr_cb_u3], registration=cb_reg,
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_cb_fu.hex(), "height": 1}, {"header_hex": hdr_cb_brk.hex(), "height": 2}, {"header_hex": hdr_cb_u3.hex(), "height": 3}],
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d23-fix07a-t2-single-page-custody-break-require-chain-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"expected_owner_policy": pol_t2_b, "page": pg_cb_single, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": True},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D23-FIX-07a (FORK #3 Option A / PROFILE-artifact-v1 §3): Single-page Tier-2 history with custody break refuses NAME_WRITER_UNVERIFIED under require_custody_chain=True.",
        module="artifact-notarization",
    )

    # (7b) D23-FIX-07b (FORK #4 Option A + CAA-1 Trap #3 / R22-4 F-04): h_seg post-custody-break 0x0b inertness!
    k_hs_o1, k_hs_o2, k_hs_c = _kp("d23-hs-o1"), _kp("d23-hs-o2"), _kp("d23-hs-c")
    pol_hs1, pol_hs2 = {"kind": "key", "pk": k_hs_o1["comp"]}, {"kind": "key", "pk": k_hs_o2["comp"]}
    hs_reg = {"txid": _h32("d23-hs-reg"), "vout": 0}
    hs_hist = sv.make_name_history("id/d23-hseg", hs_reg, pol_hs1, {"link": {"cred": k_hs_c["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    # Custody break at h_seg = 749600 (non-SIGHASH_ALL transfer pol_hs1 -> pol_hs2), followed by thief clean self-update at 749605,
    # then thief 0x0b(cred, h_c=749000 < h_seg) at 749610 (INERT!), then 0x0b(cred, h_c=749650 >= h_seg) at 749670 (ACTIVE for >= 749650)!
    u_hs_brk = _name_upd("id/d23-hseg", pol_hs2, {"link": {"cred": k_hs_c["xonly"]}}, txid=_h32("d23-hs-brk"), height=749600, prev_txid=hs_hist["updates"][-1]["txid"], prev_pol=pol_hs1, sighash=[0x02])
    u_hs_self = _name_upd("id/d23-hseg", pol_hs2, {"link": {"cred": k_hs_c["xonly"]}}, txid=_h32("d23-hs-self"), height=749605, prev_txid=u_hs_brk["txid"], prev_pol=pol_hs2)
    op0b_pre_hseg = bd13._mk_0b_opret("id/d23-hseg", hs_reg, "cred", {"m": 1, "pks": [k_hs_c["xonly"]]}, u_hs_self["txid"], 749000)
    u_hs_0b_pre = _name_upd("id/d23-hseg", pol_hs2, {"link": {"cred": k_hs_c["xonly"]}}, txid=_h32("d23-hs-0b-pre"), height=749610, prev_txid=u_hs_self["txid"], prev_pol=pol_hs2, opreturn_hex=op0b_pre_hseg)
    op0b_post_hseg = bd13._mk_0b_opret("id/d23-hseg", hs_reg, "cred", {"m": 1, "pks": [k_hs_c["xonly"]]}, u_hs_0b_pre["txid"], 749650)
    u_hs_0b_post = _name_upd("id/d23-hseg", pol_hs2, {"link": {"cred": k_hs_c["xonly"]}}, txid=_h32("d23-hs-0b-post"), height=749670, prev_txid=u_hs_0b_pre["txid"], prev_pol=pol_hs2, opreturn_hex=op0b_post_hseg)
    hs_hist["updates"].extend([u_hs_brk, u_hs_self, u_hs_0b_pre, u_hs_0b_post])
    ch_hs = copy.deepcopy(fx0["chain"])
    ch_hs["names"]["id/d23-hseg"] = hs_hist
    cr_pre_hs = sl.sign_envelope(
        {
            "claims": {"degree": "MSc"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
            "issued_at": 1795219000,
            "issuer": {"name": "id/d23-hseg", "owner_policy": pol_hs1, "registration": hs_reg, "role_policy": {"m": 1, "pks": [k_hs_c["xonly"]]}},
            "lifecycle": "eternal", "network": "main", "not_before_height": 749000,
            "subject": {"key": _kp("d23-hs-s1")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [k_hs_c["sk"]],
    )
    cr_pre_hs_atx = _h32("d23-hs-cr-pre-atx")
    ch_hs["txs"][cr_pre_hs_atx] = {"confirmed_height": 749100, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cr_pre_hs)).hex(), "outputs": {}}
    add(
        "d23-fix07b-post-theft-0x0b-cred-before-hseg-inert-admit",
        ["SL-LDGR-007", "SL-CONT-009"], "credential",
        {"anchor_txid": cr_pre_hs_atx, "chain": ch_hs, "credential": cr_pre_hs},
        "ADMIT", None,
        "D23-FIX-07b (FORK #4 Option A / SPEC-02 §3.3 & SPEC-05 §4.1): Post-custody-break 0x0b(cred) with h_c < h_seg is strictly inert and cannot retroactively kill pre-theft eternal credentials.",
    )
    cr_post_hs = sl.sign_envelope(
        {
            "claims": {"degree": "PhD"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
            "issued_at": 1795219000,
            "issuer": {"name": "id/d23-hseg", "owner_policy": pol_hs2, "registration": hs_reg, "role_policy": {"m": 1, "pks": [k_hs_c["xonly"]]}},
            "lifecycle": "eternal", "network": "main", "not_before_height": 749605,
            "subject": {"key": _kp("d23-hs-s2")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [k_hs_c["sk"]],
    )
    cr_post_hs_atx = _h32("d23-hs-cr-post-atx")
    ch_hs["txs"][cr_post_hs_atx] = {"confirmed_height": 749660, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cr_post_hs)).hex(), "outputs": {}}
    add(
        "d23-fix07b-post-theft-0x0b-cred-after-hseg-active-refuse",
        ["SL-LDGR-007", "SL-CONT-009"], "credential",
        {"anchor_txid": cr_post_hs_atx, "chain": ch_hs, "credential": cr_post_hs, "require_custody_chain": False},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D23-FIX-07b / D26-FIX-05 (FORK #4 Option A / D26-FORK-8(2)): Opt-in require_custody_chain=false post-custody-break 0x0b(cred) with h_c >= h_seg remains active for post-break credentials -> CRED_ISSUER_CLOSED.",
    )
    # Post-break 0x0b(log_seal) targeting a log whose L0 seq==1 confirmed BEFORE h_seg cannot freeze even post-h_seg checkpoints (h_cp2 >= h_c) -> ADMIT!
    eco_ls_hs = bd11._build_log_ecosystem("d23-hs-log", role="notary", with_4_checkpoints=True)
    ch_ls_hs = copy.deepcopy(eco_ls_hs["chain_at_cp2"])
    k_ls_thief = _kp("d23-ls-thief")
    pol_ls_thief = {"kind": "key", "pk": k_ls_thief["comp"]}
    u_ls_prev = ch_ls_hs["names"][eco_ls_hs["iss_name"]]["updates"][-1]
    h_ls_cp1 = int(ch_ls_hs["txs"][eco_ls_hs["cp1_tx"]]["confirmed_height"])
    h_ls_seg = h_ls_cp1 + 5
    u_ls_brk = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-ls-brk"), height=h_ls_seg, prev_txid=u_ls_prev["txid"], prev_pol=eco_ls_hs["iss_pol"], sighash=[0x02])
    u_ls_self = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-ls-self"), height=h_ls_seg + 1, prev_txid=u_ls_brk["txid"], prev_pol=pol_ls_thief)
    brk_ls_doc = {
        "genesis": GENESIS_MAIN, "h_c": h_ls_seg,
        "issuer": {"name": eco_ls_hs["iss_name"], "registration": eco_ls_hs["iss_reg"]},
        "log_id": eco_ls_hs["log_id"], "name_input": {"txid": u_ls_self["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    u_ls_0b = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-ls-0b"), height=h_ls_seg + 2, prev_txid=u_ls_self["txid"], prev_pol=pol_ls_thief, opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_ls_doc).hex(), h_c=h_ls_seg).hex())
    ch_ls_hs["names"][eco_ls_hs["iss_name"]]["updates"].extend([u_ls_brk, u_ls_self, u_ls_0b])
    cp2_ls_hs_p = copy.deepcopy(eco_ls_hs["cp2_env"]["payload"])
    cp2_ls_hs_p["issuer"]["owner_policy"] = pol_ls_thief
    cp2_ls_hs_env = sl.sign_envelope(cp2_ls_hs_p, [eco_ls_hs["iss_role"]["sk"]])
    ch_ls_hs["txs"][eco_ls_hs["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_ls_hs_env)).hex()
    add(
        "d23-fix07b-post-theft-0x0b-log-seal-pre-hseg-root-inert-admit",
        ["SL-LDGR-007", "SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {"chain": ch_ls_hs, "checkpoint": cp2_ls_hs_env, "checkpoint_txid": eco_ls_hs["cp2_tx"], "genesis_seal": eco_ls_hs["gen_seal"]},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Post-custody-break checkpoint hijacking a pre-h_seg log (log_root_height < h_seg <= h_cp2) MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )

    # (7c) D23-FIX-07c + D23-A11 (R22-4 F-05): Bearer token reuse ban (closed, superseded, active cross-session) + idempotent extend!
    fx_bs = rm._base_invocation_fixture()
    bs_gp = copy.deepcopy(fx_bs["bundle"]["grants"][0]["payload"])
    bs_gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}]
    bs_ge = sl.sign_envelope(bs_gp, [fx_bs["_keys"]["alice_gr"]["sk"]])
    bs_gid = sl.object_id(bs_gp)
    bs_iss_tx = fx_bs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    bs_seal_tx = bs_gp["revocation"]["seal"]["txid"]
    fx_bs["chain"]["txs"][bs_iss_tx]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(bs_ge), "grant_id": bs_gid, "type": "seallink-issuance/1"}).hex()
    ).hex()
    bs_bun = {**fx_bs["bundle"], "grants": [bs_ge]}
    bs_ecfg = copy.deepcopy(fx_bs["executor_cfg"])
    tok_t1 = _h32("d23-tok-t1")
    tok_t2 = _h32("d23-tok-t2")

    def _mk_so(op: str, sid: str | None, nonce_lbl: str, *, ttl: int = 300) -> dict[str, Any]:
        p: dict[str, Any] = {
            "executor": fx_bs["invocation"]["payload"]["executor"], "exp": now0 + ttl,
            "genesis": GENESIS_MAIN, "iat": now0, "network": "main", "nonce": _h32(nonce_lbl),
            "op": op, "proof_path": [{"grant_id": bs_gid, "issuance_txid": bs_iss_tx}],
            "quotas": [], "slot_binding": "slot-a", "type": "seallink-session-open/1",
        }
        if op != "open":
            assert sid is not None
            p["session_id"] = sid
        return sl.sign_envelope(p, [fx_bs["_keys"]["agent_req"]["sk"]])

    so_open_1 = _mk_so("open", None, "d23-so-1")
    sid_1 = sl.object_id(so_open_1["payload"])
    add(
        "d23-fix07c-closed-bearer-token-resurrection-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-bs-j1")},
            "steps": [
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-a", "session_open": so_open_1, "want_verdict": "ADMIT"},
                {"bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "close-a", "session_open": _mk_so("close", sid_1, "d23-so-2"), "want_verdict": "ADMIT"},
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "expect_zero_writes": True, "kind": "session_open", "label": "resurrect-b", "session_open": _mk_so("open", None, "d23-so-3"), "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-07c (SPEC-06 §5.2): Reusing a closed session's bearer_token on a new session_open MUST refuse SESSION_INVALID with 0 writes.",
        module="bearer-sessions",
    )
    so_open_4 = _mk_so("open", None, "d23-so-4")
    sid_4 = sl.object_id(so_open_4["payload"])
    add(
        "d23-fix07c-superseded-bearer-token-reuse-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-bs-j2")},
            "steps": [
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-a", "session_open": so_open_4, "want_verdict": "ADMIT"},
                {"bearer_token": tok_t2, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "rotate-a", "session_open": _mk_so("extend", sid_4, "d23-so-5", ttl=400), "want_verdict": "ADMIT"},
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "expect_zero_writes": True, "kind": "session_open", "label": "reuse-superseded", "session_open": _mk_so("open", None, "d23-so-6"), "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-07c (SPEC-06 §5.2): Reusing a rotated/superseded bearer_token on another session MUST refuse SESSION_INVALID with 0 writes.",
        module="bearer-sessions",
    )
    so_open_7 = _mk_so("open", None, "d23-so-7")
    add(
        "d23-fix07c-active-cross-session-token-hijack-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-bs-j3")},
            "steps": [
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-a", "session_open": so_open_7, "want_verdict": "ADMIT"},
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "expect_zero_writes": True, "kind": "session_open", "label": "hijack-b", "session_open": _mk_so("open", None, "d23-so-8"), "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-07c (SPEC-06 §5.2): Presenting an active session's bearer_token to open a distinct session MUST refuse SESSION_INVALID with 0 writes.",
        module="bearer-sessions",
    )
    so_open_9 = _mk_so("open", None, "d23-so-9")
    sid_9 = sl.object_id(so_open_9["payload"])
    add(
        "d23-fix07c-idempotent-nonrotating-extend-same-token-admit",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-bs-j4")},
            "steps": [
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-a", "session_open": so_open_9, "want_verdict": "ADMIT"},
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "extend-same-tok", "session_open": _mk_so("extend", sid_9, "d23-so-10", ttl=400), "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_bs["chain"], "grant_env": bs_ge, "kind": "bearer_session", "label": "use-same-tok", "manifests": fx_bs["bundle"]["manifests"], "slot_binding": "slot-a", "target": "mailbox:id/alice:work", "token": tok_t1, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-07c / D23-A11 (SPEC-06 §5.2): Non-rotating idempotent op='extend' keeping the same active current token on the SAME session ADMITS cleanly.",
        module="bearer-sessions",
    )

    # (7d) D23-FIX-07d (R22-4 F-06 & D-04): All 4 forbidden migration filenames (under clean dirs!) + parameterized MIME!
    fx_m7d = rm._base_invocation_fixture()
    m7d_src_own, m7d_src_rcpt = _kp("d23-m7d-src-o"), _kp("d23-m7d-src-r")
    m7d_dst_own, m7d_dst_rcpt = _kp("d23-m7d-dst-o"), _kp("d23-m7d-dst-r")
    m7d_src_pol = {"kind": "key", "pk": m7d_src_own["comp"]}
    m7d_dst_pol = {"kind": "key", "pk": m7d_dst_own["comp"]}
    m7d_src_reg = {"txid": _h32("d23-m7d-src-reg"), "vout": 0}
    m7d_dst_reg = {"txid": _h32("d23-m7d-dst-reg"), "vout": 0}
    m7d_src_pin = {"name": "id/mig-src", "owner_policy": m7d_src_pol, "registration": m7d_src_reg}
    m7d_dst_pin = {"name": "id/mig-dst", "owner_policy": m7d_dst_pol, "registration": m7d_dst_reg}
    m7d_h_pin = {"name": "id/alice", "owner_policy": fx_m7d["_alice_owner_pol"], "registration": fx_m7d["_alice_reg"]}
    man_m7d_src = {"network": "main", "owner": "id/mig-src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org/sl", "receipt_key": m7d_src_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_m7d_dst = {"network": "main", "owner": "id/mig-dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org/sl", "receipt_key": m7d_dst_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_m7d_h = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": m7d_src_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    ch_m7d = copy.deepcopy(fx_m7d["chain"])
    ch_m7d["names"]["id/mig-src"] = sv.make_name_history("id/mig-src", m7d_src_reg, m7d_src_pol, {"m": {"h": sl.content_addr(man_m7d_src), "s": 1}, "receipt_key": m7d_src_rcpt["xonly"]}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    ch_m7d["names"]["id/mig-dst"] = sv.make_name_history("id/mig-dst", m7d_dst_reg, m7d_dst_pol, {"m": {"h": sl.content_addr(man_m7d_dst), "s": 1}, "receipt_key": m7d_dst_rcpt["xonly"]}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    ch_m7d["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m7d["_alice_reg"], fx_m7d["_alice_owner_pol"], {"link": {"grant": fx_m7d["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_m7d_h), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    m7d_mans = {sl.content_addr(m): m for m in (man_m7d_src, man_m7d_dst, man_m7d_h)}
    for f_lbl, item_ov in [
        ("wallet-dat", {"media_type": "application/octet-stream", "path": "mail/backup/wallet.dat", "sha256": _h32("m7d-wd"), "size_bytes": "128"}),
        ("id-rsa", {"media_type": "text/plain", "path": "mail/backup/id_rsa", "sha256": _h32("m7d-rsa"), "size_bytes": "128"}),
        ("id-ed25519", {"media_type": "text/plain", "path": "mail/backup/id_ed25519", "sha256": _h32("m7d-ed"), "size_bytes": "128"}),
        ("id-ecdsa", {"media_type": "text/plain", "path": "mail/backup/id_ecdsa", "sha256": _h32("m7d-ec"), "size_bytes": "128"}),
        ("parameterized-mime", {"media_type": "application/x-pem-file; charset=utf-8", "path": "mail/notes.txt", "sha256": _h32("m7d-pem"), "size_bytes": "128"}),
    ]:
        mid_7d = _h32(f"d23-m7d-mid-{f_lbl}")
        inv_7d = {"holder_name": "id/alice", "items": [item_ov], "label": "work", "migration_id": mid_7d, "service_type": "mail"}
        inv_sha_7d = sl.sha256(sl.jcs_encode(inv_7d)).hex()
        mig_7d = sl.sign_envelope(
            {
                "dest_executor": m7d_dst_pin, "genesis": GENESIS_MAIN, "holder": m7d_h_pin, "inventory_sha256": inv_sha_7d,
                "issued_at": now0 - 50, "journal_commitment": _h32(f"d23-m7d-jc-{f_lbl}"), "journal_pos": 5,
                "label": "work", "migration_id": mid_7d, "network": "main", "outstanding_exposure": [],
                "service_type": "mail", "source_executor": m7d_src_pin, "type": "seallink-migration/1",
            },
            [m7d_src_rcpt["sk"]],
        )
        fence_7d = sl.sign_envelope(
            {
                "genesis": GENESIS_MAIN, "issuer": m7d_src_pin, "network": "main", "not_after": now0 + 600,
                "not_before": now0 - 100, "seq": 1, "statement_kind": "migration-fence",
                "subject": {
                    "dest_executor": m7d_dst_pin, "holder": m7d_h_pin, "inventory_sha256": inv_sha_7d,
                    "migration_id": mid_7d, "predecessor_grant_seals": [],
                    "source_journal_commitment": _h32(f"d23-m7d-jc-{f_lbl}"), "source_journal_pos": 5,
                },
                "type": "seallink-statement/1",
            },
            [m7d_src_rcpt["sk"]],
        )
        exp_7d = {"fencing_statement": fence_7d, "inventory": inv_7d, "source_journal_commitment": _h32(f"d23-m7d-jc-{f_lbl}"), "source_journal_pos": 5}
        add(
            f"d23-fix07d-migration-forbidden-{f_lbl}-refuse",
            ["SL-SERV-002"], "migration",
            {"chain": ch_m7d, "export_bundle": exp_7d, "journal": {"journal_id": _h32(f"d23-m7d-j-{f_lbl}")}, "local_executor_pin": m7d_dst_pin, "manifests": m7d_mans, "migration": mig_7d, "mode": "stage"},
            "REFUSE", "SERVICE_MIGRATION_INVALID",
            f"D23-FIX-07d (SPEC-07 §2.1): Migration export containing forbidden secret indicator ({f_lbl}) MUST refuse SERVICE_MIGRATION_INVALID.",
            module="service-migration",
        )

    # (7e) D23-FIX-07e (R22-4 D-02): SSRF locator hostname rejections (trailing dot, octal IPv4, integer IPv4)
    for loc_lbl, bad_loc in [
        ("trailing-dot", "https://cdn.example.org./artifact.bin"),
        ("octal-ipv4", "https://0177.0.0.1/artifact.bin"),
        ("integer-ipv4", "https://2130706433/artifact.bin"),
    ]:
        st_loc = sl.sign_envelope(
            {
                "body_sha256": _h32(f"d23-loc-{loc_lbl}"), "genesis": GENESIS_MAIN,
                "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]},
                "locators": [bad_loc], "network": "main",
                "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1,
                "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink.profile/bio"},
                "type": "seallink-statement/1",
            },
            [fx0["_keys"]["alice_gr"]["sk"]],
        )
        add(
            f"d23-fix07e-ssrf-locator-{loc_lbl}-refuse",
            ["SL-WIRE-018"], "raw_wire",
            {"object": st_loc},
            "REFUSE", "WIRE_STRING",
            f"D23-FIX-07e (SPEC-01 §7 Step 9b.2): Non-canonical/SSRF locator ({loc_lbl}) MUST refuse WIRE_STRING.",
        )

    # (7f) D23-FIX-07f (R22-4 F-08, F-09, F-10a, F-10b):
    # F-08: Incoming guardian 0x12 anchor tx missing block_time (and block_times[h] absent) MUST fail closed to zero_authority (refusing GUARDIAN_INACTIVE on assent)!
    of_f08 = rm._base_origin_fixture()
    tx_12_f08 = rm._h32("og1-init-0x12")
    h_12_f08 = int(of_f08["chain"]["txs"][tx_12_f08]["confirmed_height"])
    of_f08["chain"]["txs"][tx_12_f08].pop("block_time", None)
    of_f08["chain"].get("block_times", {}).pop(str(h_12_f08), None)
    # D24-FIX-21 (L-17 / F-07): Keep guardian_assents[0] FRESH at tx_12_f08's block height (1795218990)
    # so missing block_time on tx_12_f08 strictly isolates the zero_authority fail-closed rule!
    g1_rec_f08 = of_f08["origin_bundle"]["guardian_records"][0]
    of_f08["origin_bundle"]["guardian_assents"][0] = sl.sign_envelope(
        {
            "expires_at": 1795240000, "genesis": GENESIS_MAIN, "issued_at": 1795218000, "network": "main",
            "nonce": _h32("d23-f08-g1-exp"), "party_id": "g1", "party_name": "id/parent-a", "party_role": "guardian",
            "target_id": sl.object_id(g1_rec_f08["payload"]), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
        },
        [of_f08["_keys"]["g1_gr"]["sk"]],
    )
    wa_f08 = sl.sign_guardian_envelope(
        {
            "expires_at": now0 + 5000, "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": of_f08["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": now0 - 50, "network": "main", "nonce": _h32("d23-f08-wa"),
            "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
            "target_id": sl.object_id(of_f08["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_f08["_keys"]["g1_gr"]["sk"]], "slot": 1}],
    )
    add(
        "d23-fix07f-f08-missing-anchor-blocktime-zero-authority-refuse",
        ["SL-ORIG-005"], "assent",
        {
            "_preserve_blocks_integrity": True, "_preserve_missing_block_time_txids": (tx_12_f08,),
            "assent": wa_f08, "chain": of_f08["chain"], "contract": of_f08["contract"],
            "origin_bundle": of_f08["origin_bundle"], "trusted_origin_issuer_pins": of_f08["trusted_origin_issuer_pins"],
        },
        "REFUSE", "GUARDIAN_INACTIVE",
        "D23-FIX-07f (R22-4 F-08 / SPEC-04 §3.3): Missing block_time on 0x12/0x0d anchor tx MUST fail closed (slot enters zero_authority, refusing GUARDIAN_INACTIVE).",
    )

    # F-09: 0x0f retain_active + evicted mempool halt closure in journal scoped by observed_height > roster_eff_h!
    of_f09 = rm._base_origin_fixture()
    gp_f09 = of_f09["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_f09 = gp_f09["roster_seal"]["script_policy"]
    g1_op_f09 = {"txid": rm._h32("og1-init-0x12"), "vout": 0}
    g1_id_f09 = sl.object_id(of_f09["origin_bundle"]["guardian_records"][0]["payload"])
    rtx_f09_h = 749600
    eff_f09_h = rtx_f09_h + gp_f09["appointment_delay_blocks"]  # 749744
    rost_f09_p = {
        "arbiter_pk": gp_f09["arbiter_pk"], "challenger_pk": gp_f09["challenger_pk"], "disposer_pk": gp_f09["disposer_pk"],
        "effective_delay_blocks": gp_f09["appointment_delay_blocks"], "genesis": GENESIS_MAIN,
        "issuer": of_f09["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "next_roster_policy": vac_f09, "next_roster_vout": 0, "origin_id": of_f09["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": gp_f09["roster_seal"]["txid"], "vout": 0},
        "quorums": gp_f09["quorums"], "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": g1_op_f09, "guardian_id": g1_id_f09, "slot": 1},
            {"action": "new_vacant", "new_vacant_policy": vac_f09, "new_vacant_vout": 1, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    rost_f09 = sl.sign_envelope(rost_f09_p, [of_f09["_keys"]["reg_cred"]["sk"]])
    rtx_f09 = _h32("d23-f09-rtx")
    of_f09["chain"]["txs"][gp_f09["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_f09
    of_f09["chain"]["txs"][rtx_f09] = {
        "confirmed_height": rtx_f09_h, "inputs": [rm.make_policy_input(gp_f09["roster_seal"]["txid"], 0, vac_f09)],
        "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost_f09)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_f09)}, "1": {"script_pubkey_hex": _spk_hex(vac_f09)}},
    }
    of_f09["origin_bundle"]["roster_records"] = [rost_f09]
    j_f09_after = sv.FencedJournal(_h32("d23-f09-j-after"), chain_scope=("main", GENESIS_MAIN))
    j_f09_after.record_closure({"origin_id": of_f09["_origin_id"], "outpoint": g1_op_f09, "subject_kind": "guardian_slot"}, "SEAL_SPENT", observed_at=now0 - 50, observed_height=eff_f09_h + 1)
    j_f09_at = sv.FencedJournal(_h32("d23-f09-j-at"), chain_scope=("main", GENESIS_MAIN))
    j_f09_at.record_closure({"origin_id": of_f09["_origin_id"], "outpoint": g1_op_f09, "subject_kind": "guardian_slot"}, "SEAL_SPENT", observed_at=now0 - 50, observed_height=eff_f09_h)
    add(
        "d23-fix07f-f09-post-eff-h-evicted-halt-preserves-halted-state-admit",
        ["SL-ORIG-014"], "origin_status",
        {
            "chain": of_f09["chain"], "expect_slot_states": {"1": "halted"},
            "journal": {"closures": j_f09_after.closures, "journal_id": j_f09_after.journal_id},
            "origin_bundle": of_f09["origin_bundle"], "trusted_origin_issuer_pins": of_f09["trusted_origin_issuer_pins"],
        },
        "ADMIT_WARD", None,
        "D23-FIX-07f (R22-4 F-09 / SPEC-04 §3.4): Durable guardian_slot SEAL_SPENT with observed_height > roster_eff_h MUST NOT burn 0x0f retain_active (slot ends halted, not contested_burned).",
    )
    add(
        "d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit",
        ["SL-ORIG-014"], "origin_status",
        {
            "chain": of_f09["chain"], "expect_slot_states": {"1": "contested_burned"},
            "journal": {"closures": j_f09_at.closures, "journal_id": j_f09_at.journal_id},
            "origin_bundle": of_f09["origin_bundle"], "trusted_origin_issuer_pins": of_f09["trusted_origin_issuer_pins"],
        },
        "ADMIT_WARD", None,
        "D23-FIX-07f (R22-4 F-09 / SPEC-04 §3.4): Durable guardian_slot SEAL_SPENT with observed_height == roster_eff_h takes effect at Rev R snapshot, burning retain_active to contested_burned.",
    )

    # F-10a: capacity/1 presented on guardian-less autonomous origin -> ORIGIN_UNVERIFIED!
    aut_cap = bd11._build_autonomous_origin_rebind_fixture("d23-f10a-cap", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    k_f10a_new = _kp("d23-f10a-new")
    ss_f10a = aut_cap["origin_bundle"]["origin"]["payload"]["status_seal"]
    cap_env_f10a = sl.sign_envelope(
        {
            "basis_sha256": _h32("d23-f10a-basis"), "genesis": GENESIS_MAIN, "issued_at": 1795219000,
            "issuer": aut_cap["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
            "next_status_policy": ss_f10a["script_policy"], "next_status_vout": 0,
            "origin_id": aut_cap["_oid"],
            "status_prev_outpoint": {"txid": ss_f10a["txid"], "vout": ss_f10a["vout"]},
            "subject_new_owner_policy": {"kind": "key", "pk": k_f10a_new["comp"]},
            "type": "seallink-capacity/1",
        },
        [bd11._kp("d23-f10a-cap-reg-cred")["sk"]],
    )
    cap_f10a_tx = _h32("d23-f10a-cap-tx")
    aut_cap["chain"]["txs"][ss_f10a["txid"]]["outputs"]["0"]["spent_by_txid"] = cap_f10a_tx
    aut_cap["chain"]["txs"][cap_f10a_tx] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(ss_f10a["txid"], 0, ss_f10a["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env_f10a)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(ss_f10a["script_policy"]), "value_sat": 10000}},
    }
    ob_f10a = {**aut_cap["origin_bundle"], "capacity_record": cap_env_f10a}
    add(
        "d23-fix07f-f10a-capacity-on-guardianless-origin-refuse",
        ["SL-ORIG-011"], "origin_status",
        {"chain": aut_cap["chain"], "origin_bundle": ob_f10a, "trusted_origin_issuer_pins": aut_cap["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D23-FIX-07f (R22-4 F-10a / SPEC-04 §3.5): seallink-capacity/1 0x09 status spend MUST be refused (ORIGIN_STATUS_INCOMPLETE) when origin has no guardian_policy.",
    )
    # F-10b: root-cancel started_height > tip_height AND state != "pending" -> MANIFEST_MISMATCH!
    rc_ov_id = _h32("d23-rc-ov-id")
    rc_pin = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    rc_st = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN, "issuer": rc_pin, "network": "main", "not_after": now0 + 600,
            "not_before": now0 - 10, "seq": 1, "statement_kind": "root-cancel",
            "subject": {"host_id": "id/station-a", "override_id": rc_ov_id}, "type": "seallink-statement/1",
        },
        [fx0["_keys"]["alice_gr"]["sk"]],
    )
    tip0 = int(fx0["chain"]["tip_height"])
    add(
        "d23-fix07f-f10b-root-cancel-future-started-height-refuse",
        ["SL-IDEN-012"], "statement",
        {
            "chain": fx0["chain"], "local_host_id": "id/station-a",
            "pending_override": {"effective_height": tip0 + 1010, "host_id": "id/station-a", "override_id": rc_ov_id, "started_height": tip0 + 2, "state": "pending"},
            "statement": rc_st,
        },
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-07f (R22-4 F-10b / SPEC-03 §6): root-cancel with pending_override.started_height > tip_height MUST refuse MANIFEST_MISMATCH.",
    )
    add(
        "d23-fix07f-f10b-root-cancel-nonpending-state-refuse",
        ["SL-IDEN-012"], "statement",
        {
            "chain": fx0["chain"], "local_host_id": "id/station-a",
            "pending_override": {"effective_height": tip0 + 900, "host_id": "id/station-a", "override_id": rc_ov_id, "started_height": tip0 - 108, "state": "activated"},
            "statement": rc_st,
        },
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-07f (R22-4 F-10b / SPEC-03 §6): root-cancel with pending_override.state != 'pending' MUST refuse MANIFEST_MISMATCH.",
    )

    # =========================================================================
    # SECTION 8: D23-FIX-09, D23-FIX-12 (FORK #5d), D23-FIX-14 (M-5, M-8, M-15, M-21, M-23, L-3)
    # =========================================================================
    # (8a) D23-FIX-09 (FORK #5a / BLK-1): origin_status stale tip -> CHAIN_TIP_STALE!
    of_stale = rm._base_origin_fixture()
    of_stale["chain"]["now"] = int(of_stale["chain"]["tip_header_time"]) + 5000
    of_stale["chain"]["credible_utc_interval"] = [of_stale["chain"]["now"] - 10, of_stale["chain"]["now"] + 10]
    add(
        "d23-fix09-origin-status-stale-tip-refuse",
        ["SL-LDGR-008", "SL-ORIG-001"], "origin_status",
        {"chain": of_stale["chain"], "origin_bundle": of_stale["origin_bundle"], "trusted_origin_issuer_pins": of_stale["trusted_origin_issuer_pins"]},
        "REFUSE", "CHAIN_TIP_STALE",
        "D23-FIX-09 (FORK #5a / SPEC-02 §4): verify_origin_and_status MUST enforce check_chain_observation and refuse CHAIN_TIP_STALE on stale tip.",
    )

    # (8b) D23-FIX-12 (FORK #5d): Same-block u_a(link.origin, [0x01]) + inert u_b({}, [0x02]) -> clean u_c({}, [0x01]) ADMITS!
    # Plus post-activation alien link.origin refuses ORIGIN_BINDING_INVALID!
    rb_5d = bd11._build_autonomous_origin_rebind_fixture("d23-f5d-ok", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    u5d = rb_5d["chain"]["names"]["id/alice-v2"]["updates"]
    u5d.append(_name_upd("id/alice-v2", rb_5d["_b2_pol"], {"link": {"origin": rb_5d["_oid"]}}, txid=_h32("d23-5d-act"), height=749645, prev_txid=u5d[-1]["txid"], prev_pol=rb_5d["_b2_pol"]))
    u5d.append(_name_upd("id/alice-v2", rb_5d["_b2_pol"], {}, txid=_h32("d23-5d-inert"), height=749645, prev_txid=u5d[-1]["txid"], prev_pol=rb_5d["_b2_pol"], sighash=[0x02]))
    u5d.append(_name_upd("id/alice-v2", rb_5d["_b2_pol"], {}, txid=_h32("d23-5d-ren"), height=749650, prev_txid=u5d[-1]["txid"], prev_pol=rb_5d["_b2_pol"]))
    add(
        "d23-fix12-s3-inert-non-sighash-all-same-block-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_5d["chain"], "expect_active_name": "id/alice-v2", "origin_bundle": rb_5d["origin_bundle"], "trusted_origin_issuer_pins": rb_5d["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-12 (FORK #5d / SPEC-04 §6.1): Same-block inert non-SIGHASH_ALL update MUST NOT veto Step-3 activation; subsequent clean {} renewal preserves active B_2.",
    )
    rb_5d_alien = copy.deepcopy(rb_5d)
    u5d_a = rb_5d_alien["chain"]["names"]["id/alice-v2"]["updates"]
    u5d_a[-1] = _name_upd("id/alice-v2", rb_5d["_b2_pol"], {"link": {"origin": _h32("d23-alien-oid")}}, txid=_h32("d23-5d-alien"), height=749650, prev_txid=u5d_a[-2]["txid"], prev_pol=rb_5d["_b2_pol"])
    add(
        "d23-fix12-post-activation-alien-link-origin-refuse",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_5d_alien["chain"], "origin_bundle": rb_5d_alien["origin_bundle"], "trusted_origin_issuer_pins": rb_5d_alien["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D23-FIX-12 (FORK #5d / SPEC-04 §6.1): Post-activation owner-authored update setting a conflicting alien link.origin MUST refuse ORIGIN_BINDING_INVALID.",
    )

    # (8c) D23-FIX-14 M-5: Consistency proof first/second size binding mismatches! (lh_cp2 -> prev_sz=1, cp4 -> new_sz=3)
    log_m5 = bd22._mk_4cp_log("d23-m5-cons", "notary", None)
    j_m5 = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": log_m5["lh_cp2"]}], "journal_id": _h32("d23-m5-j")}
    bad_first_cons = {**log_m5["cons_2_to_4"], "first": 2}
    bad_second_cons = {**log_m5["cons_2_to_4"], "second": 4}
    add(
        "d23-fix14-m5-consistency-first-size-mismatch-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": log_m5["chain"], "checkpoint": log_m5["cps"][3], "checkpoint_txid": log_m5["cp_txs"][3], "head_consistency_proof": bad_first_cons, "head_inclusion_proof": log_m5["inc_2_in_4"], "journal": copy.deepcopy(j_m5)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-14 (M-5 / SPEC-05 §6): head_consistency_proof.first != journal head max_seq MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d23-fix14-m5-consistency-second-size-mismatch-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": log_m5["chain"], "checkpoint": log_m5["cps"][3], "checkpoint_txid": log_m5["cp_txs"][3], "head_consistency_proof": bad_second_cons, "head_inclusion_proof": log_m5["inc_2_in_4"], "journal": copy.deepcopy(j_m5)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-14 (M-5 / SPEC-05 §6): head_consistency_proof.second != candidate checkpoint seq MUST refuse CHAIN_FRAME_INVALID.",
    )

    # (8d) D23-FIX-14 M-8: 4 structured Mode 4 illegal vout 1 vectors!
    eco_m8 = bd11._build_log_ecosystem("d23-m8-v1", role="notary", with_4_checkpoints=False)
    k_m8_wrong = _kp("d23-m8-wrong")
    wrong_m8_spk = _spk_hex({"kind": "key", "pk": k_m8_wrong["comp"]})
    # (1) Non-terminal cp2 spending cp1 with wrong vout 1 scriptPubKey -> ADMIT fraud!
    ch_m8_1 = copy.deepcopy(eco_m8["chain_at_cp2"])
    ch_m8_1["txs"][eco_m8["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = wrong_m8_spk
    add(
        "d23-fix14-m8-mode4-nonterminal-wrong-vout1-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m8_1,
            "fraud": {
                "cp_next": eco_m8["cp2_env"], "cp_next_txid": eco_m8["cp2_tx"],
                "cp_prev": eco_m8["cp1_env"], "cp_prev_txid": eco_m8["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m8["gen_op"], "log_id": eco_m8["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d23-m8-j1")},
        },
        "ADMIT", None,
        "D23-FIX-14 (M-8 / SPEC-05 §6): Mode 4 structured cp_next (non-terminal) with vout 1 scriptPubKey != next_log_policy convicts LOG_COMPROMISED.",
    )
    # (2) Handover terminal cp2 with vout 1 scriptPubKey != handover_next_policy -> ADMIT fraud!
    k_m8_ho = _kp("d23-m8-ho")
    ho_m8_pol = {"kind": "key", "pk": k_m8_ho["comp"]}
    cp2_ho_p = copy.deepcopy(eco_m8["cp2_env"]["payload"])
    cp2_ho_p.pop("next_log_policy", None); cp2_ho_p.pop("next_log_vout", None)
    cp2_ho_p["terminal"] = True; cp2_ho_p["handover_next_policy"] = ho_m8_pol; cp2_ho_p["handover_next_vout"] = 1
    cp2_ho_env = sl.sign_envelope(cp2_ho_p, [eco_m8["iss_role"]["sk"]])
    ch_m8_2 = copy.deepcopy(eco_m8["chain_at_cp2"])
    ch_m8_2["txs"][eco_m8["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_ho_env)).hex()
    ch_m8_2["txs"][eco_m8["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = wrong_m8_spk
    add(
        "d23-fix14-m8-mode4-handover-wrong-vout1-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m8_2,
            "fraud": {
                "cp_next": cp2_ho_env, "cp_next_txid": eco_m8["cp2_tx"],
                "cp_prev": eco_m8["cp1_env"], "cp_prev_txid": eco_m8["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m8["gen_op"], "log_id": eco_m8["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d23-m8-j2")},
        },
        "ADMIT", None,
        "D23-FIX-14 (M-8 / SPEC-05 §6): Mode 4 structured handover terminal cp_next with vout 1 != handover_next_policy convicts LOG_COMPROMISED.",
    )
    # (3) Permanent-EOL terminal cp2 with vout 1 != P2A -> ADMIT fraud!
    cp2_eol_p = copy.deepcopy(eco_m8["cp2_env"]["payload"])
    cp2_eol_p.pop("next_log_policy", None); cp2_eol_p.pop("next_log_vout", None)
    cp2_eol_p["terminal"] = True
    cp2_eol_env = sl.sign_envelope(cp2_eol_p, [eco_m8["iss_role"]["sk"]])
    ch_m8_3 = copy.deepcopy(eco_m8["chain_at_cp2"])
    ch_m8_3["txs"][eco_m8["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_eol_env)).hex()
    ch_m8_3["txs"][eco_m8["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = wrong_m8_spk
    add(
        "d23-fix14-m8-mode4-eol-non-p2a-vout1-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m8_3,
            "fraud": {
                "cp_next": cp2_eol_env, "cp_next_txid": eco_m8["cp2_tx"],
                "cp_prev": eco_m8["cp1_env"], "cp_prev_txid": eco_m8["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m8["gen_op"], "log_id": eco_m8["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d23-m8-j3")},
        },
        "ADMIT", None,
        "D23-FIX-14 (M-8 / SPEC-05 §6): Mode 4 structured permanent-EOL cp_next with non-P2A vout 1 convicts LOG_COMPROMISED.",
    )
    # (4) Permanent-EOL terminal cp2 with P2A vout 1 + extra vout 3 (> 3 outputs) -> ADMIT fraud!
    ch_m8_4 = copy.deepcopy(ch_m8_3)
    ch_m8_4["txs"][eco_m8["cp2_tx"]]["outputs"]["1"] = {"script_pubkey_hex": P2A_SPK_HEX, "value_sat": 240}
    ch_m8_4["txs"][eco_m8["cp2_tx"]]["outputs"]["2"] = {"script_pubkey_hex": wrong_m8_spk, "value_sat": 1000}
    ch_m8_4["txs"][eco_m8["cp2_tx"]]["outputs"]["3"] = {"script_pubkey_hex": wrong_m8_spk, "value_sat": 1000}
    add(
        "d23-fix14-m8-mode4-eol-extra-vout3-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_m8_4,
            "fraud": {
                "cp_next": cp2_eol_env, "cp_next_txid": eco_m8["cp2_tx"],
                "cp_prev": eco_m8["cp1_env"], "cp_prev_txid": eco_m8["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m8["gen_op"], "log_id": eco_m8["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d23-m8-j4")},
        },
        "ADMIT", None,
        "D23-FIX-14 (M-8 / SPEC-05 §6): Mode 4 structured permanent-EOL cp_next carrying extra vout 3 (> 3 outputs) convicts LOG_COMPROMISED.",
    )

    # (8e) D23-FIX-14 M-15: Multi-step per-use opener SEAL_SPENT durability!
    fx_m15 = copy.deepcopy(fx_bs)
    k_m15_a, k_m15_s = _kp("d23-m15-auth"), _kp("d23-m15-aseal")
    m15_stx = _h32("d23-m15-aseal-tx")
    fx_m15["chain"]["txs"][m15_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_m15_s["comp"]}), "value_sat": 10000}}}
    m15_ah, m15_ap = rm.make_salted_auth_set("id/agent-m15", [{"key": k_m15_a["xonly"], "label": "op1", "owner": "id/agent-m15", "seal": {"script_policy": {"kind": "key", "pk": k_m15_s["comp"]}, "txid": m15_stx, "vout": 0}}])
    k_m15_o = _kp("d23-m15-o")
    m15_pol = {"kind": "key", "pk": k_m15_o["comp"]}
    m15_reg = {"txid": _h32("d23-m15-reg"), "vout": 0}
    m15_man = rm.bind_sets_manifest(fx_m15["chain"], "id/agent-m15", m15_pol, m15_reg, auth_head=m15_ah)
    m15_gp = copy.deepcopy(bs_gp)
    m15_gp["recipient"] = {"mode": "name", "name": "id/agent-m15", "owner_policy": m15_pol, "registration": m15_reg}
    m15_ge = sl.sign_envelope(m15_gp, [fx_m15["_keys"]["alice_gr"]["sk"]])
    m15_gid = sl.object_id(m15_gp)
    m15_itx = fx_m15["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_m15["chain"]["txs"][m15_itx]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(m15_ge), "grant_id": m15_gid, "type": "seallink-issuance/1"}).hex()
    ).hex()
    m15_bun = {"grants": [m15_ge], "manifests": {**fx_m15["bundle"]["manifests"], sl.content_addr(m15_man): m15_man}, "recipient_auth_proof": m15_ap[0]}
    m15_sid = _h32("d23-m15-sid")
    m15_so = sl.sign_envelope(
        {
            "executor": fx_m15["invocation"]["payload"]["executor"], "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0, "network": "main", "nonce": _h32("d23-m15-n1"),
            "op": "open", "proof_path": [{"grant_id": m15_gid, "issuance_txid": m15_itx}],
            "quotas": [], "slot_binding": "slot-a", "type": "seallink-session-open/1",
        },
        [k_m15_a["sk"]],
    )
    ch_m15_spent = copy.deepcopy(fx_m15["chain"])
    m15_rev_tx = _h32("d23-m15-rev")
    ch_m15_spent["txs"][m15_stx]["outputs"]["0"]["spent_by_txid"] = m15_rev_tx
    ch_m15_spent["txs"][m15_rev_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(m15_stx, 0, {"kind": "key", "pk": k_m15_s["comp"]})], "outputs": {}}
    add(
        "d23-fix14-m15-opener-auth-seal-spent-durable-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-m15-j")},
            "steps": [
                {"bundle": m15_bun, "chain": fx_m15["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open-named", "session_open": m15_so, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": ch_m15_spent, "grant_env": m15_ge, "kind": "bearer_session", "label": "use-after-opener-revoked", "manifests": fx_m15["bundle"]["manifests"], "slot_binding": "slot-a", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": fx_m15["chain"], "grant_env": m15_ge, "kind": "bearer_session", "label": "durable-closure-persists", "manifests": fx_m15["bundle"]["manifests"], "slot_binding": "slot-a", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-14 (M-15 / SPEC-06 §5.2): Per-use opener_auth_seal SEAL_SPENT persists durably in FencedJournal so subsequent bearer uses fail closed SESSION_INVALID even if unspent snapshot is replayed.",
        module="bearer-sessions",
    )

    # (8f) D23-FIX-14 M-21: policy-apply expected_config_bytes positive & negative + wrong statement_kind!
    k_p21_d, k_p21_s = _kp("d23-p21-d"), _kp("d23-p21-s")
    p21_stx = _h32("d23-p21-stx")
    ch_p21 = copy.deepcopy(fx0["chain"])
    ch_p21["txs"][p21_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_p21_s["comp"]})}}}
    p21_dh, p21_dp = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_p21_d["xonly"], "label": "dev21", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": {"kind": "key", "pk": k_p21_s["comp"]}, "txid": p21_stx, "vout": 0}}])
    p21_man = rm.bind_sets_manifest(ch_p21, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"], device_head=p21_dh, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]})
    p21_pin = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    cfg_txt_ok = '{"rate_limit":10}'
    cfg_sha_21 = sl.sha256(cfg_txt_ok.encode("utf-8")).hex()
    st_p21_ok = sl.sign_envelope(
        {
            "body_sha256": cfg_sha_21, "genesis": GENESIS_MAIN, "issuer": p21_pin, "network": "main",
            "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "config-section",
            "subject": {"host_id": "id/station-a", "section": "org.seallink.host/policy"}, "type": "seallink-statement/1",
        },
        [fx0["_keys"]["alice_gr"]["sk"]],
    )
    cmd_p21_ok = sl.sign_envelope(
        {
            "arguments": {"config_sha256": cfg_sha_21, "statement_id": sl.object_id(st_p21_ok["payload"])},
            "command": "policy-apply", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2,
            "network": "main", "nonce": _h32("d23-p21-n1"), "owner": "id/alice",
            "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_p21_d["sk"]],
    )
    add(
        "d23-fix14-m21-policy-apply-expected-config-bytes-admit",
        ["SL-IDEN-011"], "owner_command",
        {
            "chain": ch_p21, "command": cmd_p21_ok, "device_proof": p21_dp[0], "expected_config_bytes": cfg_txt_ok,
            "expected_target_executor": "id/station-a", "is_foreign_service": False,
            "journal": {"journal_id": _h32("d23-p21-j1")}, "owner_manifest": p21_man,
            "paired_statement": st_p21_ok, "trust_root_pin": p21_pin,
        },
        "ADMIT", None,
        "D23-FIX-14 (M-21 / SPEC-03 §5): policy-apply with matching paired config-section statement and expected_config_bytes ADMITS cleanly.",
    )
    add(
        "d23-fix14-m21-policy-apply-expected-config-bytes-mismatch-refuse",
        ["SL-IDEN-011"], "owner_command",
        {
            "chain": ch_p21, "command": cmd_p21_ok, "device_proof": p21_dp[0], "expected_config_bytes": '{"rate_limit":999}',
            "expected_target_executor": "id/station-a", "is_foreign_service": False,
            "journal": {"journal_id": _h32("d23-p21-j2")}, "owner_manifest": p21_man,
            "paired_statement": st_p21_ok, "trust_root_pin": p21_pin,
        },
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-14 (M-21 / SPEC-03 §5): policy-apply with mismatched expected_config_bytes MUST refuse MANIFEST_MISMATCH.",
    )
    st_p21_wk = sl.sign_envelope(
        {
            "body_sha256": cfg_sha_21, "genesis": GENESIS_MAIN, "issuer": p21_pin, "network": "main",
            "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "profile-section",
            "subject": {"section_kind": "org.seallink.profile/bio"}, "type": "seallink-statement/1",
        },
        [fx0["_keys"]["alice_gr"]["sk"]],
    )
    cmd_p21_wk = sl.sign_envelope(
        {**cmd_p21_ok["payload"], "arguments": {"config_sha256": cfg_sha_21, "statement_id": sl.object_id(st_p21_wk["payload"])}, "nonce": _h32("d23-p21-n2")},
        [k_p21_d["sk"]],
    )
    add(
        "d23-fix14-m21-policy-apply-wrong-statement-kind-refuse",
        ["SL-IDEN-011"], "owner_command",
        {
            "chain": ch_p21, "command": cmd_p21_wk, "device_proof": p21_dp[0],
            "expected_target_executor": "id/station-a", "is_foreign_service": False,
            "journal": {"journal_id": _h32("d23-p21-j3")}, "owner_manifest": p21_man,
            "paired_statement": st_p21_wk, "trust_root_pin": p21_pin,
        },
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-14 (M-21 / SPEC-03 §5): policy-apply paired statement with statement_kind != 'config-section' MUST refuse MANIFEST_MISMATCH.",
    )

    # (8g) D23-FIX-14 M-23: 7 fail-closed vectors!
    add(
        "d23-fix14-m23-root-cancel-omitted-local-host-refuse",
        ["SL-IDEN-012"], "statement",
        {"chain": fx0["chain"], "pending_override": {"effective_height": tip0 + 900, "host_id": "id/station-a", "override_id": rc_ov_id, "started_height": tip0 - 108, "state": "pending"}, "statement": rc_st},
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D23-FIX-14 (M-23 / SPEC-03 §6): root-cancel omitting local_host_id MUST fail closed DEVICE_UNAUTHORIZED.",
    )
    add(
        "d23-fix14-m23-root-cancel-omitted-pending-override-refuse",
        ["SL-IDEN-012"], "statement",
        {"chain": fx0["chain"], "local_host_id": "id/station-a", "statement": rc_st},
        "REFUSE", "MANIFEST_MISMATCH",
        "D23-FIX-14 (M-23 / SPEC-03 §6): root-cancel omitting pending_override MUST fail closed MANIFEST_MISMATCH.",
    )
    rr_st_ok = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN, "issuer": p21_pin, "network": "main", "not_after": now0 + 600,
            "not_before": now0 - 10, "seq": 1, "statement_kind": "root-rotate",
            "subject": {"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [_kp("d23-rr-new")["xonly"]]}},
            "type": "seallink-statement/1",
        },
        [fx0["_keys"]["alice_gr"]["sk"]],
    )
    # D28P2-FORK-2 (H-S1-12): the new pin must be the confirmed link.grant, so the
    # rotation is published first and the live link.grant signs the statement.
    k_rr_new = _kp("d23-rr-new")
    ch_rr = copy.deepcopy(fx0["chain"])
    u_rr_prev = ch_rr["names"]["id/alice"]["updates"][-1]
    v_rr = json.loads(sl.parse_name_output_raw(bytes.fromhex(u_rr_prev["output_script_hex"]))["value_bytes"])
    v_rr["link"]["grant"] = k_rr_new["xonly"]
    ch_rr["names"]["id/alice"]["updates"].append(_name_upd(
        "id/alice", fx0["_alice_owner_pol"], v_rr, txid=_h32("d23-rr-rotation"), height=749500,
        prev_txid=u_rr_prev["txid"], prev_pol=fx0["_alice_owner_pol"]))
    add(
        "d23-fix14-m23-root-rotate-link-grant-admit",
        ["SL-IDEN-012"], "statement",
        {"chain": ch_rr, "local_host_id": "id/station-a", "statement": sl.sign_envelope(rr_st_ok["payload"], [k_rr_new["sk"]])},
        "ADMIT", None,
        "D23-FIX-14 (M-23 / SPEC-03 §6): root-rotate signed by link.grant matching local_host_id ADMITS cleanly.",
    )
    add(
        "d23-fix14-m23-root-rotate-host-mismatch-refuse",
        ["SL-IDEN-012"], "statement",
        {"chain": fx0["chain"], "local_host_id": "id/station-other", "statement": rr_st_ok},
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D23-FIX-14 (M-23 / SPEC-03 §6): root-rotate with subject.host_id != local_host_id MUST refuse DEVICE_UNAUTHORIZED.",
    )
    # Ward autonomous forbidden across session_open, contract_assents, and member_entry_proof
    of_w23 = rm._base_origin_fixture()
    w23_name = of_w23["origin_bundle"]["name_binding"]["name"]
    w23_reg = of_w23["origin_bundle"]["name_binding"]["registration"]
    w23_pol = of_w23["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    w23_oid = sl.object_id(of_w23["origin_bundle"]["origin"]["payload"])
    k_w23_gr = _kp("d23-w23-gr")
    ch_w23 = copy.deepcopy(of_w23["chain"])
    u_w23_p = ch_w23["names"][w23_name]["updates"][-1]
    ch_w23["names"][w23_name]["updates"].append(
        _name_upd(w23_name, w23_pol, {"link": {"grant": k_w23_gr["xonly"], "origin": w23_oid}}, txid=_h32("d23-w23-gr-u"), height=749050, prev_txid=u_w23_p["txid"], prev_pol=w23_pol)
    )
    w23_pin = {"name": w23_name, "owner_policy": w23_pol, "registration": w23_reg}
    # (M-23 #5) Ward autonomous contract_assents without guardian_approvals -> WARD_AUTONOMOUS_FORBIDDEN!
    c_w23 = copy.deepcopy(of_w23["contract"])
    c_w23_id = sl.object_id(c_w23)
    a_w23 = sl.sign_envelope(
        {
            "expires_at": now0 + 3600, "genesis": GENESIS_MAIN, "issued_at": now0 - 10,
            "network": "main", "nonce": _h32("d23-w23-an"), "party_id": "student-1",
            "party_name": w23_name, "party_role": "student_ward",
            "target_id": c_w23_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [k_w23_gr["sk"]],
    )
    add(
        "d23-fix14-m23-ward-autonomous-contract-assents-refuse",
        ["SL-ORIG-006", "SL-CONT-004"], "contract_assents",
        {"assents": [a_w23], "chain": ch_w23, "contract": c_w23, "origin_bundle": of_w23["origin_bundle"], "trusted_origin_issuer_pins": of_w23["trusted_origin_issuer_pins"]},
        "REFUSE", "WARD_AUTONOMOUS_FORBIDDEN",
        "D23-FIX-14 (M-23 / SPEC-04 §3.4): Ward attempting autonomous contract_assents without guardian_approvals MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )
    # (M-23 #6) Ward acting autonomously as operator in member_entry_proof -> WARD_AUTONOMOUS_FORBIDDEN!
    k_w23_ms = _kp("d23-w23-ms")
    w23_mstx = _h32("d23-w23-mstx")
    ch_w23_mem = copy.deepcopy(ch_w23)
    ch_w23_mem["txs"][w23_mstx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_w23_ms["comp"]})}}}
    k_org23 = _kp("d23-org23-o")
    org23_pol = {"kind": "key", "pk": k_org23["comp"]}
    org23_reg = {"txid": _h32("d23-org23-reg"), "vout": 0}
    org23_pin = {"name": "id/member-m23", "owner_policy": org23_pol, "registration": org23_reg}
    w23_mh, w23_mp = rm.make_salted_member_set(w23_name, [{"name": "id/member-m23", "owner": w23_name, "owner_policy": org23_pol, "registration": org23_reg, "roles": ["member"], "seal": {"script_policy": {"kind": "key", "pk": k_w23_ms["comp"]}, "txid": w23_mstx, "vout": 0}}])
    w23_op_man = {"network": "main", "owner": w23_name, "seq": 1, "sets": {"members": {"seq": int(w23_mh["seq"]), "sha256": sl.content_addr(w23_mh)}}, "type": "seallink-manifest/1"}
    u_w23_m = ch_w23_mem["names"][w23_name]["updates"][-1]
    ch_w23_mem["names"][w23_name]["updates"].append(
        _name_upd(w23_name, w23_pol, {"link": {"grant": k_w23_gr["xonly"], "origin": w23_oid}, "m": {"h": sl.content_addr(w23_op_man), "s": 1}}, txid=_h32("d23-w23-mem-man"), height=749060, prev_txid=u_w23_m["txid"], prev_pol=w23_pol)
    )
    add(
        "d23-fix14-m23-ward-autonomous-member-entry-refuse",
        ["SL-ORIG-006", "SL-IDEN-005"], "member_entry_proof",
        {"chain": ch_w23_mem, "member_pin": org23_pin, "member_proof": w23_mp[0], "operator_manifest": w23_op_man, "operator_name": w23_name, "origin_bundle": of_w23["origin_bundle"], "trusted_origin_issuer_pins": of_w23["trusted_origin_issuer_pins"]},
        "REFUSE", "WARD_AUTONOMOUS_FORBIDDEN",
        "D23-FIX-14 (M-23 / SPEC-04 §3.4): Ward acting autonomously as operator in member_entry_proof MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
    )
    # (M-23 #7) Ward autonomous session_open -> WARD_AUTONOMOUS_FORBIDDEN!
    ch_w23_so = copy.deepcopy(fx_bs["chain"])
    ch_w23_so["credible_utc_interval"] = [now0 - 10, now0 + 10]
    ch_w23_so["names"][w23_name] = copy.deepcopy(ch_w23["names"][w23_name])
    ch_w23_so["names"]["id/civil-registry"] = copy.deepcopy(ch_w23["names"]["id/civil-registry"])
    ch_w23_so["names"]["id/parent-a"] = copy.deepcopy(ch_w23["names"]["id/parent-a"])
    for _tk_w, _tv_w in ch_w23["txs"].items():
        ch_w23_so["txs"].setdefault(_tk_w, copy.deepcopy(_tv_w))
    w23_gp = copy.deepcopy(bs_gp)
    w23_gp["issuer"] = {**w23_pin, "role_policy": {"m": 1, "pks": [k_w23_gr["xonly"]]}}
    w23_gp["capabilities"][0]["target"] = f"mailbox:{w23_name}:work"
    w23_gp["capabilities"][0]["quotas"][0]["resource"] = f"mailbox:{w23_name}:work"
    w23_ge = sl.sign_envelope(w23_gp, [k_w23_gr["sk"]])
    w23_gid = sl.object_id(w23_gp)
    w23_itx = _h32("d23-w23-iss")
    ch_w23_so["txs"][bs_seal_tx]["outputs"]["4"] = {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": fx_bs["_keys"]["alice_seal"]["comp"]}), "spent_by_txid": w23_itx, "value_sat": 10000}
    ch_w23_so["txs"][w23_itx] = {
        "confirmed_height": 749998,
        "inputs": [rm.make_policy_input(bs_seal_tx, 4, {"kind": "key", "pk": fx_bs["_keys"]["alice_seal"]["comp"]})],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(w23_ge), "grant_id": w23_gid, "type": "seallink-issuance/1"}).hex()).hex(),
        "outputs": {},
    }
    w23_so_env = sl.sign_envelope(
        {
            "executor": fx_bs["invocation"]["payload"]["executor"], "exp": now0 + 300,
            "genesis": GENESIS_MAIN, "iat": now0, "network": "main", "nonce": _h32("d23-w23-son"),
            "op": "open", "proof_path": [{"grant_id": w23_gid, "issuance_txid": w23_itx}],
            "quotas": [], "slot_binding": "slot-w", "type": "seallink-session-open/1",
        },
        [fx_bs["_keys"]["agent_req"]["sk"]],
    )
    w23_ecfg = {
        **fx_bs["executor_cfg"],
        "mailbox_bindings": {f"mailbox:{w23_name}:work": {"name": w23_name, "owner_policy": w23_pol, "registration": w23_reg}},
    }
    w23_bun = {**fx_bs["bundle"], "grants": [w23_ge], "origin_bundle": of_w23["origin_bundle"]}
    add(
        "d23-fix14-m23-ward-autonomous-session-open-refuse",
        ["SL-ORIG-006", "SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": w23_ecfg, "journal": {"journal_id": _h32("d23-w23-soj")},
            "steps": [{"bundle": w23_bun, "chain": ch_w23_so, "kind": "session_open", "label": "ward-open", "session_open": w23_so_env, "want_refusal": "WARD_AUTONOMOUS_FORBIDDEN", "want_verdict": "REFUSE"}],
            "trusted_origin_issuer_pins": of_w23["trusted_origin_issuer_pins"],
        },
        "ADMIT", None,
        "D23-FIX-14 (M-23 / SPEC-04 §3.4 & SPEC-06 §5.2): Ward autonomous session_open MUST refuse WARD_AUTONOMOUS_FORBIDDEN.",
        module="bearer-sessions",
    )

    # (8h) D23-FIX-14 L-3: Invocation exercising ExecutorCfg.trusted_epoch_anchor + Bundle.notary_log_ctx!
    fx_l3 = rm._delegation_fx(notary_mode="required_act")
    log_l3 = bd22._mk_4cp_log("d23-l3-not", "notary", None, base_chain=fx_l3["chain"])
    not_pin_l3 = {"name": log_l3["iss_name"], "owner_policy": log_l3["iss_pol"], "registration": log_l3["iss_reg"]}
    pp_l3 = copy.deepcopy(fx_l3["bundle"]["grants"][0]["payload"])
    pp_l3["delegate"]["notaries"] = [not_pin_l3]
    pp_l3["delegate"]["groups"][0]["template"]["notary_name"] = log_l3["iss_name"]
    p_l3_env = sl.sign_envelope(pp_l3, [fx_l3["_keys"]["alice_gr"]["sk"]])
    pid_l3 = sl.object_id(pp_l3)
    p_iss_l3 = fx_l3["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c_iss_l3 = fx_l3["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_l3["chain"]["txs"][p_iss_l3]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(p_l3_env), "grant_id": pid_l3, "type": "seallink-issuance/1"}).hex()).hex()
    cp_l3 = copy.deepcopy(fx_l3["bundle"]["grants"][1]["payload"])
    cp_l3["parent"]["grant_id"] = pid_l3
    c_l3_env = sl.sign_envelope(cp_l3, [fx_l3["_del_k"]["sk"]])
    cid_l3 = sl.object_id(cp_l3)
    fx_l3["chain"]["txs"][c_iss_l3]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(c_l3_env), "grant_id": cid_l3, "type": "seallink-issuance/1"}).hex()).hex()
    bh_l3_900 = next(k for k, v in log_l3["chain"]["blocks"].items() if v == 749900)
    na_l3 = sl.sign_envelope(
        {
            "act_kind": "child-within-parent", "attested_at": 1795219400,
            "details": {"child_grant_id": cid_l3, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": pid_l3},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": log_l3["log_id"], "network": "main",
            "notary": {**not_pin_l3, "role_policy": {"m": 1, "pks": [log_l3["iss_role"]["xonly"]]}},
            "target_sha256": cid_l3, "tip_hash": bh_l3_900, "tip_height": 749900, "type": "seallink-notary/1",
        },
        [log_l3["iss_role"]["sk"]],
    )
    log_l3b = bd22._mk_4cp_log("d23-l3-not", "notary", na_l3, base_chain=fx_l3["chain"])
    na_l3_id = sl.object_id(na_l3["payload"])
    tea_l3 = {
        "checkpoint_state_id": sl.checkpoint_state_id(log_l3b["cps"][1]["payload"]),
        "checkpoint_txid": log_l3b["cp_txs"][1],
        "checkpoints_root": log_l3b["cps"][1]["payload"]["checkpoints_root"],
        "denials_root": log_l3b["cps"][1]["payload"]["denials_root"],
        "genesis_seal_outpoint": log_l3b["gen_op"],
        "issuer_name": log_l3b["iss_name"], "issuer_registration": log_l3b["iss_reg"],
        "log_id": log_l3b["log_id"], "log_root_height": log_l3b["cp_hs"][0],
        "next_log_policy": log_l3b["seal_pol"],
        "next_log_vout": 1, "root_log_id": log_l3b["log_id"], "seq": 2, "terminal": False,
    }
    inv_l3 = sl.sign_envelope(
        {**fx_l3["invocation"]["payload"], "nonce": _h32("d23-l3-invn"), "proof_path": [{"grant_id": pid_l3, "issuance_txid": p_iss_l3}, {"grant_id": cid_l3, "issuance_txid": c_iss_l3}]},
        [fx_l3["_keys"]["agent_req"]["sk"]],
    )
    bun_l3 = {
        **fx_l3["bundle"], "grants": [p_l3_env, c_l3_env], "notary_act": na_l3,
        "notary_log_ctx": {
            "batch_proof": log_l3b["batch_proof"],
            "checkpoint": log_l3b["cps"][0], "checkpoint_txid": log_l3b["cp_txs"][0],
            "checkpoints_proof": log_l3b["inc_1_in_4"],
            "head_checkpoint": log_l3b["cps"][3], "head_checkpoint_txid": log_l3b["cp_txs"][3],
            "head_consistency_proof": log_l3b["cons_2_to_4"],
            "head_inclusion_proof": log_l3b["inc_2_in_4"],
            "smt_proof": sl.smt_prove({}, f"act:{na_l3_id}|*"),
        },
    }
    ecfg_l3 = {**fx_l3["executor_cfg"], "trusted_epoch_anchor": tea_l3}
    add(
        "d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit",
        ["SL-CONT-011", "SL-CONT-012"], "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": bun_l3,
            "chain": log_l3b["chain"],
            "executed_resource_path": "/workspace/tests",
            "executor_cfg": ecfg_l3,
            "invocation": inv_l3,
            "journal": {"journal_id": _h32("d23-l3-j")},
            "raw_input_hex": "7b22636d64223a22707974657374222c2261726773223a5b222d71225d7d",
        },
        "ADMIT", None,
        "D23-FIX-14 / D24-FIX-01 / D24-FIX-02 (L-3 / RUNNERS.md §4): Invocation combining ExecutorCfg.trusted_epoch_anchor with Bundle.notary_log_ctx (historical cp1 under TEA cp2 -> head cp4) and concrete host bindings ADMITS cleanly.",
    )

    # =========================================================================
    # SECTION 9: D23-FIX-20 — Portable Boundary & Refusal-Code Parity Vectors
    # =========================================================================
    # (9a) Post-theft 0x0b(log_seal) exact boundary log_root_height == h_cp1 == h_seg -> CRED_ISSUER_CLOSED (D24-FIX-07!)
    # AND durable log_seal closure min_log_root_height boundary (< -> ADMIT, == -> CRED_ISSUER_CLOSED)!
    ch_ls_eq = copy.deepcopy(eco_ls_hs["chain_at_cp1"])
    u_ls_eq_p = ch_ls_eq["names"][eco_ls_hs["iss_name"]]["updates"][-1]
    u_ls_eq_brk = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-lseq-brk"), height=h_ls_cp1, prev_txid=u_ls_eq_p["txid"], prev_pol=eco_ls_hs["iss_pol"], sighash=[0x02])
    u_ls_eq_self = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-lseq-self"), height=h_ls_cp1, prev_txid=u_ls_eq_brk["txid"], prev_pol=pol_ls_thief)
    brk_ls_eq_doc = {
        "genesis": GENESIS_MAIN, "h_c": h_ls_cp1,
        "issuer": {"name": eco_ls_hs["iss_name"], "registration": eco_ls_hs["iss_reg"]},
        "log_id": eco_ls_hs["log_id"], "name_input": {"txid": u_ls_eq_self["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    u_ls_eq_0b = _name_upd(eco_ls_hs["iss_name"], pol_ls_thief, {"link": {"notary": eco_ls_hs["iss_role"]["xonly"]}}, txid=_h32("d23-lseq-0b"), height=h_ls_cp1 + 2, prev_txid=u_ls_eq_self["txid"], prev_pol=pol_ls_thief, opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_ls_eq_doc).hex(), h_c=h_ls_cp1).hex())
    ch_ls_eq["names"][eco_ls_hs["iss_name"]]["updates"].extend([u_ls_eq_brk, u_ls_eq_self, u_ls_eq_0b])
    cp1_ls_eq_p = copy.deepcopy(eco_ls_hs["cp1_env"]["payload"])
    cp1_ls_eq_p["issuer"]["owner_policy"] = pol_ls_thief
    cp1_ls_eq_env = sl.sign_envelope(cp1_ls_eq_p, [eco_ls_hs["iss_role"]["sk"]])
    ch_ls_eq["txs"][eco_ls_hs["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_ls_eq_env)).hex()
    add(
        "d23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse",
        ["SL-LDGR-007", "SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {"chain": ch_ls_eq, "checkpoint": cp1_ls_eq_env, "checkpoint_txid": eco_ls_hs["cp1_tx"], "genesis_seal": eco_ls_hs["gen_seal"], "require_custody_chain": False},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D23-FIX-07b / D24-FIX-07 / D26-FIX-05 (D26-FORK-8(2)): Opt-in require_custody_chain=false post-custody-break 0x0b(log_seal) freezes a log whose L0 seq==1 height (log_root_height) equals h_seg (exact == boundary).",
    )
    j_ls_cl_lt = sv.FencedJournal(_h32("d23-lscl-lt"), chain_scope=("main", GENESIS_MAIN))
    j_ls_cl_lt.record_closure({"cutoff_height": h_ls_cp1, "log_id": eco_ls_hs["log_id"], "min_log_root_height": h_ls_cp1 + 1, "name": eco_ls_hs["iss_name"], "registration": eco_ls_hs["iss_reg"], "subject_kind": "log_seal"}, "CRED_ISSUER_CLOSED", observed_at=now0, observed_height=h_ls_cp1 + 2)
    j_ls_cl_eq = sv.FencedJournal(_h32("d23-lscl-eq"), chain_scope=("main", GENESIS_MAIN))
    j_ls_cl_eq.record_closure({"cutoff_height": h_ls_cp1, "log_id": eco_ls_hs["log_id"], "min_log_root_height": h_ls_cp1, "name": eco_ls_hs["iss_name"], "registration": eco_ls_hs["iss_reg"], "subject_kind": "log_seal"}, "CRED_ISSUER_CLOSED", observed_at=now0, observed_height=h_ls_cp1 + 2)
    add(
        "d23-fix07b-durable-log-seal-min-root-height-below-admit",
        ["SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {"chain": eco_ls_hs["chain_at_cp1"], "checkpoint": eco_ls_hs["cp1_env"], "checkpoint_txid": eco_ls_hs["cp1_tx"], "genesis_seal": eco_ls_hs["gen_seal"], "journal": {"closures": j_ls_cl_lt.closures, "journal_id": j_ls_cl_lt.journal_id}},
        "ADMIT", None,
        "D23-FIX-07b (SPEC-05 §6): Durable post-break log_seal closure with min_log_root_height > log_root_height does not freeze earlier pre-theft log.",
    )
    add(
        "d23-fix07b-durable-log-seal-min-root-height-exact-refuse",
        ["SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {"chain": eco_ls_hs["chain_at_cp1"], "checkpoint": eco_ls_hs["cp1_env"], "checkpoint_txid": eco_ls_hs["cp1_tx"], "genesis_seal": eco_ls_hs["gen_seal"], "journal": {"closures": j_ls_cl_eq.closures, "journal_id": j_ls_cl_eq.journal_id}},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D23-FIX-07b (SPEC-05 §6): Durable post-break log_seal closure with min_log_root_height == log_root_height freezes log (exact == boundary).",
    )

    # (9b) root-cancel pending_override.started_height == chain.tip_height exact boundary -> ADMIT (L14872!)
    add(
        "d23-fix07f-f10b-root-cancel-started-at-tip-exact-admit",
        ["SL-IDEN-012"], "statement",
        {
            "chain": fx0["chain"], "local_host_id": "id/station-a",
            "pending_override": {"effective_height": tip0 + 1008, "host_id": "id/station-a", "override_id": rc_ov_id, "started_height": tip0, "state": "pending"},
            "statement": rc_st,
        },
        "ADMIT", None,
        "D23-FIX-07f (R22-4 F-10b / SPEC-03 §6): root-cancel with pending_override.started_height == tip_height (exact boundary) ADMITS cleanly.",
    )

    # (9c) verify_assent expires_at == issued_at with anchored contract/assent (slack_s=7200, issued_at=expires_at=ref_t+100 -> ONLY L8771 catches it!)
    ch_aeq = copy.deepcopy(cfx_pa["chain"])
    c_atx_eq = _h32("d23-aeq-catx")
    a_atx_eq = _h32("d23-aeq-aatx")
    h_aeq = int(ch_aeq["tip_height"])
    ref_t_aeq = int(ch_aeq["tip_median_time_past"])
    a_eq_p = copy.deepcopy(cfx_pa["bundle"]["contract_assents"][0]["payload"])
    a_eq_p["issued_at"] = ref_t_aeq + 100
    a_eq_p["expires_at"] = ref_t_aeq + 100
    a_eq_env = sl.sign_envelope(a_eq_p, [cfx_pa["_keys"]["alice_gr"]["sk"]])
    ch_aeq["txs"][c_atx_eq] = {"inputs": [rm.make_policy_input(_h32("d28-f23-funding"), 0, {"kind": "key", "pk": cfx_pa["_keys"]["alice_gr"]["comp"]})], "block_time": ref_t_aeq, "confirmed_height": h_aeq, "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(cfx_pa["bundle"]["contract"])).hex(), "outputs": {}}
    ch_aeq["txs"][a_atx_eq] = {"block_time": ref_t_aeq, "confirmed_height": h_aeq, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a_eq_env)).hex(), "outputs": {}}
    add(
        "d23-fix06-assent-expires-eq-issued-refuse",
        ["SL-CONT-002"], "assent",
        {"assent": a_eq_env, "assent_anchor_txid": a_atx_eq, "chain": ch_aeq, "contract": cfx_pa["bundle"]["contract"], "contract_anchor_txid": c_atx_eq},
        "REFUSE", "CONTRACT_ASSENT_INVALID",
        "D23-FIX-06 (SPEC-05 §2.2): Anchored contract assent with expires_at == issued_at (within slack_s) MUST refuse CONTRACT_ASSENT_INVALID.",
    )

    # (9c2) Positive TEA exact boundaries: multi-hop TEA seq==1 ADMIT + 1-hop TEA seq==4096 max boundary ADMIT (L9466 c0=84!) + len(anc)==1 ADMIT
    add(
        "d23-fix05-tea-multihop-seq1-valid-ancestors-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ho6["chain"], "checkpoint": ep6[5]["cp_env"], "checkpoint_txid": ep6[5]["cp_tx"], "predecessor_chain": pred6_suffix, "trusted_epoch_anchor": tea6_full_anc},
        "ADMIT", None,
        "D23-FIX-05 (FORK #2 Option A / SPEC-05 §6): Valid multi-hop TEA at seq == 1 with complete ancestor_log_ids ADMITS successor epoch.",
    )
    tea6_1hop_max = {
        "ancestor_log_ids": [ep6[0]["log_id"]],
        "checkpoint_state_id": sl.checkpoint_state_id(ep6[1]["cp_env"]["payload"]),
        "checkpoint_txid": ep6[1]["cp_tx"],
        "checkpoints_root": _h32("d23-ep1-cpr4096"),
        "denials_root": ep6[1]["cp_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ep6[1]["gen_op"],
        "handover_next_policy": ep6[1]["cp_env"]["payload"]["handover_next_policy"],
        "handover_next_vout": 1,
        "issuer_name": ho6["iss_name"], "issuer_registration": ho6["iss_reg"],
        "log_id": ep6[1]["log_id"], "log_root_height": ep6[0]["h"], "predecessor_log_id": ep6[0]["log_id"],
        "predecessor_terminal_denials_root": ep6[0]["cp_env"]["payload"]["denials_root"],
        "root_log_id": ep6[0]["log_id"], "seq": 4096, "terminal": True,
    }
    ch_ho6_max = copy.deepcopy(ho6["chain"])
    p4095_tx = _h32("d23-ep1-p4095-tx")
    h_ep1_cp = int(ch_ho6_max["txs"][ep6[1]["cp_tx"]]["confirmed_height"])
    ch_ho6_max["txs"][p4095_tx] = {"confirmed_height": h_ep1_cp - 1, "outputs": {"1": {"script_pubkey_hex": _spk_hex(ho6["seal_pol"]), "spent_by_txid": ep6[1]["cp_tx"], "value_sat": 10000}}}
    ch_ho6_max["txs"][ep6[1]["cp_tx"]]["inputs"] = [rm.make_policy_input(p4095_tx, 1, ho6["seal_pol"])]
    ep6_1_p4096 = {k: v for k, v in ep6[1]["cp_env"]["payload"].items() if k != "predecessor_terminal_denials_root"}
    ep6_1_p4096.update({"checkpoints_root": _h32("d23-ep1-cpr4096"), "prev_checkpoint_id": _h32("d23-ep1-prev4095"), "prev_log_outpoint": {"txid": p4095_tx, "vout": 1}, "seq": 4096})
    ep6_1_env4096 = sl.sign_envelope(ep6_1_p4096, [ho6["iss_role"]["sk"]])
    tea6_1hop_max["checkpoint_state_id"] = sl.checkpoint_state_id(ep6_1_p4096)
    ch_ho6_max["txs"][ep6[1]["cp_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(ep6_1_env4096)).hex()
    add(
        "d23-fix05-tea-1hop-seq4096-max-boundary-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ch_ho6_max, "checkpoint": ep6[2]["cp_env"], "checkpoint_txid": ep6[2]["cp_tx"], "is_head": False, "predecessor_chain": [{"checkpoint": ep6_1_env4096, "checkpoint_txid": ep6[1]["cp_tx"]}], "trusted_epoch_anchor": tea6_1hop_max},
        "ADMIT", None,
        "D23-FIX-05 (SPEC-05 §6): Valid terminal 1-hop TEA at exact seq == 4096 max boundary with len(ancestor_log_ids) == 1 ADMITS successor epoch.",
    )

    # (9c3) Provisional auth_challenge with rebracket_tip.now == chain.now == clock_watermark -> ADMIT (kills BOTH L4497 & L4498!)
    ch_ac_rb = copy.deepcopy(fx_se["chain"])
    ch_ac_rb["clock_watermark"] = now0
    ch_ac_rb["rebracket_tip"] = {
        "clock_watermark": now0,
        "first_sight": ch_ac_rb["tip_first_sight"],
        "hash": ch_ac_rb["tip_hash"],
        "header_time": ch_ac_rb["tip_header_time"],
        "height": ch_ac_rb["tip_height"],
        "now": now0,
    }
    ac_rb_n = _h32("d23-ac-rb-nonce")
    ac_rb_env = sl.sign_envelope(
        {
            "auth_alg": "bip340", "auth_pubkey": k_se_a["xonly"], "expires_at": now0 + 60,
            "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "nonce": ac_rb_n,
            "service_id": "id/mail-host-a", "type": "seallink-auth-challenge/1",
        },
        [k_se_a["sk"]],
    )
    add(
        "d23-fix06-auth-challenge-rebracket-clock-exact-eq-admit",
        ["SL-IDEN-010"], "auth_challenge",
        {
            "chain": ch_ac_rb, "challenge": ac_rb_env,
            "journal": {"auth_nonces": {ac_rb_n: {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": "id/mail-host-a", "used": False}}, "journal_id": _h32("d23-ac-rb-j")},
            "service_id": "id/mail-host-a",
        },
        "ADMIT", None,
        "D23-FIX-06 (SPEC-03 §5): Provisional auth-challenge with rebracket_tip.now == chain.now == clock_watermark (exact < boundaries) ADMITS cleanly.",
    )

    # (9d) Non-terminal TEA cp seq == TEA.seq (non-exact anchor txid) -> CHAIN_FRAME_INVALID (L10933!)
    add(
        "d23-fix05-tea-nonterminal-cp-seq-eq-tea-seq-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": eco_f07["chain_at_cp3"], "checkpoint": eco_f07["cp2_env"], "checkpoint_txid": eco_f07["cp2_tx"], "is_head": False, "trusted_epoch_anchor": {**tea_f07, "checkpoint_txid": _h32("d23-alt-tea-tx")}},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (SPEC-05 §6): Checkpoint with seq == non-terminal TEA.seq (not matching pinned anchor txid) MUST refuse CHAIN_FRAME_INVALID.",
    )

    # (9e) verify_log_fraud TEA boundaries & negative controls (L11490, L11523, L11549, L11582, L11731!)
    # (1) Fraud on TEA log with trailing predecessor_chain below TEA -> CHAIN_FRAME_INVALID (L11549!)
    add(
        "d23-fix05-fraud-on-tea-trailing-pred-chain-refuse",
        ["SL-CONT-012", "SL-CONT-013"], "log_fraud",
        {
            "chain": ho6["chain"],
            "fraud": {
                "cp_next_raw_hex": "deadbeef", "cp_next_txid": ep6[4]["cp_tx"],
                "cp_prev": ep6[4]["cp_env"], "cp_prev_txid": ep6[4]["cp_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ep6[4]["gen_op"], "log_id": ep6[4]["log_id"],
                "network": "main", "predecessor_chain": [{"checkpoint": ep6[3]["cp_env"], "checkpoint_txid": ep6[3]["cp_tx"]}],
                "predecessor_log_id": ep6[3]["log_id"], "role": "notary", "type": "seallink-log-fraud/1",
            },
            "trusted_epoch_anchor": tea6_full_anc,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (CAA-1 Trap #2 / SPEC-05 §6): log_fraud targeting a TEA epoch with trailing predecessor_chain below TEA MUST refuse CHAIN_FRAME_INVALID.",
    )
    # (2) Fraud with valid TEA for an unrelated log -> CHAIN_FRAME_INVALID (L11582!)
    tea_unrel_ls = {
        "checkpoint_state_id": sl.checkpoint_state_id(eco_ls_hs["cp1_env"]["payload"]),
        "checkpoint_txid": eco_ls_hs["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": eco_ls_hs["cp1_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": eco_ls_hs["gen_op"], "issuer_name": eco_ls_hs["iss_name"],
        "issuer_registration": eco_ls_hs["iss_reg"], "log_id": eco_ls_hs["log_id"],
        "log_root_height": h_ls_cp1,
        "next_log_policy": eco_ls_hs["seal_pol"], "next_log_vout": 1,
        "root_log_id": eco_ls_hs["log_id"], "seq": 1, "terminal": False,
    }
    f07_fraud_base = {
        "cp_next": cp3_f07_env, "cp_next_txid": eco_f07["cp3_tx"],
        "cp_prev": eco_f07["cp2_env"], "cp_prev_txid": eco_f07["cp2_tx"],
        "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_f07["gen_op"], "log_id": eco_f07["log_id"],
        "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
    }
    add(
        "d23-fix05-fraud-invalid-tea-refuse",
        ["SL-CONT-012", "SL-CONT-013"], "log_fraud",
        {"chain": ch_f07, "fraud": f07_fraud_base, "trusted_epoch_anchor": {**tea_f07, "log_id": _h32("d23-bad-tea-lid")}},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (SPEC-05 §6): log_fraud with invalid TrustedEpochAnchor log_id derivation MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d23-fix05-fraud-unrelated-tea-refuse",
        ["SL-CONT-012", "SL-CONT-013"], "log_fraud",
        {"chain": ch_f07, "fraud": f07_fraud_base, "trusted_epoch_anchor": {**tea_f07, "genesis_seal_outpoint": {"txid": _h32("d23-unrel-gen"), "vout": 0}, "log_id": sl.compute_log_id("main", GENESIS_MAIN, "notary", eco_f07["iss_name"], eco_f07["iss_reg"], {"txid": _h32("d23-unrel-gen"), "vout": 0}), "root_log_id": sl.compute_log_id("main", GENESIS_MAIN, "notary", eco_f07["iss_name"], eco_f07["iss_reg"], {"txid": _h32("d23-unrel-gen"), "vout": 0})}},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (SPEC-05 §6): log_fraud with valid TrustedEpochAnchor outside the fraud log's valid lineage MUST refuse CHAIN_FRAME_INVALID.",
    )
    # (3) Fraud Mode 4 handover cp_next_raw_hex with wrong target L2 log_id -> CHAIN_FRAME_INVALID (L11523!)
    add(
        "d23-fix05-fraud-mode4-handover-wrong-l2-logid-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ho6["chain"],
            "fraud": {
                "cp_next_raw_hex": "deadbeef", "cp_next_txid": ep6[1]["cp_tx"],
                "cp_prev": ep6[0]["cp_env"], "cp_prev_txid": ep6[0]["cp_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ep6[1]["gen_op"], "log_id": _h32("d23-wrong-l2-lid"),
                "network": "main", "predecessor_log_id": ep6[0]["log_id"],
                "role": "notary", "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D23-FIX-05 (SPEC-05 §6): Mode 4 raw-hex handover fraud targeting a mismatched L2 log_id MUST refuse CHAIN_FRAME_INVALID.",
    )
    # (4) Fraud with non-terminal TEA where cp_prev.seq == TEA.seq (exact == boundary) -> ADMIT fraud (L11731!)
    add(
        "d23-fix05-fraud-tea-nonterminal-cp-prev-eq-tea-seq-admit",
        ["SL-CONT-012", "SL-CONT-013"], "log_fraud",
        {"chain": ch_f07, "fraud": f07_fraud_base, "journal": {"journal_id": _h32("d23-f07-frj")}, "trusted_epoch_anchor": tea_f07},
        "ADMIT", None,
        "D23-FIX-05 (SPEC-05 §6): Mode 4 fraud with non-terminal TEA where cp_prev.seq == TEA.seq and cp_next has forged prev_checkpoint_id convicts LOG_COMPROMISED.",
    )

    # (9f) Predecessor chain ancestor 0x0b(log_seal) at exact h_c == ancestor checkpoint confirmed height -> CRED_ISSUER_CLOSED (L10117!)
    ch_6_eq = copy.deepcopy(ho6["chain"])
    h_ep0_cp = int(ch_6_eq["txs"][ep6[0]["cp_tx"]]["confirmed_height"])
    u_6e_p = ch_6_eq["names"][ho6["iss_name"]]["updates"][-1]
    brk_6_eq = {
        "genesis": GENESIS_MAIN, "h_c": h_ep0_cp,
        "issuer": {"name": ho6["iss_name"], "registration": ho6["iss_reg"]},
        "log_id": ep6[0]["log_id"], "name_input": {"txid": u_6e_p["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    ch_6_eq["names"][ho6["iss_name"]]["updates"].append(
        _name_upd(ho6["iss_name"], ho6["iss_pol"], {"link": {"notary": ho6["iss_role"]["xonly"]}}, txid=_h32("d23-6ep-0b-eq"), height=749999, prev_txid=u_6e_p["txid"], prev_pol=ho6["iss_pol"], opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk_6_eq).hex(), h_c=h_ep0_cp).hex())
    )
    add(
        "d23-fix05-pred-chain-ancestor-0x0b-exact-height-freeze-refuse",
        ["SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {"chain": ch_6_eq, "checkpoint": ep6[1]["cp_env"], "checkpoint_txid": ep6[1]["cp_tx"], "predecessor_chain": [{"checkpoint": ep6[0]["cp_env"], "checkpoint_txid": ep6[0]["cp_tx"]}]},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D23-FIX-05 (SPEC-05 §6): Ancestor 0x0b(log_seal) freeze with h_c == ancestor confirmed height (exact >= boundary) refuses CRED_ISSUER_CLOSED.",
    )

    # (9g) D23-FIX-07c op='extend' attempting to reuse another active session's token -> SESSION_INVALID (L17394!)
    so_x_a = _mk_so("open", None, "d23-sox-a")
    sid_xa = sl.object_id(so_x_a["payload"])
    so_x_b = _mk_so("open", None, "d23-sox-b")
    add(
        "d23-fix07c-extend-cross-session-active-token-reuse-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bs_ecfg, "journal": {"journal_id": _h32("d23-bs-jx")},
            "steps": [
                {"bearer_token": tok_t1, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-a", "session_open": so_x_a, "want_verdict": "ADMIT"},
                {"bearer_token": tok_t2, "bundle": bs_bun, "chain": fx_bs["chain"], "kind": "session_open", "label": "open-b", "session_open": so_x_b, "want_verdict": "ADMIT"},
                {"bearer_token": tok_t2, "bundle": bs_bun, "chain": fx_bs["chain"], "expect_zero_writes": True, "kind": "session_open", "label": "extend-a-steals-b", "session_open": _mk_so("extend", sid_xa, "d23-sox-c", ttl=400), "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D23-FIX-07c (SPEC-06 §5.2): op='extend' attempting to adopt another session's active bearer_token MUST refuse SESSION_INVALID with 0 writes.",
        module="bearer-sessions",
    )

    # (9h) D23-FIX-02 / D24-FIX-21 (M-15): Physically valid decoy 0x7100 NAME_FIRSTUPDATE prevout at exact h == h_13!
    ch_sc_eq = copy.deepcopy(rb_sc["chain"])
    ch_sc_eq["txs"][b1_sc_prev["txid"]]["outputs"].pop("1", None)
    tx_sc_eq_nn = _h32("d23-sceq-nn")
    tx_sc_eq_prev = _h32("d23-sceq-prev")
    nn_eq_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(_spk_hex(pol_sc_chg)), hash20=sl.hash160(b"\x09" * 20 + b"id/other-eq")).hex()
    fu_eq_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol_sc_chg)), name=b"id/other-eq", rand=b"\x09" * 20, value=b"{}").hex()
    ch_sc_eq["txs"][tx_sc_eq_nn] = {
        "confirmed_height": 749488, "version": 0x7100,
        "outputs": {"0": {"script_pubkey_hex": nn_eq_spk, "spent_by_txid": tx_sc_eq_prev, "value_sat": 1000000}},
    }
    ch_sc_eq["txs"][tx_sc_eq_prev] = {
        "confirmed_height": 749500, "version": 0x7100,
        "inputs": [{**rm.make_policy_input(tx_sc_eq_nn, 0, pol_sc_chg), "prevout_script_pubkey_hex": nn_eq_spk}],
        "outputs": {
            "0": {"script_pubkey_hex": fu_eq_spk, "value_sat": 1000000},
            "1": {"script_pubkey_hex": _spk_hex(pol_sc_chg), "value_sat": 10000, "spent_by_txid": t13_sc},
        },
    }
    ch_sc_eq["txs"][t13_sc]["inputs"] = [
        rm.make_policy_input(b1_sc_prev["txid"], 0, b1_sc_pol),
        rm.make_policy_input(tx_sc_eq_prev, 1, pol_sc_chg),
    ]
    add(
        "d23-fix02-0x13-decoy-prevout-exact-h13-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": ch_sc_eq, "expect_active_name": "id/alice-v1", "origin_bundle": rb_sc["origin_bundle"], "trusted_origin_issuer_pins": rb_sc["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-02 / D24-FIX-21 (M-15 / SPEC-04 §6.1): Unconsented 0x13 whose 0x7100 non-B_1 prevout is confirmed at exact h == h_13 is strictly inert (B_1 preserved).",
    )
    rb_off_eq = bd11._build_autonomous_origin_rebind_fixture("d23-0x13-offeq", h_offer=749500, h_13=749500, h_act=None, tip_h=749700)
    add(
        "d23-fix02-0x13-offer-exact-h13-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_off_eq["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_off_eq["origin_bundle"], "trusted_origin_issuer_pins": rb_off_eq["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D23-FIX-02 (SPEC-04 §6.1): 0x13 whose T_offer is confirmed at exact h_offer == h_13 fails h_offer < h_13 and is strictly inert (B_1 preserved).",
    )

    # (9j) D23-FIX-06 device-signed statement with spent device seal -> SEAL_SPENT (L14726!)
    ch_st_sp = copy.deepcopy(ch_p21)
    st_sp_tx = _h32("d23-st-dev-sptx")
    ch_st_sp["txs"][p21_stx]["outputs"]["0"]["spent_by_txid"] = st_sp_tx
    ch_st_sp["txs"][st_sp_tx] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(p21_stx, 0, {"kind": "key", "pk": k_p21_s["comp"]})], "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_p21_s["comp"]}), "value_sat": 9000}}}
    st_dev_sp = sl.sign_envelope(
        {
            "body_sha256": _h32("d23-dev-sp-body"), "genesis": GENESIS_MAIN, "issuer": p21_pin, "network": "main",
            "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "profile-section",
            "subject": {"section_kind": "org.seallink.profile/bio"}, "type": "seallink-statement/1",
        },
        [k_p21_d["sk"]],
    )
    add(
        "d23-fix06-statement-spent-device-seal-refuse",
        ["SL-IDEN-006", "SL-IDEN-011"], "statement",
        {"chain": ch_st_sp, "device_proof": p21_dp[0], "journal": {"journal_id": _h32("d23-st-spj")}, "owner_manifest": p21_man, "statement": st_dev_sp, "trust_root_pin": p21_pin},
        "REFUSE", "SEAL_SPENT",
        "D23-FIX-06 (SPEC-03 §3.1 & §6): Device-signed statement whose DeviceEntry seal is spent on-chain MUST refuse SEAL_SPENT.",
    )

    # (9k) D23-FIX-07f duplicate guardian registration across distinct slots on 1-of-2 link.grant -> GUARDIAN_INACTIVE (L8564!)
    of_dup = rm._base_origin_fixture()
    k_g_dup2 = _kp("d23-g-dup2")
    dup_g_pol = {"m": 1, "pks": sorted([of_dup["_keys"]["g1_gr"]["xonly"], k_g_dup2["xonly"]])}
    u_ga_prev = of_dup["chain"]["names"]["id/parent-a"]["updates"][-1]
    of_dup["chain"]["names"]["id/parent-a"]["updates"].append(
        _name_upd("id/parent-a", u_ga_prev["owner_policy"], {"link": {"grant": {"p": sv._policy_sha256(dup_g_pol)}}}, txid=_h32("d23-gdup-u"), height=749500, prev_txid=u_ga_prev["txid"], prev_pol=u_ga_prev["owner_policy"])
    )
    gp_dup = of_dup["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_dup = gp_dup["roster_seal"]["script_policy"]
    g1_op_dup = {"txid": rm._h32("og1-init-0x12"), "vout": 0}
    g1_id_dup = sl.object_id(of_dup["origin_bundle"]["guardian_records"][0]["payload"])
    # Activate slot 2 in rev 2 with the exact same guardian id/parent-a registration!
    rost_dup_p = {
        "arbiter_pk": gp_dup["arbiter_pk"], "challenger_pk": gp_dup["challenger_pk"], "disposer_pk": gp_dup["disposer_pk"],
        "effective_delay_blocks": gp_dup["appointment_delay_blocks"], "genesis": GENESIS_MAIN,
        "issuer": of_dup["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "next_roster_policy": vac_dup, "next_roster_vout": 0, "origin_id": of_dup["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": gp_dup["roster_seal"]["txid"], "vout": 0},
        "quorums": {**gp_dup["quorums"], "contract_assent": {"den": 2, "min": 2, "num": 2}},
        "revision": 2, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": g1_op_dup, "guardian_id": g1_id_dup, "slot": 1},
            {"action": "retain_active", "active_outpoint": g1_op_dup, "guardian_id": g1_id_dup, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }
    rost_dup = sl.sign_envelope(rost_dup_p, [of_dup["_keys"]["reg_cred"]["sk"]])
    rtx_dup = _h32("d23-gdup-rtx")
    of_dup["chain"]["txs"][gp_dup["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_dup
    of_dup["chain"]["txs"][rtx_dup] = {
        "confirmed_height": 749600, "inputs": [rm.make_policy_input(gp_dup["roster_seal"]["txid"], 0, vac_dup)],
        "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost_dup)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_dup)}},
    }
    of_dup["origin_bundle"]["roster_records"] = [rost_dup]
    wa_dup_p = {
        "expires_at": now0 + 5000, "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": of_dup["_origin_id"], "revision": 2, "ward_name": "id/child-leo"},
        "issued_at": now0 - 50, "network": "main", "nonce": _h32("d23-gdup-wa"),
        "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
        "target_id": sl.object_id(of_dup["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    wa_dup_env = {
        "guardian_approvals": [
            {"guardian_name": "id/parent-a", "revision": 2, "signatures": {"policy": dup_g_pol, "sigs": [{"pk": of_dup["_keys"]["g1_gr"]["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(wa_dup_p, 1, "id/parent-a"), of_dup["_keys"]["g1_gr"]["sk"])}]}, "slot": 1},
            {"guardian_name": "id/parent-a", "revision": 2, "signatures": {"policy": dup_g_pol, "sigs": [{"pk": k_g_dup2["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(wa_dup_p, 2, "id/parent-a"), k_g_dup2["sk"])}]}, "slot": 2},
        ],
        "payload": wa_dup_p,
    }
    add(
        "d23-fix07f-ward-approvals-dup-guardian-reg-across-slots-refuse",
        ["SL-ORIG-006"], "assent",
        {"assent": wa_dup_env, "chain": of_dup["chain"], "contract": of_dup["contract"], "origin_bundle": of_dup["origin_bundle"], "trusted_origin_issuer_pins": of_dup["trusted_origin_issuer_pins"]},
        "REFUSE", "GUARDIAN_INACTIVE",
        "D23-FIX-07f (SPEC-04 §3.4): Duplicate guardian registration across distinct slots (even with disjoint signers under 1-of-2 link.grant) MUST refuse GUARDIAN_INACTIVE.",
    )

