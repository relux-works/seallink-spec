#!/usr/bin/env python3
"""PoC C2-01 (C2-01 HIGH & C2-02 HIGH, Class II — Spec-Only / Clean-Room Divergences):
  1. C2-01 (HIGH, H4.8(1)): schemas/log.schema.json:586-633 & SPEC-05 §6:220 omit
     the requirement `cp_next.payload.seq == 1` when `cp_prev` is omitted in
     Mode 4 (`invalid_checkpoint_chain`).
     - Demonstrates that Draft 2020-12 schema ACCEPTS a Mode-4 fraud proof with
       `cp_prev` omitted and `cp_next.payload.seq == 2` against an HONEST log!
     - Demonstrates that a clean-room Go/Rust verifier following SPEC-05 §6:220 +
       schemas/log.schema.json checks `cp_next.prev_log_outpoint == genesis_seal_outpoint`
       (FALSE on an honest seq==2 checkpoint!) and FALSELY CONVICTS ANY HONEST
       seq >= 2 LOG WITH PERMANENT `LOG_COMPROMISED`!
     - Negative Control (Reference Python Defense): tools/seallink_verifier.py:13034
       checks `cp_next_p["seq"] != 1` and cleanly refuses `CHAIN_FRAME_INVALID`
       with 0 closures.
  2. C2-02 (HIGH, H1.4(3)): SPEC-01 §4.1:93 omits the mandatory default
     `expected_hosts = {expected_rp_id}` on non-service_id FIDO2 entrypoints
     (verify_owner_command, verify_statement, admit_and_reserve, verify_session_open).
     - Demonstrates that sl._fido2_origin_matches_rp_id("https://evil-sub.example.com",
       "example.com", expected_hosts=None) — matching literal SPEC-01 §4.1:93 —
       RETURNS True (accepting sibling-subdomain FIDO2 replay across
       evil-sub.example.com -> example.com)!
     - Negative Control (Reference Python Defense): Tier1Verifier defaults
       expected_hosts = frozenset({expected_rp_id}) in code (lines 5317, 15585,
       16541, 18488) and refuses sibling-subdomain replay with WIRE_SIGNATURE!
"""
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _der_sig() -> str:
    return "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def cleanroom_mode4_no_seq1_guard(fraud_obj: dict) -> str:
    """Clean-room verifier literally implementing SPEC-05 §6:220 + schemas/log.schema.json:586-633.
    Because neither schema nor SPEC-05 §6:220 requires cp_next.payload.seq == 1 when cp_prev
    is omitted, the clean-room verifier enters the genesis-framing check on honest seq == 2:
    cp_next.prev_log_outpoint != genesis_seal_outpoint -> FALSELY CONVICTS LOG_COMPROMISED!"""
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_obj, require_jsonschema=True) is None
    if "cp_prev" not in fraud_obj:
        cp_next_p = fraud_obj["cp_next"]["payload"]
        # Literal SPEC-05 §6:220 genesis framing checks (missing undocumented `if seq != 1: return CHAIN_FRAME_INVALID`!):
        if (
            cp_next_p["prev_log_outpoint"] != fraud_obj["genesis_seal_outpoint"]
            or cp_next_p["checkpoints_root"] != sl.EMPTY_CHECKPOINTS_ROOT
            or cp_next_p["cumulative_entries_count"] != cp_next_p["batch_count"]
        ):
            return "LOG_COMPROMISED"
    return "CHAIN_FRAME_INVALID"


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(
        NET, GEN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "webauthn-fido2"}
    )

    # =========================================================================
    # PART 1: C2-01 (HIGH) — Mode 4 omitted cp_prev on honest seq == 2
    # =========================================================================
    tip_h = 100
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash, tip_time = _h(f"blk-{tip_h}"), block_times[str(tip_h)]

    k_own, k_rel, k_ls = _mk_key("c2-01-own"), _mk_key("c2-01-rel"), _mk_key("c2-01-ls")
    ftx, reg_tx, gen_tx, cp1_tx, cp2_tx = _h("c2-f"), _h("c2-reg"), _h("c2-gen"), _h("c2-cp1"), _h("c2-cp2")
    nv_str = sl.jcs_encode({"link": {"release": k_rel["xpk"]}}).decode()
    fu_spk = _fu_script("id/honest-log", nv_str, k_own["pol"])
    iss_pin = {
        "name": "id/honest-log",
        "owner_policy": k_own["pol"],
        "registration": {"txid": reg_tx, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_rel["xpk"]]},
    }
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id(NET, GEN, "release", "id/honest-log", {"txid": reg_tx, "vout": 0}, gen_op)

    cp1_p = {
        "batch_count": 1, "batch_root": _h("c2-b1"), "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid, "network": NET,
        "next_log_policy": k_ls["pol"], "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "release", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_rel["sk"]])
    sid1 = sl.checkpoint_state_id(cp1_p)
    cp2_p = {
        "batch_count": 1, "batch_root": _h("c2-b2"), "checkpoints_root": sl.ckpt_leaf(1, sid1).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid, "network": NET,
        "next_log_policy": k_ls["pol"], "next_log_vout": 1, "prev_checkpoint_id": sid1,
        "prev_log_outpoint": {"txid": cp1_tx, "vout": 1}, "role": "release", "seq": 2,
        "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2_env = sl.sign_envelope(cp2_p, [k_rel["sk"]])

    cd = {
        "best_header_height": tip_h, "block_times": block_times, "blocks": blocks,
        "clock_watermark": tip_time,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
        "genesis": GEN, "in_ibd": False,
        "names": {
            "id/honest-log": {
                "history_available": True, "history_truncated": False, "last_update_height": 5,
                "owner_policy": k_own["pol"], "registration": {"txid": reg_tx, "vout": 0},
                "updates": [{"block_hash": _h("blk-5"), "confirmed_height": 5, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_spk, "owner_authored": True, "owner_policy": k_own["pol"], "prev_owner_sighash_all": True, "txid": reg_tx, "value": nv_str, "vout": 0}],
                "value": nv_str,
            }
        },
        "network": NET, "node_reachable": True, "now": tip_time,
        "observation_bracket": {"consistent": True, "end": {"hash": tip_hash, "height": tip_h}, "start": {"hash": tip_hash, "height": tip_h}},
        "tip_first_sight": tip_time, "tip_hash": tip_hash, "tip_header_time": tip_time, "tip_height": tip_h,
        "txindex": True,
        "txs": {
            ftx: {"block_hash": _h("blk-1"), "block_time": block_times["1"], "confirmed_height": 1, "inputs": [], "outputs": {"0": {"script_pubkey_hex": k_own["spk"], "value_sat": 100000}}},
            gen_tx: {"block_hash": _h("blk-10"), "block_time": block_times["10"], "confirmed_height": 10, "inputs": [{"prev_txid": ftx, "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": k_ls["spk"], "spent_by_txid": cp1_tx, "value_sat": 5000}}},
            cp1_tx: {"block_hash": _h("blk-20"), "block_time": block_times["20"], "confirmed_height": 20, "inputs": [{"prev_txid": gen_tx, "prev_vout": 0, "witness": [_der_sig(), k_ls["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": k_ls["spk"], "spent_by_txid": cp2_tx, "value_sat": 5000}}},
            cp2_tx: {"block_hash": _h("blk-30"), "block_time": block_times["30"], "confirmed_height": 30, "inputs": [{"prev_txid": cp1_tx, "prev_vout": 1, "witness": [_der_sig(), k_ls["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": k_ls["spk"], "value_sat": 5000}}},
        },
    }

    # Mode 4 fraud proof omitting cp_prev against HONEST seq=2 checkpoint!
    mode4_seq2_no_prev = {
        "cp_next": cp2_env,
        "cp_next_txid": cp2_tx,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": NET,
        "role": "release",
        "type": "seallink-log-fraud/1",
    }
    # 1. Strict Draft 2020-12 schema ACCEPTS mode4_seq2_no_prev!
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", mode4_seq2_no_prev, require_jsonschema=True) is None
    # 2. Clean-room implementation following SPEC-05 §6:220 + schema FALSELY CONVICTS honest log!
    cr_verdict = cleanroom_mode4_no_seq1_guard(mode4_seq2_no_prev)
    assert cr_verdict == "LOG_COMPROMISED"
    # 3. Negative Control (Python reference defense at line 13034): refuses CHAIN_FRAME_INVALID, 0 closures!
    j = sv.FencedJournal(_h("c2-01-j"), write_token=1, chain_scope=(NET, GEN))
    py_res = v.verify_log_fraud(mode4_seq2_no_prev, sv.ChainView(cd), journal=j)
    assert py_res.verdict == "REFUSE" and py_res.refusal_code == "CHAIN_FRAME_INVALID", py_res
    assert j.lookup_closure({"log_id": lid, "role": "release", "subject_kind": "log"}) is None

    # =========================================================================
    # PART 2: C2-02 (HIGH) — SPEC-01 §4.1:93 omits default expected_hosts={rp_id}
    # =========================================================================
    # Clean-room implementation following literal SPEC-01 §4.1:93 (suffix-match when expected_hosts omitted):
    ed_seed = sl.deterministic_ed25519_seed("c2-02-fido2")
    ed_pk = sl.ed25519_pubkey(ed_seed)
    stmt_p = {
        "body_sha256": _h("c2-02-body"),
        "genesis": GEN,
        "issuer": {"name": "id/honest-log", "owner_policy": k_own["pol"], "registration": {"txid": reg_tx, "vout": 0}},
        "network": NET,
        "not_after": tip_time + 3600,
        "not_before": tip_time - 60,
        "seq": 1,
        "statement_kind": "profile-section",
        "subject": {"section_kind": "example.com/bio"},
        "type": "seallink-statement/1",
    }
    digest = sl.signing_digest(stmt_p)
    # Assertion generated on sibling subdomain https://evil-sub.example.com with rp_id="example.com"
    sig_evil_sub = sl.fido2_sign_entry("fido2-eddsa", digest, ed_seed, "example.com", origin="https://evil-sub.example.com", flags=0x05)
    sig_set = {"policy": {"alg": "fido2-eddsa", "m": 1, "pks": [ed_pk], "rp_id": "example.com"}, "sigs": [sig_evil_sub]}

    # 1. Clean-room (expected_hosts=None, per literal SPEC-01 §4.1:93): ACCEPTS sibling-subdomain replay!
    ok_cleanroom, _ = sl.verify_signature_set(
        digest, sig_set, expected_policy=sig_set["policy"], obj_type="seallink-statement/1", expected_hosts=None
    )
    assert ok_cleanroom is True, "Clean-room literal SPEC-01 §4.1:93 accepts sibling-subdomain replay"
    assert sl._fido2_origin_matches_rp_id("https://evil-sub.example.com", "example.com", expected_hosts=None) is True

    # 2. Negative Control (Python Tier1Verifier undocumented default expected_hosts={expected_rp_id}): REFUSES WIRE_SIGNATURE!
    ok_py_def, code_py_def = sl.verify_signature_set(
        digest, sig_set, expected_policy=sig_set["policy"], obj_type="seallink-statement/1", expected_hosts=frozenset({"example.com"})
    )
    assert ok_py_def is False and code_py_def == "WIRE_SIGNATURE"

    print("[PASS] poc_c2_01_mode4_genesis_framing_and_fido2_default:")
    print(f"  C2-01 (Mode 4 cp_prev omitted on honest seq=2): schema=VALID, clean-room={cr_verdict} (Python ref defense: {py_res.refusal_code})")
    print(f"  C2-02 (FIDO2 https://evil-sub.example.com):     clean-room={ok_cleanroom} (Python ref default {{rp_id}}: {code_py_def})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
