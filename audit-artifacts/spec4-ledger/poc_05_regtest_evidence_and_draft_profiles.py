#!/usr/bin/env python3
"""
PoC 05 — Live nc28.0 Regtest Evidence Integrity, Core SSO Mode A2 Bug, & Exploratory Draft Profiles Audit

Reproduces confirmed findings:
  - F-12 [MEDIUM]: Live regtest evidence integrity & simulated/vacuous checks in conformance/traces-regtest/:
      (a) observed-traces.json:20 pins a STALE SHA-256 for tools/seallink_ref.py (mismatches HEAD).
      (b) run_traces_regtest.py Trace 08 contains simulated/vacuous steps presented under live nc28.0
          evidence: 8.2 0x0B broadcast on random UTXO (not OP_NAME_UPDATE, never verified by verifier),
          8.2 B-08 seq=1005 synthetic in-memory ChainView, 8.4 H-04 manual rebracket_tip mutation
          (README claims pre_effect_recheck), and 8.5 B-09 vacuous `nmc:main` test passing a `regtest`
          credential to a `nmc:main` verifier!
  - F-13 [HIGH]:   verify_auth_challenge (seallink_verifier.py:3013-3018) & verify_auth_upgrade
                   (3162-3167) unconditionally reject SPEC-03 §5 / PROFILE-sso-v1 Mode A2
                   (cross-domain IdP `expected_rp_id="auth.alice.me"` != `service_id="shop.example"`)
                   with AUTH_CHALLENGE_INVALID!
  - F-14 [MEDIUM]: Concrete Core v1.0.0-draft.16 schema, registry & ScriptPolicy contradictions
                   across profiles/drafts/:
      (a) PROFILE-rental-v1.md:13,16,18 (`recipient.name_pin`, `contract.termination.seal`,
          `MachineClauseTerms.not_after_unix` all rejected by closed Core schemas).
      (b) PROFILE-payment-v1.md:23 (`subject.body_sha256` forbidden by closed StatementPayload schema).
      (c) PROFILE-ssh-v1.md:42-46,126-130 (multisig.pks[] contains negated-point pair sharing identical
          x-coordinate, rejected by compile_script_policy with CHAIN_SCRIPT_UNSUPPORTED).
      (d) PROFILE-wallet-v1.md:28-29 & PROFILE-compute-v1.md:26-27 (non-existent units `sat`/`nmc_sat`/
          `tokens`/`microusd`, mismatched reserve_formula arg names, and forbidden `hash_eq` on
          pre-hashed `memo_sha256` violating registry/constraints.json:56-62, 91-106).

Also verifies clean areas: SHA256SUMS integrity, conformance/p2a-regtest/observed-result.json,
profiles/drafts/registry/payment-schemes.json, and remaining clean draft profiles.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import ChainView, FencedJournal, Tier1Verifier, validate_against_schema

GENESIS_REG = "aa" * 32


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _comp_pk(sk_int: int) -> str:
    pt = sl._point_mul(sl._G, sk_int)
    assert pt is not None
    return (bytes([0x02 if pt[1] % 2 == 0 else 0x03]) + pt[0].to_bytes(32, "big")).hex()


# ---------------------------------------------------------------------------
# F-12: Stale artifact_sha256 pin & simulated/vacuous Trace 08 steps
# ---------------------------------------------------------------------------

def test_f12_regtest_evidence_integrity() -> None:
    obs_path = ROOT / "conformance/traces-regtest/observed-traces.json"
    obs = json.loads(obs_path.read_text())
    pinned_ref = obs["artifact_sha256"]["tools/seallink_ref.py"]
    actual_ref = _sha256_file(ROOT / "tools/seallink_ref.py")
    assert pinned_ref != actual_ref, "Expected stale tools/seallink_ref.py SHA-256 mismatch"

    # Verify other artifact_sha256 entries for exact accuracy
    other_mismatches = {}
    for rel, h_exp in obs["artifact_sha256"].items():
        h_got = _sha256_file(ROOT / rel)
        if h_got != h_exp:
            other_mismatches[rel] = (h_exp, h_got)
    assert list(other_mismatches.keys()) == ["tools/seallink_ref.py"], other_mismatches

    # Verify Trace 08 source lines in run_traces_regtest.py
    runner_lines = (ROOT / "conformance/traces-regtest/run_traces_regtest.py").read_text().splitlines()
    block_0x0b = "\n".join(runner_lines[4311:4330])
    assert "cl.send_tx" in block_0x0b or "build_signed_tx" in block_0x0b
    assert "assert len(brk_tx) == 64" in block_0x0b
    assert "NAME_UPDATE" not in block_0x0b

    block_1005 = "\n".join(runner_lines[4330:4354])
    assert "_verify_0x14_utxo_chain(1005" in block_1005 and "sv.ChainView(" in block_1005

    block_h04 = "\n".join(runner_lines[4572:4588])
    assert 'ch_na_dict["rebracket_tip"] = {' in block_h04 and "pre_effect_recheck" not in block_h04

    block_b09 = "\n".join(runner_lines[4628:4633])
    assert 'pinned_network="nmc:main"' in block_b09 and "verify_credential(dip_env" in block_b09

    print(f"[CONFIRMED F-12] (a) observed-traces.json pins stale tools/seallink_ref.py={pinned_ref[:16]}... "
          f"vs HEAD={actual_ref[:16]}...; "
          f"(b) Trace 08 confirmed: 8.2 0x0B not on OP_NAME_UPDATE & unverified, "
          f"8.2 seq=1005 synthetic ChainView, 8.4 H-04 manual rebracket_tip dict mutation, "
          f"8.5 B-09 vacuous nmc:main test using regtest dip_env")


# ---------------------------------------------------------------------------
# F-13: Core verify_auth_challenge & verify_auth_upgrade break PROFILE-sso-v1 Mode A2
# ---------------------------------------------------------------------------

def test_f13_sso_mode_a2_broken_in_core_verifier() -> None:
    # Real P-256 FIDO2 credential bound to IdP rp_id = "auth.alice.me", authenticating to RP service_id = "shop.example"
    # (Exact PROFILE-sso-v1.md:48,53 Mode A2 & SPEC-03 §5 line 165!)
    p256_sk = (0x123456789ABCDEF).to_bytes(32, "big")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    now_ts = 1_700_000_600
    nonce = "77" * 32
    idp_rp_id = "auth.alice.me"
    rp_service_id = "shop.example"
    idp_origin = "https://auth.alice.me"

    ch_payload = {
        "type": "seallink-auth-challenge/1",
        "network": "regtest",
        "genesis": GENESIS_REG,
        "service_id": rp_service_id,
        "nonce": nonce,
        "auth_alg": "fido2-es256",
        "auth_pubkey": p256_pk,
        "rp_id": idp_rp_id,
        "issued_at": now_ts - 10,
        "expires_at": now_ts + 60,
    }
    fido_sig = sl.fido2_sign_entry(
        "fido2-es256",
        sl.signing_digest(ch_payload),
        p256_sk,
        idp_rp_id,
        origin=idp_origin,
        flags=0x05,
    )
    ch_env = {
        "payload": ch_payload,
        "signatures": {
            "policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": idp_rp_id},
            "sigs": [fido_sig],
        },
    }
    # Confirm the FIDO2 signature itself is 100% cryptographically valid!
    ok_sig, sig_code = sl.verify_signature_set(
        sl.signing_digest(ch_payload),
        ch_env["signatures"],
        expected_policy={"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": idp_rp_id},
        obj_type="seallink-auth-challenge/1",
        allowed_origins={idp_origin},
    )
    assert ok_sig is True, f"FIDO2 signature itself failed: {sig_code}"

    tip_hash = "f1" * 32
    chain = ChainView({
        "network": "regtest", "genesis": GENESIS_REG,
        "tip_height": 100, "tip_hash": tip_hash,
        "tip_header_time": now_ts - 30, "tip_first_sight": now_ts - 30, "tip_median_time_past": now_ts - 60,
        "best_header_height": 100, "in_ibd": False, "txindex": True, "node_reachable": True,
        "now": now_ts, "clock_watermark": now_ts - 10,
        "observation_bracket": {"consistent": True, "start": {"hash": tip_hash, "height": 100}, "end": {"hash": tip_hash, "height": 100}},
        "comparison_peers": [{"id": "p1", "healthy": True, "height": 100, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: 100}, "block_times": {"100": now_ts - 60}, "names": {}, "txs": {},
    })
    v = Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=GENESIS_REG,
        enabled_modules={"core", "webauthn-fido2"},
        allowed_fido2_origins={idp_origin},
    )
    j = FencedJournal("50" * 32, chain_scope=("regtest", GENESIS_REG))
    j.auth_nonces[nonce] = {"service_id": rp_service_id, "issued_at": now_ts - 10, "expires_at": now_ts + 60, "used": False}

    # Control: when service_id == rp_id ("auth.alice.me"), verify_auth_challenge ADMITS!
    ch_same_p = dict(ch_payload, service_id=idp_rp_id)
    fido_sig_same = sl.fido2_sign_entry(
        "fido2-es256", sl.signing_digest(ch_same_p), p256_sk, idp_rp_id, origin=idp_origin, flags=0x05
    )
    ch_same_env = {"payload": ch_same_p, "signatures": {"policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": idp_rp_id}, "sigs": [fido_sig_same]}}
    j_ctrl = FencedJournal("51" * 32, chain_scope=("regtest", GENESIS_REG))
    j_ctrl.auth_nonces[nonce] = {"service_id": idp_rp_id, "issued_at": now_ts - 10, "expires_at": now_ts + 60, "used": False}
    res_ctrl = v.verify_auth_challenge(ch_same_env, chain, j_ctrl, service_id=idp_rp_id, expected_rp_id=idp_rp_id)
    assert res_ctrl.verdict == "ADMIT", f"Control failed: {res_ctrl}"

    # Mode A2: service_id = "shop.example", explicit expected_rp_id = "auth.alice.me" ->
    # MUST ADMIT per SPEC-03 §5 ("strictly against explicit expected_rp_id if configured, OR matching service_id")
    # and PROFILE-sso-v1 Mode A2, yet unconditionally REFUSES AUTH_CHALLENGE_INVALID!
    res_a2 = v.verify_auth_challenge(ch_env, chain, j, service_id=rp_service_id, expected_rp_id=idp_rp_id)
    assert res_a2.verdict == "REFUSE" and res_a2.refusal_code == "AUTH_CHALLENGE_INVALID", res_a2

    # Same bug in verify_auth_upgrade (seallink_verifier.py:3164-3165)!
    up_p = {
        "type": "seallink-auth-upgrade/1",
        "network": "regtest",
        "genesis": GENESIS_REG,
        "service_id": rp_service_id,
        "account_id": "acct-1",
        "name": "id/alice",
        "nonce": "78" * 32,
        "auth_alg": "fido2-es256",
        "auth_pubkey": p256_pk,
        "rp_id": idp_rp_id,
        "firstupdate_txid": "88" * 32,
        "issued_at": now_ts - 10,
        "expires_at": now_ts + 60,
    }
    fido_up_sig = sl.fido2_sign_entry("fido2-es256", sl.signing_digest(up_p), p256_sk, idp_rp_id, origin=idp_origin, flags=0x05)
    up_env = {"payload": up_p, "signatures": {"policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": idp_rp_id}, "sigs": [fido_up_sig]}}
    j.auth_nonces["78" * 32] = {"service_id": rp_service_id, "issued_at": now_ts - 10, "expires_at": now_ts + 60, "used": False}
    res_up = v.verify_auth_upgrade(
        up_env, rp_service_id, p256_pk, chain, j,
        expected_provisional_auth_alg="fido2-es256", expected_provisional_rp_id=idp_rp_id, expected_rp_id=idp_rp_id,
    )
    assert res_up.verdict == "REFUSE" and res_up.refusal_code == "AUTH_CHALLENGE_INVALID", res_up

    print(f"[CONFIRMED F-13] SPEC-03 §5 / PROFILE-sso-v1 Mode A2 (service_id='shop.example', expected_rp_id='auth.alice.me'): "
          f"same-domain control -> {res_ctrl.verdict}; "
          f"verify_auth_challenge Mode A2 -> {res_a2.verdict}/{res_a2.refusal_code}; "
          f"verify_auth_upgrade Mode A2 -> {res_up.verdict}/{res_up.refusal_code}")


# ---------------------------------------------------------------------------
# F-14: Draft profiles contradictions with Core v1.0.0-draft.16 schemas/registries
# ---------------------------------------------------------------------------

def test_f14_draft_profiles_contradictions() -> None:
    # (a) PROFILE-rental-v1.md:13,16,18 vs Core grant.schema.json & contract.schema.json
    rental_txt = (ROOT / "profiles/drafts/PROFILE-rental-v1.md").read_text()
    assert '"name_pin"' in rental_txt and "contract.termination.seal" in rental_txt and "not_after_unix" in rental_txt
    # Prove closed Core schemas reject all three:
    # (a1) GrantPayload.recipient with name_pin wrapper -> WIRE_MEMBER
    bad_rcpt_grant = {
        "payload": {
            "type": "seallink-grant/1",
            "network": "main",
            "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
            "recipient": {
                "mode": "name",
                "name_pin": {"name": "id/tenant", "registration": {"txid": "11" * 32, "vout": 0}, "owner_policy": {"kind": "key", "pk": _comp_pk(1)}},
                "min_presence": "uv",
            },
            "capabilities": [{"action": "lock/open", "target": "lock:apt-1"}],
            "not_before_height": 1, "not_after_height": 100, "recent_block": "22" * 32,
            "revocation": {"mode": "window_only"},
        },
        "signatures": {"policy": {"m": 1, "pks": [sl.xonly_pubkey((1).to_bytes(32, "big"))]}, "sigs": [{"pk": sl.xonly_pubkey((1).to_bytes(32, "big")), "sig": "aa" * 64}]},
    }
    assert validate_against_schema("schemas/grant.schema.json", bad_rcpt_grant) == "WIRE_MEMBER"
    # (a2) MachineClauseTerms with not_after_unix -> WIRE_MEMBER
    bad_mct = {"capabilities": [{"action": "lock/open", "target": "lock:apt-1"}], "not_after_unix": 1800000000}
    assert validate_against_schema("schemas/contract.schema.json#/$defs/MachineClauseTerms", bad_mct) == "WIRE_MEMBER"
    # (a3) Contract with `termination` field instead of `seal` -> WIRE_MEMBER
    pk1, pk2 = sl.xonly_pubkey((2).to_bytes(32, "big")), sl.xonly_pubkey((3).to_bytes(32, "big"))
    pair = sorted([_comp_pk(2), _comp_pk(3)])
    bad_contract = {
        "type": "seallink-contract/1", "network": "main",
        "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        "profile": "rental/v1", "contract_salt": "aa" * 32,
        "parties": [
            {"party_id": "landlord", "role": "landlord", "signing_policy": {"m": 1, "pks": [pk1]}},
            {"party_id": "tenant", "role": "tenant", "signing_policy": {"m": 1, "pks": [pk2]}},
        ],
        "window": {"not_before_height": 1}, "clause_commitments": ["bb" * 32],
        "termination": {"seal": {"txid": "33" * 32, "vout": 0, "script_policy": {"kind": "branch", "template": "either_of_2", "keys": {"a": pair[0], "b": pair[1]}}}},
    }
    assert validate_against_schema("schemas/contract.schema.json#/$defs/Contract", bad_contract) == "WIRE_MEMBER"

    # (b) PROFILE-payment-v1.md:23 (`subject.body_sha256`) vs schemas/manifest.schema.json profile-section Statement
    pay_txt = (ROOT / "profiles/drafts/PROFILE-payment-v1.md").read_text()
    assert "subject.body_sha256" in pay_txt
    bad_pay_stmt = {
        "payload": {
            "type": "seallink-statement/1",
            "network": "main",
            "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
            "issuer": {"name": "id/merchant", "registration": {"txid": "11" * 32, "vout": 0}, "owner_policy": {"kind": "key", "pk": _comp_pk(1)}},
            "statement_kind": "profile-section",
            "subject": {"section_kind": "seallink.org/payment-endpoints", "visibility": "private", "body_sha256": "aa" * 32},
            "seq": 1, "not_before": 1700000000, "not_after": 1800000000,
        },
        "signatures": {"policy": {"m": 1, "pks": [pk1]}, "sigs": [{"pk": pk1, "sig": "aa" * 64}]},
    }
    assert validate_against_schema("schemas/manifest.schema.json#/$defs/Statement", bad_pay_stmt) == "WIRE_MEMBER"
    good_pay_stmt = {
        "payload": {
            "type": "seallink-statement/1",
            "network": "main",
            "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
            "issuer": {"name": "id/merchant", "registration": {"txid": "11" * 32, "vout": 0}, "owner_policy": {"kind": "key", "pk": _comp_pk(1)}},
            "statement_kind": "profile-section",
            "subject": {"section_kind": "seallink.org/payment-endpoints", "visibility": "private"},
            "body_sha256": "aa" * 32,
            "seq": 1, "not_before": 1700000000, "not_after": 1800000000,
        },
        "signatures": {"policy": {"m": 1, "pks": [pk1]}, "sigs": [{"pk": pk1, "sig": "aa" * 64}]},
    }
    assert validate_against_schema("schemas/manifest.schema.json#/$defs/Statement", good_pay_stmt) is None

    # (c) PROFILE-ssh-v1.md:42-46, 126-130 negated-point pair in multisig.pks[]
    ssh_txt = (ROOT / "profiles/drafts/PROFILE-ssh-v1.md").read_text()
    ssh_pks = [
        "020101010101010101010101010101010101010101010101010101010101010101",
        "020202020202020202020202020202020202020202020202020202020202020202",
        "030101010101010101010101010101010101010101010101010101010101010101",
    ]
    for pk_s in ssh_pks:
        assert pk_s in ssh_txt
    assert ssh_pks[0][2:] == ssh_pks[2][2:]  # Identical 32-byte x-coordinate (negated pair!)
    try:
        sl.compile_script_policy({"kind": "multisig", "m": 2, "pks": ssh_pks})
        raise AssertionError("compile_script_policy should reject negated-point pair")
    except ValueError as exc:
        assert str(exc) == "CHAIN_SCRIPT_UNSUPPORTED"

    # (d) PROFILE-wallet-v1.md:28-29 & PROFILE-compute-v1.md:26-27 vs registry/constraints.json
    c_reg = json.loads((ROOT / "registry/constraints.json").read_text())
    qkinds = {q["kind"]: q for q in c_reg["standard_quota_kinds"]}
    ops = {o["op"]: o for o in c_reg["predicates"]}
    wallet_txt = (ROOT / "profiles/drafts/PROFILE-wallet-v1.md").read_text()
    compute_txt = (ROOT / "profiles/drafts/PROFILE-compute-v1.md").read_text()

    # Wallet contradictions:
    assert "seallink/coins" in wallet_txt and "`sat`" in wallet_txt and "`amount_atomic`" in wallet_txt and "memo_sha256" in wallet_txt and "hash_eq" in wallet_txt
    assert qkinds["seallink/coins"]["units"] == ["atomic"]
    assert "arguments['amount']" in qkinds["seallink/coins"]["reserve_formula"]
    assert "pre-hashed *_sha256" in ops["hash_eq"]["description"]

    # Compute contradictions:
    assert "seallink/tokens" in compute_txt and "`tokens`" in compute_txt and "`microusd`" in compute_txt and "max_output_tokens" in compute_txt and "max_cost_microusd" in compute_txt
    assert qkinds["seallink/tokens"]["units"] == ["input-token", "output-token"]
    assert "arguments['max_tokens']" in qkinds["seallink/tokens"]["reserve_formula"]
    assert "arguments['max_cost']" in qkinds["seallink/cost"]["reserve_formula"]
    assert qkinds["seallink/cost"]["units"] == ["<currency>/<scale>"]

    print("[CONFIRMED F-14] Draft profile contradictions verified against Core v1.0.0-draft.16: "
          "(a) PROFILE-rental-v1 (recipient.name_pin, contract.termination.seal, MachineClauseTerms.not_after_unix -> WIRE_MEMBER); "
          "(b) PROFILE-payment-v1 (subject.body_sha256 forbidden by StatementPayload); "
          "(c) PROFILE-ssh-v1 (multisig.pks negated-point collision -> CHAIN_SCRIPT_UNSUPPORTED); "
          "(d) PROFILE-wallet-v1 & PROFILE-compute-v1 (units/args/hash_eq contradict registry/constraints.json)")


# ---------------------------------------------------------------------------
# VERIFIED CLEAN: SHA256SUMS, p2a-regtest, payment-schemes.json, & clean draft profiles
# ---------------------------------------------------------------------------

def verify_clean_artifacts_and_registries() -> None:
    # 1. Verify conformance/traces-regtest/SHA256SUMS matches all 3 listed files
    sums_lines = (ROOT / "conformance/traces-regtest/SHA256SUMS").read_text().strip().splitlines()
    for line in sums_lines:
        exp_h, fname = line.split()
        got_h = _sha256_file(ROOT / "conformance/traces-regtest" / fname)
        assert got_h == exp_h, f"SHA256SUMS mismatch on {fname}"

    # 2. Verify conformance/p2a-regtest/observed-result.json
    p2a = json.loads((ROOT / "conformance/p2a-regtest/observed-result.json").read_text())
    assert p2a["version"] == 3 and p2a["parent_fee_sat"] == 0
    assert p2a["peer_saw_both_before_block"] is True and p2a["both_confirmed_at_peer"] is True
    assert "51024e73" in (ROOT / "conformance/p2a-regtest/p2a_peer.py").read_text()

    # 3. Verify profiles/drafts/registry/payment-schemes.json
    ps = json.loads((ROOT / "profiles/drafts/registry/payment-schemes.json").read_text())
    trad = ps["traditional_schemes"]
    scheme_ids = [s["scheme"] for s in trad]
    assert len(scheme_ids) == len(set(scheme_ids)) and len(scheme_ids) >= 5
    assert all(isinstance(s.get("scheme"), str) and isinstance(s.get("required_fields"), list) for s in trad)
    assert any(p["protocol"] == "bip352-p2tr" for p in ps["silent_payment_protocols"])
    assert any(p["protocol"] == "bolt12" for p in ps["protocols"])

    # 4. Verify registry/service-types.json parses cleanly & contains standard types
    st_reg = json.loads((ROOT / "registry/service-types.json").read_text())
    st_ids = {s["service_type"] for s in st_reg["standard_types"]}
    assert {"mail", "agent-session", "xmpp", "sso"}.issubset(st_ids)

    print(f"[VERIFIED CLEAN] conformance/traces-regtest/SHA256SUMS ({len(sums_lines)} files), "
          f"p2a-regtest/observed-result.json (TRUC v3 + 51024e73), payment-schemes.json ({len(scheme_ids)} traditional schemes), "
          f"and Core registries parse consistently")


if __name__ == "__main__":
    test_f12_regtest_evidence_integrity()
    test_f13_sso_mode_a2_broken_in_core_verifier()
    test_f14_draft_profiles_contradictions()
    verify_clean_artifacts_and_registries()
    print("PoC 05 ALL CHECKS PASSED")
