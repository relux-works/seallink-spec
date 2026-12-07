#!/usr/bin/env python3
"""PoC F-07 (H1-04): ClauseObject.machine_terms quota overwrite / where-op / window bugs,
Step 7b disabled optional-module gate bypasses, Step 9a opaque-map false refusals,
schema gaps, and Class II wire-pipeline ordering / pk-length / UTF-16 predicate checks.

Zero external network calls. Resolves REPO_ROOT dynamically.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def main() -> None:
    v_core = sv.Tier1Verifier()  # core-only (all optional modules disabled)
    v_all = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)

    sk1 = sl.deterministic_privkey("poc07-k1")
    pk1 = sl.xonly_pubkey(sk1)
    cpk1 = sl.compressed_pubkey(sk1)
    p256_sk = sl.deterministic_p256_privkey("poc07-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)

    # =========================================================================
    # 1. ClauseObject.machine_terms: duplicate-quota ceiling overwrite,
    #    disallowed `where` op `prefix` on mail/send `to`, inverted height window
    # =========================================================================
    salt = h32("poc07-clause-salt")

    # 1a. Duplicate quota [5, 100] overwrites ceiling 5 -> admits leaf max=50
    cl_dup_q = {
        "machine_terms": {
            "capabilities": [
                {
                    "action": "mail/send",
                    "quotas": [
                        {
                            "kind": "seallink/count",
                            "max": "5",
                            "resource": "mailbox:id/a:box",
                            "unit": "messages",
                            "window": "term",
                        },
                        {
                            "kind": "seallink/count",
                            "max": "100",
                            "resource": "mailbox:id/a:box",
                            "unit": "messages",
                            "window": "term",
                        },
                    ],
                    "target": "mailbox:id/a:box",
                }
            ]
        }
    }
    c_dup = {"clause_commitments": [sl.clause_commit(salt, cl_dup_q)], "machine_clause_indices": [0]}
    leaf_50 = {
        "capabilities": [
            {
                "action": "mail/send",
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "max": "50",
                        "resource": "mailbox:id/a:box",
                        "unit": "messages",
                        "window": "term",
                    }
                ],
                "target": "mailbox:id/a:box",
            }
        ],
        "not_after_height": 200,
        "not_before_height": 100,
    }
    err_dup, _ = v_core._verify_contract_disclosed_clauses(
        c_dup, {"0": {"clause": cl_dup_q, "salt_hex": salt}}, leaf_gp=leaf_50
    )
    assert err_dup is None, f"Expected duplicate quota [5,100] overwrite to admit max=50, got {err_dup}"

    # Negative control 1a: single quota ceiling max=5 properly refuses leaf max=50
    cl_single_5 = copy.deepcopy(cl_dup_q)
    cl_single_5["machine_terms"]["capabilities"][0]["quotas"] = [
        cl_dup_q["machine_terms"]["capabilities"][0]["quotas"][0]
    ]
    c_single_5 = {"clause_commitments": [sl.clause_commit(salt, cl_single_5)], "machine_clause_indices": [0]}
    err_neg_5, _ = v_core._verify_contract_disclosed_clauses(
        c_single_5, {"0": {"clause": cl_single_5, "salt_hex": salt}}, leaf_gp=leaf_50
    )
    assert err_neg_5 is not None, "Negative control: single quota max=5 must reject leaf max=50"

    # Baseline valid direct seallink-grant/1 (positive-valid negative control)
    grant_base = {
        "capabilities": [{"action": "mail/send", "target": "mailbox:id/a:box"}],
        "executor": {"key": pk1, "name": "id/exec"},
        "genesis": GEN,
        "issuer": {
            "name": "id/a",
            "owner_policy": {"kind": "key", "pk": cpk1},
            "registration": {"txid": h32("reg-g"), "vout": 0},
            "role_policy": {"m": 1, "pks": [pk1]},
        },
        "network": "main",
        "not_after_height": 110,
        "not_before_height": 100,
        "recent_block": h32("rb-g"),
        "recipient": {"key": pk1, "mode": "key"},
        "revocation": {"mode": "window_only"},
        "type": "seallink-grant/1",
    }
    ok_g_clean, res_g_clean = v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(grant_base, [sk1])))
    assert ok_g_clean, f"Baseline clean grant must pass verify_wire_bytes, got {(ok_g_clean, res_g_clean)}"

    # Negative control 1a2: direct seallink-grant/1 with duplicate quotas is refused on wire (Step 9b.5)
    grant_dup = copy.deepcopy(grant_base)
    grant_dup["capabilities"] = [
        {
            "action": "mail/send",
            "quotas": cl_dup_q["machine_terms"]["capabilities"][0]["quotas"],
            "target": "mailbox:id/a:box",
        }
    ]
    ok_g_dup, err_g_dup = v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(grant_dup, [sk1])))
    assert not ok_g_dup and err_g_dup == "WIRE_CONSTRAINT", (
        f"Negative control: direct grant duplicate quotas must be refused (Step 9b.5 WIRE_CONSTRAINT), got {(ok_g_dup, err_g_dup)}"
    )

    # 1b. Disallowed `where` op `prefix` on mail/send `to` bypasses machine_terms check
    cl_disallowed_op = {
        "machine_terms": {
            "capabilities": [
                {
                    "action": "mail/send",
                    "target": "mailbox:id/a:box",
                    "where": {"to": {"prefix": "alice"}},
                }
            ]
        }
    }
    c_op = {"clause_commitments": [sl.clause_commit(salt, cl_disallowed_op)], "machine_clause_indices": [0]}
    err_op_none, _ = v_core._verify_contract_disclosed_clauses(
        c_op, {"0": {"clause": cl_disallowed_op, "salt_hex": salt}}, leaf_gp=None
    )
    assert err_op_none is None, f"Expected disallowed where op to bypass leaf_gp=None, got {err_op_none}"

    leaf_eq = {
        "capabilities": [
            {
                "action": "mail/send",
                "target": "mailbox:id/a:box",
                "where": {"to": {"eq": "alice@example.com"}},
            }
        ],
        "not_after_height": 200,
        "not_before_height": 100,
    }
    err_op_leaf, _ = v_core._verify_contract_disclosed_clauses(
        c_op, {"0": {"clause": cl_disallowed_op, "salt_hex": salt}}, leaf_gp=leaf_eq
    )
    assert err_op_leaf is None, f"Expected disallowed where op prefix to admit narrowed leaf eq, got {err_op_leaf}"

    # Negative control 1b: direct seallink-grant/1 with where.to.prefix on mail/send is rejected at Step 9b.5
    grant_bad_op = copy.deepcopy(grant_base)
    grant_bad_op["capabilities"] = [
        {"action": "mail/send", "target": "mailbox:id/a:box", "where": {"to": {"prefix": "alice"}}}
    ]
    ok_g_op, err_g_op = v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(grant_bad_op, [sk1])))
    assert not ok_g_op and err_g_op == "WIRE_CONSTRAINT", (
        f"Negative control: direct grant disallowed where op must fail Step 9b.5 WIRE_CONSTRAINT, got {(ok_g_op, err_g_op)}"
    )

    # 1c. Inverted / empty height window not_before_height >= not_after_height in machine_terms
    for nb, na in [(200, 100), (150, 150)]:
        cl_win = {
            "machine_terms": {
                "capabilities": [{"action": "mail/send", "target": "mailbox:id/a:box"}],
                "not_after_height": na,
                "not_before_height": nb,
            }
        }
        c_win = {"clause_commitments": [sl.clause_commit(salt, cl_win)], "machine_clause_indices": [0]}
        err_win, _ = v_core._verify_contract_disclosed_clauses(
            c_win, {"0": {"clause": cl_win, "salt_hex": salt}}, leaf_gp=None
        )
        assert err_win is None, f"Expected inverted window ({nb} >= {na}) to bypass machine_terms, got {err_win}"

    # Negative control 1c: direct grant with not_before_height >= not_after_height fails Step 9b.1
    grant_inv = copy.deepcopy(grant_base)
    grant_inv["not_before_height"] = 200
    grant_inv["not_after_height"] = 100
    ok_g_inv, err_g_inv = v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(grant_inv, [sk1])))
    assert not ok_g_inv and err_g_inv == "WIRE_INTEGER", (
        f"Negative control: direct grant inverted window must fail Step 9b.1 WIRE_INTEGER, got {(ok_g_inv, err_g_inv)}"
    )

    # =========================================================================
    # 2. Step 7b disabled optional-module gate bypass on journal-entry & cert-entry
    # =========================================================================
    je_sess_state = {
        "body": {
            "expires_at": 2000,
            "grant_id": h32("g"),
            "nonce": h32("n"),
            "op": "open",
            "recorded_at": 1000,
            "request_id": h32("r"),
            "session_id": h32("s"),
            "slot_binding": "slot1",
            "token_sha256": h32("t"),
        },
        "journal_id": h32("j"),
        "kind": "session-state",
        "pos": 1,
        "prev_commitment": h32("p"),
        "type": "seallink-journal-entry/1",
    }
    je_sess_use = {
        "body": {
            "action": "mail/read",
            "debits": [],
            "grant_id": h32("g"),
            "recorded_at": 1000,
            "session_id": h32("s"),
        },
        "journal_id": h32("j"),
        "kind": "session-use",
        "pos": 1,
        "prev_commitment": h32("p"),
        "type": "seallink-journal-entry/1",
    }
    je_sess_nonce = {
        "body": {
            "expires_at": 2000,
            "invocation_id": h32("i"),
            "nonce": h32("n"),
            "scope": "session-open",
        },
        "journal_id": h32("j"),
        "kind": "nonce",
        "pos": 1,
        "prev_commitment": h32("p"),
        "type": "seallink-journal-entry/1",
    }
    je_mig_applied = {
        "body": {
            "holder_name": "id/alice",
            "inventory_sha256": h32("inv"),
            "label": "main",
            "migration_id": h32("mig"),
            "recorded_at": 1000,
            "service_type": "mail",
            "source_journal_pos": 1,
            "source_name": "id/old",
        },
        "journal_id": h32("j"),
        "kind": "migration-applied",
        "pos": 1,
        "prev_commitment": h32("p"),
        "type": "seallink-journal-entry/1",
    }
    cert_mig_acc = {
        "network": "main",
        "owner": "id/svc",
        "salt": h32("cert-salt"),
        "seq": 1,
        "statement_content_addr": h32("ca"),
        "statement_id": h32("sid"),
        "statement_kind": "migration-accept",
        "type": "seallink-cert-entry/1",
    }
    cert_mig_fence = {**cert_mig_acc, "statement_kind": "migration-fence"}

    for label, obj in [
        ("journal/session-state", je_sess_state),
        ("journal/session-use", je_sess_use),
        ("journal/nonce(session-open)", je_sess_nonce),
        ("journal/migration-applied", je_mig_applied),
        ("cert-entry/migration-accept", cert_mig_acc),
        ("cert-entry/migration-fence", cert_mig_fence),
    ]:
        ok, res = v_core.verify_wire_bytes(sl.jcs_encode(obj))
        assert ok, f"Expected core-only Step 7b bypass on {label}, got {(ok, res)}"

    # Negative controls: gated seallink-statement/1(migration-accept) refuses ACTION_UNSUPPORTED on core-only, passes on v_all
    pin_holder = {
        "name": "id/alice",
        "owner_policy": {"kind": "key", "pk": cpk1},
        "registration": {"txid": h32("r-holder"), "vout": 0},
    }
    pin_src = {
        "name": "id/old",
        "owner_policy": {"kind": "key", "pk": cpk1},
        "registration": {"txid": h32("r-src"), "vout": 0},
    }
    st_mig = sl.sign_envelope(
        {
            "genesis": GEN,
            "issuer": {
                "name": "id/svc",
                "owner_policy": {"kind": "key", "pk": cpk1},
                "registration": {"txid": h32("r-mig"), "vout": 0},
            },
            "network": "main",
            "not_after": 2000,
            "not_before": 1000,
            "seq": 1,
            "statement_kind": "migration-accept",
            "subject": {
                "holder": pin_holder,
                "inventory_sha256": h32("inv-m"),
                "migration_id": h32("m"),
                "source_executor": pin_src,
            },
            "type": "seallink-statement/1",
        },
        [sk1],
    )
    assert v_core.verify_wire_bytes(sl.jcs_encode(st_mig)) == (False, "ACTION_UNSUPPORTED")
    assert v_all.verify_wire_bytes(sl.jcs_encode(st_mig))[0] is True

    # =========================================================================
    # 3. Step 9a opaque-map false ACTION_UNSUPPORTED on ClaimObject / NameValue
    # =========================================================================
    assert v_core.verify_wire_bytes(
        b'{"key":"bio","value":{"presence":"up"}}', allow_untyped=True
    ) == (False, "ACTION_UNSUPPORTED")
    assert v_core.verify_wire_bytes(
        b'{"custom":{"presence":"up"}}', allow_untyped=True
    ) == (False, "ACTION_UNSUPPORTED")

    # Negative control: same NameValue passes when webauthn-fido2 is enabled; benign NameValue passes on core-only
    assert v_all.verify_wire_bytes(b'{"custom":{"presence":"up"}}', allow_untyped=True)[0] is True
    assert v_core.verify_wire_bytes(b'{"custom":{"note":"hello"}}', allow_untyped=True)[0] is True

    # =========================================================================
    # 4. Schema gaps: AuthChallenge/AuthUpgrade, Credential.claim_commitments,
    #    ClaimObject.value, ward Assent on seallink-guardian/1
    # =========================================================================
    # 4a. AuthChallenge & AuthUpgrade auth_alg="p256" signed by bip340 pass verify_wire_bytes
    ac_p = {
        "auth_alg": "p256",
        "auth_pubkey": p256_pk,
        "expires_at": 1100,
        "genesis": GEN,
        "issued_at": 1000,
        "network": "main",
        "nonce": h32("acn"),
        "service_id": "example.com",
        "type": "seallink-auth-challenge/1",
    }
    ac_mismatch = sl.sign_envelope(ac_p, [sk1])  # bip340 sig vs p256 auth_alg
    assert v_core.verify_wire_bytes(sl.jcs_encode(ac_mismatch))[0] is True

    au_p = {
        "account_id": "a1",
        "auth_alg": "p256",
        "auth_pubkey": p256_pk,
        "expires_at": 1100,
        "firstupdate_txid": h32("fu"),
        "genesis": GEN,
        "issued_at": 1000,
        "name": "id/alice",
        "network": "main",
        "nonce": h32("aun"),
        "service_id": "example.com",
        "type": "seallink-auth-upgrade/1",
    }
    au_mismatch = sl.sign_envelope(au_p, [sk1])
    assert v_core.verify_wire_bytes(sl.jcs_encode(au_mismatch))[0] is True

    # Negative control 4a: domain verifier verify_auth_challenge refuses the alg mismatch
    j_ac = sv.FencedJournal(h32("j-ac"), chain_scope=("main", GEN))
    j_ac.auth_nonces[ac_p["nonce"]] = {
        "purpose": "auth-challenge",
        "service_id": "example.com",
        "issued_at": 1000,
        "expires_at": 1100,
        "used": False,
    }
    ch_ac = sv.ChainView(
        {
            "network": "main",
            "genesis": GEN,
            "tip_height": 100,
            "tip_hash": h32("th"),
            "now": 1050,
            "clock_watermark": 1000,
            "blocks": {h32("th"): 100},
        }
    )
    r_ac_neg = v_core.verify_auth_challenge(ac_mismatch, ch_ac, j_ac, "example.com")
    assert r_ac_neg.verdict == "REFUSE" and r_ac_neg.refusal_code == "WIRE_SIGNATURE"

    # 4b. Credential.claim_commitments accepts {} and {"BAD KEY!": <64hex>}
    cred_p = {
        "claim_commitments": {},
        "claims": {},
        "credential_kind": "org.example/id",
        "genesis": GEN,
        "issued_at": 1000,
        "issuer": {
            "name": "id/iss",
            "owner_policy": {"kind": "key", "pk": cpk1},
            "registration": {"txid": h32("r-cred"), "vout": 0},
            "role_policy": {"m": 1, "pks": [pk1]},
        },
        "lifecycle": "eternal",
        "network": "main",
        "not_before_height": 1,
        "subject": {"key": pk1, "mode": "key"},
        "type": "seallink-credential/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(cred_p, [sk1])))[0] is True
    cred_badkey = {**cred_p, "claim_commitments": {"BAD KEY!": h32("cc")}}
    assert v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(cred_badkey, [sk1])))[0] is True

    # Negative control 4b: non-64-hex commitment digest in claim_commitments IS rejected by schema
    cred_badhash = {**cred_p, "claim_commitments": {"age": "not-a-hex-hash"}}
    assert v_core.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(cred_badhash, [sk1]))) == (
        False,
        "WIRE_MEMBER",
    )

    # 4c. ClaimObject.value schema accepts nested null, floats, negative ints, and LF strings
    for bad_val in ([[None]], [1.5], [-5], ["a\nb"]):
        assert (
            sv.validate_against_schema(
                "schemas/common.schema.json#/$defs/ClaimObject", {"key": "k", "value": bad_val}
            )
            is None
        ), f"Expected ClaimObject schema gap to accept {bad_val!r}"

    # Negative control 4c: top-level null value and invalid key pattern ARE rejected by ClaimObject schema
    assert (
        sv.validate_against_schema("schemas/common.schema.json#/$defs/ClaimObject", {"key": "k", "value": None})
        is not None
    )
    assert (
        sv.validate_against_schema(
            "schemas/common.schema.json#/$defs/ClaimObject", {"key": "BAD KEY!", "value": "ok"}
        )
        is not None
    )

    # 4d. Assent with guardian_approvals + target_type="seallink-guardian/1" passes verify_wire_bytes
    assent_guard_ward = sl.sign_guardian_envelope(
        {
            "expires_at": 2000,
            "genesis": GEN,
            "guardian_context": {
                "event_class": "contract_assent",
                "origin_id": h32("oid"),
                "revision": 1,
                "ward_name": "id/ward",
            },
            "issued_at": 1000,
            "network": "main",
            "nonce": h32("an"),
            "party_id": "g1",
            "party_name": "id/ward",
            "party_role": "guardian",
            "target_id": h32("gid"),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [{"guardian_name": "id/g1", "revision": 1, "signers": [sk1], "slot": 1}],
    )
    assert v_core.verify_wire_bytes(sl.jcs_encode(assent_guard_ward))[0] is True

    # Negative control 4d: invalid target_type in Assent fails schema
    assent_bad_tt = copy.deepcopy(assent_guard_ward)
    assent_bad_tt["payload"]["target_type"] = "seallink-unknown/1"
    assert v_core.verify_wire_bytes(sl.jcs_encode(assent_bad_tt)) == (False, "WIRE_MEMBER")

    # =========================================================================
    # 5. Class II checks: args_schema / Step 9a order, DeviceSignatureEntry.pk,
    #    UTF-16 code-unit order in in / not_in
    # =========================================================================
    # 5a. Step 8 args_schema runs BEFORE Step 9a webauthn-fido2 gate (SPEC-01:46 vs SPEC-06:129)
    inv_p = {
        "action": "mail/send",
        "arguments": {"bad_arg": 1},
        "executor": {"key": pk1, "name": "id/exec"},
        "exp": 2000,
        "genesis": GEN,
        "iat": 1000,
        "network": "main",
        "nonce": h32("inv-n"),
        "proof_path": [{"grant_id": h32("inv-g")}],
        "target": "mailbox:id/alice:inbox",
        "type": "seallink-invocation/1",
    }
    inv_fido_badargs = sl.sign_envelope(inv_p, [p256_sk], alg="fido2-es256", rp_id="example.com")
    inv_fido_goodargs = sl.sign_envelope(
        {
            **inv_p,
            "arguments": {"body_sha256": h32("b"), "size_bytes": "10", "subject": "hi", "to": "a@b.com"},
        },
        [p256_sk],
        alg="fido2-es256",
        rp_id="example.com",
    )
    assert v_core.verify_wire_bytes(sl.jcs_encode(inv_fido_badargs)) == (False, "WIRE_MEMBER")
    # Negative control 5a: valid mail/send args reach Step 9a -> ACTION_UNSUPPORTED
    assert v_core.verify_wire_bytes(sl.jcs_encode(inv_fido_goodargs)) == (False, "ACTION_UNSUPPORTED")

    # 5b. DeviceSignatureEntry.pk accepts 64-hex under p256 at Step 8, refused as WIRE_KEY at Step 9b.3
    ac_p256_good = sl.sign_envelope(ac_p, [p256_sk], alg="p256")
    ac_bad_sigpk = copy.deepcopy(ac_p256_good)
    ac_bad_sigpk["signatures"]["sigs"][0]["pk"] = pk1  # 64-hex BIP-340 pk under p256 policy
    assert (
        sv.validate_against_schema("schemas/invocation.schema.json#/$defs/AuthChallenge", ac_bad_sigpk)
        is None
    ), "DeviceSignatureEntry.pk schema should allow 64-hex under p256 (Class II)"
    assert v_core.verify_wire_bytes(sl.jcs_encode(ac_bad_sigpk)) == (False, "WIRE_KEY")
    # Negative control 5b: valid 66-hex compressed P-256 pk passes verify_wire_bytes
    assert v_core.verify_wire_bytes(sl.jcs_encode(ac_p256_good))[0] is True

    # 5c. UTF-16 code-unit order in `in` / `not_in` (U+10000 = 0xD800 0xDC00 < U+E000 = 0xE000)
    s_astral = "\U00010000"
    s_pua = "\uE000"
    assert not (s_astral < s_pua), "Codepoint / UTF-8 order has U+10000 > U+E000"
    assert sl.validate_predicate({"in": [s_astral, s_pua]}) is True
    assert sl.validate_predicate({"not_in": [s_astral, s_pua]}) is True
    # Negative control 5c: UTF-8/codepoint sorted order is rejected by validate_predicate
    assert sl.validate_predicate({"in": [s_pua, s_astral]}) is False
    assert sl.validate_predicate({"not_in": [s_pua, s_astral]}) is False

    print("PASS: poc_07_clause_quota_overwrite_and_wire_gates")


if __name__ == "__main__":
    main()
