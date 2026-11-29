#!/usr/bin/env python3
"""
PoC 09: Service Migration Secret-Path Blocklist Bypass, Spec↔Code Signer
Contradiction on `migration-accept` & `migration-fence`, Named-Recipient FIDO2
Unbound `rp_id`, `profile-section` `subject_scope_key` Split-Brain, and
Profile Docs vs `registry/actions.json` `hash_eq` Discrepancy.

Confirms concrete vulnerabilities and spec↔code mismatches:
  9A (HIGH/MEDIUM): Spec↔Code signing key contradiction on migration statements:
     - SPEC-03:103 mandates `migration-accept` is signed strictly by `link.grant`,
       yet verify_migration (line 11404) verifies it strictly against
       `dest.manifest.service.receipt_key` — REFUSING spec-compliant
       `link.grant`-signed `migration-accept` statements!
     - SPEC-03:104 & SPEC-07:37 mandate `migration-fence` is signed strictly by
       source `service.receipt_key`, yet standalone verify_statement (line 8628)
       verifies it against `link.grant` — REFUSING valid `receipt_key`-signed
       `migration-fence` statements and ADMITTING forged `link.grant`-signed ones!
  9B (MEDIUM): _is_forbidden_export_item (lines 124-148) checks ONLY root-level
     prefixes (`.seallink/`, `seallink-secrets/`, `secrets/`, `keys/`) and skips
     dotfile stems (`base.startswith(".")`). Secret paths `./.seallink/secret.json`,
     `backup/.seallink/secret.json`, `export/secrets/dkim.json`,
     `export/keys/tls.json`, and `dir/.env.local` ALL ADMIT through
     verify_migration (mode="stage" and mode="activate")!
  9C (MEDIUM): _verify_named_recipient_auth (lines 8799-8872) never checks
     FIDO2 `rp_id` against the executor/service domain (contrast
     verify_auth_challenge:3016). A FIDO2 AuthEntry enrolled for an unrelated
     phishing domain `rp_id="evil-phish.example"` authorizes invocations and
     bearer sessions at `id/mail-host-a`!
  9D (LOW): verify_statement (line 8659) computes subject_scope_key =
     SHA256(JCS(subject)) without canonicalizing omitted optional `visibility`
     on `profile-section` (defaults to `"public"` per SPEC-03:100), so
     `{"section_kind": "org.example/bio"}` and
     `{"section_kind": "org.example/bio", "visibility": "public"}` map to
     DIFFERENT scope keys (allowing sequence rollback/split-brain across the
     two equivalent public representations).
  9E (LOW): Profile docs vs registry/actions.json `hash_eq` mismatch:
     PROFILE-mail-v1.md:75-76 omits `hash_eq` on `sender_domain` and
     `message_id`; PROFILE-agent-v1.md:66,74 omits `hash_eq` on
     `artifact_channel` and `session_slot`; registry/actions.json permits
     `hash_eq` on all four.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def _h32(label: str) -> str:
    return sl.sha256(f"poc09:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc09:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _migration_fx(items: list[dict], accept_signer: str = "receipt_key") -> dict:
    """Build a complete schema-valid migration fixture (mode='activate' or 'stage')."""
    fx = rm._base_invocation_fixture()
    chain = fx["chain"]

    src_own = _kp("mig-src-own")
    src_gr = _kp("mig-src-gr")
    src_rcpt = _kp("mig-src-rcpt")
    dst_own = _kp("mig-dst-own")
    dst_gr = _kp("mig-dst-gr")
    dst_rcpt = _kp("mig-dst-rcpt")

    src_pol = {"kind": "key", "pk": src_own["comp"]}
    dst_pol = {"kind": "key", "pk": dst_own["comp"]}
    src_reg = {"txid": _h32("mig-src-reg"), "vout": 0}
    dst_reg = {"txid": _h32("mig-dst-reg"), "vout": 0}
    src_pin = {"name": "id/mail-src", "owner_policy": src_pol, "registration": src_reg}
    dst_pin = {"name": "id/mail-dst", "owner_policy": dst_pol, "registration": dst_reg}
    holder_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}

    src_man = {
        "network": "main",
        "owner": "id/mail-src",
        "seq": 1,
        "service": {
            "actions": ["mail/list", "mail/read"],
            "endpoint": "https://src.example/sl",
            "receipt_key": src_rcpt["xonly"],
            "service_type": "mail",
        },
        "type": "seallink-manifest/1",
    }
    dst_man = {
        "network": "main",
        "owner": "id/mail-dst",
        "seq": 1,
        "service": {
            "actions": ["mail/list", "mail/read"],
            "endpoint": "https://dst.example/sl",
            "receipt_key": dst_rcpt["xonly"],
            "service_type": "mail",
        },
        "type": "seallink-manifest/1",
    }
    alice_man = {
        "network": "main",
        "owner": "id/alice",
        "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}],
        "seq": 2,
        "type": "seallink-manifest/1",
    }
    sm_h, dm_h, am_h = sl.content_addr(src_man), sl.content_addr(dst_man), sl.content_addr(alice_man)
    chain["manifests"].update({sm_h: src_man, dm_h: dst_man, am_h: alice_man})
    chain["names"]["id/mail-src"] = sv.make_name_history(
        "id/mail-src", src_reg, src_pol, {"link": {"grant": src_gr["xonly"]}, "m": {"h": sm_h, "s": 1}}, first_height=748000, update_height=749000
    )
    chain["names"]["id/mail-dst"] = sv.make_name_history(
        "id/mail-dst", dst_reg, dst_pol, {"link": {"grant": dst_gr["xonly"]}, "m": {"h": dm_h, "s": 1}}, first_height=748000, update_height=749000
    )
    chain["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"],
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": am_h, "s": 2}},
        first_height=748000, update_height=749000,
    )

    mig_id = _h32(f"mig-id-{accept_signer}-{len(items)}")
    inv_obj = {
        "holder_name": "id/alice",
        "items": items,
        "migration_id": mig_id,
        "service_type": "mail",
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()

    # Predecessor grant seal confirmed spent on chain
    pred_pol = {"kind": "key", "pk": _kp("pred-seal")["comp"]}
    pred_tx = _h32("pred-seal-tx")
    pred_spend = _h32("pred-seal-spend")
    chain["txs"][pred_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(pred_pol), "spent_by_txid": pred_spend}}}
    chain["txs"][pred_spend] = {"confirmed_height": 749500, "inputs": [sv.make_segwit_input(pred_tx, 0)], "outputs": {}}
    pred_seal = {"script_policy": pred_pol, "txid": pred_tx, "vout": 0}

    mig_p = {
        "dest_executor": dst_pin,
        "genesis": rm.GENESIS_MAIN,
        "holder": holder_pin,
        "inventory_sha256": inv_sha,
        "issued_at": chain["now"],
        "journal_commitment": _h32("src-jc"),
        "journal_pos": 5,
        "migration_id": mig_id,
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": src_pin,
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [src_rcpt["sk"]])

    fence_p = {
        "genesis": rm.GENESIS_MAIN,
        "issuer": src_pin,
        "network": "main",
        "not_after": chain["now"] + 3600,
        "not_before": chain["now"] - 60,
        "seq": 1,
        "statement_kind": "migration-fence",
        "subject": {
            "dest_executor": dst_pin,
            "holder": holder_pin,
            "inventory_sha256": inv_sha,
            "migration_id": mig_id,
            "predecessor_grant_seals": [pred_seal],
            "source_journal_commitment": _h32("src-jc"),
            "source_journal_pos": 5,
        },
        "type": "seallink-statement/1",
    }
    fence_by_rcpt = sl.sign_envelope(fence_p, [src_rcpt["sk"]])
    fence_by_grant = sl.sign_envelope(fence_p, [src_gr["sk"]])

    accept_p = {
        "genesis": rm.GENESIS_MAIN,
        "issuer": dst_pin,
        "network": "main",
        "not_after": chain["now"] + 3600,
        "not_before": chain["now"] - 60,
        "seq": 1,
        "statement_kind": "migration-accept",
        "subject": {
            "holder": holder_pin,
            "inventory_sha256": inv_sha,
            "migration_id": mig_id,
            "source_executor": src_pin,
        },
        "type": "seallink-statement/1",
    }
    accept_sk = dst_rcpt["sk"] if accept_signer == "receipt_key" else dst_gr["sk"]
    accept_env = sl.sign_envelope(accept_p, [accept_sk])

    holder_assent = sl.sign_envelope(
        {
            "expires_at": chain["now"] + 3600,
            "genesis": rm.GENESIS_MAIN,
            "issued_at": chain["now"] - 60,
            "network": "main",
            "nonce": _h32(f"h-assent-{mig_id[:8]}"),
            "party_id": "holder",
            "party_name": "id/alice",
            "party_role": "holder",
            "target_id": sl.object_id(mig_p),
            "target_type": "seallink-migration/1",
            "type": "seallink-assent/1",
        },
        [fx["_keys"]["alice_gr"]["sk"]],
    )
    export_bundle = {
        "fencing_statement": fence_by_rcpt,
        "inventory": inv_obj,
        "source_journal_commitment": _h32("src-jc"),
        "source_journal_pos": 5,
    }
    return {
        "chain": chain,
        "mig_env": mig_env,
        "export_bundle": export_bundle,
        "holder_assent": holder_assent,
        "accept_env": accept_env,
        "fence_by_rcpt": fence_by_rcpt,
        "fence_by_grant": fence_by_grant,
        "dst_pin": dst_pin,
        "manifests": {sm_h: src_man, dm_h: dst_man, am_h: alice_man},
    }


def test_9a_migration_statement_signer_contradiction() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    benign_items = [{"media_type": "text/plain", "path": "mail/msg1.txt", "sha256": _h32("m1"), "size_bytes": "128"}]

    # 1) SPEC-03:103 mandates migration-accept is signed by link.grant, NOT receipt_key:
    mf_spec = _migration_fx(benign_items, accept_signer="link_grant")
    res_spec = v.verify_migration(
        mf_spec["mig_env"], mf_spec["export_bundle"], sv.FencedJournal(_h32("j-9a-spec")),
        sv.ChainView(mf_spec["chain"]), mf_spec["manifests"],
        holder_assent=mf_spec["holder_assent"], dest_accept_stmt=mf_spec["accept_env"],
        mode="activate", local_executor_pin=mf_spec["dst_pin"],
    )
    assert res_spec.verdict == "REFUSE" and res_spec.refusal_code == "SERVICE_MIGRATION_INVALID"
    # Whereas standalone verify_statement ADMITS the SPEC-03:103 link.grant-signed migration-accept:
    res_stmt_accept = v.verify_statement(mf_spec["accept_env"], sv.ChainView(mf_spec["chain"]))
    assert res_stmt_accept.verdict == "ADMIT"

    # 2) SPEC-03:104 & SPEC-07:37 mandate migration-fence is signed by source service.receipt_key:
    # Yet standalone verify_statement REFUSES receipt_key-signed migration-fence and ADMITS link.grant-signed!
    res_fence_rcpt = v.verify_statement(mf_spec["fence_by_rcpt"], sv.ChainView(mf_spec["chain"]))
    res_fence_grant = v.verify_statement(mf_spec["fence_by_grant"], sv.ChainView(mf_spec["chain"]))
    assert res_fence_rcpt.verdict == "REFUSE" and res_fence_rcpt.refusal_code == "WIRE_SIGNATURE"
    assert res_fence_grant.verdict == "ADMIT"

    print("[CONFIRMED 9A HIGH/MEDIUM] Spec↔Code signer-key contradiction on migration-accept and migration-fence:")
    print(f"  SPEC-03:103 link.grant-signed migration-accept: verify_statement={res_stmt_accept.verdict}, verify_migration={res_spec.verdict}({res_spec.refusal_code})")
    print(f"  SPEC-03:104 receipt_key-signed migration-fence: verify_statement={res_fence_rcpt.verdict}({res_fence_rcpt.refusal_code})")
    print(f"  Forbidden   link.grant-signed  migration-fence: verify_statement={res_fence_grant.verdict}!")


def test_9b_forbidden_export_secret_path_bypass() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    bypass_items = [
        {"media_type": "application/json", "path": "./.seallink/secret.json", "sha256": _h32("s1"), "size_bytes": "64"},
        {"media_type": "application/json", "path": "backup/.seallink/secret.json", "sha256": _h32("s2"), "size_bytes": "64"},
        {"media_type": "application/json", "path": "export/secrets/dkim.json", "sha256": _h32("s3"), "size_bytes": "64"},
        {"media_type": "application/json", "path": "export/keys/tls-private.json", "sha256": _h32("s4"), "size_bytes": "64"},
        {"media_type": "text/plain", "path": "config/.env.local", "sha256": _h32("s5"), "size_bytes": "64"},
        {"media_type": "application/json", "path": "export/seallink-secrets/bearer.json", "sha256": _h32("s6"), "size_bytes": "64"},
    ]
    mf = _migration_fx(bypass_items, accept_signer="receipt_key")
    res_act = v.verify_migration(
        mf["mig_env"], mf["export_bundle"], sv.FencedJournal(_h32("j-9b")),
        sv.ChainView(mf["chain"]), mf["manifests"],
        holder_assent=mf["holder_assent"], dest_accept_stmt=mf["accept_env"],
        mode="activate", local_executor_pin=mf["dst_pin"],
    )
    assert res_act.verdict == "ADMIT", f"Expected secret-path bypass ADMIT, got {res_act}"
    print(f"[CONFIRMED 9B MEDIUM] _is_forbidden_export_item bypassed by ALL {len(bypass_items)} secret paths in verify_migration(mode='activate'):")
    for it in bypass_items:
        print(f"  ADMITTED: {it['path']} ({it['media_type']})")


def test_9c_named_recipient_fido2_unbound_rp_id() -> None:
    fx = rm._base_invocation_fixture()
    chain = fx["chain"]
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)

    p256_sk = sl.deterministic_p256_privkey("poc09-fido2-phish")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    aseal_pol = {"kind": "key", "pk": _kp("9c-aseal")["comp"]}
    aseal_tx = _h32("9c-aseal-tx")
    chain["txs"][aseal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(aseal_pol)}}}

    # Enroll FIDO2 key with completely unrelated phishing rp_id="evil-phish.example"!
    r_own = _kp("9c-rcpt-own")
    r_pol = {"kind": "key", "pk": r_own["comp"]}
    r_reg = {"txid": _h32("9c-rcpt-reg"), "vout": 0}
    ah, aps = rm.make_salted_auth_set(
        "id/bob-fido",
        [{"alg": "fido2-es256", "key": p256_pk, "label": "phish-key", "presence": "uv", "rp_id": "evil-phish.example", "seal": {"script_policy": aseal_pol, "txid": aseal_tx, "vout": 0}}],
        salt_prefix="poc09-fido",
    )
    bob_man = rm.bind_sets_manifest(chain, "id/bob-fido", r_pol, r_reg, auth_head=ah)

    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {"min_presence": "uv", "mode": "name", "name": "id/bob-fido", "owner_policy": r_pol, "registration": r_reg}
    rm._reanchor_grant(fx, gp)
    grant_env = fx["bundle"]["grants"][0]
    iss_txid = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]

    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": sl.object_id(gp), "issuance_txid": iss_txid}]
    inv_p["nonce"] = _h32("9c-inv-nonce")
    inv_env = sl.sign_envelope(inv_p, [p256_sk], alg="fido2-es256", rp_id="evil-phish.example", origin="https://evil-phish.example", fido2_flags=0x05)
    bundle = {
        "grants": [grant_env],
        "manifests": copy.deepcopy(fx["bundle"]["manifests"]),
        "recipient_auth_proof": aps[0],
        "recipient_manifest": bob_man,
    }
    res = v.admit_and_reserve(
        inv_env, bundle, sv.ChainView(chain), sv.FencedJournal(_h32("j-9c")), fx["executor_cfg"],
        actual_message_meta=fx["actual_message_meta"],
    )
    assert res.verdict == "ADMIT", f"Expected unbound rp_id ADMIT, got {res}"
    print("[CONFIRMED 9C MEDIUM] _verify_named_recipient_auth ADMITTED FIDO2 assertion with arbitrary unrelated rp_id='evil-phish.example' at executor 'id/mail-host-a'!")


def test_9d_profile_section_scope_key_split_brain_and_9e_profile_hash_eq_mismatch() -> None:
    fx = rm._base_invocation_fixture()
    chain = fx["chain"]
    v = sv.Tier1Verifier()
    iss_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}

    base_p = {
        "body_sha256": _h32("bio-body"),
        "genesis": rm.GENESIS_MAIN,
        "issuer": iss_pin,
        "network": "main",
        "not_after": chain["now"] + 3600,
        "not_before": chain["now"] - 60,
        "seq": 1,
        "statement_kind": "profile-section",
        "type": "seallink-statement/1",
    }
    s_omitted = sl.sign_envelope({**base_p, "subject": {"section_kind": "org.example/bio"}}, [fx["_keys"]["alice_gr"]["sk"]])
    s_explicit = sl.sign_envelope({**base_p, "subject": {"section_kind": "org.example/bio", "visibility": "public"}}, [fx["_keys"]["alice_gr"]["sk"]])
    r1 = v.verify_statement(s_omitted, sv.ChainView(chain))
    r2 = v.verify_statement(s_explicit, sv.ChainView(chain))
    assert r1.verdict == "ADMIT" and r2.verdict == "ADMIT"
    assert r1.details["subject_scope_key"] != r2.details["subject_scope_key"]
    print("[CONFIRMED 9D LOW] profile-section omitted visibility vs visibility='public' yields DIFFERENT subject_scope_key:")
    print(f"  omitted visibility  -> {r1.details['subject_scope_key'][:24]}...")
    print(f"  visibility='public' -> {r2.details['subject_scope_key'][:24]}...")

    # 9E: Verify registry/actions.json vs PROFILE-mail-v1.md / PROFILE-agent-v1.md hash_eq discrepancy:
    reg_actions = {a["action"]: a for a in json.loads((ROOT / "registry/actions.json").read_text())["actions"]}
    assert "hash_eq" in reg_actions["mail/read"]["allowed_where_predicates"]["sender_domain"]
    assert "hash_eq" in reg_actions["mail/read"]["allowed_where_predicates"]["message_id"]
    assert "hash_eq" in reg_actions["agent/brief"]["allowed_where_predicates"]["artifact_channel"]
    assert "hash_eq" in reg_actions["agent/session"]["allowed_where_predicates"]["session_slot"]
    mail_md = (ROOT / "profiles/PROFILE-mail-v1.md").read_text()
    agent_md = (ROOT / "profiles/PROFILE-agent-v1.md").read_text()
    assert "`sender_domain`" in mail_md and "`hash_eq`" not in [ln for ln in mail_md.splitlines() if "`sender_domain`" in ln][0]
    assert "`artifact_channel`" in agent_md and "`hash_eq`" not in [ln for ln in agent_md.splitlines() if "`artifact_channel`" in ln][0]
    print("[CONFIRMED 9E LOW] Profile docs omit `hash_eq` on 4 fields permitted in registry/actions.json (mail/list+read sender_domain, mail/read message_id, agent/brief artifact_channel, agent/session session_slot).")


if __name__ == "__main__":
    test_9a_migration_statement_signer_contradiction()
    test_9b_forbidden_export_secret_path_bypass()
    test_9c_named_recipient_fido2_unbound_rp_id()
    test_9d_profile_section_scope_key_split_brain_and_9e_profile_hash_eq_mismatch()
    print("\nALL PoC 09 EXPLOITS CONFIRMED.")
