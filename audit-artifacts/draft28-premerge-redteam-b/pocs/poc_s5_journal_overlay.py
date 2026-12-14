#!/usr/bin/env python3
"""Phase-2 empirical verification: Surface S5 Part 2 (ReadOnlyJournalOverlay: H-S5-05..H-S5-08, NB-S5-01)."""
from __future__ import annotations

import copy
from lib_s5_common import (
    ALL_OPTIONAL_MODULES,
    CHAIN_SCOPE,
    GENESIS,
    ChainView,
    FencedJournal,
    add_seal_and_grant,
    h32,
    kp,
    make_autonomous_origin,
    make_chain,
    make_seal_utxo,
    make_set_proof,
    make_verifier,
    register_actor,
    sl,
    spend_seal_utxo,
)


def _make_manifest(
    owner_name: str,
    seq: int,
    *,
    sets: dict | None = None,
    providers: list | None = None,
    receipt_key: str | None = None,
    service_type: str = "mail",
    actions: list[str] | None = None,
) -> dict:
    m: dict = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": owner_name,
        "seq": seq,
    }
    if sets:
        m["sets"] = sets
    if providers:
        m["providers"] = providers
    if receipt_key is not None:
        m["service"] = {
            "service_type": service_type,
            "actions": actions if actions is not None else ["mail/read", "mail/list", "mail/send"],
            "receipt_key": receipt_key,
            "endpoint": f"https://{owner_name.replace('/', '-')}.example.com/seallink",
        }
    return m


def test_h_s5_05_and_nb_s5_01_admit() -> None:
    print("=== H-S5-05 (Step 5.5 Pre-Grant-Auth Defense) & NB-S5-01 (Duplicate manifest-head in admit_and_reserve) ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000)
    k_own_a, k_gr_a, k_auth_a, k_aseal_a = kp("s505-oa"), kp("s505-ga"), kp("s505-aa"), kp("s505-sa")
    k_own_p, k_gr_p, k_exec_p = kp("s505-op"), kp("s505-gp"), kp("s505-ep")
    k_gseal = kp("s505-gs")

    prov_man = _make_manifest("id/mailhost", 1, receipt_key=k_exec_p["pk"])
    prov = register_actor(ch, "id/mailhost", k_own_p, k_gr_p, manifest=prov_man)

    auth_seal = make_seal_utxo(ch, "s505-auth-seal", k_aseal_a, h=749000)
    auth_entry = {
        "type": "seallink-auth-entry/1",
        "network": "main",
        "owner": "id/attacker",
        "salt": h32("s505-asalt"),
        "key": k_auth_a["pk"],
        "label": "laptop",
        "seal": auth_seal,
    }
    _, auth_proof, auth_set_pin = make_set_proof(ch, "id/attacker", "auth", auth_entry, seq=1, salt_label="s505-a")
    att_man = _make_manifest(
        "id/attacker", 1,
        sets={"auth": auth_set_pin},
        providers=[{"service_type": "mail", "label": "work", "provider": prov["pin"]}],
    )
    att = register_actor(ch, "id/attacker", k_own_a, k_gr_a, manifest=att_man)
    ecfg = {
        "name": "id/mailhost",
        "key": k_exec_p["pk"],
        "pin": prov["pin"],
        "mailbox_bindings": {"mailbox:id/attacker:work": att["pin"]},
    }

    # --- H-S5-05 Test 1: Forged root_grant signature + valid named recipient auth + spent auth_seal in mempool -> 0 writes ---
    ch_sp = copy.deepcopy(ch)
    spend_seal_utxo(ch_sp, auth_seal, k_aseal_a, label="s505-sp", in_mempool=True)
    forged_grant = add_seal_and_grant(
        ch_sp, "s505-forged",
        issuer_pin=att["pin"], issuer_sk=kp("forged-key")["sk"], seal_kp=k_gseal,
        recipient={"mode": "name", **att["pin"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/attacker:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
    )
    inv_f = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/attacker:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [forged_grant["proof_entry"]],
        "nonce": h32("s505-nf"), "iat": 1769999900, "exp": 1770003600,
    }, [k_auth_a["sk"]])
    j_f = FencedJournal(h32("j-s505-f"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_f = v.admit_and_reserve(
        inv_f,
        {"grants": [forged_grant["grant"]], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof, "manifests": {"id/attacker": att_man}},
        ChainView(ch_sp), j_f, ecfg, actual_message_meta={"folder": "Inbox", "size_bytes": 100},
    )
    assert r_f.verdict == "REFUSE" and r_f.refusal_code == "SEAL_SPENT"
    assert j_f.pos == 0 and len(j_f.entries) == 0 and len(j_f.closures) == 0, \
        f"H-S5-05 should write 0 entries on forged grant, got {j_f.entries}"

    # --- H-S5-05 Control: Authentic root_grant targeting THIS executor + spent auth_seal DOES persist SEAL_SPENT (1 closure, 0 manifest-head) ---
    good_grant_sp = add_seal_and_grant(
        ch_sp, "s505-good-sp",
        issuer_pin=att["pin"], issuer_sk=k_gr_a["sk"], seal_kp=kp("s505-gs2"),
        recipient={"mode": "name", **att["pin"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/attacker:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
    )
    inv_gsp = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/attacker:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [good_grant_sp["proof_entry"]],
        "nonce": h32("s505-ngsp"), "iat": 1769999900, "exp": 1770003600,
    }, [k_auth_a["sk"]])
    j_gsp = FencedJournal(h32("j-s505-gsp"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_gsp = v.admit_and_reserve(
        inv_gsp,
        {"grants": [good_grant_sp["grant"]], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof, "manifests": {"id/attacker": att_man}},
        ChainView(ch_sp), j_gsp, ecfg, actual_message_meta={"folder": "Inbox", "size_bytes": 100},
    )
    assert r_gsp.verdict == "REFUSE" and r_gsp.refusal_code == "SEAL_SPENT"
    assert len(j_gsp.entries) == 1 and j_gsp.entries[0]["kind"] == "closure", f"Control failed: {j_gsp.entries}"
    print("  [PASS] H-S5-05 VERIFIED (Class II spec contradiction SPEC-06:150 vs :208/:210; code DEFENDED: 0 writes on forged grant, 1 closure on authentic grant).")

    # --- NB-S5-01 POSITIVE DEFECT (admit_and_reserve): self-issued hosted mailbox grant (recipient == issuer) emits DUPLICATE identical manifest-head! ---
    good_grant = add_seal_and_grant(
        ch, "nb01-good",
        issuer_pin=att["pin"], issuer_sk=k_gr_a["sk"], seal_kp=kp("nb01-gs"),
        recipient={"mode": "name", **att["pin"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/attacker:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
    )
    inv_nb = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/attacker:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [good_grant["proof_entry"]],
        "nonce": h32("nb01-n1"), "iat": 1769999900, "exp": 1770003600,
    }, [k_auth_a["sk"]])
    j_nb = FencedJournal(h32("j-nb01"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_nb = v.admit_and_reserve(
        inv_nb,
        {"grants": [good_grant["grant"]], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof, "manifests": {"id/attacker": att_man}},
        ChainView(ch), j_nb, ecfg, actual_message_meta={"folder": "Inbox", "size_bytes": 100},
    )
    assert r_nb.verdict == "ADMIT", f"Expected ADMIT, got {r_nb}"
    mh_entries = [e for e in j_nb.entries if e["kind"] == "manifest-head"]
    assert len(mh_entries) == 2 and mh_entries[0]["body"] == mh_entries[1]["body"], \
        f"Expected NB-S5-01 duplicate identical manifest-head, got {j_nb.entries}"
    # Control: calling a SECOND invocation after manifest-head is in base journal writes 0 manifest-head entries!
    inv_nb2 = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/attacker:work",
        "arguments": {"folder": "Inbox", "message_id": "m2", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [good_grant["proof_entry"]],
        "nonce": h32("nb01-n2"), "iat": 1769999900, "exp": 1770003600,
    }, [k_auth_a["sk"]])
    pos_before = j_nb.pos
    r_nb2 = v.admit_and_reserve(
        inv_nb2,
        {"grants": [good_grant["grant"]], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof, "manifests": {"id/attacker": att_man}},
        ChainView(ch), j_nb, ecfg, actual_message_meta={"folder": "Inbox", "size_bytes": 100},
    )
    assert r_nb2.verdict == "ADMIT" and j_nb.pos == pos_before + 1
    print(f"  [PASS] NB-S5-01 (admit_and_reserve) CONFIRMED (Class I): emitted {len(mh_entries)} identical manifest-head entries in ONE decision (+3 pos instead of +2); 0 on 2nd call.")


def test_h_s5_06_and_nb_s5_01_cert() -> None:
    print("=== H-S5-06 (verify_cert_entry_proof SUBJECT_ENDED post-auth suppression) & NB-S5-01 (dup manifest-head) ===")
    ch = make_chain(tip_h=750000, now=1770000000)
    k_oi_own, k_oi_gr, k_oi_cred = kp("s506-oi-o"), kp("s506-oi-g"), kp("s506-oi-c")
    orig_iss = register_actor(ch, "id/orig-ca", k_oi_own, k_oi_gr, first_h=747000, upd_h=747500, extra_link={"cred": k_oi_cred["pk"]})
    v = make_verifier(trusted_origin_issuer_pins=[{"name": orig_iss["name"], "registration": orig_iss["reg"]}])

    k_own, k_gr, k_dev, k_dseal = kp("s506-o"), kp("s506-g"), kp("s506-d"), kp("s506-ds")
    dev_seal = make_seal_utxo(ch, "s506-dev-seal", k_dseal, h=749000)

    # First create live origin for id/bob to obtain exact bob registration & pin
    live_orig = make_autonomous_origin(
        ch, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, ended=False,
    )
    bob_pin = live_orig["subject_actor"]["pin"]
    stmt_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": bob_pin,
        "statement_kind": "transport-binding",
        "seq": 1, "not_before": 1769990000, "not_after": 1770050000,
        "subject": {"transport": "https-tls-spki", "endpoint": "https://bob.example.com", "key_alg": "sha256-spki", "key_hex": h32("bob-spki")},
    }
    valid_role_stmt = sl.sign_envelope(stmt_p, [k_gr["sk"]])
    valid_dev_stmt = sl.sign_envelope(stmt_p, [k_dev["sk"]])
    forged_stmt = sl.sign_envelope(stmt_p, [kp("forged-s506")["sk"]])

    cert_entry_role = {
        "type": "seallink-cert-entry/1", "network": "main", "owner": "id/bob", "salt": h32("csalt-r"),
        "statement_kind": "transport-binding", "statement_id": sl.object_id(stmt_p),
        "statement_content_addr": sl.content_addr(valid_role_stmt), "seq": 1,
    }
    cert_entry_forged = {**cert_entry_role, "salt": h32("csalt-f"), "statement_content_addr": sl.content_addr(forged_stmt)}
    cert_entry_dev = {**cert_entry_role, "salt": h32("csalt-d"), "statement_content_addr": sl.content_addr(valid_dev_stmt)}
    dev_entry = {
        "type": "seallink-device-entry/1", "network": "main", "owner": "id/bob", "salt": h32("dsalt-1"),
        "key": k_dev["pk"], "label": "dev1", "ceiling": 1, "presence": "declared", "seal": dev_seal,
    }
    _, dev_proof, dev_pin = make_set_proof(ch, "id/bob", "devices", dev_entry, seq=1, salt_label="s506-dev")
    _, cert_proof_role, cert_pin_role = make_set_proof(ch, "id/bob", "certs", cert_entry_role, seq=1, salt_label="s506-cr")
    _, cert_proof_forged, cert_pin_forged = make_set_proof(ch, "id/bob", "certs", cert_entry_forged, seq=1, salt_label="s506-cf")
    _, cert_proof_dev, cert_pin_dev = make_set_proof(ch, "id/bob", "certs", cert_entry_dev, seq=1, salt_label="s506-cd")

    # Case (a): Live origin + forged statement -> WIRE_SIGNATURE, 0 writes (DEFENDED)
    ch_a = copy.deepcopy(ch)
    man_f = _make_manifest("id/bob", 1, sets={"certs": cert_pin_forged})
    orig_a = make_autonomous_origin(
        ch_a, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, subject_manifest=man_f, ended=False,
    )
    j_a = FencedJournal(h32("j-s506-a"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_a = v.verify_cert_entry_proof(cert_proof_forged, forged_stmt, ChainView(ch_a), owner_manifest=man_f, journal=j_a, origin_bundle=orig_a["origin_bundle"])
    assert r_a.verdict == "REFUSE" and r_a.refusal_code == "WIRE_SIGNATURE" and j_a.pos == 0

    # Case (b): Ended origin (mempool seallink-end/1) + forged statement -> SUBJECT_ENDED, 0 writes (DEFENDED)
    ch_b = copy.deepcopy(ch)
    orig_b = make_autonomous_origin(
        ch_b, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, subject_manifest=man_f, ended=True, end_in_mempool=False,
    )
    j_b = FencedJournal(h32("j-s506-b"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_b = v.verify_cert_entry_proof(cert_proof_forged, forged_stmt, ChainView(ch_b), owner_manifest=man_f, journal=j_b, origin_bundle=orig_b["origin_bundle"])
    assert r_b.verdict == "REFUSE" and r_b.refusal_code == "SUBJECT_ENDED" and j_b.pos == 0 and len(j_b.closures) == 0

    # --- H-S5-06 Case (c) POSITIVE DEFECT: AUTHENTIC validly signed statement + ended origin -> writes ZERO SUBJECT_ENDED closures! ---
    ch_c_end = copy.deepcopy(ch)
    man_r = _make_manifest("id/bob", 1, sets={"certs": cert_pin_role})
    orig_c_end = make_autonomous_origin(
        ch_c_end, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, subject_manifest=man_r, ended=True, end_in_mempool=False,
    )
    j_c = FencedJournal(h32("j-s506-c"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_c = v.verify_cert_entry_proof(cert_proof_role, valid_role_stmt, ChainView(ch_c_end), owner_manifest=man_r, journal=j_c, origin_bundle=orig_c_end["origin_bundle"])
    assert r_c.verdict == "REFUSE" and r_c.refusal_code == "SUBJECT_ENDED", f"Expected SUBJECT_ENDED, got {r_c}"
    assert j_c.pos == 0 and len(j_c.closures) == 0, f"Expected H-S5-06 suppression (0 closures), got {j_c.entries}"
    # Now simulate mempool eviction of seallink-end/1: verify_cert_entry_proof ADMITS the ended subject!
    ch_c_evicted = copy.deepcopy(ch)
    orig_c_live = make_autonomous_origin(
        ch_c_evicted, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, subject_manifest=man_r, ended=False,
    )
    r_c_resurrect = v.verify_cert_entry_proof(cert_proof_role, valid_role_stmt, ChainView(ch_c_evicted), owner_manifest=man_r, journal=j_c, origin_bundle=orig_c_live["origin_bundle"])
    assert r_c_resurrect.verdict == "ADMIT", f"Expected resurrection ADMIT after eviction, got {r_c_resurrect}"

    # Control: calling verify_statement directly on the exact same authentic statement + ended origin DOES persist SUBJECT_ENDED closure and blocks resurrection!
    j_ctl = FencedJournal(h32("j-s506-ctl"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_ctl = v.verify_statement(valid_role_stmt, ChainView(ch_c_end), owner_manifest=man_r, journal=j_ctl, origin_bundle=orig_c_end["origin_bundle"])
    assert r_ctl.verdict == "REFUSE" and r_ctl.refusal_code == "SUBJECT_ENDED" and len(j_ctl.closures) == 1
    r_ctl2 = v.verify_cert_entry_proof(cert_proof_role, valid_role_stmt, ChainView(ch_c_evicted), owner_manifest=man_r, journal=j_ctl, origin_bundle=orig_c_live["origin_bundle"])
    assert r_ctl2.verdict == "REFUSE" and r_ctl2.refusal_code == "SUBJECT_ENDED"
    print("  [PASS] H-S5-06 CONFIRMED (Class I): verify_cert_entry_proof suppressed SUBJECT_ENDED closure on authentic statement (0 writes -> resurrected after mempool eviction); verify_statement control persisted closure.")

    # --- NB-S5-01 POSITIVE DEFECT (verify_cert_entry_proof + device_proof): emits DUPLICATE identical manifest-head! ---
    ch_d = copy.deepcopy(ch)
    man_d = _make_manifest("id/bob", 1, sets={"certs": cert_pin_dev, "devices": dev_pin})
    orig_d = make_autonomous_origin(
        ch_d, "s506-bob", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/bob", subject_owner_kp=k_own, subject_grant_kp=k_gr, subject_manifest=man_d, ended=False,
    )
    j_d = FencedJournal(h32("j-nb01-cert"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_d = v.verify_cert_entry_proof(
        cert_proof_dev, valid_dev_stmt, ChainView(ch_d),
        owner_manifest=man_d, journal=j_d, device_proof=dev_proof, trust_root_pin=orig_d["subject_actor"]["pin"],
        origin_bundle=orig_d["origin_bundle"],
    )
    assert r_d.verdict == "ADMIT", f"Expected ADMIT, got {r_d}"
    mh_cert = [e for e in j_d.entries if e["kind"] == "manifest-head"]
    assert len(mh_cert) == 2 and mh_cert[0]["body"] == mh_cert[1]["body"], \
        f"Expected NB-S5-01 duplicate manifest-head in verify_cert_entry_proof, got {j_d.entries}"
    print(f"  [PASS] NB-S5-01 (verify_cert_entry_proof) CONFIRMED (Class I): emitted {len(mh_cert)} identical manifest-head entries in ONE decision.")


def test_h_s5_07_and_nb_s5_01_migration() -> None:
    print("=== H-S5-07 (verify_migration overlay isolation) & NB-S5-01 (holder == source_executor dup manifest-head) ===")
    ch = make_chain(tip_h=750000, now=1770000000)
    k_oi_own, k_oi_gr, k_oi_cred = kp("mig-oi-o"), kp("mig-oi-g"), kp("mig-oi-c")
    orig_iss = register_actor(ch, "id/orig-ca", k_oi_own, k_oi_gr, first_h=747000, upd_h=747500, extra_link={"cred": k_oi_cred["pk"]})
    v = make_verifier(trusted_origin_issuer_pins=[{"name": orig_iss["name"], "registration": orig_iss["reg"]}])

    k_oa, k_ga, k_ra = kp("mig-oa"), kp("mig-ga"), kp("mig-ra")
    k_od, k_gd, k_rd = kp("mig-od"), kp("mig-gd"), kp("mig-rd")

    dest_man = _make_manifest("id/dest", 1, receipt_key=k_rd["pk"])
    dest_orig_live = make_autonomous_origin(
        ch, "mig-dest", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/dest", subject_owner_kp=k_od, subject_grant_kp=k_gd, subject_manifest=dest_man, ended=False,
    )
    dest = dest_orig_live["subject_actor"]

    src_man = _make_manifest(
        "id/alice", 1,
        receipt_key=k_ra["pk"],
        providers=[{"service_type": "mail", "label": "work", "provider": dest["pin"]}],
    )
    alice = register_actor(ch, "id/alice", k_oa, k_ga, manifest=src_man)

    mid = h32("mig-01")
    inv_obj = {
        "migration_id": mid, "holder_name": "id/alice", "service_type": "mail", "label": "work",
        "items": [{"path": "inbox/msg1.eml", "sha256": h32("eml1"), "size_bytes": "120", "media_type": "message/rfc822"}],
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
    mig_p = {
        "type": "seallink-migration/1", "network": "main", "genesis": GENESIS,
        "migration_id": mid, "holder": alice["pin"], "service_type": "mail", "label": "work",
        "source_executor": alice["pin"], "dest_executor": dest["pin"],
        "journal_pos": 0, "journal_commitment": h32("src-c0"),
        "inventory_sha256": inv_sha, "outstanding_exposure": [], "issued_at": 1769999900,
    }
    mig_env = sl.sign_envelope(mig_p, [k_ra["sk"]])
    fence_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": alice["pin"], "statement_kind": "migration-fence",
        "seq": 1, "not_before": 1769990000, "not_after": 1770050000,
        "subject": {
            "migration_id": mid, "holder": alice["pin"], "dest_executor": dest["pin"],
            "source_journal_pos": 0, "source_journal_commitment": h32("src-c0"),
            "inventory_sha256": inv_sha, "predecessor_grant_seals": [],
        },
    }
    fence_env = sl.sign_envelope(fence_p, [k_ra["sk"]])
    assent_p = {
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
        "target_type": "seallink-migration/1", "target_id": sl.object_id(mig_p),
        "party_id": "holder", "party_role": "holder", "party_name": "id/alice",
        "issued_at": 1769999900, "expires_at": 1770010000, "nonce": h32("mig-anonce"),
    }
    assent_env = sl.sign_envelope(assent_p, [k_ga["sk"]])
    accept_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": dest["pin"], "statement_kind": "migration-accept",
        "seq": 1, "not_before": 1769990000, "not_after": 1770050000,
        "subject": {
            "migration_id": mid, "holder": alice["pin"], "source_executor": alice["pin"],
            "inventory_sha256": inv_sha, "fencing_statement_id": sl.object_id(fence_p),
        },
    }
    accept_env = sl.sign_envelope(accept_p, [k_rd["sk"]])
    forged_accept = sl.sign_envelope(accept_p, [kp("forged-dest")["sk"]])

    bundle = {
        "inventory": inv_obj, "source_journal_pos": 0, "source_journal_commitment": h32("src-c0"),
        "fencing_statement": fence_env, "holder_assent": assent_env, "dest_accept_stmt": accept_env,
    }
    mans = {"id/alice": src_man, "id/dest": dest_man}

    # H-S5-07 Test 1: mode="stage" with SUBJECT_ENDED dest_executor writes 0 entries!
    ch_end = copy.deepcopy(ch)
    dest_orig_end = make_autonomous_origin(
        ch_end, "mig-dest", origin_issuer=orig_iss, origin_issuer_cred_sk=k_oi_cred["sk"],
        subject_name="id/dest", subject_owner_kp=k_od, subject_grant_kp=k_gd, subject_manifest=dest_man, ended=True,
    )
    j_st = FencedJournal(h32("j-mig-st"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_st = v.verify_migration(
        mig_env, bundle, j_st, ChainView(ch_end), mans, mode="stage", local_executor_pin=dest["pin"],
        origin_bundles_by_oid={dest_orig_end["origin_id"]: dest_orig_end["origin_bundle"]},
    )
    assert r_st.verdict == "REFUSE" and r_st.refusal_code == "SUBJECT_ENDED" and j_st.pos == 0 and len(j_st.closures) == 0

    # H-S5-07 Test 2: mode="activate" with forged dest_accept_stmt + SUBJECT_ENDED dest writes 0 entries!
    j_fa = FencedJournal(h32("j-mig-fa"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_fa = v.verify_migration(
        mig_env, {**bundle, "dest_accept_stmt": forged_accept}, j_fa, ChainView(ch_end), mans,
        mode="activate", local_executor_pin=dest["pin"],
        origin_bundles_by_oid={dest_orig_end["origin_id"]: dest_orig_end["origin_bundle"]},
    )
    assert r_fa.verdict == "REFUSE" and r_fa.refusal_code == "SUBJECT_ENDED" and j_fa.pos == 0 and len(j_fa.closures) == 0

    # H-S5-07 Control: mode="activate" with AUTHENTIC dest_accept_stmt + SUBJECT_ENDED dest DOES persist SUBJECT_ENDED (1 closure, 0 heads)!
    j_ok_end = FencedJournal(h32("j-mig-okend"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_ok_end = v.verify_migration(
        mig_env, bundle, j_ok_end, ChainView(ch_end), mans,
        mode="activate", local_executor_pin=dest["pin"],
        origin_bundles_by_oid={dest_orig_end["origin_id"]: dest_orig_end["origin_bundle"]},
    )
    assert r_ok_end.verdict == "REFUSE" and r_ok_end.refusal_code == "SUBJECT_ENDED"
    assert len(j_ok_end.entries) == 1 and j_ok_end.entries[0]["kind"] == "closure"

    # NB-S5-01 POSITIVE DEFECT (verify_migration activate, holder == source_executor): emits DUPLICATE identical manifest-head for id/alice!
    j_act = FencedJournal(h32("j-mig-act"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_act = v.verify_migration(
        mig_env, bundle, j_act, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"],
        origin_bundles_by_oid={dest_orig_live["origin_id"]: dest_orig_live["origin_bundle"]},
    )
    assert r_act.verdict == "ADMIT", f"Expected activate ADMIT, got {r_act}"
    alice_mhs = [e for e in j_act.entries if e["kind"] == "manifest-head" and e["body"]["name"] == "id/alice"]
    assert len(alice_mhs) == 2 and alice_mhs[0]["body"] == alice_mhs[1]["body"], \
        f"Expected NB-S5-01 duplicate manifest-head for id/alice, got {j_act.entries}"
    print(f"  [PASS] H-S5-07 VERIFIED SECURE (Class III: 0 writes on stage/forged activate, 1 closure on auth activate) + NB-S5-01 CONFIRMED on verify_migration ({len(alice_mhs)} duplicate id/alice manifest-heads).")


if __name__ == "__main__":
    test_h_s5_05_and_nb_s5_01_admit()
    test_h_s5_06_and_nb_s5_01_cert()
    test_h_s5_07_and_nb_s5_01_migration()
    print("ALL PART 2 TESTS PASSED!")
