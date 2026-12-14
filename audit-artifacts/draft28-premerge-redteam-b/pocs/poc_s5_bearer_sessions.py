#!/usr/bin/env python3
"""Phase-2 empirical verification: Surface S5 Part 4 (Sessions: H-S5-11..H-S5-14, NB-S5-01 session_open, H-S5-08 bearer)."""
from __future__ import annotations

import copy
from lib_s5_common import (
    ALL_OPTIONAL_MODULES,
    CHAIN_SCOPE,
    GENESIS,
    ChainView,
    FencedJournal,
    add_confirmed_tx,
    add_funding_tx,
    add_seal_and_grant,
    bhash,
    h32,
    kp,
    make_chain,
    make_seal_utxo,
    make_segwit_input,
    make_set_proof,
    make_verifier,
    register_actor,
    set_tip,
    sl,
    spend_seal_utxo,
    sv,
)


def _make_manifest(owner_name: str, seq: int, *, sets: dict | None = None, providers: list | None = None, receipt_key: str | None = None) -> dict:
    m: dict = {"type": "seallink-manifest/1", "network": "main", "owner": owner_name, "seq": seq}
    if sets:
        m["sets"] = sets
    if providers:
        m["providers"] = providers
    if receipt_key is not None:
        m["service"] = {
            "service_type": "mail",
            "actions": ["mail/read", "mail/list", "mail/send"],
            "receipt_key": receipt_key,
            "endpoint": f"https://{owner_name.replace('/', '-')}.example.com/seallink",
        }
    return m


def _make_contract_and_assents(ch: dict, label: str, *, alice: dict, k_ga: dict, k_rcpt: dict, cfg_sha: str) -> dict:
    k_cseal = kp(f"cseal:{label}")
    cseal = make_seal_utxo(ch, f"cs:{label}", k_cseal, h=749000)
    clause_salt = h32(f"csalt:{label}")
    clause = {"text": "Agent session operating terms."}
    contract = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": GENESIS,
        "profile": "agent/v1",
        "contract_salt": h32(f"salt:{label}"),
        "parties": [
            {"party_id": "owner", "role": "issuer", "name_pin": alice["pin"], "signing_policy": {"m": 1, "pks": [k_ga["pk"]]}},
            {"party_id": "agent", "role": "recipient", "signing_policy": {"m": 1, "pks": [k_rcpt["pk"]]}},
        ],
        "window": {"not_before_height": 749000, "not_after_height": 755000},
        "clause_commitments": [sl.clause_commit(clause_salt, clause)],
        "seal": cseal,
        "config_sha256": cfg_sha,
    }
    cid = sl.object_id(contract)
    anchor_t = ch["block_times"][str(749800)]
    a1 = sl.sign_envelope({
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
        "target_type": "seallink-contract/1", "target_id": cid,
        "party_id": "owner", "party_role": "issuer", "party_name": alice["name"],
        "issued_at": anchor_t - 60, "expires_at": anchor_t + 200000, "nonce": h32(f"an1:{label}"),
    }, [k_ga["sk"]])
    a2 = sl.sign_envelope({
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
        "target_type": "seallink-contract/1", "target_id": cid,
        "party_id": "agent", "party_role": "recipient",
        "issued_at": anchor_t - 60, "expires_at": anchor_t + 200000, "nonce": h32(f"an2:{label}"),
    }, [k_rcpt["sk"]])
    assent_anchors: dict[str, str] = {}
    for pid_a, aenv in (("owner", a1), ("agent", a2)):
        atx = h32(f"a01:{label}:{pid_a}")
        kf = kp(f"kf:{label}:{pid_a}")
        ftx, fspk = add_funding_tx(ch, f"f:{label}:{pid_a}", 749700, kf["pk33"])
        op_hex = sl.encode_opreturn(0x01, sl.content_addr(aenv)).hex()
        add_confirmed_tx(
            ch, atx, 749800,
            {"0": {"script_pubkey_hex": op_hex, "value_sat": 0}},
            inputs=[make_segwit_input(ftx, 0, witness_extra=[kf["pk33"]], prevout_script_pubkey_hex=fspk)],
            opreturn_hex=op_hex,
        )
        assent_anchors[pid_a] = atx
    return {"contract": contract, "contract_id": cid, "assents": [a1, a2], "assent_anchors": assent_anchors}


def test_h_s5_11() -> None:
    print("=== H-S5-11: Dynamic risk_class=1 locks out op='close' & session-terminate at tip_age=4000s while Class-2 mail/read keeps exfiltrating ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000, tip_age=60)
    k_o, k_g, k_r, k_e, k_s, k_dev, k_ds = (
        kp("s511-o"), kp("s511-g"), kp("s511-r"), kp("s511-e"), kp("s511-s"), kp("s511-d"), kp("s511-ds")
    )
    dev_seal = make_seal_utxo(ch, "s511-dseal", k_ds, h=749000)
    dev_entry = {
        "type": "seallink-device-entry/1", "network": "main", "owner": "id/alice", "salt": h32("s511-dsalt"),
        "key": k_dev["pk"], "label": "admin-dev", "ceiling": 2, "presence": "declared", "seal": dev_seal,
    }
    _, dev_proof, dev_pin = make_set_proof(ch, "id/alice", "devices", dev_entry, seq=1, salt_label="s511-dev")
    alice_man = _make_manifest("id/alice", 1, sets={"devices": dev_pin}, receipt_key=k_e["pk"])
    alice = register_actor(ch, "id/alice", k_o, k_g, manifest=alice_man)
    ecfg = {"name": "id/alice", "key": k_e["pk"], "pin": alice["pin"], "self_hosted": True}

    # Mixed grant: mail/read (Class 2, 5400s) + mail/send (Class 1, 3600s)
    q_send = {"kind": "seallink/count", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term", "max": "5"}
    grant = add_seal_and_grant(
        ch, "s511-mixed",
        issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=k_s,
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[
            {"action": "mail/read", "target": "mailbox:id/alice:work"},
            {"action": "mail/send", "target": "mailbox:id/alice:work", "quotas": [q_send]},
        ],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
    )
    j = FencedJournal(h32("j-s511"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    open_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "open", "slot_binding": "slot-1", "quotas": [q_send],
        "nonce": h32("s511-open-n"), "iat": 1769999950, "exp": 1770003500,
    }
    r_open = v.verify_session_open(sl.sign_envelope(open_p, [k_r["sk"]]), {"grants": [grant["grant"]]}, ChainView(ch), j, ecfg)
    assert r_open.verdict == "ADMIT", f"Open failed: {r_open}"
    tok = r_open.details["bearer_token"]
    sid = r_open.details["session_id"]

    # Advance wall clock so tip_age = 4000s (3600 < 4000 <= 5400: routine PoW variance, still before session exp=1770003500? Adjust exp!)
    # Let's open at now=1770000000 with tip_age=3500 (Class 1 OK: 3500 <= 3600), then advance wall clock by +500s -> tip_age=4000!
    ch_stale = copy.deepcopy(ch)
    ch_stale["now"] = ch["tip_header_time"] + 4000  # tip_age = 4000s!
    ch_stale["clock_watermark"] = ch_stale["now"] - 10
    ch_stale["credible_utc_interval"] = [ch_stale["now"] - 10, ch_stale["now"] + 10]
    # Re-open cleanly on ch with tip_age=3500 so exp covers ch_stale["now"]!
    ch_open = copy.deepcopy(ch)
    ch_open["now"] = ch["tip_header_time"] + 3500
    ch_open["clock_watermark"] = ch_open["now"] - 10
    ch_open["credible_utc_interval"] = [ch_open["now"] - 10, ch_open["now"] + 10]
    j2 = FencedJournal(h32("j-s511-2"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    open_p2 = {**open_p, "nonce": h32("s511-open-n2"), "iat": ch_open["now"] - 10, "exp": ch_open["now"] + 3500}
    r_open2 = v.verify_session_open(sl.sign_envelope(open_p2, [k_r["sk"]]), {"grants": [grant["grant"]]}, ChainView(ch_open), j2, ecfg)
    assert r_open2.verdict == "ADMIT", f"Open2 failed: {r_open2}"
    tok2, sid2 = r_open2.details["bearer_token"], r_open2.details["session_id"]

    # POSITIVE EXPLOIT at tip_age = 4000s:
    # 1. Recipient/Issuer emergency close via verify_session_open(op="close") -> REFUSED CHAIN_TIP_STALE!
    close_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "close", "session_id": sid2, "slot_binding": "slot-1",
        "nonce": h32("s511-close-n"), "iat": ch_stale["now"] - 10, "exp": ch_stale["now"] + 300,
    }
    r_close = v.verify_session_open(sl.sign_envelope(close_p, [k_g["sk"]]), {"grants": [grant["grant"]]}, ChainView(ch_stale), j2, ecfg)
    assert r_close.verdict == "REFUSE" and r_close.refusal_code == "CHAIN_TIP_STALE", f"Expected CHAIN_TIP_STALE on close, got {r_close}"
    # 2. Owner emergency close via verify_owner_command(session-terminate) -> REFUSED CHAIN_TIP_STALE!
    term_cmd = sl.sign_envelope({
        "type": "seallink-owner-command/1", "network": "main", "genesis": GENESIS,
        "owner": "id/alice", "target_executor": "id/alice", "level": 1, "command": "session-terminate",
        "arguments": {"session_id": sid2, "reason": "compromised_token"},
        "nonce": h32("s511-term-n"), "iat": ch_stale["now"] - 10, "exp": ch_stale["now"] + 300,
    }, [k_dev["sk"]])
    r_term = v.verify_owner_command(
        term_cmd, dev_proof, False, ChainView(ch_stale),
        trust_root_pin=alice["pin"], owner_manifest=alice_man, journal=j2, expected_target_executor="id/alice",
    )
    assert r_term.verdict == "REFUSE" and r_term.refusal_code == "CHAIN_TIP_STALE", f"Expected CHAIN_TIP_STALE on session-terminate, got {r_term}"
    # 3. MEANWHILE stolen bearer token STILL ADMITS mail/read (Class 2, 5400s) and exfiltrates messages!
    r_exfil = v.verify_bearer_session(
        tok2, "slot-1", ChainView(ch_stale), j2,
        grant_env=grant["grant"], action="mail/read", target="mailbox:id/alice:work",
        arguments={"folder": "Inbox", "message_id": "secret-1", "max_bytes": "1024"},
        actual_message_meta={"folder": "Inbox", "size_bytes": 100}, executor_cfg=ecfg,
    )
    assert r_exfil.verdict == "ADMIT", f"Expected Class-2 mail/read ADMIT while close locked out, got {r_exfil}"

    # HONEST CONTROL: once tip_age drops to 3500s (<= 3600s), op="close" ADMITS and immediately blocks mail/read!
    r_close_ok = v.verify_session_open(
        sl.sign_envelope({**close_p, "nonce": h32("s511-close-ok"), "iat": ch_open["now"] - 10, "exp": ch_open["now"] + 300}, [k_g["sk"]]),
        {"grants": [grant["grant"]]}, ChainView(ch_open), j2, ecfg,
    )
    assert r_close_ok.verdict == "ADMIT"
    r_after_close = v.verify_bearer_session(
        tok2, "slot-1", ChainView(ch_stale), j2,
        grant_env=grant["grant"], action="mail/read", target="mailbox:id/alice:work",
        arguments={"folder": "Inbox", "message_id": "secret-2", "max_bytes": "1024"},
        actual_message_meta={"folder": "Inbox", "size_bytes": 100}, executor_cfg=ecfg,
    )
    assert r_after_close.verdict == "REFUSE" and r_after_close.refusal_code == "SESSION_INVALID"
    print("  [PASS] H-S5-11 CONFIRMED (Class I): At tip_age=4000s, BOTH op='close' and session-terminate refused CHAIN_TIP_STALE while stolen bearer token ADMITTED mail/read; control closed cleanly at 3500s.")


def test_h_s5_12_and_nb_s5_01_session_open() -> None:
    print("=== H-S5-12 (op='close' fails on expired/revoked grant; extend K2 seal gap) & NB-S5-01 (verify_session_open dup manifest-head) ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000)
    k_o, k_g, k_e, k_s = kp("s512-o"), kp("s512-g"), kp("s512-e"), kp("s512-s")
    k_a1, k_as1 = kp("s512-a1"), kp("s512-as1")
    k_a2, k_as2 = kp("s512-a2"), kp("s512-as2")
    seal1 = make_seal_utxo(ch, "s512-s1", k_as1, h=749000)
    seal2 = make_seal_utxo(ch, "s512-s2", k_as2, h=749000)
    ae1 = {"type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice", "salt": h32("s512-sa1"), "key": k_a1["pk"], "label": "k1", "seal": seal1}
    ae2 = {"type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice", "salt": h32("s512-sa2"), "key": k_a2["pk"], "label": "k2", "seal": seal2}
    salt_a = h32("s512-mseed")
    root_a, proofs_a = sl.build_salted_set_merkle([ae1, ae2], depth=16, mask_seed=bytes.fromhex(salt_a))
    head_a = {"type": "seallink-set-head/1", "network": "main", "owner": "id/alice", "set_kind": "auth", "seq": 1, "merkle_root": root_a}
    proof_a1 = {"head": head_a, "entry": ae1, "proof": proofs_a[sl.signing_digest(ae1).hex()]}
    proof_a2 = {"head": head_a, "entry": ae2, "proof": proofs_a[sl.signing_digest(ae2).hex()]}

    # Provider id/mhost so NB-S5-01 triggers when recipient == issuer on hosted mailbox
    k_op, k_gp = kp("s512-op"), kp("s512-gp")
    prov_man = _make_manifest("id/mhost", 1, receipt_key=k_e["pk"])
    prov = register_actor(ch, "id/mhost", k_op, k_gp, manifest=prov_man)
    alice_man = _make_manifest(
        "id/alice", 1,
        sets={"auth": {"seq": 1, "sha256": sl.content_addr(head_a)}},
        providers=[{"service_type": "mail", "label": "work", "provider": prov["pin"]}],
    )
    alice = register_actor(ch, "id/alice", k_o, k_g, manifest=alice_man)
    ecfg = {"name": "id/mhost", "key": k_e["pk"], "pin": prov["pin"], "mailbox_bindings": {"mailbox:id/alice:work": alice["pin"]}}

    # Grant with not_after_unix = 1770001000 (matching session exp!)
    grant = add_seal_and_grant(
        ch, "s512-g",
        issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=k_s,
        recipient={"mode": "name", **alice["pin"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        not_after_unix=1770001000,
    )
    j = FencedJournal(h32("j-s512"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    open_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "open", "slot_binding": "slot-1", "quotas": [],
        "nonce": h32("s512-open"), "iat": 1769999950, "exp": 1770001000,
    }
    bun1 = {"grants": [grant["grant"]], "recipient_manifest": alice_man, "recipient_auth_proof": proof_a1, "manifests": {"id/alice": alice_man}}
    r_open = v.verify_session_open(sl.sign_envelope(open_p, [k_a1["sk"]]), bun1, ChainView(ch), j, ecfg)
    assert r_open.verdict == "ADMIT", f"Open failed: {r_open}"
    sid = r_open.details["session_id"]
    tok = r_open.details["bearer_token"]

    # NB-S5-01 check on verify_session_open: recipient == issuer emitted 2 identical manifest-heads!
    mh_so = [e for e in j.entries if e["kind"] == "manifest-head"]
    assert len(mh_so) == 2 and mh_so[0]["body"] == mh_so[1]["body"], f"Expected NB-S5-01 dup manifest-head on session_open, got {j.entries}"

    # Part 3: op="extend" signed by second sets.auth key K2 (seal2) preserves seal1 only -> spending seal2 does NOT halt session!
    ext_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "extend", "session_id": sid, "slot_binding": "slot-1", "quotas": [],
        "nonce": h32("s512-ext"), "iat": 1769999960, "exp": 1770001000,
    }
    bun2 = {**bun1, "recipient_auth_proof": proof_a2}
    r_ext = v.verify_session_open(sl.sign_envelope(ext_p, [k_a2["sk"]]), bun2, ChainView(ch), j, ecfg)
    assert r_ext.verdict == "ADMIT", f"Extend by K2 failed: {r_ext}"
    ch_sp2 = copy.deepcopy(ch)
    spend_seal_utxo(ch_sp2, seal2, k_as2, label="s512-sp2", confirmed_h=750000)
    r_use_after_sp2 = v.verify_bearer_session(
        tok, "slot-1", ChainView(ch_sp2), j,
        grant_env=grant["grant"], presented_manifests={"id/alice": alice_man},
        action="mail/read", target="mailbox:id/alice:work",
        arguments={"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        actual_message_meta={"folder": "Inbox", "size_bytes": 100}, executor_cfg=ecfg,
    )
    assert r_use_after_sp2.verdict == "ADMIT", "Confirmed K2 seal2 spend does not halt session (only opener seal1 tracked)"
    # Control: spending opener seal1 DOES immediately halt session!
    ch_sp1 = copy.deepcopy(ch)
    spend_seal_utxo(ch_sp1, seal1, k_as1, label="s512-sp1", confirmed_h=750000)
    r_use_after_sp1 = v.verify_bearer_session(
        tok, "slot-1", ChainView(ch_sp1), copy.deepcopy(j),
        grant_env=grant["grant"], presented_manifests={"id/alice": alice_man},
        action="mail/read", target="mailbox:id/alice:work",
        arguments={"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        actual_message_meta={"folder": "Inbox", "size_bytes": 100}, executor_cfg=ecfg,
    )
    assert r_use_after_sp1.verdict == "REFUSE" and r_use_after_sp1.refusal_code == "SESSION_INVALID"

    # Part 1 POSITIVE DEFECT: Advance time to 1770001050 (past BOTH session exp=1770001000 AND grant.not_after_unix=1770001000!)
    # SPEC-06:193 mandates fresh op="close" on expired non-closed session returns ADMIT; actual returns REFUSE(GRANT_WINDOW_CLOSED)!
    ch_exp = copy.deepcopy(ch)
    set_tip(ch_exp, 750002, now=1770001050)
    close_exp_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "close", "session_id": sid, "slot_binding": "slot-1",
        "nonce": h32("s512-cl-exp"), "iat": 1770001010, "exp": 1770002000,
    }
    r_cl_exp = v.verify_session_open(sl.sign_envelope(close_exp_p, [k_a1["sk"]]), bun1, ChainView(ch_exp), j, ecfg)
    assert r_cl_exp.verdict == "REFUSE" and r_cl_exp.refusal_code == "GRANT_WINDOW_CLOSED", f"Expected GRANT_WINDOW_CLOSED, got {r_cl_exp}"
    assert j.sessions_by_id[sid]["closed"] is False

    # Control: when session expired (exp=1770000500) while backing grant NOT expired (not_after_unix=1770005000), op="close" ADMITS!
    grant_long = add_seal_and_grant(
        ch, "s512-glong",
        issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=kp("s512-sl"),
        recipient={"mode": "name", **alice["pin"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        not_after_unix=1770005000,
    )
    j_ctl = FencedJournal(h32("j-s512-ctl"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    op_short = {**open_p, "proof_path": [grant_long["proof_entry"]], "exp": 1770000500, "nonce": h32("s512-os")}
    r_os = v.verify_session_open(sl.sign_envelope(op_short, [k_a1["sk"]]), {**bun1, "grants": [grant_long["grant"]]}, ChainView(ch), j_ctl, ecfg)
    assert r_os.verdict == "ADMIT"
    ch_mid = copy.deepcopy(ch)
    set_tip(ch_mid, 750001, now=1770000600)
    r_cl_ok = v.verify_session_open(
        sl.sign_envelope({**close_exp_p, "proof_path": [grant_long["proof_entry"]], "session_id": r_os.details["session_id"], "nonce": h32("s512-cl-ok"), "iat": 1770000550, "exp": 1770002000}, [k_a1["sk"]]),
        {**bun1, "grants": [grant_long["grant"]]}, ChainView(ch_mid), j_ctl, ecfg,
    )
    assert r_cl_ok.verdict == "ADMIT" and j_ctl.sessions_by_id[r_os.details["session_id"]]["closed"] is True

    # Part 2 Control: op="close" targeting unknown session_id with fresh manifest writes 0 entries (DEFENDED!)
    j_unk = FencedJournal(h32("j-s512-unk"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_unk = v.verify_session_open(
        sl.sign_envelope({**close_exp_p, "proof_path": [grant_long["proof_entry"]], "session_id": h32("unknown-sid"), "nonce": h32("s512-unk"), "iat": 1769999950, "exp": 1770002000}, [k_a1["sk"]]),
        {**bun1, "grants": [grant_long["grant"]]}, ChainView(ch), j_unk, ecfg,
    )
    assert r_unk.verdict == "REFUSE" and r_unk.refusal_code == "SESSION_INVALID" and j_unk.pos == 0
    print("  [PASS] H-S5-12 CONFIRMED (Class I): op='close' refused GRANT_WINDOW_CLOSED on expired grant (contradicting SPEC-06:193), K2 extend seal2 untracked, unknown sid 0 writes; NB-S5-01 confirmed on verify_session_open (2 dup manifest-heads).")


def test_h_s5_13() -> None:
    print("=== H-S5-13: session-terminate semantics (unknown sid, expired sid, cross-scope nonce overwrite, disabled module) ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000)
    k_o, k_g, k_r, k_e, k_s, k_dev, k_ds = kp("s513-o"), kp("s513-g"), kp("s513-r"), kp("s513-e"), kp("s513-s"), kp("s513-d"), kp("s513-ds")
    dev_seal = make_seal_utxo(ch, "s513-ds", k_ds, h=749000)
    dev_entry = {
        "type": "seallink-device-entry/1", "network": "main", "owner": "id/alice", "salt": h32("s513-dsalt"),
        "key": k_dev["pk"], "label": "dev", "ceiling": 2, "presence": "declared", "seal": dev_seal,
    }
    _, dev_proof, dev_pin = make_set_proof(ch, "id/alice", "devices", dev_entry, seq=1, salt_label="s513-dev")
    alice_man = _make_manifest("id/alice", 1, sets={"devices": dev_pin}, receipt_key=k_e["pk"])
    alice = register_actor(ch, "id/alice", k_o, k_g, manifest=alice_man)
    ecfg = {"name": "id/alice", "key": k_e["pk"], "pin": alice["pin"], "self_hosted": True}
    grant = add_seal_and_grant(
        ch, "s513-g", issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=k_s,
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
    )
    j = FencedJournal(h32("j-s513"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    shared_nonce = h32("s513-shared-nonce")
    open_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [grant["proof_entry"]],
        "op": "open", "slot_binding": "slot-1", "quotas": [],
        "nonce": shared_nonce, "iat": 1769999950, "exp": 1770001000,
    }
    r_open = v.verify_session_open(sl.sign_envelope(open_p, [k_r["sk"]]), {"grants": [grant["grant"]]}, ChainView(ch), j, ecfg)
    assert r_open.verdict == "ADMIT"
    sid = r_open.details["session_id"]
    assert j.nonces[(grant["grant_id"], shared_nonce)] == sid

    # (1) session-terminate using SAME nonce == open.payload.nonce on EXPIRED session -> ADMITS, closes session, overwrites (grant_id, nonce) -> cmd_id, replays cleanly!
    ch_exp = copy.deepcopy(ch)
    set_tip(ch_exp, 750002, now=1770001200)
    cmd_p = {
        "type": "seallink-owner-command/1", "network": "main", "genesis": GENESIS,
        "owner": "id/alice", "target_executor": "id/alice", "level": 1, "command": "session-terminate",
        "arguments": {"session_id": sid, "reason": "expire_cleanup"},
        "nonce": shared_nonce, "iat": 1770001100, "exp": 1770002000,
    }
    cmd_env = sl.sign_envelope(cmd_p, [k_dev["sk"]])
    r_term = v.verify_owner_command(
        cmd_env, dev_proof, False, ChainView(ch_exp),
        trust_root_pin=alice["pin"], owner_manifest=alice_man, journal=j, expected_target_executor="id/alice",
    )
    assert r_term.verdict == "ADMIT" and j.sessions_by_id[sid]["closed"] is True
    assert j.nonces[(grant["grant_id"], shared_nonce)] == sl.object_id(cmd_p)
    # Replay persisted entries succeeds cleanly (no JOURNAL_LOST!)
    jr = FencedJournal.replay_persisted_entries(
        j.journal_id, j.entries, chain_scope=CHAIN_SCOPE, witness_pos=j.pos, witness_commitment=j.commitment, enabled_modules=ALL_OPTIONAL_MODULES,
    )
    assert jr.check_continuity() is None and jr.sessions_by_id[sid]["closed"] is True

    # (2) session-terminate targeting unknown session_id -> ADMIT (idempotent owner command, writes nonce, 0 session-state)
    cmd_unk = sl.sign_envelope({**cmd_p, "arguments": {"session_id": h32("nonexistent"), "reason": "cleanup"}, "nonce": h32("s513-unk-n")}, [k_dev["sk"]])
    r_unk = v.verify_owner_command(
        cmd_unk, dev_proof, False, ChainView(ch_exp),
        trust_root_pin=alice["pin"], owner_manifest=alice_man, journal=j, expected_target_executor="id/alice",
    )
    assert r_unk.verdict == "ADMIT" and j.entries[-1]["kind"] == "nonce"

    # (3) Disabled "bearer-sessions" + malformed session-terminate schema -> ACTION_UNSUPPORTED at Step 7b BEFORE WIRE_MEMBER!
    v_nob = make_verifier(enabled_modules=frozenset({"core"}))
    bad_cmd = {"payload": {"type": "seallink-owner-command/1", "command": "session-terminate", "bogus": 1}, "signatures": {}}
    r_dis = v_nob.verify_owner_command(
        bad_cmd, dev_proof, False, ChainView(ch_exp),
        trust_root_pin=alice["pin"], owner_manifest=alice_man, journal=j, expected_target_executor="id/alice",
    )
    assert r_dis.verdict == "REFUSE" and r_dis.refusal_code == "ACTION_UNSUPPORTED"
    print("  [PASS] H-S5-13 VERIFIED: expired session closes cleanly (ADMIT), shared nonce overwrites (grant_id,nonce) without replay break, unknown sid returns idempotent ADMIT, disabled module refuses ACTION_UNSUPPORTED pre-schema.")


def test_h_s5_14_and_h_s5_08_bearer() -> None:
    print("=== H-S5-14: (1) Multi-cap bearer session self-bricking incl. op='halt', (2) 96-line session-use WIRE_SIZE, (3) bundle.runtime_config_sha256 ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000)
    k_o, k_g, k_r, k_e, k_s = kp("s514-o"), kp("s514-g"), kp("s514-r"), kp("s514-e"), kp("s514-s")
    alice = register_actor(ch, "id/alice", k_o, k_g)
    cfg_sha = h32("agent-cfg-v1")
    ecfg = {
        "name": "id/alice", "key": k_e["pk"], "pin": alice["pin"],
        "station_slot_bindings": {"station:id/alice:slot1": [alice["pin"]]},
        "runtime_config_sha256": cfg_sha,
    }
    cinfo = _make_contract_and_assents(ch, "s514", alice=alice, k_ga=k_g, k_rcpt=k_r, cfg_sha=cfg_sha)

    q_starts = {"kind": "seallink/count", "resource": "station:id/alice:slot1", "unit": "starts", "window": "term", "max": "5"}
    q_dur = {"kind": "seallink/duration", "resource": "station:id/alice:slot1", "unit": "seconds", "window": "term", "max": "600"}
    q_calls = {"kind": "seallink/count", "resource": "station:id/alice:slot1", "unit": "calls", "window": "term", "max": "10"}
    q_cost = {"kind": "seallink/cost", "resource": "station:id/alice:slot1", "unit": "usd_micros", "window": "term", "max": "50000"}

    # Multi-capability grant: [agent/session(starts+duration), agent/tool(calls+cost)] on station:id/alice:slot1
    g_multi = add_seal_and_grant(
        ch, "s514-multi",
        issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=k_s,
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[
            {"action": "agent/session", "target": "station:id/alice:slot1", "quotas": [q_starts, q_dur]},
            {"action": "agent/tool", "target": "station:id/alice:slot1", "quotas": [q_calls, q_cost]},
        ],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        contract_id=cinfo["contract_id"],
    )
    j = FencedJournal(h32("j-s514"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    open_p = {
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [g_multi["proof_entry"]],
        "op": "open", "slot_binding": "slot-1", "quotas": [q_starts, q_dur, q_calls, q_cost],
        "nonce": h32("s514-open"), "iat": 1769999950, "exp": 1770003000,
    }
    bun = {"grants": [g_multi["grant"]], "contract": cinfo["contract"], "contract_assents": cinfo["assents"], "assent_anchors": cinfo["assent_anchors"]}
    r_open = v.verify_session_open(sl.sign_envelope(open_p, [k_r["sk"]]), bun, ChainView(ch), j, ecfg)
    assert r_open.verdict == "ADMIT", f"Multi-cap session open failed: {r_open}"
    tok = r_open.details["bearer_token"]

    # POSITIVE DEFECT 1A: agent/session op="start" PERMANENTLY BRICKED (QUOTA_EXCEEDED) by agent/tool's seallink/cost!
    pos_before = j.pos
    r_start = v.verify_bearer_session(
        tok, "slot-1", ChainView(ch), j,
        grant_env=g_multi["grant"], contract_env=cinfo["contract"],
        action="agent/session", target="station:id/alice:slot1",
        arguments={"op": "start", "session_slot": "slot1", "config_sha256": cfg_sha, "max_wall_sec": "60"},
        executor_cfg=ecfg,
    )
    assert r_start.verdict == "REFUSE" and r_start.refusal_code == "QUOTA_EXCEEDED"
    assert j.pos == pos_before  # H-S5-08: 0 journal writes on refusal!

    # POSITIVE DEFECT 1B: EMERGENCY agent/session op="halt" ALSO PERMANENTLY BRICKED (QUOTA_EXCEEDED) by seallink/cost!
    r_halt = v.verify_bearer_session(
        tok, "slot-1", ChainView(ch), j,
        grant_env=g_multi["grant"], contract_env=cinfo["contract"],
        action="agent/session", target="station:id/alice:slot1",
        arguments={"op": "halt", "session_slot": "slot1", "config_sha256": cfg_sha},
        executor_cfg=ecfg,
    )
    assert r_halt.verdict == "REFUSE" and r_halt.refusal_code == "QUOTA_EXCEEDED"

    # POSITIVE DEFECT 1C: agent/tool ALSO PERMANENTLY BRICKED (QUOTA_EXCEEDED) by agent/session's seallink/duration!
    raw_in = b'{"q":"hello"}'
    r_tool = v.verify_bearer_session(
        tok, "slot-1", ChainView(ch), j,
        grant_env=g_multi["grant"], contract_env=cinfo["contract"],
        action="agent/tool", target="station:id/alice:slot1",
        arguments={"tool_name": "search", "input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "1024", "max_cost": "100"},
        raw_input_bytes=raw_in, executor_cfg=ecfg,
    )
    assert r_tool.verdict == "REFUSE" and r_tool.refusal_code == "QUOTA_EXCEEDED"

    # HONEST CONTROL: single-capability agent/session grant (without seallink/cost) ADMITS BOTH start AND emergency halt!
    g_single = add_seal_and_grant(
        ch, "s514-single",
        issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=kp("s514-s2"),
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[{"action": "agent/session", "target": "station:id/alice:slot1", "quotas": [q_starts, q_dur]}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        contract_id=cinfo["contract_id"],
    )
    j_ctl = FencedJournal(h32("j-s514-ctl"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_op_s = v.verify_session_open(
        sl.sign_envelope({**open_p, "proof_path": [g_single["proof_entry"]], "quotas": [q_starts, q_dur], "nonce": h32("s514-os")}, [k_r["sk"]]),
        {"grants": [g_single["grant"]], "contract": cinfo["contract"], "contract_assents": cinfo["assents"], "assent_anchors": cinfo["assent_anchors"]}, ChainView(ch), j_ctl, ecfg,
    )
    assert r_op_s.verdict == "ADMIT"
    tok_s = r_op_s.details["bearer_token"]
    assert v.verify_bearer_session(
        tok_s, "slot-1", ChainView(ch), j_ctl, grant_env=g_single["grant"], contract_env=cinfo["contract"],
        action="agent/session", target="station:id/alice:slot1",
        arguments={"op": "start", "session_slot": "slot1", "config_sha256": cfg_sha, "max_wall_sec": "60"},
        executor_cfg=ecfg,
    ).verdict == "ADMIT"
    assert v.verify_bearer_session(
        tok_s, "slot-1", ChainView(ch), j_ctl, grant_env=g_single["grant"], contract_env=cinfo["contract"],
        action="agent/session", target="station:id/alice:slot1",
        arguments={"op": "halt", "session_slot": "slot1", "config_sha256": cfg_sha},
        executor_cfg=ecfg,
    ).verdict == "ADMIT"

    # ALSO POSITIVE DEFECT 1D: Standard [mail/list, mail/read(seallink/bytes)] bearer session bricks mail/list!
    ecfg_m = {"name": "id/alice", "key": k_e["pk"], "pin": alice["pin"], "self_hosted": True}
    q_bytes = {"kind": "seallink/bytes", "resource": "mailbox:id/alice:work", "unit": "bytes", "window": "term", "max": "100000"}
    g_mail = add_seal_and_grant(
        ch, "s514-mail", issuer_pin=alice["pin"], issuer_sk=k_g["sk"], seal_kp=kp("s514-sm"),
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[
            {"action": "mail/list", "target": "mailbox:id/alice:work"},
            {"action": "mail/read", "target": "mailbox:id/alice:work", "quotas": [q_bytes]},
        ],
        executor={"name": ecfg_m["name"], "key": ecfg_m["key"]},
    )
    j_m = FencedJournal(h32("j-s514-m"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_om = v.verify_session_open(
        sl.sign_envelope({**open_p, "proof_path": [g_mail["proof_entry"]], "quotas": [q_bytes], "nonce": h32("s514-om")}, [k_r["sk"]]),
        {"grants": [g_mail["grant"]]}, ChainView(ch), j_m, ecfg_m,
    )
    assert r_om.verdict == "ADMIT"
    r_mlist = v.verify_bearer_session(
        r_om.details["bearer_token"], "slot-1", ChainView(ch), j_m,
        grant_env=g_mail["grant"], action="mail/list", target="mailbox:id/alice:work",
        arguments={"folder": "Inbox", "page": 0}, executor_cfg=ecfg_m,
    )
    assert r_mlist.verdict == "REFUSE" and r_mlist.refusal_code == "QUOTA_EXCEEDED", f"Expected mail/list bricked, got {r_mlist}"

    # POSITIVE DEFECT (2): 96-line schema-valid session-use exceeds JournalEntry 65,536 B ceiling -> WIRE_SIZE!
    j_96 = FencedJournal(h32("j-s514-96"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    long_kind = "com." + ("a" * 60) + "." + ("b" * 60) + "/k1"  # 128 chars == maxLength QuotaKindStr
    long_res = "r" * 254  # +2 digits = 256 chars == maxLength
    long_unit = "u" * 64  # == maxLength
    debits_96 = []
    for i in range(32):
        for acct in ("session", "own", "row"):
            ln = {
                "account": acct, "grant_id": h32("g96"), "quota_kind": long_kind,
                "resource": f"{long_res}{i:02d}", "unit": long_unit,
                "window": "seconds:9999999999", "bucket_id": "sec:9007199254740991",
                "amount": "18446744073709551615",
            }
            if acct == "row":
                ln["row_ordinal"] = 1
            debits_96.append(ln)
    assert len(debits_96) == 96
    su_96_body = {
        "session_id": h32("sid96"), "grant_id": h32("g96"), "action": "mail/read",
        "recorded_at": 1770000000, "debits": debits_96,
    }
    su_96_entry = {
        "type": "seallink-journal-entry/1", "journal_id": j_96.journal_id, "pos": 1,
        "prev_commitment": j_96.commitment, "kind": "session-use", "body": su_96_body,
    }
    assert sv.validate_against_schema("invocation.schema.json#/$defs/JournalEntry", su_96_entry) is None
    raw_len = len(sl.jcs_encode(su_96_entry))
    assert raw_len > 65536, f"Expected > 65536 B, got {raw_len}"
    try:
        j_96.append("session-use", su_96_body)
        raise AssertionError("96-line >65536B session-use must refuse WIRE_SIZE!")
    except ValueError as e:
        assert str(e) == "WIRE_SIZE"
    # Control: 32 debits (1 account) with same max-length strings fits <= 65536 B and succeeds!
    j_96.append("session-use", {**su_96_body, "debits": debits_96[:32]})

    # DEFENDED (3): bundle.runtime_config_sha256 cannot substitute for missing/mismatched executor_cfg.runtime_config_sha256!
    ecfg_nocfg = {k: val for k, val in ecfg.items() if k != "runtime_config_sha256"}
    j_cfg = FencedJournal(h32("j-s514-cfg"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_sub = v.verify_session_open(
        sl.sign_envelope({**open_p, "proof_path": [g_single["proof_entry"]], "quotas": [q_starts, q_dur], "nonce": h32("s514-sub")}, [k_r["sk"]]),
        {"grants": [g_single["grant"]], "contract": cinfo["contract"], "contract_assents": cinfo["assents"], "assent_anchors": cinfo["assent_anchors"], "runtime_config_sha256": cfg_sha},
        ChainView(ch), j_cfg, ecfg_nocfg,
    )
    assert r_sub.verdict == "REFUSE" and r_sub.refusal_code == "CONTRACT_CONFIG_MISMATCH" and j_cfg.pos == 0
    print(f"  [PASS] H-S5-14 CONFIRMED (Class I): [agent/session, agent/tool] self-bricked start/halt/tool & [mail/list, mail/read(bytes)] bricked mail/list; 96-line session-use ({raw_len} B) refused WIRE_SIZE; bundle.runtime_config_sha256 substitution DEFENDED.")


if __name__ == "__main__":
    test_h_s5_11()
    test_h_s5_12_and_nb_s5_01_session_open()
    test_h_s5_13()
    test_h_s5_14_and_h_s5_08_bearer()
    print("ALL PART 4 TESTS PASSED!")
