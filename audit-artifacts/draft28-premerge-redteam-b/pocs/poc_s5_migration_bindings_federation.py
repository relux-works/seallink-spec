#!/usr/bin/env python3
"""Phase-2 empirical verification: Surface S5 Part 5 (Migration, Bindings, Federation, Remaining H-S5-08, NB-S5-03)."""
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
    make_autonomous_origin,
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


def _make_manifest(
    owner_name: str,
    seq: int,
    *,
    sets: dict | None = None,
    providers: list | None = None,
    receipt_key: str | None = None,
    actions: list[str] | None = None,
) -> dict:
    m: dict = {"type": "seallink-manifest/1", "network": "main", "owner": owner_name, "seq": seq}
    if sets:
        m["sets"] = sets
    if providers:
        m["providers"] = providers
    if receipt_key is not None:
        m["service"] = {
            "service_type": "mail",
            "actions": actions or ["mail/read", "mail/list", "mail/send"],
            "receipt_key": receipt_key,
            "endpoint": f"https://{owner_name.replace('/', '-')}.example.com/seallink",
        }
    return m


def _build_migration_bundle(
    ch: dict,
    label: str,
    *,
    holder: dict,
    k_gh: dict,
    src: dict,
    k_src_rcpt: dict,
    dest: dict,
    k_dest_rcpt: dict,
    src_pos: int,
    pred_seals: list[dict],
    seq_f: int = 1,
    seq_d: int = 1,
    hints: dict[str, str] | None = None,
) -> tuple[dict, dict]:
    mid = h32(f"mid:{label}")
    src_comm = h32(f"scomm:{label}")
    inv = {
        "migration_id": mid,
        "holder_name": holder["name"],
        "service_type": "mail",
        "label": "primary",
        "items": [{"path": "mail/inbox.mbox", "sha256": h32(f"mbox:{label}"), "size_bytes": "128", "media_type": "application/mbox"}],
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv)).hex()
    mp = {
        "type": "seallink-migration/1",
        "network": "main",
        "genesis": GENESIS,
        "migration_id": mid,
        "holder": holder["pin"],
        "service_type": "mail",
        "label": "primary",
        "source_executor": src["pin"],
        "dest_executor": dest["pin"],
        "journal_pos": src_pos,
        "journal_commitment": src_comm,
        "inventory_sha256": inv_sha,
        "outstanding_exposure": [],
        "issued_at": ch["now"] - 30,
    }
    mig_env = sl.sign_envelope(mp, [k_src_rcpt["sk"]])
    fsp = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "statement_kind": "migration-fence",
        "issuer": src["pin"],
        "seq": seq_f,
        "not_before": ch["now"] - 60,
        "not_after": ch["now"] + 50000,
        "subject": {
            "migration_id": mid,
            "holder": holder["pin"],
            "dest_executor": dest["pin"],
            "source_journal_pos": src_pos,
            "source_journal_commitment": src_comm,
            "inventory_sha256": inv_sha,
            "predecessor_grant_seals": pred_seals,
        },
    }
    f_stmt = sl.sign_envelope(fsp, [k_src_rcpt["sk"]])
    h_assent = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": GENESIS,
            "target_type": "seallink-migration/1",
            "target_id": sl.object_id(mp),
            "party_id": "holder",
            "party_role": "holder",
            "party_name": holder["name"],
            "issued_at": ch["now"] - 60,
            "expires_at": ch["now"] + 3600,
            "nonce": h32(f"ha:{label}"),
        },
        [k_gh["sk"]],
    )
    dsp = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "statement_kind": "migration-accept",
        "issuer": dest["pin"],
        "seq": seq_d,
        "not_before": ch["now"] - 60,
        "not_after": ch["now"] + 50000,
        "subject": {
            "migration_id": mid,
            "holder": holder["pin"],
            "source_executor": src["pin"],
            "inventory_sha256": inv_sha,
            "fencing_statement_id": sl.object_id(fsp),
        },
    }
    d_stmt = sl.sign_envelope(dsp, [k_dest_rcpt["sk"]])
    eb: dict = {
        "inventory": inv,
        "source_journal_pos": src_pos,
        "source_journal_commitment": src_comm,
        "fencing_statement": f_stmt,
        "holder_assent": h_assent,
        "dest_accept_stmt": d_stmt,
    }
    if hints is not None:
        eb["predecessor_seal_spend_hints"] = hints
    return mig_env, eb


def test_h_s5_15() -> None:
    print("=== H-S5-15: verify_migration(activate) spend hints, >256, non-canonical vout, absent_from_utxo, source_journal_pos==0 ===")
    v = make_verifier(operator_min_depth=3)
    ch = make_chain(tip_h=750000, now=1770000000)
    k_ho, k_hg = kp("m15-ho"), kp("m15-hg")
    k_so, k_sg, k_sr = kp("m15-so"), kp("m15-sg"), kp("m15-sr")
    k_do, k_dg, k_dr = kp("m15-do"), kp("m15-dg"), kp("m15-dr")

    src_man = _make_manifest("id/src15", 1, receipt_key=k_sr["pk"])
    dest_man = _make_manifest("id/dst15", 1, receipt_key=k_dr["pk"])
    src = register_actor(ch, "id/src15", k_so, k_sg, manifest=src_man)
    dest = register_actor(ch, "id/dst15", k_do, k_dg, manifest=dest_man)
    holder_man = _make_manifest(
        "id/hld15", 1,
        providers=[{"service_type": "mail", "label": "primary", "provider": dest["pin"]}],
    )
    holder = register_actor(ch, "id/hld15", k_ho, k_hg, manifest=holder_man)
    mans = {"id/src15": src_man, "id/dst15": dest_man, "id/hld15": holder_man}

    # Unrelated Profile-W confirmed tx (does NOT spend any seal)
    k_unrel = kp("m15-unrel")
    unrel_txid, _ = add_funding_tx(ch, "m15-unrel-tx", 749900, k_unrel["pk33"])

    # (a) Hint pointing to non-spending Profile-W tx on an unspent seal -> REFUSE(SERVICE_MIGRATION_INVALID)
    k_p1 = kp("m15-p1")
    seal_unspent = make_seal_utxo(ch, "m15-s1", k_p1, h=749800)
    op1 = f"{seal_unspent['txid']}:{seal_unspent['vout']}"
    mig_a, eb_a = _build_migration_bundle(
        ch, "a", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_unspent], hints={op1: unrel_txid},
    )
    j = FencedJournal(h32("j-m15-a"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_a = v.verify_migration(mig_a, eb_a, j, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_a.verdict == "REFUSE" and r_a.refusal_code == "SERVICE_MIGRATION_INVALID" and j.pos == 0

    # (b) Bare absent_from_utxo=True (without spent_by_txid or valid spending tx hint) -> REFUSE(SERVICE_MIGRATION_INVALID)
    ch_abs = copy.deepcopy(ch)
    ch_abs["txs"][seal_unspent["txid"]]["outputs"]["0"]["absent_from_utxo"] = True
    mig_b, eb_b = _build_migration_bundle(
        ch_abs, "b", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_unspent],
    )
    r_b = v.verify_migration(mig_b, eb_b, j, ChainView(ch_abs), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_b.verdict == "REFUSE" and r_b.refusal_code == "SERVICE_MIGRATION_INVALID"

    # (c) Hint disagreeing with chain's spent_by_txid -> REFUSE(SERVICE_MIGRATION_INVALID)
    k_p2 = kp("m15-p2")
    seal_spent = make_seal_utxo(ch, "m15-s2", k_p2, h=749800)
    real_sp_txid = spend_seal_utxo(ch, seal_spent, k_p2, label="m15-sp2", confirmed_h=749950)
    op2 = f"{seal_spent['txid']}:{seal_spent['vout']}"
    mig_c, eb_c = _build_migration_bundle(
        ch, "c", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_spent], hints={op2: unrel_txid},
    )
    r_c = v.verify_migration(mig_c, eb_c, j, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_c.verdict == "REFUSE" and r_c.refusal_code == "SERVICE_MIGRATION_INVALID"

    # (d) Shallow spend (depth 1 < operator_min_depth=3) -> REFUSE(SERVICE_MIGRATION_INVALID)
    k_p3 = kp("m15-p3")
    seal_shallow = make_seal_utxo(ch, "m15-s3", k_p3, h=749800)
    sh_sp = spend_seal_utxo(ch, seal_shallow, k_p3, label="m15-sp3", confirmed_h=750000)
    op3 = f"{seal_shallow['txid']}:{seal_shallow['vout']}"
    mig_d, eb_d = _build_migration_bundle(
        ch, "d", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_shallow], hints={op3: sh_sp},
    )
    r_d = v.verify_migration(mig_d, eb_d, j, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_d.verdict == "REFUSE" and r_d.refusal_code == "SERVICE_MIGRATION_INVALID"

    # (e) > 256 hints AND non-canonical vout "00" -> REFUSE(SERVICE_MIGRATION_INVALID)
    over_hints = {f"{h32(f'h{i}')}:0": real_sp_txid for i in range(257)}
    mig_e1, eb_e1 = _build_migration_bundle(
        ch, "e1", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_spent],
    )
    r_e1 = v.verify_migration(
        mig_e1, eb_e1, j, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"],
        predecessor_seal_spend_hints=over_hints,
    )
    assert r_e1.verdict == "REFUSE" and r_e1.refusal_code == "SERVICE_MIGRATION_INVALID"
    r_e2 = v.verify_migration(
        mig_e1, eb_e1, j, ChainView(ch), mans, mode="activate", local_executor_pin=dest["pin"],
        predecessor_seal_spend_hints={f"{seal_spent['txid']}:00": real_sp_txid},
    )
    assert r_e2.verdict == "REFUSE" and r_e2.refusal_code == "SERVICE_MIGRATION_INVALID"

    # (f) Honest cold-node activation using valid hint (with spent_by_txid omitted on output) at source_journal_pos == 0 -> ADMIT!
    ch_cold = copy.deepcopy(ch)
    del ch_cold["txs"][seal_spent["txid"]]["outputs"]["0"]["spent_by_txid"]
    mig_ok0, eb_ok0 = _build_migration_bundle(
        ch_cold, "ok0", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_spent], seq_f=1, seq_d=1, hints={op2: real_sp_txid},
    )
    r_ok0 = v.verify_migration(mig_ok0, eb_ok0, j, ChainView(ch_cold), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_ok0.verdict == "ADMIT", f"Honest pos=0 activate failed: {r_ok0}"

    # Back-to-back distinct migration_id with source_journal_pos == 0 MUST REFUSE (monotonicity handles 0 properly, not falsy!)
    mig_dup0, eb_dup0 = _build_migration_bundle(
        ch_cold, "dup0", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=0, pred_seals=[seal_spent], seq_f=2, seq_d=2, hints={op2: real_sp_txid},
    )
    r_dup0 = v.verify_migration(mig_dup0, eb_dup0, j, ChainView(ch_cold), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_dup0.verdict == "REFUSE" and r_dup0.refusal_code == "SERVICE_MIGRATION_INVALID"

    # Control: advancing source_journal_pos to 1 -> ADMIT!
    mig_ok1, eb_ok1 = _build_migration_bundle(
        ch_cold, "ok1", holder=holder, k_gh=k_hg, src=src, k_src_rcpt=k_sr, dest=dest, k_dest_rcpt=k_dr,
        src_pos=1, pred_seals=[seal_spent], seq_f=2, seq_d=2, hints={op2: real_sp_txid},
    )
    r_ok1 = v.verify_migration(mig_ok1, eb_ok1, j, ChainView(ch_cold), mans, mode="activate", local_executor_pin=dest["pin"])
    assert r_ok1.verdict == "ADMIT", f"Honest pos=1 activate failed: {r_ok1}"
    print("  [PASS] H-S5-15 VERIFIED SECURE (Class III): All 6 migration attacks defended (hint spoof, absent_from_utxo, disagreeing hint, shallow spend, >256/non-canonical vout, back-to-back pos=0); cold-node valid hint & pos=1 control ADMITTED.")


def test_h_s5_16() -> None:
    print("=== H-S5-16: station_slot_bindings []/{} fail-closed, self-ownership without pin, mailbox_bindings owner_policy (C-S5-04) ===")
    v = make_verifier()
    ch = make_chain(tip_h=750000, now=1770000000)
    k_ao, k_ag, k_bo, k_bg, k_r, k_e, k_s = (
        kp("s516-ao"), kp("s516-ag"), kp("s516-bo"), kp("s516-bg"), kp("s516-r"), kp("s516-e"), kp("s516-s")
    )
    alice = register_actor(ch, "id/alice16", k_ao, k_ag)
    bob = register_actor(ch, "id/bob16", k_bo, k_bg)

    # Contract for agent/tool
    k_cseal = kp("s516-cseal")
    cseal = make_seal_utxo(ch, "s516-cs", k_cseal, h=749000)
    contract = {
        "type": "seallink-contract/1", "network": "main", "genesis": GENESIS,
        "profile": "agent/v1", "contract_salt": h32("s516-csalt"),
        "parties": [
            {"party_id": "owner", "role": "issuer", "name_pin": alice["pin"], "signing_policy": {"m": 1, "pks": [k_ag["pk"]]}},
            {"party_id": "agent", "role": "recipient", "signing_policy": {"m": 1, "pks": [k_r["pk"]]}},
        ],
        "window": {"not_before_height": 749000, "not_after_height": 755000},
        "clause_commitments": [sl.clause_commit(h32("s516-cl"), {"text": "Terms"})],
        "seal": cseal,
    }
    cid = sl.object_id(contract)
    at = ch["block_times"][str(749800)]
    a1 = sl.sign_envelope({
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid,
        "party_id": "owner", "party_role": "issuer", "party_name": alice["name"],
        "issued_at": at - 60, "expires_at": at + 200000, "nonce": h32("s516-a1"),
    }, [k_ag["sk"]])
    a2 = sl.sign_envelope({
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid,
        "party_id": "agent", "party_role": "recipient",
        "issued_at": at - 60, "expires_at": at + 200000, "nonce": h32("s516-a2"),
    }, [k_r["sk"]])
    assent_anchors = {}
    for pid_a, aenv in (("owner", a1), ("agent", a2)):
        kf = kp(f"s516-kf-{pid_a}")
        ftx, fspk = add_funding_tx(ch, f"s516-f-{pid_a}", 749700, kf["pk33"])
        atx = h32(f"s516-a01-{pid_a}")
        op_h = sl.encode_opreturn(0x01, sl.content_addr(aenv)).hex()
        add_confirmed_tx(ch, atx, 749800, {"0": {"script_pubkey_hex": op_h, "value_sat": 0}},
                         inputs=[make_segwit_input(ftx, 0, witness_extra=[kf["pk33"]], prevout_script_pubkey_hex=fspk)], opreturn_hex=op_h)
        assent_anchors[pid_a] = atx

    # (1) station_slot_bindings = {} and {target: []} MUST fail closed on BOTH admit_and_reserve AND verify_bearer_session!
    # Also self-ownership (executor.name == alice.name) WITHOUT executor_cfg.pin MUST fail closed!
    q_calls = {"kind": "seallink/count", "resource": "station:id/alice16:s1", "unit": "calls", "window": "term", "max": "5"}
    g_st = add_seal_and_grant(
        ch, "s516-st", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=k_s,
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[{"action": "agent/tool", "target": "station:id/alice16:s1", "quotas": [q_calls]}],
        executor={"name": "id/alice16", "key": k_e["pk"]},
        contract_id=cid,
    )
    raw_in = b'{"x":1}'
    inv_st = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "agent/tool", "target": "station:id/alice16:s1",
        "arguments": {"tool_name": "ping", "input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "512"},
        "executor": {"name": "id/alice16", "key": k_e["pk"]},
        "proof_path": [g_st["proof_entry"]],
        "nonce": h32("s516-n1"), "iat": 1769999950, "exp": 1770001000,
    }, [k_r["sk"]])
    bun_st = {"grants": [g_st["grant"]], "contract": contract, "contract_assents": [a1, a2], "assent_anchors": assent_anchors}

    # (1a) Empty dict station_slot_bindings={} + pin set -> MUST refuse GRANT_TARGET_UNAUTHORIZED (does NOT fall through to self-ownership!)
    ecfg_empty_map = {"name": "id/alice16", "key": k_e["pk"], "pin": alice["pin"], "station_slot_bindings": {}}
    # (1b) Empty list station_slot_bindings={target: []} + pin set -> MUST refuse GRANT_TARGET_UNAUTHORIZED!
    ecfg_empty_lst = {"name": "id/alice16", "key": k_e["pk"], "pin": alice["pin"], "station_slot_bindings": {"station:id/alice16:s1": []}}
    # (1c) No station_slot_bindings AND NO pin (only name == alice) -> MUST refuse GRANT_TARGET_UNAUTHORIZED!
    ecfg_nopin = {"name": "id/alice16", "key": k_e["pk"]}
    for bad_ecfg in (ecfg_empty_map, ecfg_empty_lst, ecfg_nopin):
        jt = FencedJournal(h32(f"j-s516-{id(bad_ecfg)}"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
        rr = v.admit_and_reserve(inv_st, bun_st, ChainView(ch), jt, bad_ecfg, raw_input_bytes=raw_in)
        assert rr.verdict == "REFUSE" and rr.refusal_code == "GRANT_TARGET_UNAUTHORIZED", f"Expected GRANT_TARGET_UNAUTHORIZED for {bad_ecfg}, got {rr}"

    # Honest control: explicit station_slot_bindings={[alice.pin]} ADMITS admit_and_reserve & session_open!
    ecfg_ok_st = {"name": "id/alice16", "key": k_e["pk"], "pin": alice["pin"], "station_slot_bindings": {"station:id/alice16:s1": [alice["pin"]]}}
    j_ok_st = FencedJournal(h32("j-s516-okst"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    assert v.admit_and_reserve(inv_st, bun_st, ChainView(ch), j_ok_st, ecfg_ok_st, raw_input_bytes=raw_in).verdict == "ADMIT"

    # Also test verify_bearer_session with station_slot_bindings={} and {target: []}:
    open_st = sl.sign_envelope({
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "id/alice16", "key": k_e["pk"]},
        "proof_path": [g_st["proof_entry"]], "op": "open", "slot_binding": "slot-1",
        "quotas": [q_calls], "nonce": h32("s516-ost"), "iat": 1769999950, "exp": 1770003000,
    }, [k_r["sk"]])
    r_op = v.verify_session_open(open_st, bun_st, ChainView(ch), j_ok_st, ecfg_ok_st)
    assert r_op.verdict == "ADMIT"
    tok_st = r_op.details["bearer_token"]
    for bad_ecfg in (ecfg_empty_map, ecfg_empty_lst, ecfg_nopin):
        rb = v.verify_bearer_session(
            tok_st, "slot-1", ChainView(ch), j_ok_st, grant_env=g_st["grant"], contract_env=contract,
            action="agent/tool", target="station:id/alice16:s1",
            arguments={"tool_name": "ping", "input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "512"},
            raw_input_bytes=raw_in, executor_cfg=bad_ecfg,
        )
        assert rb.verdict == "REFUSE" and rb.refusal_code == "GRANT_TARGET_UNAUTHORIZED"
    assert v.verify_bearer_session(
        tok_st, "slot-1", ChainView(ch), j_ok_st, grant_env=g_st["grant"], contract_env=contract,
        action="agent/tool", target="station:id/alice16:s1",
        arguments={"tool_name": "ping", "input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "512"},
        raw_input_bytes=raw_in, executor_cfg=ecfg_ok_st,
    ).verdict == "ADMIT"

    # (2) H-S5-16 LIVE CLASS I + C-S5-04: mailbox_bindings makes owner_policy OPTIONAL (19704: `if "owner_policy" in mb_bind:`),
    # matching SPEC-06:30,173 & PROFILE-mail-v1:63 but violating SPEC-06:208 -> Namecoin ownership transfer (same name+reg,
    # new owner_policy) takes over Alice's hosted mailbox at id/bob16!
    # Transfer id/alice16 from P_alice -> P_buyer (same registration, new owner_policy + new grant key + manifest pinning id/bob16):
    k_buy_o, k_buy_g = kp("s516-buy-o"), kp("s516-buy-g")
    alice_man_buy = _make_manifest(
        "id/alice16", 1,
        providers=[{"service_type": "mail", "label": "work", "provider": bob["pin"]}],
    )
    buy_owner_pol = {"kind": "key", "pk": k_buy_o["pk33"]}
    nrec_tr = sv.make_name_history(
        "id/alice16", alice["reg"], alice["owner_pol"],
        {"v": 1, "link": {"grant": k_ag["pk"]}},
        first_height=748000, update_height=749000,
        extra_updates=[
            {
                "txid": h32("s516-transfer-1"),
                "confirmed_height": 749650,
                "owner_policy": buy_owner_pol,
                "value": {"v": 1, "link": {"grant": k_buy_g["pk"]}, "m": {"h": sl.content_addr(alice_man_buy), "s": 1}},
            },
            {
                "txid": h32("s516-transfer-2"),
                "confirmed_height": 749700,
                "owner_policy": buy_owner_pol,
                "value": {"v": 1, "link": {"grant": k_buy_g["pk"]}, "m": {"h": sl.content_addr(alice_man_buy), "s": 1}},
            },
        ],
    )
    ch["names"]["id/alice16"] = nrec_tr
    for u in nrec_tr["updates"]:
        h_u = u["confirmed_height"]
        bt_u = ch["block_times"][str(h_u)]
        u["block_hash"] = bhash(h_u)
        u["block_time"] = bt_u
        ch["txs"][u["txid"]] = {
            "confirmed_height": h_u, "block_hash": bhash(h_u), "block_time": bt_u,
            "inputs": [], "outputs": {str(u["vout"]): {"script_pubkey_hex": u["output_script_hex"], "value_sat": 1000}},
        }
    buyer_pin = {"name": "id/alice16", "registration": alice["reg"], "owner_policy": buy_owner_pol}
    g_buy = add_seal_and_grant(
        ch, "s516-mb-buy", issuer_pin=buyer_pin, issuer_sk=k_buy_g["sk"], seal_kp=kp("s516-sm"),
        recipient={"mode": "key", "key": k_r["pk"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice16:work"}],
        executor={"name": "id/bob16", "key": k_e["pk"]},
    )
    inv_mb = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/alice16:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": "id/bob16", "key": k_e["pk"]},
        "proof_path": [g_buy["proof_entry"]],
        "nonce": h32("s516-nmb"), "iat": 1769999950, "exp": 1770001000,
    }, [k_r["sk"]])
    bun_mb = {"grants": [g_buy["grant"]], "manifests": {"id/alice16": alice_man_buy}}

    # POSITIVE EXPLOIT: Mailbox provisioned with (name, registration) ONLY (per SPEC-06:30,173 & PROFILE-mail-v1:63) ->
    # Buyer after name transfer ADMITS mail/read on Alice's mailbox!
    ecfg_mb_regonly = {
        "name": "id/bob16", "key": k_e["pk"], "pin": bob["pin"],
        "mailbox_bindings": {"mailbox:id/alice16:work": {"name": alice["pin"]["name"], "registration": alice["pin"]["registration"]}},
    }
    jm_exp = FencedJournal(h32("j-mb-exp"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_takeover = v.admit_and_reserve(inv_mb, bun_mb, ChainView(ch), jm_exp, ecfg_mb_regonly, actual_message_meta={"folder": "Inbox", "size_bytes": 100})
    assert r_takeover.verdict == "ADMIT", f"Expected takeover ADMIT with (name,reg) binding, got {r_takeover}"

    # PAIRED HONEST CONTROL: Mailbox provisioned with Alice's full NamePin (incl. original owner_policy, per SPEC-06:208) ->
    # Buyer is BLOCKED with GRANT_TARGET_UNAUTHORIZED!
    ecfg_mb_fullpin = {
        "name": "id/bob16", "key": k_e["pk"], "pin": bob["pin"],
        "mailbox_bindings": {"mailbox:id/alice16:work": alice["pin"]},
    }
    jm_ctl = FencedJournal(h32("j-mb-ctl"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_blocked = v.admit_and_reserve(inv_mb, bun_mb, ChainView(ch), jm_ctl, ecfg_mb_fullpin, actual_message_meta={"folder": "Inbox", "size_bytes": 100})
    assert r_blocked.verdict == "REFUSE" and r_blocked.refusal_code == "GRANT_TARGET_UNAUTHORIZED", f"Expected GRANT_TARGET_UNAUTHORIZED, got {r_blocked}"
    print("  [PASS] H-S5-16 CONFIRMED (Class I + Class II C-S5-04): station_slot_bindings []/{} & missing pin DEFENDED; mailbox_bindings optional owner_policy (19704) + SPEC-06:30,173/PROFILE-mail-v1:63 allows post-transfer mailbox takeover (ADMIT), while full NamePin (SPEC-06:208) blocks (GRANT_TARGET_UNAUTHORIZED).")


def _make_ward_origin_3of3(ch: dict, label: str, *, origin_issuer: dict, k_oi_cred: dict, ward_name: str, k_wo: dict, k_wg: dict) -> dict:
    """Create a schema-valid agent ward origin with 3 active guardians and quorums routine_read=1, delegation=2."""
    k_disp = kp(f"disp:{label}")
    k_arb = kp(f"arb:{label}")
    k_chal = kp(f"chal:{label}")
    k_bseal = kp(f"wbseal:{label}")
    k_sseal = kp(f"wsseal:{label}")
    k_init = kp(f"winit:{label}")

    bind_seal = make_seal_utxo(ch, f"wob:{label}", k_bseal, h=747950)
    status_seal = make_seal_utxo(ch, f"wos:{label}", k_sseal, h=747950)

    # Roster seal & 3 vacant slot UTXOs locked to both_of_2(disposer, arbiter)
    both_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k_disp["pk33"], k_arb["pk33"])}
    both_spk, both_ws = sl.compile_script_policy(both_pol)
    k_rf = kp(f"wrf:{label}")
    rf_tx, rf_spk = add_funding_tx(ch, f"wrf:{label}", 747940, k_rf["pk33"])
    roster_txid = h32(f"wroster:{label}")
    add_confirmed_tx(
        ch, roster_txid, 747950,
        {
            "0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000},
            "1": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000},
            "2": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000},
            "3": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000},
            "4": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000},
        },
        inputs=[make_segwit_input(rf_tx, 0, witness_extra=[k_rf["pk33"]], prevout_script_pubkey_hex=rf_spk)],
    )
    roster_seal = {"txid": roster_txid, "vout": 0, "script_policy": both_pol}
    rec_seal = {"txid": roster_txid, "vout": 4, "script_policy": both_pol}

    # Register 3 independent guardians
    guardians = []
    slots_spec = []
    init_disc = {}
    for i in (1, 2, 3):
        k_go, k_gg = kp(f"wg{i}o:{label}"), kp(f"wg{i}g:{label}")
        g_act = register_actor(ch, f"id/g{i}-{label}", k_go, k_gg, first_h=747900, upd_h=747920)
        salt = h32(f"gsalt{i}:{label}")
        slots_spec.append({
            "slot": i,
            "initial_guardian_commitment": sl.clause_commit(salt, g_act["pin"]),
            "vacant_utxo": {"txid": roster_txid, "vout": i},
        })
        init_disc[str(i)] = {"salt_hex": salt}
        guardians.append({"slot": i, "actor": g_act, "k_g": k_gg, "k_seal": kp(f"wgs{i}:{label}")})

    iss_pin_role = {**origin_issuer["pin"], "role_policy": {"m": 1, "pks": [k_oi_cred["pk"]]}}
    subj_owner_pol = {"kind": "key", "pk": k_wo["pk33"]}
    orig_p = {
        "type": "seallink-origin/1", "network": "main", "genesis": GENESIS,
        "origin_class": "agent", "issuer": iss_pin_role, "request_sha256": h32(f"wreq:{label}"),
        "subject_initial_key": k_init["pk"], "binding_seal": bind_seal, "status_seal": status_seal,
        "claims": {
            "intended_name": ward_name, "intended_owner_policy": subj_owner_pol, "config_sha256": h32(f"wcfg:{label}"),
        },
        "guardian_policy": {
            "revision": 1, "revision_size": 3,
            "disposer_pk": k_disp["pk33"], "arbiter_pk": k_arb["pk33"], "challenger_pk": k_chal["pk33"],
            "roster_seal": roster_seal, "appointment_delay_blocks": 10,
            "quorums": {
                "routine_read": {"num": 1, "den": 3, "min": 1},
                "effect_grant": {"num": 2, "den": 3, "min": 2},
                "contract_assent": {"num": 2, "den": 3, "min": 2},
                "custody_change": {"num": 3, "den": 3, "min": 3},
            },
            "slots": slots_spec,
        },
        "name_recovery": {
            "mode": "dual_party_delayed",
            "disposer_pk": k_disp["pk33"],
            "arbiter_pk": k_arb["pk33"],
            "delay_blocks": 144,
            "recovery_seal": rec_seal,
        },
    }
    orig_env = sl.sign_envelope(orig_p, [k_oi_cred["sk"]])
    oid = sl.object_id(orig_p)
    fo_tx, fo_spk = add_funding_tx(ch, f"wo09:{label}", 747970, k_bseal["pk33"])
    orig_anc_txid = h32(f"wo09:{label}")
    opr09 = sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex()
    add_confirmed_tx(
        ch, orig_anc_txid, 747980,
        {"0": {"script_pubkey_hex": opr09, "value_sat": 0}},
        inputs=[make_segwit_input(fo_tx, 0, witness_extra=[k_bseal["pk33"]], prevout_script_pubkey_hex=fo_spk)],
        opreturn_hex=opr09,
    )
    ward_actor = register_actor(ch, ward_name, k_wo, k_wg, first_h=748000, upd_h=748050, origin_id=oid)
    nb_obj = {
        "type": "seallink-name-binding/1", "network": "main", "genesis": GENESIS,
        "origin_id": oid, "seq": 1, "binding_mode": "initial",
        "name": ward_name, "registration": ward_actor["reg"], "owner_policy": subj_owner_pol,
    }
    opr0c = sl.encode_opreturn(0x0C, sl.content_addr(nb_obj), reg_txid_hex=ward_actor["reg"]["txid"], reg_vout=ward_actor["reg"]["vout"]).hex()
    nb_txid = spend_seal_utxo(ch, bind_seal, k_bseal, label=f"wnb:{label}", confirmed_h=748010, opreturn_hex=opr0c)

    # Activate all 3 guardians via 0x12 spending vacant_utxo[i] + 0x01 incoming guardian assents
    guard_recs = []
    guard_assents = []
    guard_assent_anchors = {}
    h_init = 748020
    t_init = ch["block_times"][str(h_init)]
    for g in guardians:
        i = g["slot"]
        act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_disp["pk33"], g["k_seal"]["pk33"])}
        act_spk, _ = sl.compile_script_policy(act_pol)
        grec_p = {
            "type": "seallink-guardian/1", "network": "main", "genesis": GENESIS,
            "activation_mode": "initial", "origin_id": oid, "issuer": iss_pin_role,
            "slot": i, "revision": 1, "guardian": g["actor"]["pin"],
            "prev_outpoint": {"txid": roster_txid, "vout": i},
            "active_vout": 0, "active_policy": act_pol, "term": {"mode": "indefinite"},
        }
        grec_env = sl.sign_envelope(grec_p, [k_oi_cred["sk"]])
        gid_r = sl.object_id(grec_p)
        ga_env = sl.sign_envelope({
            "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
            "target_type": "seallink-guardian/1", "target_id": gid_r,
            "party_id": f"guardian-{i}", "party_role": "guardian", "party_name": g["actor"]["name"],
            "issued_at": t_init - 100, "expires_at": t_init + 100000, "nonce": h32(f"ga{i}:{label}"),
        }, [g["k_g"]["sk"]])
        # Anchor incoming guardian assent via 0x01 at h_init - 5
        kf_a = kp(f"gaf{i}:{label}")
        fa_tx, fa_spk = add_funding_tx(ch, f"gaf{i}:{label}", h_init - 10, kf_a["pk33"])
        ga_anc = h32(f"ga01-{i}:{label}")
        op01 = sl.encode_opreturn(0x01, sl.content_addr(ga_env)).hex()
        add_confirmed_tx(
            ch, ga_anc, h_init - 5, {"0": {"script_pubkey_hex": op01, "value_sat": 0}},
            inputs=[make_segwit_input(fa_tx, 0, witness_extra=[kf_a["pk33"]], prevout_script_pubkey_hex=fa_spk)],
            opreturn_hex=op01,
        )
        # Spend vacant_utxo[i] with 0x12 creating active_vout=0 locked to act_pol
        act_tx = h32(f"g12-{i}:{label}")
        op12 = sl.encode_opreturn(0x12, sl.content_addr(grec_env)).hex()
        sig_der = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
        add_confirmed_tx(
            ch, act_tx, h_init,
            {"0": {"script_pubkey_hex": act_spk.hex(), "value_sat": 1000}, "1": {"script_pubkey_hex": op12, "value_sat": 0}},
            inputs=[{
                "prev_txid": roster_txid, "prev_vout": i, "script_sig_hex": "",
                "witness": ["", sig_der, sig_der, both_ws.hex()],
                "prevout_script_pubkey_hex": both_spk.hex(),
            }],
            opreturn_hex=op12,
        )
        ch["txs"][roster_txid]["outputs"][str(i)]["spent_by_txid"] = act_tx
        guard_recs.append(grec_env)
        guard_assents.append(ga_env)
        guard_assent_anchors[gid_r] = ga_anc

    bundle = {
        "origin": orig_env, "origin_anchor_txid": orig_anc_txid,
        "name_binding": nb_obj, "name_binding_txid": nb_txid,
        "guardian_records": guard_recs, "initial_guardian_disclosures": init_disc,
        "guardian_assents": guard_assents, "guardian_assent_anchors": guard_assent_anchors,
    }
    return {"origin_id": oid, "origin_bundle": bundle, "ward_actor": ward_actor, "guardians": guardians}


def test_h_s5_17_and_h_s5_18_and_h_s5_08_fed() -> None:
    print("=== H-S5-17 (Fed defenses), H-S5-18 (D28-FORK-9 order & p anchor), H-S5-08 (Fed overlay isolation) ===")
    ch = make_chain(tip_h=750000, now=1770000000)
    k_oio, k_oig, k_oic = kp("f-oio"), kp("f-oig"), kp("f-oic")
    oi = register_actor(ch, "id/reg-fed", k_oio, k_oig, extra_link={"cred": k_oic["pk"]}, first_h=747000, upd_h=747100)
    v = make_verifier(trusted_origin_issuer_pins=[{"name": oi["name"], "registration": oi["reg"]}])

    # Owner Alice with L2 device (for Phase 2 approve-pii-disclosure) & Peer Bob + Ended Peer Eve
    k_ao, k_ag, k_dev, k_ds, k_e = kp("f-ao"), kp("f-ag"), kp("f-dev"), kp("f-ds"), kp("f-e")
    k_bo, k_bg = kp("f-bo"), kp("f-bg")
    dev_seal = make_seal_utxo(ch, "f-dseal", k_ds, h=749000)
    dev_entry = {
        "type": "seallink-device-entry/1", "network": "main", "owner": "id/alice-f", "salt": h32("f-dsalt"),
        "key": k_dev["pk"], "label": "l2dev", "ceiling": 2, "presence": "declared", "seal": dev_seal,
    }
    _, dev_proof_s1, dev_pin_s1 = make_set_proof(ch, "id/alice-f", "devices", dev_entry, seq=1, salt_label="f-dev1")
    alice_man_1 = _make_manifest("id/alice-f", 1, sets={"devices": dev_pin_s1}, receipt_key=k_e["pk"])
    alice = register_actor(ch, "id/alice-f", k_ao, k_ag, manifest=alice_man_1)
    bob = register_actor(ch, "id/bob-f", k_bo, k_bg)

    # Ended recipient Eve for H-S5-08 Phase-2 overlay isolation test
    eve_orig = make_autonomous_origin(
        ch, "eve-f", origin_issuer=oi, origin_issuer_cred_sk=k_oic["sk"],
        subject_name="id/eve-f", subject_owner_kp=kp("f-eo"), subject_grant_kp=kp("f-eg"), ended=True,
    )
    eve = eve_orig["subject_actor"]

    # Base federation policy
    disc_fields = {"email": h32("alice@example.com"), "phone": h32("+15551234567")}
    pol_p1 = {
        "trust_root_pin": alice["pin"],
        "local_executor": {"name": "id/alice-f", "key": k_e["pk"]},
        "trusted_peers": ["id/bob-f"],
        "max_screening_cap": 5,
    }
    pol_p2 = {
        "trust_root_pin": alice["pin"],
        "local_executor": {"name": "id/alice-f", "key": k_e["pk"]},
        "trusted_peers": ["id/bob-f", "id/eve-f"],
        "disclosure_fields": disc_fields,
    }

    # --- H-S5-17(a): Phase 1 AND Phase 2 after prior_store_lost -> BOTH REFUSE(QUOTA_EXCEEDED)! ---
    q_cnt = {"kind": "seallink/count", "resource": "mailbox:id/alice-f:work", "unit": "messages", "window": "term", "max": "5"}
    bob_rcpt = {"mode": "name", **bob["pin"]}
    eve_rcpt = {"mode": "name", **eve["pin"]}
    g_p1 = add_seal_and_grant(
        ch, "f-p1", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp1"),
        recipient=bob_rcpt,
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_cnt]}],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
        not_before_h=749800, not_after_h=755000,
    )
    g_p2 = add_seal_and_grant(
        ch, "f-p2", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp2"),
        recipient=bob_rcpt,
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_cnt]}],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
        not_before_h=749800, not_after_h=755000,
    )

    def _make_p2_cmd(gid: str, rcpt_name: str, nonce_lbl: str, signer_sk: bytes = k_dev["sk"]) -> dict:
        fsha = sl.pii_disclosure_digest("id/alice-f", rcpt_name, "id/alice-f", disc_fields)
        return sl.sign_envelope({
            "type": "seallink-owner-command/1", "network": "main", "genesis": GENESIS,
            "owner": "id/alice-f", "target_executor": "id/alice-f", "level": 2,
            "command": "approve-pii-disclosure",
            "arguments": {"grant_id": gid, "recipient_name": rcpt_name, "fields_sha256": fsha, "route_mode": "direct"},
            "nonce": h32(nonce_lbl), "iat": 1769999950, "exp": 1770001000,
        }, [signer_sk])

    # Recover journal with prior_store_lost=True and boundary_height=749990 >= nb=749800
    ew_fl = {"journal_id": h32("j-f-lost"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_lost = FencedJournal(h32("j-f-lost"), external_witness=ew_fl, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    fenced_t = ch["block_times"][str(749990)] - 7201
    j_lost.append(
        "recovery",
        {
            "prev_write_token": 1, "new_write_token": 2, "fenced_at": fenced_t,
            "prior_store_lost": True, "boundary_height": 749990,
            "block_hash": bhash(749990), "boundary_header_time": ch["block_times"][str(749990)],
        },
        chain=ChainView(ch),
    )
    assert j_lost.prior_store_lost is True and j_lost.recovery_boundary_cleared is True
    r_p1_lost = v.verify_federation_disclosure(
        pol_p1, {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": g_p1["issuance_txid"]},
        g_p1["grant"], ChainView(ch), journal=j_lost,
    )
    assert r_p1_lost.verdict == "REFUSE" and r_p1_lost.refusal_code == "QUOTA_EXCEEDED"
    cmd_p2_lost = _make_p2_cmd(g_p2["grant_id"], "id/bob-f", "cmd-p2-lost")
    r_p2_lost = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/bob-f", "issuance_txid": g_p2["issuance_txid"],
            "route_hops": [{"actor": "id/bob-f", "role": "recipient"}],
            "approval_command": cmd_p2_lost, "device_proof": dev_proof_s1,
        },
        g_p2["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_lost,
    )
    assert r_p2_lost.verdict == "REFUSE" and r_p2_lost.refusal_code == "QUOTA_EXCEEDED"

    # Honest control (clean journal): BOTH Phase 1 and Phase 2 ADMIT!
    j_ok = FencedJournal(h32("j-f-ok"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_p1_ok = v.verify_federation_disclosure(
        pol_p1, {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": g_p1["issuance_txid"]},
        g_p1["grant"], ChainView(ch), journal=j_ok,
    )
    assert r_p1_ok.verdict == "ADMIT", f"Honest P1 failed: {r_p1_ok}"
    # Cross-phase reuse of g_p1 in Phase 2 -> REFUSE(FEDERATION_POLICY_DENIED), 0 writes (H-S5-08)!
    pos_x = j_ok.pos
    r_xphase = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/bob-f", "issuance_txid": g_p1["issuance_txid"],
            "route_hops": [{"actor": "id/bob-f", "role": "recipient"}],
            "approval_command": _make_p2_cmd(g_p1["grant_id"], "id/bob-f", "cmd-xphase"), "device_proof": dev_proof_s1,
        },
        g_p1["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_ok,
    )
    assert r_xphase.verdict == "REFUSE" and r_xphase.refusal_code == "FEDERATION_POLICY_DENIED" and j_ok.pos == pos_x

    # --- H-S5-17(b): Phase 2 multi-cap [mail/read, agent/brief] -> REFUSE(FEDERATION_POLICY_DENIED)! ---
    g_p2_multi = add_seal_and_grant(
        ch, "f-p2-multi", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp2m"),
        recipient=bob_rcpt,
        capabilities=[
            {"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_cnt]},
            {"action": "agent/brief", "target": "station:id/alice-f:s1", "quotas": [
                {"kind": "seallink/count", "resource": "station:id/alice-f:s1", "unit": "briefs", "window": "term", "max": "5"}
            ]},
        ],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
    )
    r_p2_m = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/bob-f", "issuance_txid": g_p2_multi["issuance_txid"],
            "route_hops": [{"actor": "id/bob-f", "role": "recipient"}],
            "approval_command": _make_p2_cmd(g_p2_multi["grant_id"], "id/bob-f", "cmd-p2m"), "device_proof": dev_proof_s1,
        },
        g_p2_multi["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_ok,
    )
    assert r_p2_m.verdict == "REFUSE" and r_p2_m.refusal_code == "FEDERATION_POLICY_DENIED"

    # --- H-S5-17(c): Phase 1 repeated 4-tuple [max=10, max=3] under max_screening_cap=5 -> REFUSE(FEDERATION_POLICY_DENIED)! ---
    q_10 = {**q_cnt, "max": "10"}
    q_3 = {**q_cnt, "max": "3"}
    g_p1_rep = add_seal_and_grant(
        ch, "f-p1-rep", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp1r"),
        recipient=bob_rcpt,
        capabilities=[
            {"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_10]},
            {"action": "mail/list", "target": "mailbox:id/alice-f:work", "quotas": [q_3]},
        ],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
    )
    r_p1_rep = v.verify_federation_disclosure(
        pol_p1, {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": g_p1_rep["issuance_txid"]},
        g_p1_rep["grant"], ChainView(ch), journal=j_ok,
    )
    assert r_p1_rep.verdict == "REFUSE" and r_p1_rep.refusal_code == "FEDERATION_POLICY_DENIED"
    # Honest control [max=5, max=3] -> ADMIT!
    g_p1_rep_ok = add_seal_and_grant(
        ch, "f-p1-repok", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp1rok"),
        recipient=bob_rcpt,
        capabilities=[
            {"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_cnt]},
            {"action": "mail/list", "target": "mailbox:id/alice-f:work", "quotas": [q_3]},
        ],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
    )
    assert v.verify_federation_disclosure(
        pol_p1, {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": g_p1_rep_ok["issuance_txid"]},
        g_p1_rep_ok["grant"], ChainView(ch), journal=j_ok,
    ).verdict == "ADMIT"

    # --- H-S5-17(d): Phase 1 multi-cap ward grant [mail/read, agent/brief] with only 1-of-3 (routine_read) quorum -> REFUSE(GUARDIAN_QUORUM_UNMET)! ---
    ward = _make_ward_origin_3of3(ch, "wf17", origin_issuer=oi, k_oi_cred=k_oic, ward_name="id/ward17", k_wo=kp("w17-o"), k_wg=kp("w17-g"))
    # Sanity check ward origin resolves as ward
    ws_chk, werr_chk = v.verify_origin_and_status(ward["origin_bundle"], ChainView(ch))
    assert werr_chk is None and ws_chk is not None and ws_chk["capacity"] == "ward", f"Ward setup failed: {werr_chk}"

    def _make_ward_grant(label: str, num_approvals: int) -> dict:
        k_sw = kp(f"ws:{label}")
        seal_txid = h32(f"wseal:{label}")
        ftx, fspk = add_funding_tx(ch, f"wfs:{label}", 749790, k_sw["pk33"])
        spol = {"kind": "key", "pk": k_sw["pk33"]}
        sspk, _ = sl.compile_script_policy(spol)
        lpol = {"kind": "key", "pk": k_sw["pk33"]}
        lspk, _ = sl.compile_script_policy(lpol)
        add_confirmed_tx(
            ch, seal_txid, 749800,
            {"0": {"script_pubkey_hex": sspk.hex(), "value_sat": 1000}, "1": {"script_pubkey_hex": lspk.hex(), "value_sat": 1000}},
            inputs=[make_segwit_input(ftx, 0, witness_extra=[k_sw["pk33"]], prevout_script_pubkey_hex=fspk)],
        )
        gp_w = {
            "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
            "issuer": ward["ward_actor"]["pin"],
            "recipient": bob_rcpt,
            "executor": {"name": "id/alice-f", "key": k_e["pk"]},
            "capabilities": [
                {"action": "mail/read", "target": "mailbox:id/ward17:work", "quotas": [
                    {"kind": "seallink/count", "resource": "mailbox:id/ward17:work", "unit": "messages", "window": "term", "max": "5"}
                ]},
                {"action": "agent/brief", "target": "station:id/ward17:s1", "quotas": [
                    {"kind": "seallink/count", "resource": "station:id/ward17:s1", "unit": "briefs", "window": "term", "max": "5"}
                ]},
            ],
            "not_before_height": 749800, "not_after_height": 755000, "recent_block": bhash(749800),
            "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": seal_txid, "vout": 0, "script_policy": spol}},
            "guardian_context": {"origin_id": ward["origin_id"], "ward_name": "id/ward17", "revision": 1, "event_class": "effect_grant"},
        }
        gid_w = sl.object_id(gp_w)
        genv = sl.sign_guardian_envelope(
            gp_w,
            [
                {"slot": g["slot"], "revision": 1, "guardian_name": g["actor"]["name"], "signers": [g["k_g"]["sk"]]}
                for g in ward["guardians"][:num_approvals]
            ],
        )
        iss_c = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(genv), "grant_id": gid_w, "type": "seallink-issuance/1"}).hex()
        anc_tx = h32(f"wanc:{label}")
        op01 = sl.encode_opreturn(0x01, iss_c).hex()
        add_confirmed_tx(
            ch, anc_tx, 749802, {"0": {"script_pubkey_hex": op01, "value_sat": 0}},
            inputs=[make_segwit_input(seal_txid, 1, witness_extra=[k_sw["pk33"]], prevout_script_pubkey_hex=lspk.hex())],
            opreturn_hex=op01,
        )
        ch["txs"][seal_txid]["outputs"]["1"]["spent_by_txid"] = anc_tx
        return {"grant": genv, "grant_id": gid_w, "issuance_txid": anc_tx}

    pol_w = {
        "trust_root_pin": ward["ward_actor"]["pin"],
        "local_executor": {"name": "id/alice-f", "key": k_e["pk"]},
        "trusted_peers": ["id/bob-f"],
        "max_screening_cap": 5,
    }
    wg_1 = _make_ward_grant("wg1", 1)
    r_w1 = v.verify_federation_disclosure(
        pol_w,
        {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": wg_1["issuance_txid"], "issuer_origin_bundle": ward["origin_bundle"]},
        wg_1["grant"], ChainView(ch), journal=j_ok,
    )
    assert r_w1.verdict == "REFUSE" and r_w1.refusal_code == "GUARDIAN_QUORUM_UNMET", f"Expected GUARDIAN_QUORUM_UNMET, got {r_w1}"
    # Also test trying to claim event_class="routine_read" on [mail/read, agent/brief] with 1 approval -> REFUSE!
    wg_downgrade = copy.deepcopy(wg_1)
    wg_downgrade["grant"]["payload"]["guardian_context"]["event_class"] = "routine_read"
    r_wdown = v.verify_federation_disclosure(
        pol_w,
        {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": wg_1["issuance_txid"], "issuer_origin_bundle": ward["origin_bundle"]},
        wg_downgrade["grant"], ChainView(ch), journal=j_ok,
    )
    assert r_wdown.verdict == "REFUSE"
    # Honest control: 2-of-3 guardians (delegation quorum) -> ADMIT!
    wg_2 = _make_ward_grant("wg2", 2)
    r_w2 = v.verify_federation_disclosure(
        pol_w,
        {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": wg_2["issuance_txid"], "issuer_origin_bundle": ward["origin_bundle"]},
        wg_2["grant"], ChainView(ch), journal=j_ok,
    )
    assert r_w2.verdict == "ADMIT", f"Honest 2-of-3 ward Phase 1 failed: {r_w2}"
    print("  [PASS] H-S5-17 VERIFIED SECURE (Class III): Phase-1/2 prior_store_lost, Phase-2 multi-cap, Phase-1 repeated 4-tuple, & Phase-1 multi-cap ward quorum downgrade ALL defended (paired controls ADMITTED).")

    # --- H-S5-18 (Class II, D28-FORK-9): Exact >64 chunking (constant p) & Phase-2 publication order (res,set -> manifest-head -> nonce) ---
    # (a) Phase 1 with 65 distinct seallink/count quotas across 3 capabilities (25+25+15):
    qs_65 = [
        {"kind": "seallink/count", "resource": f"mailbox:id/alice-f:r{i:02d}", "unit": "messages", "window": "term", "max": "5"}
        for i in range(65)
    ]
    g_65 = add_seal_and_grant(
        ch, "f-p1-65", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-sp165"),
        recipient=bob_rcpt,
        capabilities=[
            {"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": qs_65[:25]},
            {"action": "mail/list", "target": "mailbox:id/alice-f:work", "quotas": qs_65[25:50]},
            {"action": "mail/read", "target": "mailbox:id/alice-f:archive", "quotas": qs_65[50:65]},
        ],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
    )
    j_18 = FencedJournal(h32("j-f-18"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    base_p_1 = j_18.pos
    assert base_p_1 == 0
    r_65 = v.verify_federation_disclosure(
        pol_p1, {"phase": "screening", "peer_id": "id/bob-f", "issuance_txid": g_65["issuance_txid"]},
        g_65["grant"], ChainView(ch), journal=j_18,
    )
    assert r_65.verdict == "ADMIT", f"65-quota Phase 1 failed: {r_65}"
    assert [e["kind"] for e in j_18.entries] == ["reservation", "settlement", "reservation", "settlement"]
    assert len(j_18.entries[0]["body"]["reservations"]) == 64
    assert len(j_18.entries[2]["body"]["reservations"]) == 1
    # Both chunks anchor p = base_p_1 = 0 (ReadOnlyJournalOverlay.__getattr__ -> _base.pos)!
    now_dec = ch["now"]
    exp_n0 = sl.sha256(f"fed-screen-n:{g_65['grant_id']}:{base_p_1}:{now_dec}:0".encode()).hex()
    exp_n64 = sl.sha256(f"fed-screen-n:{g_65['grant_id']}:{base_p_1}:{now_dec}:64".encode()).hex()
    assert j_18.entries[0]["body"]["nonce"] == exp_n0
    assert j_18.entries[2]["body"]["nonce"] == exp_n64

    # (b) Phase 2 with fresh owner_manifest (seq=1 not yet recorded in j_18) + quota:
    base_p_2 = j_18.pos
    cmd_p2_18 = _make_p2_cmd(g_p2["grant_id"], "id/bob-f", "cmd-p2-18")
    r_p2_18 = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/bob-f", "issuance_txid": g_p2["issuance_txid"],
            "route_hops": [{"actor": "id/bob-f", "role": "recipient"}],
            "approval_command": cmd_p2_18, "device_proof": dev_proof_s1,
        },
        g_p2["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_18,
    )
    assert r_p2_18.verdict == "ADMIT", f"Phase 2 fresh manifest failed: {r_p2_18}"
    emitted_p2 = [e["kind"] for e in j_18.entries[base_p_2:]]
    assert emitted_p2 == ["reservation", "settlement", "manifest-head", "nonce"], f"Got {emitted_p2}"
    # Verify alternative clean-room order (manifest-head -> reservation -> settlement -> nonce) diverges journal_commitment!
    j_alt = FencedJournal(j_18.journal_id, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    for e in j_18.entries[:base_p_2]:
        j_alt.append(e["kind"], e["body"])
    e_res, e_set, e_mh, e_non = j_18.entries[base_p_2:]
    for e in (e_mh, e_res, e_set, e_non):
        j_alt.append(e["kind"], e["body"])
    assert j_alt.commitment != j_18.commitment, "Alternative clean-room order must diverge journal_commitment!"
    print(f"  [PASS] H-S5-18 CONFIRMED (Class II D28-FORK-9): 65-quota Phase-1 emitted [res(64),set(64),res(1),set(1)] with constant p={base_p_1}; Phase-2 emitted {emitted_p2}, diverging commitment under alt order ({j_18.commitment[:12]}.. vs {j_alt.commitment[:12]}..).")

    # --- H-S5-08 (Federation Phase-2 overlay isolation): ---
    # (1) Valid approval_command + bad route_hops -> REFUSE(FEDERATION_POLICY_DENIED), 0 writes!
    j_o8 = FencedJournal(h32("j-f-o8"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_badhop = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/bob-f", "issuance_txid": g_p2["issuance_txid"],
            "route_hops": [{"actor": "id/bob-f", "role": "relay"}],
            "approval_command": _make_p2_cmd(g_p2["grant_id"], "id/bob-f", "cmd-bh"), "device_proof": dev_proof_s1,
        },
        g_p2["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_o8,
    )
    assert r_badhop.verdict == "REFUSE" and r_badhop.refusal_code == "FEDERATION_POLICY_DENIED" and j_o8.pos == 0

    # (2) Forged approval_command + SUBJECT_ENDED recipient Eve -> REFUSE(SUBJECT_ENDED), 0 writes!
    g_eve = add_seal_and_grant(
        ch, "f-p2-eve", issuer_pin=alice["pin"], issuer_sk=k_ag["sk"], seal_kp=kp("f-speve"),
        recipient=eve_rcpt,
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice-f:work", "quotas": [q_cnt]}],
        executor={"name": "id/alice-f", "key": k_e["pk"]},
    )
    r_eve_forged = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/eve-f", "issuance_txid": g_eve["issuance_txid"],
            "route_hops": [{"actor": "id/eve-f", "role": "recipient"}],
            "approval_command": _make_p2_cmd(g_eve["grant_id"], "id/eve-f", "cmd-eve-f", signer_sk=kp("evil-f")["sk"]),
            "device_proof": dev_proof_s1,
            "recipient_origin_bundle": eve_orig["origin_bundle"],
        },
        g_eve["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_o8,
    )
    assert r_eve_forged.verdict == "REFUSE" and r_eve_forged.refusal_code == "SUBJECT_ENDED" and j_o8.pos == 0

    # (3) Honest control: VALID approval_command + SUBJECT_ENDED recipient Eve -> REFUSE(SUBJECT_ENDED), 1 closure persisted!
    r_eve_auth = v.verify_federation_disclosure(
        pol_p2,
        {
            "phase": "pii_disclosure", "peer_id": "id/eve-f", "issuance_txid": g_eve["issuance_txid"],
            "route_hops": [{"actor": "id/eve-f", "role": "recipient"}],
            "approval_command": _make_p2_cmd(g_eve["grant_id"], "id/eve-f", "cmd-eve-ok"),
            "device_proof": dev_proof_s1,
            "recipient_origin_bundle": eve_orig["origin_bundle"],
        },
        g_eve["grant"], ChainView(ch), presented_manifests={"id/alice-f": alice_man_1}, journal=j_o8,
    )
    assert r_eve_auth.verdict == "REFUSE" and r_eve_auth.refusal_code == "SUBJECT_ENDED"
    assert j_o8.pos == 1 and j_o8.entries[0]["kind"] == "closure" and j_o8.entries[0]["body"]["cause"] == "SUBJECT_ENDED"
    print("  [PASS] H-S5-08 (Federation Phase-2) VERIFIED SECURE: bad route_hops=0 writes, forged approval+ended recipient=0 writes, valid approval+ended recipient=1 SUBJECT_ENDED closure.")


def test_h_s5_08_verdict_set_entry_and_nb_s5_03() -> None:
    print("=== H-S5-08 (verify_verdict & verify_set_entry) + NB-S5-03 (C-S5-03 GUARDIAN_INACTIVE schema contradiction) ===")
    ch = make_chain(tip_h=750000, now=1770000000)
    k_oio, k_oig, k_oic = kp("v8-oio"), kp("v8-oig"), kp("v8-oic")
    oi = register_actor(ch, "id/reg-v8", k_oio, k_oig, extra_link={"cred": k_oic["pk"]}, first_h=747000, upd_h=747100)
    v = make_verifier(trusted_origin_issuer_pins=[{"name": oi["name"], "registration": oi["reg"]}])

    # (a) verify_verdict with forged moderator sig + fresh party manifests -> REFUSE(WIRE_SIGNATURE), 0 writes!
    k_ao, k_ag, k_bo, k_bg, k_mod = kp("v8-ao"), kp("v8-ag"), kp("v8-bo"), kp("v8-bg"), kp("v8-mod")
    a_man = _make_manifest("id/a-v8", 1, receipt_key=kp("v8-ar")["pk"])
    b_man = _make_manifest("id/b-v8", 1, receipt_key=kp("v8-br")["pk"])
    alice = register_actor(ch, "id/a-v8", k_ao, k_ag, manifest=a_man)
    bob = register_actor(ch, "id/b-v8", k_bo, k_bg, manifest=b_man)
    cseal = make_seal_utxo(ch, "v8-cs", kp("v8-csk"), h=749000)
    rules_sha = h32("v8-rules")
    contract = {
        "type": "seallink-contract/1", "network": "main", "genesis": GENESIS,
        "profile": "agent/v1", "contract_salt": h32("v8-csalt"),
        "parties": [
            {"party_id": "p1", "role": "issuer", "name_pin": alice["pin"], "signing_policy": {"m": 1, "pks": [k_ag["pk"]]}},
            {"party_id": "p2", "role": "recipient", "name_pin": bob["pin"], "signing_policy": {"m": 1, "pks": [k_bg["pk"]]}},
        ],
        "window": {"not_before_height": 749000, "not_after_height": 755000},
        "clause_commitments": [sl.clause_commit(h32("v8-cl"), {"text": "Mod"})],
        "seal": cseal,
        "moderation": {"moderator_key": k_mod["pk"], "rules_sha256": rules_sha, "moderator_kind": "organization"},
    }
    vp = {
        "type": "seallink-verdict/1", "network": "main", "genesis": GENESIS,
        "contract_id": sl.object_id(contract), "grant_id": h32("v8-g"), "rules_sha256": rules_sha,
        "violated_rule": "rule-1", "request_salted_sha256": h32("v8-req"), "response_salted_sha256": h32("v8-resp"),
        "ordinal": 1, "tip_height": 750000,
    }
    j_v = FencedJournal(h32("j-v8"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_vf = v.verify_verdict(
        sl.sign_envelope(vp, [kp("v8-evil")["sk"]]), contract, ChainView(ch),
        journal=j_v, manifests={"id/a-v8": a_man, "id/b-v8": b_man},
    )
    assert r_vf.verdict == "REFUSE" and r_vf.refusal_code == "WIRE_SIGNATURE" and j_v.pos == 0
    # Control: valid moderator sig -> ADMIT, 0 writes
    r_vok = v.verify_verdict(
        sl.sign_envelope(vp, [k_mod["sk"]]), contract, ChainView(ch),
        journal=j_v, manifests={"id/a-v8": a_man, "id/b-v8": b_man},
    )
    assert r_vok.verdict == "ADMIT" and j_v.pos == 0

    # (b) verify_set_entry with invalid proof on SUBJECT_ENDED owner -> REFUSE(MANIFEST_MISMATCH), 0 writes!
    ce = {
        "type": "seallink-cert-entry/1", "network": "main", "owner": "id/end-se", "salt": h32("se-cs"),
        "statement_kind": "transport-binding", "statement_id": h32("se-sid"),
        "statement_content_addr": h32("se-sca"), "seq": 1,
    }
    _, ce_proof, ce_pin = make_set_proof(ch, "id/end-se", "certs", ce, seq=1, salt_label="se-c")
    se_man = _make_manifest("id/end-se", 1, sets={"certs": ce_pin})
    se_orig = make_autonomous_origin(
        ch, "se-end", origin_issuer=oi, origin_issuer_cred_sk=k_oic["sk"],
        subject_name="id/end-se", subject_owner_kp=kp("se-o"), subject_grant_kp=kp("se-g"),
        subject_manifest=se_man, ended=True,
    )
    bad_proof = copy.deepcopy(ce_proof)
    bad_proof["entry"]["statement_id"] = h32("tampered-sid")
    j_se = FencedJournal(h32("j-se"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    r_se_bad = v.verify_set_entry(
        bad_proof, "certs", "id/end-se", ChainView(ch), owner_manifest=se_man,
        journal=j_se, origin_bundle=se_orig["origin_bundle"],
    )
    assert r_se_bad.verdict == "REFUSE" and r_se_bad.refusal_code == "MANIFEST_MISMATCH" and j_se.pos == 0
    # Control: valid proof on SUBJECT_ENDED owner -> REFUSE(SUBJECT_ENDED), 1 closure persisted
    r_se_ok = v.verify_set_entry(
        ce_proof, "certs", "id/end-se", ChainView(ch), owner_manifest=se_man,
        journal=j_se, origin_bundle=se_orig["origin_bundle"],
    )
    assert r_se_ok.verdict == "REFUSE" and r_se_ok.refusal_code == "SUBJECT_ENDED" and j_se.pos == 1

    # (c) NB-S5-03 (C-S5-03): SPEC-06:156 cites ClosureCause "GUARDIAN_INACTIVE" for guardian_slot, rejected by Draft 2020-12 schema!
    gslot_body_bad = {
        "subject": {"subject_kind": "guardian_slot", "origin_id": h32("oid"), "outpoint": {"txid": h32("tx"), "vout": 0}},
        "cause": "GUARDIAN_INACTIVE",
        "observed_at": 1770000000,
        "observed_height": 750000,
        "spend_txid": h32("sp"),
    }
    je_bad = {
        "type": "seallink-journal-entry/1", "journal_id": h32("j"), "pos": 1,
        "prev_commitment": h32("c0"), "kind": "closure", "body": gslot_body_bad,
    }
    assert sv.validate_against_schema("invocation.schema.json#/$defs/JournalEntry", je_bad) == "WIRE_MEMBER"
    je_ok = copy.deepcopy(je_bad)
    je_ok["body"]["cause"] = "SEAL_SPENT"
    assert sv.validate_against_schema("invocation.schema.json#/$defs/JournalEntry", je_ok) is None
    print("  [PASS] H-S5-08 (verdict & set_entry) VERIFIED SECURE; NB-S5-03 (C-S5-03) CONFIRMED (Class II): GUARDIAN_INACTIVE rejected by JournalEntry schema (WIRE_MEMBER) while SEAL_SPENT passes.")


if __name__ == "__main__":
    test_h_s5_15()
    test_h_s5_16()
    test_h_s5_17_and_h_s5_18_and_h_s5_08_fed()
    test_h_s5_08_verdict_set_entry_and_nb_s5_03()
    print("ALL PART 5 TESTS PASSED!")
