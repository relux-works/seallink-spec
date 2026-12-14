#!/usr/bin/env python3
"""Phase-2 empirical verification: Surface S5 Part 1 (FencedJournal: H-S5-01..H-S5-04, NB-S5-02)."""
from __future__ import annotations

import copy
from lib_s5_common import (
    ALL_OPTIONAL_MODULES,
    CHAIN_SCOPE,
    GENESIS,
    ChainView,
    FencedJournal,
    add_block,
    add_confirmed_tx,
    add_seal_and_grant,
    bhash,
    h32,
    kp,
    make_chain,
    make_single_use_spend_input,
    make_verifier,
    register_actor,
    set_tip,
    sl,
)


def _setup_mail_env(tip_h: int = 750000, now: int = 1770000000):
    ch = make_chain(tip_h=tip_h, now=now)
    k_own = kp("j-own")
    k_gr = kp("j-gr")
    k_rcpt = kp("j-rcpt")
    k_exec = kp("j-exec")
    k_seal = kp("j-seal")
    k_gseal = kp("j-gseal")
    actor = register_actor(ch, "id/alice", k_own, k_gr, first_h=tip_h - 2000, upd_h=tip_h - 1000)
    ecfg = {
        "name": "id/alice",
        "key": k_exec["pk"],
        "pin": actor["pin"],
        "self_hosted": True,
    }
    return ch, actor, k_own, k_gr, k_rcpt, k_exec, k_seal, k_gseal, ecfg


def test_h_s5_01() -> None:
    print("=== H-S5-01: Unbounded fenced_at=1 + historical block clears 7200s fence immediately & bypasses all 3 recovery cutoffs ===")
    v = make_verifier()
    ch, actor, _, k_gr, k_rcpt, k_exec, k_seal, k_gseal, ecfg = _setup_mail_env(tip_h=750000, now=1770000000)
    # Historical block at height 10 with authentic monotonic MTP from year 2011
    h_old = 10
    t_old = ch["block_times"]["10"]
    bh_old = bhash(h_old)
    # Quota-bearing grant issued at nb=749900 (already exhausted in the lost store!)
    q_grant = add_seal_and_grant(
        ch, "s501-quota",
        issuer_pin=actor["pin"], issuer_sk=k_gr["sk"], seal_kp=k_seal,
        recipient={"mode": "key", "key": k_rcpt["pk"]},
        capabilities=[{
            "action": "mail/read",
            "target": "mailbox:id/alice:work",
            "quotas": [{"kind": "seallink/count", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term", "max": "1"}],
        }],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        recent_h=749800, anchor_h=749900, not_before_h=749900, not_after_h=755000,
    )
    # Single-use grant spent BEFORE store loss at height 749950
    su_grant = add_seal_and_grant(
        ch, "s501-su",
        issuer_pin=actor["pin"], issuer_sk=k_gr["sk"], seal_kp=kp("j-seal2"),
        recipient={"mode": "key", "key": k_rcpt["pk"]},
        capabilities=[{"action": "mail/read", "target": "mailbox:id/alice:work"}],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        recent_h=749800, anchor_h=749900, not_before_h=749900, not_after_h=755000,
        single_use=True, grantee_seal_kp=k_gseal,
    )
    inv_q_p = {
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/alice:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [q_grant["proof_entry"]],
        "nonce": h32("s501-nq"), "iat": 1769999000, "exp": 1770020000,
    }
    inv_q = sl.sign_envelope(inv_q_p, [k_rcpt["sk"]])

    inv_su_p = {
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/alice:work",
        "arguments": {"folder": "Inbox", "message_id": "m2", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [su_grant["proof_entry"]],
        "nonce": h32("s501-nsu"), "iat": 1769999000, "exp": 1770003600,
    }
    inv_su = sl.sign_envelope(inv_su_p, [k_rcpt["sk"]])
    su_caddr = sl.content_addr(inv_su)
    use_txid = h32("s501-use-tx")
    add_confirmed_tx(
        ch, use_txid, 749950,
        {"0": {"script_pubkey_hex": sl.encode_opreturn(0x11, su_caddr).hex(), "value_sat": 0}},
        inputs=[make_single_use_spend_input(su_grant["seal"], branch=0)],
        opreturn_hex=sl.encode_opreturn(0x11, su_caddr).hex(),
    )
    ch["txs"][su_grant["seal_txid"]]["outputs"]["0"]["spent_by_txid"] = use_txid
    meta = {"folder": "Inbox", "size_bytes": 100}

    # --- POSITIVE EXPLOIT: fenced_at=1 + historical block height=10 ---
    ew_bad = {"journal_id": h32("j-s501-bad"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_bad = FencedJournal(h32("j-s501-bad"), external_witness=ew_bad, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_bad.append("recovery", {
        "fenced_at": 1, "prev_write_token": 1, "new_write_token": 2,
        "boundary_height": h_old, "block_hash": bh_old, "boundary_header_time": t_old,
    }, chain=ChainView(ch))
    # 1. Fence cleared IMMEDIATELY (0s wait) and cutoffs set to height=10 / year-2011!
    assert j_bad.recovery_boundary_cleared is True
    assert j_bad.prior_store_lost is True
    assert j_bad.recovery_boundary_height == 10
    assert j_bad.recovery_boundary_header_time == t_old
    assert j_bad.check_continuity() is None
    # 2. Pre-loss exhausted quota grant ADMITS (bypassing BOTH prior_store_lost AND iat cutoff)!
    res_q_bad = v.admit_and_reserve(inv_q, {"grants": [q_grant["grant"]]}, ChainView(ch), j_bad, ecfg, actual_message_meta=meta)
    assert res_q_bad.verdict == "ADMIT", f"Expected exploit ADMIT, got {res_q_bad}"
    # 3. Pre-loss single_use spend at height 749950 ADMITS (bypassing spend_h <= boundary_height cutoff)!
    res_su_bad = v.admit_and_reserve(inv_su, {"grants": [su_grant["grant"]]}, ChainView(ch), j_bad, ecfg, use_txid=use_txid, actual_message_meta=meta)
    assert res_su_bad.verdict == "ADMIT", f"Expected exploit ADMIT, got {res_su_bad}"

    # --- HONEST / NEGATIVE CONTROL: honest fenced_at=now + clearing block at tip_h+12 (+7201s) ---
    ch_ctl = copy.deepcopy(ch)
    set_tip(ch_ctl, 750013, now=1770007300, tip_age=60)
    ew_ok = {"journal_id": h32("j-s501-ok"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_ok = FencedJournal(h32("j-s501-ok"), external_witness=ew_ok, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_ok.append("recovery", {
        "fenced_at": 1770000000, "prev_write_token": 1, "new_write_token": 2,
        "boundary_height": 750013, "block_hash": bhash(750013), "boundary_header_time": ch_ctl["block_times"]["750013"],
    }, chain=ChainView(ch_ctl))
    assert j_ok.check_continuity() is None
    # Pre-loss iat=1769999000 refused INVOKE_REPLAY
    res_q_old_iat = v.admit_and_reserve(inv_q, {"grants": [q_grant["grant"]]}, ChainView(ch_ctl), j_ok, ecfg, actual_message_meta=meta)
    assert res_q_old_iat.verdict == "REFUSE" and res_q_old_iat.refusal_code == "INVOKE_REPLAY"
    # Fresh iat=1770007300 on pre-loss quota grant refused QUOTA_EXCEEDED (prior_store_lost)
    inv_q_fresh = sl.sign_envelope({**inv_q_p, "nonce": h32("s501-nq2"), "iat": 1770007300, "exp": 1770010000}, [k_rcpt["sk"]])
    res_q_ok = v.admit_and_reserve(inv_q_fresh, {"grants": [q_grant["grant"]]}, ChainView(ch_ctl), j_ok, ecfg, actual_message_meta=meta)
    assert res_q_ok.verdict == "REFUSE" and res_q_ok.refusal_code == "QUOTA_EXCEEDED"
    # Fresh iat on pre-loss single_use spend at height 749950 refused SEAL_SPENT
    inv_su_fresh = sl.sign_envelope({**inv_su_p, "nonce": h32("s501-nsu2"), "iat": 1770007300, "exp": 1770010000}, [k_rcpt["sk"]])
    use_txid2 = h32("s501-use-tx2")
    add_confirmed_tx(
        ch_ctl, use_txid2, 749950,
        {"0": {"script_pubkey_hex": sl.encode_opreturn(0x11, sl.content_addr(inv_su_fresh)).hex(), "value_sat": 0}},
        inputs=[make_single_use_spend_input(su_grant["seal"], branch=0)],
        opreturn_hex=sl.encode_opreturn(0x11, sl.content_addr(inv_su_fresh)).hex(),
    )
    ch_ctl["txs"][su_grant["seal_txid"]]["outputs"]["0"]["spent_by_txid"] = use_txid2
    res_su_ok = v.admit_and_reserve(inv_su_fresh, {"grants": [su_grant["grant"]]}, ChainView(ch_ctl), j_ok, ecfg, use_txid=use_txid2, actual_message_meta=meta)
    assert res_su_ok.verdict == "REFUSE" and res_su_ok.refusal_code == "SEAL_SPENT"
    print("  [PASS] H-S5-01 CONFIRMED (Class I): fenced_at=1 + height=10 cleared fence in 0s and bypassed all 3 cutoffs; honest control blocked all 3.")


def test_h_s5_02() -> None:
    print("=== H-S5-02: Multi-recovery prior_store_lost bricks post-loss grants + pos==1 auto-detect evasion ===")
    v = make_verifier()
    # Part 1: Lost-store recovery #1 at h=500 -> valid post-loss grant at nb=550 -> in-place recovery #2 at h=700 -> bricks G_new!
    ch = make_chain(tip_h=560, now=1770050000)
    k_own, k_gr, k_rcpt, k_exec, k_seal = kp("s502-o"), kp("s502-g"), kp("s502-r"), kp("s502-e"), kp("s502-s")
    actor = register_actor(ch, "id/alice", k_own, k_gr, first_h=100, upd_h=200)
    ecfg = {"name": "id/alice", "key": k_exec["pk"], "pin": actor["pin"], "self_hosted": True}
    t500 = ch["block_times"]["500"]
    t513 = ch["block_times"]["513"]
    assert t513 > t500 + 7200

    ew = {"journal_id": h32("j-s502"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j = FencedJournal(h32("j-s502"), external_witness=ew, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    # Recovery #1: start-anew store loss at h=513 (clearing immediately since t513 > t500 + 7200)
    j.append("recovery", {
        "fenced_at": t500, "prev_write_token": 1, "new_write_token": 2,
        "prior_store_lost": True, "boundary_height": 513, "block_hash": bhash(513), "boundary_header_time": t513,
    }, chain=ChainView(ch))
    assert j.prior_store_lost is True and j.recovery_boundary_height == 513

    # Post-loss valid grant G_new issued at nb=550 (> 513) with quota max=10
    g_new = add_seal_and_grant(
        ch, "s502-gnew",
        issuer_pin=actor["pin"], issuer_sk=k_gr["sk"], seal_kp=k_seal,
        recipient={"mode": "key", "key": k_rcpt["pk"]},
        capabilities=[{
            "action": "mail/read", "target": "mailbox:id/alice:work",
            "quotas": [{"kind": "seallink/count", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term", "max": "10"}],
        }],
        executor={"name": ecfg["name"], "key": ecfg["key"]},
        recent_h=540, anchor_h=550, not_before_h=550, not_after_h=5000,
    )
    meta = {"folder": "Inbox", "size_bytes": 100}
    inv1 = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/alice:work",
        "arguments": {"folder": "Inbox", "message_id": "m1", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [g_new["proof_entry"]],
        "nonce": h32("s502-n1"), "iat": 1770049950, "exp": 1770053600,
    }, [k_rcpt["sk"]])
    # Honest control BEFORE Recovery #2: G_new ADMITS cleanly (1/10 used)
    r1 = v.admit_and_reserve(inv1, {"grants": [g_new["grant"]]}, ChainView(ch), j, ecfg, actual_message_meta=meta)
    assert r1.verdict == "ADMIT", f"Control before in-place recovery failed: {r1}"

    # Routine IN-PLACE failover #2 at h=713 (prior_store_lost=False, intact journal at pos=2!)
    set_tip(ch, 713, now=1770141800)
    ew["active_write_token"] = 3
    j = FencedJournal.replay_persisted_entries(
        j.journal_id, list(j.entries), chain_scope=CHAIN_SCOPE,
        external_witness=ew, write_token=3, enabled_modules=ALL_OPTIONAL_MODULES,
    )
    j.append("recovery", {
        "fenced_at": 1770130000, "prev_write_token": 2, "new_write_token": 3,
        "prior_store_lost": False, "boundary_height": 713, "block_hash": bhash(713), "boundary_header_time": ch["block_times"]["713"],
    }, chain=ChainView(ch))
    assert j.prior_store_lost is True and j.recovery_boundary_height == 713

    # POSITIVE DEFECT: G_new (issued AFTER store loss at nb=550, with 9/10 quota remaining!) is now PERMANENTLY BRICKED!
    inv2 = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/read", "target": "mailbox:id/alice:work",
        "arguments": {"folder": "Inbox", "message_id": "m2", "max_bytes": "1024"},
        "executor": {"name": ecfg["name"], "key": ecfg["key"]},
        "proof_path": [g_new["proof_entry"]],
        "nonce": h32("s502-n2"), "iat": 1770141750, "exp": 1770145000,
    }, [k_rcpt["sk"]])
    r2 = v.admit_and_reserve(inv2, {"grants": [g_new["grant"]]}, ChainView(ch), j, ecfg, actual_message_meta=meta)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "QUOTA_EXCEEDED", f"Expected bricking QUOTA_EXCEEDED, got {r2}"

    # Part 2: pos==1 auto-detection evasion by appending boundary at pos=1 before recovery at pos=2!
    ew_ev = {"journal_id": h32("j-s502-ev"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_ev = FencedJournal(h32("j-s502-ev"), external_witness=ew_ev, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_ev.append("boundary", {"block_height": 1, "block_hash": "00" * 32, "header_time": 1})
    assert j_ev.pos == 1
    j_ev.append("recovery", {
        "fenced_at": t500, "prev_write_token": 1, "new_write_token": 2,
        "boundary_height": 513, "block_hash": bhash(513), "boundary_header_time": t513,
    }, chain=ChainView(ch))
    assert j_ev.prior_store_lost is False, "Expected pos==2 recovery to evade pos==1 auto-detection!"
    # Negative control: recovery at pos==1 with prev_write_token=1 DOES auto-set prior_store_lost=True (even if caller passed False!)
    ew_p1 = {"journal_id": h32("j-s502-p1"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_p1 = FencedJournal(h32("j-s502-p1"), external_witness=ew_p1, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_p1.append("recovery", {
        "fenced_at": t500, "prev_write_token": 1, "new_write_token": 2, "prior_store_lost": False,
        "boundary_height": 513, "block_hash": bhash(513), "boundary_header_time": t513,
    }, chain=ChainView(ch))
    assert j_p1.prior_store_lost is True
    print("  [PASS] H-S5-02 CONFIRMED (Class I): In-place recovery #2 bricked post-loss grant G_new (QUOTA_EXCEEDED), and pos=1 boundary evaded prior_store_lost auto-detect.")


def test_h_s5_03() -> None:
    print("=== H-S5-03: Settlement bucket/grant mismatch (DEFENDED) vs missing single_use_consumed & foreign closes_grant_id (LIVE) ===")
    gid = h32("s503-gid")
    foreign_gid = h32("s503-foreign")
    inv1 = h32("s503-inv1")
    inv2 = h32("s503-inv2")
    j = FencedJournal(h32("j-s503"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    rline = {
        "account": "own", "grant_id": gid, "quota_kind": "seallink/count",
        "resource": "mailbox:id/alice:work", "unit": "messages", "window": "seconds:60",
        "bucket_id": "sec:1770000000", "amount": "1",
    }
    j.append("reservation", {
        "invocation_id": inv1, "grant_id": gid, "action": "mail/read", "nonce": h32("n1"),
        "expires_at": 1770003600, "recorded_at": 1770000010, "reservations": [rline],
        "single_use": True, "use_txid": h32("u1"),
    })
    # Control 1: mismatched bucket_id IS DEFENDED (WIRE_MEMBER)
    try:
        j.append("settlement", {
            "invocation_id": inv1, "grant_id": gid, "outcome": "executed",
            "receipt_sha256": h32("rcpt1"), "recorded_at": 1770000070,
            "settlements": [{**rline, "bucket_id": "sec:1770000060", "settled": "1", "released": "0"}],
        })
        raise AssertionError("Should have rejected mismatched bucket_id")
    except ValueError as e:
        assert str(e) == "WIRE_MEMBER"

    # POSITIVE DEFECT (A): single_use reservation settled WITHOUT single_use_consumed is accepted -> 0 SINGLE_USE_CONSUMED closure!
    sline = {k: v for k, v in rline.items() if k != "amount"}
    sline.update({"settled": "1", "released": "0"})
    j.append("settlement", {
        "invocation_id": inv1, "grant_id": gid, "outcome": "executed",
        "receipt_sha256": h32("rcpt1"), "recorded_at": 1770000070,
        "settlements": [sline],
    })
    assert inv1 not in j.unsettled_reservations
    assert f"grant:{gid}" not in j.closures, "Expected missing single_use_consumed to leave NO closure!"

    # POSITIVE DEFECT (B): non-single_use reservation settled WITH foreign closes_grant_id permanently closes foreign grant!
    j.append("reservation", {
        "invocation_id": inv2, "grant_id": gid, "action": "mail/read", "nonce": h32("n2"),
        "expires_at": 1770003600, "recorded_at": 1770000080, "reservations": [rline],
    })
    j.append("settlement", {
        "invocation_id": inv2, "grant_id": gid, "outcome": "executed",
        "receipt_sha256": h32("rcpt2"), "recorded_at": 1770000090,
        "settlements": [sline],
        "single_use_consumed": True, "use_txid": h32("fake-u"), "closes_grant_id": foreign_gid,
    })
    assert f"grant:{foreign_gid}" in j.closures and j.closures[f"grant:{foreign_gid}"]["cause"] == "SINGLE_USE_CONSUMED"
    # Confirm replay_persisted_entries ALSO accepts both defective settlements!
    jr = FencedJournal.replay_persisted_entries(
        j.journal_id, j.entries, chain_scope=CHAIN_SCOPE,
        witness_pos=j.pos, witness_commitment=j.commitment, enabled_modules=ALL_OPTIONAL_MODULES,
    )
    assert jr.check_continuity() is None and f"grant:{gid}" not in jr.closures and f"grant:{foreign_gid}" in jr.closures
    print("  [PASS] H-S5-03 CONFIRMED (Class I partial): bucket/grant mismatch defended, but single_use_consumed omission & foreign closes_grant_id succeed live and on replay.")


def test_h_s5_04_and_nb_s5_02() -> None:
    print("=== H-S5-04 & NB-S5-02: Pending/replay bypass of recovery_boundary_cleared==False, dup reservation lines, unchecked new_write_token, unauth boundary bricking ===")
    ch = make_chain(tip_h=750000, now=1770000000)
    jid = h32("j-s504")
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_live = FencedJournal(jid, external_witness=ew, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    # Non-clearing recovery (boundary_header_time == fenced_at -> recovery_boundary_cleared = False)
    j_live.append("recovery", {
        "fenced_at": 1770000000, "prev_write_token": 1, "new_write_token": 2,
        "boundary_height": 750000, "block_hash": bhash(750000), "boundary_header_time": 1770000000,
    }, chain=ChainView(ch))
    assert j_live.recovery_boundary_cleared is False
    c1 = j_live.commitment
    # Honest control: live append("reservation") while recovery_boundary_cleared==False IS blocked (JOURNAL_FENCED)
    res_body = {
        "invocation_id": h32("s504-inv"), "grant_id": h32("s504-gid"), "action": "mail/read",
        "nonce": h32("s504-n"), "expires_at": 1770003600, "recorded_at": 1770000010, "reservations": [],
    }
    try:
        j_live.append("reservation", res_body)
        raise AssertionError("Live reservation while unfenced must fail!")
    except PermissionError as e:
        assert str(e) == "JOURNAL_FENCED"

    # Build a persisted 2-entry WAL [entry_1(recovery, non-clearing), entry_2(reservation)] with witness still at pos=1 (c1)
    entry_2 = {
        "body": copy.deepcopy(res_body),
        "journal_id": jid, "kind": "reservation", "pos": 2, "prev_commitment": c1,
        "type": "seallink-journal-entry/1",
    }
    ew_pending = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 1, "commitment": c1, "active_write_token": 2}
    j_rec = FencedJournal.replay_persisted_entries(
        jid, [j_live.entries[0], entry_2], chain_scope=CHAIN_SCOPE,
        external_witness=ew_pending, write_token=2, enabled_modules=ALL_OPTIONAL_MODULES,
    )
    # POSITIVE EXPLOIT (H-S5-04 #1): check_continuity() calls _pending_valid() -> advances external_witness pos from 1 to 2 OVER illegal unfenced reservation!
    assert j_rec.store_readable is True
    err_cont = j_rec.check_continuity()
    assert err_cont == "JOURNAL_FENCED", f"Expected JOURNAL_FENCED after pending advance (still uncleared), got {err_cont}"
    assert ew_pending["pos"] == 2 and ew_pending["commitment"] == j_rec.commitment, \
        f"Expected witness advanced over illegal entry_2, got {ew_pending}"
    # And once boundary clears, the illegally committed reservation is permanently active with check_continuity() == None!
    set_tip(ch, 750013, now=1770007400)
    j_rec.append("boundary", {"block_height": 750013, "block_hash": bhash(750013), "header_time": ch["block_times"]["750013"]}, chain=ChainView(ch))
    assert j_rec.check_continuity() is None and h32("s504-inv") in j_rec.unsettled_reservations

    # POSITIVE DEFECT (H-S5-04 #3a): Duplicate lines in reservation accepted, double-counting quota and permanently preventing settlement!
    j_dup = FencedJournal(h32("j-s504-dup"), chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    dup_line = {
        "account": "own", "grant_id": h32("g-dup"), "quota_kind": "seallink/count",
        "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term",
        "bucket_id": "term", "amount": "1",
    }
    j_dup.append("reservation", {
        "invocation_id": h32("inv-dup"), "grant_id": h32("g-dup"), "action": "mail/read",
        "nonce": h32("n-dup"), "expires_at": 1770003600, "recorded_at": 1770000010,
        "reservations": [dup_line, dup_line],
    })
    assert j_dup.quotas_used[(f"own:{h32('g-dup')}", ("seallink/count", "mailbox:id/alice:work", "messages", "term"), "term")] == 2
    try:
        j_dup.append("settlement", {
            "invocation_id": h32("inv-dup"), "grant_id": h32("g-dup"), "outcome": "executed",
            "receipt_sha256": h32("r-dup"), "recorded_at": 1770000020,
            "settlements": [{**{k: v for k, v in dup_line.items() if k != "amount"}, "settled": "1", "released": "0"}] * 2,
        })
        raise AssertionError("Duplicate settlement must fail")
    except ValueError as e:
        assert str(e) == "WIRE_MEMBER"

    # POSITIVE DEFECT (H-S5-04 #3b): new_write_token exceeding active witness token accepted!
    ew_wt = {"journal_id": h32("j-s504-wt"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_wt = FencedJournal(h32("j-s504-wt"), external_witness=ew_wt, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_wt.append("recovery", {
        "fenced_at": 1770000000, "prev_write_token": 1, "new_write_token": 999,
        "boundary_height": 750013, "block_hash": bhash(750013), "boundary_header_time": ch["block_times"]["750013"],
    }, chain=ChainView(ch))
    assert j_wt.entries[-1]["body"]["new_write_token"] == 999 and ew_wt["active_write_token"] == 2

    # POSITIVE DEFECT (NB-S5-02): Unauthenticated non-clearing boundary with chain=None sets recovery_boundary_height = 2^53 - 1!
    ew_nb = {"journal_id": h32("j-nb02"), "network": "main", "genesis": GENESIS, "pos": 0, "active_write_token": 2}
    j_nb = FencedJournal(h32("j-nb02"), external_witness=ew_nb, write_token=2, chain_scope=CHAIN_SCOPE, enabled_modules=ALL_OPTIONAL_MODULES)
    j_nb.append("recovery", {
        "fenced_at": 1770000000, "prev_write_token": 1, "new_write_token": 2,
        "boundary_height": 750000, "block_hash": "00" * 32, "boundary_header_time": 1770000000,
    }, chain=None)  # Non-clearing recovery accepts chain=None and bogus block_hash="00"*32!
    j_nb.append("boundary", {
        "block_height": 9007199254740991, "block_hash": "00" * 32, "header_time": 0,
    }, chain=None)  # Non-clearing boundary skips ChainView auth YET advances recovery_boundary_height to 2^53 - 1!
    assert j_nb.recovery_boundary_height == 9007199254740991
    # Negative control: clearing boundary with chain=None IS rejected with CHAIN_FRAME_INVALID
    try:
        j_nb.append("boundary", {
            "block_height": 750013, "block_hash": "00" * 32, "header_time": 1770009000,
        }, chain=None)
        raise AssertionError("Clearing boundary without chain must fail")
    except ValueError as e:
        assert str(e) == "CHAIN_FRAME_INVALID"
    print("  [PASS] H-S5-04 & NB-S5-02 CONFIRMED (Class I): Pending/replay advanced witness over unfenced entry; dup reservation lines & new_write_token=999 & unauth boundary=2^53-1 all succeeded.")


if __name__ == "__main__":
    test_h_s5_01()
    test_h_s5_02()
    test_h_s5_03()
    test_h_s5_04_and_nb_s5_02()
    print("ALL PART 1 TESTS PASSED!")
