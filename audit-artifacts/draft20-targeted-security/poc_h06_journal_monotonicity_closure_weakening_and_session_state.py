"""PoC S3-2 [HIGH]: FencedJournal.append & replay_persisted_entries Monotonicity & State-Weakening Violations.

NOTE ON API LAYER: Tests persisted-journal replay (`FencedJournal.replay_persisted_entries`) and `FencedJournal.append`
(the exact layer hardened by D20-FIX-24), with strict Draft 2020-12 JSON Schema validation enabled on BOTH every
`seallink-journal-entry/1` (`validate_entry=True` against `schemas/invocation.schema.json#/$defs/JournalEntry`) AND
every downstream `Tier1Verifier(..., enforce_schemas=True, require_jsonschema=True)` verification call.

Empirically verifies 4 concrete invariant failures (each with positive exploit + negative control):
  (A) `role` closure weakening (`seallink_verifier.py:1374-1375`): replaying/appending a weaker `role` closure
      (`cutoff_height=999999`) unconditionally OVERWRITES an earlier unbounded (`cutoff_height=None`) or strict
      (`cutoff_height=749000`) `CRED_ISSUER_CLOSED` closure, causing `verify_credential` to RE-ADMIT a credential
      anchored at height 749200 that was previously refused `CRED_ISSUER_CLOSED`!
      Negative control: `record_closure()` refuses to weaken, and `log_seal` closure preserves `min(cutoff_height)`.
  (B) `session-state` `op="open"` re-open on an already-OPEN session (`seallink_verifier.py:1294-1298, 1501-1504`):
      overwrites immutable `opener_auth_seal` with an unspent seal, bypassing D20-FIX-13 Fast-to-Halt on a spent
      `opener_auth_seal` so `verify_bearer_session` ADMITS a session whose opener auth key was revoked!
      Negative control: `op="open"` on a CLOSED session raises `ValueError("SESSION_INVALID")`, and without the
      re-open overwrite the spent `opener_auth_seal` causes `verify_bearer_session` to REFUSE(`SESSION_INVALID`).
  (C) `session-state` `op="extend"` token-rotation desync (`seallink_verifier.py:1525-1526`): when `op="extend"`
      rotates `token_sha256` (`tok1 -> tok2`) while narrowing quotas (`max=10 -> max=1`) and shortening `exp`,
      `self.sessions[tok1]` is left pointing to the STALE pre-extend dict (`max=10`), letting `verify_bearer_session(tok1)`
      exceed the extended session's narrowed quota (`2/1` calls ADMITTED)!
      Negative control: `verify_bearer_session(tok2)` enforces `max=1` and refuses the 2nd call with `QUOTA_EXCEEDED`.
  (D) `manifest-head` replay/append drops `removed_sets` (`seallink_verifier.py:1456-1467`): a later `manifest-head`
      omitting `removed_sets` erases the monotonic removal watermark (`removed_sets["devices"] = 5`), allowing
      `resolve_manifest` to resurrect `sets.devices` at `seq=5 <= removed_seq`!
      Negative control: without the erasing entry, `resolve_manifest` refuses `MANIFEST_ROLLBACK`.
"""
from __future__ import annotations

import sys
from pathlib import Path
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import copy
from _harness_s3 import (
    CHAIN_SCOPE,
    GENESIS,
    FencedJournal,
    add_name,
    add_tx,
    bh,
    clean_ch,
    h32,
    kp,
    make_chain,
    make_grant_with_anchor,
    make_verifier,
    sl,
    w_input,
)


def _replay_with_witness(j_src: FencedJournal, jid: str) -> tuple[FencedJournal, dict]:
    ew = {
        "active_write_token": 1,
        "commitment": j_src.commitment,
        "genesis": GENESIS,
        "journal_id": jid,
        "network": "main",
        "pos": j_src.pos,
    }
    j_rep = FencedJournal.replay_persisted_entries(
        jid,
        copy.deepcopy(j_src.entries),
        chain_scope=CHAIN_SCOPE,
        external_witness=ew,
        write_token=1,
    )
    assert j_rep.check_continuity() is None, j_rep.check_continuity()
    return j_rep, ew


def test_a_role_closure_weakening() -> None:
    ch = make_chain(tip_h=750000, now=1770000000)
    k_iss_o, k_iss_c = kp("cred-iss-o"), kp("cred-iss-c")
    iss_reg = {"txid": h32("cred-iss-reg"), "vout": 0}
    add_name(ch, "id/cred-iss", iss_reg, k_iss_o["owner_pol"], {"link": {"cred": k_iss_c["xonly"]}}, first_h=748000, upd_h=748100)
    k_subj = kp("cred-subj")

    cred_p = {
        "claim_commitments": {"degree": sl.clause_commit(h32("deg-salt"), {"key": "degree", "value": "BSc"})},
        "claims": {},
        "credential_kind": "subject-claim",
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["749200"],
        "issuer": {
            "name": "id/cred-iss",
            "owner_policy": k_iss_o["owner_pol"],
            "registration": iss_reg,
            "role_policy": k_iss_c["role_pol"],
        },
        "lifecycle": "eternal",
        "network": "main",
        "not_before_height": 749000,
        "subject": {"key": k_subj["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    cred_env = sl.sign_envelope(cred_p, [k_iss_c["sk"]])
    atx = h32("cred-anchor-0x09")
    # Anchored at height 749200
    add_tx(ch, atx, 749200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cred_env)).hex())

    v = make_verifier()
    jid = h32("j-role-weak")
    j_strict = FencedJournal(jid, chain_scope=CHAIN_SCOPE)
    role_pol_sha = sl.sha256(sl.jcs_encode(k_iss_c["role_pol"])).hex()
    strict_subj = {
        "cutoff_height": 749000,
        "name": "id/cred-iss",
        "policy_sha256": role_pol_sha,
        "registration": iss_reg,
        "role": "cred",
        "subject_kind": "role",
    }
    weak_subj = {**strict_subj, "cutoff_height": 749999}

    # Entry 1: strict closure cutoff_height=749000 (< h_anchor=749200) -> credential MUST refuse CRED_ISSUER_CLOSED
    j_strict.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"] - 60, "subject": strict_subj})
    j_neg, _ = _replay_with_witness(j_strict, jid)
    res_neg = v.verify_credential(cred_env, atx, clean_ch(ch), journal=j_neg)
    assert res_neg.verdict == "REFUSE" and res_neg.refusal_code == "CRED_ISSUER_CLOSED", res_neg

    # Negative control: record_closure() refuses to weaken, and log_seal append preserves min(cutoff_height)
    assert j_neg.record_closure(weak_subj, "CRED_ISSUER_CLOSED", observed_at=ch["now"]) is None
    j_ls = FencedJournal(h32("j-ls-neg"), chain_scope=CHAIN_SCOPE)
    ls_strict = {"cutoff_height": 749000, "name": "id/cred-iss", "registration": iss_reg, "subject_kind": "log_seal"}
    j_ls.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"] - 60, "subject": ls_strict})
    j_ls.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "subject": {**ls_strict, "cutoff_height": 749999}})
    assert j_ls.lookup_closure(ls_strict, cause="CRED_ISSUER_CLOSED")["subject"]["cutoff_height"] == 749000

    # POSITIVE EXPLOIT: appending/replaying a weaker role closure (cutoff_height=749999) overwrites cutoff_height=749000
    # (even an unbounded cutoff_height=None is similarly overwritten!), and verify_credential RE-ADMITS the closed credential!
    j_strict.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "subject": weak_subj})
    j_pos, _ = _replay_with_witness(j_strict, jid)
    got_hc = j_pos.lookup_closure(strict_subj, cause="CRED_ISSUER_CLOSED")["subject"]["cutoff_height"]
    assert got_hc == 749999, got_hc
    res_pos = v.verify_credential(cred_env, atx, clean_ch(ch), journal=j_pos)
    assert res_pos.verdict == "ADMIT", res_pos

    # Also verify unbounded cutoff_height=None is downgraded to finite 749999 on replay
    j_unb = FencedJournal(h32("j-unb"), chain_scope=CHAIN_SCOPE)
    unb_subj = {k: val for k, val in strict_subj.items() if k != "cutoff_height"}
    j_unb.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"] - 60, "subject": unb_subj})
    j_unb.append("closure", {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "subject": weak_subj})
    assert j_unb.lookup_closure(unb_subj, cause="CRED_ISSUER_CLOSED")["subject"].get("cutoff_height") == 749999

    print(
        f"[PASS] S3-2A (role closure weakening:1374-1375): cutoff_height 749000 (and unbounded None) weakened to {got_hc} "
        f"on append/replay -> verify_credential RE-ADMITTED closed credential ({res_pos.verdict})! "
        f"(neg control: pre-weakening REFUSE({res_neg.refusal_code}); log_seal preserved min=749000)"
    )


def test_b_and_c_session_state_invariants() -> None:
    ch = make_chain(tip_h=750000, now=1770000000)
    k_iss_o, k_iss_g = kp("sess-iss-o"), kp("sess-iss-g")
    k_exec, k_rcpt = kp("sess-exec"), kp("sess-rcpt")
    iss_reg = {"txid": h32("sess-iss-reg"), "vout": 0}
    exec_reg = {"txid": h32("sess-exec-reg"), "vout": 0}
    add_name(ch, "id/s-iss", iss_reg, k_iss_o["owner_pol"], {"link": {"grant": k_iss_g["xonly"]}}, first_h=748000, upd_h=748100)
    add_name(ch, "id/s-exec", exec_reg, k_exec["owner_pol"], {}, first_h=748000, upd_h=748100)

    # Host manifest + issuer manifest binding ("mail", "work") -> id/s-exec
    iss_man = {
        "network": "main",
        "owner": "id/s-iss",
        "providers": [
            {
                "label": "work",
                "provider": {"name": "id/s-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg},
                "service_type": "mail",
            }
        ],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    iss_man_sha = sl.content_addr(iss_man)
    add_name(
        ch,
        "id/s-iss",
        iss_reg,
        k_iss_o["owner_pol"],
        {"link": {"grant": k_iss_g["xonly"]}, "m": {"h": iss_man_sha, "s": 1}},
        first_h=748000,
        upd_h=748200,
    )

    target = "mailbox:id/s-iss:work"
    q_grant = [{"kind": "seallink/count", "max": "10", "resource": target, "unit": "messages", "window": "term"}]
    q_narrow = [{"kind": "seallink/count", "max": "1", "resource": target, "unit": "messages", "window": "term"}]
    exec_cfg = {
        "key": k_exec["xonly"],
        "mailbox_bindings": {target: {"name": "id/s-iss", "registration": iss_reg}},
        "name": "id/s-exec",
        "pin": {"name": "id/s-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg},
    }
    iss_pin = {
        "name": "id/s-iss",
        "owner_policy": k_iss_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": k_iss_g["role_pol"],
    }
    genv, itx, _ = make_grant_with_anchor(
        ch,
        prefix="sess-g",
        issuer_pin=iss_pin,
        issuer_grant_k=k_iss_g,
        recipient={"key": k_rcpt["xonly"], "mode": "key"},
        executor={"key": k_exec["xonly"], "name": "id/s-exec"},
        capabilities=[{"action": "mail/read", "quotas": q_grant, "target": target}],
    )
    gid = sl.object_id(genv["payload"])

    # Two auth seals: S1 (SPENT on chain!) and S2 (UNSPENT on chain!)
    k_s1, k_s2 = kp("oa-s1"), kp("oa-s2")
    s1_tx, s1_spend_tx, s2_tx = h32("oa-s1-tx"), h32("oa-s1-spend"), h32("oa-s2-tx")
    add_tx(ch, s1_tx, 749500, {"0": {"script_pubkey_hex": k_s1["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, s1_spend_tx, 749800, {}, inputs=[w_input(ch, s1_tx, 0, key_info=k_s1)])
    ch["txs"][s1_tx]["outputs"]["0"]["spent_by_txid"] = s1_spend_tx
    add_tx(ch, s2_tx, 749500, {"0": {"script_pubkey_hex": k_s2["p2wpkh_spk"], "value_sat": 1000}})
    seal_s1 = {"script_policy": k_s1["owner_pol"], "txid": s1_tx, "vout": 0}
    seal_s2 = {"script_policy": k_s2["owner_pol"], "txid": s2_tx, "vout": 0}

    v = make_verifier()
    tok1 = "a" * 64
    tok1_h = sl.sha256(tok1.encode("utf-8")).hex()
    tok2 = "b" * 64
    tok2_h = sl.sha256(tok2.encode("utf-8")).hex()
    sid = h32("sid-reopen")

    # ---- Test B: op="open" on already-open session overwrites immutable opener_auth_seal (S1 spent -> S2 unspent) ----
    jid_b = h32("j-sess-b")
    j_b = FencedJournal(jid_b, chain_scope=CHAIN_SCOPE)
    open1_body = {
        "expires_at": ch["now"] + 1800,
        "grant_id": gid,
        "nonce": h32("n-open-1"),
        "op": "open",
        "opener_auth_seal": seal_s1,  # SPENT!
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "quotas": q_grant,
        "recorded_at": ch["now"] - 60,
        "request_id": sid,
        "root_recent_height": 749900,
        "session_id": sid,
        "slot_binding": "slot-1",
        "token_sha256": tok1_h,
    }
    j_b.append("session-state", open1_body)

    # NEGATIVE CONTROL B1: Before second op="open", spent opener_auth_seal S1 forces verify_bearer_session -> REFUSE(SESSION_INVALID)
    j_b_neg, _ = _replay_with_witness(j_b, jid_b)
    res_b_neg = v.verify_bearer_session(
        tok1,
        "slot-1",
        clean_ch(ch),
        j_b_neg,
        grant_env=genv,
        presented_manifests={"id/s-iss": iss_man},
        action="mail/read",
        target=target,
        arguments={"folder": "Inbox", "message_id": "m1"},
        executor_cfg=exec_cfg,
    )
    assert res_b_neg.verdict == "REFUSE" and res_b_neg.refusal_code == "SESSION_INVALID", res_b_neg

    # NEGATIVE CONTROL B2: Re-opening a CLOSED session IS rejected with ValueError("SESSION_INVALID")
    j_closed = FencedJournal(h32("j-sess-closed"), chain_scope=CHAIN_SCOPE)
    j_closed.append("session-state", open1_body)
    j_closed.append(
        "session-state",
        {
            "expires_at": ch["now"] + 1800,
            "grant_id": gid,
            "nonce": h32("n-close-1"),
            "op": "close",
            "recorded_at": ch["now"] - 30,
            "request_id": h32("req-close-1"),
            "session_id": sid,
            "slot_binding": "slot-1",
        },
    )
    try:
        j_closed.append("session-state", {**open1_body, "nonce": h32("n-reopen-closed"), "opener_auth_seal": seal_s2})
        raise AssertionError("expected SESSION_INVALID on closed session re-open")
    except ValueError as exc:
        assert str(exc) == "SESSION_INVALID", exc

    # POSITIVE EXPLOIT B: Re-appending op="open" on the ALREADY-OPEN session_id succeeds and overwrites opener_auth_seal S1 -> S2!
    j_b.append(
        "session-state",
        {
            **open1_body,
            "nonce": h32("n-open-2"),
            "opener_auth_seal": seal_s2,  # UNSPENT!
            "recorded_at": ch["now"] - 10,
            "request_id": h32("req-open-2"),
        },
    )
    j_b_pos, _ = _replay_with_witness(j_b, jid_b)
    assert j_b_pos.sessions_by_id[sid]["opener_auth_seal"] == seal_s2
    res_b_pos = v.verify_bearer_session(
        tok1,
        "slot-1",
        clean_ch(ch),
        j_b_pos,
        grant_env=genv,
        presented_manifests={"id/s-iss": iss_man},
        action="mail/read",
        target=target,
        arguments={"folder": "Inbox", "message_id": "m1"},
        executor_cfg=exec_cfg,
    )
    assert res_b_pos.verdict == "ADMIT", res_b_pos
    print(
        f"[PASS] S3-2B (session-state open-session overwrite:1294-1298,1501): 2nd op='open' overwrote spent opener_auth_seal "
        f"S1->S2 -> verify_bearer_session ADMITTED revoked opener session! "
        f"(neg control: before overwrite REFUSE({res_b_neg.refusal_code}); closed-session re-open raised SESSION_INVALID)"
    )

    # ---- Test C: op="extend" with new token_sha256 leaves old tok1 pointing to stale pre-extend quotas (max=10 vs max=1) ----
    jid_c = h32("j-sess-c")
    j_c = FencedJournal(jid_c, chain_scope=CHAIN_SCOPE)
    sid_c = h32("sid-rot")
    j_c.append(
        "session-state",
        {
            **open1_body,
            "nonce": h32("n-rot-open"),
            "opener_auth_seal": seal_s2,
            "request_id": sid_c,
            "session_id": sid_c,
            "token_sha256": tok1_h,
        },
    )
    # Schema-valid op="extend" rotating token_sha256 -> tok2_h and narrowing quotas max=10 -> max=1!
    j_c.append(
        "session-state",
        {
            "expires_at": ch["now"] + 900,
            "grant_id": gid,
            "nonce": h32("n-rot-ext"),
            "op": "extend",
            "quotas": q_narrow,  # narrowed to max="1"!
            "recorded_at": ch["now"] - 10,
            "request_id": h32("req-rot-ext"),
            "session_id": sid_c,
            "slot_binding": "slot-1",
            "token_sha256": tok2_h,
        },
    )
    j_c_pos, _ = _replay_with_witness(j_c, jid_c)
    # 1st call via tok2 consumes 1/1 session quota -> ADMIT
    r_c1 = v.verify_bearer_session(
        tok2, "slot-1", clean_ch(ch), j_c_pos, grant_env=genv, presented_manifests={"id/s-iss": iss_man},
        action="mail/read", target=target, arguments={"folder": "Inbox", "message_id": "m1"}, executor_cfg=exec_cfg,
    )
    assert r_c1.verdict == "ADMIT", r_c1
    # NEGATIVE CONTROL C: 2nd call via tok2 hits narrowed max=1 -> REFUSE(QUOTA_EXCEEDED)
    r_c_neg = v.verify_bearer_session(
        tok2, "slot-1", clean_ch(ch), j_c_pos, grant_env=genv, presented_manifests={"id/s-iss": iss_man},
        action="mail/read", target=target, arguments={"folder": "Inbox", "message_id": "m2"}, executor_cfg=exec_cfg,
    )
    assert r_c_neg.verdict == "REFUSE" and r_c_neg.refusal_code == "QUOTA_EXCEEDED", r_c_neg
    # POSITIVE EXPLOIT C: 2nd call via OLD tok1 still reads stale quotas (max=10) -> ADMITS 2/1, bypassing narrowed quota!
    r_c_pos = v.verify_bearer_session(
        tok1, "slot-1", clean_ch(ch), j_c_pos, grant_env=genv, presented_manifests={"id/s-iss": iss_man},
        action="mail/read", target=target, arguments={"folder": "Inbox", "message_id": "m2"}, executor_cfg=exec_cfg,
    )
    assert r_c_pos.verdict == "ADMIT", r_c_pos
    print(
        f"[PASS] S3-2C (session-state extend token desync:1525-1526): old tok1 kept stale quotas max=10 after extend "
        f"narrowed to max=1 -> verify_bearer_session(tok1) ADMITTED 2nd call! "
        f"(neg control: tok2 refused 2nd call with {r_c_neg.refusal_code})"
    )


def test_d_manifest_head_removed_sets_erasure() -> None:
    ch = make_chain(tip_h=750000, now=1770000000)
    k_o = kp("mh-owner")
    reg = {"txid": h32("mh-reg"), "vout": 0}
    # Manifest seq=7 reintroduces sets.devices at seq=5 (<= previously removed seq=5!)
    man_resurrect = {
        "network": "main",
        "owner": "id/mh-user",
        "seq": 7,
        "sets": {"devices": {"seq": 5, "sha256": h32("resurrected-dev-set")}},
        "type": "seallink-manifest/1",
    }
    man_sha = sl.content_addr(man_resurrect)
    add_name(ch, "id/mh-user", reg, k_o["owner_pol"], {"m": {"h": man_sha, "s": 7}}, first_h=748000, upd_h=749000)

    v = make_verifier()
    nrec, nerr = v.resolve_name("id/mh-user", clean_ch(ch))
    assert nerr is None and nrec is not None

    jid_d = h32("j-mh-d")
    j_d = FencedJournal(jid_d, chain_scope=CHAIN_SCOPE)
    # Entry 1: records removal of devices at seq=5 (anchoring_txid orphaned/different -> reorg scenario)
    j_d.append(
        "manifest-head",
        {
            "anchoring_txid": h32("old-anc-1"),
            "manifest_sha256": h32("old-man-1"),
            "name": "id/mh-user",
            "registration": reg,
            "removed_sets": {"devices": 5},
            "seq": 5,
        },
    )
    # NEGATIVE CONTROL D: With removed_sets={"devices": 5} intact, resolve_manifest REFUSES MANIFEST_ROLLBACK!
    j_d_neg, _ = _replay_with_witness(j_d, jid_d)
    _, merr_neg = v.resolve_manifest("id/mh-user", nrec, {"id/mh-user": man_resurrect}, clean_ch(ch), j_d_neg, record_head=False)
    assert merr_neg == "MANIFEST_ROLLBACK", merr_neg

    # POSITIVE EXPLOIT D: Appending/replaying a schema-valid manifest-head seq=6 that omits removed_sets ERASES removed_sets!
    j_d.append(
        "manifest-head",
        {
            "anchoring_txid": h32("old-anc-2"),
            "manifest_sha256": h32("old-man-2"),
            "name": "id/mh-user",
            "registration": reg,
            "seq": 6,
        },
    )
    j_d_pos, _ = _replay_with_witness(j_d, jid_d)
    assert "removed_sets" not in j_d_pos.manifest_heads[("id/mh-user", f"{reg['txid']}:0")]
    man_ok, merr_pos = v.resolve_manifest("id/mh-user", nrec, {"id/mh-user": man_resurrect}, clean_ch(ch), j_d_pos, record_head=False)
    assert merr_pos is None and man_ok is not None, (man_ok, merr_pos)
    print(
        f"[PASS] S3-2D (manifest-head removed_sets erasure:1456-1467): replay/append erased removed_sets['devices']=5 -> "
        f"resolve_manifest ADMITTED resurrected set at seq=5! (neg control: REFUSE({merr_neg}))"
    )


if __name__ == "__main__":
    test_a_role_closure_weakening()
    test_b_and_c_session_state_invariants()
    test_d_manifest_head_removed_sets_erasure()
    print("ALL S3-2 ASSERTIONS PASSED!")
