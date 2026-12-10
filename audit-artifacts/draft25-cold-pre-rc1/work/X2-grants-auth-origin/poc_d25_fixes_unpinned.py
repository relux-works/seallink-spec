"""PoC X2 (c): draft.25 fixes in the X2 scope (D25-FIX-07/08/09/13) that the portable security vectors do not pin.

For each fix, a source patch neutralizes exactly that fix in a temp copy of tools/ (the checkout is never modified);
every security case of the affected runners is re-run through the patched reference in a fresh subprocess and
compared with its published expected_verdict/expected_refusal. "UNPINNED" = 0 flips (the reference can drop the fix
without changing one canonical verdict). Usage: python poc_d25_fixes_unpinned.py [checkout]
"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X
import x2neutralize as N

V = "seallink_verifier.py"
R = "seallink_ref.py"
GRANT_RUNNERS = ["invocation", "session_lifecycle", "bearer_session", "multi_step_journal", "two_phase_commit", "commit_edge", "single_use_seal", "single_use_anti_dos", "restart_recovery", "sibling_rows_replay", "replay_journal_tamper"]
AUTH_RUNNERS = ["auth_challenge", "auth_upgrade", "owner_command", "statement", "invocation", "session_lifecycle", "set_entry", "cert_entry_proof", "member_entry_proof", "federation", "migration"]
PATCHES = [
    ("D25-FIX-07 universal read-only closure context (_journal_read_only_closures -> no-op)",
     [(V, "    if journal is None:\n        yield\n        return\n    prev = journal._read_only_closures", "    if True:\n        yield\n        return\n    prev = journal._read_only_closures")], None),
    ("D25-FIX-07 B02 depth-2 delegate pre-auth before Step 8/9 closures (block removed)",
     [(V, "        if len(ppath) == 2:\n            if \"delegate\" not in root_gp", "        if False:\n            if \"delegate\" not in root_gp")], GRANT_RUNNERS + ["federation"]),
    ("D25-FIX-07 F-16B entry pin/statement binding before closures (block removed)",
     [(V, "        if _entry_match_check is not None:\n            em_err = _entry_match_check(e_res)", "        if False:\n            em_err = _entry_match_check(e_res)")], ["set_entry", "cert_entry_proof", "member_entry_proof", "auth_challenge", "auth_upgrade", "statement", "invocation", "session_lifecycle", "owner_command", "multi_step_journal"]),
    ("D25-FIX-07 F-16C gossip revocation role check read-only (journal=None -> journal)",
     [(V, "prp[\"issuer\"], pr_res, prp[\"role\"], chain.tip_height, chain, resolve_at_tip=True, journal=None,", "prp[\"issuer\"], pr_res, prp[\"role\"], chain.tip_height, chain, resolve_at_tip=True, journal=journal,")], ["artifact_ticket", "credential", "notary_act", "release"]),
    ("D25-FIX-07 F-16A verify_log_fraud 0x0b(log_seal) freeze read-only (persist_to_journal=True)",
     [(V, "cp_p[\"issuer\"], valid_lids, chain, journal=journal, at_height=h_c, persist_to_journal=False, log_root_height=cp_f_root_h", "cp_p[\"issuer\"], valid_lids, chain, journal=journal, at_height=h_c, persist_to_journal=True, log_root_height=cp_f_root_h")], ["log_fraud"]),
    ("D25-FIX-07 B02-B migration holder closure only after dest_accept auth (gate removed)",
     [(V, "                if h_sig_ok and journal is not None:\n                    d_stmt_pre", "                if journal is not None:\n                    d_stmt_pre"), (V, "                    if (\n                        ok_ds_pre\n                        and isinstance(d_rkey_pre, str)", "                    if True or (\n                        ok_ds_pre\n                        and isinstance(d_rkey_pre, str)")], ["migration", "multi_step_journal"]),
    ("D25-FIX-07 M01d federation owner-command read-only until cmd_ok (always writable)",
     [(V, "            with _journal_read_only_closures(journal if not cmd_ok else None):", "            with _journal_read_only_closures(None):")], ["federation"]),
    ("D25-FIX-07 M04a continuity witness ahead -> JOURNAL_FENCED (reverted to JOURNAL_LOST)",
     [(V, "        if self.witness_pos > self.pos:\n            return \"JOURNAL_FENCED\"", "        if self.witness_pos > self.pos:\n            return \"JOURNAL_LOST\"")], ["continuity", "journal_cas_fence", "restart_recovery", "two_phase_commit", "multi_step_journal", "invocation", "replay_journal_tamper"]),
    ("D25-FIX-08 H01 R8.5 per-parent-capability narrowing (check_whole_parent_budget_r85 reverted to the verbatim draft.24 function)",
     [N.d24_r85_revert_patch(X.CK)], GRANT_RUNNERS + ["federation"]),
    ("D25-FIX-08 FORK#4 zero-debit halt anti-flood cap (cap check removed)",
     [(V, "                    if is_zero_debit_halt:\n", "                    if False:\n")], GRANT_RUNNERS),
    ("D25-FIX-08 M-9 halt admitted when ceiling == 0 (d24 'ceiling == 0' refusal restored)",
     [(V, "                    used = journal.quotas_used.get(bkey, 0) + planned_usage_delta.get(bkey, 0)\n                    if used + reserve_amt > ceiling:", "                    used = journal.quotas_used.get(bkey, 0) + planned_usage_delta.get(bkey, 0)\n                    if used + reserve_amt > ceiling or ceiling == 0:")], GRANT_RUNNERS),
    ("D25-FIX-08 F-31(b) same-action sibling quota debited (d24 any-other-cap exclusion restored)",
     [(V, "            } - same_action_3tuples\n", "            } | {(oq[\"kind\"], oq[\"resource\"], oq[\"unit\"]) for ocap in gp.get(\"capabilities\", []) if ocap is not cand_cap_bs for oq in ocap.get(\"quotas\", [])}\n")], ["session_lifecycle", "bearer_session"]),
    ("D25-FIX-08 F-17A mail/read unconditional max_bytes check (removed)",
     [(V, "            if arguments.get(\"max_bytes\") is not None:\n                arg_mb_u", "            if False:\n                arg_mb_u")], GRANT_RUNNERS + ["federation"]),
    ("D25-FIX-08 F-17A mail/read unconditional sender_domain check (removed)",
     [(V, "            if arguments.get(\"sender_domain\") is not None:\n                if actual_message_meta is None or \"sender_domain\" not in actual_message_meta:", "            if False:\n                if actual_message_meta is None or \"sender_domain\" not in actual_message_meta:")], GRANT_RUNNERS + ["federation"]),
    ("D25-FIX-08/09 E-05 legacy 4-tuple MigrationAppliedSeed rejected (accepted again)",
     [(V, "                elif any(k in mid for k in _MIG_WM_FIELDS):", "                elif False:")], ["migration", "multi_step_journal", "journal_entry_wire", "continuity", "restart_recovery", "replay_journal_tamper"]),
    ("D25-FIX-09 ASCII-only lowercase of export path segments (Unicode str.lower restored)",
     [(V, "        cur = cur.translate(_ASCII_LOWER_TRANS)", "        cur = cur.lower()")], ["migration"]),
    ("D25-FIX-09 .ssh/.gnupg reserved segments (removed from denylist)",
     [(V, "_FORBIDDEN_EXPORT_DIR_SEGMENTS = frozenset({\".seallink\", \"seallink-secrets\", \"secrets\", \"keys\", \".ssh\", \".gnupg\"})", "_FORBIDDEN_EXPORT_DIR_SEGMENTS = frozenset({\".seallink\", \"seallink-secrets\", \"secrets\", \"keys\"})")], ["migration"]),
    ("D25-FIX-09 M13 `.ssh` reserved segment alone (removed from denylist; `.gnupg` kept)",
     [(V, "_FORBIDDEN_EXPORT_DIR_SEGMENTS = frozenset({\".seallink\", \"seallink-secrets\", \"secrets\", \"keys\", \".ssh\", \".gnupg\"})", "_FORBIDDEN_EXPORT_DIR_SEGMENTS = frozenset({\".seallink\", \"seallink-secrets\", \"secrets\", \"keys\", \".gnupg\"})")], ["migration"]),
    ("D25-FIX-09 M04b verify_verdict 0x03 Witness-W check (removed)",
     [(V, "            if not self._tx_satisfies_witness_w(atx, chain):\n                return VerifierResult(\"REFUSE\", \"CHAIN_TX_CONSTRUCTION\")\n        return VerifierResult(\"ADMIT\", None, outcome=\"executed\", details={\"verdict_id\"", "            if False:\n                return VerifierResult(\"REFUSE\", \"CHAIN_TX_CONSTRUCTION\")\n        return VerifierResult(\"ADMIT\", None, outcome=\"executed\", details={\"verdict_id\"")], ["verdict"]),
    ("D25-FIX-13 FORK#7 on-curve check for every nostr.names.<k> (loop removed)",
     [(V, "                for _nk, _npk in n_names.items():\n                    if isinstance(_npk, str) and not sl.is_valid_xonly_pubkey(_npk):", "                for _nk, _npk in ():\n                    if isinstance(_npk, str) and not sl.is_valid_xonly_pubkey(_npk):")], ["name_resolve", "origin_status", "raw_wire", "tier2_name_history", "statement", "auth_challenge", "auth_upgrade", "set_entry", "invocation"]),
    ("D25-FIX-13 H04 NameStr-only {expected_rp_id} fallback (any service_id falls back to apex)",
     [(V, "                elif eff_exp_rp is not None and _NAMECOIN_SERVICE_ID_RE.fullmatch(service_id):", "                elif eff_exp_rp is not None:")], ["auth_challenge", "auth_upgrade"]),
    ("D25-FIX-13 L11 binary CIDv1 validation (regex only)",
     [(R, "    ver, pos = _decode_uvarint_minimal(raw, 0)\n    if ver != 1:", "    return True\n    ver, pos = _decode_uvarint_minimal(raw, 0)\n    if ver != 1:")], ["raw_wire", "statement", "set_entry", "name_resolve", "invocation", "artifact_ticket", "credential", "origin_status"]),
    ("D25-FIX-14 H20 WIRE_SIGNATURE before 0x0b CRED_ISSUER_CLOSED in verify_issuer_role_at_height (moved after)",
     [(V, "        if not ok_sig:\n            return scode\n        # D19-DEC-1C", "        # D19-DEC-1C")], ["issuer_role", "credential", "notary_act", "release", "log_checkpoint", "artifact_ticket", "log_fraud"]),
]
# non-auth implicit expected_hosts default {expected_rp_id} (B05): 6 sites
B05 = [(V, "frozenset({eff_rp}) if eff_rp else None", "None", 2),
       (V, "else frozenset({eff_rp})\n", "else None\n", 1),
       (V, "else frozenset({exp_rp_chk})", "else None", 1),
       (V, "else frozenset({exp_rp})\n", "else None\n", 2)]
PATCHES.append(("D25-FIX-13 B05 non-auth implicit expected_hosts = {expected_rp_id} (all 6 sites -> None)", B05, ["owner_command", "statement", "invocation", "session_lifecycle", "federation", "cert_entry_proof", "set_entry", "multi_step_journal"]))


def main():
    t0 = time.time()
    rows = []
    for title, patches, runners in PATCHES:
        n, fl, counts = N.flips(X.CK, patches, runners=runners)
        rows.append((title, n, fl))
        st = "UNPINNED" if not fl else f"pinned by {len(fl)}"
        print(f"[{st:12s}] {title}: ran {n} cases ({'all runners' if runners is None else ','.join(runners[:4]) + ('…' if len(runners) > 4 else '')}); flips={len(fl)}", flush=True)
        for cid, exp, got in fl[:6]:
            print(f"      {cid}: expected {exp} got {got}")
    unp = [t for t, n, fl in rows if not fl]
    print(f"\n{len(unp)}/{len(rows)} neutralized fixes flip 0 canonical security verdicts ({time.time()-t0:.0f}s):")
    for t in unp:
        print("   -", t)
    X.result(bool(unp), f"{len(unp)}/{len(rows)} X2-scope draft.25 fixes can be removed from the reference without changing any security-vector verdict")


X.main_guard(main)
