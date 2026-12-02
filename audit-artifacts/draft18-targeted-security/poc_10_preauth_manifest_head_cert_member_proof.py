#!/usr/bin/env python3
"""PoC 10 (MEDIUM): Pre-authentication `manifest-head` journal writes in verify_cert_entry_proof
and verify_member_entry_proof (H-12 incomplete closure).

Target: tools/seallink_verifier.py:10302, 10366
Ref:    SPEC-03 / R17-1 H-12 (zero journal writes on REFUSE / unauthenticated callers)

Demonstrates that draft.18 moved `manifest-head` writes post-auth across 7 entrypoints
(admit_and_reserve, verify_session_open, verify_owner_command, verify_auth_challenge,
verify_auth_upgrade, verify_statement, etc.) using `record_manifest_head=False`, BUT left
`verify_cert_entry_proof` (L10302) and `verify_member_entry_proof` (L10366) calling
`verify_set_entry(..., journal=journal)` with the default `record_manifest_head=True`!

Attack:
  An unauthenticated caller submits a valid PUBLIC `cert_proof` (or `member_proof`) paired
  with a FORGED / INVALID-SIGNATURE `stmt_env` (or mismatched `statement_id`) to
  `verify_cert_entry_proof` / `verify_member_entry_proof`.
  Both entrypoints return `REFUSE`, YET `journal.manifest_heads` and `journal.entries` have
  ALREADY been mutated!

Exit code 0 iff BOTH bugs AND negative control reproduce cleanly.
"""

from __future__ import annotations

import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv


def main() -> int:
    ch = make_chain(tip_h=750500)
    k_own, k_wrong, k_peer = kp("c10-own"), kp("c10-wrong"), kp("c10-peer")
    own_reg = {"txid": h32("c10-own-fu"), "vout": 0}
    peer_reg = {"txid": h32("c10-peer-fu"), "vout": 0}
    own_pin = {"name": "id/org", "owner_policy": k_own["owner_pol"], "registration": own_reg}
    peer_pin = {"name": "id/alice", "owner_policy": k_peer["owner_pol"], "registration": peer_reg}

    # Build a valid cert entry & valid member entry published under id/org's public manifest
    now = ch["now"]
    valid_stmt_p = {
        "genesis": MAIN_GENESIS,
        "issuer": own_pin,
        "network": "main",
        "not_after": now + 3600,
        "not_before": now - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": peer_pin, "relation": "member"},
        "type": "seallink-statement/1",
    }
    valid_stmt = sl.sign_envelope(valid_stmt_p, [k_own["sk"]])
    # Unauthenticated attacker's FORGED statement (signed with WRONG key!)
    forged_stmt = sl.sign_envelope(valid_stmt_p, [k_wrong["sk"]])

    ce_entry = {
        "network": "main",
        "owner": "id/org",
        "salt": h32("c10-ce-salt"),
        "seq": 1,
        "statement_content_addr": sl.content_addr(valid_stmt),
        "statement_id": sl.object_id(valid_stmt_p),
        "statement_kind": "identity-link",
        "type": "seallink-cert-entry/1",
    }
    ce_root, ce_pfs = sl.build_salted_set_merkle([ce_entry], depth=20, mask_seed=b"\x31" * 32)
    ce_head = {"merkle_root": ce_root, "network": "main", "owner": "id/org", "seq": 1, "set_kind": "certs", "type": "seallink-set-head/1"}
    ce_pf = {"entry": ce_entry, "head": ce_head, "proof": ce_pfs[sl.signing_digest(ce_entry).hex()]}

    me_seal_tx = h32("c10-me-seal")
    add_tx(ch, me_seal_tx, 749000, {"0": {"script_pubkey_hex": k_own["p2wpkh_spk"], "value_sat": 546}})
    me_entry = {
        "name": "id/alice",
        "network": "main",
        "owner": "id/org",
        "owner_policy": k_peer["owner_pol"],
        "registration": peer_reg,
        "roles": ["staff"],
        "salt": h32("c10-me-salt"),
        "seal": {"script_policy": k_own["owner_pol"], "txid": me_seal_tx, "vout": 0},
        "type": "seallink-member-entry/1",
    }
    me_root, me_pfs = sl.build_salted_set_merkle([me_entry], depth=34, mask_seed=b"\x32" * 32)
    me_head = {"merkle_root": me_root, "network": "main", "owner": "id/org", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
    me_pf = {"entry": me_entry, "head": me_head, "proof": me_pfs[sl.signing_digest(me_entry).hex()]}

    org_man = {
        "network": "main",
        "owner": "id/org",
        "seq": 1,
        "sets": {
            "certs": {"seq": 1, "sha256": sl.content_addr(ce_head)},
            "members": {"seq": 1, "sha256": sl.content_addr(me_head)},
        },
        "type": "seallink-manifest/1",
    }
    add_name(ch, "id/org", own_reg, k_own["owner_pol"], {"m": {"h": sl.content_addr(org_man), "s": 1}})
    add_name(ch, "id/alice", peer_reg, k_peer["owner_pol"], {})

    v = make_verifier()

    # POSITIVE CONTROL 1: verify_cert_entry_proof with FORGED statement returns REFUSE, YET mutates journal.manifest_heads!
    j1 = sv.FencedJournal(h32("c10-j1"), chain_scope=("main", MAIN_GENESIS))
    assert len(j1.entries) == 0 and len(j1.manifest_heads) == 0
    r1 = v.verify_cert_entry_proof(ce_pf, forged_stmt, clean_ch(ch), owner_manifest=org_man, journal=j1)
    print(f"[POS-1] verify_cert_entry_proof(forged stmt):   verdict={r1.verdict}, refusal={r1.refusal_code}, journal_entries={len(j1.entries)}, manifest_heads={list(j1.manifest_heads.keys())}")
    assert r1.verdict == "REFUSE" and len(j1.entries) > 0 and any(k[0] == "id/org" for k in j1.manifest_heads), (r1, j1.entries, j1.manifest_heads)

    # POSITIVE CONTROL 2: verify_member_entry_proof with mismatched member_pin returns REFUSE, YET mutates journal.manifest_heads!
    j2 = sv.FencedJournal(h32("c10-j2"), chain_scope=("main", MAIN_GENESIS))
    wrong_member_pin = {"name": "id/mallory", "owner_policy": k_wrong["owner_pol"], "registration": {"txid": h32("c10-mal"), "vout": 0}}
    r2 = v.verify_member_entry_proof(me_pf, wrong_member_pin, "id/org", org_man, clean_ch(ch), journal=j2)
    print(f"[POS-2] verify_member_entry_proof(wrong pin):   verdict={r2.verdict}, refusal={r2.refusal_code}, journal_entries={len(j2.entries)}, manifest_heads={list(j2.manifest_heads.keys())}")
    assert r2.verdict == "REFUSE" and len(j2.entries) > 0 and any(k[0] == "id/org" for k in j2.manifest_heads), (r2, j2.entries, j2.manifest_heads)

    # NEGATIVE CONTROL: verify_statement with the exact same forged statement leaves journal completely untouched (0 entries)!
    j_neg = sv.FencedJournal(h32("c10-jneg"), chain_scope=("main", MAIN_GENESIS))
    r_neg = v.verify_statement(forged_stmt, clean_ch(ch), journal=j_neg, owner_manifest=org_man)
    print(f"[NEG]   verify_statement(forged stmt):          verdict={r_neg.verdict}, refusal={r_neg.refusal_code}, journal_entries={len(j_neg.entries)}, manifest_heads={list(j_neg.manifest_heads.keys())}")
    assert r_neg.verdict == "REFUSE" and len(j_neg.entries) == 0 and len(j_neg.manifest_heads) == 0, (r_neg, j_neg.entries)

    print("SUCCESS: PoC 10 reproduced pre-auth manifest-head journal mutation on REFUSE in cert/member entry proofs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
