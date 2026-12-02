#!/usr/bin/env python3
"""PoC 08 (HIGH/MEDIUM): Inverted-window assent (expires_at <= issued_at) admitted in verify_assent
(D18-DEC-7B regression) & missing 72h TTL enforcement in verify_migration (SPEC-05 §2.2).

Target:
  - tools/seallink_verifier.py:6895-6902 (verify_assent)
  - tools/seallink_verifier.py:13690-13700 (verify_migration)
Ref: SPEC-05 §2.2 / D18-DEC-7B

Demonstrates TWO assent lifetime enforcement defects:
  1. D18-DEC-7B regression in `verify_assent` (L6895-6902):
     Draft 18 added `block_time_lag_slack_seconds` (default 7200s) to the upper bound
     `ap["issued_at"] > anchor_time + slack_s`, breaking the prior implicit invariant
     `issued_at <= anchor_time < expires_at => issued_at < expires_at`, WITHOUT adding
     an explicit `ap["expires_at"] <= ap["issued_at"]` guard!
     Result: An assent with NEGATIVE lifetime (`issued_at = anchor_time + 7000`,
     `expires_at = anchor_time + 5000`, i.e., expired 2000s BEFORE issuance!) is ADMITTED!
  2. Missing 72h (`259200s`) assent TTL bound in `verify_migration` (L13690-13700):
     `SPEC-05 §2.2` caps ALL `seallink-assent/1` lifetimes at `expires_at - issued_at <= 259200` (72h).
     `verify_migration` checks `issued_at > now` and `expires_at <= now` but NEVER checks
     `expires_at - issued_at > 259200`, ADMITTING a 10-year `holder_assent`!

Exit code 0 iff BOTH defects AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv


def test_part_a_verify_assent_inverted_window() -> None:
    ch = make_chain(tip_h=750500)
    k_pa, k_pb = kp("c08-pa"), kp("c08-pb")
    ka_o, kb_o = kp("c08-ao"), kp("c08-bo")
    ra, rb = {"txid": h32("c08-ra"), "vout": 0}, {"txid": h32("c08-rb"), "vout": 0}
    add_name(ch, "id/alice", ra, ka_o["owner_pol"], {"link": {"grant": k_pa["xonly"]}}, first_h=748000, upd_h=748100)
    add_name(ch, "id/bob", rb, kb_o["owner_pol"], {"link": {"grant": k_pb["xonly"]}}, first_h=748000, upd_h=748100)

    contract = {
        "clause_commitments": [h32("c1-commit")],
        "contract_salt": h32("c08-csalt"),
        "genesis": MAIN_GENESIS,
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": ra},
                "party_id": "alice",
                "role": "buyer",
                "signing_policy": {"m": 1, "pks": [k_pa["xonly"]]},
            },
            {
                "name_pin": {"name": "id/bob", "owner_policy": kb_o["owner_pol"], "registration": rb},
                "party_id": "bob",
                "role": "seller",
                "signing_policy": {"m": 1, "pks": [k_pb["xonly"]]},
            },
        ],
        "profile": "generic/bilateral-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(contract)
    anchor_h = 749500
    anchor_t = ch["block_times"][str(anchor_h)]
    atx = h32("c08-anchor")
    add_tx(ch, atx, anchor_h, {}, opreturn_hex=sl.encode_opreturn(0x01, cid).hex())

    # POSITIVE CONTROL A: Negative-lifetime assent (expires_at = issued_at - 2000s!)
    assent_inv_p = {
        "expires_at": anchor_t + 5000,  # BEFORE issued_at!
        "genesis": MAIN_GENESIS,
        "issued_at": anchor_t + 7000,   # <= anchor_t + 7200 slack!
        "network": "main",
        "nonce": h32("c08-n-inv"),
        "party_id": "alice",
        "party_name": "id/alice",
        "party_role": "buyer",
        "target_id": cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    assent_inv_env = sl.sign_envelope(assent_inv_p, [k_pa["sk"]])
    v = make_verifier()
    r_inv = v.verify_assent(
        assent_inv_env, contract, None, clean_ch(ch),
        anchor_time=anchor_t, anchor_height=anchor_h, contract_anchor_txid=atx,
    )
    print(f"[POS-A] verify_assent with inverted window (issued_at={assent_inv_p['issued_at']} > expires_at={assent_inv_p['expires_at']}): verdict={r_inv.verdict}, refusal={r_inv.refusal_code}")
    assert r_inv.verdict == "ADMIT", r_inv

    # NEGATIVE CONTROL A1: expires_at <= anchor_t is properly refused CONTRACT_ASSENT_INVALID
    assent_exp_env = sl.sign_envelope({**assent_inv_p, "issued_at": anchor_t - 60, "expires_at": anchor_t}, [k_pa["sk"]])
    r_exp = v.verify_assent(
        assent_exp_env, contract, None, clean_ch(ch),
        anchor_time=anchor_t, anchor_height=anchor_h, contract_anchor_txid=atx,
    )
    print(f"[NEG-A1] verify_assent with expires_at == anchor_time: verdict={r_exp.verdict}, refusal={r_exp.refusal_code}")
    assert r_exp.verdict == "REFUSE" and r_exp.refusal_code == "CONTRACT_ASSENT_INVALID", r_exp

    # NEGATIVE CONTROL A2: expires_at - issued_at > 259200 (72h) IS refused in verify_assent
    assent_ttl_env = sl.sign_envelope({**assent_inv_p, "issued_at": anchor_t - 60, "expires_at": anchor_t - 60 + 259201}, [k_pa["sk"]])
    r_ttl = v.verify_assent(
        assent_ttl_env, contract, None, clean_ch(ch),
        anchor_time=anchor_t, anchor_height=anchor_h, contract_anchor_txid=atx,
    )
    print(f"[NEG-A2] verify_assent with TTL=259201s (>72h): verdict={r_ttl.verdict}, refusal={r_ttl.refusal_code}")
    assert r_ttl.verdict == "REFUSE" and r_ttl.refusal_code == "CONTRACT_ASSENT_INVALID", r_ttl


def test_part_b_verify_migration_missing_72h_ttl() -> None:
    ch = make_chain(tip_h=750500)
    k_src_o, k_src_r = kp("c08m-so"), kp("c08m-sr")
    k_dst_o, k_dst_r = kp("c08m-do"), kp("c08m-dr")
    k_h_o, k_h_g = kp("c08m-ho"), kp("c08m-hg")
    s_reg, d_reg, h_reg = {"txid": h32("c08m-s"), "vout": 0}, {"txid": h32("c08m-d"), "vout": 0}, {"txid": h32("c08m-h"), "vout": 0}
    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": s_reg}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": d_reg}
    h_pin = {"name": "id/holder", "owner_policy": k_h_o["owner_pol"], "registration": h_reg}
    s_man = {"network": "main", "owner": "id/src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.com/sl", "receipt_key": k_src_r["xonly"], "service_type": "mail", "tls_spki_sha256": h32("stls")}, "type": "seallink-manifest/1"}
    d_man = {"network": "main", "owner": "id/dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.com/sl", "receipt_key": k_dst_r["xonly"], "service_type": "mail", "tls_spki_sha256": h32("dtls")}, "type": "seallink-manifest/1"}
    h_man = {"network": "main", "owner": "id/holder", "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    add_name(ch, "id/src", s_reg, k_src_o["owner_pol"], {"m": {"h": sl.content_addr(s_man), "s": 1}})
    add_name(ch, "id/dst", d_reg, k_dst_o["owner_pol"], {"m": {"h": sl.content_addr(d_man), "s": 1}})
    add_name(ch, "id/holder", h_reg, k_h_o["owner_pol"], {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man), "s": 1}})

    mid = h32("c08m-mid")
    inv_d = {"holder_name": "id/holder", "items": [], "label": "inbox", "migration_id": mid, "service_type": "mail"}
    inv_sha = sl.sha256(sl.jcs_encode(inv_d)).hex()
    mig_p = {
        "dest_executor": dst_pin,
        "genesis": MAIN_GENESIS,
        "holder": h_pin,
        "inventory_sha256": inv_sha,
        "issued_at": ch["now"] - 60,
        "journal_commitment": h32("c08m-jcom"),
        "journal_pos": 1,
        "label": "inbox",
        "migration_id": mid,
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": src_pin,
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
    f_stmt_env = sl.sign_envelope({
        "genesis": MAIN_GENESIS, "issuer": src_pin, "network": "main",
        "not_after": ch["now"] + 3600, "not_before": ch["now"] - 60, "seq": 1, "statement_kind": "migration-fence",
        "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1},
        "type": "seallink-statement/1",
    }, [k_src_r["sk"]])
    d_stmt_env = sl.sign_envelope({
        "genesis": MAIN_GENESIS, "issuer": dst_pin, "network": "main",
        "not_after": ch["now"] + 3600, "not_before": ch["now"] - 60, "seq": 1, "statement_kind": "migration-accept",
        "subject": {"holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }, [k_dst_r["sk"]])

    # POSITIVE CONTROL B: 10-year holder_assent (315,360,000s >> 259,200s 72h cap) ADMITTED in verify_migration!
    ten_yr_assent = sl.sign_envelope({
        "expires_at": ch["now"] + 315_360_000,
        "genesis": MAIN_GENESIS,
        "issued_at": ch["now"] - 60,
        "network": "main",
        "nonce": h32("c08m-n10y"),
        "party_id": "holder",
        "party_name": "id/holder",
        "party_role": "holder",
        "target_id": sl.object_id(mig_p),
        "target_type": "seallink-migration/1",
        "type": "seallink-assent/1",
    }, [k_h_g["sk"]])
    eb = {
        "dest_accept_stmt": d_stmt_env,
        "fencing_statement": f_stmt_env,
        "holder_assent": ten_yr_assent,
        "inventory": inv_d,
        "source_journal_commitment": mig_p["journal_commitment"],
        "source_journal_pos": 1,
    }
    v = make_verifier()
    r_10y = v.verify_migration(
        mig_env, eb, sv.FencedJournal(h32("c08m-j"), chain_scope=("main", MAIN_GENESIS)),
        clean_ch(ch), {"id/src": s_man, "id/dst": d_man, "id/holder": h_man},
        mode="activate", local_executor_pin=dst_pin,
    )
    print(f"[POS-B] verify_migration with 10-year holder_assent (TTL=315,360,060s >> 72h): verdict={r_10y.verdict}, refusal={r_10y.refusal_code}")
    assert r_10y.verdict == "ADMIT", r_10y

    # NEGATIVE CONTROL B: Expired holder_assent (expires_at <= now) IS refused ASSENT_EXPIRED
    exp_assent = sl.sign_envelope({**ten_yr_assent["payload"], "expires_at": ch["now"] - 1}, [k_h_g["sk"]])
    r_exp = v.verify_migration(
        mig_env, {**eb, "holder_assent": exp_assent}, sv.FencedJournal(h32("c08m-j2"), chain_scope=("main", MAIN_GENESIS)),
        clean_ch(ch), {"id/src": s_man, "id/dst": d_man, "id/holder": h_man},
        mode="activate", local_executor_pin=dst_pin,
    )
    print(f"[NEG-B] verify_migration with expired holder_assent: verdict={r_exp.verdict}, refusal={r_exp.refusal_code}")
    assert r_exp.verdict == "REFUSE" and r_exp.refusal_code == "SERVICE_MIGRATION_INVALID", r_exp


def main() -> int:
    test_part_a_verify_assent_inverted_window()
    test_part_b_verify_migration_missing_72h_ttl()
    print("SUCCESS: PoC 08 reproduced inverted-window assent ADMIT & missing migration 72h TTL on draft.18.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
