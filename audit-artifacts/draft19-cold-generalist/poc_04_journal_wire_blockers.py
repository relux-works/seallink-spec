#!/usr/bin/env python3
"""
PoC 04 (BLOCKERs): Irreversible `seallink-journal-entry/1` Wire-Format Blockers &
`SL-ARCH-002` Reorg-Resurrection Violations.

Demonstrates two live-verified pre-freeze wire-format blockers:
  4A. `0x0b(role="log_seal")` Closure Schema Impossibility + `verify_statement` Missing
      Durable `CRED_ISSUER_CLOSED` Closure (Reorg Resurrection):
      - `schemas/invocation.schema.json:463-476` closes `ClosureSubject` (`subject_kind="role"`)
        with `additionalProperties: false`, `required: [..., "policy_sha256"]`, and
        `role: enum["grant","cred","notary","release"]` — FORBIDDING `"role": "log_seal"`
        and `"log_id"` despite `_log_seal_freeze_for_issuer:8109-8118` querying them.
      - `verify_log_checkpoint:8877-8879` refuses `CRED_ISSUER_CLOSED` with 0 closures written.
      - `verify_statement:11945-11946` refuses `CRED_ISSUER_CLOSED` with 0 closures written,
        so a reorg dropping the `0x0b` update resurrects the compromised `link.grant` key -> ADMIT!
  4B. `statement-head` JournalEntry Wire-Format & Anti-Rollback Split-Brain:
      - `SPEC-03:102` requires `(seq, statement_content_addr)` per `(..., subject_scope_key)`
        and refusing `MANIFEST_ROLLBACK` when `statement_content_addr` differs.
      - `schemas/invocation.schema.json:961-975` rejects `subject_scope_key` &
        `statement_content_addr` with `WIRE_MEMBER`, requiring `scope_key` & `statement_id`.
      - `seallink_verifier.py:11966-11989` compares `object_id(payload)` (unsigned), so
        re-signing the exact same payload with fresh BIP-340 aux_rand gets `ADMIT` in the
        reference verifier while a `SPEC-03:102` clean-room verifier returns `MANIFEST_ROLLBACK`
        AND their hash-chained `journal_commitment` permanently diverges!

Citations:
  - schemas/invocation.schema.json:463-476, 961-975
  - spec/SPEC-00-architecture.md:50 (`SL-ARCH-002`)
  - spec/SPEC-03-identity-and-custody.md:102
  - tools/seallink_verifier.py:8109-8118, 8877-8879, 11945-11946, 11966-11991
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW = 1800000000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _base_chain(tip_height: int = 750200) -> dict:
    tip_hash = _h(f"tip-{tip_height}")
    return {
        "network": "main",
        "genesis": GENESIS,
        "node_reachable": True,
        "in_ibd": False,
        "txindex": True,
        "tip_height": tip_height,
        "best_header_height": tip_height,
        "tip_hash": tip_hash,
        "tip_header_time": NOW - 60,
        "tip_median_time_past": NOW - 300,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 10,
        "credible_utc_interval": [NOW - 60, NOW + 60],
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_height, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "attempts": 1,
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_height, "now": NOW},
            "end": {"hash": tip_hash, "height": tip_height, "now": NOW},
            "pre_effect_rechecked": True,
        },
        "rebracket_tip": {"hash": tip_hash, "height": tip_height, "header_time": NOW - 60, "first_sight": NOW - 30, "now": NOW},
        "blocks": {tip_hash: tip_height},
        "txs": {},
        "names": {},
        "name_registrations": {},
    }


def _attach_blocks(ch: dict) -> None:
    for lins in ch.get("name_registrations", {}).values():
        for rec in lins:
            for u in rec.get("updates", []):
                h = u.get("confirmed_height")
                if h is not None:
                    bh = _h(f"blk-{h}")
                    u["block_hash"] = bh
                    ch["blocks"][bh] = h


def poc_4a_log_seal_closure_schema_and_statement_reorg_resurrection() -> None:
    print("=== PoC 4A: ClosureSubject(role='log_seal') Schema Rejection + verify_statement Reorg Resurrection ===")
    j = sv.FencedJournal(_h("journal-4a-schema"), chain_scope=("main", GENESIS))

    # 1. Try appending the exact role="log_seal" closure that _log_seal_freeze_for_issuer:8109-8118 queries!
    log_seal_subject = {
        "subject_kind": "role",
        "name": "id/notary",
        "registration": {"txid": _h("notary-reg"), "vout": 0},
        "role": "log_seal",
        "log_id": _h("victim-log"),
    }
    schema_err = None
    try:
        j.append(
            "closure",
            {
                "cause": "CRED_ISSUER_CLOSED",
                "observed_at": NOW,
                "observed_height": 750100,
                "subject": log_seal_subject,
            },
        )
    except ValueError as exc:
        schema_err = str(exc)
    print(f"  FencedJournal.append(closure, role='log_seal') -> raised ValueError({schema_err!r})")
    assert schema_err == "WIRE_MEMBER", f"Expected WIRE_MEMBER schema rejection, got {schema_err!r}"

    # 2. Prove verify_statement refuses CRED_ISSUER_CLOSED with 0 closures written -> reorg resurrects compromised grant key!
    own_sk = sl.deterministic_privkey("poc4a-stmt-own")
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(own_sk)}
    grant_sk = sl.deterministic_privkey("poc4a-stmt-grant")
    grant_pk = sl.xonly_pubkey(grant_sk)
    reg = {"txid": _h("poc4a-stmt-reg"), "vout": 0}
    grant_role_pol = {"m": 1, "pks": [grant_pk]}
    pol_sha = sl.object_id(grant_role_pol)

    stmt_payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": reg, "owner_policy": own_pol},
        "statement_kind": "transport-binding",
        "seq": 1,
        "not_before": NOW - 60,
        "not_after": NOW + 3600,
        "subject": {
            "endpoint": "https://mail.example.org",
            "key_alg": "sha256-spki",
            "key_hex": _h("alice-spki"),
            "transport": "https-tls-spki",
        },
    }
    stmt_env = {
        "payload": stmt_payload,
        "signatures": {
            "policy": grant_role_pol,
            "sigs": [{"pk": grant_pk, "sig": sl.schnorr_sign(sl.signing_digest(stmt_payload), grant_sk)}],
        },
    }

    # Build 0x0b(role="grant") credential break at height 750100 (h_c=750050)
    upd0_txid = _h("poc4a-stmt-upd0")
    brk_obj = {
        "type": "seallink-credential-break/1",
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": reg},
        "name_input": {"txid": upd0_txid, "vout": 0},
        "role": "grant",
        "compromised_policy": grant_role_pol,
        "h_c": 750050,
    }
    opret_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), h_c=750050).hex()

    ch_broken = _base_chain(750200)
    nh_broken = sv.make_name_history(
        "id/alice",
        reg,
        own_pol,
        {"link": {"grant": grant_pk}},
        first_height=749900,
        update_height=750000,
        update_txid=upd0_txid,
        extra_updates=[
            {
                "txid": _h("poc4a-stmt-0b-tx"),
                "confirmed_height": 750100,
                "value": {"link": {"grant": grant_pk}},
                "opreturn_hex": opret_0b,
                "opreturns": [{"script_pubkey_hex": opret_0b, "value_sat": 0}],
            },
        ],
    )
    ch_broken["names"]["id/alice"] = nh_broken
    ch_broken["name_registrations"]["id/alice"] = [nh_broken]
    _attach_blocks(ch_broken)

    ch_reorged = _base_chain(750201)
    nh_reorged = sv.make_name_history(
        "id/alice",
        reg,
        own_pol,
        {"link": {"grant": grant_pk}},
        first_height=749900,
        update_height=750000,
    )
    ch_reorged["names"]["id/alice"] = nh_reorged
    ch_reorged["name_registrations"]["id/alice"] = [nh_reorged]
    _attach_blocks(ch_reorged)

    j_stmt = sv.FencedJournal(_h("journal-4a-stmt"), chain_scope=("main", GENESIS))
    v = sv.Tier1Verifier(require_jsonschema=True)
    res_t1 = v.verify_statement(stmt_env, sv.ChainView(ch_broken), journal=j_stmt)
    closures_after_t1 = [e for e in j_stmt.entries if e["kind"] == "closure"]
    res_t2 = v.verify_statement(stmt_env, sv.ChainView(ch_reorged), journal=j_stmt)

    print(f"  verify_statement (T1 with 0x0b break)      : {res_t1.verdict} / {res_t1.refusal_code}, closures={len(closures_after_t1)}")
    print(f"  verify_statement (T2 after 0x0b reorged)   : {res_t2.verdict} / {res_t2.refusal_code}")
    assert res_t1.verdict == "REFUSE" and res_t1.refusal_code == "CRED_ISSUER_CLOSED"
    assert len(closures_after_t1) == 0, "Expected 0 durable closures written on CRED_ISSUER_CLOSED!"
    assert res_t2.verdict == "ADMIT", f"Expected buggy reorg resurrection ADMIT, got {res_t2}"
    print("  CONFIRMED: ClosureSubject schema forbids role='log_seal', AND verify_statement resurrects 0x0b-revoked keys across reorgs!\n")


def poc_4b_statement_head_wire_and_anti_rollback_split_brain() -> None:
    print("=== PoC 4B: statement-head JournalEntry Wire-Format & Anti-Rollback Split-Brain ===")
    own_sk = sl.deterministic_privkey("poc4b-own")
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(own_sk)}
    grant_sk = sl.deterministic_privkey("poc4b-grant")
    grant_pk = sl.xonly_pubkey(grant_sk)
    reg = {"txid": _h("poc4b-reg"), "vout": 0}
    grant_role_pol = {"m": 1, "pks": [grant_pk]}

    stmt_payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {"name": "id/bob", "registration": reg, "owner_policy": own_pol},
        "statement_kind": "transport-binding",
        "seq": 1,
        "not_before": NOW - 60,
        "not_after": NOW + 3600,
        "subject": {
            "endpoint": "https://mail.example.org",
            "key_alg": "sha256-spki",
            "key_hex": _h("bob-spki"),
            "transport": "https-tls-spki",
        },
    }
    digest = sl.signing_digest(stmt_payload)
    # Two distinct envelopes with identical payload (`object_id` equal) but different BIP-340 aux_rand (`content_addr` distinct!)
    env1 = {
        "payload": stmt_payload,
        "signatures": {"policy": grant_role_pol, "sigs": [{"pk": grant_pk, "sig": sl.schnorr_sign(digest, grant_sk, aux_rand=b"\x01" * 32)}]},
    }
    env2 = {
        "payload": stmt_payload,
        "signatures": {"policy": grant_role_pol, "sigs": [{"pk": grant_pk, "sig": sl.schnorr_sign(digest, grant_sk, aux_rand=b"\x02" * 32)}]},
    }
    assert sl.object_id(env1["payload"]) == sl.object_id(env2["payload"])
    assert sl.content_addr(env1) != sl.content_addr(env2)

    ch = _base_chain(750200)
    nh = sv.make_name_history("id/bob", reg, own_pol, {"link": {"grant": grant_pk}}, first_height=749900, update_height=750000)
    ch["names"]["id/bob"] = nh
    ch["name_registrations"]["id/bob"] = [nh]
    _attach_blocks(ch)

    j = sv.FencedJournal(_h("journal-4b"), chain_scope=("main", GENESIS))
    v = sv.Tier1Verifier(require_jsonschema=True)

    r1 = v.verify_statement(env1, sv.ChainView(ch), journal=j)
    r2 = v.verify_statement(env2, sv.ChainView(ch), journal=j)
    sh_body = next(e["body"] for e in j.entries if e["kind"] == "statement-head")

    # Also prove SPEC-03:102 field names (`subject_scope_key`, `statement_content_addr`) are REJECTED by closed schema!
    j_spec = sv.FencedJournal(_h("journal-4b-spec"), chain_scope=("main", GENESIS))
    spec_err = None
    try:
        j_spec.append(
            "statement-head",
            {
                "issuer_name": "id/bob",
                "issuer_registration": reg,
                "statement_kind": "identity_link",
                "subject_scope_key": sh_body["scope_key"],
                "seq": 1,
                "statement_content_addr": sl.content_addr(env1),
            },
        )
    except ValueError as exc:
        spec_err = str(exc)

    print(f"  content_addr(env1) != content_addr(env2): {sl.content_addr(env1)[:16]} != {sl.content_addr(env2)[:16]}")
    print(f"  Reference verifier r1 / r2              : {r1.verdict} / {r2.verdict} (SPEC-03:102 mandates REFUSE MANIFEST_ROLLBACK on r2!)")
    print(f"  Schema-written statement-head keys      : {sorted(sh_body.keys())}")
    print(f"  Appending SPEC-03:102 fields to schema  : raised ValueError({spec_err!r})")
    assert r1.verdict == "ADMIT" and r2.verdict == "ADMIT"
    assert spec_err == "WIRE_MEMBER"
    print("  CONFIRMED: Closed JournalEntry schema contradicts SPEC-03:102 on BOTH field names AND hash semantics!")


if __name__ == "__main__":
    poc_4a_log_seal_closure_schema_and_statement_reorg_resurrection()
    poc_4b_statement_head_wire_and_anti_rollback_split_brain()
    print("\nALL PoC 04 CHECKS CONFIRMED.")
