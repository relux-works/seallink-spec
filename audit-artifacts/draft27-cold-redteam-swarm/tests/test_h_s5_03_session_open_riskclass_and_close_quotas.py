#!/usr/bin/env python3
"""
H-S5-03 (Badge I, tier-2): `verify_session_open` Risk-Class-2 (5400s) contract-bound
deadlock + `op="close"` omitting `quotas` schema-vs-prose clash + undocumented
`root_recent_height` journal commitment field.

Root causes:
1. `SPEC-06 §5(1)` L180 (`D26-FORK-6(1)`) mandates Risk Class 2 (`5400s`) for
   `verify_session_open`, and `seallink_verifier.py:21652` passes `risk_class=2`
   to `check_chain_observation` and `_verify_backing_grant_chain(..., risk_class=2)`.
   HOWEVER, `_verify_backing_grant_chain_impl` (L20950) calls
   `_verify_contract_and_framework` WITHOUT forwarding `risk_class`, and
   `verify_contract_assents` (L11059) hardcodes `risk_class=1` (`3600s`)!
   Consequently, EVERY contract-bound `verify_session_open` (including ALL
   `agent/session` sessions!) deadlocks with `CHAIN_TIP_STALE` whenever
   `3600 < now - tip_header_time <= 5400` (same deadlock hits Risk-Class-2
   contract-bound `admit_and_reserve` and Phase-1 `verify_federation_disclosure`).
2. `SPEC-06 §5(1)` L185 explicitly states `"vacuously satisfied when op == 'close'
   omits quotas"`, yet `schemas/invocation.schema.json#/$defs/SessionOpen`
   unconditionally requires `"quotas"` in `payload.required`, causing
   `verify_session_open` (L21639) to refuse `WIRE_MEMBER` whenever `op="close"`
   omits `quotas`.
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s5-03:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-03:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


import json
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

_SCHEMA_REG_CACHE: Any = None


def _assert_schema(ref: str, obj: Any) -> None:
    global _SCHEMA_REG_CACHE
    if ref.startswith("conformance/schemas/"):
        if _SCHEMA_REG_CACHE is None:
            resources = []
            for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
                (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
            ):
                sd = json.loads(sp.read_text(encoding="utf-8"))
                resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
            _SCHEMA_REG_CACHE = Registry().with_resources(resources)
        doc = json.loads((REPO_ROOT / ref).read_text(encoding="utf-8"))
        errs = list(Draft202012Validator(doc, registry=_SCHEMA_REG_CACHE).iter_errors(obj))
        assert not errs, f"Draft 2020-12 schema validation failed for {ref}: {errs[0].message}"
        return
    err = sv.validate_against_schema(ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema validation failed for {ref}: {err}"


def _build_contract_session_fixture(*, tip_age_sec: int) -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    tip_ht = now - tip_age_sec
    tip_mtp = tip_ht - 300
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): tip_mtp - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    bob_own = _kp("bob-own")
    bob_k = _kp("bob-rcpt")
    exec_k = _kp("exec-key")
    g_seal_k = _kp("g-seal")
    c_seal_k = _kp("c-seal")
    link_k = _kp("link-k")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    bob_reg = {"txid": _h32("bob-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]}
    bob_pin = {"name": "id/bob", "registration": bob_reg, "owner_policy": bob_own["owner_pol"]}
    target = "station:id/alice:slot1"
    cfg_sha = _h32("agent-cfg")

    q_starts = {
        "kind": "seallink/count",
        "resource": target,
        "unit": "starts",
        "window": "term",
        "max": "5",
    }
    clause_obj = {
        "title": "Agent session terms",
        "text": "Agent may run bounded session.",
        "machine_terms": {
            "capabilities": [{"action": "agent/session", "target": target, "quotas": [q_starts]}],
            "config_sha256": cfg_sha,
        },
    }
    _assert_schema("schemas/contract.schema.json#/$defs/ClauseObject", clause_obj)
    salt_hex = _h32("salt-0")
    c_commit = sl.clause_commit(salt_hex, clause_obj)

    c_seal_txid = _h32("c-seal-tx")
    c_seal = {"txid": c_seal_txid, "vout": 0, "script_policy": c_seal_k["owner_pol"]}

    contract_obj = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": GENESIS,
        "profile": "seallink/agent-session-v1",
        "contract_salt": _h32("contract-salt"),
        "parties": [
            {"party_id": "p-issuer", "role": "principal", "name_pin": alice_pin, "signing_policy": {"m": 1, "pks": [alice_grant["xonly"]]}},
            {"party_id": "p-rcpt", "role": "agent", "name_pin": bob_pin, "signing_policy": {"m": 1, "pks": [bob_k["xonly"]]}},
        ],
        "window": {"not_before_height": tip_h - 15, "not_after_height": tip_h + 100},
        "seal": c_seal,
        "clause_commitments": [c_commit],
        "machine_clause_indices": [0],
        "config_sha256": cfg_sha,
    }
    _assert_schema("schemas/contract.schema.json#/$defs/Contract", contract_obj)
    cid = sl.object_id(contract_obj)

    assent_a = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": GENESIS,
            "target_type": "seallink-contract/1",
            "target_id": cid,
            "party_id": "p-issuer",
            "party_role": "principal",
            "party_name": "id/alice",
            "issued_at": btimes[str(tip_h - 14)] - 10,
            "expires_at": btimes[str(tip_h - 14)] + 86400,
            "nonce": _h32("assent-a"),
        },
        [alice_grant["sk"]],
        m=1,
    )
    assent_b = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": GENESIS,
            "target_type": "seallink-contract/1",
            "target_id": cid,
            "party_id": "p-rcpt",
            "party_role": "agent",
            "party_name": "id/bob",
            "issued_at": btimes[str(tip_h - 14)] - 10,
            "expires_at": btimes[str(tip_h - 14)] + 86400,
            "nonce": _h32("assent-b"),
        },
        [bob_k["sk"]],
        m=1,
    )
    _assert_schema("schemas/contract.schema.json#/$defs/Assent", assent_a)
    _assert_schema("schemas/contract.schema.json#/$defs/Assent", assent_b)

    c_anchor_txid = _h32("c-anchor-0x07")
    c_anchor_opret = sl.encode_opreturn(0x07, cid).hex()
    aa_txid = _h32("assent-a-0x01")
    aa_opret = sl.encode_opreturn(0x01, sl.content_addr(assent_a)).hex()
    ab_txid = _h32("assent-b-0x01")
    ab_opret = sl.encode_opreturn(0x01, sl.content_addr(assent_b)).hex()

    g_seal_txid = _h32("g-seal-tx")
    g_seal = {"txid": g_seal_txid, "vout": 0, "script_policy": g_seal_k["owner_pol"]}
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]}},
        "recipient": {"mode": "key", "key": bob_k["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "contract_id": cid,
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": g_seal},
        "capabilities": [{"action": "agent/session", "target": target, "quotas": [q_starts]}],
    }
    grant_env = sl.sign_envelope(grant_payload, [alice_grant["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", grant_env)
    gid = sl.object_id(grant_payload)
    gcaddr = sl.content_addr(grant_env)

    iss_prep = {
        "contract_id": cid,
        "genesis": GENESIS,
        "grant_content_addr": gcaddr,
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    iss_txid = _h32("g-iss-tx")
    iss_opret = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex()

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    link_inp = sv.make_segwit_input(g_seal_txid, 1, witness_extra=[link_k["pk33"]], prevout_script_pubkey_hex=link_k["p2wpkh_spk"])

    name_rec = sv.make_name_history(
        "id/alice",
        alice_reg,
        alice_own["owner_pol"],
        {"link": {"grant": alice_grant["xonly"]}},
        first_height=tip_h - 100,
        update_height=tip_h - 50,
    )
    bob_rec = sv.make_name_history(
        "id/bob",
        bob_reg,
        bob_own["owner_pol"],
        {"link": {"grant": bob_k["xonly"]}},
        first_height=tip_h - 100,
        update_height=tip_h - 50,
    )
    for rec_n in (name_rec, bob_rec):
        for u in rec_n["updates"]:
            uh = u["confirmed_height"]
            u["block_hash"] = _bh(uh)
            u["block_time"] = btimes[str(uh)]

    ch_dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": tip_ht,
        "tip_first_sight": tip_ht + 10,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": tip_mtp,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {"id/alice": name_rec, "id/bob": bob_rec},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 200),
                "block_time": btimes[str(tip_h - 200)],
                "confirmed_height": tip_h - 200,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            },
            c_seal_txid: {
                "block_hash": _bh(tip_h - 16),
                "block_time": btimes[str(tip_h - 16)],
                "confirmed_height": tip_h - 16,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": c_seal_k["p2wpkh_spk"], "value_sat": 10000}},
            },
            c_anchor_txid: {
                "block_hash": _bh(tip_h - 14),
                "block_time": btimes[str(tip_h - 14)],
                "confirmed_height": tip_h - 14,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": c_anchor_opret, "value_sat": 0}},
            },
            aa_txid: {
                "block_hash": _bh(tip_h - 14),
                "block_time": btimes[str(tip_h - 14)],
                "confirmed_height": tip_h - 14,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": aa_opret, "value_sat": 0}},
            },
            ab_txid: {
                "block_hash": _bh(tip_h - 14),
                "block_time": btimes[str(tip_h - 14)],
                "confirmed_height": tip_h - 14,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": ab_opret, "value_sat": 0}},
            },
            g_seal_txid: {
                "block_hash": _bh(tip_h - 15),
                "block_time": btimes[str(tip_h - 15)],
                "confirmed_height": tip_h - 15,
                "inputs": [fund_inp],
                "outputs": {
                    "0": {"script_pubkey_hex": g_seal_k["p2wpkh_spk"], "value_sat": 10000},
                    "1": {"script_pubkey_hex": link_k["p2wpkh_spk"], "value_sat": 10000},
                },
            },
            iss_txid: {
                "block_hash": _bh(tip_h - 12),
                "block_time": btimes[str(tip_h - 12)],
                "confirmed_height": tip_h - 12,
                "inputs": [link_inp],
                "outputs": {"0": {"script_pubkey_hex": iss_opret, "value_sat": 0}},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    open_payload = {
        "type": "seallink-session-open/1",
        "network": "main",
        "genesis": GENESIS,
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "proof_path": [{"grant_id": gid, "issuance_txid": iss_txid}],
        "op": "open",
        "slot_binding": "slot-1",
        "quotas": [q_starts],
        "nonce": _h32(f"open-n-{tip_age_sec}"),
        "iat": now - 10,
        "exp": now + 1800,
    }
    open_env = sl.sign_envelope(open_payload, [bob_k["sk"]], m=1)
    _assert_schema("schemas/invocation.schema.json#/$defs/SessionOpen", open_env)

    bundle = {
        "grants": [grant_env],
        "contract": contract_obj,
        "contract_anchor_txid": c_anchor_txid,
        "contract_assents": [assent_a, assent_b],
        "assent_anchors": {"p-issuer": aa_txid, "p-rcpt": ab_txid},
        "disclosed_clauses": {"0": {"salt_hex": salt_hex, "clause": clause_obj}},
    }
    exec_cfg = {
        "name": "id/alice",
        "key": exec_k["xonly"],
        "actions": ["agent/session"],
        "pin": alice_pin,
        "runtime_config_sha256": cfg_sha,
    }
    return {
        "chain": sv.ChainView(ch_dict),
        "open_env": open_env,
        "bundle": bundle,
        "exec_cfg": exec_cfg,
        "bob_k": bob_k,
        "gid": gid,
        "iss_txid": iss_txid,
        "exec_k": exec_k,
        "now": now,
    }


def test_regression_control() -> None:
    """At tip_age=60s (within Class 1 <=3600s), contract-bound session open AND close with quotas=[] both ADMIT."""
    fx = _build_contract_session_fixture(tip_age_sec=60)
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, enabled_modules={"core", "bearer-sessions"}, require_jsonschema=True)
    j = sv.FencedJournal(_h32("j-ctrl"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "bearer-sessions"})

    r_open = v.verify_session_open(fx["open_env"], fx["bundle"], fx["chain"], j, fx["exec_cfg"])
    assert r_open.verdict == "ADMIT", f"Control expected ADMIT at tip_age=60s, got {r_open}"
    sid = r_open.details["session_id"]

    # Close with explicit quotas=[] passes
    close_with_empty_q = sl.sign_envelope(
        {
            "type": "seallink-session-open/1",
            "network": "main",
            "genesis": GENESIS,
            "executor": {"name": "id/alice", "key": fx["exec_k"]["xonly"]},
            "proof_path": [{"grant_id": fx["gid"], "issuance_txid": fx["iss_txid"]}],
            "op": "close",
            "session_id": sid,
            "slot_binding": "slot-1",
            "quotas": [],
            "nonce": _h32("close-ok"),
            "iat": fx["now"] - 5,
            "exp": fx["now"] + 7200,
        },
        [fx["bob_k"]["sk"]],
        m=1,
    )
    _assert_schema("schemas/invocation.schema.json#/$defs/SessionOpen", close_with_empty_q)
    r_close = v.verify_session_open(close_with_empty_q, fx["bundle"], fx["chain"], j, fx["exec_cfg"])
    assert r_close.verdict == "ADMIT", f"Control expected ADMIT for close with quotas=[], got {r_close}"


def test_demonstration_gap() -> None:
    """
    Intended invariants (SPEC-06 §5(1) L180 & L185):
    (A) `verify_session_open` uses Risk Class 2 (5400s), so a valid contract-bound
        session open at `tip_age = 4000s` (3600 < 4000 <= 5400) MUST ADMIT rather
        than deadlocking with `CHAIN_TIP_STALE` inside `verify_contract_assents`.
    (B) `SPEC-06 §5(1)` L185 states `op == "close"` may omit `quotas`, so a close
        request omitting `quotas` MUST NOT be rejected with `WIRE_MEMBER`.
    """
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, enabled_modules={"core", "bearer-sessions"}, require_jsonschema=True)

    # Probe A: Risk Class 2 window (tip_age = 4000s <= 5400s) on contract-bound agent/session!
    fx_r2 = _build_contract_session_fixture(tip_age_sec=4000)
    j_r2 = sv.FencedJournal(_h32("j-r2"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "bearer-sessions"})
    r_r2 = v.verify_session_open(fx_r2["open_env"], fx_r2["bundle"], fx_r2["chain"], j_r2, fx_r2["exec_cfg"])

    # Probe B: op="close" omitting `quotas` (explicitly permitted by SPEC-06 §5(1) L185!)
    fx_c = _build_contract_session_fixture(tip_age_sec=60)
    j_c = sv.FencedJournal(_h32("j-c"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "bearer-sessions"})
    r_op = v.verify_session_open(fx_c["open_env"], fx_c["bundle"], fx_c["chain"], j_c, fx_c["exec_cfg"])
    assert r_op.verdict == "ADMIT"
    close_omit_q = sl.sign_envelope(
        {
            "type": "seallink-session-open/1",
            "network": "main",
            "genesis": GENESIS,
            "executor": {"name": "id/alice", "key": fx_c["exec_k"]["xonly"]},
            "proof_path": [{"grant_id": fx_c["gid"], "issuance_txid": fx_c["iss_txid"]}],
            "op": "close",
            "session_id": r_op.details["session_id"],
            "slot_binding": "slot-1",
            "nonce": _h32("close-omit-q"),
            "iat": fx_c["now"] - 5,
            "exp": fx_c["now"] + 7200,
        },
        [fx_c["bob_k"]["sk"]],
        m=1,
    )
    r_close_omit = v.verify_session_open(close_omit_q, fx_c["bundle"], fx_c["chain"], j_c, fx_c["exec_cfg"])

    assert r_r2.verdict == "ADMIT" and r_close_omit.verdict == "ADMIT", (
        f"H-S5-03 Badge I CONFIRMED: (A) contract-bound verify_session_open at Risk-Class-2 tip_age=4000s (<=5400s) "
        f"deadlocked with {r_r2.verdict!r} ({r_r2.refusal_code!r}) because verify_contract_assents hardcodes risk_class=1 (3600s); "
        f"(B) op='close' omitting `quotas` per SPEC-06 §5(1) L185 failed with {r_close_omit.verdict!r} ({r_close_omit.refusal_code!r}) "
        f"because SessionOpen schema unconditionally requires `quotas`"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
