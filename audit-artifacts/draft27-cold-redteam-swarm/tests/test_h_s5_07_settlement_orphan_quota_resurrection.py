#!/usr/bin/env python3
"""
H-S5-07 (Badge I, tier-1): FencedJournal 1-to-1 `reservation <-> settlement`
reconciliation bypass on orphan, duplicate, and post-recovery settlements.

Root cause:
- `SPEC-06 §6` omits normative `1-to-1` `reservation <-> settlement` replay
  reconciliation rules for `FencedJournal.append("settlement", ...)` and
  `replay_persisted_entries()`.
- In `tools/seallink_verifier.py:1714-1749`, `FencedJournal.append` gates its
  reconciliation check on `if isinstance(u_res_chk, dict):`. Whenever
  `u_res_chk is None` (duplicate second settlement for an already-settled
  `invocation_id`, orphan settlement for an unknown `invocation_id`, or
  post-`recovery` settlement for a burned pre-fencing reservation), the entire
  reconciliation block is SKIPPED, yet lines 1912-1921 STILL subtract
  `int(ln["released"])` from `self.quotas_used[bkey]`!
- As a result, `replay_persisted_entries` succeeds (`check_continuity() is None`
  instead of failing closed `JOURNAL_LOST`), wipes `quotas_used` back to 0, and
  a subsequent `Tier1Verifier.admit_and_reserve()` ADMITS a second invocation
  exceeding the grant's `max="1"` quota ceiling!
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
    return sl.sha256(f"h-s5-07:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-07:{seed}")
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


def _build_fixture() -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    bob_rcpt = _kp("bob-rcpt")
    exec_k = _kp("exec-key")
    seal_k = _kp("seal-key")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    target = "mailbox:id/alice:work"

    seal_txid = _h32("seal-tx")
    seal_obj = {"txid": seal_txid, "vout": 0, "script_policy": seal_k["owner_pol"]}
    link_k = _kp("link-key")

    quota_msg = {
        "kind": "seallink/count",
        "resource": target,
        "unit": "messages",
        "window": "term",
        "max": "1",
    }
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "registration": alice_reg,
            "owner_policy": alice_own["owner_pol"],
            "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]},
        },
        "recipient": {"mode": "key", "key": bob_rcpt["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": seal_obj},
        "capabilities": [{"action": "mail/send", "target": target, "quotas": [quota_msg]}],
    }
    grant_env = sl.sign_envelope(grant_payload, [alice_grant["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", grant_env)
    gid = sl.object_id(grant_payload)
    gcaddr = sl.content_addr(grant_env)

    iss_prep = {
        "genesis": GENESIS,
        "grant_content_addr": gcaddr,
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    iss_txid = _h32("iss-tx")
    opret_hex = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex()

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    link_inp = sv.make_segwit_input(seal_txid, 1, witness_extra=[link_k["pk33"]], prevout_script_pubkey_hex=link_k["p2wpkh_spk"])

    name_rec = sv.make_name_history(
        "id/alice",
        alice_reg,
        alice_own["owner_pol"],
        {"link": {"grant": alice_grant["xonly"]}},
        first_height=tip_h - 100,
        update_height=tip_h - 50,
    )
    for u in name_rec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = btimes[str(uh)]

    ch_dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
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
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {"id/alice": name_rec},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 200),
                "block_time": btimes[str(tip_h - 200)],
                "confirmed_height": tip_h - 200,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            },
            seal_txid: {
                "block_hash": _bh(tip_h - 15),
                "block_time": btimes[str(tip_h - 15)],
                "confirmed_height": tip_h - 15,
                "inputs": [fund_inp],
                "outputs": {
                    "0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000},
                    "1": {"script_pubkey_hex": link_k["p2wpkh_spk"], "value_sat": 10000},
                },
            },
            iss_txid: {
                "block_hash": _bh(tip_h - 12),
                "block_time": btimes[str(tip_h - 12)],
                "confirmed_height": tip_h - 12,
                "inputs": [link_inp],
                "outputs": {"0": {"script_pubkey_hex": opret_hex, "value_sat": 0}},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    raw_body = b"hello world"
    body_sha = sl.sha256(raw_body).hex()

    def _make_inv(nonce_lbl: str) -> tuple[dict[str, Any], str]:
        inv_payload = {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": GENESIS,
            "executor": {"name": "id/alice", "key": exec_k["xonly"]},
            "proof_path": [{"grant_id": gid, "issuance_txid": iss_txid}],
            "action": "mail/send",
            "target": target,
            "arguments": {
                "to": "carol@example.org",
                "subject": "hi",
                "body_sha256": body_sha,
                "size_bytes": str(len(raw_body)),
            },
            "nonce": _h32(nonce_lbl),
            "iat": now - 10,
            "exp": now + 300,
        }
        env = sl.sign_envelope(inv_payload, [bob_rcpt["sk"]], m=1)
        _assert_schema("schemas/invocation.schema.json#/$defs/Invocation", env)
        return env, sl.object_id(inv_payload)

    def _make_receipt(inv_id: str, outcome: str, settled: str, released: str) -> dict[str, Any]:
        rp = {
            "type": "seallink-receipt/1",
            "network": "main",
            "genesis": GENESIS,
            "executor_name": "id/alice",
            "invocation_id": inv_id,
            "grant_id": gid,
            "action": "mail/send",
            "outcome": outcome,
            "settlements": [
                {
                    "account": "own",
                    "kind": "seallink/count",
                    "resource": target,
                    "unit": "messages",
                    "window": "term",
                    "reserved": "1",
                    "settled": settled,
                    "released": released,
                }
            ],
            "tip_height": tip_h,
            "tip_hash": _bh(tip_h),
            "recorded_at": now,
        }
        if outcome == "refused":
            rp["refusal_code"] = "QUOTA_EXCEEDED"
        elif outcome == "executed":
            rp["result_sha256"] = _h32(f"res-{inv_id}")
        env = sl.sign_envelope(rp, [exec_k["sk"]], m=1)
        _assert_schema("schemas/invocation.schema.json#/$defs/Receipt", env)
        return env

    exec_cfg = {
        "name": "id/alice",
        "key": exec_k["xonly"],
        "actions": ["mail/send"],
        "self_hosted": True,
        "pin": {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]},
    }
    return {
        "chain": sv.ChainView(ch_dict),
        "bundle": {"grants": [grant_env]},
        "exec_cfg": exec_cfg,
        "gid": gid,
        "target": target,
        "now": now,
        "raw_body": raw_body,
        "make_inv": _make_inv,
        "make_receipt": _make_receipt,
    }


def _rechain_entries(jid: str, entries_specs: list[tuple[str, dict[str, Any]]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    c = sl.journal_commit_init(jid, "main", GENESIS)
    entries: list[dict[str, Any]] = []
    for pos, (kind, body) in enumerate(entries_specs, start=1):
        entry = {
            "body": copy.deepcopy(body),
            "journal_id": jid,
            "kind": kind,
            "pos": pos,
            "prev_commitment": c,
            "type": "seallink-journal-entry/1",
        }
        _assert_schema("schemas/invocation.schema.json#/$defs/JournalEntry", entry)
        c = sl.journal_commit_step(c, entry)
        entries.append(entry)
    witness = {
        "journal_id": jid,
        "network": "main",
        "genesis": GENESIS,
        "pos": len(entries),
        "commitment": c,
        "active_write_token": 1,
    }
    return entries, witness


def test_regression_control() -> None:
    """Normal reservation + executed settlement exhausts max='1' quota; second invocation refuses QUOTA_EXCEEDED."""
    fx = _build_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)
    jid = _h32("jid-ctrl")
    ew: dict[str, Any] = {}
    j = sv.FencedJournal(jid, external_witness=ew, write_token=1, chain_scope=("main", GENESIS))

    inv1, inv1_id = fx["make_inv"]("ctrl-n1")
    r1 = v.admit_and_reserve(inv1, fx["bundle"], fx["chain"], j, fx["exec_cfg"], raw_body_bytes=fx["raw_body"])
    assert r1.verdict == "ADMIT", f"First invocation should ADMIT, got {r1}"

    rcpt1 = fx["make_receipt"](inv1_id, "executed", "1", "0")
    c1 = v.commit_result(rcpt1, j, fx["exec_cfg"], invocation_id=inv1_id, grant_id=fx["gid"])
    assert c1.verdict == "ADMIT", f"First settlement should ADMIT, got {c1}"

    # Restart via replay_persisted_entries
    j_rep = sv.FencedJournal.replay_persisted_entries(
        jid, copy.deepcopy(j.entries), chain_scope=("main", GENESIS), external_witness=copy.deepcopy(ew), write_token=1
    )
    assert j_rep.check_continuity() is None
    inv2, _ = fx["make_inv"]("ctrl-n2")
    r2 = v.admit_and_reserve(inv2, fx["bundle"], fx["chain"], j_rep, fx["exec_cfg"], raw_body_bytes=fx["raw_body"])
    assert r2.verdict == "REFUSE" and r2.refusal_code == "QUOTA_EXCEEDED", (
        f"Control expected QUOTA_EXCEEDED after max=1 exhausted, got {r2}"
    )

    # Also confirm that a mismatched settlement WHILE unsettled IS rejected with JOURNAL_LOST on replay
    bad_mismatched = copy.deepcopy(j.entries)
    bad_mismatched[1]["body"]["settlements"][0]["released"] = "5"  # settled(1)+released(5) != reserved(1)
    rechained, w_bad = _rechain_entries(jid, [(e["kind"], e["body"]) for e in bad_mismatched])
    j_bad = sv.FencedJournal.replay_persisted_entries(
        jid, rechained, chain_scope=("main", GENESIS), external_witness=w_bad, write_token=1
    )
    assert j_bad.check_continuity() == "JOURNAL_LOST", f"Mismatched settlement should yield JOURNAL_LOST, got {j_bad.check_continuity()}"


def test_demonstration_gap() -> None:
    """
    Intended invariant (SPEC-06 §2.2 & §6):
    Every persisted `settlement` entry MUST reconcile 1-to-1 against a currently
    unsettled `reservation` entry; any duplicate settlement for an already-settled
    invocation or orphan settlement with no matching reservation MUST fail closed
    with `JOURNAL_LOST` on replay (and NEVER subtract `released` from `quotas_used`
    to resurrect spent quota!).
    """
    fx = _build_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)
    jid = _h32("jid-gap")
    ew: dict[str, Any] = {}
    j = sv.FencedJournal(jid, external_witness=ew, write_token=1, chain_scope=("main", GENESIS))

    # 1. Legitimately exhaust max="1" quota (reservation + executed settlement)
    inv1, inv1_id = fx["make_inv"]("gap-n1")
    r1 = v.admit_and_reserve(inv1, fx["bundle"], fx["chain"], j, fx["exec_cfg"], raw_body_bytes=fx["raw_body"])
    assert r1.verdict == "ADMIT"
    rcpt1 = fx["make_receipt"](inv1_id, "executed", "1", "0")
    c1 = v.commit_result(rcpt1, j, fx["exec_cfg"], invocation_id=inv1_id, grant_id=fx["gid"])
    assert c1.verdict == "ADMIT"

    # 2. Append a DUPLICATE/ORPHAN schema-valid `settlement` entry releasing the spent 1 unit
    dup_settlement_body = {
        "grant_id": fx["gid"],
        "invocation_id": inv1_id,
        "outcome": "refused",
        "receipt_sha256": _h32("forged-dup-rcpt"),
        "recorded_at": fx["now"] + 1,
        "settlements": [
            {
                "account": "own",
                "bucket_id": "term",
                "grant_id": fx["gid"],
                "quota_kind": "seallink/count",
                "released": "1",
                "resource": fx["target"],
                "settled": "0",
                "unit": "messages",
                "window": "term",
            }
        ],
    }
    specs = [(e["kind"], e["body"]) for e in j.entries] + [("settlement", dup_settlement_body)]
    entries_tampered, witness_tampered = _rechain_entries(jid, specs)

    # 3. Replay persisted entries: MUST fail closed with JOURNAL_LOST and MUST NOT resurrect quota!
    j_replayed = sv.FencedJournal.replay_persisted_entries(
        jid,
        entries_tampered,
        chain_scope=("main", GENESIS),
        external_witness=witness_tampered,
        write_token=1,
    )
    cont_err = j_replayed.check_continuity()
    inv2, _ = fx["make_inv"]("gap-n2")
    r2 = v.admit_and_reserve(inv2, fx["bundle"], fx["chain"], j_replayed, fx["exec_cfg"], raw_body_bytes=fx["raw_body"])

    assert cont_err == "JOURNAL_LOST" and r2.verdict == "REFUSE", (
        f"H-S5-07 Badge I CONFIRMED: duplicate/orphan settlement bypassed FencedJournal 1-to-1 reconciliation! "
        f"check_continuity()={cont_err!r} (expected 'JOURNAL_LOST'), "
        f"quotas_used wiped to 0 and second invocation over max='1' grant returned {r2.verdict!r} (refusal={r2.refusal_code!r})"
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
