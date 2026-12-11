#!/usr/bin/env python3
"""
H-S5-05 (Badge II, tier-2): Pre-grant-authentication journal/CAS mutation
contradiction between `SPEC-06 §4 Step 5.5` (L145) and `SPEC-06 §6(1)` (L203).

Root cause:
- `tools/seallink_verifier.py` (`admit_and_reserve` L19683-19697 &
  `verify_session_open` L21740-21754) defends cleanly against pre-grant-auth
  journal/CAS exhaustion on `recipient.mode = "name"` by passing
  `record_manifest_head=False` (deferring `manifest-head` strictly to Step 12)
  AND gating `SEAL_SPENT` closure persistence on
  `allow_persist_closures=lambda: self._backing_grant_preauth_ok(...)`. Thus an
  unauthenticated forged grant with a valid caller `sets.auth` signature writes
  ZERO entries to `FencedJournal` / `external_witness`!
- However, `SPEC-06 §4 Step 5.5` (L145) STILL commands verifiers to evaluate
  `entry.seal` with `FencedJournal` `(recording durable SEAL_SPENT closure ...)`
  AND `"commit manifest-head"` immediately at Step 5.5 — BEFORE Steps 7–10d
  authenticate the backing grant or verify the grant targets this executor —
  directly contradicting `SPEC-06 §6(1)` L203!
"""
from __future__ import annotations

import json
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

from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s5-05:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-05:{seed}")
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


def _assert_schema(ref: str, obj: Any) -> None:
    if ref.startswith("conformance/schemas/"):
        resources = []
        for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
            (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
        ):
            sd = json.loads(sp.read_text(encoding="utf-8"))
            resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
        doc = json.loads((REPO_ROOT / ref).read_text(encoding="utf-8"))
        errs = list(Draft202012Validator(doc, registry=Registry().with_resources(resources)).iter_errors(obj))
        assert not errs, f"Schema validation failed for {ref}: {errs[0].message}"
        return
    err = sv.validate_against_schema(ref, obj, require_jsonschema=True)
    assert err is None, f"Schema validation failed for {ref}: {err}"


def _build_forged_grant_named_rcpt_fixture(*, auth_seal_spent: bool) -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    forger_sk = _kp("forger")
    bob_own = _kp("bob-own")
    bob_auth = _kp("bob-auth")
    bob_aseal_k = _kp("bob-aseal")
    exec_k = _kp("exec")
    gseal_k = _kp("gseal")
    glink_k = _kp("glink")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    bob_reg = {"txid": _h32("bob-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]}
    target = "mailbox:id/alice:work"

    # Build Bob's valid sets.auth Merkle proof with an entry.seal (optionally spent!)
    aseal_txid = _h32("bob-aseal-tx")
    aseal_obj = {"txid": aseal_txid, "vout": 0, "script_policy": bob_aseal_k["owner_pol"]}
    auth_entry = {
        "type": "seallink-auth-entry/1",
        "network": "main",
        "owner": "id/bob",
        "salt": _h32("leaf-salt"),
        "label": "laptop",
        "key": bob_auth["xonly"],
        "seal": aseal_obj,
    }
    _assert_schema("schemas/manifest.schema.json#/$defs/AuthEntry", auth_entry)
    merkle_root, proofs_map = sl.build_salted_set_merkle([auth_entry], depth=16, mask_seed=bytes.fromhex(_h32("mask-seed")))
    set_head = {
        "type": "seallink-set-head/1",
        "network": "main",
        "owner": "id/bob",
        "set_kind": "auth",
        "seq": 1,
        "merkle_root": merkle_root,
    }
    _assert_schema("schemas/manifest.schema.json#/$defs/SetHead", set_head)
    bob_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/bob",
        "seq": 1,
        "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(set_head)}},
    }
    _assert_schema("schemas/manifest.schema.json", bob_man)
    auth_proof = {
        "head": set_head,
        "entry": auth_entry,
        "proof": proofs_map[sl.signing_digest(auth_entry).hex()],
    }

    # Forged grant: claims issuer=id/alice, recipient.mode="name" (id/bob), BUT signed by forger_sk (NOT alice_grant)!
    gseal_txid = _h32("gseal-tx")
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [forger_sk["xonly"]]}},
        "recipient": {"mode": "name", "name": "id/bob", "registration": bob_reg, "owner_policy": bob_own["owner_pol"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": gseal_txid, "vout": 0, "script_policy": gseal_k["owner_pol"]},
        },
        "capabilities": [{"action": "mail/read", "target": target}],
    }
    forged_grant = sl.sign_envelope(grant_payload, [forger_sk["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", forged_grant)
    gid = sl.object_id(grant_payload)
    iss_txid = _h32("iss-tx")

    # Invocation IS genuinely signed by Bob's enrolled sets.auth key!
    inv_payload = {
        "type": "seallink-invocation/1",
        "network": "main",
        "genesis": GENESIS,
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "proof_path": [{"grant_id": gid, "issuance_txid": iss_txid}],
        "action": "mail/read",
        "target": target,
        "arguments": {"folder": "Inbox", "message_id": "m1"},
        "nonce": _h32(f"n-{auth_seal_spent}"),
        "iat": now - 10,
        "exp": now + 300,
    }
    inv_env = sl.sign_envelope(inv_payload, [bob_auth["sk"]], m=1)
    _assert_schema("schemas/invocation.schema.json#/$defs/Invocation", inv_env)

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    alice_rec = sv.make_name_history(
        "id/alice", alice_reg, alice_own["owner_pol"],
        {"link": {"grant": alice_grant["xonly"]}},
        first_height=tip_h - 100, update_height=tip_h - 50,
    )
    bob_rec = sv.make_name_history(
        "id/bob", bob_reg, bob_own["owner_pol"],
        {"m": {"h": sl.content_addr(bob_man), "s": 1}},
        first_height=tip_h - 100, update_height=tip_h - 50,
    )
    for rec in (alice_rec, bob_rec):
        for u in rec["updates"]:
            uh = u["confirmed_height"]
            u["block_hash"] = _bh(uh)
            u["block_time"] = btimes[str(uh)]

    aseal_out: dict[str, Any] = {"script_pubkey_hex": bob_aseal_k["p2wpkh_spk"], "value_sat": 10000}
    if auth_seal_spent:
        aseal_out["spent_by_txid"] = _h32("bob-aseal-spend")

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
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {"id/alice": alice_rec, "id/bob": bob_rec},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 200),
                "block_time": btimes[str(tip_h - 200)],
                "confirmed_height": tip_h - 200,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            },
            aseal_txid: {
                "block_hash": _bh(tip_h - 20),
                "block_time": btimes[str(tip_h - 20)],
                "confirmed_height": tip_h - 20,
                "inputs": [fund_inp],
                "outputs": {"0": aseal_out},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    return {
        "chain": sv.ChainView(ch_dict),
        "inv_env": inv_env,
        "bundle": {"grants": [forged_grant], "recipient_manifest": bob_man, "recipient_auth_proof": auth_proof},
        "exec_cfg": {"name": "id/alice", "key": exec_k["xonly"], "actions": ["mail/read"], "self_hosted": True, "pin": alice_pin},
    }


def test_regression_control() -> None:
    """Reference tools/seallink_verifier.py defends cleanly: forged grant with valid Step-5.5 recipient writes 0 journal entries!"""
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)
    # Case 1: Valid unspent entry.seal + bumped recipient_manifest, forged grant -> refuses WIRE_SIGNATURE with 0 writes (no manifest-head!)
    fx1 = _build_forged_grant_named_rcpt_fixture(auth_seal_spent=False)
    ew1: dict[str, Any] = {}
    j1 = sv.FencedJournal(_h32("j1"), external_witness=ew1, write_token=1, chain_scope=("main", GENESIS))
    r1 = v.admit_and_reserve(fx1["inv_env"], fx1["bundle"], fx1["chain"], j1, fx1["exec_cfg"], actual_message_meta={"folder": "Inbox"})
    assert r1.verdict == "REFUSE" and r1.refusal_code == "WIRE_SIGNATURE"
    assert j1.pos == 0 and ew1["pos"] == 0, f"Reference must write 0 entries on forged grant, got pos={j1.pos}"

    # Case 2: Spent entry.seal, forged grant -> refuses SEAL_SPENT with 0 writes (no SEAL_SPENT closure!)
    fx2 = _build_forged_grant_named_rcpt_fixture(auth_seal_spent=True)
    ew2: dict[str, Any] = {}
    j2 = sv.FencedJournal(_h32("j2"), external_witness=ew2, write_token=1, chain_scope=("main", GENESIS))
    r2 = v.admit_and_reserve(fx2["inv_env"], fx2["bundle"], fx2["chain"], j2, fx2["exec_cfg"], actual_message_meta={"folder": "Inbox"})
    assert r2.verdict == "REFUSE" and r2.refusal_code == "SEAL_SPENT"
    assert j2.pos == 0 and ew2["pos"] == 0, f"Reference must write 0 entries on forged grant with spent entry.seal, got pos={j2.pos}"


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariant (`SPEC-06 §4 Step 5.5` L145 vs `SPEC-06 §6(1)` L203):
    `SPEC-06 §4 Step 5.5` MUST NOT command persisting `SEAL_SPENT` closures or
    committing `manifest-head` immediately after Step 5.5 recipient authentication
    before backing-grant & local-executor authentication succeeds!
    """
    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    step55_line = spec06.splitlines()[144]  # 1-indexed L145

    step55_commands_immediate_writes = (
        "evaluated with `FencedJournal` (recording durable `SEAL_SPENT` closure only post-auth -> `SEAL_SPENT` / `SEAL_UNAVAILABLE`) and commit `manifest-head`"
        in step55_line
    )
    step55_mentions_backing_grant_preauth = (
        "backing grant" in step55_line.lower() or "step 12" in step55_line.lower()
    )

    assert not step55_commands_immediate_writes or step55_mentions_backing_grant_preauth, (
        "H-S5-05 Badge II CONFIRMED: SPEC-06 §4 Step 5.5 (L145) directly contradicts SPEC-06 §6(1) (L203) "
        "and tools/seallink_verifier.py:19683-19697 by instructing verifiers to record durable `SEAL_SPENT` "
        "closures AND commit `manifest-head` immediately after caller auth at Step 5.5 BEFORE authenticating "
        "the backing grant or local executor (causing pre-grant-auth journal/CAS writes in clean-room implementations)!"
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
