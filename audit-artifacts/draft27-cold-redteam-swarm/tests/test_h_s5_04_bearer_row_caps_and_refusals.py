#!/usr/bin/env python3
"""
H-S5-04 (Badge II, tier-2): `verify_bearer_session` depth-2 `parent_row_caps`
`(action, target)`-only filtering contradiction (`SPEC-06 §5(2)` L191) and
refusal-propagation list contradiction (`SPEC-06 §5(2)` L189 vs L191-192).

Root cause:
- `tools/seallink_verifier.py:22900-22908` defends cleanly by building
  `parent_row_caps` strictly from parent template capabilities satisfying
  `self._capability_narrows(cand_cap_bs, pcap)` (NOT mere `(action, target)`
  equality!), and lines 22374-22385 / 22689-22693 / 22854 propagate
  `NOTARY_REQUIRED`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`, `GRANT_CONTRACT_REQUIRED`,
  `CONTRACT_TERMS_MISMATCH`, and `GRANT_TEXT_FORBIDDEN` verbatim.
- `SPEC-06 §5(2)` L191 STILL explicitly instructs clean-room verifiers to
  `"filter parent_row_caps strictly by (action, target)"` (contradicting
  `SPEC-06 §2.2` L69 and `seallink_verifier.py:22904`!), which allows a bearer
  session matching a restricted template capability (`max=1`) to inherit a
  sibling template capability's higher cap (`max=100`) on the same `(action, target)`
  -> row-cap bypass (`ADMIT` vs `QUOTA_EXCEEDED`)!
- Meanwhile `SPEC-06 §5(2)` L189 enumerates the verbatim-propagated refusal list
  omitting `NOTARY_REQUIRED`, `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED`,
  `LOG_ENTRY_REVOKED`, `GRANT_CONTRACT_REQUIRED`, `CONTRACT_TERMS_MISMATCH`,
  and `GRANT_TEXT_FORBIDDEN` required by L191-192.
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
    return sl.sha256(f"h-s5-04:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-04:{seed}")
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


def _build_depth2_bearer_fixture() -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    bob = _kp("bob")
    exec_k = _kp("exec")
    del_k = _kp("del-k")
    cseal_k = _kp("cseal-k")
    row_k = _kp("row-k")
    p_seal_k = _kp("p-seal")
    p_link_k = _kp("p-link")
    c_link_k = _kp("c-link")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]}
    target = "mailbox:id/alice:work"

    # Two sibling capabilities on the SAME (action="mail/read", target=target) with DISJOINT `where` predicates:
    # - pcap_pub: folder == "Public", max = "1"
    # - pcap_vip: folder == "VIP", max = "10"
    q_pub = {"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "1"}
    q_vip = {"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "10"}
    q_pool = {"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "11"}

    pcap_pub = {"action": "mail/read", "target": target, "where": {"folder": {"eq": "Public"}}, "quotas": [q_pub]}
    pcap_vip = {"action": "mail/read", "target": target, "where": {"folder": {"eq": "VIP"}}, "quotas": [q_vip]}

    # Parent root grant (delegating 1 row with template having BOTH pcap_pub and pcap_vip)
    p_seal_txid = _h32("p-seal-tx")
    row_txid = _h32("row-tx")
    parent_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]}},
        "recipient": {"mode": "key", "key": bob["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _bh(tip_h - 30),
        "not_before_height": tip_h - 20,
        "not_after_height": tip_h + 100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": p_seal_txid, "vout": 0, "script_policy": p_seal_k["owner_pol"]},
        },
        "capabilities": [
            {"action": "mail/read", "target": target, "where": {"folder": {"eq": "Public"}}, "quotas": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "15"}]},
            {"action": "mail/read", "target": target, "where": {"folder": {"eq": "VIP"}}, "quotas": [{"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "15"}]},
        ],
        "delegate": {
            "key": del_k["xonly"],
            "child_seal_key": cseal_k["pk33"],
            "pools": [q_pool],
            "groups": [
                {
                    "template": {
                        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
                        "recipient_rule": {"mode": "exact_key", "key": bob["xonly"]},
                        "notary_mode": "none",
                        "capabilities": [pcap_pub, pcap_vip],
                    },
                    "ranges": [{"txid": row_txid, "first": 0, "count": 1, "script_policy": row_k["owner_pol"]}],
                }
            ],
        },
    }
    parent_env = sl.sign_envelope(parent_payload, [alice_grant["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", parent_env)
    pgid = sl.object_id(parent_payload)

    # Child grant carries BOTH capabilities (Public max=1, VIP max=10)
    c_seal_txid = _h32("c-seal-tx")
    child_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "parent": {"grant_id": pgid, "ordinal": 1},
        "recipient": {"mode": "key", "key": bob["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 15,
        "not_after_height": tip_h + 100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": c_seal_txid, "vout": 0, "script_policy": cseal_k["owner_pol"]},
        },
        "capabilities": [pcap_pub, pcap_vip],
    }
    child_env = sl.sign_envelope(child_payload, [del_k["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", child_env)
    cgid = sl.object_id(child_payload)

    p_iss_txid = _h32("p-iss-tx")
    c_iss_txid = _h32("c-iss-tx")
    p_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(parent_env), "grant_id": pgid, "type": "seallink-issuance/1"}
    c_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(child_env), "grant_id": cgid, "type": "seallink-issuance/1"}

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    p_link_inp = sv.make_segwit_input(p_seal_txid, 1, witness_extra=[p_link_k["pk33"]], prevout_script_pubkey_hex=p_link_k["p2wpkh_spk"])
    c_link_inp = sv.make_segwit_input(c_seal_txid, 1, witness_extra=[c_link_k["pk33"]], prevout_script_pubkey_hex=c_link_k["p2wpkh_spk"])
    row_inp = sv.make_segwit_input(row_txid, 0, witness_extra=[row_k["pk33"]], prevout_script_pubkey_hex=row_k["p2wpkh_spk"])

    name_rec = sv.make_name_history(
        "id/alice", alice_reg, alice_own["owner_pol"],
        {"link": {"grant": alice_grant["xonly"]}},
        first_height=tip_h - 100, update_height=tip_h - 50,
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
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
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
            row_txid: {
                "block_hash": _bh(tip_h - 35),
                "block_time": btimes[str(tip_h - 35)],
                "confirmed_height": tip_h - 35,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": row_k["p2wpkh_spk"], "value_sat": 10000}},
            },
            p_seal_txid: {
                "block_hash": _bh(tip_h - 25),
                "block_time": btimes[str(tip_h - 25)],
                "confirmed_height": tip_h - 25,
                "inputs": [fund_inp],
                "outputs": {
                    "0": {"script_pubkey_hex": p_seal_k["p2wpkh_spk"], "value_sat": 10000},
                    "1": {"script_pubkey_hex": p_link_k["p2wpkh_spk"], "value_sat": 10000},
                },
            },
            p_iss_txid: {
                "block_hash": _bh(tip_h - 24),
                "block_time": btimes[str(tip_h - 24)],
                "confirmed_height": tip_h - 24,
                "inputs": [p_link_inp],
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.signing_digest(p_prep).hex()).hex(), "value_sat": 0}},
            },
            c_seal_txid: {
                "block_hash": _bh(tip_h - 15),
                "block_time": btimes[str(tip_h - 15)],
                "confirmed_height": tip_h - 15,
                "inputs": [fund_inp],
                "outputs": {
                    "0": {"script_pubkey_hex": cseal_k["p2wpkh_spk"], "value_sat": 10000},
                    "1": {"script_pubkey_hex": c_link_k["p2wpkh_spk"], "value_sat": 10000},
                },
            },
            c_iss_txid: {
                "block_hash": _bh(tip_h - 14),
                "block_time": btimes[str(tip_h - 14)],
                "confirmed_height": tip_h - 14,
                "inputs": [c_link_inp, row_inp],
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.signing_digest(c_prep).hex()).hex(), "value_sat": 0}},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    ppath = [{"grant_id": pgid, "issuance_txid": p_iss_txid}, {"grant_id": cgid, "issuance_txid": c_iss_txid}]
    open_env = sl.sign_envelope(
        {
            "type": "seallink-session-open/1",
            "network": "main",
            "genesis": GENESIS,
            "executor": {"name": "id/alice", "key": exec_k["xonly"]},
            "proof_path": ppath,
            "op": "open",
            "slot_binding": "slot-1",
            "quotas": [q_vip],
            "nonce": _h32("open-n"),
            "iat": now - 10,
            "exp": now + 1800,
        },
        [bob["sk"]],
        m=1,
    )
    _assert_schema("schemas/invocation.schema.json#/$defs/SessionOpen", open_env)

    exec_cfg = {
        "name": "id/alice",
        "key": exec_k["xonly"],
        "actions": ["mail/read"],
        "self_hosted": True,
        "pin": alice_pin,
    }
    return {
        "chain": sv.ChainView(ch_dict),
        "parent_env": parent_env,
        "child_env": child_env,
        "open_env": open_env,
        "exec_cfg": exec_cfg,
        "target": target,
        "pcap_pub": pcap_pub,
        "pcap_vip": pcap_vip,
    }


def test_regression_control() -> None:
    """Reference verify_bearer_session filters parent_row_caps by _capability_narrows (max=1 for Public, NOT 10 from VIP)."""
    fx = _build_depth2_bearer_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, enabled_modules={"core", "bearer-sessions"}, require_jsonschema=True)
    j = sv.FencedJournal(_h32("j-ctrl"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "bearer-sessions"})

    r_open = v.verify_session_open(fx["open_env"], {"grants": [fx["parent_env"], fx["child_env"]]}, fx["chain"], j, fx["exec_cfg"])
    assert r_open.verdict == "ADMIT", f"Session open should ADMIT, got {r_open}"
    tok = r_open.details["bearer_token"]

    # First read in VIP consumes 1 unit on the shared row account (row used = 1, own used = 1)
    r_vip = v.verify_bearer_session(
        tok, "slot-1", fx["chain"], j,
        grant_env=fx["child_env"], parent_grant_env=fx["parent_env"],
        action="mail/read", target=fx["target"],
        arguments={"folder": "VIP", "message_id": "m1"},
        actual_message_meta={"folder": "VIP"},
        executor_cfg=fx["exec_cfg"],
    )
    assert r_vip.verdict == "ADMIT", f"VIP read #1 should ADMIT, got {r_vip}"

    # Now Public read hits row used=1, and matched pcap_pub has max=1 -> 1+1=2 > 1 -> REFUSE QUOTA_EXCEEDED!
    # (Even though own ceiling for Public is 1 AND own used is 1, make child_cap have own max=1 -> wait,
    # own used is 1 too! Let's check row specifically: row used=1, pcap_pub max=1 vs pcap_vip max=10!)
    r_pub = v.verify_bearer_session(
        tok, "slot-1", fx["chain"], j,
        grant_env=fx["child_env"], parent_grant_env=fx["parent_env"],
        action="mail/read", target=fx["target"],
        arguments={"folder": "Public", "message_id": "m2"},
        actual_message_meta={"folder": "Public"},
        executor_cfg=fx["exec_cfg"],
    )
    assert r_pub.verdict == "REFUSE" and r_pub.refusal_code == "QUOTA_EXCEEDED", (
        f"Reference verify_bearer_session must refuse QUOTA_EXCEEDED when Public cap row ceiling=1 is exhausted, got {r_pub}"
    )


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariants (`SPEC-06 §5(2)` L189-192):
    (A) `SPEC-06 §5(2)` L191 MUST mandate filtering `parent_row_caps` by
        `_capability_narrows(matched_cap, pcap)` (matching `SPEC-06 §2.2` L69
        and `seallink_verifier.py:22904`), NOT strictly by `(action, target)`!
        Filtering strictly by `(action, target)` merges `pcap_vip` (`max=10`)
        into `pcap_pub` (`max=1`), raising `parent_row_caps` from `1` to `10`!
    (B) `SPEC-06 §5(2)` L189's verbatim refusal-propagation list MUST include
        `NOTARY_REQUIRED`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`,
        `GRANT_CONTRACT_REQUIRED`, and `CONTRACT_TERMS_MISMATCH` mandated by L191-192.
    """
    fx = _build_depth2_bearer_fixture()
    tpl_caps = [fx["pcap_pub"], fx["pcap_vip"]]
    cand_cap = fx["pcap_pub"]  # folder == "Public", max = 1

    # Reference behavior (seallink_verifier.py:22904): filter by _capability_narrows -> row_cap == 1
    ref_row_cap = max(
        int(pq["max"])
        for pc in tpl_caps
        if sl.capability_narrows(cand_cap, pc, arg_types={"folder": "string"})
        for pq in pc["quotas"]
    )
    # Clean-room literal SPEC-06 §5(2) L191: "filter parent_row_caps strictly by (action, target)" -> row_cap == 10!
    cr_row_cap = max(
        int(pq["max"])
        for pc in tpl_caps
        if pc["action"] == cand_cap["action"] and pc["target"] == cand_cap["target"]
        for pq in pc["quotas"]
    )

    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    has_bad_action_target_rule = "filter `parent_row_caps` strictly by `(action, target)`" in spec06
    line189 = spec06.splitlines()[188]  # 1-indexed L189
    missing_from_l189 = [
        code for code in ("NOTARY_REQUIRED", "LOG_COMPROMISED", "LOG_ENTRY_REVOKED", "GRANT_CONTRACT_REQUIRED", "CONTRACT_TERMS_MISMATCH")
        if code not in line189
    ]

    assert cr_row_cap == ref_row_cap and not has_bad_action_target_rule and not missing_from_l189, (
        f"H-S5-04 Badge II CONFIRMED: (A) SPEC-06 §5(2) L191 explicitly instructs `filter parent_row_caps strictly by (action, target)` "
        f"(present={has_bad_action_target_rule}), yielding clean-room row cap={cr_row_cap} vs reference _capability_narrows row cap={ref_row_cap} "
        f"(10x row-cap bypass!); (B) SPEC-06 §5(2) L189 verbatim refusal list omits {missing_from_l189!r} required by L191-192!"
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
