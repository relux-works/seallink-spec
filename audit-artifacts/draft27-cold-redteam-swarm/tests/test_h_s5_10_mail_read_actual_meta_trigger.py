#!/usr/bin/env python3
"""
H-S5-10 (Badge II, tier-2): `mail/read` `actual_message_meta` conditional trigger
in `PROFILE-mail-v1 §4.1` L86 contradicts unconditional `"folder" in actual_message_meta`
in `SPEC-06 §5(2)` L193 and `tools/seallink_verifier.py:20103-20109`.

Root cause:
- `tools/seallink_verifier.py:20103-20109` (`_match_capability_where`, used by BOTH
  `admit_and_reserve` and `verify_bearer_session`) UNCONDITIONALLY refuses
  `INVOKE_CONSTRAINT_FAILED` on EVERY `mail/read` call when `actual_message_meta is None`,
  even when `cap.where == {}` and `arguments == {"folder": "Inbox", "message_id": "m1"}`
  (neither `sender_domain` nor `max_bytes` supplied).
- `PROFILE-mail-v1 §4.1` L86 explicitly states a CONDITIONAL trigger:
  `"whenever the grant constrains folder, sender_domain, or max_bytes (OR unconditionally
  whenever arguments.sender_domain or arguments.max_bytes is supplied by the client, even
  when cap.where == {})"`, the provider MUST load `actual_message_meta`. A clean-room
  verifier following `PROFILE-mail-v1 §4.1` literally skips `actual_message_meta` when
  none of those triggers fire and returns `ADMIT`, diverging from `tools/seallink_verifier.py`!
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
    return sl.sha256(f"h-s5-10:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-10:{seed}")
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


def _build_unconstrained_mail_read_fixture() -> dict[str, Any]:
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
    seal_k = _kp("seal")
    link_k = _kp("link")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]}
    target = "mailbox:id/alice:work"
    seal_txid = _h32("seal-tx")

    # Grant has cap.where omitted (unconstrained!) — does NOT constrain folder, sender_domain, or max_bytes.
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]}},
        "recipient": {"mode": "key", "key": bob["xonly"]},
        "executor": {"name": "id/alice", "key": exec_k["xonly"]},
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_k["owner_pol"]},
        },
        "capabilities": [{"action": "mail/read", "target": target}],
    }
    grant_env = sl.sign_envelope(grant_payload, [alice_grant["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", grant_env)
    gid = sl.object_id(grant_payload)

    iss_txid = _h32("iss-tx")
    iss_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(grant_env), "grant_id": gid, "type": "seallink-issuance/1"}
    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    link_inp = sv.make_segwit_input(seal_txid, 1, witness_extra=[link_k["pk33"]], prevout_script_pubkey_hex=link_k["p2wpkh_spk"])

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
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex(), "value_sat": 0}},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    # Invocation supplies ONLY {folder, message_id} (neither sender_domain nor max_bytes!)
    inv_args = {"folder": "Inbox", "message_id": "msg-42"}
    _assert_schema("schemas/profile-mail.schema.json#/$defs/MailReadArgs", inv_args)
    inv_env = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": GENESIS,
            "executor": {"name": "id/alice", "key": exec_k["xonly"]},
            "proof_path": [{"grant_id": gid, "issuance_txid": iss_txid}],
            "action": "mail/read",
            "target": target,
            "arguments": inv_args,
            "nonce": _h32("n1"),
            "iat": now - 10,
            "exp": now + 300,
        },
        [bob["sk"]],
        m=1,
    )
    _assert_schema("schemas/invocation.schema.json#/$defs/Invocation", inv_env)

    return {
        "chain": sv.ChainView(ch_dict),
        "inv_env": inv_env,
        "bundle": {"grants": [grant_env]},
        "exec_cfg": {"name": "id/alice", "key": exec_k["xonly"], "actions": ["mail/read"], "self_hosted": True, "pin": alice_pin},
    }


def test_regression_control() -> None:
    """Reference admit_and_reserve ADMITs when actual_message_meta={'folder':'Inbox'} and REFUSES INVOKE_CONSTRAINT_FAILED when omitted."""
    fx = _build_unconstrained_mail_read_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)

    j_ok = sv.FencedJournal(_h32("j-ok"), external_witness={}, write_token=1, chain_scope=("main", GENESIS))
    r_ok = v.admit_and_reserve(fx["inv_env"], fx["bundle"], fx["chain"], j_ok, fx["exec_cfg"], actual_message_meta={"folder": "Inbox"})
    assert r_ok.verdict == "ADMIT", f"Control expected ADMIT with actual_message_meta, got {r_ok}"

    j_no = sv.FencedJournal(_h32("j-no"), external_witness={}, write_token=1, chain_scope=("main", GENESIS))
    r_no = v.admit_and_reserve(fx["inv_env"], fx["bundle"], fx["chain"], j_no, fx["exec_cfg"], actual_message_meta=None)
    assert r_no.verdict == "REFUSE" and r_no.refusal_code == "INVOKE_CONSTRAINT_FAILED", (
        f"Reference unconditionally refuses INVOKE_CONSTRAINT_FAILED when actual_message_meta is None, got {r_no}"
    )


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariant:
    `PROFILE-mail-v1 §4.1` L86 MUST state that `actual_message_meta` (with
    `"folder" in actual_message_meta` and `arguments.folder == actual_message_meta.folder`)
    is required UNCONDITIONALLY on EVERY `mail/read` invocation (matching
    `SPEC-06 §5(2)` L193 and `seallink_verifier.py:20103-20109`), rather than
    gating it behind a conditional trigger on `cap.where` / `sender_domain` / `max_bytes`.
    """
    fx = _build_unconstrained_mail_read_fixture()
    cap_where: dict[str, Any] = fx["bundle"]["grants"][0]["payload"]["capabilities"][0].get("where", {})
    inv_args: dict[str, Any] = fx["inv_env"]["payload"]["arguments"]

    # Literal PROFILE-mail-v1 §4.1 L86 trigger:
    # "whenever the grant constrains folder, sender_domain, or max_bytes (OR unconditionally
    #  whenever arguments.sender_domain or arguments.max_bytes is supplied by the client, even when cap.where == {})"
    profile_trigger_fires = (
        any(k in cap_where for k in ("folder", "sender_domain", "max_bytes"))
        or ("sender_domain" in inv_args)
        or ("max_bytes" in inv_args)
    )
    cr_verdict = "REFUSE" if profile_trigger_fires else "ADMIT"

    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)
    j = sv.FencedJournal(_h32("j-gap"), external_witness={}, write_token=1, chain_scope=("main", GENESIS))
    ref_res = v.admit_and_reserve(fx["inv_env"], fx["bundle"], fx["chain"], j, fx["exec_cfg"], actual_message_meta=None)

    mail_prof = (REPO_ROOT / "profiles" / "PROFILE-mail-v1.md").read_text(encoding="utf-8")
    has_conditional_trigger = "whenever the grant constrains `folder`, `sender_domain`, or `max_bytes`" in mail_prof

    assert cr_verdict == ref_res.verdict and not has_conditional_trigger, (
        f"H-S5-10 Badge II CONFIRMED: PROFILE-mail-v1 §4.1 L86 gates actual_message_meta behind a conditional trigger "
        f"(present={has_conditional_trigger}), so on unconstrained mail/read(folder='Inbox', message_id='msg-42') with "
        f"actual_message_meta=None, literal PROFILE-mail-v1 returns {cr_verdict!r} while SPEC-06 §5(2) L193 & "
        f"tools/seallink_verifier.py:20103-20109 unconditionally return {ref_res.verdict!r} ({ref_res.refusal_code!r})!"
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
