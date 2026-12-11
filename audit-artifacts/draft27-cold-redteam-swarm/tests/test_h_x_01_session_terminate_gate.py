#!/usr/bin/env python3
"""
Standalone counterexample test for H-X-01 (Badge I, tier-1):
`seallink-owner-command/1` (`command == "session-terminate"`) is omitted from
the Step 7b `bearer-sessions` optional-module gate in both `SPEC-01 §7 Step 7b`
and `tools/seallink_verifier.py:2764-2804`.

Demonstrates on unmodified commit bff37882:
  1. `Tier1Verifier(enabled_modules={"core"}).verify_wire_bytes(cmd_raw)` ADMITS
     a `session-terminate` owner command instead of refusing `ACTION_UNSUPPORTED`.
  2. `verify_owner_command(..., enabled_modules={"core"})` with no live session
     returns `ADMIT` and persists `['manifest-head', 'nonce']` to `FencedJournal`.
  3. `verify_owner_command(..., enabled_modules={"core"})` with a seeded active
     session commits `manifest-head` FIRST (L6415) and THEN fails with
     `REFUSE / ACTION_UNSUPPORTED` on `session-state` (L6444), leaking a
     persistent journal write (`journal.pos == 1`) on a REFUSE verdict!
"""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
from referencing import Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402


def _push_data(b: bytes) -> bytes:
    if len(b) < 0x4C:
        return bytes([len(b)]) + b
    if len(b) <= 0xFF:
        return b"\x4c" + bytes([len(b)]) + b
    return b"\x4d" + len(b).to_bytes(2, "little") + b


def _assert_chainview_schema_valid(chain_raw: dict) -> None:
    store = sv._init_schema_store()
    cv_doc = json.loads((REPO_ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    reg = store["registry"].with_resource(
        cv_doc["$id"], Resource.from_contents(cv_doc, default_specification=DRAFT202012)
    )
    val = store["validator_cls"]({"$ref": f"{cv_doc['$id']}#/$defs/ChainViewSnapshot"}, registry=reg)
    errs = list(val.iter_errors(chain_raw))
    assert not errs, f"ChainViewSnapshot schema violation: {errs[0].message} at {list(errs[0].path)}"


def _build_fixture() -> dict:
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    sk_owner = bytes.fromhex("00" * 31 + "01")
    pk_owner_c = sl.compressed_pubkey(sk_owner)
    sk_dev = bytes.fromhex("00" * 31 + "02")
    pk_dev_x = sl.xonly_pubkey(sk_dev)
    sk_grant = bytes.fromhex("00" * 31 + "03")
    pk_grant_x = sl.xonly_pubkey(sk_grant)

    reg_txid = "11" * 32
    seal_txid = "22" * 32
    bhash100 = "aa" * 32
    owner_pol = {"kind": "key", "pk": pk_owner_c}
    owner_spk, _ = sl.compile_script_policy(owner_pol)

    dev_entry = {
        "ceiling": 2,
        "key": pk_dev_x,
        "label": "laptop",
        "network": "main",
        "owner": "id/alice",
        "presence": "declared",
        "salt": "31" * 32,
        "seal": {"script_policy": owner_pol, "txid": seal_txid, "vout": 0},
        "type": "seallink-device-entry/1",
    }
    mask_seed = bytes.fromhex("33" * 32)
    dev_root, dev_proofs = sl.build_salted_set_merkle([dev_entry], depth=16, mask_seed=mask_seed)
    dev_head = {
        "merkle_root": dev_root,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "devices",
        "type": "seallink-set-head/1",
    }
    dev_head_h = sl.content_addr(dev_head)
    dev_leaf = sl.signing_digest(dev_entry).hex()
    dev_proof = {"entry": dev_entry, "head": dev_head, "proof": dev_proofs[dev_leaf]}
    man = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "sets": {"devices": {"seq": 1, "sha256": dev_head_h}},
        "type": "seallink-manifest/1",
    }
    man_h = sl.content_addr(man)
    nv = {"link": {"grant": pk_grant_x}, "m": {"h": man_h, "s": 1}}
    nv_bytes = sl.jcs_encode(nv)
    name_script = b"\x52" + _push_data(b"id/alice") + _push_data(b"\x00" * 20) + _push_data(nv_bytes) + b"\x6d\x75" + owner_spk

    wit_w_input = sv.make_segwit_input("01" * 32, 0, witness_extra=[pk_owner_c], prevout_script_pubkey_hex=owner_spk.hex())
    chain_raw = {
        "network": "main",
        "genesis": genesis,
        "tip_height": 100,
        "tip_hash": bhash100,
        "tip_header_time": 1700000000,
        "tip_first_sight": 1700000000,
        "now": 1700000100,
        "clock_watermark": 1700000000,
        "best_header_height": 100,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": 100, "hash_at_tip": bhash100}],
        "blocks": {bhash100: 100},
        "block_times": {"100": 1700000000},
        "observation_bracket": {
            "consistent": True,
            "start": {"height": 100, "hash": bhash100},
            "end": {"height": 100, "hash": bhash100},
        },
        "txs": {
            seal_txid: {
                "confirmed_height": 100,
                "block_hash": bhash100,
                "inputs": [wit_w_input],
                "outputs": {"0": {"value_sat": 1000, "script_pubkey_hex": owner_spk.hex()}},
            },
            reg_txid: {
                "confirmed_height": 100,
                "block_hash": bhash100,
                "inputs": [copy.deepcopy(wit_w_input)],
                "outputs": {"0": {"value_sat": 1000, "script_pubkey_hex": name_script.hex()}},
            },
        },
        "names": {
            "id/alice": {
                "registration": {"txid": reg_txid, "vout": 0},
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": reg_txid,
                        "vout": 0,
                        "confirmed_height": 100,
                        "block_hash": bhash100,
                        "owner_policy": owner_pol,
                        "output_script_hex": name_script.hex(),
                        "firstupdate_self_funded": True,
                    }
                ],
            }
        },
        "manifests": {man_h: man},
    }
    _assert_chainview_schema_valid(chain_raw)

    sid = "44" * 32
    cmd_term = sl.sign_envelope(
        {
            "arguments": {"reason": "revoked", "session_id": sid},
            "command": "session-terminate",
            "exp": 1700000600,
            "genesis": genesis,
            "iat": 1700000000,
            "level": 1,
            "network": "main",
            "nonce": "55" * 32,
            "owner": "id/alice",
            "target_executor": "exec.example",
            "type": "seallink-owner-command/1",
        },
        [sk_dev],
    )
    cmd_pii = sl.sign_envelope(
        {
            "arguments": {
                "fields_sha256": "ee" * 32,
                "grant_id": "99" * 32,
                "recipient_name": "id/bob",
                "route_mode": "direct",
            },
            "command": "approve-pii-disclosure",
            "exp": 1700000600,
            "genesis": genesis,
            "iat": 1700000000,
            "level": 2,
            "network": "main",
            "nonce": "56" * 32,
            "owner": "id/alice",
            "target_executor": "exec.example",
            "type": "seallink-owner-command/1",
        },
        [sk_dev],
    )
    # Strict Draft 2020-12 schema check on both crafted OwnerCommands
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/OwnerCommand", cmd_term) is None
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/OwnerCommand", cmd_pii) is None
    assert sv.validate_against_schema("schemas/manifest.schema.json#/$defs/DeviceEntryProof", dev_proof) is None
    assert sv.validate_against_schema("schemas/manifest.schema.json", man) is None

    return {
        "genesis": genesis,
        "chain": sv.ChainView(chain_raw),
        "trust_root_pin": {"name": "id/alice", "registration": {"txid": reg_txid, "vout": 0}, "owner_policy": owner_pol},
        "man": man,
        "dev_proof": dev_proof,
        "sid": sid,
        "cmd_term": cmd_term,
        "cmd_pii": cmd_pii,
    }


def test_regression_control() -> None:
    """Close correct variants: (1) approve-pii-disclosure IS gated at Step 7b under core-only;
    (2) session-terminate ADMITS and closes the session cleanly when bearer-sessions IS enabled."""
    fx = _build_fixture()
    v_core = sv.Tier1Verifier(enabled_modules={"core"})
    ok_pii, code_pii = v_core.verify_wire_bytes(sl.jcs_encode(fx["cmd_pii"]))
    assert (ok_pii, code_pii) == (False, "ACTION_UNSUPPORTED"), (
        f"Expected approve-pii-disclosure gated at Step 7b -> ACTION_UNSUPPORTED, got {(ok_pii, code_pii)}"
    )

    v_bs = sv.Tier1Verifier(enabled_modules={"core", "bearer-sessions"})
    j_bs = sv.FencedJournal("aa" * 32, chain_scope=("main", fx["genesis"]), enabled_modules={"core", "bearer-sessions"})
    j_bs.append(
        "session-state",
        {
            "expires_at": 1700001000,
            "grant_id": "99" * 32,
            "nonce": "ab" * 32,
            "op": "open",
            "recorded_at": 1700000050,
            "request_id": fx["sid"],
            "session_id": fx["sid"],
            "slot_binding": "slot-1",
            "token_sha256": "88" * 32,
        },
    )
    res_bs = v_bs.verify_owner_command(
        fx["cmd_term"],
        fx["dev_proof"],
        False,
        fx["chain"],
        trust_root_pin=fx["trust_root_pin"],
        owner_manifest=fx["man"],
        journal=j_bs,
        expected_target_executor="exec.example",
    )
    assert res_bs.verdict == "ADMIT", f"Expected ADMIT with bearer-sessions enabled, got {res_bs}"
    assert j_bs.sessions_by_id[fx["sid"]]["closed"] is True


def test_demonstration_gap() -> None:
    """Assert intended Step 7b optional-module isolation & zero-write-on-refusal for session-terminate."""
    fx = _build_fixture()
    v_core = sv.Tier1Verifier(enabled_modules={"core"})

    # 1. Step 7b wire gate must refuse session-terminate with ACTION_UNSUPPORTED when bearer-sessions is disabled
    ok_w, code_w = v_core.verify_wire_bytes(sl.jcs_encode(fx["cmd_term"]))
    assert (ok_w, code_w) == (False, "ACTION_UNSUPPORTED"), (
        f"H-X-01 CONFIRMED: verify_wire_bytes(session-terminate) under enabled_modules={{'core'}} "
        f"returned {(ok_w, code_w if not ok_w else 'ADMIT')} instead of (False, 'ACTION_UNSUPPORTED')"
    )

    # 2. Core-only verify_owner_command with seeded active session must refuse ACTION_UNSUPPORTED with ZERO journal writes
    j_core_sess = sv.FencedJournal.from_dict(
        {
            "journal_id": "77" * 32,
            "network": "main",
            "genesis": fx["genesis"],
            "sessions": {
                "88" * 32: {
                    "session_id": fx["sid"],
                    "grant_id": "99" * 32,
                    "slot_binding": "slot-1",
                    "exp": 1700001000,
                    "closed": False,
                    "token_sha256": "88" * 32,
                }
            },
        },
        enabled_modules={"core"},
    )
    res_c = v_core.verify_owner_command(
        fx["cmd_term"],
        fx["dev_proof"],
        False,
        fx["chain"],
        trust_root_pin=fx["trust_root_pin"],
        owner_manifest=fx["man"],
        journal=j_core_sess,
        expected_target_executor="exec.example",
    )
    assert res_c.verdict == "REFUSE" and res_c.refusal_code == "ACTION_UNSUPPORTED"
    assert j_core_sess.pos == 0 and len(j_core_sess.entries) == 0, (
        f"H-X-01 CONFIRMED: core-only verify_owner_command leaked {len(j_core_sess.entries)} journal write(s) "
        f"({[e['kind'] for e in j_core_sess.entries]}) before refusing ACTION_UNSUPPORTED!"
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
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)
