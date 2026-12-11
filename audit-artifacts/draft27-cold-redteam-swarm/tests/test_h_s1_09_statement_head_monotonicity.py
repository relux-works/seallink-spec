#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-09 (Badge I, tier-2):
Per-`signer_class` `statement-head` monotonicity & `JournalSeed.statement_heads[]` ordering:
  1. Executing `(device, seq=5, ID_D5) -> (role, seq=5, ID_R5) -> (device, seq=5, ID_R5)`
     causes `verify_statement` + `FencedJournal.append` (`seallink_verifier.py:1700-1707,
     18921-18934`) to ADMIT and persist TWO conflicting `statement-head` entries for the
     same `(issuer, scope_key, signer_class="device", seq=5)` with DIFFERENT `statement_id`s
     (`ID_D5 != ID_R5`), because the equal-`seq` check inspects only `latest_sid_v` instead
     of `prev_dev_v["statement_id"]` as well.
  2. `FencedJournal.from_dict` (`seallink_verifier.py:1327-1332`) overwrites
     `statement_head_latest` with whichever item appears LAST in `JournalSeed.statement_heads[]`,
     making `verify_statement` flip between `ADMIT` and `REFUSE / MANIFEST_ROLLBACK` purely
     based on array permutation while neither `RUNNERS.md §2.2` nor `runner-contract.schema.json`
     defines ordering semantics (and `runner-contract.schema.json` L9131 still carries stale
     pre-`D24-FIX-12` independent-class wording).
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
    trust_root_pin = {"name": "id/alice", "registration": {"txid": reg_txid, "vout": 0}, "owner_policy": owner_pol}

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
    dev_root, dev_proofs = sl.build_salted_set_merkle([dev_entry], depth=16, mask_seed=bytes.fromhex("33" * 32))
    dev_head = {
        "merkle_root": dev_root,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "devices",
        "type": "seallink-set-head/1",
    }
    dev_proof = {"entry": dev_entry, "head": dev_head, "proof": dev_proofs[sl.signing_digest(dev_entry).hex()]}
    man = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dev_head)}},
        "type": "seallink-manifest/1",
    }
    man_h = sl.content_addr(man)
    nv = {"link": {"grant": pk_grant_x}, "m": {"h": man_h, "s": 1}}
    name_script = b"\x52" + _push_data(b"id/alice") + _push_data(b"\x00" * 20) + _push_data(sl.jcs_encode(nv)) + b"\x6d\x75" + owner_spk
    wit_w = sv.make_segwit_input("01" * 32, 0, witness_extra=[pk_owner_c], prevout_script_pubkey_hex=owner_spk.hex())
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
                "inputs": [wit_w],
                "outputs": {"0": {"value_sat": 1000, "script_pubkey_hex": owner_spk.hex()}},
            },
            reg_txid: {
                "confirmed_height": 100,
                "block_hash": bhash100,
                "inputs": [copy.deepcopy(wit_w)],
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

    base_stmt = {
        "body_sha256": "cc" * 32,
        "genesis": genesis,
        "issuer": trust_root_pin,
        "network": "main",
        "not_after": 1700001000,
        "not_before": 1700000000,
        "seq": 5,
        "statement_kind": "config-section",
        "subject": {"host_id": "host-1", "section": "net"},
        "type": "seallink-statement/1",
    }
    p_d5 = dict(base_stmt)
    p_r5 = {**base_stmt, "body_sha256": "dd" * 32}
    p_d5_conflict = {**base_stmt, "body_sha256": "ee" * 32}

    env_d5 = sl.sign_envelope(p_d5, [sk_dev])
    env_r5_role = sl.sign_envelope(p_r5, [sk_grant])
    env_r5_dev = sl.sign_envelope(p_r5, [sk_dev])
    env_d5_conflict = sl.sign_envelope(p_d5_conflict, [sk_dev])

    for env in (env_d5, env_r5_role, env_r5_dev, env_d5_conflict):
        assert sv.validate_against_schema("schemas/manifest.schema.json#/$defs/Statement", env) is None

    return {
        "genesis": genesis,
        "reg_k": f"{reg_txid}:0",
        "scope_k": sv._statement_subject_scope_key(p_d5),
        "chain": sv.ChainView(chain_raw),
        "trust_root_pin": trust_root_pin,
        "man": man,
        "dev_proof": dev_proof,
        "p_d5": p_d5,
        "p_r5": p_r5,
        "env_d5": env_d5,
        "env_r5_role": env_r5_role,
        "env_r5_dev": env_r5_dev,
        "env_d5_conflict": env_d5_conflict,
    }


def test_regression_control() -> None:
    """Direct device-vs-device conflict at equal seq=5 IS refused with MANIFEST_ROLLBACK,
    and fresh role superseding device at seq=5 IS admitted."""
    fx = _build_fixture()
    v = sv.Tier1Verifier(enabled_modules={"core"})
    j = sv.FencedJournal("b1" * 32, chain_scope=("main", fx["genesis"]), enabled_modules={"core"})

    r1 = v.verify_statement(
        fx["env_d5"], fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["man"],
        journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    )
    assert r1.verdict == "ADMIT"

    r_conf = v.verify_statement(
        fx["env_d5_conflict"], fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["man"],
        journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    )
    assert r_conf.verdict == "REFUSE" and r_conf.refusal_code == "MANIFEST_ROLLBACK"

    # Fresh role (prev_role absent) supersedes compromised device at seq=5
    r_sup = v.verify_statement(
        fx["env_r5_role"], fx["chain"], journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    )
    assert r_sup.verdict == "ADMIT"


def test_demonstration_gap() -> None:
    """Assert: (1) a signer_class='device' must not persist two distinct statement_ids at the same seq=5;
    (2) JournalSeed.statement_heads[] hydration must be order-independent (or explicitly specified)."""
    fx = _build_fixture()
    v = sv.Tier1Verifier(enabled_modules={"core"})
    j = sv.FencedJournal("b2" * 32, chain_scope=("main", fx["genesis"]), enabled_modules={"core"})

    assert v.verify_statement(
        fx["env_d5"], fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["man"],
        journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    ).verdict == "ADMIT"
    assert v.verify_statement(
        fx["env_r5_role"], fx["chain"], journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    ).verdict == "ADMIT"

    # Step 3: device submits ID_R5 at seq=5 while device class ALREADY persisted (seq=5, ID_D5)
    r3 = v.verify_statement(
        fx["env_r5_dev"], fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["man"],
        journal=j, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1",
    )
    dev_entries_at_5 = [
        e["body"]["statement_id"]
        for e in j.entries
        if e["kind"] == "statement-head" and e["body"]["signer_class"] == "device" and e["body"]["seq"] == 5
    ]
    assert r3.verdict == "REFUSE" and r3.refusal_code == "MANIFEST_ROLLBACK" and len(set(dev_entries_at_5)) == 1, (
        f"H-S1-09 CONFIRMED (per-class equivocation): device persisted {len(set(dev_entries_at_5))} distinct "
        f"statement_ids at seq=5 ({[s[:12] for s in dev_entries_at_5]}) with verdict={r3.verdict}"
    )

    # Part 2: JournalSeed.statement_heads[] permutation sensitivity
    sh_dev = {
        "issuer_name": "id/alice", "reg_key": fx["reg_k"], "scope_key": fx["scope_k"],
        "seq": 5, "signer_class": "device", "statement_id": sl.object_id(fx["p_d5"]),
        "statement_kind": "config-section",
    }
    sh_role = {
        "issuer_name": "id/alice", "reg_key": fx["reg_k"], "scope_key": fx["scope_k"],
        "seq": 5, "signer_class": "role", "statement_id": sl.object_id(fx["p_r5"]),
        "statement_kind": "config-section",
    }
    ja = sv.FencedJournal.from_dict({"journal_id": "b3" * 32, "network": "main", "genesis": fx["genesis"], "statement_heads": [sh_dev, sh_role]})
    jb = sv.FencedJournal.from_dict({"journal_id": "b3" * 32, "network": "main", "genesis": fx["genesis"], "statement_heads": [sh_role, sh_dev]})
    ra = v.verify_statement(fx["env_r5_role"], fx["chain"], journal=ja, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1")
    rb = v.verify_statement(fx["env_r5_role"], fx["chain"], journal=jb, trust_root_pin=fx["trust_root_pin"], local_host_id="host-1")
    assert ra.verdict == rb.verdict, (
        f"H-S1-09 CONFIRMED (from_dict permutation split-brain): [device,role]->{ra.verdict} vs [role,device]->{rb.verdict}/{rb.refusal_code}"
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
