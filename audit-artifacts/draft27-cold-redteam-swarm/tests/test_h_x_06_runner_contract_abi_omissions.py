#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-X-06 (Badge I, tier-2).

Target:
  - schemas/runner-contract.schema.json#/$defs/ExecutorCfg & #/$defs/SecurityCase
    (`runner = "cert_entry_proof"` and `runner = "contract_assents"`)
  - spec/SPEC-03-identity-and-custody.md §3.1 (L102, `executor_cfg.host_id`)
  - spec/SPEC-05-contracts-and-credentials.md §2.2(1) (L43, `operator_min_depth`)
  - tools/seallink_verifier.py Tier1Verifier.verify_cert_entry_proof (L18271-18348)
  - tools/build_security_suite.py runner="cert_entry_proof" (L936-955)

Demonstrates a real Badge I ABI contradiction across schema + implementation:
  1. `schemas/runner-contract.schema.json#/$defs/ExecutorCfg` enforces
     `additionalProperties: false` and OMITS `host_id` (despite SPEC-03 §3.1 L102
     explicitly specifying `executor_cfg.host_id` and `verify_statement` L18483
     reading `executor_cfg.get("host_id")`).
  2. `Tier1Verifier.verify_cert_entry_proof` (L18271-18290) omits `local_host_id`
     / `expected_host_id` / `pending_override` parameters altogether, AND
     `schemas/runner-contract.schema.json` `cert_entry_proof.inputs` omits them,
     AND `build_security_suite.py` L940-954 drops `executor_cfg` when invoking
     `verify_cert_entry_proof` — so ANY schema-valid call to `verify_cert_entry_proof`
     on a valid certified own-host `config-section` statement ALWAYS fails closed
     with `DEVICE_UNAUTHORIZED`!
  3. `schemas/runner-contract.schema.json` `contract_assents.inputs` omits
     `operator_min_depth` (which IS present on `assent.inputs`).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def _find_repo_root() -> Path:
    env_root = os.environ.get("SEALLINK_REPO_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root containing tools/seallink_verifier.py")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW_TS = 1770000000

_RESOURCES = []
_ID_BY_NAME: dict[str, str] = {}
for _p in list((REPO_ROOT / "schemas").glob("*.json")) + list((REPO_ROOT / "conformance" / "schemas").glob("*.json")):
    _doc = json.loads(_p.read_text("utf-8"))
    _RESOURCES.append((_doc["$id"], Resource.from_contents(_doc)))
    _ID_BY_NAME[_p.name] = _doc["$id"]
_SCHEMA_REG = Registry().with_resources(_RESOURCES)


def _schema_errors(schema_file: str, ptr: str, obj: object) -> list[str]:
    ref = f"{_ID_BY_NAME[schema_file]}#{ptr}" if ptr else _ID_BY_NAME[schema_file]
    v = Draft202012Validator({"$ref": ref}, registry=_SCHEMA_REG)
    return [e.message for e in v.iter_errors(obj)]


def _h(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _build_certified_config_section_fixture():
    sk_own = sl.deterministic_privkey("h-x-06-own")
    pol_own = {"kind": "key", "pk": sl.compressed_pubkey(sk_own)}
    spk_own = sl.compile_script_policy(pol_own)[0]

    sk_grant = sl.deterministic_privkey("h-x-06-grant")
    x_grant = sl.xonly_pubkey(sk_grant)

    reg = {"txid": _h("h-x-06-reg"), "vout": 0}
    blk_100 = _h("h-x-06-blk-100")
    blk_150 = _h("h-x-06-blk-150")
    blk_tip = _h("h-x-06-blk-200")

    stmt_payload = {
        "body_sha256": _h("h-x-06-config-body"),
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "owner_policy": pol_own, "registration": reg},
        "network": "main",
        "not_after": NOW_TS + 3600,
        "not_before": NOW_TS - 3600,
        "seq": 1,
        "statement_kind": "config-section",
        "subject": {"host_id": "host-a", "section": "mail-routing"},
        "type": "seallink-statement/1",
    }
    stmt_env = sl.sign_envelope(stmt_payload, [sk_grant], [x_grant], 1)
    assert not _schema_errors("manifest.schema.json", "/$defs/Statement", stmt_env), "Statement schema invalid"

    cert_entry = {
        "network": "main",
        "owner": "id/alice",
        "salt": _h("h-x-06-cert-salt"),
        "seq": 1,
        "statement_content_addr": sl.content_addr(stmt_env),
        "statement_id": sl.object_id(stmt_payload),
        "statement_kind": "config-section",
        "type": "seallink-cert-entry/1",
    }
    assert not _schema_errors("manifest.schema.json", "/$defs/CertEntry", cert_entry), "CertEntry schema invalid"

    mroot, proofs_map = sl.build_salted_set_merkle([cert_entry], depth=sl.FIXED_CERT_SET_PROOF_STEPS, mask_seed=hashlib.sha256(b"h-x-06-mask").digest())
    cert_leaf_hex = sl.signing_digest(cert_entry).hex()
    set_head = {
        "merkle_root": mroot,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "certs",
        "type": "seallink-set-head/1",
    }
    assert not _schema_errors("manifest.schema.json", "/$defs/SetHead", set_head), "SetHead schema invalid"

    cert_proof = {"entry": cert_entry, "head": set_head, "proof": proofs_map[cert_leaf_hex]}
    assert not _schema_errors("manifest.schema.json", "/$defs/CertEntryProof", cert_proof), "CertEntryProof schema invalid"

    owner_manifest = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "sets": {"certs": {"seq": 1, "sha256": sl.content_addr(set_head)}},
        "type": "seallink-manifest/1",
    }
    assert not _schema_errors("manifest.schema.json", "", owner_manifest), "Manifest schema invalid"

    val_b = sl.jcs_encode({"link": {"grant": x_grant}, "m": {"h": sl.content_addr(owner_manifest), "s": 1}})
    fu_scr = sl.encode_name_output("NAME_FIRSTUPDATE", spk_own, name=b"id/alice", rand=b"\x33" * 20, value=val_b).hex()
    ch = {
        "best_header_height": 200,
        "block_times": {"100": NOW_TS - 600, "150": NOW_TS - 300, "200": NOW_TS - 60},
        "blocks": {blk_100: 100, blk_150: 150, blk_tip: 200},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blk_tip, "healthy": True, "height": 200, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {
            "id/alice": {
                "registration": reg,
                "updates": [
                    {
                        "block_hash": blk_100,
                        "block_time": NOW_TS - 600,
                        "confirmed_height": 100,
                        "firstupdate_self_funded": True,
                        "op": "NAME_FIRSTUPDATE",
                        "output_script_hex": fu_scr,
                        "owner_policy": pol_own,
                        "txid": reg["txid"],
                        "vout": 0,
                    }
                ],
            }
        },
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blk_tip, "height": 200},
            "start": {"hash": blk_tip, "height": 200},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blk_tip,
        "tip_header_time": NOW_TS - 60,
        "tip_height": 200,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {},
    }
    assert not _schema_errors("chainview.schema.json", "/$defs/ChainViewSnapshot", ch), "ChainView invalid"
    return ch, owner_manifest, stmt_env, cert_proof


def test_regression_control() -> None:
    """Close correct variants:
    1. Direct `verify_statement` WITH `local_host_id='host-a'` ADMITS the exact same config-section statement,
       and `SecurityCase(runner='statement')` with `local_host_id` validates cleanly against runner-contract.schema.json.
    2. `SecurityCase(runner='assent')` with `operator_min_depth: 6` validates cleanly against runner-contract.schema.json."""
    ch, owner_manifest, stmt_env, _ = _build_certified_config_section_fixture()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    st_res = v.verify_statement(stmt_env, sv.ChainView(ch), owner_manifest=owner_manifest, local_host_id="host-a")
    assert st_res.verdict == "ADMIT", f"Expected direct verify_statement ADMIT with local_host_id, got {st_res}"

    stmt_case = {
        "expected_refusal": None,
        "expected_verdict": "ADMIT",
        "id": "ctrl-stmt-own-host",
        "inputs": {"chain": ch, "local_host_id": "host-a", "owner_manifest": owner_manifest, "statement": stmt_env},
        "module": "core",
        "note": "Control own-host statement case",
        "rules": ["SL-IDEN-007"],
        "runner": "statement",
    }
    stmt_errs = _schema_errors("runner-contract.schema.json", "/$defs/SecurityCase", stmt_case)
    assert not stmt_errs, f"stmt_case failed schema: {stmt_errs}"

    assent_case = {
        "expected_refusal": "CHAIN_DEPTH_INSUFFICIENT",
        "expected_verdict": "REFUSE",
        "id": "ctrl-assent-depth",
        "inputs": {"assent": {}, "chain": ch, "contract": {}, "operator_min_depth": 6},
        "module": "core",
        "note": "Control assent depth case",
        "rules": ["SL-CONT-003"],
        "runner": "assent",
    }
    assent_errs = _schema_errors("runner-contract.schema.json", "/$defs/SecurityCase", assent_case)
    assert not assent_errs, f"assent_case failed schema: {assent_errs}"


def test_demonstration_gap() -> None:
    """Demonstrates Badge I ABI contradiction across runner-contract.schema.json and Tier1Verifier.verify_cert_entry_proof."""
    ch, owner_manifest, stmt_env, cert_proof = _build_certified_config_section_fixture()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # Probe 1 (Runtime Badge I): Any schema-valid ExecutorCfg (no host_id allowed!) passed to verify_cert_entry_proof
    # fails with DEVICE_UNAUTHORIZED because verify_cert_entry_proof lacks local_host_id/expected_host_id parameters!
    schema_valid_exec_cfg = {"name": "id/alice"}
    assert not _schema_errors("runner-contract.schema.json", "/$defs/ExecutorCfg", schema_valid_exec_cfg)
    res_valid_cfg = v.verify_cert_entry_proof(
        cert_proof, stmt_env, sv.ChainView(ch), owner_manifest=owner_manifest, executor_cfg=schema_valid_exec_cfg
    )
    # Meanwhile passing schema-INVALID executor_cfg={"host_id": "host-a"} makes verify_cert_entry_proof ADMIT!
    schema_invalid_exec_cfg = {"host_id": "host-a", "name": "id/alice"}
    exec_cfg_host_id_errs = _schema_errors("runner-contract.schema.json", "/$defs/ExecutorCfg", schema_invalid_exec_cfg)
    res_invalid_cfg = v.verify_cert_entry_proof(
        cert_proof, stmt_env, sv.ChainView(ch), owner_manifest=owner_manifest, executor_cfg=schema_invalid_exec_cfg
    )

    # Probe 2 (Schema ABI): cert_entry_proof SecurityCase with local_host_id rejected by runner-contract.schema.json
    cert_case = {
        "expected_refusal": None,
        "expected_verdict": "ADMIT",
        "id": "gap-cert-own-host",
        "inputs": {
            "cert_proof": cert_proof,
            "chain": ch,
            "local_host_id": "host-a",
            "owner_manifest": owner_manifest,
            "statement": stmt_env,
        },
        "module": "core",
        "note": "Own-host config-section cert_entry_proof case",
        "rules": ["SL-IDEN-007"],
        "runner": "cert_entry_proof",
    }
    cert_case_errs = _schema_errors("runner-contract.schema.json", "/$defs/SecurityCase", cert_case)

    # Probe 3 (Schema ABI): contract_assents SecurityCase with operator_min_depth rejected by runner-contract.schema.json
    ca_case = {
        "expected_refusal": "CHAIN_DEPTH_INSUFFICIENT",
        "expected_verdict": "REFUSE",
        "id": "gap-contract-assents-depth",
        "inputs": {"assents": [], "chain": ch, "contract": {}, "operator_min_depth": 6},
        "module": "core",
        "note": "contract_assents operator_min_depth case",
        "rules": ["SL-CONT-003"],
        "runner": "contract_assents",
    }
    ca_case_errs = _schema_errors("runner-contract.schema.json", "/$defs/SecurityCase", ca_case)

    import inspect
    has_local_host_param = "local_host_id" in inspect.signature(v.verify_cert_entry_proof).parameters

    assert has_local_host_param and not exec_cfg_host_id_errs and not cert_case_errs and not ca_case_errs, (
        f"H-X-06 Badge I CONFIRMED: verify_cert_entry_proof lacks local_host_id/expected_host_id "
        f"(has_local_host_param={has_local_host_param}), refusing schema-valid ExecutorCfg with {res_valid_cfg.refusal_code!r} "
        f"while schema-INVALID ExecutorCfg(host_id='host-a') gets {res_invalid_cfg.verdict!r}; "
        f"runner-contract.schema.json rejects ExecutorCfg.host_id ({exec_cfg_host_id_errs}), "
        f"cert_entry_proof.local_host_id ({cert_case_errs}), and contract_assents.operator_min_depth ({ca_case_errs})!"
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
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (no gap detected)", file=sys.stderr)
    sys.exit(3)
