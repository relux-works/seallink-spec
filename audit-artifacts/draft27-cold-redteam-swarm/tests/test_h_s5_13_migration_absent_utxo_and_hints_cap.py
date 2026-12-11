#!/usr/bin/env python3
"""
H-S5-13 (Badge I, tier-1): `service-migration` `absent_from_utxo` fallback checks
seal CREATION age `(tip_height - p_cre_h) >= operator_min_depth` instead of spend
confirmation depth (1-block reorg double-execution bypass) + `256` vs `64`
`predecessor_seal_spend_hints` schema capacity clash.

Root cause:
1. `SPEC-07 §2.2` L40 and `tools/seallink_verifier.py:23467-23470` accept an
   `absent_from_utxo == True` predecessor grant seal whenever
   `(chain.tip_height - p_cre_h) >= self.operator_min_depth`. Because
   `SPEC-02 §2.2` L68 emits `absent_from_utxo = true` for ANY simple revocable
   seal older than `256` blocks once both `gettxout(include_mempool=True/False)`
   return null (which happens at depth 1!), a seal created 300 blocks ago and
   spent in the VERY LAST BLOCK (`depth = 1 < operator_min_depth = 6`) is
   ADMITTED by `verify_migration(mode="activate")`, enabling a 1-block reorg
   split-brain between `source_executor` and `dest_executor`.
2. `schemas/manifest.schema.json:655` permits up to `256` `predecessor_grant_seals`
   in `migration-fence`, whereas `schemas/invocation.schema.json:1085` caps
   `MigrationExportBundle.predecessor_seal_spend_hints` at `maxProperties: 64`,
   refusing `SERVICE_MIGRATION_INVALID` on valid bundles carrying `65..256` hints.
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
    return sl.sha256(f"h-s5-13:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-13:{seed}")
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


def _build_migration_case(
    *,
    seal_mode: str,  # "confirmed_deep", "confirmed_1conf", "absent_old_cre"
    extra_hints_count: int = 0,
) -> dict[str, Any]:
    tip_h = 750500
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 600, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 600, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")

    holder_own = _kp("holder-own")
    holder_grant = _kp("holder-grant")
    src_own = _kp("src-own")
    src_rcpt = _kp("src-rcpt")
    dest_own = _kp("dest-own")
    dest_rcpt = _kp("dest-rcpt")
    seal_k = _kp("pred-seal")

    holder_reg = {"txid": _h32("holder-reg"), "vout": 0}
    src_reg = {"txid": _h32("src-reg"), "vout": 0}
    dest_reg = {"txid": _h32("dest-reg"), "vout": 0}

    holder_pin = {"name": "id/alice", "registration": holder_reg, "owner_policy": holder_own["owner_pol"]}
    src_pin = {"name": "id/oldprov", "registration": src_reg, "owner_policy": src_own["owner_pol"]}
    dest_pin = {"name": "id/newprov", "registration": dest_reg, "owner_policy": dest_own["owner_pol"]}

    src_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/oldprov",
        "seq": 1,
        "service": {
            "service_type": "mail",
            "actions": ["mail/send"],
            "receipt_key": src_rcpt["xonly"],
            "endpoint": "https://oldprov.example.org/seallink",
        },
    }
    dest_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/newprov",
        "seq": 1,
        "service": {
            "service_type": "mail",
            "actions": ["mail/send"],
            "receipt_key": dest_rcpt["xonly"],
            "endpoint": "https://newprov.example.org/seallink",
        },
    }
    holder_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/alice",
        "seq": 2,
        "providers": [{"service_type": "mail", "label": "work", "provider": dest_pin}],
    }
    for m in (src_man, dest_man, holder_man):
        _assert_schema("schemas/manifest.schema.json", m)

    def _mk_name(name: str, reg: dict[str, Any], opol: dict[str, Any], val: dict[str, Any]) -> dict[str, Any]:
        rec = sv.make_name_history(name, reg, opol, val, first_height=tip_h - 450, update_height=tip_h - 400)
        for u in rec["updates"]:
            uh = u["confirmed_height"]
            u["block_hash"] = _bh(uh)
            u["block_time"] = btimes[str(uh)]
        return rec

    names = {
        "id/alice": _mk_name("id/alice", holder_reg, holder_own["owner_pol"], {
            "link": {"grant": holder_grant["xonly"]},
            "m": {"h": sl.content_addr(holder_man), "s": 2},
        }),
        "id/oldprov": _mk_name("id/oldprov", src_reg, src_own["owner_pol"], {
            "m": {"h": sl.content_addr(src_man), "s": 1},
        }),
        "id/newprov": _mk_name("id/newprov", dest_reg, dest_own["owner_pol"], {
            "m": {"h": sl.content_addr(dest_man), "s": 1},
        }),
    }

    # Predecessor grant seal created 300 blocks before tip (outside 256-block cold scan window!)
    pred_seal_txid = _h32("pred-seal-tx")
    pred_cre_h = tip_h - 300
    pred_seal = {"txid": pred_seal_txid, "vout": 0, "script_policy": seal_k["owner_pol"]}
    spend_txid = _h32(f"pred-spend-{seal_mode}")
    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    spend_inp = sv.make_segwit_input(pred_seal_txid, 0, witness_extra=[seal_k["pk33"]], prevout_script_pubkey_hex=seal_k["p2wpkh_spk"])

    txs: dict[str, Any] = {
        fund_txid: {
            "block_hash": _bh(tip_h - 500),
            "block_time": btimes[str(tip_h - 500)],
            "confirmed_height": tip_h - 500,
            "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
        },
    }
    if seal_mode == "confirmed_deep":
        txs[pred_seal_txid] = {
            "block_hash": _bh(pred_cre_h),
            "block_time": btimes[str(pred_cre_h)],
            "confirmed_height": pred_cre_h,
            "inputs": [fund_inp],
            "outputs": {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000, "spent_by_txid": spend_txid}},
        }
        txs[spend_txid] = {
            "block_hash": _bh(tip_h - 10),
            "block_time": btimes[str(tip_h - 10)],
            "confirmed_height": tip_h - 10,
            "inputs": [spend_inp],
            "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 9000}},
        }
    elif seal_mode == "confirmed_1conf":
        txs[pred_seal_txid] = {
            "block_hash": _bh(pred_cre_h),
            "block_time": btimes[str(pred_cre_h)],
            "confirmed_height": pred_cre_h,
            "inputs": [fund_inp],
            "outputs": {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000, "spent_by_txid": spend_txid}},
        }
        # Spent at tip_h -> depth == 1 < operator_min_depth (6)!
        txs[spend_txid] = {
            "block_hash": _bh(tip_h),
            "block_time": btimes[str(tip_h)],
            "confirmed_height": tip_h,
            "inputs": [spend_inp],
            "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 9000}},
        }
    elif seal_mode == "absent_old_cre":
        # Exact ChainView state emitted by nc_rpc_adapter when a 300-block-old revocable seal
        # is spent at depth 1 (both gettxout calls return null; 256-block scan from cre_h misses tip_h!)
        txs[pred_seal_txid] = {
            "block_hash": _bh(pred_cre_h),
            "block_time": btimes[str(pred_cre_h)],
            "confirmed_height": pred_cre_h,
            "inputs": [fund_inp],
            "outputs": {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000, "absent_from_utxo": True}},
        }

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
        "names": names,
        "txs": txs,
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    mid = _h32(f"mig-{seal_mode}-{extra_hints_count}")
    inv_obj = {
        "migration_id": mid,
        "holder_name": "id/alice",
        "service_type": "mail",
        "label": "work",
        "items": [],
    }
    _assert_schema("schemas/invocation.schema.json#/$defs/MigrationInventory", inv_obj)
    inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()

    src_jpos = 10
    src_jcom = _h32("src-jcom")
    mig_payload = {
        "type": "seallink-migration/1",
        "network": "main",
        "genesis": GENESIS,
        "migration_id": mid,
        "holder": holder_pin,
        "service_type": "mail",
        "label": "work",
        "source_executor": src_pin,
        "dest_executor": dest_pin,
        "journal_pos": src_jpos,
        "journal_commitment": src_jcom,
        "inventory_sha256": inv_sha,
        "outstanding_exposure": [],
        "issued_at": now - 5,
    }
    mig_env = sl.sign_envelope(mig_payload, [src_rcpt["sk"]], m=1)
    _assert_schema("schemas/invocation.schema.json#/$defs/MigrationManifest", mig_env)

    pred_seals = [pred_seal]
    hints: dict[str, str] = {}
    if extra_hints_count > 0:
        pred_seals = []
        for idx in range(extra_hints_count):
            pred_seals.append({"txid": _h32(f"bulk-seal-{idx}"), "vout": 0, "script_policy": seal_k["owner_pol"]})
            hints[f"{_h32(f'bulk-seal-{idx}')}:0"] = _h32(f"bulk-spend-{idx}")

    fence_payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": src_pin,
        "statement_kind": "migration-fence",
        "seq": 1,
        "subject": {
            "migration_id": mid,
            "holder": holder_pin,
            "dest_executor": dest_pin,
            "source_journal_pos": src_jpos,
            "source_journal_commitment": src_jcom,
            "inventory_sha256": inv_sha,
            "predecessor_grant_seals": pred_seals,
        },
        "not_before": now - 60,
        "not_after": now + 3600,
    }
    fence_env = sl.sign_envelope(fence_payload, [src_rcpt["sk"]], m=1)
    _assert_schema("schemas/manifest.schema.json#/$defs/Statement", fence_env)

    accept_payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": dest_pin,
        "statement_kind": "migration-accept",
        "seq": 1,
        "subject": {
            "migration_id": mid,
            "holder": holder_pin,
            "source_executor": src_pin,
            "inventory_sha256": inv_sha,
            "fencing_statement_id": sl.object_id(fence_payload),
        },
        "not_before": now - 60,
        "not_after": now + 3600,
    }
    accept_env = sl.sign_envelope(accept_payload, [dest_rcpt["sk"]], m=1)
    _assert_schema("schemas/manifest.schema.json#/$defs/Statement", accept_env)

    assent_payload = {
        "type": "seallink-assent/1",
        "network": "main",
        "genesis": GENESIS,
        "target_type": "seallink-migration/1",
        "target_id": sl.object_id(mig_payload),
        "party_id": "holder",
        "party_role": "holder",
        "party_name": "id/alice",
        "issued_at": now - 5,
        "expires_at": now + 3600,
        "nonce": _h32(f"assent-n-{seal_mode}-{extra_hints_count}"),
    }
    assent_env = sl.sign_envelope(assent_payload, [holder_grant["sk"]], m=1)
    _assert_schema("schemas/contract.schema.json#/$defs/Assent", assent_env)

    export_bundle: dict[str, Any] = {
        "inventory": inv_obj,
        "source_journal_pos": src_jpos,
        "source_journal_commitment": src_jcom,
        "fencing_statement": fence_env,
        "holder_assent": assent_env,
        "dest_accept_stmt": accept_env,
    }
    if hints:
        export_bundle["predecessor_seal_spend_hints"] = hints
    if extra_hints_count <= 64:
        _assert_schema("schemas/invocation.schema.json#/$defs/MigrationExportBundle", export_bundle)

    return {
        "chain": sv.ChainView(ch_dict),
        "mig_env": mig_env,
        "export_bundle": export_bundle,
        "manifests": {"id/oldprov": src_man, "id/newprov": dest_man, "id/alice": holder_man},
        "dest_pin": dest_pin,
    }


def test_regression_control() -> None:
    """Confirmed spend at depth=11 (>= operator_min_depth=6) ADMITs; confirmed spend at depth=1 (<6) REFUSES."""
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=6, enabled_modules={"core", "service-migration"}, require_jsonschema=True)

    # 1. Deeply confirmed spend (depth=11 >= 6) -> ADMIT
    fx_ok = _build_migration_case(seal_mode="confirmed_deep")
    j_ok = sv.FencedJournal(_h32("j-ok"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "service-migration"})
    r_ok = v.verify_migration(
        fx_ok["mig_env"], fx_ok["export_bundle"], j_ok, fx_ok["chain"], fx_ok["manifests"],
        mode="activate", local_executor_pin=fx_ok["dest_pin"],
    )
    assert r_ok.verdict == "ADMIT", f"Control expected ADMIT for depth=11 spend, got {r_ok}"

    # 2. Shallow 1-conf spend (depth=1 < 6) with spent_by_txid -> REFUSE SERVICE_MIGRATION_INVALID
    fx_1c = _build_migration_case(seal_mode="confirmed_1conf")
    j_1c = sv.FencedJournal(_h32("j-1c"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "service-migration"})
    r_1c = v.verify_migration(
        fx_1c["mig_env"], fx_1c["export_bundle"], j_1c, fx_1c["chain"], fx_1c["manifests"],
        mode="activate", local_executor_pin=fx_1c["dest_pin"],
    )
    assert r_1c.verdict == "REFUSE" and r_1c.refusal_code == "SERVICE_MIGRATION_INVALID", (
        f"Control expected SERVICE_MIGRATION_INVALID for 1-conf spend, got {r_1c}"
    )


def test_demonstration_gap() -> None:
    """
    Intended invariants (SPEC-07 §2.2):
    (A) Unhinted `absent_from_utxo=True` proves ONLY that a seal was spent at
        some height in `(p_cre_h, tip_height]`, NOT that the spend reached
        `operator_min_depth = 6` confirmations; checking `(tip_height - p_cre_h) >= 6`
        admits 1-conf spends of any seal older than 6 blocks (1-block reorg bypass)!
    (B) `MigrationExportBundle.predecessor_seal_spend_hints` must accommodate up
        to `256` hints matching `migration-fence.predecessor_grant_seals` (`maxItems: 256`).
    """
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=6, enabled_modules={"core", "service-migration"}, require_jsonschema=True)

    # Probe A: 300-block-old seal with absent_from_utxo=True (zero proof of spend depth >= 6!)
    fx_abs = _build_migration_case(seal_mode="absent_old_cre")
    j_abs = sv.FencedJournal(_h32("j-abs"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "service-migration"})
    r_abs = v.verify_migration(
        fx_abs["mig_env"], fx_abs["export_bundle"], j_abs, fx_abs["chain"], fx_abs["manifests"],
        mode="activate", local_executor_pin=fx_abs["dest_pin"],
    )

    # Probe B: Valid 65-seal migration-fence paired with 65 spend hints (within 256 limit, exceeds 64!)
    fx_65 = _build_migration_case(seal_mode="confirmed_deep", extra_hints_count=65)
    sch_err_65 = sv.validate_against_schema(
        "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
        fx_65["export_bundle"],
        require_jsonschema=True,
    )

    assert r_abs.verdict == "REFUSE" and sch_err_65 is None, (
        f"H-S5-13 Badge I CONFIRMED: (A) verify_migration(mode='activate', operator_min_depth=6) "
        f"returned {r_abs.verdict!r} (refusal={r_abs.refusal_code!r}) for absent_from_utxo=True seal "
        f"with unverified spend depth (checked creation age tip_height - p_cre_h = 300 >= 6 instead of spend depth!); "
        f"(B) MigrationExportBundle schema rejected 65 spend hints matching valid 65-item migration-fence (maxItems=256 vs maxProperties=64): {sch_err_65!r}"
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
