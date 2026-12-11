#!/usr/bin/env python3
"""H-S4-11 Counterexample: SPEC-05 §5(3)/§7(2) & SPEC-01 §7 Step 8 refusal-code & depth omissions vs tools/ (Badge II, tier-2).

Demonstrates (Badge II — Rulebook-Only / Clean-Room Divergence):
  1. `test_regression_control()` proves unmodified `tools/seallink_verifier.py` enforces:
     - `WIRE_MEMBER` on `target_sha256 != artifact_target_id(...)` in BOTH standalone `verify_notary_act`
       (L11435) and standalone `verify_release` (L16028), while `verify_artifact_ticket` returns
       `TICKET_PROOF_INVALID` (L16130/16456);
     - `CHAIN_DEPTH_INSUFFICIENT` (`operator_min_depth`) on eternal `0x09` `verify_release` (L16040);
     - `WIRE_MEMBER` at Step 8 (`verify_wire_bytes` L2929) on duplicate `claim_id` in `artifact-notarization`.
  2. `test_demonstration_gap()` proves the normative rulebook (`SPEC-05 §5(3)`, `SPEC-05 §7(2)`, and
     `SPEC-01 §7 Step 8`) omits those exact refusal codes / depth requirements, causing clean-room
     Go/Rust verifiers to diverge on observable refusal codes and eternal release depth enforcement.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-11:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-11:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    ch = _make_chain(tip, now)
    k_own, k_rel, k_not = _kp("own"), _kp("rel"), _kp("not")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    reg = {"txid": _h32("reg"), "vout": 0}
    nh = sv.make_name_history("id/pub", reg, own_pol, {"link": {"notary": k_not["xonly"], "release": k_rel["xonly"]}}, first_height=92, update_height=95)
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch["names"]["id/pub"] = nh
    rel_pin = {"name": "id/pub", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_rel["xonly"]]}}
    not_pin = {"name": "id/pub", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_not["xonly"]]}}

    art_id = {"digest": _h32("bin"), "scheme": "sha256"}
    good_tid = sl.artifact_target_id(art_id)
    bad_tid = _h32("wrong-target-id")

    # 1. Valid eternal release (anchored at h=120 -> depth 1, and h=110 -> depth 11)
    rel_good = sl.sign_envelope({
        "artifact_identity": art_id, "genesis": GENESIS_MAIN, "issuer": rel_pin,
        "lifecycle": "eternal", "network": "main", "product_id": "org.example/pkg",
        "release_seq": 1, "released_at": now - 1000, "target_sha256": good_tid,
        "type": "seallink-release/1", "version_str": "1.0.0",
    }, [k_rel["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/ReleaseRecord", rel_good, "rel_good")

    # 2. Release with mismatched target_sha256 (still Draft 2020-12 schema-valid!)
    rel_bad_tid = sl.sign_envelope({
        **rel_good["payload"], "target_sha256": bad_tid,
    }, [k_rel["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/ReleaseRecord", rel_bad_tid, "rel_bad_tid")

    # 3. NotaryAct with mismatched target_sha256 (schema-valid!)
    na_bad_tid = sl.sign_envelope({
        "act_kind": "artifact-notarization", "attested_at": now - 1000,
        "details": {"artifact_identity": art_id, "claims": [{"claim_id": "org.example/c1", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": not_pin, "target_sha256": bad_tid, "tip_hash": _h32("blk:110"),
        "tip_height": 110, "type": "seallink-notary/1",
    }, [k_not["sk"]])
    _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", na_bad_tid, "na_bad_tid")

    # 4. NotaryAct with duplicate claim_id (schema-valid in Draft 2020-12!)
    na_dup_claim = sl.sign_envelope({
        "act_kind": "artifact-notarization", "attested_at": now - 1000,
        "details": {
            "artifact_identity": art_id,
            "claims": [
                {"claim_id": "org.example/c1", "verdict": "pass"},
                {"claim_id": "org.example/c1", "verdict": "fail"},
            ],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": not_pin, "target_sha256": good_tid, "tip_hash": _h32("blk:110"),
        "tip_height": 110, "type": "seallink-notary/1",
    }, [k_not["sk"]])
    _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", na_dup_claim, "na_dup_claim")

    tx_rel_d11 = _h32("tx-rel-d11")
    tx_rel_d1 = _h32("tx-rel-d1")
    op09 = sl.encode_opreturn(0x09, sl.content_addr(rel_good)).hex()
    for tid_k, h_c in [(tx_rel_d11, 110), (tx_rel_d1, 120)]:
        ch["txs"][tid_k] = {
            "block_hash": _h32(f"blk:{h_c}"), "block_time": ch["block_times"][str(h_c)], "confirmed_height": h_c,
            "inputs": [sv.make_segwit_input(_h32(f"f:{tid_k}"), 0)],
            "opreturns": [{"script_pubkey_hex": op09, "value_sat": 0, "vout": 0}],
            "outputs": {"0": {"script_pubkey_hex": op09, "value_sat": 0}},
        }

    return {
        "ch": ch,
        "na_bad_tid": na_bad_tid,
        "na_dup_claim": na_dup_claim,
        "rel_bad_tid": rel_bad_tid,
        "rel_good": rel_good,
        "tx_rel_d1": tx_rel_d1,
        "tx_rel_d11": tx_rel_d11,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, operator_min_depth=6, enforce_schemas=True, require_jsonschema=True)

    # 1. Valid eternal release at depth 11 ADMITs
    r_ok = ver.verify_release(fx["rel_good"], sv.ChainView(fx["ch"]), anchor_txid=fx["tx_rel_d11"])
    assert r_ok.verdict == "ADMIT", f"Valid eternal release control failed: {r_ok}"

    # 2. tools/ DOES defend all 3 checks (confirming Badge II, NOT Badge I):
    r_d1 = ver.verify_release(fx["rel_good"], sv.ChainView(fx["ch"]), anchor_txid=fx["tx_rel_d1"])
    assert r_d1.verdict == "REFUSE" and r_d1.refusal_code == "CHAIN_DEPTH_INSUFFICIENT", f"Depth check failed: {r_d1}"

    r_rb = ver.verify_release(fx["rel_bad_tid"], sv.ChainView(fx["ch"]), anchor_txid=fx["tx_rel_d11"])
    assert r_rb.verdict == "REFUSE" and r_rb.refusal_code == "WIRE_MEMBER", f"Release target_sha256 check failed: {r_rb}"

    r_nb = ver.verify_notary_act(fx["na_bad_tid"], None, sv.ChainView(fx["ch"]))
    assert r_nb.verdict == "REFUSE" and r_nb.refusal_code == "WIRE_MEMBER", f"Notary target_sha256 check failed: {r_nb}"

    ok_dup, dup_err = ver.verify_wire_bytes(sl.jcs_encode(fx["na_dup_claim"]))
    assert not ok_dup and dup_err == "WIRE_MEMBER", f"Step 8 dup claim_id check failed: {(ok_dup, dup_err)}"


def test_demonstration_gap() -> None:
    spec05 = (REPO_ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8")
    spec01 = (REPO_ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")

    # Extract SPEC-05 §7 (between "## 7." and "## 8."), §5(3), and SPEC-01 §7 Step 8
    m_s7 = re.search(r"## 7\..*?(?=## 8\.)", spec05, re.S)
    assert m_s7 is not None, "Could not locate SPEC-05 §7"
    sec7_text = m_s7.group(0)

    m_s5_3 = re.search(r"3\.\s+\*\*Notary identity pin & deterministic verification order:\*\*.*?(?=## 6\.)", spec05, re.S)
    assert m_s5_3 is not None, "Could not locate SPEC-05 §5(3)"
    sec5_3_text = m_s5_3.group(0)

    m_step8 = re.search(r"8\.\s+\*\*Closed Draft 2020-12 JSON Schema validation.*?(?=\n9a?\.)", spec01, re.S)
    assert m_step8 is not None, "Could not locate SPEC-01 §7 Step 8"
    step8_text = m_step8.group(0)

    # Check whether the rulebook actually states the exact normative rules enforced by tools/:
    sec7_has_wire_member = "WIRE_MEMBER" in sec7_text
    sec7_has_min_depth = ("operator_min_depth" in sec7_text) or ("CHAIN_DEPTH_INSUFFICIENT" in sec7_text)
    sec5_3_has_target_code = ("target_sha256" in sec5_3_text) and ("WIRE_MEMBER" in sec5_3_text)
    step8_has_claim_id = "claim_id" in step8_text

    assert sec7_has_wire_member and sec7_has_min_depth and sec5_3_has_target_code and step8_has_claim_id, (
        f"H-S4-11 BADGE-II GAP: Clean-room rulebook omits rules enforced by tools/seallink_verifier.py: "
        f"SPEC-05 §7(2) states WIRE_MEMBER for target_sha256 mismatch={sec7_has_wire_member}, "
        f"SPEC-05 §7(2) states operator_min_depth/CHAIN_DEPTH_INSUFFICIENT for eternal 0x09={sec7_has_min_depth}, "
        f"SPEC-05 §5(3) states target_sha256 WIRE_MEMBER={sec5_3_has_target_code}, "
        f"SPEC-01 §7 Step 8 lists artifact-notarization unique claim_id={step8_has_claim_id}!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)
