#!/usr/bin/env python3
"""H-S4-05 Counterexample: Revocable 0x0b pre-registration immunity & Step 6e NAME_ROLE_CHANGED masking (Badge I, tier-1).

Demonstrates TWO live Badge I exploits on unmodified tools/seallink_verifier.py:
  1. Permanent 0x0b-immune revocable forgery (h_anchor < reg_h):
     - Issuer registers id/notary via OP_NAME_FIRSTUPDATE at reg_h = 100 (link.notary = K_1).
     - A revocable seallink-notary/1 signed by K_1 is anchored via 0x04 at h_anchor = 99
       (1 block before SegWit OP_NAME_FIRSTUPDATE confirms — txid known pre-confirmation).
     - Issuer later discovers K_1 compromise and broadcasts the EARLIEST legal 0x0b per SPEC-02 §5.2
       (h_c = reg_h = 100; any h_c < 100 is rejected/ignored by _scan_confirmed_0x0b_breaks L4903).
     - Because verify_notary_act passes resolve_at_tip=True and cutoff_height=h_anchor=99 WITHOUT
       enforcing h_firstupdate <= h_anchor, 99 >= 100 is False -> verify_notary_act returns ADMIT FOREVER!
  2. Step 6e (NAME_ROLE_CHANGED) masks Step 6g (CRED_ISSUER_CLOSED) during standard emergency 0x0b + rotation:
     - Issuer responds to K_1 compromise with OP_NAME_UPDATE rotating link.notary K_1 -> K_2 AND
       embedding 0x0b(role="notary", policy=K_1, h_c=100).
     - On a revocable notary act anchored at h_anchor=102 signed by compromised K_1,
       verify_issuer_role_at_height (L5193) returns NAME_ROLE_CHANGED BEFORE checking 0x0b (L5218-5237),
       writing ZERO CRED_ISSUER_CLOSED closure to FencedJournal and causing verify_artifact_ticket (L16614)
       to degrade the hard compromise refusal to TICKET_PROOF_INVALID instead of CRED_ISSUER_CLOSED!
"""
from __future__ import annotations

import copy
import os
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
    return sl.sha256(f"h-s4-05:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-05:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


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
    k_own = _kp("notary-owner")
    k_n1 = _kp("notary-k1")
    k_n2 = _kp("notary-k2")
    k_seal = _kp("notary-seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("notary-reg"), "vout": 0}
    notary_pin_k1 = {
        "name": "id/notary",
        "owner_policy": own_pol,
        "registration": reg,
        "role_policy": {"m": 1, "pks": [k_n1["xonly"]]},
    }

    art_id = {"digest": _h32("artifact-bin"), "scheme": "sha256"}
    target_id = sl.artifact_target_id(art_id)

    seal_tx = _h32("notary-seal-tx")
    notary_seal = {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}

    def _mk_act(lifecycle: str, label: str) -> dict[str, Any]:
        p: dict[str, Any] = {
            "act_kind": "artifact-notarization",
            "attested_at": now - 5000,
            "details": {
                "artifact_identity": art_id,
                "claims": [{"claim_id": f"org.example/{label}", "verdict": "pass"}],
                "kind": "artifact-notarization",
            },
            "genesis": GENESIS_MAIN,
            "lifecycle": lifecycle,
            "network": "main",
            "notary": notary_pin_k1,
            "target_sha256": target_id,
            "tip_hash": _h32("blk:100"),
            "tip_height": 100,
            "type": "seallink-notary/1",
        }
        if lifecycle == "revocable":
            p["notary_seal"] = notary_seal
        env = sl.sign_envelope(p, [k_n1["sk"]])
        _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", env, f"notary_act_{label}")
        return env

    act_rev_pre = _mk_act("revocable", "rev-pre")
    act_rev_at = _mk_act("revocable", "rev-at")
    act_et_pre = _mk_act("eternal", "et-pre")

    # Build 0x0b break for K_1 at h_c = 100 (earliest legal h_c == reg_h!)
    u1_tx = _h32("notary-upd1-0x0b")
    break_doc = {
        "compromised_policy": {"m": 1, "pks": [k_n1["xonly"]]},
        "genesis": GENESIS_MAIN,
        "h_c": 100,
        "issuer": {"name": "id/notary", "registration": reg},
        "name_input": reg,
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    op_0x0b = sl.encode_opreturn(0x0B, sl.signing_digest(break_doc).hex(), h_c=100).hex()

    def _make_ch(rotate_to_k2: bool) -> dict[str, Any]:
        ch = _make_chain(tip, now)
        val_after = {"link": {"notary": k_n2["xonly"] if rotate_to_k2 else k_n1["xonly"]}}
        nh = sv.make_name_history(
            "id/notary", reg, own_pol, {"link": {"notary": k_n1["xonly"]}}, first_height=100, first_only=True
        )
        nh["updates"][0]["block_hash"] = _h32("blk:100")
        spk_o = sl.compile_script_policy(own_pol)[0]
        nh["updates"].append({
            "block_hash": _h32("blk:105"),
            "confirmed_height": 105,
            "op": "NAME_UPDATE",
            "opreturn_hex": op_0x0b,
            "output_script_hex": sl.encode_name_output(
                "NAME_UPDATE", spk_o, name=b"id/notary", value=sl.jcs_encode(val_after)
            ).hex(),
            "owner_policy": own_pol,
            "prev_input": {"sighash_bytes": [0x01], "txid": reg["txid"], "vout": 0, "witness_policy": own_pol},
            "txid": u1_tx,
            "vout": 0,
        })
        ch["names"]["id/notary"] = nh
        ch["txs"][seal_tx] = {
            "block_hash": _h32("blk:98"),
            "block_time": ch["block_times"]["98"],
            "confirmed_height": 98,
            "inputs": [sv.make_segwit_input(_h32("seal-fund"), 0)],
            "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 1000}},
        }
        for label, act_env, h_a in [
            ("tx_rev_pre", act_rev_pre, 99),
            ("tx_rev_at", act_rev_at, 102),
            ("tx_et_pre", act_et_pre, 99),
        ]:
            tid = _h32(label)
            op04 = sl.encode_opreturn(0x04, sl.content_addr(act_env)).hex()
            ch["txs"][tid] = {
                "block_hash": _h32(f"blk:{h_a}"),
                "block_time": ch["block_times"][str(h_a)],
                "confirmed_height": h_a,
                "inputs": [sv.make_segwit_input(_h32(f"f:{label}"), 0)],
                "opreturns": [{"script_pubkey_hex": op04, "value_sat": 0, "vout": 0}],
                "outputs": {"0": {"script_pubkey_hex": op04, "value_sat": 0}},
            }
        return ch

    ch_0x0b_only = _make_ch(rotate_to_k2=False)
    ch_0x0b_and_rotate = _make_ch(rotate_to_k2=True)

    policy = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["org.example/rev-at"],
        "trusted_notaries": [{"notary_pin": {"name": "id/notary", "registration": reg}}],
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy, "policy")
    ticket = {
        "artifact_identity": art_id,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{"anchor_txid": _h32("tx_rev_at"), "notary_act": act_rev_at}],
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", ticket, "ticket")

    return {
        "act_et_pre": act_et_pre,
        "act_rev_at": act_rev_at,
        "act_rev_pre": act_rev_pre,
        "ch_0x0b_and_rotate": ch_0x0b_and_rotate,
        "ch_0x0b_only": ch_0x0b_only,
        "policy": policy,
        "ticket": ticket,
        "tx_et_pre": _h32("tx_et_pre"),
        "tx_rev_at": _h32("tx_rev_at"),
        "tx_rev_pre": _h32("tx_rev_pre"),
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})

    # 1. Normal revocable act anchored at h_anchor=102 >= reg_h=100 IS killed by 0x0b(h_c=100) when K_1 not rotated!
    r_at = ver.verify_notary_act(fx["act_rev_at"], fx["tx_rev_at"], sv.ChainView(fx["ch_0x0b_only"]))
    assert r_at.verdict == "REFUSE" and r_at.refusal_code == "CRED_ISSUER_CLOSED", (
        f"Normal post-reg 0x0b control failed: {r_at}"
    )

    # 2. Eternal act anchored at h_anchor=99 < reg_h=100 IS refused NAME_HISTORY_UNAVAILABLE!
    r_et = ver.verify_notary_act(fx["act_et_pre"], fx["tx_et_pre"], sv.ChainView(fx["ch_0x0b_only"]))
    assert r_et.verdict == "REFUSE" and r_et.refusal_code == "NAME_HISTORY_UNAVAILABLE", (
        f"Eternal pre-reg control failed: {r_et}"
    )

    # 3. Ticket with 0x0b-only (no rotation) propagates hard CRED_ISSUER_CLOSED!
    r_tkt_ok = ver.verify_artifact_ticket(fx["ticket"], fx["policy"], sv.ChainView(fx["ch_0x0b_only"]))
    assert r_tkt_ok.verdict == "REFUSE" and r_tkt_ok.refusal_code == "CRED_ISSUER_CLOSED", (
        f"Ticket 0x0b-only control failed: {r_tkt_ok}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})

    # Gap A: Revocable act anchored at h_anchor=99 < reg_h=100 SURVIVES earliest legal 0x0b(h_c=100) FOREVER!
    r_pre = ver.verify_notary_act(fx["act_rev_pre"], fx["tx_rev_pre"], sv.ChainView(fx["ch_0x0b_only"]))

    # Gap B: Standard emergency 0x0b(h_c=100) + rotation K_1 -> K_2 masks CRED_ISSUER_CLOSED behind
    # NAME_ROLE_CHANGED (0 journal closures written!) and degrades Gatekeeper ticket to TICKET_PROOF_INVALID!
    j = sv.FencedJournal(_h32("j-rot"), chain_scope=("main", GENESIS_MAIN))
    r_rot = ver.verify_notary_act(fx["act_rev_at"], fx["tx_rev_at"], sv.ChainView(fx["ch_0x0b_and_rotate"]), journal=j)
    r_tkt_rot = ver.verify_artifact_ticket(
        fx["ticket"], fx["policy"], sv.ChainView(fx["ch_0x0b_and_rotate"]), journal=j
    )

    assert (
        r_pre.verdict == "REFUSE"
        and r_rot.refusal_code == "CRED_ISSUER_CLOSED"
        and r_tkt_rot.refusal_code == "CRED_ISSUER_CLOSED"
    ), (
        f"H-S4-05 GAP: (A) Pre-registration revocable notary act (h_anchor=99 < reg_h=100) survived earliest "
        f"legal 0x0b(h_c=100): got {r_pre.verdict}({r_pre.refusal_code}); AND (B) Emergency 0x0b + K_1->K_2 "
        f"rotation masked CRED_ISSUER_CLOSED behind {r_rot.refusal_code} (journal closures={len(j.closures)}) "
        f"and degraded Gatekeeper ticket to {r_tkt_rot.refusal_code}!"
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
