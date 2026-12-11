#!/usr/bin/env python3
"""H-S4-13 Counterexample: SPEC-05 pre-auth journal write contradiction vs ReadOnlyJournalOverlay & unpinned trusted_notary log_tracked omission (Badge II, tier-2).

Demonstrates (Badge II — Rulebook-Only / Clean-Room Divergence):
  1. `test_regression_control()` proves unmodified `tools/seallink_verifier.py` DOES defend BOTH invariants:
     - On a forged `log_tracked` credential (wrong signer key!) presented with a validly confirmed
       `0x14` `head_checkpoint` whose `(issuer, role, log_id)` match, `_verify_log_tracked_item`
       (L15458-15501) uses `ReadOnlyJournalOverlay`, refusing `WIRE_SIGNATURE` with ZERO
       `FencedJournal` `log-head` writes (`journal.pos == 0`, `journal.log_heads == {}`).
     - On a valid `log_tracked` notarization matching a `GatekeeperPolicy.trusted_notaries[]` entry
       that omits `log_id` and `trusted_epoch_anchor`, `verify_artifact_ticket` (L16474-16476)
       refuses `ARTIFACT_POLICY_DENIED` (whereas pinning `log_id` ADMITs).
  2. `test_demonstration_gap()` proves the normative prose in `SPEC-05 §4.2 Step 4 / §5(3.2) / §7(2)`
     still instructs calling `verify_log_checkpoint(..., journal=journal)` BEFORE `batch_proof` and
     item signature checks without mentioning `ReadOnlyJournalOverlay` (contradicting `SPEC-06 §6(1)`),
     AND `PROFILE-artifact-v1.md §2(4)` L33 omits forbidding `log_tracked` notarizations for unpinned
     `trusted_notaries[]` entries (unlike `§2(3)` L31 which explicitly forbids it for `trusted_release_issuers[]`).
"""
from __future__ import annotations

import copy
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
    return sl.sha256(f"h-s4-13:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-13:{label}")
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
    ch = _make_chain(tip, now)
    k_own, k_role, k_wrong, k_seal, k_subj = _kp("own"), _kp("role"), _kp("wrong"), _kp("seal"), _kp("subj")
    own_pol, seal_pol = {"kind": "key", "pk": k_own["comp"]}, {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("reg"), "vout": 0}
    nh = sv.make_name_history("id/not", reg, own_pol, {"link": {"notary": k_role["xonly"]}}, first_height=92, update_height=95)
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch["names"]["id/not"] = nh
    n_pin = {"name": "id/not", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_role["xonly"]]}}

    gen_tx = _h32("gen")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_1 = _h32("cp1")
    ch["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"), "block_time": ch["block_times"]["99"], "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_1, "value_sat": 1000}},
    }
    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "notary", "id/not", reg, gen_op)

    art_id = {"digest": _h32("art"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)
    na_p = {
        "act_kind": "artifact-notarization", "attested_at": now - 5000,
        "details": {"artifact_identity": art_id, "claims": [{"claim_id": "org.example/c", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": lid_0, "network": "main",
        "notary": n_pin, "target_sha256": tid, "tip_hash": _h32("blk:100"), "tip_height": 100,
        "type": "seallink-notary/1",
    }
    na_good = sl.sign_envelope(na_p, [k_role["sk"]])
    na_forged = sl.sign_envelope(na_p, [k_wrong["sk"]])
    _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", na_good, "na_good")
    _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", na_forged, "na_forged")

    d_good = sl.log_entry_digest(0x01, sl.content_addr(na_good))
    d_forged = sl.log_entry_digest(0x01, sl.content_addr(na_forged))
    b_root, b_pfs = sl.build_log_batch_root([d_good, d_forged])
    cp1_p = {
        "batch_count": 2, "batch_root": b_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "issuer": n_pin, "log_id": lid_0, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1 = sl.sign_envelope(cp1_p, [k_role["sk"]])
    op14 = sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex()
    ch["txs"][tx_1] = {
        "block_hash": _h32("blk:100"), "block_time": ch["block_times"]["100"], "confirmed_height": 100,
        "inputs": [sv.make_segwit_input(gen_tx, 1, witness_extra=[k_seal["comp"]])],
        "opreturns": [{"script_pubkey_hex": op14, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op14, "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 1000}},
    }

    act_id = sl.object_id(na_p)
    log_ctx_forged = {
        "batch_proof": b_pfs[d_forged], "checkpoint": cp1, "checkpoint_txid": tx_1,
        "smt_proof": sl.smt_prove({}, f"act:{act_id}|*"),
    }
    _must_schema("schemas/runner-contract.schema.json#/$defs/LogCtx", log_ctx_forged, "log_ctx_forged")

    ticket = {
        "artifact_identity": art_id, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{act_id}|*"),
            "batch_proof": b_pfs[d_good], "checkpoint": cp1, "checkpoint_txid": tx_1,
            "notary_act": na_good, "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
        }],
        "target_sha256": tid, "type": "seallink-ticket/1",
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", ticket, "ticket")

    pol_pinned = {
        "allow_reinstatement": False, "mode": "standard", "quorum_m": 1,
        "required_claims": ["org.example/c"],
        "trusted_notaries": [{"log_id": lid_0, "notary_pin": {"name": "id/not", "registration": reg}}],
    }
    pol_unpinned = {
        "allow_reinstatement": False, "mode": "standard", "quorum_m": 1,
        "required_claims": ["org.example/c"],
        "trusted_notaries": [{"notary_pin": {"name": "id/not", "registration": reg}}],
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol_pinned, "pol_pinned")
    _must_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol_unpinned, "pol_unpinned")

    return {
        "ch": ch,
        "log_ctx_forged": log_ctx_forged,
        "na_forged": na_forged,
        "pol_pinned": pol_pinned,
        "pol_unpinned": pol_unpinned,
        "ticket": ticket,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})

    # 1. tools/ defends forged log_tracked item with ReadOnlyJournalOverlay: 0 journal writes!
    j = sv.FencedJournal(_h32("j-ov"), chain_scope=("main", GENESIS_MAIN))
    r_f = ver.verify_notary_act(fx["na_forged"], None, sv.ChainView(fx["ch"]), log_ctx=fx["log_ctx_forged"], journal=j)
    assert r_f.verdict == "REFUSE" and r_f.refusal_code == "WIRE_SIGNATURE", f"Forged notary act control failed: {r_f}"
    assert j.pos == 0 and not j.log_heads, f"Expected 0 journal writes on forged log_tracked item, got pos={j.pos}"

    # 2. tools/ admits log_tracked notarization when log_id is pinned, and refuses ARTIFACT_POLICY_DENIED when omitted!
    r_pin = ver.verify_artifact_ticket(fx["ticket"], fx["pol_pinned"], sv.ChainView(fx["ch"]))
    assert r_pin.verdict == "ADMIT", f"Pinned notary ticket control failed: {r_pin}"
    r_unpin = ver.verify_artifact_ticket(fx["ticket"], fx["pol_unpinned"], sv.ChainView(fx["ch"]))
    assert r_unpin.verdict == "REFUSE" and r_unpin.refusal_code == "ARTIFACT_POLICY_DENIED", (
        f"Unpinned notary log_tracked defense control failed: {r_unpin}"
    )


def test_demonstration_gap() -> None:
    spec05 = (REPO_ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8")
    prof_art = (REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text(encoding="utf-8")

    # (1) SPEC-05 §4.2 Step 4, §5(3.2), §7(2) all instruct verify_log_checkpoint(..., journal=journal) pre-auth
    # without mentioning ReadOnlyJournalOverlay (contradicting SPEC-06 §6(1) & tools/ L15458)!
    s05_has_prewrite_direct = "verify_log_checkpoint(..., journal=journal)" in spec05
    s05_mentions_overlay = "ReadOnlyJournalOverlay" in spec05

    # (2) PROFILE-artifact-v1 §2(4) (between "4. **Present notarizations" and "5. **Normative Gatekeeper")
    # omits the unpinned-notary ban ("without a pinned `log_id`" / "authorize `eternal`/`revocable`")!
    m_p4 = re.search(r"4\.\s+\*\*Present notarizations.*?(?=5\.\s+\*\*Normative Gatekeeper)", prof_art, re.S)
    assert m_p4 is not None, "Could not locate PROFILE-artifact-v1 §2(4)"
    p4_text = m_p4.group(0)
    p4_bans_unpinned_log_tracked = ("without a pinned" in p4_text) or ("omits `log_id`" in p4_text)

    assert (not s05_has_prewrite_direct or s05_mentions_overlay) and p4_bans_unpinned_log_tracked, (
        f"H-S4-13 BADGE-II GAP: (1) SPEC-05 instructs direct `verify_log_checkpoint(..., journal=journal)` "
        f"pre-auth ({s05_has_prewrite_direct}) while NEVER mentioning ReadOnlyJournalOverlay ({s05_mentions_overlay}), "
        f"contradicting SPEC-06 §6(1) & tools/ L15458; AND (2) PROFILE-artifact-v1 §2(4) omits forbidding "
        f"`log_tracked` notarizations when `trusted_notaries[]` omits `log_id` ({p4_bans_unpinned_log_tracked}), "
        f"contradicting tools/ L16474 (ARTIFACT_POLICY_DENIED)!"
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
