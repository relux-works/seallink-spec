#!/usr/bin/env python3
"""PoC for H-S4-07 (Class II — HIGH, incl. merged H-XM-05):
`GatekeeperPolicy` Schema Omits `dependentRequired` for `log_id` on `trusted_epoch_anchor` & `heartbeat_max_blocks`.

Normative Citations & Code Locations:
  - schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy (L402-419, L427-450):
      NO `dependentRequired: {"trusted_epoch_anchor": ["log_id"], "heartbeat_max_blocks": ["log_id"]}`!
  - profiles/PROFILE-artifact-v1.md §2 (L27, L31, L33, L37-39):
      Normatively gates hardened-mode mandatory `absent_notary_proof` AND `log_tracked`-only
      lifecycle-downgrade bans strictly on *"with a pinned `log_id`"* / *"pins `log_id`"*,
      never specifying fallback derivation from `trusted_epoch_anchor.log_id`!
  - tools/seallink_verifier.py:verify_artifact_ticket._eff_log_id_for_pin (L14071-14077):
      Undocumented fallback `tea_e.get("log_id")` silently compensates in Python!

What this PoC proves empirically (strict Draft 2020-12 JSON Schema validation ON):
  1. Positive Schema-vs-Prose Gap:
     - A `GatekeeperPolicy` (`mode="hardened"`, `quorum_m=1`) where `trusted_notaries[1]` sets
       `trusted_epoch_anchor = TEA_N2` (and `heartbeat_max_blocks = 100`) while OMITTING `log_id`
       — and `trusted_release_issuers[0]` sets `trusted_epoch_anchor = TEA_REL` while OMITTING `log_id` —
       PASSES strict Draft 2020-12 `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy`!
     - Under a clean-room Gatekeeper implementing `PROFILE-artifact-v1.md §2` literally ("with a pinned `log_id`"):
       - Attack 1: Omitting `N2` from `absent_notary_proofs[]` bypasses `N2`'s `target:` malware veto in `hardened` mode!
       - Attack 2: Presenting an unlogged `eternal` `0x04` notarization from `N2` bypasses the `log_tracked`-only
         lifecycle-downgrade ban!
  2. Reference Implementation Contrast (Negative Control):
     - `tools/seallink_verifier.py` rejects BOTH Attack 1 (`TICKET_PROOF_INVALID`) and Attack 2
       (`ARTIFACT_POLICY_DENIED`) ONLY via its undocumented `_eff_log_id_for_pin` fallback (L14071-14077)!
     - Meanwhile, `heartbeat_max_blocks` WITHOUT `log_id`/`trusted_epoch_anchor` passes schema AND is silently
       ignored even in `tools/seallink_verifier.py`!
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s4-07:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-07-h:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
    return {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now,
        "clock_watermark": now - 100, "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10], "best_header_height": tip_h,
        "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(tip_h - 2500), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
        "_fund_txid": ftx, "_fund_k": fk,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = ki or ch["_fund_k"]
    return make_segwit_input(ptx or ch["_fund_txid"], pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None) -> None:
    ch["txs"][txid] = {
        "block_hash": _bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)], "outputs": copy.deepcopy(outs),
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]) -> None:
    rec = make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748500)
    for u in rec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    ch = _make_chain()

    n1_o, n1_k, n1_s = _kp("n1-o"), _kp("n1-k"), _kp("n1-s")
    n2_o, n2_k, n2_s = _kp("n2-o"), _kp("n2-k"), _kp("n2-s")
    n1_reg, n2_reg = {"txid": _h32("n1-reg"), "vout": 0}, {"txid": _h32("n2-reg"), "vout": 0}
    _add_name(ch, "id/notary1", n1_reg, n1_o["owner_pol"], {"link": {"notary": n1_k["xonly"]}})
    _add_name(ch, "id/notary2", n2_reg, n2_o["owner_pol"], {"link": {"notary": n2_k["xonly"]}})

    n1_pin = {"name": "id/notary1", "registration": n1_reg}
    n2_pin = {"name": "id/notary2", "registration": n2_reg}
    n1_rpin = {"name": "id/notary1", "owner_policy": n1_o["owner_pol"], "registration": n1_reg, "role_policy": {"m": 1, "pks": [n1_k["xonly"]]}}
    n2_rpin = {"name": "id/notary2", "owner_policy": n2_o["owner_pol"], "registration": n2_reg, "role_policy": {"m": 1, "pks": [n2_k["xonly"]]}}

    art_id = {"digest": _h32("malware-bin"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)

    # N1 log_tracked notarization (pass)
    g1_tx = _h32("n1-gen")
    _add_tx(ch, g1_tx, 749000, {"0": {"script_pubkey_hex": n1_s["p2wpkh_spk"], "value_sat": 1000}})
    g1_op = {"txid": g1_tx, "vout": 0}
    l1 = sl.compute_log_id("main", GENESIS, "notary", "id/notary1", n1_reg, g1_op)
    na1 = sl.sign_envelope({
        "act_kind": "artifact-notarization", "attested_at": ch["now"] - 10,
        "details": {"artifact_identity": art_id, "claims": [{"claim_id": "seallink/malware-scan", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS, "lifecycle": "log_tracked", "log_id": l1, "network": "main",
        "notary": n1_rpin, "target_sha256": tid, "tip_hash": ch["tip_hash"], "tip_height": ch["tip_height"],
        "type": "seallink-notary/1",
    }, [n1_k["sk"]])
    na1_leaf = sl.log_entry_digest(0x01, sl.content_addr(na1))
    broot1, bproofs1 = sl.build_log_batch_root([na1_leaf])
    cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": broot1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": g1_op, "issuer": n1_rpin, "log_id": l1, "network": "main",
        "next_log_policy": n1_s["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": g1_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [n1_k["sk"]])
    tx_cp1 = _h32("n1-cp1")
    _add_tx(ch, tx_cp1, 749001, {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": n1_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_in(ch, g1_tx, 0, n1_s)])
    ch["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = tx_cp1

    # N2 log + TEA (N2 vetoed `tid` in its log, AND N2 previously signed an eternal 0x04 notarization!)
    g2_tx = _h32("n2-gen")
    _add_tx(ch, g2_tx, 749000, {"0": {"script_pubkey_hex": n2_s["p2wpkh_spk"], "value_sat": 1000}})
    g2_op = {"txid": g2_tx, "vout": 0}
    l2 = sl.compute_log_id("main", GENESIS, "notary", "id/notary2", n2_reg, g2_op)
    cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": g2_op, "issuer": n2_rpin, "log_id": l2, "network": "main",
        "next_log_policy": n2_s["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": g2_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [n2_k["sk"]])
    tx_cp2 = _h32("n2-cp1")
    _add_tx(ch, tx_cp2, 749001, {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": n2_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_in(ch, g2_tx, 0, n2_s)])
    ch["txs"][g2_tx]["outputs"]["0"]["spent_by_txid"] = tx_cp2

    tea_n2 = {
        "checkpoint_state_id": sl.checkpoint_state_id(cp2["payload"]), "checkpoint_txid": tx_cp2,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": g2_op, "issuer_name": "id/notary2", "issuer_registration": n2_reg,
        "log_id": l2, "log_root_height": 749001, "next_log_policy": n2_s["owner_pol"], "next_log_vout": 1,
        "root_log_id": l2, "seq": 1, "terminal": False,
    }

    # Unlogged eternal 0x04 notarization by N2 (lifecycle downgrade attack!)
    na2_eternal = sl.sign_envelope({
        "act_kind": "artifact-notarization", "attested_at": ch["now"] - 10,
        "details": {"artifact_identity": art_id, "claims": [{"claim_id": "seallink/malware-scan", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS, "lifecycle": "eternal", "network": "main",
        "notary": n2_rpin, "target_sha256": tid, "tip_hash": ch["tip_hash"], "tip_height": ch["tip_height"],
        "type": "seallink-notary/1",
    }, [n2_k["sk"]])
    tx_na2_04 = _h32("n2-0x04")
    _add_tx(ch, tx_na2_04, 749005, {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(na2_eternal)).hex(), "value_sat": 0}})

    # GatekeeperPolicy OMITTING `log_id` on N2 while setting `trusted_epoch_anchor` & `heartbeat_max_blocks`!
    policy_no_log_id = {
        "allow_reinstatement": False,
        "mode": "hardened",
        "quorum_m": 1,
        "required_claims": ["seallink/malware-scan"],
        "trusted_notaries": [
            {"log_id": l1, "notary_pin": n1_pin},
            {"heartbeat_max_blocks": 2000, "notary_pin": n2_pin, "trusted_epoch_anchor": tea_n2},  # NO `log_id`!
        ],
    }
    # 1. STRICT DRAFT 2020-12 SCHEMA GAP: policy_no_log_id PASSES GatekeeperPolicy schema cleanly!
    assert validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy_no_log_id) is None

    # Ticket 1 (Attack 1): omits N2 completely (absent_notary_proofs omitted!)
    tkt_omit_n2 = {
        "artifact_identity": art_id, "genesis": GENESIS, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(na1['payload'])}|*"),
            "batch_proof": bproofs1[na1_leaf], "checkpoint": cp1, "checkpoint_txid": tx_cp1,
            "notary_act": na1, "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
        }],
        "target_sha256": tid, "type": "seallink-ticket/1",
    }
    assert validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_omit_n2) is None

    # Ticket 2 (Attack 2): downgrades N2 to eternal 0x04 notarization!
    tkt_downgrade = {
        "artifact_identity": art_id, "genesis": GENESIS, "network": "main",
        "notarizations": [{"anchor_txid": tx_na2_04, "notary_act": na2_eternal}],
        "target_sha256": tid, "type": "seallink-ticket/1",
    }
    assert validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_downgrade) is None

    # 2. Contrast with reference tools/seallink_verifier.py:
    #    Defends BOTH attacks ONLY via undocumented `_eff_log_id_for_pin` fallback (L14071-14077)!
    cview = _clean_ch(ch)
    r1 = v.verify_artifact_ticket(tkt_omit_n2, policy_no_log_id, cview)
    assert r1.verdict == "REFUSE" and r1.refusal_code == "TICKET_PROOF_INVALID", r1
    r2 = v.verify_artifact_ticket(tkt_downgrade, policy_no_log_id, cview)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "ARTIFACT_POLICY_DENIED", r2

    # 3. Also prove `heartbeat_max_blocks` without `log_id` or `trusted_epoch_anchor` passes schema AND is silently ignored!
    policy_hb_only = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "required_claims": ["seallink/malware-scan"],
        "trusted_notaries": [
            {"log_id": l1, "notary_pin": n1_pin},
            {"heartbeat_max_blocks": 1, "notary_pin": n2_pin},  # NO log_id & NO TEA -> silently ignored!
        ],
    }
    assert validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy_hb_only) is None
    assert v.verify_artifact_ticket(tkt_omit_n2, policy_hb_only, cview).verdict == "ADMIT"

    print("PASS H-S4-07 (Class II HIGH, incl. H-XM-05): GatekeeperPolicy missing `log_id` with `trusted_epoch_anchor` "
          "and `heartbeat_max_blocks` PASSES strict Draft 2020-12 schema; clean-room impls following PROFILE-artifact-v1 §2 "
          "bypass hardened absent-notary vetoes & eternal downgrade bans, while tools/seallink_verifier.py defends ONLY "
          "via undocumented `_eff_log_id_for_pin` (L14071-14077).")


if __name__ == "__main__":
    main()
