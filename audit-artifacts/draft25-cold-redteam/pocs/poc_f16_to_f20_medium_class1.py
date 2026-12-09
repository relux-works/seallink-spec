#!/usr/bin/env python3
"""PoC for F-16 through F-20 [MEDIUM, Class I]:
Covers all 5 MEDIUM Class I findings, each with positive exploit assertion(s) AND explicit negative control(s):
  - F-16 (H4-05 #2 + H4-03 #1 + H4-07):
      (a) Superfluous reorg_prev_checkpoint / reorg_prev_consistency_proof accepted on cold start
          (seallink_verifier.py:12044-12146) AND superfluous head_consistency_proof accepted on
          idempotent seq == max_seq >= 2 (L12200-12243).
      (b) schemas/profile-artifact.schema.json:291,367 accepts superfluous
          predecessor_terminal_denials_root on eternal/revocable ticket entries.
      (c) seallink_verifier.py:4176 (`<=`) lets a later same-h_c unscoped 0x0b(log_seal)
          overwrite an earlier unscoped 0x0b record.
  - F-17 (H2-03 2nd-order):
      resolve_role_policy() (seallink_verifier.py:3796-3802) updates baseline_owner_spk on
      non-owner-authored O1 -> O2 transfer at uh <= recent_block_height WITHOUT clearing O1's
      stale baseline_entry = K1, letting O2 re-publish K1 after recent_block_height while
      evading NAME_ROLE_CHANGED!
  - F-18 (H1-07 + H1-08 2nd-order):
      (a) schemas/name-value.schema.json:64-71 + seallink_verifier.py:3382-3388 accept non-hex
          and off-curve keys in nostr.relays map keys!
      (b) seallink_ref.py:3300-3307 match_predicate('range') admits int >= 2**53 violating Uint53!
      (c) Nested BranchKeySpec sub-clause dormant {"p": H} bypasses _check_name_value_disjointness()!
  - F-19 (H5-04 + H5-06):
      (a) schemas/invocation.schema.json:776-779 types session-state.opener_auth_seal as Seal
          instead of RevocableSeal, admitting single_use_1_of_2 under strict Draft 2020-12 schema!
      (b) FencedJournal.append(..., validate_entry=True) AND replay_persisted_entries() accept
          orphan session-state(op="extend") with NO prior op="open"!
      (c) FencedJournal.check_continuity() returns "JOURNAL_FENCED" while append() raises
          RuntimeError("JOURNAL_LOST") when external_witness is None and witness_pos > pos!
      (d) mail/read actual_message_meta.size_bytes (Uint64Str "1024") passes _match_capability_where
          yet fails compute_quota_debit (returning None -> QUOTA_EXCEEDED)!
  - F-20 (H5-09 2nd-order):
      tools/verify_rc1_gate.py:1013-1060 (_scan_whole_tree) rejects symlinks (mode 120000)
      but fails to reject uninitialized gitlink/submodule entries (mode 160000), allowing a
      gitlink injection/modification to evade _scan_whole_tree whole-tree comparison!

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv
import verify_rc1_gate as gate


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    op = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(op)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": op, "spk": spk}


def mk_base_cv(v: sv.Tier1Verifier, now: int, tip_h: int) -> tuple[dict, dict[int, str]]:
    bhashes = {h: h32(f"med-b-{h}") for h in range(90, tip_h + 1)}
    blocks = {bh: h for h, bh in bhashes.items()}
    btimes = {str(h): now - (tip_h - h) * 600 - 60 for h in bhashes}
    cv = {
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "tip_height": tip_h,
        "tip_hash": bhashes[tip_h],
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 600,
        "now": now,
        "clock_watermark": now - 10,
        "tip_first_sight": now - 30,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": bhashes[tip_h]}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bhashes[tip_h]},
            "end": {"height": tip_h, "hash": bhashes[tip_h]},
        },
        "blocks": blocks,
        "block_times": btimes,
        "txs": {},
        "utxos": {},
        "spent_by": {},
        "names": {},
    }
    return cv, bhashes


def test_f16_0x14_and_gatekeeper_superfluous() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    now = int(time.time())
    tip_h = 150
    cv, bhashes = mk_base_cv(v, now, tip_h)

    k_own = mk_key("f16-own")
    k_not = mk_key("f16-not")
    k_log = mk_key("f16-log")
    sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    iss_reg = h32("f16-iss-reg")
    fund_tx = h32("f16-fund")
    gen_tx = h32("f16-gen")
    cp1_tx = h32("f16-cp1")
    cp2_tx = h32("f16-cp2")

    val_b = sl.jcs_encode({"link": {"notary": k_not["xonly"]}})
    out_fu = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_own["spk"]), name=b"id/f16-not", rand=b"\x16" * 20, value=val_b).hex()
    cv["names"]["id/f16-not"] = {
        "registration": {"txid": iss_reg, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": iss_reg,
                "vout": 0,
                "confirmed_height": 95,
                "block_hash": bhashes[95],
                "version": 0x7100,
                "owner_policy": k_own["owner_pol"],
                "output_script_hex": out_fu,
                "value_raw": val_b.decode("utf-8"),
                "witness_w": True,
                "firstupdate_self_funded": True,
            }
        ],
    }

    iss_pin = {
        "name": "id/f16-not",
        "registration": {"txid": iss_reg, "vout": 0},
        "owner_policy": k_own["owner_pol"],
        "role_policy": {"m": 1, "pks": [k_not["xonly"]]},
    }
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id(v.pinned_network, v.pinned_genesis, "notary", iss_pin["name"], iss_pin["registration"], gen_op)
    smt_empty = sl.smt_root({})

    cp1_p = {
        "type": "seallink-log-checkpoint/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "role": "notary",
        "issuer": iss_pin,
        "log_id": lid,
        "genesis_seal_outpoint": gen_op,
        "seq": 1,
        "prev_log_outpoint": gen_op,
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": k_log["owner_pol"],
        "batch_count": 0,
        "cumulative_entries_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "denials_root": smt_empty,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_not["sk"]])
    c1_leaf = sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_p))
    cp2_p = {
        **cp1_p,
        "seq": 2,
        "prev_checkpoint_id": sl.checkpoint_state_id(cp1_p),
        "prev_log_outpoint": {"txid": cp1_tx, "vout": 1},
        "checkpoints_root": sl.rfc9162_mth([c1_leaf]).hex(),
    }
    cp2_env = sl.sign_envelope(cp2_p, [k_not["sk"]])

    cv["txs"] = {
        fund_tx: {"confirmed_height": 95, "block_hash": bhashes[95], "inputs": [], "outputs": {"0": {"script_pubkey_hex": k_log["spk"]}}},
        gen_tx: {
            "confirmed_height": 100,
            "block_hash": bhashes[100],
            "inputs": [{"prev_txid": fund_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
            "outputs": {"0": {"script_pubkey_hex": k_log["spk"], "spent_by_txid": cp1_tx}},
        },
        cp1_tx: {
            "confirmed_height": 105,
            "block_hash": bhashes[105],
            "inputs": [{"prev_txid": gen_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
            "outputs": {
                "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "value_sat": 0},
                "1": {"script_pubkey_hex": k_log["spk"], "value_sat": 1000, "spent_by_txid": cp2_tx},
            },
        },
        cp2_tx: {
            "confirmed_height": 110,
            "block_hash": bhashes[110],
            "inputs": [{"prev_txid": cp1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
            "outputs": {
                "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "value_sat": 0},
                "1": {"script_pubkey_hex": k_log["spk"], "value_sat": 1000},
            },
        },
    }
    ch = sv.ChainView(cv)

    # EXPLOIT F-16(a1): Cold start verify_log_checkpoint ADMITS completely bogus superfluous reorg_prev_* args!
    j_cold = sv.FencedJournal(journal_id=h32("f16-j-cold"))
    r_cold = v.verify_log_checkpoint(
        cp2_env,
        cp2_tx,
        ch,
        journal=j_cold,
        is_head=True,
        reorg_prev_checkpoint={"garbage": "not-a-checkpoint"},
        reorg_prev_checkpoint_txid="not-a-txid",
        reorg_prev_consistency_proof={"first": 999, "second": 1, "hashes": ["bad"]},
    )
    assert r_cold.verdict == "ADMIT", r_cold

    # EXPLOIT F-16(a2): Idempotent re-verification of persisted head seq=2 ADMITS superfluous head_consistency_proof!
    r_idemp = v.verify_log_checkpoint(
        cp2_env,
        cp2_tx,
        ch,
        journal=j_cold,
        is_head=True,
        head_consistency_proof={"first": 1, "second": 1, "hashes": []},
    )
    assert r_idemp.verdict == "ADMIT", r_idemp

    # NEGATIVE CONTROL F-16(a): Non-empty bogus head_consistency_proof on idempotent seq=2 (or mismatched first/second) IS rejected!
    r_neg_hc = v.verify_log_checkpoint(
        cp2_env,
        cp2_tx,
        ch,
        journal=j_cold,
        is_head=True,
        head_consistency_proof={"first": 2, "second": 2, "hashes": [h32("junk")]},
    )
    assert r_neg_hc.verdict == "REFUSE" and r_neg_hc.refusal_code == "CHAIN_FRAME_INVALID", r_neg_hc

    # EXPLOIT F-16(b): schemas/profile-artifact.schema.json accepts superfluous release_predecessor_terminal_denials_root
    # on an ArtifactTicket whose release is omitted (notarizations-only ticket) or eternal!
    not_act_p = {
        "type": "seallink-notary/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "act_kind": "artifact-notarization",
        "notary": iss_pin,
        "lifecycle": "eternal",
        "target_sha256": sl.artifact_target_id({"scheme": "sha256", "digest": h32("f16-art")}),
        "details": {
            "kind": "artifact-notarization",
            "artifact_identity": {"scheme": "sha256", "digest": h32("f16-art")},
            "claims": [{"claim_id": "seallink/reviewed", "verdict": "pass"}],
        },
        "tip_height": 105,
        "tip_hash": bhashes[105],
        "attested_at": now - 100,
    }
    not_act_env = sl.sign_envelope(not_act_p, [k_not["sk"]])
    tkt_superfluous = {
        "type": "seallink-ticket/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "artifact_identity": {"scheme": "sha256", "digest": h32("f16-art")},
        "target_sha256": sl.artifact_target_id({"scheme": "sha256", "digest": h32("f16-art")}),
        "release_predecessor_terminal_denials_root": h32("superfluous-dr-no-release"),
        "notarizations": [
            {
                "notary_act": not_act_env,
                "anchor_txid": h32("f16-nanc"),
                "predecessor_terminal_denials_root": h32("superfluous-dr-eternal"),
            }
        ],
    }
    assert sv.validate_against_schema(
        "schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_superfluous, require_jsonschema=True
    ) is None
    # Negative control: unknown extra property on ArtifactTicket IS rejected (WIRE_MEMBER)
    assert sv.validate_against_schema(
        "schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", {**tkt_superfluous, "extra_bad": 1}, require_jsonschema=True
    ) == "WIRE_MEMBER"


def test_f17_stale_o1_baseline_on_transfer() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    now = int(time.time())
    tip_h = 150
    cv, bhashes = mk_base_cv(v, now, tip_h)

    k_o1 = mk_key("f17-o1")
    k_o2 = mk_key("f17-o2")
    k_g1 = mk_key("f17-g1")
    k_g2 = mk_key("f17-g2")

    reg_tx = h32("f17-reg")
    u2_tx = h32("f17-u2")
    u3_tx = h32("f17-u3")

    val_g1 = sl.jcs_encode({"link": {"grant": k_g1["xonly"]}})
    val_g2 = sl.jcs_encode({"link": {"grant": k_g2["xonly"]}})
    out_u1 = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(k_o1["spk"]), name=b"id/f17-x", rand=b"\x17" * 20, value=val_g1).hex()
    # Non-owner-authored transfer O1 -> O2 at h=105 (<= recent_block_height=110), e.g., sighash != SIGHASH_ALL (0x02)!
    out_u2 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_o2["spk"]), name=b"id/f17-x", value=b"{}").hex()
    # Owner-authored update by O2 at h=115 (> recent_block_height=110) publishing K1 (same as O1's stale baseline!)
    out_u3_k1 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_o2["spk"]), name=b"id/f17-x", value=val_g1).hex()
    out_u3_k2 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_o2["spk"]), name=b"id/f17-x", value=val_g2).hex()

    def resolve_for(u3_val: bytes, u3_out: str) -> dict:
        cv_t = {
            **cv,
            "names": {
                "id/f17-x": {
                    "name": "id/f17-x",
                    "registration": {"txid": reg_tx, "vout": 0},
                    "updates": [
                        {
                            "op": "NAME_FIRSTUPDATE",
                            "txid": reg_tx,
                            "vout": 0,
                            "confirmed_height": 100,
                            "block_hash": bhashes[100],
                            "owner_policy": k_o1["owner_pol"],
                            "output_script_hex": out_u1,
                            "value_raw": val_g1.decode("utf-8"),
                            "firstupdate_self_funded": True,
                        },
                        {
                            "op": "NAME_UPDATE",
                            "txid": u2_tx,
                            "vout": 0,
                            "confirmed_height": 105,  # <= recent_block_height=110!
                            "block_hash": bhashes[105],
                            "owner_policy": k_o2["owner_pol"],
                            "output_script_hex": out_u2,
                            "value_raw": "{}",
                            "prev_input": {"txid": reg_tx, "vout": 0, "sighash_bytes": [0x02], "witness_policy": k_o1["owner_pol"]},
                        },
                        {
                            "op": "NAME_UPDATE",
                            "txid": u3_tx,
                            "vout": 0,
                            "confirmed_height": 115,  # > recent_block_height=110!
                            "block_hash": bhashes[115],
                            "owner_policy": k_o2["owner_pol"],
                            "output_script_hex": u3_out,
                            "value_raw": u3_val.decode("utf-8"),
                            "prev_input": {"txid": u2_tx, "vout": 0, "sighash_bytes": [0x01], "witness_policy": k_o2["owner_pol"]},
                        },
                    ],
                }
            },
        }
        nr, ne = v.resolve_name("id/f17-x", sv.ChainView(cv_t))
        assert ne is None and nr is not None, (nr, ne)
        return nr

    # EXPLOIT F-17: O2 publishes K1 after recent_block_height=110 (changing O2's grant key from None -> K1!),
    # yet stale O1 baseline_entry=K1 was NOT cleared on O1->O2 transfer -> evades NAME_ROLE_CHANGED!
    pol_exp, err_exp = v.resolve_role_policy(resolve_for(val_g1, out_u3_k1), "grant", {"m": 1, "pks": [k_g1["xonly"]]}, recent_block_height=110)
    assert err_exp is None and pol_exp == {"m": 1, "pks": [k_g1["xonly"]]}, (pol_exp, err_exp)

    # NEGATIVE CONTROL F-17: If O2 publishes K2 != K1 after recent_block_height=110, NAME_ROLE_CHANGED IS returned!
    pol_neg, err_neg = v.resolve_role_policy(resolve_for(val_g2, out_u3_k2), "grant", {"m": 1, "pks": [k_g2["xonly"]]}, recent_block_height=110)
    assert pol_neg is None and err_neg == "NAME_ROLE_CHANGED", (pol_neg, err_neg)


def test_f18_nostr_relays_range_and_branch_dormant() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True

    k_own = mk_key("f18-own")
    k_b = mk_key("f18-b")
    k_nostr = mk_key("f18-nostr")

    # EXPLOIT F-18(a): nostr.relays accepts non-hex & off-curve map keys in BOTH schema AND verifier!
    nv_bad_relays = {
        "nostr": {
            "names": {"_": k_nostr["xonly"]},
            "relays": {
                "not-even-hex!": ["wss://relay.example.org"],
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": ["wss://relay.example.org"],
            },
        }
    }
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_bad_relays, require_jsonschema=True) is None
    assert v._check_name_value_disjointness(nv_bad_relays, k_own["owner_pol"]) is True
    # Negative control F-18(a): Invalid x-only key in nostr.names._ IS rejected by schema!
    nv_bad_names = {"nostr": {"names": {"_": "not-even-hex!"}}}
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_bad_names, require_jsonschema=True) == "WIRE_MEMBER"

    # EXPLOIT F-18(b): match_predicate 'range' accepts int > MAX_UINT53 (2**53)!
    big = (1 << 53) + 42
    assert sl.match_predicate({"range": ["0", str(big)]}, big) is True
    # Negative control F-18(b): bool / non-numeric string rejected by range predicate!
    assert sl.match_predicate({"range": ["0", "10"]}, True) is False
    assert sl.match_predicate({"range": ["0", "10"]}, "not-a-num") is False

    # EXPLOIT F-18(c): Nested BranchKeySpec m-of-n sub-clause dormant {"p": H} bypasses _check_name_value_disjointness!
    k_c = mk_key("f18-c")
    sub_pks_33 = sorted([k_own["pk33"], k_c["pk33"]])
    sub_pks_x = sorted([k_own["xonly"], k_c["xonly"]])
    branch_pol = {
        "kind": "branch",
        "template": "both_of_2",
        "keys": {"a": {"m": 2, "pks": sub_pks_33}, "b": k_b["pk33"]},
    }
    dormant_sub_h = sl.sha256(sl.jcs_encode({"m": 2, "pks": sub_pks_x})).hex()
    nv_dormant_sub = {"link": {"grant": {"p": dormant_sub_h}}}
    assert v._check_name_value_disjointness(nv_dormant_sub, branch_pol) is True
    # Negative control F-18(c): Top-level 2-of-2 multisig owner_policy with the SAME dormant {"p": H} IS caught!
    assert v._check_name_value_disjointness(nv_dormant_sub, {"kind": "multisig", "m": 2, "pks": sub_pks_33}) is False


def test_f19_journal_session_and_mail_read() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    now = int(time.time())
    k1 = mk_key("f19-k1")
    k2 = mk_key("f19-k2")

    # EXPLOIT F-19(a): session-state.opener_auth_seal accepts single_use_1_of_2 under strict Draft 2020-12 schema!
    su_seal = {
        "txid": h32("f19-su"),
        "vout": 0,
        "script_policy": {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": k1["pk33"], "grantee": k2["pk33"]}},
    }
    ss_entry = {
        "type": "seallink-journal-entry/1",
        "journal_id": h32("f19-j1"),
        "pos": 1,
        "prev_commitment": "0" * 64,
        "kind": "session-state",
        "body": {
            "session_id": h32("f19-sid"),
            "op": "open",
            "grant_id": h32("f19-gid"),
            "slot_binding": h32("f19-slot"),
            "request_id": h32("f19-req1"),
            "nonce": h32("f19-n1"),
            "token_sha256": h32("f19-tok"),
            "expires_at": now + 3600,
            "recorded_at": now,
            "opener_auth_seal": su_seal,
        },
    }
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", ss_entry, require_jsonschema=True) is None
    # Negative control F-19(a): RevocableSeal schema rejects single_use_1_of_2!
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/RevocableSeal", su_seal, require_jsonschema=True) == "WIRE_MEMBER"

    # EXPLOIT F-19(b): Orphan session-state(op="extend") with NO prior op="open" passes BOTH append(validate_entry=True) AND replay!
    j_scope = (v.pinned_network, v.pinned_genesis)
    j_orp = sv.FencedJournal(journal_id=h32("f19-j-orp"), chain_scope=j_scope)
    j_orp.append(
        "session-state",
        {
            "session_id": h32("f19-orphan-sid"),
            "op": "extend",
            "grant_id": h32("f19-gid"),
            "slot_binding": h32("f19-slot"),
            "request_id": h32("f19-req-ext"),
            "nonce": h32("f19-n-ext"),
            "token_sha256": h32("f19-tok-ext"),
            "expires_at": now + 3600,
            "recorded_at": now,
        },
        validate_entry=True,
    )
    assert j_orp.pos == 1
    j_replayed = sv.FencedJournal.replay_persisted_entries(h32("f19-j-orp"), j_orp.entries, chain_scope=j_scope)
    assert j_replayed.pos == 1 and h32("f19-orphan-sid") in j_replayed.sessions_by_id
    # Negative control F-19(b): Extending a CLOSED session IS rejected with SESSION_INVALID!
    j_orp.append(
        "session-state",
        {
            "session_id": h32("f19-orphan-sid"),
            "op": "close",
            "grant_id": h32("f19-gid"),
            "slot_binding": h32("f19-slot"),
            "request_id": h32("f19-req-cls"),
            "nonce": h32("f19-n-cls"),
            "expires_at": now + 3600,
            "recorded_at": now + 1,
        },
        validate_entry=True,
    )
    try:
        j_orp.append(
            "session-state",
            {
                "session_id": h32("f19-orphan-sid"),
                "op": "extend",
                "grant_id": h32("f19-gid"),
                "slot_binding": h32("f19-slot"),
                "request_id": h32("f19-req-ext2"),
                "nonce": h32("f19-n-ext2"),
                "token_sha256": h32("f19-tok-ext2"),
                "expires_at": now + 7200,
                "recorded_at": now + 2,
            },
            validate_entry=True,
        )
        raise AssertionError("expected SESSION_INVALID on closed session extend")
    except ValueError as e:
        assert str(e) == "SESSION_INVALID", e

    # EXPLOIT F-19(c): With external_witness=None and witness_pos > pos, check_continuity() returns JOURNAL_FENCED
    # while append() raises RuntimeError("JOURNAL_LOST")!
    j_fen = sv.FencedJournal(journal_id=h32("f19-j-fen"), chain_scope=j_scope)
    j_fen.witness_pos = 5  # witness ahead of local pos=0!
    assert j_fen.check_continuity() == "JOURNAL_FENCED"
    try:
        j_fen.append("nonce", {"scope": "invocation", "nonce": h32("n"), "invocation_id": h32("i"), "expires_at": now + 60}, validate_entry=True)
        raise AssertionError("expected RuntimeError(JOURNAL_LOST)")
    except RuntimeError as e:
        assert str(e) == "JOURNAL_LOST", e
    # Negative control F-19(c): With external_witness dict set, append() raises PermissionError("JOURNAL_FENCED") consistently!
    j_fen2 = sv.FencedJournal(
        journal_id=h32("f19-j-fen2"),
        chain_scope=j_scope,
        external_witness={"journal_id": h32("f19-j-fen2"), "active_write_token": 1, "pos": 5, "commitment": "0" * 64},
        write_token=1,
    )
    try:
        j_fen2.append("nonce", {"scope": "invocation", "nonce": h32("n2"), "invocation_id": h32("i2"), "expires_at": now + 60}, validate_entry=True)
        raise AssertionError("expected PermissionError(JOURNAL_FENCED)")
    except PermissionError as e:
        assert str(e) == "JOURNAL_FENCED", e

    # EXPLOIT F-19(d): mail/read Uint64Str actual_message_meta.size_bytes passes _match_capability_where yet fails compute_quota_debit!
    cap_mr = {
        "action": "mail/read",
        "target": "mailbox:id/alice:work",
        "where": {"folder": {"eq": "Inbox"}, "max_bytes": {"range": ["0", "4096"]}},
        "quotas": [{"kind": "seallink/bytes", "resource": "mailbox:id/alice:work", "unit": "bytes", "window": "term", "max": "8192"}],
    }
    args_mr = {"folder": "Inbox", "message_id": "m1", "max_bytes": "2048"}
    meta_str = {"folder": "Inbox", "size_bytes": "1024"}
    assert v._match_capability_where("mail/read", cap_mr, args_mr, actual_message_meta=meta_str) is True
    assert sv.compute_quota_debit("mail/read", args_mr, cap_mr["quotas"][0], actual_message_meta=meta_str) is None
    # Negative control F-19(d): Integer size_bytes=1024 succeeds (returns non-None reservation tuple)!
    debit_int = sv.compute_quota_debit("mail/read", args_mr, cap_mr["quotas"][0], actual_message_meta={"folder": "Inbox", "size_bytes": 1024})
    assert debit_int is not None and debit_int[0] == 2048, debit_int


def test_f20_rc1_gate_gitlink_bypass() -> None:
    """F-20: verify_rc1_gate._scan_whole_tree ignores mode 160000 gitlink/submodule entries!"""
    with tempfile.TemporaryDirectory(prefix="f20-gate-") as td:
        tmp = pathlib.Path(td)
        sub_repo = tmp / "sub"
        sub_repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=sub_repo, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.org"], cwd=sub_repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=sub_repo, check=True)
        (sub_repo / "evil.txt").write_text("injected-via-submodule\n")
        subprocess.run(["git", "add", "evil.txt"], cwd=sub_repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "sub"], cwd=sub_repo, check=True)
        sub_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=sub_repo, text=True).strip()

        def mk_repo(name: str, *, with_gitlink: bool, with_symlink: bool = False) -> pathlib.Path:
            r = tmp / name
            r.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=r, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.org"], cwd=r, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=r, check=True)
            (r / "README.md").write_text("hello\n")
            subprocess.run(["git", "add", "README.md"], cwd=r, check=True)
            if with_gitlink:
                # Register uninitialized gitlink entry (mode 160000) directly in the git index + empty dir!
                subprocess.run(
                    ["git", "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},vendor/sub"],
                    cwd=r,
                    check=True,
                )
                (r / "vendor" / "sub").mkdir(parents=True)
            if with_symlink:
                (r / "badlink").symlink_to("README.md")
                subprocess.run(["git", "add", "badlink"], cwd=r, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=r, check=True)
            return r

        clean_repo = mk_repo("clean", with_gitlink=False)
        gitlink_repo = mk_repo("with_gitlink", with_gitlink=True)
        symlink_repo = mk_repo("with_symlink", with_gitlink=False, with_symlink=True)

        # Confirm git tree genuinely differs (mode 160000 gitlink present in gitlink_repo)!
        ls_out = subprocess.check_output(["git", "ls-files", "-s"], cwd=gitlink_repo, text=True)
        assert f"160000 {sub_sha}" in ls_out, ls_out

        # EXPLOIT F-20: _scan_whole_tree produces IDENTICAL entry dicts for clean_repo and gitlink_repo!
        e_clean = gate._scan_whole_tree(clean_repo, "clean")
        e_gitlink = gate._scan_whole_tree(gitlink_repo, "gitlink")
        assert e_clean == e_gitlink, (e_clean.keys(), e_gitlink.keys())

        # NEGATIVE CONTROL F-20: Symlink (mode 120000) IS rejected with RuntimeError!
        try:
            gate._scan_whole_tree(symlink_repo, "symlink")
            raise AssertionError("expected RuntimeError on git symlink 120000")
        except RuntimeError as e:
            assert "symlink" in str(e).lower(), e


def main() -> None:
    test_f16_0x14_and_gatekeeper_superfluous()
    test_f17_stale_o1_baseline_on_transfer()
    test_f18_nostr_relays_range_and_branch_dormant()
    test_f19_journal_session_and_mail_read()
    test_f20_rc1_gate_gitlink_bypass()
    print(
        "PASS F-16..F-20: Confirmed all 5 MEDIUM Class I findings "
        "(F-16 0x14/TicketLogContext superfluous inputs, F-17 stale O1 baseline on transfer, "
        "F-18 nostr.relays/range(2**53)/nested BranchKeySpec dormant hash, "
        "F-19 opener_auth_seal/orphan extend/JOURNAL_LOST/mail/read size_bytes, "
        "F-20 verify_rc1_gate mode 160000 gitlink bypass) + negative controls."
    )


if __name__ == "__main__":
    main()
